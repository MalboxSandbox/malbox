//! Snapshot guest plugin that creates the sample process itself.
//!
//! The daemon picks a guest plugin that reports the `CreateProcess` job as
//! the detonation's process creator. The SDK interprets the detonation
//! package's launch spec into a [`PreparedLaunch`] (program, arguments,
//! environment, working directory) and calls `create_process`; the plugin
//! only decides *how* the process is created:
//!
//! - On Linux it spawns the sample with `std::process::Command`, writes its
//!   standard output and error to files that are pushed as results when the
//!   detonation stops, disables core dumps (a crashing sample must not fill
//!   the guest disk) and, when asked, stops the process right before `exec`
//!   so that monitors can attach before `resume_process` lets it run.
//! - Elsewhere it uses the stock [`default_create`] / [`default_resume`].
//!
//! Before creating the process it publishes `sample.prepared` with what is
//! about to run, and at the end it pushes a small `launch` result.

extern crate malbox_plugin_sdk as malbox;

#[cfg(target_os = "linux")]
mod linux;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use malbox::plugin::guest::default_resume;
use malbox::prelude::*;
use serde_json::json;

/// Kind of the custom event published before the process is created.
const PREPARED_EVENT: &str = "sample.prepared";

/// How the sample process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct ExitInfo {
    /// Exit code, when it exited normally.
    code: Option<i32>,
    /// Terminating signal (Unix), when it was killed.
    signal: Option<i32>,
}

/// Where the sample's output goes and where its exit status lands once the
/// background reaper sees it (Linux).
#[derive(Debug)]
struct Capture {
    stdout: PathBuf,
    stderr: PathBuf,
    exit: Arc<Mutex<Option<ExitInfo>>>,
}

/// A process the plugin created.
#[derive(Debug)]
struct Created {
    outcome: LaunchOutcome,
    /// `None` when created by the platform default.
    capture: Option<Capture>,
}

/// The `launch` result.
#[derive(Debug, Serialize)]
struct LaunchRecord {
    program: String,
    args: Vec<String>,
    cwd: String,
    pid: u32,
    /// Whether the process was created stopped, waiting for a resume.
    created_suspended: bool,
    /// Whether `resume_process` let it run.
    resumed: bool,
    /// `command` (own spawn: captured output, no core dumps) or `platform`
    /// (the stock creation).
    creator: &'static str,
    /// How the process ended, when it did before the detonation stopped.
    exit: Option<ExitInfo>,
}

struct Launched {
    record: LaunchRecord,
    capture: Option<Capture>,
}

#[derive(Default)]
struct ProcessCreator {
    /// The current detonation's sample. Guest plugins run one detonation at
    /// a time (`execution = "exclusive"`).
    launched: Mutex<Option<Launched>>,
}

#[malbox::handlers]
impl ProcessCreator {
    #[malbox::on_event(DetonationStarted)]
    fn reset(&self) -> Result<()> {
        *self.launched.lock().unwrap_or_else(PoisonError::into_inner) = None;
        Ok(())
    }

    #[malbox::create_process]
    fn create(&self, ctx: &Context, launch: &PreparedLaunch) -> Result<LaunchOutcome> {
        // Tell the other plugins what is about to run. Publishing is
        // informational: a failure must not fail the launch.
        if let Err(e) = ctx.emit(PREPARED_EVENT, prepared_event(launch)) {
            warn!(error = %e, "cannot publish {PREPARED_EVENT}");
        }

        let created = create_platform(ctx, launch)?;
        let outcome = created.outcome;
        info!(
            pid = outcome.pid,
            suspended = outcome.suspended,
            program = %launch.program().display(),
            "Sample process created"
        );
        let (program, args) = program_and_args(launch);
        let record = LaunchRecord {
            program,
            args,
            cwd: launch.cwd().to_string_lossy().into_owned(),
            pid: outcome.pid,
            created_suspended: outcome.suspended,
            resumed: false,
            creator: if created.capture.is_some() {
                "command"
            } else {
                "platform"
            },
            exit: None,
        };
        *self.launched.lock().unwrap_or_else(PoisonError::into_inner) = Some(Launched {
            record,
            capture: created.capture,
        });
        Ok(outcome)
    }

    /// Resume the process `create` left stopped. Both creation paths stop it
    /// in a way `SIGCONT` (Linux) or the platform resume undoes, so the
    /// default resume fits; the plugin only refuses pids it did not create.
    #[malbox::resume_process]
    fn resume(&self, _ctx: &Context, pid: u32) -> Result<()> {
        let mut launched = self.launched.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(launched) = launched.as_mut().filter(|l| l.record.pid == pid) else {
            return Err(SdkError::Plugin(
                format!("process {pid} was not created by guest-process-creator").into(),
            ));
        };
        default_resume(pid)?;
        launched.record.resumed = true;
        info!(pid, "Sample process resumed");
        Ok(())
    }

    #[malbox::on_event(DetonationStopped)]
    fn collect(&self, ctx: &Context) -> Result<()> {
        // Nothing to report when another creator launched the sample or the
        // launch failed.
        let Some(mut launched) = self
            .launched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return Ok(());
        };
        if let Some(capture) = &launched.capture {
            launched.record.exit = *capture.exit.lock().unwrap_or_else(PoisonError::into_inner);
            ctx.results()
                .push(PluginResult::file("stdout", &capture.stdout))?;
            ctx.results()
                .push(PluginResult::file("stderr", &capture.stderr))?;
        }
        ctx.results()
            .push(PluginResult::json("launch", &launched.record)?)?;
        Ok(())
    }
}

/// Own creation with captured output on Linux.
#[cfg(target_os = "linux")]
fn create_platform(ctx: &Context, launch: &PreparedLaunch) -> Result<Created> {
    let output_dir =
        std::env::temp_dir().join(format!("malbox-guest-process-creator-{}", ctx.task().id()));
    Ok(linux::create(launch, &output_dir)?)
}

/// The stock creation elsewhere; it honours `launch.suspended()` too.
#[cfg(not(target_os = "linux"))]
fn create_platform(_ctx: &Context, launch: &PreparedLaunch) -> Result<Created> {
    Ok(Created {
        outcome: malbox::plugin::guest::default_create(launch)?,
        capture: None,
    })
}

/// The program path and the arguments after `argv[0]`, as text.
fn program_and_args(launch: &PreparedLaunch) -> (String, Vec<String>) {
    let program = launch.program().to_string_lossy().into_owned();
    let args = launch
        .argv()
        .iter()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    (program, args)
}

/// Payload of `sample.prepared`:
/// `{"program": str, "args": [str], "cwd": str, "suspended": bool}`.
/// The environment is left out: it can carry secrets.
fn prepared_event(launch: &PreparedLaunch) -> serde_json::Value {
    let (program, args) = program_and_args(launch);
    json!({
        "program": program,
        "args": args,
        "cwd": launch.cwd().to_string_lossy(),
        "suspended": launch.suspended(),
    })
}

// The tests launch `sh`.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn launch(argv: &[&str], suspended: bool) -> PreparedLaunch {
        let mut spec = LaunchSpec::new(argv.iter().map(|s| (*s).to_owned()).collect());
        spec.suspended = suspended;
        spec.env.insert("API_TOKEN".into(), "secret".into());
        malbox_guest::launch::platform::prepare(&spec).expect("prepare")
    }

    #[test]
    fn prepared_event_names_program_and_arguments_only() {
        let data = prepared_event(&launch(&["sh", "-c", "echo hi"], true));
        assert!(data["program"].as_str().unwrap().ends_with("/sh"));
        assert_eq!(data["args"], json!(["-c", "echo hi"]));
        assert_eq!(data["suspended"], true);
        assert!(!data.to_string().contains("secret"));
    }

    /// The handlers end to end on this machine, with a shell script as the
    /// sample.
    #[cfg(target_os = "linux")]
    #[test]
    fn creates_stopped_resumes_and_collects_output() {
        use malbox::context::message::{ResultKind, TaskResultMessage};
        use std::time::{Duration, Instant};

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<TaskResultMessage>();
        let ctx = Context::test_new_guest_with_tx(Arc::new(()), tx);
        let plugin = ProcessCreator::default();
        plugin.on_event(&ctx, &Event::DetonationStarted).unwrap();

        let script = "echo out; echo err >&2; ulimit -c";
        let outcome = plugin
            .create(&ctx, &launch(&["sh", "-c", script], true))
            .unwrap();
        assert!(outcome.suspended);
        assert_eq!(linux::process_state(outcome.pid), Some('T'));

        assert!(plugin.resume(&ctx, outcome.pid + 1).is_err());
        plugin.resume(&ctx, outcome.pid).unwrap();

        // Wait for the reaper to record the exit before stopping.
        let exit = {
            let launched = plugin.launched.lock().unwrap();
            Arc::clone(&launched.as_ref().unwrap().capture.as_ref().unwrap().exit)
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while exit.lock().unwrap().is_none() {
            assert!(Instant::now() < deadline, "sample did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
        plugin
            .on_event(
                &ctx,
                &Event::DetonationStopped(DetonationStop::new("timeout")),
            )
            .unwrap();
        drop(ctx);

        let messages: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let event = messages
            .iter()
            .find(|m| m.kind == ResultKind::SessionEvent)
            .expect("sample.prepared event");
        assert_eq!(event.result_name, PREPARED_EVENT);

        let record = messages
            .iter()
            .find(|m| m.result_name == "launch")
            .expect("launch result");
        let record: serde_json::Value = serde_json::from_slice(&record.data).unwrap();
        assert_eq!(record["creator"], "command");
        assert_eq!(record["resumed"], true);
        assert_eq!(record["exit"]["code"], 0);

        let output_dir = std::env::temp_dir().join("malbox-guest-process-creator-0");
        // `ulimit -c` shows the core dump limit the child got.
        assert_eq!(
            std::fs::read_to_string(output_dir.join("stdout.log")).unwrap(),
            "out\n0\n"
        );
        assert_eq!(
            std::fs::read_to_string(output_dir.join("stderr.log")).unwrap(),
            "err\n"
        );
        assert!(messages.iter().any(|m| m.result_name == "stdout"));
        assert!(messages.iter().any(|m| m.result_name == "stderr"));
    }
}
