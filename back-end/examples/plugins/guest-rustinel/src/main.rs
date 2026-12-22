//! Guest plugin that records the detonation's ETW telemetry with Rustinel.
//!
//! At `DetonationStarted` it starts the pinned `rustinel.exe` (deployed in
//! the plugin's `assets/` directory) in capture mode, which writes every
//! normalised sensor event to an NDJSON recording. `SampleCreated` records
//! the sample's root processes. At `DetonationStopped` it stops the capture
//! with Ctrl+Break, so Rustinel finishes the recording and its manifest, and
//! pushes both with a `malbox.json` description as one
//! `metadata/sandbox/rustinel-recording` bundle that `host-behaviour`
//! analyses.

extern crate malbox_plugin_sdk as malbox;

mod bundle;
#[cfg(windows)]
mod console;

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use collector_support::{OutputBudget, child::Child};
use malbox::prelude::*;
use serde_json::json;

/// Rustinel release deployed by `assets.lock`.
const RUSTINEL_VERSION: &str = "1.13.0";
/// Line Rustinel prints on stderr once the capture is recording.
const READY_LINE: &str = "Start the activity you want to record, then press Ctrl+C to finish.";
/// Stderr lines kept for error messages.
const STDERR_TAIL: usize = 20;
const STDERR_LINE_BYTES: u64 = 4096;
/// Leave room for setup, finalization and delivery in the daemon's deadlines.
const MAX_READY_SECS: u64 = 45;
const MAX_GRACE_SECS: u64 = 60;
/// Name of the pushed bundle artifact.
const BUNDLE_NAME: &str = "rustinel/recording";
const MIB: u64 = 1024 * 1024;

/// Operator settings, from the plugin's parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default)]
struct Settings {
    ready_timeout_secs: u64,
    stop_grace_secs: u64,
    process_access: bool,
    max_bundle_mb: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            ready_timeout_secs: 30,
            stop_grace_secs: 20,
            process_access: true,
            max_bundle_mb: 240,
        }
    }
}

impl Settings {
    fn ready_timeout(self) -> Duration {
        Duration::from_secs(self.ready_timeout_secs.min(MAX_READY_SECS))
    }

    fn stop_grace(self) -> Duration {
        Duration::from_secs(self.stop_grace_secs.min(MAX_GRACE_SECS))
    }

    fn bundle_limit(self, remaining: Option<u64>) -> Option<u64> {
        OutputBudget::new(remaining).reserve_bundle(self.max_bundle_mb.saturating_mul(MIB))
    }
}

/// A root process of the sample, as `SampleCreated` announced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Root {
    pid: u32,
    image: String,
}

/// How the capture ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum StopOutcome {
    /// Rustinel finished after Ctrl+Break.
    Clean,
    /// Rustinel did not finish within the grace period and was killed.
    Killed,
    /// Rustinel exited before the detonation stopped.
    ExitedEarly,
    /// Rustinel could not be queried or returned failure while finalizing.
    Failed,
    /// The capture never started.
    NotStarted,
}

impl StopOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Killed => "killed",
            Self::ExitedEarly => "exited_early",
            Self::Failed => "failed",
            Self::NotStarted => "not_started",
        }
    }
}

/// A running capture.
struct Capture {
    child: Child,
    work: PathBuf,
    started_at: String,
    boot: Option<u64>,
    roots: Vec<Root>,
    settings: Settings,
}

impl Capture {
    fn start(ctx: &Context, shutdown: &AtomicBool) -> Result<Self> {
        let settings: Settings = ctx.task().parse_params()?;
        let exe = malbox::guest_assets_dir()
            .map(|dir| dir.join("rustinel.exe"))
            .filter(|exe| exe.is_file())
            .ok_or_else(|| plugin_error("rustinel.exe not deployed; reprovision with assets"))?;

        let work = std::env::temp_dir().join(format!("mbx-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&work)?;
        restrict_to_admins(&work, shutdown)?;
        std::fs::create_dir(work.join("logs"))?;
        std::fs::create_dir(work.join("captures"))?;
        let config = work.join("config.toml");
        std::fs::write(&config, render_config(&work, settings.process_access))?;

        let started_at = now();
        let child = spawn_capture(
            &exe,
            &config,
            &work.join("rec.ndjson"),
            settings.ready_timeout(),
            shutdown,
        )?;
        info!(pid = child.id(), work = %work.display(), "Rustinel capture recording");
        Ok(Self {
            child,
            work,
            started_at,
            boot: ctx
                .task()
                .config_value("malbox.boot")
                .and_then(|b| b.parse().ok()),
            roots: Vec::new(),
            settings,
        })
    }

    fn recording(&self) -> PathBuf {
        self.work.join("rec.ndjson")
    }

    fn manifest(&self) -> PathBuf {
        self.work.join("rec.manifest.json")
    }
}

/// The `capture_status` result.
#[derive(Debug, Default, Serialize)]
struct CaptureStatus {
    /// The manifest's `status`; `None` when the manifest is missing.
    status: Option<String>,
    received: Option<u64>,
    written: Option<u64>,
    lost: Option<u64>,
    source_lost: Option<u64>,
    stop_outcome: Option<StopOutcome>,
    exit_code: Option<i32>,
    bundle_bytes: Option<u64>,
    bundle_pushed: bool,
    /// Why the bundle was not pushed, or why the capture did not run.
    error: Option<String>,
}

impl CaptureStatus {
    /// Keep termination problems even if building or sending the recording
    /// also fails. Bound text from external tools in both summary results.
    fn add_error(&mut self, message: &str) {
        let error = self.error.get_or_insert_default();
        if !error.is_empty() {
            error.push_str("; ");
        }
        let limit = (512usize << 10).saturating_sub(error.len());
        error.push_str(&message[..message.floor_char_boundary(limit)]);
    }

    fn not_started(reason: &str) -> Self {
        let mut status = Self {
            stop_outcome: Some(StopOutcome::NotStarted),
            ..Self::default()
        };
        status.add_error(reason);
        status
    }

    /// Counters and status from Rustinel's recording manifest.
    fn from_manifest(manifest: Option<&serde_json::Value>) -> Self {
        let Some(manifest) = manifest else {
            return Self::default();
        };
        let count = |key: &str| manifest.pointer(&format!("/events/{key}"))?.as_u64();
        Self {
            status: manifest["status"]
                .as_str()
                .map(|s| s[..s.floor_char_boundary(1024)].to_owned()),
            received: count("received"),
            written: count("written"),
            lost: count("lost"),
            source_lost: count("source_lost"),
            ..Self::default()
        }
    }
}

#[derive(Default)]
struct RustinelCapture {
    /// The current detonation's capture. One detonation runs at a time.
    capture: Mutex<Option<std::result::Result<Capture, String>>>,
    shutdown: AtomicBool,
}

#[malbox::handlers]
impl RustinelCapture {
    #[malbox::on_event(DetonationStarted)]
    fn start(&self, ctx: &Context) -> Result<()> {
        let stale = self
            .capture
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(stale);
        let capture = Capture::start(ctx, &self.shutdown);
        let mut slot = self.capture.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shutdown.load(Ordering::Acquire) {
            return Err(plugin_error("Rustinel is shutting down"));
        }
        match capture {
            Ok(capture) => {
                *slot = Some(Ok(capture));
                Ok(())
            }
            Err(error) => {
                *slot = Some(Err(error.to_string()));
                Err(error)
            }
        }
    }

    #[malbox::on_stop]
    fn shutdown(&self) -> Result<()> {
        self.shutdown.store(true, Ordering::Release);
        let capture = self
            .capture
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(Ok(mut capture)) = capture {
            capture.child.kill_and_wait()?;
        }
        Ok(())
    }

    /// Runs while the sample may still be suspended: only remember it.
    #[malbox::on_event(SampleCreated)]
    fn sample_created(&self, _ctx: &Context, sample: &SampleProcess) -> Result<()> {
        if let Some(Ok(capture)) = self
            .capture
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            capture.roots.push(Root {
                pid: sample.pid,
                image: sample.image.clone(),
            });
        }
        Ok(())
    }

    #[malbox::on_event(DetonationStopped)]
    fn stop(&self, ctx: &Context, _stop: &DetonationStop) -> Result<()> {
        let capture = self
            .capture
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let mut capture = match capture {
            Some(Ok(capture)) => capture,
            Some(Err(reason)) => return push_results(ctx, &CaptureStatus::not_started(&reason)),
            None => {
                return push_results(
                    ctx,
                    &CaptureStatus::not_started("the capture was not running"),
                );
            }
        };

        let stopped = stop_capture(
            &mut capture.child,
            capture.settings.stop_grace(),
            &self.shutdown,
        );
        info!(
            outcome = stopped.outcome.as_str(),
            "Rustinel capture stopped"
        );
        let manifest: Option<serde_json::Value> = std::fs::File::open(capture.manifest())
            .ok()
            .and_then(|file| serde_json::from_reader(BufReader::new(file.take(4 << 20))).ok());
        let mut status = CaptureStatus::from_manifest(manifest.as_ref());
        status.stop_outcome = Some(stopped.outcome);
        status.exit_code = stopped.exit_code;
        if let Some(error) = stopped.error {
            status.add_error(&error);
        }

        let Some(limit) = capture.settings.bundle_limit(ctx.task().remaining_bytes()) else {
            status.add_error("no recording bundle budget remains; not pushed");
            return push_results(ctx, &status);
        };
        let meta = malbox_json(&capture, ctx.task().sample_path(), stopped.outcome, &now());
        let bundle_path = capture.work.join("bundle.mbxrstl");
        match write_bundle(&capture, &bundle_path, &meta, limit) {
            Ok(bytes) => {
                status.bundle_bytes = Some(bytes);
                // Delete nothing: the pushed file must stay until the task ends.
                match ctx.results().push_artifact(
                    BUNDLE_NAME,
                    ArtifactSource::File(bundle_path),
                    ArtifactOpts::new(ArtifactRelation::Output)
                        .analyze(true)
                        .allow_dynamic_recursion(false),
                ) {
                    Ok(()) => status.bundle_pushed = true,
                    Err(e) => status.add_error(&format!("pushing the bundle failed: {e}")),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::FileTooLarge => {
                status.add_error(&format!(
                    "bundle exceeds the {limit} byte output budget; not pushed"
                ));
            }
            Err(e) => status.add_error(&format!("building the bundle failed: {e}")),
        }
        push_results(ctx, &status)
    }
}

fn plugin_error(message: impl Into<String>) -> SdkError {
    SdkError::Plugin(message.into().into())
}

/// Current UTC time, RFC 3339 with milliseconds.
fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// A TOML basic string holding `path`.
fn toml_path(path: &Path) -> String {
    let path = path.display().to_string();
    format!("\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Rustinel's configuration for a capture in `work`.
fn render_config(work: &Path, process_access: bool) -> String {
    format!(
        "[logging]\n\
         level = \"warn\"\n\
         directory = {logs}\n\
         [capture]\n\
         directory = {captures}\n\
         [windows]\n\
         etw_flush_interval_ms = 20\n\
         etw_process_flush_interval_ms = 5\n\
         etw_process_access = {process_access}\n",
        logs = toml_path(&work.join("logs")),
        captures = toml_path(&work.join("captures")),
    )
}

/// Let only Administrators and SYSTEM write `dir`: Rustinel refuses a
/// configuration file that other users can modify.
#[cfg(windows)]
fn restrict_to_admins(dir: &Path, shutdown: &AtomicBool) -> Result<()> {
    let log_path = dir.join("icacls.log");
    let log = std::fs::File::create(&log_path)?;
    let mut command = Command::new("icacls");
    command
        .arg(dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
        ])
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    let mut child = Child::spawn(&mut command, 0)
        .map_err(|e| plugin_error(format!("starting icacls failed: {e}")))?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(());
            }
            let mut bytes = Vec::new();
            std::fs::File::open(&log_path)?
                .take(64 << 10)
                .read_to_end(&mut bytes)?;
            return Err(plugin_error(format!(
                "icacls {} failed ({status}): {}",
                dir.display(),
                String::from_utf8_lossy(&bytes).trim()
            )));
        }
        if shutdown.load(Ordering::Acquire) || started.elapsed() >= Duration::from_secs(10) {
            child.kill_and_wait()?;
            return Err(plugin_error("icacls cancelled or timed out"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(not(windows))]
fn restrict_to_admins(dir: &Path, _shutdown: &AtomicBool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Start `rustinel capture` and wait for it to record.
fn spawn_capture(
    exe: &Path,
    config: &Path,
    output: &Path,
    timeout: Duration,
    shutdown: &AtomicBool,
) -> Result<Child> {
    let mut command = Command::new(exe);
    command
        .arg("--config")
        .arg(config)
        .arg("capture")
        .arg("--output")
        .arg(output)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    let flags = {
        console::ensure_console()?;
        console::CREATE_NEW_PROCESS_GROUP
    };
    #[cfg(not(windows))]
    let flags = 0;
    let child = Child::spawn(&mut command, flags)
        .map_err(|e| plugin_error(format!("starting rustinel.exe failed: {e}")))?;
    wait_for_ready(child, timeout, shutdown)
}

/// Drain stderr throughout the capture without making startup depend on EOF.
/// Limit both the number and size of diagnostic lines.
fn wait_for_ready(mut child: Child, timeout: Duration, shutdown: &AtomicBool) -> Result<Child> {
    let stderr = child
        .take_stderr()
        .ok_or_else(|| plugin_error("missing Rustinel stderr pipe"))?;
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let (tail_tx, tail_rx) = mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let mut tail = VecDeque::with_capacity(STDERR_TAIL);
        let mut reader = BufReader::new(stderr);
        let mut bytes = Vec::new();
        loop {
            bytes.clear();
            match reader
                .by_ref()
                .take(STDERR_LINE_BYTES)
                .read_until(b'\n', &mut bytes)
            {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) => {
                    tail.push_back(format!("reading Rustinel stderr failed: {error}"));
                    break;
                }
            }
            let line = String::from_utf8_lossy(&bytes);
            let line = line.trim_end();
            if line.contains(READY_LINE) {
                let _ = ready_tx.try_send(());
            }
            info!(target: "rustinel", "{line}");
            if tail.len() == STDERR_TAIL {
                tail.pop_front();
            }
            tail.push_back(line.to_owned());
        }
        let _ = tail_tx.send(tail);
    })?;

    let started = Instant::now();
    let reason = loop {
        if shutdown.load(Ordering::Acquire) {
            break "cancelled at shutdown".to_owned();
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break "timed out waiting for readiness".to_owned();
        }
        let ready = ready_rx.recv_timeout(remaining.min(Duration::from_millis(100)));
        match child.try_wait() {
            Ok(Some(status)) => break format!("exited during startup ({status})"),
            Err(error) => break format!("checking the startup process failed: {error}"),
            Ok(None) => {}
        }
        match ready {
            Ok(()) => return Ok(child),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break "stderr closed before readiness".to_owned();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    let mut failure = format!("rustinel capture did not start: {reason}");
    if let Err(error) = child.kill_and_wait() {
        failure.push_str(&format!("; cleanup failed: {error}"));
    }
    if let Ok(lines) = tail_rx.recv_timeout(Duration::from_millis(500)) {
        for line in lines {
            failure.push_str(" | ");
            failure.push_str(&line);
        }
    }
    Err(plugin_error(failure))
}

#[derive(Debug)]
struct Stopped {
    outcome: StopOutcome,
    exit_code: Option<i32>,
    error: Option<String>,
}

impl Stopped {
    fn finished(status: ExitStatus, early: bool) -> Self {
        let (outcome, error) = if early {
            (
                StopOutcome::ExitedEarly,
                Some(format!("Rustinel exited before stop ({status})")),
            )
        } else if status.success() {
            (StopOutcome::Clean, None)
        } else {
            (
                StopOutcome::Failed,
                Some(format!("Rustinel finalization failed ({status})")),
            )
        };
        Self {
            outcome,
            exit_code: status.code(),
            error,
        }
    }
}

/// A successful poll is required to classify a stop as clean or early.
fn stop_capture(child: &mut Child, grace: Duration, shutdown: &AtomicBool) -> Stopped {
    let mut requested = false;
    let started = Instant::now();
    let (mut outcome, mut error) = loop {
        match child.try_wait() {
            Ok(Some(status)) => return Stopped::finished(status, !requested),
            Ok(None) => {}
            Err(error) => {
                break (
                    StopOutcome::Failed,
                    format!("checking Rustinel exit failed: {error}"),
                );
            }
        }
        if shutdown.load(Ordering::Acquire) {
            break (
                StopOutcome::Killed,
                "capture cancelled at shutdown".to_owned(),
            );
        }
        if !requested {
            if !interrupt(child.id()) {
                break (
                    StopOutcome::Killed,
                    "could not send Ctrl+Break to Rustinel".to_owned(),
                );
            }
            requested = true;
        }
        let remaining = grace.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break (
                StopOutcome::Killed,
                "Rustinel exceeded the stop grace period".to_owned(),
            );
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    };
    let exit_code = match child.kill_and_wait() {
        Ok(status) => status.code(),
        Err(e) => {
            outcome = StopOutcome::Failed;
            error.push_str(&format!("; cleanup failed: {e}"));
            None
        }
    };
    Stopped {
        outcome,
        exit_code,
        error: Some(error),
    }
}

/// Ask the process group `pid` to finish; whether the request was sent.
fn interrupt(pid: u32) -> bool {
    #[cfg(windows)]
    {
        console::ctrl_break(pid)
            .inspect_err(|e| warn!(error = %e, "cannot send Ctrl+Break to rustinel"))
            .is_ok()
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        false
    }
}

/// The bundle's `malbox.json`.
fn malbox_json(
    capture: &Capture,
    sample_path: &Path,
    stop_outcome: StopOutcome,
    stopped_at: &str,
) -> serde_json::Value {
    json!({
        "schema": 1,
        "collector": "rustinel",
        "rustinel_version": RUSTINEL_VERSION,
        "boot": capture.boot,
        "started_at": capture.started_at,
        "stopped_at": stopped_at,
        "stop_outcome": stop_outcome,
        "roots": capture.roots,
        "sample_name": sample_path.file_name().map(|n| n.to_string_lossy()),
        "plugin_pids": [std::process::id(), capture.child.id()],
    })
}

/// Write the bundle of whatever the capture left, plus `meta`.
fn write_bundle(
    capture: &Capture,
    out: &Path,
    meta: &serde_json::Value,
    limit: u64,
) -> std::io::Result<u64> {
    let recording = capture.recording();
    let manifest = capture.manifest();
    let meta = serde_json::to_vec_pretty(meta)?;
    let mut members = Vec::with_capacity(3);
    if recording.is_file() {
        members.push(("rec.ndjson", bundle::Member::File(&recording)));
    }
    if manifest.is_file() {
        members.push(("rec.manifest.json", bundle::Member::File(&manifest)));
    }
    members.push(("malbox.json", bundle::Member::Bytes(&meta)));
    bundle::write(out, &members, limit)
}

fn push_results(ctx: &Context, status: &CaptureStatus) -> Result<()> {
    ctx.results()
        .push(build_report(status).into_plugin_result()?)?;
    ctx.results()
        .push(PluginResult::json("capture_status", status)?)?;
    Ok(())
}

/// Report envelope: the capture's counters and how it ended. The collector
/// makes no verdict; `host-behaviour` interprets the recording.
fn build_report(status: &CaptureStatus) -> Report {
    let kv = |key: &str, value: String| KvPair {
        key: key.into(),
        value,
        mono: false,
    };
    let number = |n: Option<u64>| n.map_or_else(|| "-".to_owned(), |n| n.to_string());
    let outcome = status.stop_outcome.map_or("-", StopOutcome::as_str);
    let pairs = vec![
        kv("Rustinel version", RUSTINEL_VERSION.into()),
        kv(
            "Recording status",
            status
                .status
                .clone()
                .unwrap_or_else(|| "no manifest".into()),
        ),
        kv("Events received", number(status.received)),
        kv("Events written", number(status.written)),
        kv("Events lost", number(status.lost)),
        kv("Events lost at the source", number(status.source_lost)),
        kv("Stop outcome", outcome.into()),
        kv(
            "Exit code",
            status
                .exit_code
                .map_or_else(|| "-".into(), |code| code.to_string()),
        ),
        kv("Bundle bytes", number(status.bundle_bytes)),
        kv(
            "Bundle pushed",
            if status.bundle_pushed { "yes" } else { "no" }.into(),
        ),
    ];
    let summary = match (status.bundle_pushed, status.written) {
        (true, Some(written)) => format!("Recorded {written} events ({outcome} stop)."),
        (true, None) => format!("Recording pushed without a manifest ({outcome} stop)."),
        (false, _) if status.stop_outcome == Some(StopOutcome::NotStarted) => {
            "The capture did not start; no recording was pushed.".to_owned()
        }
        (false, _) => "No recording was pushed.".to_owned(),
    };

    ReportBuilder::new("guest-rustinel", env!("CARGO_PKG_VERSION"))
        .display_name("Rustinel Capture")
        .summary(summary)
        .artifact(
            ArtifactRef::new("capture_status", "capture-status")
                .description("Recording counters as JSON"),
        )
        .section("overview", "Overview", |mut s| {
            s = s.kv(pairs);
            if status.status.as_deref() != Some("complete")
                && status.stop_outcome != Some(StopOutcome::NotStarted)
            {
                s = s.callout(
                    CalloutLevel::Warn,
                    format!(
                        "The recording is not complete (status {}, {} events lost, {} lost at the source).",
                        status.status.as_deref().unwrap_or("unknown: manifest missing"),
                        number(status.lost),
                        number(status.source_lost),
                    ),
                );
            }
            if matches!(
                status.stop_outcome,
                Some(StopOutcome::Killed | StopOutcome::ExitedEarly)
            ) {
                s = s.callout(
                    CalloutLevel::Error,
                    format!("monitor stopped early: possible tampering (stop outcome {outcome})"),
                );
            }
            if let Some(error) = &status.error {
                s = s.callout(CalloutLevel::Error, error.clone());
            }
            s
        })
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extreme_parameters_respect_deadlines_and_transport_caps() {
        let settings = Settings {
            ready_timeout_secs: u64::MAX,
            stop_grace_secs: u64::MAX,
            max_bundle_mb: u64::MAX,
            ..Settings::default()
        };
        assert!(settings.ready_timeout() <= Duration::from_secs(60));
        assert!(settings.stop_grace() <= Duration::from_secs(60));
        assert_eq!(settings.bundle_limit(None), Some(256 * MIB));
        assert_eq!(settings.bundle_limit(Some(123)), Some(123));
        assert_eq!(settings.bundle_limit(Some(0)), None);
    }

    #[cfg(unix)]
    #[test]
    fn early_and_nonzero_exits_are_not_clean() {
        use std::os::unix::process::ExitStatusExt;
        let failure = Stopped::finished(ExitStatus::from_raw(7 << 8), false);
        assert_eq!(failure.exit_code, Some(7));
        assert_eq!(failure.outcome, StopOutcome::Failed);
        assert!(failure.error.unwrap().contains('7'));
        assert_eq!(
            Stopped::finished(ExitStatus::from_raw(0), true).outcome,
            StopOutcome::ExitedEarly
        );
        assert_eq!(
            Stopped::finished(ExitStatus::from_raw(0), false).outcome,
            StopOutcome::Clean
        );
    }

    #[cfg(unix)]
    #[test]
    fn startup_diagnostics_reach_the_report() {
        let child = Child::spawn(
            Command::new("sh")
                .args(["-c", "echo 'capture access denied' >&2; exit 1"])
                .stderr(Stdio::piped()),
            0,
        )
        .unwrap();
        let error =
            wait_for_ready(child, Duration::from_secs(2), &AtomicBool::new(false)).unwrap_err();
        let status = CaptureStatus::not_started(&error.to_string());
        assert_eq!(status.stop_outcome, Some(StopOutcome::NotStarted));
        assert!(
            serde_json::to_string(&build_report(&status))
                .unwrap()
                .contains("capture access denied")
        );
    }

    #[test]
    fn config_points_rustinel_at_the_work_directory() {
        let config = render_config(Path::new("/tmp/mbx-1"), true);
        assert!(config.contains("[logging]\nlevel = \"warn\"\ndirectory = \"/tmp/mbx-1/logs\"\n"));
        assert!(config.contains("[capture]\ndirectory = \"/tmp/mbx-1/captures\"\n"));
        assert!(config.ends_with("etw_process_access = true\n"));
    }

    #[test]
    fn toml_paths_escape_backslashes() {
        assert_eq!(
            toml_path(Path::new(r"C:\Windows\Temp\mbx-1\logs")),
            r#""C:\\Windows\\Temp\\mbx-1\\logs""#
        );
    }

    #[test]
    fn status_reads_the_manifest_counters() {
        let manifest = json!({
            "status": "incomplete",
            "events": {"received": 10, "written": 8, "lost": 2, "source_lost": 1},
        });
        let status = CaptureStatus::from_manifest(Some(&manifest));
        assert_eq!(status.status.as_deref(), Some("incomplete"));
        assert_eq!(
            (
                status.received,
                status.written,
                status.lost,
                status.source_lost
            ),
            (Some(10), Some(8), Some(2), Some(1))
        );
    }

    #[test]
    fn killed_capture_reports_possible_tampering() {
        let status = CaptureStatus {
            status: Some("complete".into()),
            stop_outcome: Some(StopOutcome::Killed),
            ..CaptureStatus::default()
        };
        let report = serde_json::to_string(&build_report(&status)).unwrap();
        assert!(report.contains("monitor stopped early: possible tampering"));
        assert!(!report.contains("not complete"));
    }
}
