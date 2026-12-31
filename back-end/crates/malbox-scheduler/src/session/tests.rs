//! Session tests against a scripted guest channel and fake guest plugins.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::json;
use tokio::sync::Notify;

use malbox_plugin_core::jobs::PluginJobs;
use malbox_plugin_manager::discovery::types::PluginId;
use malbox_plugin_manager::manager::handle::SessionHandler;
use malbox_plugin_transport::session::SessionResponse;

use super::host::{Handler, refusal};
use super::io::{FileMode, PushError};
use super::*;
use crate::package::{Rule, Vars};
use malbox_guest::build::VariantKind;

/// Calls on the channel and the guests, in the order they happened.
type Log = Arc<Mutex<Vec<String>>>;

fn record(log: &Log, line: String) {
    log.lock().expect("log lock").push(line);
}

/// What the fake channel answers an exec with.
enum Reply {
    Out(ExecOut),
    Fail(String),
    /// Never answers (a command that outlives the test).
    Hang,
}

fn exit(code: i32, stderr: &str) -> Reply {
    Reply::Out(ExecOut {
        exit_code: Some(code),
        stderr: stderr.as_bytes().to_vec(),
        ..ExecOut::default()
    })
}

fn stdout(text: &str) -> Reply {
    Reply::Out(ExecOut {
        exit_code: Some(0),
        stdout: text.as_bytes().to_vec(),
        ..ExecOut::default()
    })
}

/// A guest (agent or helper) that launches PID 42 suspended and never sees
/// it exit.
fn helper_script(argv: &[String]) -> Reply {
    if argv.iter().any(|a| a == "launch" || a == "create") {
        stdout("{\"pid\":42,\"suspended\":true}\n")
    } else if argv.iter().any(|a| a == "wait") {
        Reply::Hang
    } else {
        exit(0, "")
    }
}

struct FakeChannel {
    log: Log,
    /// Put in front of the channel calls it logs: tells the agent's channel
    /// from the one carrying the sample.
    tag: &'static str,
    script: fn(&[String]) -> Reply,
    /// How long the guest stays away on a reboot; `None` cannot reboot.
    reboot_secs: Option<u64>,
    tables: Option<Tables>,
    /// When the sample was resumed.
    resumed: Mutex<Option<Instant>>,
}

/// The guest's processes as the agent reports them, by seconds since the
/// sample was resumed (0 before).
type Tables = fn(u64) -> Result<Vec<ProcessEntry>, String>;

impl FakeChannel {
    /// Log `line`, then answer `argv` like a successful helper call.
    async fn agent_call(&self, line: String, argv: Vec<String>) -> Result<ExecOut, String> {
        record(&self.log, line);
        match (self.script)(&argv) {
            Reply::Out(out) => match helper_failure(&out) {
                None => Ok(out),
                Some(failure) => Err(failure),
            },
            Reply::Fail(e) => Err(e),
            Reply::Hang => std::future::pending().await,
        }
    }
}

#[async_trait]
impl GuestChannel for FakeChannel {
    async fn push(&self, _host: &Path, guest: &str, mode: FileMode) -> Result<(), PushError> {
        let suffix = if mode == FileMode::Executable {
            " +x"
        } else {
            ""
        };
        record(&self.log, format!("{}push {guest}{suffix}", self.tag));
        Ok(())
    }

    async fn push_bytes(
        &self,
        _data: Vec<u8>,
        guest: &str,
        _mode: FileMode,
    ) -> Result<(), PushError> {
        record(&self.log, format!("{}push_bytes {guest}", self.tag));
        Ok(())
    }

    async fn exec(
        &self,
        argv: &[String],
        _cwd: Option<&str>,
        _env: &BTreeMap<String, String>,
        run: Run,
    ) -> Result<ExecOut, String> {
        let verb = match run {
            Run::Wait(_) => "exec",
            Run::Background => "spawn",
        };
        record(&self.log, format!("{}{verb} {}", self.tag, argv.join(" ")));
        match (self.script)(argv) {
            Reply::Out(out) => Ok(out),
            Reply::Fail(e) => Err(e),
            Reply::Hang => std::future::pending().await,
        }
    }

    fn reboot_refusal(&self) -> Option<&'static str> {
        match self.reboot_secs {
            Some(_) => None,
            None => Some("reboot is not supported on container machines"),
        }
    }

    async fn rejoin(&self) -> Result<(), String> {
        let away = self.reboot_secs.ok_or("cannot reboot")?;
        tokio::time::sleep(Duration::from_secs(away)).await;
        record(&self.log, "rejoin".to_string());
        Ok(())
    }
}

#[async_trait]
impl GuestAgent for FakeChannel {
    async fn create_process(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, String> {
        let line = format!("create {}", spec.argv.join(" "));
        let argv = std::iter::once("create".to_string())
            .chain(spec.argv.iter().cloned())
            .collect();
        helper_output(&self.agent_call(line, argv).await?)
    }

    async fn resume_process(&self, pid: u32) -> Result<(), String> {
        *self.resumed.lock().expect("resumed lock") = Some(Instant::now());
        let argv = vec!["resume".to_string(), pid.to_string()];
        self.agent_call(format!("resume {pid}"), argv)
            .await
            .map(|_| ())
    }

    async fn wait_process(&self, pid: u32, timeout: Duration) -> Result<WaitOutcome, String> {
        let ms = timeout.as_millis();
        let argv = vec!["wait".to_string(), pid.to_string(), ms.to_string()];
        helper_output(&self.agent_call(format!("wait {pid} {ms}"), argv).await?)
    }

    async fn kill_process(&self, pid: u32) -> Result<(), String> {
        let argv = vec!["kill".to_string(), pid.to_string()];
        self.agent_call(format!("kill {pid}"), argv)
            .await
            .map(|_| ())
    }

    async fn processes(&self) -> Result<Option<Vec<ProcessEntry>>, String> {
        let Some(tables) = self.tables else {
            return Ok(None);
        };
        let resumed = *self.resumed.lock().expect("resumed lock");
        tables(resumed.map_or(0, |at| at.elapsed().as_secs())).map(Some)
    }

    async fn remove(&self, guest: &str, prune_parent: bool) -> Result<(), String> {
        let prune = if prune_parent { " prune" } else { "" };
        let argv = vec!["remove".to_string(), guest.to_string()];
        self.agent_call(format!("remove {guest}{prune}"), argv)
            .await
            .map(|_| ())
    }

    async fn folders(&self) -> Result<BTreeMap<String, String>, String> {
        Ok(BTreeMap::new())
    }
}

/// How a fake guest answers `sample_created`.
#[derive(Clone, Copy)]
enum Created {
    Ok,
    Fail,
    Hang,
}

struct FakeGuest {
    name: &'static str,
    log: Log,
    stopped: Arc<Notify>,
    created: Created,
    /// Never answers `launch`.
    launch_hangs: bool,
}

#[async_trait]
impl GuestControl for FakeGuest {
    async fn stop(&self) -> Result<(), String> {
        record(&self.log, format!("stop {}", self.name));
        self.stopped.notify_one();
        Ok(())
    }

    async fn sample_created(&self, sample: &SampleProcess) -> Result<(), String> {
        record(
            &self.log,
            format!(
                "created {} pid={} suspended={}",
                self.name, sample.pid, sample.suspended
            ),
        );
        match self.created {
            Created::Ok => Ok(()),
            Created::Fail => Err("boom".to_string()),
            Created::Hang => std::future::pending().await,
        }
    }

    async fn launch(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, String> {
        record(
            &self.log,
            format!("guest-launch {} {}", self.name, spec.argv.join(" ")),
        );
        if self.launch_hangs {
            std::future::pending::<()>().await;
        }
        Ok(LaunchOutcome::new(77, spec.suspended))
    }

    async fn resume(&self, pid: u32) -> Result<(), String> {
        record(&self.log, format!("guest-resume {} {pid}", self.name));
        Ok(())
    }

    async fn release(self: Box<Self>) {
        record(&self.log, format!("release {}", self.name));
    }
}

struct FakeStarter {
    log: Log,
    guests: Vec<(&'static str, Created)>,
    /// Manifest `wrap` of the plugins that have one.
    wraps: Vec<(&'static str, Vec<&'static str>)>,
    /// Plugins that never send READY.
    late: Vec<&'static str>,
    /// Events published as soon as the plugins start: source, kind, data.
    events: Vec<(&'static str, &'static str, serde_json::Value)>,
    /// `(boot, window)` of every start.
    starts: Mutex<Vec<(u32, Duration)>>,
    /// Whether each run of a plugin ends with a report naming its boot.
    reports: bool,
    /// Plugins that never answer `launch`.
    hung_creators: Vec<&'static str>,
    /// Plugins whose READY reports the `create_process` job.
    creators: BTreeSet<String>,
    /// Plugins declaring `[detonation] attach = "required"`.
    attach_required: Vec<&'static str>,
    /// Plugins whose READY reports a failure: name, error.
    failing: Vec<(&'static str, String)>,
}

/// A report with one section called `boot<n>`.
fn boot_report(boot: u32) -> PluginOutput {
    let report = malbox_plugin_core::report::ReportBuilder::new("mon", "1.0.0")
        .section(format!("boot{boot}"), "Boot", |s| s.markdown("seen"))
        .build();
    PluginOutput {
        result_name: "report".into(),
        data: serde_json::to_vec(&report).expect("report encodes"),
        format: malbox_plugin_manager::manager::handle::OutputFormat::Json,
        artifact: None,
        log: false,
    }
}

#[async_trait]
impl GuestStarter for FakeStarter {
    async fn start(
        &self,
        boot: u32,
        window: Duration,
        events: &EventSender,
    ) -> Result<Vec<RunningGuest>, JobRunError> {
        self.starts
            .lock()
            .expect("starts lock")
            .push((boot, window));
        for (source, kind, data) in &self.events {
            events
                .send(Incoming::PluginEvent {
                    source: (*source).to_string(),
                    event: PluginEvent {
                        kind: (*kind).to_string(),
                        data: data.clone(),
                    },
                })
                .expect("session inbox open");
        }
        Ok(self
            .guests
            .iter()
            .map(|(name, created)| {
                record(&self.log, format!("start {name} boot={boot}"));
                let (ready_tx, ready) = oneshot::channel();
                if self.late.contains(name) {
                    // Keep the sender alive: READY never comes.
                    std::mem::forget(ready_tx);
                } else if let Some((_, error)) =
                    self.failing.iter().find(|(plugin, _)| plugin == name)
                {
                    ready_tx
                        .send(Err(error.clone()))
                        .expect("ready receiver alive");
                } else {
                    let mut jobs = PluginJobs::default();
                    if self.creators.contains(*name) {
                        jobs.jobs.insert(PluginJob::CreateProcess);
                    }
                    ready_tx.send(Ok(jobs)).expect("ready receiver alive");
                }
                let stopped = Arc::new(Notify::new());
                let outputs = if self.reports {
                    vec![boot_report(boot)]
                } else {
                    Vec::new()
                };
                let task = tokio::spawn({
                    let stopped = Arc::clone(&stopped);
                    async move {
                        stopped.notified().await;
                        Ok(outputs)
                    }
                });
                let wrap = self
                    .wraps
                    .iter()
                    .filter(|(plugin, _)| plugin == name)
                    .flat_map(|(_, wrap)| wrap.iter().map(ToString::to_string))
                    .collect();
                RunningGuest {
                    name: (*name).to_string(),
                    wrap,
                    attach_required: self.attach_required.contains(name),
                    control: Box::new(FakeGuest {
                        name,
                        log: Arc::clone(&self.log),
                        stopped,
                        created: *created,
                        launch_hangs: self.hung_creators.contains(name),
                    }),
                    ready,
                    failed: None,
                    task,
                }
            })
            .collect())
    }
}

fn plan(argv: &[&str]) -> LaunchPlan {
    LaunchPlan {
        package: "pkg".into(),
        plugins: Vec::new(),
        prepare: Vec::new(),
        spec: {
            let mut spec = LaunchSpec::new(argv.iter().map(ToString::to_string).collect());
            spec.sample = Some("s.bin".into());
            spec
        },
        rules: Vec::new(),
        needs: Vec::new(),
        vars: Vars::default(),
    }
}

/// A process creator plugin of `kind` that provides every capability.
fn creator_plugin(kind: CreatorKind) -> CreatorPlugin {
    CreatorPlugin {
        kind,
        capabilities: crate::capabilities::agent(),
    }
}

/// One session run with its fixtures.
struct Scenario {
    log: Log,
    script: fn(&[String]) -> Reply,
    guests: Vec<(&'static str, Created)>,
    wraps: Vec<(&'static str, Vec<&'static str>)>,
    late: Vec<&'static str>,
    events: Vec<(&'static str, &'static str, serde_json::Value)>,
    creator_plugins: BTreeMap<String, CreatorPlugin>,
    plan: Result<LaunchPlan, String>,
    default_creator: &'static str,
    /// The process creator the plugin list names.
    static_creator: Option<String>,
    /// Guest plugins whose READY reports `create_process`.
    guest_creators: Vec<&'static str>,
    /// Host plugins taking part; their requests come through `remote`.
    participants: Vec<Participant>,
    inbox: Inbox,
    /// How long the guest stays away on a reboot; `None` cannot reboot.
    reboot_secs: Option<u64>,
    /// Whether the guests report once per boot.
    reports: bool,
    /// Guest plugins that never answer `launch`.
    hung_creators: Vec<&'static str>,
    /// Guest plugins declaring `[detonation] attach = "required"`.
    attach_required: Vec<&'static str>,
    /// Guest plugins whose READY reports a failure: name, error.
    failing: Vec<(&'static str, String)>,
    /// Variant store and build preset of the snapshot guest profile.
    variants: Option<(Arc<VariantStore>, String)>,
    timeout_secs: u64,
    /// `None`: an agent that cannot list processes.
    tables: Option<Tables>,
    exit_grace: Option<Duration>,
    cancel: CancellationToken,
}

impl Scenario {
    fn new(plan: Result<LaunchPlan, String>) -> Self {
        Self {
            log: Log::default(),
            script: helper_script,
            guests: vec![("mon", Created::Ok)],
            wraps: Vec::new(),
            late: Vec::new(),
            events: Vec::new(),
            creator_plugins: BTreeMap::new(),
            plan,
            default_creator: detonator::AGENT,
            static_creator: None,
            guest_creators: Vec::new(),
            participants: Vec::new(),
            inbox: Inbox::new(),
            reboot_secs: None,
            reports: false,
            hung_creators: Vec::new(),
            attach_required: Vec::new(),
            failing: Vec::new(),
            variants: None,
            timeout_secs: 60,
            tables: None,
            exit_grace: Some(Duration::from_secs(30)),
            cancel: CancellationToken::new(),
        }
    }

    /// A handle for playing the host plugins of this scenario.
    fn remote(&self) -> Remote {
        Remote {
            tx: self.inbox.tx.clone(),
        }
    }

    async fn run(self) -> Outcome {
        // As on a native transport: the sample's channel is not the
        // agent's, whose calls are logged with an `agent ` tag.
        let agent = Arc::new(FakeChannel {
            log: Arc::clone(&self.log),
            tag: "agent ",
            script: self.script,
            reboot_secs: self.reboot_secs,
            tables: self.tables,
            resumed: Mutex::default(),
        });
        let channel: Arc<dyn GuestChannel> = Arc::new(FakeChannel {
            log: Arc::clone(&self.log),
            tag: "",
            script: self.script,
            reboot_secs: self.reboot_secs,
            tables: None,
            resumed: Mutex::default(),
        });
        let helper_channel: Arc<dyn GuestChannel> = Arc::<FakeChannel>::clone(&agent);
        let stage = DetonationNames {
            template: "default".into(),
            seed: 0,
            stage_dir: "/tmp/stg".into(),
            helper_stem: "hlp".into(),
            spec_name: "sp.tmp".into(),
            sample_root: None,
            sample_name: "s.bin".into(),
        };
        let starter = FakeStarter {
            log: Arc::clone(&self.log),
            guests: self.guests,
            wraps: self.wraps,
            late: self.late,
            events: self.events,
            starts: Mutex::new(Vec::new()),
            reports: self.reports,
            hung_creators: self.hung_creators,
            creators: self
                .guest_creators
                .iter()
                .map(ToString::to_string)
                .collect(),
            attach_required: self.attach_required,
            failing: self.failing,
        };
        let clock = Instant::now();
        let result = run(SessionInputs {
            task_id: 1,
            channel,
            agent,
            helper_channel,
            stage,
            variants: self.variants,
            platform: &MachinePlatform::Linux,
            snapshot: "snap",
            target: "s.bin",
            plan: self.plan,
            static_creator: self.static_creator,
            default_creator: self.default_creator,
            creator_plugins: &self.creator_plugins,
            participants: self.participants.clone(),
            inbox: self.inbox,
            guests: &starter,
            timeout_secs: self.timeout_secs,
            exit_grace: self.exit_grace,
            cancel: &self.cancel,
        })
        .await;
        Outcome {
            elapsed: clock.elapsed(),
            log: self.log.lock().expect("log lock").clone(),
            starts: starter.starts.lock().expect("starts lock").clone(),
            result,
        }
    }
}

struct Outcome {
    elapsed: Duration,
    log: Vec<String>,
    starts: Vec<(u32, Duration)>,
    result: SessionResult,
}

impl Outcome {
    fn timeline(&self) -> Vec<String> {
        self.result
            .timeline
            .entries()
            .into_iter()
            .map(|(kind, detail)| format!("{kind}: {detail}"))
            .collect()
    }

    fn logged(&self, needle: &str) -> bool {
        self.log.iter().any(|line| line.contains(needle))
    }
}

#[tokio::test(start_paused = true)]
async fn agent_launch_is_create_announce_resume() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.guests = vec![("mon", Created::Ok), ("old", Created::Fail)];
    let out = scenario.run().await;

    assert_eq!(
        out.log,
        [
            "start mon boot=1",
            "start old boot=1",
            "create s.bin",
            "created mon pid=42 suspended=true",
            "created old pid=42 suspended=true",
            "resume 42",
            "wait 42 60000",
            "stop mon",
            "stop old",
            "release mon",
            "release old",
        ],
        "nothing is pushed"
    );
    assert_eq!(out.result.launch_error, None);
    assert!(out.result.fatal.is_none());
    assert_eq!(out.result.summary.pid, Some(42));
    assert_eq!(
        out.result.summary.process_creator.as_deref(),
        Some("malbox.agent")
    );
    assert_eq!(
        out.elapsed,
        Duration::from_secs(60),
        "the whole window passed"
    );
    let timeline = out.timeline();
    assert!(
        timeline.contains(&"sample.created: old: boom".to_string()),
        "{timeline:?}"
    );
    assert!(
        timeline.contains(&"resume: pid 42".to_string()),
        "{timeline:?}"
    );
    assert_eq!(timeline.last().map(String::as_str), Some("stop: timeout"));
    let names: Vec<&str> = out.result.guests.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["mon", "old"]);
    assert_eq!(
        out.result.end,
        DetonationEnd {
            reason: StopReason::Timeout,
            observed_secs: 60,
            window_secs: 60,
            sample_running: Some(true),
        }
    );
}

#[tokio::test(start_paused = true)]
async fn silent_guest_does_not_block_the_resume() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.guests = vec![("mon", Created::Hang)];
    let out = scenario.run().await;
    assert!(out.logged("resume 42"), "{:?}", out.log);
    assert_eq!(out.result.launch_error, None);
    assert!(
        out.timeline()
            .contains(&"sample.created: mon did not answer within 10 s".to_string()),
        "{:?}",
        out.timeline()
    );
}

#[tokio::test(start_paused = true)]
async fn required_attach_rejects_exec_before_it_can_start_the_sample() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.default_creator = detonator::EXEC;
    scenario.attach_required = vec!["mon"];
    let out = scenario.run().await;
    assert!(!out.logged("spawn"), "{:?}", out.log);
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("process creator malbox.exec does not guarantee a PID for required attach by mon")
    );
}

#[tokio::test(start_paused = true)]
async fn required_attach_rejects_a_creator_returning_the_no_pid_sentinel() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.attach_required = vec!["mon"];
    scenario.script = |_| stdout(r#"{"pid":0,"suspended":true}"#);
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("mon requires attach, but the process creator reported no PID")
    );
    assert!(!out.logged("created mon"), "{:?}", out.log);
    assert!(!out.logged("resume 0"), "{:?}", out.log);
}

#[tokio::test(start_paused = true)]
async fn required_attach_failure_kills_the_sample_and_fails_the_launch() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.guests = vec![("mon", Created::Ok), ("cape", Created::Fail)];
    scenario.attach_required = vec!["cape"];
    let out = scenario.run().await;

    assert!(out.logged("kill 42"), "{:?}", out.log);
    assert!(!out.logged("resume 42"), "{:?}", out.log);
    let error = out.result.launch_error.as_deref().unwrap_or_default();
    assert!(error.contains("cape did not attach: boom"), "{error}");
    assert!(
        out.timeline()
            .contains(&"kill: pid 42: required attach failed".to_string()),
        "{:?}",
        out.timeline()
    );
}

#[tokio::test(start_paused = true)]
async fn required_plugin_that_failed_to_start_fails_the_launch_before_the_guest_changes() {
    let mut launch = plan(&["s.bin"]);
    launch.prepare = vec![Action::Exec {
        argv: vec!["setup".into()],
        timeout_secs: 5,
    }];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.guests = vec![("mon", Created::Ok), ("cape", Created::Ok)];
    scenario.attach_required = vec!["cape"];
    scenario.failing = vec![("cape", "analyzer did not arm".into())];
    let out = scenario.run().await;

    assert!(!out.logged("exec setup"), "{:?}", out.log);
    assert!(!out.logged("create s.bin"), "{:?}", out.log);
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("cape failed to start: analyzer did not arm")
    );
    assert!(
        out.timeline()
            .contains(&"ready: cape failed to start: analyzer did not arm".to_string()),
        "{:?}",
        out.timeline()
    );
}

#[tokio::test(start_paused = true)]
async fn late_required_plugin_fails_the_launch_instead_of_missing_the_sample() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.attach_required = vec!["mon"];
    scenario.late = vec!["mon"];
    let out = scenario.run().await;

    assert!(!out.logged("create s.bin"), "{:?}", out.log);
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("mon failed to start: not ready within 60 s")
    );
}

#[tokio::test(start_paused = true)]
async fn long_start_failures_are_clipped_for_the_timeline_and_launch_error() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.attach_required = vec!["mon"];
    scenario.failing = vec![("mon", "é".repeat(400))];
    let out = scenario.run().await;

    let error = out.result.launch_error.as_deref().expect("launch error");
    let why = error.strip_prefix("mon failed to start: ").expect("prefix");
    assert_eq!(why, format!("{}…", "é".repeat(MAX_FAILURE_BYTES / 2)));
    assert!(
        out.timeline()
            .contains(&format!("ready: mon failed to start: {why}")),
        "{:?}",
        out.timeline()
    );
}

#[tokio::test(start_paused = true)]
async fn optional_plugin_that_failed_to_start_is_left_out() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.guests = vec![("mon", Created::Ok), ("cape", Created::Ok)];
    scenario.failing = vec![("cape", "analyzer did not arm".into())];
    let out = scenario.run().await;

    assert_eq!(out.result.launch_error, None);
    assert!(out.logged("created mon"), "{:?}", out.log);
    assert!(!out.logged("created cape"), "{:?}", out.log);
}

#[tokio::test(start_paused = true)]
async fn required_attach_timeout_fails_the_launch() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.guests = vec![("mon", Created::Hang)];
    scenario.attach_required = vec!["mon"];
    let out = scenario.run().await;

    assert!(out.logged("kill 42"), "{:?}", out.log);
    assert!(!out.logged("resume 42"), "{:?}", out.log);
    let error = out.result.launch_error.as_deref().unwrap_or_default();
    assert!(error.contains("mon did not attach within 10 s"), "{error}");
}

#[tokio::test(start_paused = true)]
async fn failed_agent_launch_is_a_launch_error_without_a_window() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.script = |argv| {
        if argv[0] == "create" {
            exit(1, "argv is empty\n")
        } else {
            exit(0, "")
        }
    };
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("the guest agent failed to launch the sample: argv is empty")
    );
    assert_eq!(out.elapsed, Duration::ZERO, "no observation window");
    assert!(!out.logged("created"), "{:?}", out.log);
    assert!(!out.logged("resume"), "{:?}", out.log);
    assert!(
        out.logged("stop mon") && out.logged("release mon"),
        "{:?}",
        out.log
    );
}

#[tokio::test(start_paused = true)]
async fn failing_prepare_step_skips_the_launch() {
    let mut launch = plan(&["s.bin"]);
    launch.prepare = vec![
        Action::Note("setting up".into()),
        Action::Exec {
            argv: vec!["setup".into(), "--now".into()],
            timeout_secs: 5,
        },
        Action::SleepSecs(2),
    ];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.script = |argv| {
        if argv[0] == "setup" {
            exit(3, "")
        } else {
            helper_script(argv)
        }
    };
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("prepare step 1 failed: exit code 3")
    );
    assert!(out.logged("exec setup --now"), "{:?}", out.log);
    assert!(!out.logged("create"), "{:?}", out.log);
    assert!(out.timeline().contains(&"note: setting up".to_string()));
    // The guests observe for the window plus what the prepare steps may take.
    assert_eq!(out.starts, [(1, Duration::from_secs(67))]);
}

#[tokio::test(start_paused = true)]
async fn prepare_steps_run_before_the_launch() {
    let mut launch = plan(&["s.bin"]);
    launch.prepare = vec![
        Action::Exec {
            argv: vec!["setup".into()],
            timeout_secs: 5,
        },
        Action::SleepSecs(2),
    ];
    let out = Scenario::new(Ok(launch)).run().await;
    assert_eq!(out.result.launch_error, None);
    let setup = out.log.iter().position(|l| l == "exec setup");
    let launch = out.log.iter().position(|l| l.starts_with("create "));
    assert!(setup.is_some() && setup < launch, "{:?}", out.log);
    assert_eq!(
        out.elapsed,
        Duration::from_secs(62),
        "sleep, then the window"
    );
}

#[tokio::test(start_paused = true)]
async fn exec_creator_backgrounds_the_wrapped_sample() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin", "--x"])));
    scenario.default_creator = detonator::EXEC;
    scenario.script = |_| {
        Reply::Out(ExecOut {
            pid: Some(9),
            ..ExecOut::default()
        })
    };
    let out = scenario.run().await;
    assert_eq!(
        out.log,
        [
            "start mon boot=1",
            "spawn sh -c chmod +x \"$0\" && exec \"$0\" \"$@\" ./s.bin --x",
            "created mon pid=9 suspended=false",
            "stop mon",
            "release mon",
        ]
    );
    assert_eq!(
        out.result.summary.process_creator.as_deref(),
        Some("malbox.exec")
    );
    assert_eq!(out.result.launch_error, None);
}

#[tokio::test(start_paused = true)]
async fn static_creator_wins_and_an_unknown_one_is_an_error() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.static_creator = Some(detonator::AGENT.into());
    scenario.default_creator = detonator::EXEC;
    let out = scenario.run().await;
    assert_eq!(
        out.result.summary.process_creator.as_deref(),
        Some("malbox.agent")
    );
    assert!(out.logged("create s.bin"), "{:?}", out.log);

    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.static_creator = Some("ghost".into());
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("process creator 'ghost' is not a registered process creator plugin")
    );
}

#[tokio::test(start_paused = true)]
async fn unresolved_plan_is_a_launch_error() {
    let out = Scenario::new(Err("unknown package msi for linux".into()))
        .run()
        .await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("unknown package msi for linux")
    );
    assert_eq!(out.log, ["start mon boot=1", "stop mon", "release mon"]);
    let timeline = out.timeline();
    let tail: Vec<&str> = timeline
        .iter()
        .rev()
        .take(2)
        .rev()
        .map(String::as_str)
        .collect();
    assert_eq!(
        tail,
        [
            "launch: unknown package msi for linux",
            "stop: launch failed"
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn canceled_job_is_not_launched() {
    let scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.cancel.cancel();
    let out = scenario.run().await;
    assert_eq!(out.result.launch_error, None);
    assert!(!out.logged("launch"), "{:?}", out.log);
    assert!(out.logged("stop mon"), "{:?}", out.log);
}

#[tokio::test(start_paused = true)]
async fn late_guest_is_noted_and_the_launch_goes_ahead() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.guests = vec![("mon", Created::Ok), ("slow", Created::Ok)];
    scenario.late = vec!["slow"];
    let out = scenario.run().await;
    assert_eq!(out.result.launch_error, None);
    let timeline = out.timeline();
    assert!(timeline.contains(&"ready: mon".to_string()), "{timeline:?}");
    assert!(
        timeline.contains(&"ready: slow not ready".to_string()),
        "{timeline:?}"
    );
    assert_eq!(
        out.elapsed,
        GUEST_READY_TIMEOUT + Duration::from_secs(60),
        "ready wait, then the window"
    );
}

#[tokio::test(start_paused = true)]
async fn plugin_events_and_root_exit_reach_the_timeline() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.events = vec![("mon", "window.opened", serde_json::Value::Null)];
    scenario.script = |argv| {
        if argv.iter().any(|a| a == "wait") {
            stdout("{\"exited\":true,\"exit_code\":0}\n")
        } else {
            helper_script(argv)
        }
    };
    let out = scenario.run().await;
    let timeline = out.timeline();
    assert!(
        timeline.contains(&"event: window.opened from mon".to_string()),
        "{timeline:?}"
    );
    assert!(
        timeline.contains(&"exit: root process exited (pid 42, exit code 0)".to_string()),
        "{timeline:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn channel_failure_during_launch_is_a_launch_error() {
    let mut scenario = Scenario::new(Ok(plan(&["python3", "s.bin"])));
    scenario.default_creator = detonator::EXEC;
    scenario.script = |_| Reply::Fail("connection reset".into());
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("failed to launch sample: connection reset")
    );
}

// ----- process creator plugins and wrap ----------------------------------------

#[tokio::test(start_paused = true)]
async fn plugin_helper_is_staged_under_guest_profile_names_and_removed() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.static_creator = Some("injector".into());
    scenario.creator_plugins.insert(
        "injector".into(),
        creator_plugin(CreatorKind::Helper(BTreeMap::from([(
            "linux-x64".to_string(),
            PathBuf::from("/plugins/injector/h"),
        )]))),
    );
    let out = scenario.run().await;
    assert_eq!(out.result.launch_error, None);
    assert_eq!(
        out.result.summary.process_creator.as_deref(),
        Some("injector")
    );
    let staging: Vec<&str> = out
        .log
        .iter()
        .map(String::as_str)
        .filter(|line| !line.starts_with("start ") && !line.starts_with("created"))
        .take(6)
        .collect();
    assert_eq!(
        staging,
        [
            "agent push /tmp/stg/hlp +x",
            "agent push_bytes /tmp/stg/sp.tmp",
            "agent exec /tmp/stg/hlp launch --spec /tmp/stg/sp.tmp",
            "remove /tmp/stg/sp.tmp",
            "remove /tmp/stg/hlp prune",
            "resume 42",
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn silent_agent_create_is_a_launch_error_after_the_timeout() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.script = |argv| {
        if argv[0] == "create" {
            Reply::Hang
        } else {
            helper_script(argv)
        }
    };
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some(
            "the guest agent failed to launch the sample: the guest agent did not answer within 60 s"
        )
    );
    assert_eq!(out.elapsed, host::HOST_LAUNCH_TIMEOUT);
    assert!(!out.logged("resume"), "{:?}", out.log);
    assert!(out.logged("stop mon"), "{:?}", out.log);
}

#[tokio::test(start_paused = true)]
async fn canceled_job_stops_waiting_for_a_silent_agent() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.script = |argv| {
        if argv[0] == "create" {
            Reply::Hang
        } else {
            helper_script(argv)
        }
    };
    let cancel = scenario.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        cancel.cancel();
    });
    let out = scenario.run().await;
    // A canceled job is not a failed launch.
    assert_eq!(out.result.launch_error, None);
    assert_eq!(
        out.elapsed,
        Duration::from_secs(5),
        "the cancel ended the wait"
    );
    assert!(!out.logged("resume"), "{:?}", out.log);
}

#[tokio::test(start_paused = true)]
async fn failed_helper_launch_still_removes_the_staged_files() {
    type Script = fn(&[String]) -> Reply;
    let scripts: [(Script, &str); 3] = [
        (
            |argv| {
                if argv.get(1).is_some_and(|a| a == "launch") {
                    Reply::Fail("connection reset".into())
                } else {
                    helper_script(argv)
                }
            },
            "launch helper failed: connection reset",
        ),
        (
            |argv| {
                if argv.get(1).is_some_and(|a| a == "launch") {
                    exit(2, "no such process\n")
                } else {
                    helper_script(argv)
                }
            },
            "launch helper failed: no such process",
        ),
        (
            |argv| {
                if argv.get(1).is_some_and(|a| a == "launch") {
                    stdout("not json\n")
                } else {
                    helper_script(argv)
                }
            },
            "launch helper failed: unreadable helper result",
        ),
    ];
    for (script, error) in scripts {
        let launch = plan(&["s.bin"]);
        let mut scenario = Scenario::new(Ok(launch));
        scenario.static_creator = Some("injector".into());
        scenario.script = script;
        scenario.creator_plugins.insert(
            "injector".into(),
            creator_plugin(CreatorKind::Helper(BTreeMap::from([(
                "linux-x64".to_string(),
                PathBuf::from("/plugins/injector/h"),
            )]))),
        );
        let out = scenario.run().await;
        let launch_error = out.result.launch_error.as_deref().unwrap_or_default();
        assert!(launch_error.starts_with(error), "{launch_error}");
        assert!(out.logged("remove /tmp/stg/sp.tmp"), "{:?}", out.log);
        assert!(out.logged("remove /tmp/stg/hlp prune"), "{:?}", out.log);
        assert!(!out.logged("resume"), "{:?}", out.log);
        assert!(!out.logged("created"), "{:?}", out.log);
    }
}

#[tokio::test(start_paused = true)]
async fn build_preset_profiles_stage_a_helper_variant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(VariantStore::new(dir.path()));
    let launch = plan(&["s.bin"]);
    // The manifest helper covers Windows only: a Linux launch must come
    // from the store.
    let scenario = || {
        let mut s = Scenario::new(Ok(launch.clone()));
        s.static_creator = Some("injector".into());
        s.creator_plugins.insert(
            "injector".into(),
            creator_plugin(CreatorKind::Helper(BTreeMap::from([(
                "windows-x64".to_string(),
                PathBuf::from("/plugins/injector/h.exe"),
            )]))),
        );
        s.variants = Some((Arc::clone(&store), "hardened".to_string()));
        s
    };
    let out = scenario().run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("no helper variants of 'injector' for linux-x64 built with build preset 'hardened'")
    );

    let built = dir.path().join("built");
    std::fs::write(&built, b"helper").expect("write");
    let meta = malbox_guest::build::VariantMeta {
        plugin: "injector".into(),
        plugin_version: "1.0.0".into(),
        kind: VariantKind::Helper,
        platform: "linux-x64".into(),
        build_preset: "hardened".into(),
        build_preset_sha256: String::new(),
        source: String::new(),
        source_commit: None,
        toolchain: String::new(),
        target: String::new(),
        seed: String::new(),
        marker: None,
        hooks: Vec::new(),
        sha256: String::new(),
        api: "3.0".into(),
        built_at: String::new(),
        file: "h".into(),
    };
    store.add(meta, &built).expect("add variant");
    let out = scenario().run().await;
    assert_eq!(out.result.launch_error, None);
    assert_eq!(
        out.result.summary.process_creator.as_deref(),
        Some("injector")
    );
}

#[tokio::test(start_paused = true)]
async fn plugin_helper_must_cover_the_guest_platform() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.static_creator = Some("injector".into());
    scenario.creator_plugins.insert(
        "injector".into(),
        creator_plugin(CreatorKind::Helper(BTreeMap::from([(
            "windows-x64".to_string(),
            PathBuf::from("/plugins/injector/h.exe"),
        )]))),
    );
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("process creator 'injector' has no helper for linux-x64")
    );
}

#[tokio::test(start_paused = true)]
async fn a_creator_lacking_a_needed_capability_is_refused_before_launching() {
    let exit_rule = crate::package::CapabilityNeed {
        capability: malbox_plugin_core::manifest::DetonatorCapability::Exit,
        because: crate::package::NeedReason::Rule {
            index: 0,
            event: bus::PROCESS_EXIT,
        },
    };
    let mut launch = plan(&["s.bin"]);
    launch.needs = vec![exit_rule];
    launch.prepare = vec![Action::Exec {
        argv: vec!["reg.exe".into(), "add".into()],
        timeout_secs: 5,
    }];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.guests = vec![("spawner", Created::Ok)];
    scenario.guest_creators = vec!["spawner"];
    scenario.creator_plugins.insert(
        "spawner".into(),
        CreatorPlugin {
            kind: CreatorKind::Guest,
            capabilities: crate::capabilities::Capabilities::from([
                malbox_plugin_core::manifest::DetonatorCapability::Pid,
            ]),
        },
    );
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some(
            "process creator spawner does not provide exit, which detonation package pkg needs (rule 0 reacts to process.exit)"
        )
    );
    assert!(
        !out.logged("guest-launch"),
        "nothing was launched: {:?}",
        out.log
    );
    assert!(
        !out.logged("reg.exe"),
        "the prepare steps did not run: {:?}",
        out.log
    );
}

#[tokio::test(start_paused = true)]
async fn guest_creator_creates_announces_and_resumes_over_rpc() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.guest_creators = vec!["spawner"];
    scenario.guests = vec![("mon", Created::Ok), ("spawner", Created::Ok)];
    scenario
        .creator_plugins
        .insert("spawner".into(), creator_plugin(CreatorKind::Guest));
    let out = scenario.run().await;
    assert_eq!(
        out.log,
        [
            "start mon boot=1",
            "start spawner boot=1",
            "guest-launch spawner s.bin",
            "created mon pid=77 suspended=true",
            "created spawner pid=77 suspended=true",
            "guest-resume spawner 77",
            "stop mon",
            "stop spawner",
            "release mon",
            "release spawner",
        ],
        "no helper is pushed and no exit watcher runs"
    );
    assert_eq!(out.result.launch_error, None);
    assert_eq!(out.result.summary.pid, Some(77));
}

#[tokio::test(start_paused = true)]
async fn guest_creator_must_run_in_the_snapshot() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.static_creator = Some("spawner".into());
    scenario
        .creator_plugins
        .insert("spawner".into(), creator_plugin(CreatorKind::Guest));
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("process creator 'spawner' is not running in snapshot snap")
    );
}

#[tokio::test(start_paused = true)]
async fn wraps_prefix_the_argv_in_plugin_order() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin", "--x"])));
    scenario.guests = vec![
        ("trace", Created::Ok),
        ("mon", Created::Ok),
        ("api", Created::Ok),
    ];
    scenario.wraps = vec![
        ("api", vec!["apimon", "--"]),
        ("trace", vec!["strace", "-f"]),
    ];
    scenario.default_creator = detonator::EXEC;
    scenario.script = |_| exit(0, "");
    let out = scenario.run().await;
    assert_eq!(out.result.launch_error, None);
    let exec: Vec<&String> = out
        .log
        .iter()
        .filter(|l| l.starts_with("exec ") || l.starts_with("spawn "))
        .collect();
    assert_eq!(
        exec,
        [
            "exec chmod +x ./s.bin",
            "spawn strace -f apimon -- s.bin --x",
        ],
        "the sample is made executable; the wrapped argv is not put through a shell"
    );
    assert_eq!(
        out.result.summary.argv,
        ["strace", "-f", "apimon", "--", "s.bin", "--x"]
    );
}

// ----- events and rules -------------------------------------------------------

fn rule(event: &str, actions: Vec<Action>) -> Rule {
    Rule {
        event: event.into(),
        source: None,
        where_: BTreeMap::new(),
        once: true,
        actions,
    }
}

/// A helper whose `wait` reports the root process gone with exit code 0.
fn exiting_script(argv: &[String]) -> Reply {
    if argv.iter().any(|a| a == "wait") {
        stdout("{\"exited\":true,\"exit_code\":0}\n")
    } else {
        helper_script(argv)
    }
}

#[tokio::test(start_paused = true)]
async fn stop_rule_on_process_exit_ends_the_window_early() {
    let mut launch = plan(&["s.bin"]);
    launch.rules = vec![Rule {
        source: Some("malbox".into()),
        ..rule(
            "process.exit",
            vec![Action::Note("done".into()), Action::Stop],
        )
    }];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.script = exiting_script;
    let out = scenario.run().await;
    assert_eq!(out.result.launch_error, None);
    assert_eq!(out.elapsed, Duration::ZERO, "the rule cut the window short");
    let timeline = out.timeline();
    let tail: Vec<&str> = timeline
        .iter()
        .rev()
        .take(4)
        .rev()
        .map(String::as_str)
        .collect();
    assert_eq!(
        tail,
        [
            "exit: root process exited (pid 42, exit code 0)",
            "rule: matched process.exit from malbox",
            "note: done",
            "stop: rule",
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn rule_actions_render_event_fields_and_survive_failures() {
    let mut launch = plan(&["s.bin"]);
    launch.vars.set("sample", "s.bin");
    launch.rules = vec![rule(
        "process.exit",
        vec![
            Action::Exec {
                argv: vec!["collect".into(), "{event.pid}".into(), "{sample}".into()],
                timeout_secs: 5,
            },
            Action::Exec {
                argv: vec!["{event.missing}".into()],
                timeout_secs: 5,
            },
            Action::Reboot,
            Action::SleepSecs(3),
            Action::Note("after".into()),
        ],
    )];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.script = |argv| {
        if argv[0] == "collect" {
            exit(2, "nope")
        } else {
            exiting_script(argv)
        }
    };
    let out = scenario.run().await;
    assert!(out.logged("exec collect 42 s.bin"), "{:?}", out.log);
    assert_eq!(
        out.result.end.sample_running, None,
        "the root exited, its children are unknown"
    );
    let timeline = out.timeline();
    for expected in [
        "rule: collect 42 s.bin: exit code 2: nope",
        "rule: unknown variable {event.missing}",
        "rule: reboot is not supported on container machines",
        "note: after",
        "stop: timeout",
    ] {
        assert!(
            timeline.contains(&expected.to_string()),
            "{expected}: {timeline:?}"
        );
    }
    assert_eq!(
        out.elapsed,
        Duration::from_secs(60),
        "a failing action stops nothing"
    );
}

#[tokio::test(start_paused = true)]
async fn plugin_events_trigger_rules_by_source_and_field() {
    let mut launch = plan(&["s.bin"]);
    launch.rules = vec![Rule {
        source: Some("gui".into()),
        where_: BTreeMap::from([("title".to_string(), "*setup*".to_string())]),
        once: false,
        ..rule("window.opened", vec![Action::Note("clicked".into())])
    }];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.events = vec![
        ("gui", "window.opened", json!({"title": "Acme Setup"})),
        ("other", "window.opened", json!({"title": "Acme Setup"})),
        ("gui", "window.opened", json!({"title": "Notepad"})),
        ("gui", "window.opened", json!({"title": "SETUP 2"})),
    ];
    let out = scenario.run().await;
    let notes = out
        .timeline()
        .iter()
        .filter(|line| *line == "note: clicked")
        .count();
    assert_eq!(notes, 2, "{:?}", out.timeline());
}

#[tokio::test(start_paused = true)]
async fn sample_created_is_an_event_rules_can_use() {
    let mut launch = plan(&["s.bin"]);
    launch.rules = vec![rule(
        "sample.created",
        vec![Action::Exec {
            argv: vec![
                "attach".into(),
                "{event.pid}".into(),
                "{event.image}".into(),
            ],
            timeout_secs: 5,
        }],
    )];
    let out = Scenario::new(Ok(launch)).run().await;
    assert!(out.logged("exec attach 42 s.bin"), "{:?}", out.log);
}

// ----- host plugins ------------------------------------------------------------

/// Plays host plugins: sends their requests into the session's inbox.
#[derive(Clone)]
struct Remote {
    tx: EventSender,
}

impl Remote {
    /// Send one request of participant `who` and wait for its answer.
    async fn call(&self, who: usize, request: SessionRequest) -> SessionResponse {
        let (reply, answer) = oneshot::channel();
        self.tx
            .send(Incoming::Request {
                participant: who,
                request,
                reply,
            })
            .expect("session inbox open");
        answer
            .await
            .unwrap_or_else(|_| refusal("stopped", "the session dropped the request"))
    }

    /// Wait for the next event of any kind, for up to ten minutes.
    async fn next_event(&self, who: usize) -> Option<SessionEvent> {
        self.wait(who, &[]).await
    }

    async fn wait(&self, who: usize, kinds: &[&str]) -> Option<SessionEvent> {
        let request = SessionRequest::Wait {
            kinds: kinds.iter().map(ToString::to_string).collect(),
            timeout_ms: 600_000,
        };
        match self.call(who, request).await {
            SessionResponse::Event { event } => event,
            other => panic!("unexpected answer to wait: {other:?}"),
        }
    }

    /// The plugin's task ended.
    fn done(&self, who: usize) {
        let _ = self.tx.send(Incoming::ParticipantDone(who));
    }
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "mirrors the two job flags of `Participant`"
)]
fn seat(name: &str, runs_detonation: bool, creates_process: bool) -> Participant {
    Participant {
        name: name.into(),
        runs_detonation,
        creates_process,
    }
}

/// Plays seat `who` acknowledging the next `count` `sample.created` events,
/// as a plugin's event handler does while its detonation run blocks.
fn acknowledge(remote: &Remote, who: usize, count: usize) -> JoinHandle<Vec<SessionEvent>> {
    let remote = remote.clone();
    tokio::spawn(async move {
        let mut seen = Vec::new();
        for _ in 0..count {
            let created = remote.wait(who, &["sample.created"]).await.expect("event");
            remote
                .call(who, SessionRequest::Ack { seq: created.seq })
                .await;
            seen.push(created);
        }
        seen
    })
}

fn code(response: &SessionResponse) -> &str {
    match response {
        SessionResponse::Err { code, .. } => code,
        _ => "ok",
    }
}

#[tokio::test(start_paused = true)]
async fn observer_is_gated_acknowledges_the_sample_and_sees_the_stop() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.participants = vec![seat("net", false, false)];
    let remote = scenario.remote();
    // Sent before `Ready`: the event only comes once the gate opens.
    let watcher = tokio::spawn({
        let remote = remote.clone();
        async move {
            let created = remote.wait(0, &["sample.created"]).await.expect("event");
            let ack = remote
                .call(0, SessionRequest::Ack { seq: created.seq })
                .await;
            let stop = remote
                .wait(0, &["never.published"])
                .await
                .expect("stop event");
            let late = remote
                .call(
                    0,
                    SessionRequest::Note {
                        text: "late".into(),
                    },
                )
                .await;
            remote.done(0);
            (created, ack, stop, late)
        }
    });
    let ready = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let early = remote.call(0, SessionRequest::Remaining).await;
        (early, remote.call(0, SessionRequest::Ready).await)
    });
    let out = scenario.run().await;

    let (early, readied) = ready.await.expect("ready task");
    assert_eq!(early, SessionResponse::Remaining { millis: 60_000 });
    assert_eq!(readied, SessionResponse::Ok);
    let (created, ack, stop, late) = watcher.await.expect("watcher task");
    assert_eq!(created.kind, "sample.created");
    assert_eq!(created.source, "malbox");
    assert_eq!(created.data["pid"], 42);
    assert_eq!(ack, SessionResponse::Ok);
    assert_eq!(stop.kind, "stop", "stop reaches a wait for other kinds");
    assert_eq!(stop.data["reason"], "timeout");
    assert_eq!(code(&late), "stopped");

    assert_eq!(
        out.elapsed,
        Duration::from_secs(65),
        "5 s until the seat was ready, then the window; the ack was not waited out"
    );
    assert!(out.timeline().contains(&"ready: net".to_string()));
    assert_eq!(out.result.launch_error, None);
}

#[tokio::test(start_paused = true)]
async fn silent_observer_delays_but_never_blocks() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.participants = vec![seat("net", false, false)];
    let out = scenario.run().await;
    assert_eq!(out.result.launch_error, None);
    let timeline = out.timeline();
    assert!(
        timeline.contains(&"ready: net not ready".to_string()),
        "{timeline:?}"
    );
    assert!(
        timeline.contains(&"sample.created: net did not acknowledge in time".to_string()),
        "{timeline:?}"
    );
    assert_eq!(
        out.elapsed,
        GUEST_READY_TIMEOUT
            + SAMPLE_CREATED_TIMEOUT
            + Duration::from_secs(60)
            + host::PARTICIPANT_GRACE,
        "ready wait, ack wait, window, then the grace for the plugin to return"
    );
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one request table, checked answer by answer"
)]
async fn requests_outside_the_seat_jobs_are_forbidden() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.default_creator = detonator::EXEC;
    scenario.participants = vec![
        seat("drv", true, false),
        seat("obs", false, false),
        seat("lnc", false, true),
    ];
    let remote = scenario.remote();
    let actor = tokio::spawn(async move {
        let launch = SessionRequest::Launch { spec: None };
        let launched = SessionRequest::Launched {
            request: 1,
            pid: 2,
            suspended: false,
        };
        let exec = SessionRequest::Exec {
            argv: vec!["id".into()],
            timeout_ms: 1000,
        };
        let input = SessionRequest::Input {
            action: json!({"click": [1, 2]}),
        };
        let answers = vec![
            ("observer launch", remote.call(1, launch).await),
            ("observer stop", remote.call(1, SessionRequest::Stop).await),
            ("observer launched", remote.call(1, launched.clone()).await),
            ("observer input", remote.call(1, input.clone()).await),
            ("observer plan", remote.call(1, SessionRequest::Plan).await),
            ("creator exec", remote.call(2, exec).await),
            ("creator launched", remote.call(2, launched.clone()).await),
            ("runner launched", remote.call(0, launched).await),
            (
                "observer ready",
                remote.call(1, SessionRequest::Ready).await,
            ),
            ("creator ready", remote.call(2, SessionRequest::Ready).await),
            ("runner input", remote.call(0, input).await),
            (
                "runner screenshot",
                remote.call(0, SessionRequest::Screenshot).await,
            ),
            (
                "runner reboot",
                remote.call(0, SessionRequest::Reboot).await,
            ),
            ("runner stop", remote.call(0, SessionRequest::Stop).await),
        ];
        for who in 0..3 {
            remote.done(who);
        }
        answers
    });
    let out = scenario.run().await;
    let responses = actor.await.expect("actor");
    let message = |what: &str| {
        responses
            .iter()
            .find(|(label, _)| *label == what)
            .map(|(_, response)| response.clone())
    };
    assert_eq!(
        message("observer launch"),
        Some(refusal(
            "forbidden",
            "only the plugin that runs the detonation may send this request"
        ))
    );
    assert_eq!(
        message("observer launched"),
        Some(refusal(
            "forbidden",
            "only the plugin that creates the sample process may answer launch requests"
        ))
    );
    let answers: Vec<(&str, String)> = responses
        .iter()
        .map(|(what, response)| (*what, code(response).to_string()))
        .collect();
    let expected = [
        ("observer launch", "forbidden"),
        ("observer stop", "forbidden"),
        ("observer launched", "forbidden"),
        ("observer input", "forbidden"),
        ("observer plan", "forbidden"),
        ("creator exec", "forbidden"),
        ("creator launched", "ok"),
        ("runner launched", "forbidden"),
        ("observer ready", "ok"),
        ("creator ready", "ok"),
        ("runner input", "unsupported"),
        ("runner screenshot", "unsupported"),
        ("runner reboot", "unsupported"),
        ("runner stop", "ok"),
    ];
    let expected: Vec<(&str, String)> = expected
        .iter()
        .map(|(what, code)| (*what, (*code).to_string()))
        .collect();
    assert_eq!(answers, expected);
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("run_detonation ended without launching the sample")
    );
    assert!(out.timeline().contains(&"stop: run_detonation".to_string()));
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one scripted runner conversation, checked answer by answer"
)]
async fn runner_issues_the_operations_of_the_detonation() {
    let mut launch = plan(&["s.bin"]);
    launch.prepare = vec![Action::Exec {
        argv: vec!["setup".into()],
        timeout_secs: 5,
    }];
    // A rule that would stop at once if rules ran under a runner.
    launch.rules = vec![rule("sample.created", vec![Action::Stop])];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.participants = vec![seat("clicker", true, false)];
    scenario.script = |argv| {
        if argv[0] == "whoami" {
            stdout("sandbox\n")
        } else {
            helper_script(argv)
        }
    };
    let remote = scenario.remote();
    let acks = acknowledge(&remote, 0, 1);
    let runner = tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        let plan = remote.call(0, SessionRequest::Plan).await;
        let exec = remote
            .call(
                0,
                SessionRequest::Exec {
                    argv: vec!["whoami".into()],
                    timeout_ms: 1000,
                },
            )
            .await;
        let push = remote
            .call(
                0,
                SessionRequest::PushFile {
                    host_path: "/host/tool".into(),
                    guest_name: "sub/tool.exe".into(),
                },
            )
            .await;
        let process = remote.call(0, SessionRequest::Launch { spec: None }).await;
        tokio::time::sleep(Duration::from_secs(20)).await;
        let remaining = remote.call(0, SessionRequest::Remaining).await;
        let kill = remote.call(0, SessionRequest::Kill { pid: 42 }).await;
        let emit = remote
            .call(
                0,
                SessionRequest::Emit {
                    kind: "ui.clicked".into(),
                    data: json!({"button": "Next"}),
                },
            )
            .await;
        let own = remote.next_event(0).await.expect("own event");
        let stop = remote.call(0, SessionRequest::Stop).await;
        remote.done(0);
        (plan, exec, push, process, remaining, kill, emit, own, stop)
    });
    let out = scenario.run().await;
    let (plan, exec, push, process, remaining, kill, emit, own, stop) =
        runner.await.expect("runner task");
    let first = acks.await.expect("ack task").remove(0);

    assert!(
        matches!(&plan, SessionResponse::Plan { package, spec } if package == "pkg" && spec.argv == ["s.bin"]),
        "{plan:?}"
    );
    assert_eq!(
        exec,
        SessionResponse::Exec {
            exit_code: Some(0),
            stdout: "sandbox\n".into(),
            stderr: String::new(),
            truncated: false,
        }
    );
    assert_eq!(push, SessionResponse::Ok);
    assert_eq!(
        process,
        SessionResponse::Process {
            pid: 42,
            image: "s.bin".into(),
            suspended: false,
        }
    );
    assert_eq!(first.kind, "sample.created");
    assert_eq!(remaining, SessionResponse::Remaining { millis: 40_000 });
    assert_eq!(
        (kill, emit, stop),
        (
            SessionResponse::Ok,
            SessionResponse::Ok,
            SessionResponse::Ok
        )
    );
    assert_eq!(
        (own.kind.as_str(), own.source.as_str()),
        ("ui.clicked", "clicker")
    );

    let steps: Vec<&str> = out
        .log
        .iter()
        .map(String::as_str)
        .filter(|line| !line.starts_with("wait "))
        .collect();
    assert_eq!(
        steps,
        [
            "start mon boot=1",
            "exec whoami",
            "push sub_tool.exe",
            "exec setup",
            "create s.bin",
            "created mon pid=42 suspended=true",
            "resume 42",
            "kill 42",
            "stop mon",
            "release mon",
        ]
    );
    assert_eq!(out.result.launch_error, None);
    assert_eq!(
        out.elapsed,
        Duration::from_secs(20),
        "the runner ended the window"
    );
    assert!(
        out.timeline().contains(&"stop: run_detonation".to_string()),
        "{:?}",
        out.timeline()
    );
}

#[tokio::test(start_paused = true)]
async fn runner_that_returns_without_launching_is_a_launch_error() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.participants = vec![seat("clicker", true, false)];
    scenario.remote().done(0);
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("run_detonation ended without launching the sample")
    );
    assert!(
        out.timeline()
            .contains(&"stop: run_detonation ended".to_string())
    );
    assert_eq!(out.elapsed, Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn runner_must_acknowledge_and_may_launch() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.participants = vec![seat("clicker", true, false)];
    let remote = scenario.remote();
    let start = Instant::now();
    // Sent at once, held back until the seat is ready.
    let runner = tokio::spawn({
        let remote = remote.clone();
        async move {
            let process = remote.call(0, SessionRequest::Launch { spec: None }).await;
            let launched_at = start.elapsed();
            let stop = remote.call(0, SessionRequest::Stop).await;
            remote.done(0);
            (process, launched_at, stop)
        }
    });
    let observer = tokio::spawn({
        let remote = remote.clone();
        async move {
            let created = remote.wait(0, &["sample.created"]).await.expect("event");
            tokio::time::sleep(Duration::from_secs(3)).await;
            remote
                .call(0, SessionRequest::Ack { seq: created.seq })
                .await
        }
    });
    let ready = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        remote.call(0, SessionRequest::Ready).await
    });
    let out = scenario.run().await;

    assert_eq!(ready.await.expect("ready task"), SessionResponse::Ok);
    assert_eq!(observer.await.expect("observer task"), SessionResponse::Ok);
    let (process, launched_at, stop) = runner.await.expect("runner task");
    assert_eq!(
        process,
        SessionResponse::Process {
            pid: 42,
            image: "s.bin".into(),
            suspended: false,
        }
    );
    assert_eq!(stop, SessionResponse::Ok);
    assert_eq!(
        launched_at,
        Duration::from_secs(8),
        "5 s until the seat was ready, then 3 s until it acknowledged the sample"
    );
    let timeline = out.timeline();
    assert!(
        timeline.contains(&"ready: clicker".to_string()),
        "{timeline:?}"
    );
    assert!(
        !timeline
            .iter()
            .any(|line| line.contains("did not acknowledge")),
        "{timeline:?}"
    );
    assert_eq!(out.result.launch_error, None);
}

fn host_creator_scenario() -> Scenario {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.static_creator = Some("spawn-host".into());
    scenario.participants = vec![seat("spawn-host", false, true)];
    scenario
        .creator_plugins
        .insert("spawn-host".into(), creator_plugin(CreatorKind::Host));
    scenario
}

#[tokio::test(start_paused = true)]
async fn host_creator_creates_and_resumes_on_request() {
    let scenario = host_creator_scenario();
    let remote = scenario.remote();
    let host = tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        let request = remote.wait(0, &["launch.request"]).await.expect("request");
        let launched = SessionRequest::Launched {
            request: request.seq,
            pid: 500,
            suspended: true,
        };
        remote.call(0, launched).await;
        // Every seat acknowledges the sample, the creator too.
        let created = remote.wait(0, &["sample.created"]).await.expect("created");
        remote
            .call(0, SessionRequest::Ack { seq: created.seq })
            .await;
        let resume = remote.wait(0, &["resume.request"]).await.expect("resume");
        remote
            .call(0, SessionRequest::Ack { seq: resume.seq })
            .await;
        while remote.next_event(0).await.is_some_and(|e| e.kind != "stop") {}
        remote.done(0);
        (request, resume)
    });
    let out = scenario.run().await;
    let (request, resume) = host.await.expect("host creator task");
    assert_eq!(request.data["spec"]["argv"], json!(["s.bin"]));
    assert_eq!(request.data["spec"]["suspended"], true);
    assert_eq!(resume.data["pid"], 500);

    assert_eq!(out.result.launch_error, None);
    assert_eq!(out.result.summary.pid, Some(500));
    assert_eq!(
        out.result.summary.process_creator.as_deref(),
        Some("spawn-host")
    );
    assert!(
        out.logged("created mon pid=500 suspended=true"),
        "{:?}",
        out.log
    );
    assert!(out.timeline().contains(&"resume: pid 500".to_string()));
    assert_eq!(out.elapsed, Duration::from_secs(60));
}

#[tokio::test(start_paused = true)]
async fn host_creator_failure_and_silence_are_detonation_errors() {
    let scenario = host_creator_scenario();
    let remote = scenario.remote();
    tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        let request = remote.wait(0, &["launch.request"]).await.expect("request");
        let failed = SessionRequest::LaunchFailed {
            request: request.seq,
            message: "no desktop session".into(),
        };
        remote.call(0, failed).await;
        remote.done(0);
    });
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("no desktop session")
    );

    let scenario = host_creator_scenario();
    let remote = scenario.remote();
    tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
    });
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("process creator 'spawn-host' did not answer")
    );

    // Created suspended, then gone before resuming: not waited out.
    let scenario = host_creator_scenario();
    let remote = scenario.remote();
    tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        let request = remote.wait(0, &["launch.request"]).await.expect("request");
        let launched = SessionRequest::Launched {
            request: request.seq,
            pid: 500,
            suspended: true,
        };
        remote.call(0, launched).await;
        remote.done(0);
    });
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some(
            "failed to resume the sample: process creator 'spawn-host' ended without resuming the sample"
        )
    );
    assert!(out.elapsed < host::HOST_LAUNCH_TIMEOUT, "{:?}", out.elapsed);
}

#[tokio::test]
async fn handler_carries_requests_into_the_inbox() {
    let mut inbox = Inbox::new();
    let handler = Handler::new(inbox.tx.clone(), &[seat("drv", true, false)]);
    let decode = |bytes: Vec<u8>| -> SessionResponse {
        serde_json::from_slice(&bytes).expect("a session response")
    };

    let garbled = handler
        .handle(PluginId::new("drv"), b"not json".to_vec())
        .await;
    assert_eq!(code(&decode(garbled)), "invalid");
    let stranger = handler
        .handle(PluginId::new("other"), b"{\"op\":\"ready\"}".to_vec())
        .await;
    assert_eq!(code(&decode(stranger)), "invalid");

    let pending = tokio::spawn(handler.handle(PluginId::new("drv"), b"{\"op\":\"stop\"}".to_vec()));
    match inbox.rx.recv().await.expect("forwarded request") {
        Incoming::Request {
            participant,
            request,
            reply,
        } => {
            assert_eq!((participant, request), (0, SessionRequest::Stop));
            reply.send(SessionResponse::Ok).expect("handler waits");
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        decode(pending.await.expect("handler future")),
        SessionResponse::Ok
    );

    drop(inbox);
    let after = handler
        .handle(PluginId::new("drv"), b"{\"op\":\"ready\"}".to_vec())
        .await;
    assert_eq!(code(&decode(after)), "stopped", "the session is gone");
}

// ----- reboot --------------------------------------------------------------------

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one scripted reboot conversation, checked step by step"
)]
async fn runner_reboots_twice_and_the_third_is_refused() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.participants = vec![seat("clicker", true, false)];
    scenario.reboot_secs = Some(100);
    scenario.reports = true;
    let remote = scenario.remote();
    let acks = acknowledge(&remote, 0, 2);
    let runner = tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        remote.call(0, SessionRequest::Launch { spec: None }).await;
        let before = remote.call(0, SessionRequest::Remaining).await;
        let first = remote.call(0, SessionRequest::Reboot).await;
        let after = remote.call(0, SessionRequest::Remaining).await;
        let relaunch = remote.call(0, SessionRequest::Launch { spec: None }).await;
        let second = remote.call(0, SessionRequest::Reboot).await;
        let third = remote.call(0, SessionRequest::Reboot).await;
        let mut phases = Vec::new();
        while let Some(event) = remote
            .call(
                0,
                SessionRequest::Wait {
                    kinds: vec!["reboot".into()],
                    timeout_ms: 0,
                },
            )
            .await
            .into_event()
        {
            phases.push(event.data["phase"].as_str().unwrap_or_default().to_string());
        }
        remote.call(0, SessionRequest::Stop).await;
        remote.done(0);
        (before, first, after, relaunch, second, third, phases)
    });
    let out = scenario.run().await;
    let (before, first, after, relaunch, second, third, phases) =
        runner.await.expect("runner task");
    assert_eq!(acks.await.expect("ack task").len(), 2);

    assert_eq!(first, SessionResponse::Ok);
    assert_eq!(before, after, "the time away is added to the window");
    assert_eq!(
        code(&relaunch),
        "ok",
        "the runner may launch again after a reboot"
    );
    assert_eq!(second, SessionResponse::Ok);
    assert_eq!(
        third,
        refusal("unsupported", "a detonation reboots at most 2 times")
    );
    assert_eq!(phases, ["begin", "done", "begin", "done"]);

    let steps: Vec<&str> = out
        .log
        .iter()
        .map(String::as_str)
        .filter(|l| {
            ["create ", "resume ", "wait ", "created"]
                .iter()
                .all(|p| !l.starts_with(p))
        })
        .collect();
    assert_eq!(
        steps,
        [
            "start mon boot=1",
            "stop mon",
            "release mon",
            "spawn sh -c reboot || systemctl reboot",
            "rejoin",
            "start mon boot=2",
            "stop mon",
            "release mon",
            "spawn sh -c reboot || systemctl reboot",
            "rejoin",
            "start mon boot=3",
            "stop mon",
            "release mon",
        ]
    );
    let creates = out.log.iter().filter(|l| l.starts_with("create ")).count();
    assert_eq!(creates, 2, "the sample is created again after a reboot");
    assert_eq!(
        out.starts,
        [
            (1, Duration::from_secs(60)),
            (2, Duration::from_secs(60)),
            (3, Duration::from_secs(60)),
        ]
    );
    assert_eq!(
        out.elapsed,
        Duration::from_secs(200),
        "two reboots of 100 s"
    );

    // One result per plugin, with the earlier boots' reports folded in.
    let (name, result) = &out.result.guests[0];
    let outputs = result.as_ref().expect("guest succeeded");
    assert_eq!((name.as_str(), outputs.len()), ("mon", 1));
    let report: malbox_plugin_core::report::Report =
        serde_json::from_slice(&outputs[0].data).expect("merged report");
    let sections: Vec<&str> = report.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(sections, ["boot-1", "boot-2", "boot3"]);
    assert_eq!(report.sections[0].children[0].id, "boot1.boot1");
}

#[tokio::test(start_paused = true)]
async fn reboot_rule_extends_the_window_and_keeps_observing() {
    let mut launch = plan(&["s.bin"]);
    launch.rules = vec![rule("process.exit", vec![Action::Reboot])];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.script = exiting_script;
    scenario.reboot_secs = Some(30);
    let out = scenario.run().await;
    assert!(out.result.fatal.is_none());
    assert_eq!(out.result.launch_error, None);
    assert_eq!(out.starts.len(), 2);
    assert_eq!(
        out.elapsed,
        Duration::from_secs(90),
        "window plus the reboot"
    );
    let timeline = out.timeline();
    assert!(
        timeline.contains(&"reboot: boot 2 is up after 30 s".to_string()),
        "{timeline:?}"
    );
    assert_eq!(timeline.last().map(String::as_str), Some("stop: timeout"));
}

#[tokio::test(start_paused = true)]
async fn failed_reboot_loses_the_machine() {
    let mut launch = plan(&["s.bin"]);
    launch.rules = vec![rule("process.exit", vec![Action::Reboot])];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.reboot_secs = Some(1);
    scenario.script = |argv| {
        if argv.last().is_some_and(|a| a.contains("reboot")) {
            Reply::Fail("connection reset".into())
        } else {
            exiting_script(argv)
        }
    };
    let out = scenario.run().await;
    assert!(
        matches!(
            &out.result.fatal,
            Some(JobRunError::Failed { code: ErrorCode::MachineLost, message })
                if message == "failed to start the reboot: connection reset"
        ),
        "{:?}",
        out.result.fatal
    );
    assert_eq!(out.result.end.reason, StopReason::RebootFailed);
}

trait IntoEvent {
    fn into_event(self) -> Option<SessionEvent>;
}

impl IntoEvent for SessionResponse {
    fn into_event(self) -> Option<SessionEvent> {
        match self {
            SessionResponse::Event { event } => event,
            other => panic!("unexpected answer to wait: {other:?}"),
        }
    }
}

// ----- review fixes ------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn silent_guest_creator_is_given_up_on() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.guest_creators = vec!["spawner"];
    scenario.guests = vec![("spawner", Created::Ok)];
    scenario.hung_creators = vec!["spawner"];
    scenario
        .creator_plugins
        .insert("spawner".into(), creator_plugin(CreatorKind::Guest));
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("process creator 'spawner' did not answer")
    );
    assert_eq!(out.elapsed, host::HOST_LAUNCH_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn cancel_ends_a_silent_launch_without_a_launch_error() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.guest_creators = vec!["spawner"];
    scenario.guests = vec![("spawner", Created::Ok)];
    scenario.hung_creators = vec!["spawner"];
    scenario
        .creator_plugins
        .insert("spawner".into(), creator_plugin(CreatorKind::Guest));
    let cancel = scenario.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        cancel.cancel();
    });
    let out = scenario.run().await;
    assert_eq!(out.result.launch_error, None, "{:?}", out.timeline());
    assert!(out.result.fatal.is_none());
    assert_eq!(out.elapsed, Duration::from_secs(5));
}

#[tokio::test(start_paused = true)]
async fn canceled_runner_detonation_is_not_a_launch_failure() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.participants = vec![seat("clicker", true, false)];
    let cancel = scenario.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        cancel.cancel();
    });
    let out = scenario.run().await;
    assert_eq!(out.result.launch_error, None);
    assert!(out.timeline().contains(&"stop: canceled".to_string()));
}

#[tokio::test(start_paused = true)]
async fn runner_launch_whose_resume_fails_is_a_launch_error() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.participants = vec![seat("clicker", true, false)];
    scenario.script = |argv| {
        if argv.iter().any(|a| a == "resume") {
            exit(1, "process 42 has no threads")
        } else {
            helper_script(argv)
        }
    };
    let remote = scenario.remote();
    let runner = tokio::spawn(async move {
        let answer = remote.call(0, SessionRequest::Launch { spec: None }).await;
        remote.done(0);
        answer
    });
    let out = scenario.run().await;
    let answer = runner.await.expect("runner task");
    let failure = "failed to resume the sample: process 42 has no threads";
    assert_eq!(answer, refusal("failed", failure));
    assert_eq!(out.result.launch_error.as_deref(), Some(failure));
}

#[tokio::test(start_paused = true)]
async fn observers_are_answered_while_a_prepare_step_runs() {
    let mut launch = plan(&["s.bin"]);
    launch.prepare = vec![Action::SleepSecs(120)];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.participants = vec![seat("net", false, false)];
    let remote = scenario.remote();
    let observer = tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        let asked = Instant::now();
        remote
            .call(0, SessionRequest::Note { text: "hi".into() })
            .await;
        let waited = asked.elapsed();
        remote.done(0);
        waited
    });
    let out = scenario.run().await;
    assert_eq!(observer.await.expect("observer task"), Duration::ZERO);
    assert_eq!(out.result.launch_error, None);
}

#[tokio::test(start_paused = true)]
async fn requests_queued_when_the_session_stops_are_answered_at_once() {
    let launch = plan(&["s.bin"]);
    let mut scenario = Scenario::new(Ok(launch));
    scenario.participants = vec![seat("clicker", true, false)];
    let remote = scenario.remote();
    let runner = tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        let answers = tokio::join!(
            remote.call(0, SessionRequest::Stop),
            remote.call(0, SessionRequest::Launch { spec: None }),
        );
        remote.done(0);
        answers
    });
    let out = scenario.run().await;
    let (stop, launch) = runner.await.expect("runner task");
    assert_eq!(stop, SessionResponse::Ok);
    assert_eq!(code(&launch), "stopped");
    assert_eq!(out.elapsed, Duration::ZERO, "no grace waited out");
}

#[tokio::test(start_paused = true)]
async fn a_plugin_event_named_stop_is_not_the_session_stop() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.participants = vec![seat("noisy", false, false), seat("net", false, false)];
    let remote = scenario.remote();
    let noisy = tokio::spawn({
        let remote = remote.clone();
        async move {
            remote.call(0, SessionRequest::Ready).await;
            let emit = SessionRequest::Emit {
                kind: "stop".into(),
                data: json!({}),
            };
            remote.call(0, emit).await;
            remote.done(0);
        }
    });
    let net = tokio::spawn(async move {
        remote.call(1, SessionRequest::Ready).await;
        let event = remote.wait(1, &["never.published"]).await;
        remote.done(1);
        event
    });
    scenario.run().await;
    noisy.await.expect("noisy task");
    let event = net.await.expect("net task").expect("stop event");
    assert_eq!(
        (event.kind.as_str(), event.source.as_str()),
        ("stop", "malbox")
    );
    assert_eq!(event.data["reason"], "timeout");
}

// ----- seat jobs and process creators -----------------------------------------

#[tokio::test(start_paused = true)]
async fn every_seat_must_be_ready_and_acknowledge() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.participants = vec![seat("net", false, false)];
    let remote = scenario.remote();
    let start = Instant::now();
    let watcher = tokio::spawn({
        let remote = remote.clone();
        async move {
            let created = remote.wait(0, &["sample.created"]).await.expect("event");
            let created_at = start.elapsed();
            tokio::time::sleep(Duration::from_secs(3)).await;
            let ack = remote
                .call(0, SessionRequest::Ack { seq: created.seq })
                .await;
            remote.wait(0, &["stop"]).await;
            remote.done(0);
            (created_at, ack)
        }
    });
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        remote.call(0, SessionRequest::Ready).await
    });
    let out = scenario.run().await;

    let (created_at, ack) = watcher.await.expect("watcher task");
    assert_eq!(created_at, Duration::from_secs(5), "held back until READY");
    assert_eq!(ack, SessionResponse::Ok);
    let resumed = out
        .log
        .iter()
        .position(|line| line.contains("resume"))
        .expect("resumed");
    let created = out
        .log
        .iter()
        .position(|line| line.starts_with("created mon"))
        .expect("guest told");
    assert!(created < resumed, "{:?}", out.log);
    assert_eq!(
        out.elapsed,
        Duration::from_secs(68),
        "5 s until ready, 3 s until the ack, then the window"
    );
    let timeline = out.timeline();
    assert!(timeline.contains(&"ready: net".to_string()), "{timeline:?}");
    assert!(
        !timeline
            .iter()
            .any(|line| line.contains("did not acknowledge")),
        "{timeline:?}"
    );
    assert_eq!(out.result.launch_error, None);
}

#[tokio::test(start_paused = true)]
async fn run_package_launches_and_applies_rules() {
    let mut launch = plan(&["s.bin"]);
    launch.rules = vec![Rule {
        source: Some("malbox".into()),
        ..rule("process.exit", vec![Action::Stop])
    }];
    let mut scenario = Scenario::new(Ok(launch));
    scenario.script = exiting_script;
    scenario.participants = vec![seat("clicker", true, false)];
    let remote = scenario.remote();
    let runner = tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        let process = remote.call(0, SessionRequest::RunPackage).await;
        let stop = remote.wait(0, &["stop"]).await;
        remote.done(0);
        (process, stop)
    });
    let out = scenario.run().await;

    let (process, stop) = runner.await.expect("runner task");
    assert_eq!(
        process,
        SessionResponse::Process {
            pid: 42,
            image: "s.bin".into(),
            suspended: false,
        }
    );
    assert_eq!(stop.expect("stop event").data["reason"], "rule");
    assert_eq!(out.result.launch_error, None);
    assert_eq!(out.result.summary.runner.as_deref(), Some("clicker"));
    let timeline = out.timeline();
    assert!(timeline.contains(&"stop: rule".to_string()), "{timeline:?}");
}

#[tokio::test(start_paused = true)]
async fn a_ready_seat_has_its_waits_answered_while_the_gate_is_closed() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    // The guest never sends READY: the gate stays closed for its full
    // timeout, far longer than the SDK's own call timeout.
    scenario.late = vec!["mon"];
    scenario.participants = vec![seat("net", false, false)];
    let remote = scenario.remote();
    let start = Instant::now();
    let seat = tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        let mut answered = Vec::new();
        for _ in 0..3 {
            let answer = remote
                .call(
                    0,
                    SessionRequest::Wait {
                        kinds: Vec::new(),
                        timeout_ms: 500,
                    },
                )
                .await;
            answered.push((start.elapsed(), answer));
        }
        remote.wait(0, &["stop"]).await;
        remote.done(0);
        answered
    });
    let out = scenario.run().await;

    let answered = seat.await.expect("seat task");
    assert_eq!(
        answered,
        [500, 1000, 1500].map(|ms| (
            Duration::from_millis(ms),
            SessionResponse::Event { event: None }
        )),
        "each wait ran out on its own time, long before the gate opened"
    );
    assert!(out.timeline().contains(&"ready: net".to_string()));
    assert_eq!(out.result.launch_error, None);
}

#[tokio::test(start_paused = true)]
async fn run_package_is_refused_when_the_creator_cannot_serve_its_rules() {
    let mut launch = plan(&["s.bin"]);
    launch.rules = vec![Rule {
        source: Some("malbox".into()),
        ..rule("process.exit", vec![Action::Stop])
    }];
    launch.needs = vec![crate::package::CapabilityNeed {
        capability: malbox_plugin_core::manifest::DetonatorCapability::Exit,
        because: crate::package::NeedReason::Rule {
            index: 0,
            event: bus::PROCESS_EXIT,
        },
    }];
    let mut scenario = Scenario::new(Ok(launch));
    // Provides no capabilities: fine while the runner drives the
    // detonation, not once the package's rules apply.
    scenario.default_creator = detonator::EXEC;
    scenario.participants = vec![seat("clicker", true, false)];
    let remote = scenario.remote();
    let runner = tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        let refused = remote.call(0, SessionRequest::RunPackage).await;
        remote.call(0, SessionRequest::Stop).await;
        remote.done(0);
        refused
    });
    let out = scenario.run().await;

    let refused = runner.await.expect("runner task");
    let expected = "process creator malbox.exec does not provide exit, which detonation package pkg needs (rule 0 reacts to process.exit)";
    assert_eq!(
        refused,
        refusal("failed", expected),
        "the rules would never fire"
    );
    assert!(!out.logged("spawn"), "nothing was launched: {:?}", out.log);
    assert_eq!(out.result.launch_error.as_deref(), Some(expected));
}

#[tokio::test(start_paused = true)]
async fn two_guest_creators_are_a_launch_error() {
    let mut scenario = Scenario::new(Ok(plan(&["s.bin"])));
    scenario.guests = vec![("a", Created::Ok), ("b", Created::Ok)];
    scenario.guest_creators = vec!["a", "b"];
    for name in ["a", "b"] {
        scenario
            .creator_plugins
            .insert(name.into(), creator_plugin(CreatorKind::Guest));
    }
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("several plugins create the sample process: a, b")
    );
    assert!(!out.logged("guest-launch"), "{:?}", out.log);
}

#[tokio::test(start_paused = true)]
async fn static_creator_and_guest_creator_conflict() {
    let mut scenario = host_creator_scenario();
    scenario.guests = vec![("spawner", Created::Ok)];
    scenario.guest_creators = vec!["spawner"];
    scenario
        .creator_plugins
        .insert("spawner".into(), creator_plugin(CreatorKind::Guest));
    let remote = scenario.remote();
    tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        remote.wait(0, &["stop"]).await;
        remote.done(0);
    });
    let out = scenario.run().await;
    assert_eq!(
        out.result.launch_error.as_deref(),
        Some("several plugins create the sample process: spawn-host, spawner")
    );
    assert!(!out.logged("guest-launch"), "{:?}", out.log);
}

// ----- the end of the sample ---------------------------------------------------

/// The guest agent, which starts the sample as PID 42.
const AGENT_PID: u32 = 9;
/// A desktop shell that never exits.
const SHELL_PID: u32 = 8;

fn guest_process(pid: u32, parent: u32, name: &str) -> ProcessEntry {
    ProcessEntry {
        pid,
        ppid: parent,
        start_time: u64::from(pid),
        name: name.into(),
        path: format!("/opt/{name}"),
    }
}

/// The sample runs for 5 s, and a child it started for 10 s.
fn short_lived(secs: u64) -> Vec<ProcessEntry> {
    let mut table = vec![
        guest_process(1, 0, "init"),
        guest_process(SHELL_PID, 1, "shell"),
        guest_process(AGENT_PID, 1, "agent"),
    ];
    if secs < 5 {
        table.push(guest_process(42, AGENT_PID, "s.bin"));
    }
    if (2..10).contains(&secs) {
        table.push(guest_process(43, 42, "child"));
    }
    table
}

fn short_lived_scenario(rules: Vec<Rule>) -> Scenario {
    let mut launch = plan(&["s.bin"]);
    launch.rules = rules;
    let mut scenario = Scenario::new(Ok(launch));
    scenario.tables = Some(|secs| Ok(short_lived(secs)));
    scenario.timeout_secs = 300;
    scenario
}

#[tokio::test(start_paused = true)]
async fn window_ends_once_every_sample_process_is_gone() {
    let out = short_lived_scenario(Vec::new()).run().await;
    assert_eq!(
        out.result.end,
        DetonationEnd {
            reason: StopReason::SampleExited,
            observed_secs: 40,
            window_secs: 300,
            sample_running: Some(false),
        },
        "10 s of the child, 30 s of grace"
    );
    let timeline = out.timeline();
    let at = |line: &str| {
        timeline
            .iter()
            .position(|entry| entry == line)
            .unwrap_or_else(|| panic!("{line}: {timeline:?}"))
    };
    assert!(at("exit: last sample process exited (child, pid 43)") < at("stop: sample_exited"));
    assert!(out.logged("stop mon"), "the plugins stop as usual");
    assert_eq!(out.result.guests.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn whole_window_is_observed_when_asked_for_or_when_nobody_can_tell() {
    let mut full = short_lived_scenario(Vec::new());
    full.exit_grace = None;
    let mut old_agent = short_lived_scenario(Vec::new());
    old_agent.tables = None;
    let mut silent = short_lived_scenario(Vec::new());
    silent.tables = Some(|secs| {
        if secs < 3 {
            Ok(short_lived(secs))
        } else {
            Err("connection reset".into())
        }
    });
    let mut lying = short_lived_scenario(Vec::new());
    // Another PID namespace: the table never shows the sample.
    lying.tables = Some(|_| Ok(short_lived(60)));
    for (scenario, sample_running) in [
        (full, Some(false)),
        (old_agent, Some(true)),
        (silent, None),
        (lying, Some(true)),
    ] {
        let out = scenario.run().await;
        assert_eq!(
            out.result.end,
            DetonationEnd {
                reason: StopReason::Timeout,
                observed_secs: 300,
                window_secs: 300,
                sample_running,
            },
            "{:?}",
            out.timeline()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_few_lost_tables_do_not_matter() {
    let mut scenario = short_lived_scenario(Vec::new());
    scenario.tables = Some(|secs| {
        if secs % 4 == 1 {
            Err("busy".into())
        } else {
            Ok(short_lived(secs))
        }
    });
    let end = scenario.run().await.result.end;
    assert_eq!(end.reason, StopReason::SampleExited);
    assert!((40..45).contains(&end.observed_secs), "{end:?}");
}

/// How many timeline entries start with `prefix`.
fn count_entries(out: &Outcome, prefix: &str) -> usize {
    let timeline = out.timeline();
    timeline
        .iter()
        .filter(|line| line.starts_with(prefix))
        .count()
}

#[tokio::test(start_paused = true)]
async fn the_end_of_the_tables_is_noted_once() {
    let mut scenario = short_lived_scenario(Vec::new());
    // The sample was seen to exit, but the grace period is not observed.
    scenario.tables = Some(|secs| {
        if secs < 20 {
            Ok(short_lived(secs))
        } else {
            Err("connection reset".into())
        }
    });
    let out = scenario.run().await;
    assert_eq!(out.result.end.reason, StopReason::Timeout);
    assert_eq!(out.result.end.sample_running, None);
    let note = "processes: no process table for more than 10 s";
    assert_eq!(count_entries(&out, note), 1, "{:?}", out.timeline());
    assert_eq!(
        count_entries(&out, "exit: the sample has exited; still running"),
        0,
        "nothing is known to run"
    );
}

#[tokio::test(start_paused = true)]
async fn an_oversized_table_holds_the_window_open() {
    let mut scenario = short_lived_scenario(Vec::new());
    scenario.tables = Some(|secs| {
        let mut table = short_lived(secs);
        if secs >= 15 {
            let limit = u32::try_from(processes::MAX_PROCESSES).expect("fits");
            table.extend((0..limit).map(|n| guest_process(1000 + n, AGENT_PID, "x")));
        }
        Ok(table)
    });
    let out = scenario.run().await;
    assert_eq!(out.result.end.reason, StopReason::Timeout);
    assert_eq!(out.result.end.sample_running, None);
}

/// Events naming `count` processes that do not exist.
fn phantom_processes(count: usize) -> Vec<(&'static str, &'static str, serde_json::Value)> {
    (0..count)
        .map(|n| ("mon", "sample.process", json!({ "pid": 100_000 + n })))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn naming_too_many_processes_ends_the_tracking() {
    // Named before the launch; the root process counts too.
    let mut scenario = short_lived_scenario(Vec::new());
    scenario.events = phantom_processes(processes::MAX_NAMED);
    assert_eq!(
        scenario.run().await.result.end.reason,
        StopReason::SampleExited
    );
    let mut early = short_lived_scenario(Vec::new());
    early.events = phantom_processes(processes::MAX_NAMED + 1);

    // Named while the sample runs.
    let late = short_lived_scenario(Vec::new());
    let events = late.inbox.tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        for (source, kind, data) in phantom_processes(processes::MAX_NAMED + 1) {
            events
                .send(Incoming::PluginEvent {
                    source: source.into(),
                    event: PluginEvent {
                        kind: kind.into(),
                        data,
                    },
                })
                .expect("session inbox open");
        }
    });
    for scenario in [early, late] {
        let out = scenario.run().await;
        assert_eq!(out.result.end.reason, StopReason::Timeout);
        let note = "processes: cannot follow the sample's processes anymore";
        assert_eq!(count_entries(&out, note), 1);
    }
}

/// Half a second before the grace period ends, puts a table that ends it in
/// the inbox with `behind` right after it.
fn end_the_grace_with(
    scenario: &Scenario,
    behind: Vec<Incoming>,
    cancel: Option<CancellationToken>,
) {
    let events = scenario.inbox.tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(39_500)).await;
        let table = Incoming::Processes {
            at: Instant::now() + Duration::from_secs(1),
            table: Ok(short_lived(41)),
        };
        // All of it is there before the session looks again.
        for message in std::iter::once(table).chain(behind) {
            events.send(message).expect("session inbox open");
        }
        if let Some(cancel) = cancel {
            cancel.cancel();
        }
    });
}

#[tokio::test(start_paused = true)]
async fn messages_still_waiting_count_before_the_window_ends_early() {
    let published = |kind: &str, data| Incoming::PluginEvent {
        source: "mon".into(),
        event: PluginEvent {
            kind: kind.into(),
            data,
        },
    };

    let scenario = short_lived_scenario(Vec::new());
    end_the_grace_with(&scenario, Vec::new(), None);
    let end = scenario.run().await.result.end;
    assert_eq!(end.reason, StopReason::SampleExited);
    assert_eq!(end.observed_secs, 39, "the table alone ends the window");

    // An injection target.
    let scenario = short_lived_scenario(Vec::new());
    let named = published("sample.process", json!({ "pid": SHELL_PID }));
    end_the_grace_with(&scenario, vec![named], None);
    let end = scenario.run().await.result.end;
    assert_eq!(end.reason, StopReason::Timeout);
    assert_eq!(end.sample_running, Some(true));

    // A newer table with a process nobody saw start.
    let scenario = short_lived_scenario(Vec::new());
    let newer = Incoming::Processes {
        at: Instant::now() + Duration::from_secs(41),
        table: Ok(vec![
            guest_process(AGENT_PID, 1, "agent"),
            guest_process(44, 43, "late"),
        ]),
    };
    end_the_grace_with(&scenario, vec![newer], None);
    let end = scenario.run().await.result.end;
    assert!(end.observed_secs > 60, "the grace starts over: {end:?}");

    // A flood hides neither a cancel nor the end.
    let flood = || {
        (0..3 * MAX_WAITING_BATCH)
            .map(|_| published("noise", serde_json::Value::Null))
            .collect::<Vec<_>>()
    };
    let scenario = short_lived_scenario(Vec::new());
    end_the_grace_with(&scenario, flood(), Some(scenario.cancel.clone()));
    let end = scenario.run().await.result.end;
    assert_eq!(end.reason, StopReason::Canceled);
    let scenario = short_lived_scenario(Vec::new());
    end_the_grace_with(&scenario, flood(), None);
    let end = scenario.run().await.result.end;
    assert_eq!(end.reason, StopReason::SampleExited);
}

#[tokio::test(start_paused = true)]
async fn rules_waiting_for_events_keep_the_window_open() {
    let waits = || rule("window.opened", vec![Action::Note("clicked".into())]);
    let out = short_lived_scenario(vec![waits()]).run().await;
    assert_eq!(out.result.end.reason, StopReason::Timeout);
    assert_eq!(out.result.end.sample_running, Some(false));
    let notes = out
        .timeline()
        .iter()
        .filter(|line| *line == "exit: still observing: rules of the package wait for events")
        .count();
    assert_eq!(notes, 1, "{:?}", out.timeline());

    // The rule fires 25 s in: its actions start the grace period over.
    let scenario = short_lived_scenario(vec![waits()]);
    let events = scenario.inbox.tx.clone();
    let clock = Instant::now();
    tokio::spawn(async move {
        tokio::time::sleep_until(clock + Duration::from_secs(25)).await;
        events
            .send(Incoming::PluginEvent {
                source: "mon".into(),
                event: PluginEvent {
                    kind: "window.opened".into(),
                    data: serde_json::Value::Null,
                },
            })
            .expect("session inbox open");
    });
    let end = scenario.run().await.result.end;
    assert_eq!(end.reason, StopReason::SampleExited);
    assert!((55..=56).contains(&end.observed_secs), "{end:?}");
}

#[tokio::test(start_paused = true)]
async fn a_process_a_plugin_names_keeps_the_window_open() {
    for (pid, reason) in [
        (SHELL_PID, StopReason::Timeout),
        (43, StopReason::SampleExited),
    ] {
        let mut scenario = short_lived_scenario(Vec::new());
        // Published before the launch, and still counted.
        scenario.events = vec![("mon", "sample.process", json!({ "pid": pid }))];
        let end = scenario.run().await.result.end;
        assert_eq!(end.reason, reason, "pid {pid}");
        assert_eq!(end.sample_running, Some(reason == StopReason::Timeout));
    }
}

#[tokio::test(start_paused = true)]
async fn what_starts_after_a_reboot_is_observed_to_the_end() {
    let mut scenario = short_lived_scenario(vec![rule("process.exit", vec![Action::Reboot])]);
    scenario.script = exiting_script;
    scenario.reboot_secs = Some(30);
    let out = scenario.run().await;
    assert_eq!(out.starts.len(), 2);
    assert_eq!(out.result.end.reason, StopReason::Timeout);
    assert_eq!(out.result.end.sample_running, None);
}

#[tokio::test(start_paused = true)]
async fn a_later_launch_does_not_take_the_first_samples_processes_for_the_systems() {
    let mut scenario = short_lived_scenario(Vec::new());
    scenario.script = exiting_script;
    // No table before the first launch; the second one is 10 s after it,
    // while what the first sample started still runs.
    scenario.tables = Some(|secs| {
        let mut table = vec![
            guest_process(AGENT_PID, 1, "agent"),
            guest_process(43, 42, "child"),
        ];
        match secs {
            0 => return Err("busy".into()),
            10.. => table.push(guest_process(42, AGENT_PID, "s.bin")),
            _ => {}
        }
        Ok(table)
    });
    scenario.participants = vec![seat("clicker", true, false)];
    let remote = scenario.remote();
    acknowledge(&remote, 0, 2);
    tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        for pause in [10, 5] {
            let started = remote.call(0, SessionRequest::Launch { spec: None }).await;
            assert!(
                matches!(started, SessionResponse::Process { pid: 42, .. }),
                "{started:?}"
            );
            tokio::time::sleep(Duration::from_secs(pause)).await;
        }
        remote.call(0, SessionRequest::Stop).await;
        remote.done(0);
    });
    let out = scenario.run().await;
    assert_eq!(out.result.end.reason, StopReason::RunnerEnded);
    assert_eq!(
        out.log.iter().filter(|line| *line == "resume 42").count(),
        2,
        "{:?}",
        out.log
    );
    assert_eq!(
        out.result.end.sample_running, None,
        "the child of the first sample still runs"
    );
}

#[tokio::test(start_paused = true)]
async fn a_cancel_that_ends_the_runner_is_the_reason() {
    // Which of the two the session hears of first is up to chance.
    for _ in 0..16 {
        let mut scenario = short_lived_scenario(Vec::new());
        scenario.participants = vec![seat("clicker", true, false)];
        let remote = scenario.remote();
        let cancel = scenario.cancel.clone();
        acknowledge(&remote, 0, 1);
        tokio::spawn(async move {
            remote.call(0, SessionRequest::Ready).await;
            remote.call(0, SessionRequest::RunPackage).await;
            tokio::time::sleep(Duration::from_secs(20)).await;
            cancel.cancel();
            remote.done(0);
        });
        let end = scenario.run().await.result.end;
        assert_eq!(end.reason, StopReason::Canceled);
    }
}

#[tokio::test(start_paused = true)]
async fn a_plugin_running_the_detonation_decides_when_it_is_over() {
    let mut scenario = short_lived_scenario(Vec::new());
    scenario.participants = vec![seat("clicker", true, false)];
    let remote = scenario.remote();
    acknowledge(&remote, 0, 1);
    tokio::spawn(async move {
        remote.call(0, SessionRequest::Ready).await;
        remote.call(0, SessionRequest::RunPackage).await;
        tokio::time::sleep(Duration::from_secs(200)).await;
        remote.call(0, SessionRequest::Stop).await;
        remote.done(0);
    });
    let end = scenario.run().await.result.end;
    assert_eq!(end.reason, StopReason::RunnerEnded);
    assert_eq!(end.observed_secs, 200);
    assert_eq!(end.sample_running, Some(false));
}
