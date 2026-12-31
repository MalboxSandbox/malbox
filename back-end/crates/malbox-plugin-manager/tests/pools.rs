//! Pools of privileged host plugins, driven through the echo test plugin
//! (`examples/echo_plugin.rs`) on a live IPC reactor.
//!
//! Every test registers its own plugin name, so no test sees iceoryx2 state
//! another one left behind.

mod common;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use common::LiveManager;
use malbox_config::plugins::PluginOverride;
use malbox_plugin_core::failure::FailureCode;
use malbox_plugin_core::job_config;
use malbox_plugin_core::report::{ReportBuilder, ReportEntry, ReportError, ReportReader};
use malbox_plugin_manager::discovery::PluginRegistry;
use malbox_plugin_manager::discovery::settings::RegistrySettings;
use malbox_plugin_manager::discovery::types::PluginId;
use malbox_plugin_manager::manager::error::ManagerError;
use malbox_plugin_manager::manager::handle::{
    PluginHandle, PluginOutput, SessionHandler, TaskObservers,
};
use malbox_plugin_transport::session::{SessionEvent, SessionRequest, SessionResponse};
use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use tempfile::TempDir;

const HEALTH_INTERVAL: Duration = Duration::from_millis(200);
/// Bounds a task, including the plugin process starting up.
const TASK_TIMEOUT: Duration = Duration::from_secs(30);
const SAMPLE_LEN: usize = 1234;

/// The echo plugin binary. `cargo nextest run --test pools` builds no
/// examples, so it is built once per test process (a no-op when fresh).
static ECHO_BINARY: LazyLock<PathBuf> = LazyLock::new(build_echo_binary);

fn build_echo_binary() -> PathBuf {
    let output = Command::new(env!("CARGO"))
        .args([
            "build",
            "--quiet",
            "--example",
            "echo_plugin",
            "--message-format=json",
            "--manifest-path",
        ])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .stderr(Stdio::inherit())
        .output()
        .expect("run cargo");
    assert!(
        output.status.success(),
        "building the echo_plugin example failed"
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|msg| msg["reason"] == "compiler-artifact" && msg["target"]["name"] == "echo_plugin")
        .and_then(|msg| msg["executable"].as_str().map(PathBuf::from))
        .expect("cargo reports the echo_plugin executable")
}

struct Fixture {
    live: LiveManager,
    /// The plugin directory, `<tmp>/echo`.
    dir: PathBuf,
    /// The installed plugin binary, canonical like `/proc/<pid>/exe`.
    binary: PathBuf,
    sample: PathBuf,
    id: PluginId,
    _tmp: TempDir,
}

/// A manager over a registry holding one echo plugin named `name` with
/// lifecycle `state`, resolved against default settings.
fn fixture(name: &str, state: &str) -> Fixture {
    fixture_with(name, state, RegistrySettings::default())
}

/// [`fixture`], resolved against `settings`.
fn fixture_with(name: &str, state: &str, settings: RegistrySettings) -> Fixture {
    let tmp = TempDir::new().expect("tempdir");
    let dir = tmp.path().join("echo");
    std::fs::create_dir_all(&dir).expect("plugin dir");
    let binary = dir.join("echo");
    std::fs::copy(&*ECHO_BINARY, &binary).expect("install echo binary");
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            r#"
[plugin]
name = "{name}"
version = "1.0.0"
type = "host"

[runtime]
state = "{state}"
execution = "parallel"
"#
        ),
    )
    .expect("write plugin.toml");
    let sample = tmp.path().join("sample.bin");
    std::fs::write(&sample, vec![0_u8; SAMPLE_LEN]).expect("write sample");

    let id = PluginId::new(name);
    let registry = Arc::new(
        PluginRegistry::new(tmp.path().to_path_buf(), Arc::new(settings)).expect("scan plugin dir"),
    );
    assert!(
        registry.snapshot().get(&id).is_some(),
        "echo plugin not registered"
    );
    Fixture {
        live: LiveManager::start(registry, HEALTH_INTERVAL, &tmp.path().join("wasm")),
        binary: std::fs::canonicalize(&binary).expect("canonical binary"),
        dir,
        sample,
        id,
        _tmp: tmp,
    }
}

impl Fixture {
    /// Acquire an instance, retrying while the pool is busy (e.g. its first
    /// instance is still being started).
    async fn acquire(&self) -> PluginHandle {
        let deadline = Instant::now() + TASK_TIMEOUT;
        loop {
            match self.live.manager.acquire(&self.id, 1).await {
                Ok(handle) => return handle,
                Err(ManagerError::PluginBusy(_)) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("acquire failed: {e}"),
            }
        }
    }

    async fn run(
        &self,
        handle: &PluginHandle,
        mode: &str,
        timeout: Duration,
    ) -> Result<Vec<PluginOutput>, ManagerError> {
        let config = HashMap::from([("echo.mode".to_owned(), mode.to_owned())]);
        let sample = self.sample.to_str().expect("utf-8 sample path");
        handle
            .execute_task(1, sample, config, timeout, TaskObservers::default())
            .await
    }

    /// Run an `ok` task and return the pid of the instance that served it.
    async fn echo(&self, handle: &PluginHandle) -> i32 {
        let outputs = self.run(handle, "ok", TASK_TIMEOUT).await.expect("ok task");
        let echo = outputs
            .iter()
            .find(|o| o.result_name == "echo")
            .expect("echo output");
        let report: serde_json::Value = serde_json::from_slice(&echo.data).expect("echo json");
        assert_eq!(report["sample_len"], SAMPLE_LEN, "sample size");
        assert_eq!(
            report["plugin_dir"].as_str().map(Path::new),
            Some(self.dir.as_path()),
            "plugin dir passed to the plugin"
        );
        report["pid"]
            .as_i64()
            .and_then(|pid| i32::try_from(pid).ok())
            .expect("pid")
    }

    /// Pids of the running processes of this fixture's plugin binary.
    fn instance_pids(&self) -> Vec<i32> {
        std::fs::read_dir("/proc")
            .expect("read /proc")
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let pid: i32 = entry.file_name().to_str()?.parse().ok()?;
                let exe = std::fs::read_link(entry.path().join("exe")).ok()?;
                (exe == self.binary && !is_gone(pid)).then_some(pid)
            })
            .collect()
    }
}

/// Whether `pid` no longer runs. A zombie counts as gone: it was killed and
/// only waits for its (possibly reparented) parent to reap it.
fn is_gone(pid: i32) -> bool {
    match kill(Pid::from_raw(pid), None) {
        Err(Errno::ESRCH) => true,
        _ => std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
            stat.rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z'))
        }),
    }
}

/// Poll `check` every 20 ms until it holds or `within` elapses.
async fn eventually(within: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + within;
    loop {
        if check() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn ephemeral_instance_is_replaced_after_every_task() {
    let f = fixture("echo-ephemeral", "ephemeral");

    let handle = f.acquire().await;
    let first = f.echo(&handle).await;
    handle.release().await;
    assert!(is_gone(first), "recycled instance {first} still runs");

    let handle = f.acquire().await;
    let second = f.echo(&handle).await;
    handle.release().await;
    assert_ne!(first, second, "ephemeral instance was reused");

    f.live.shutdown().await;
}

#[tokio::test]
async fn persistent_instance_serves_consecutive_tasks() {
    let f = fixture("echo-persistent", "persistent");

    let handle = f.acquire().await;
    let first = f.echo(&handle).await;
    handle.release().await;

    let handle = f.acquire().await;
    let second = f.echo(&handle).await;
    handle.release().await;
    assert_eq!(first, second, "persistent instance was replaced");

    f.live.shutdown().await;
    assert!(is_gone(first), "instance {first} survives shutdown");
}

#[tokio::test]
async fn a_failed_task_reports_its_code_and_message() {
    let f = fixture("echo-error", "persistent");
    let handle = f.acquire().await;
    let err = f
        .run(&handle, "error", TASK_TIMEOUT)
        .await
        .expect_err("the task fails");
    assert!(
        matches!(
            &err,
            ManagerError::Reported(_, FailureCode::Unavailable, m) if m == "boom"
        ),
        "{err:?}"
    );
    handle.release().await;
    f.live.shutdown().await;
}

#[tokio::test]
async fn kill_handle_kills_the_whole_process_group() {
    kill_handle_kills_grandchild("echo-killpg", "spawn").await;
}

#[tokio::test]
async fn kill_handle_kills_descendants_in_other_process_groups() {
    kill_handle_kills_grandchild("echo-killsid", "spawn-pgrp").await;
}

/// Run a task in `mode`, which starts a grandchild and blocks, then kill the
/// handle and assert the grandchild dies with the instance.
async fn kill_handle_kills_grandchild(name: &str, mode: &str) {
    let f = fixture(name, "persistent");
    let pid_file = f.dir.join("grandchild.pid");

    let handle = f.acquire().await;
    let task = f.run(&handle, mode, TASK_TIMEOUT);
    let wait_for_grandchild = async {
        loop {
            if let Some(pid) = std::fs::read_to_string(&pid_file)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
            {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let grandchild = tokio::time::timeout(TASK_TIMEOUT, async {
        tokio::select! {
            r = task => panic!("{mode} task ended: {r:?}"),
            pid = wait_for_grandchild => pid,
        }
    })
    .await
    .expect("grandchild started");
    assert!(!is_gone(grandchild), "grandchild {grandchild} not running");

    f.live.manager.kill_handle(handle).await;
    let gone = eventually(Duration::from_secs(1), || is_gone(grandchild)).await;
    if !gone {
        let _ = kill(Pid::from_raw(grandchild), Signal::SIGKILL);
    }
    assert!(gone, "grandchild {grandchild} survived kill_handle");

    f.live.shutdown().await;
}

#[tokio::test]
async fn dead_idle_instance_is_retired_with_its_process_group() {
    let f = fixture("echo-dead-leader", "persistent");

    let handle = f.acquire().await;
    let leader = f.echo(&handle).await;
    f.run(&handle, "detach", TASK_TIMEOUT)
        .await
        .expect("detach task");
    handle.release().await;
    let grandchild: i32 = std::fs::read_to_string(f.dir.join("grandchild.pid"))
        .expect("grandchild pid file")
        .trim()
        .parse()
        .expect("grandchild pid");
    assert!(!is_gone(grandchild), "grandchild {grandchild} not running");

    // Only the leader dies; the health loop must still kill its group.
    kill(Pid::from_raw(leader), Signal::SIGKILL).expect("kill the leader");
    let gone = eventually(Duration::from_secs(5), || is_gone(grandchild)).await;
    if !gone {
        let _ = kill(Pid::from_raw(grandchild), Signal::SIGKILL);
    }
    assert!(
        gone,
        "grandchild {grandchild} survived its dead leader's retirement"
    );

    f.live.shutdown().await;
}

#[tokio::test]
async fn shutdown_manager_starts_no_instance() {
    let f = fixture("echo-shutdown", "persistent");

    let handle = f.acquire().await;
    let pid = f.echo(&handle).await;
    handle.release().await;

    f.live.manager.shutdown().await;
    assert!(is_gone(pid), "instance {pid} survives shutdown");
    f.live.manager.reconcile().await;
    assert_eq!(
        f.instance_pids(),
        Vec::<i32>::new(),
        "instance started after shutdown"
    );

    f.live.shutdown().await;
}

#[tokio::test]
async fn crashed_instance_is_replaced_by_the_health_loop() {
    let f = fixture("echo-crash", "persistent");

    let handle = f.acquire().await;
    let crashed = f.echo(&handle).await;
    let err = f.run(&handle, "abort", Duration::from_secs(3)).await;
    assert!(err.is_err(), "aborting task succeeded: {err:?}");
    handle.release().await;

    // One health tick finds the dead instance, removes it and starts a new
    // one to keep the pool at its minimum of one.
    let mut replacement = None;
    let refilled = eventually(Duration::from_secs(1), || {
        replacement = f.instance_pids().into_iter().find(|&pid| pid != crashed);
        replacement.is_some() && is_gone(crashed)
    })
    .await;
    assert!(
        refilled,
        "pool not refilled (instances {:?})",
        f.instance_pids()
    );

    // The next task is served by the refilled instance, not a fresh spawn.
    let handle = f.acquire().await;
    assert_eq!(Some(f.echo(&handle).await), replacement);
    handle.release().await;

    f.live.shutdown().await;
}

#[tokio::test]
async fn pool_serves_instances_max_tasks_at_once() {
    let name = "echo-concurrent";
    let mut settings = RegistrySettings::default();
    settings.plugins.overrides.insert(
        name.to_owned(),
        PluginOverride {
            instances_max: Some(2),
            ..PluginOverride::default()
        },
    );
    let f = fixture_with(name, "persistent", settings);

    let first = f.acquire().await;
    let second = f.acquire().await;
    let sleepers = || -> HashSet<i32> {
        std::fs::read_dir(&f.dir)
            .expect("read plugin dir")
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().into_string().ok()?;
                name.strip_prefix("sleep-")?
                    .strip_suffix(".pid")?
                    .parse()
                    .ok()
            })
            .collect()
    };
    let both_sleeping = async {
        loop {
            let pids = sleepers();
            if pids.len() == 2 {
                return pids;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let pids = tokio::time::timeout(TASK_TIMEOUT, async {
        tokio::select! {
            r = f.run(&first, "sleep", TASK_TIMEOUT) => panic!("first sleep task ended: {r:?}"),
            r = f.run(&second, "sleep", TASK_TIMEOUT) => panic!("second sleep task ended: {r:?}"),
            pids = both_sleeping => pids,
        }
    })
    .await
    .expect("both sleep tasks started");
    assert!(
        pids.iter().all(|&pid| !is_gone(pid)),
        "sleeping instances {pids:?} not running"
    );

    match f.live.manager.acquire(&f.id, 3).await {
        Err(ManagerError::PluginBusy(_)) => {}
        other => panic!("third acquire past instances_max: {other:?}"),
    }

    f.live.manager.kill_handle(first).await;
    f.live.manager.kill_handle(second).await;
    f.live.shutdown().await;
}

/// Records every session request and answers it like an idle detonation
/// session: no event for a wait, an acknowledgement for anything else.
#[derive(Default)]
struct RecordingSession {
    requests: std::sync::Mutex<Vec<(PluginId, SessionRequest)>>,
}

impl SessionHandler for RecordingSession {
    fn handle(
        &self,
        plugin: PluginId,
        request: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Vec<u8>> + Send>> {
        let request: SessionRequest =
            serde_json::from_slice(&request).expect("session request is JSON");
        let response = match request {
            // The detonation ends at the plugin's first wait.
            SessionRequest::Wait { .. } => SessionResponse::Event {
                event: Some(SessionEvent::new(
                    1,
                    "stop",
                    "malbox",
                    serde_json::json!({"reason": "timeout"}),
                )),
            },
            _ => SessionResponse::Ok,
        };
        self.requests
            .lock()
            .expect("requests poisoned")
            .push((plugin, request));
        Box::pin(async move {
            // Answer from a later poll, as a real session loop would.
            tokio::task::yield_now().await;
            serde_json::to_vec(&response).expect("encode session response")
        })
    }
}

/// Length of the `raw` string of [`FakeReports`]' report: larger than the
/// session service's initial 64 KiB slice.
const BIG_RAW_LEN: usize = 200_000;

/// One `pe` report, id 5, whose `raw` is a [`BIG_RAW_LEN`]-char string.
#[derive(Debug)]
struct FakeReports;

#[async_trait::async_trait]
impl ReportReader for FakeReports {
    async fn index(&self) -> Result<Vec<ReportEntry>, ReportError> {
        let mut entry = ReportEntry::default();
        entry.id = 5;
        entry.plugin = "pe".into();
        entry.version = "1.0.0".into();
        Ok(vec![entry])
    }

    async fn report(&self, id: i32) -> Result<String, ReportError> {
        if id != 5 {
            return Err(ReportError::NotFound(id));
        }
        let report = ReportBuilder::new("pe", "1.0.0")
            .raw("x".repeat(BIG_RAW_LEN))
            .build();
        Ok(serde_json::to_string(&report).expect("encode report"))
    }
}

#[tokio::test]
async fn final_task_reads_reports_over_ipc() {
    let f = fixture("echo-reports", "persistent");
    let handle = f.acquire().await;

    let config = HashMap::from([
        ("echo.mode".to_owned(), "reports".to_owned()),
        (job_config::REPORTS.to_owned(), "true".to_owned()),
    ]);
    let outputs = handle
        .execute_task(
            1,
            f.sample.to_str().expect("utf-8 sample path"),
            config,
            TASK_TIMEOUT,
            TaskObservers {
                reports: Some(Arc::new(FakeReports)),
                ..TaskObservers::default()
            },
        )
        .await
        .expect("final task");

    let output = outputs
        .iter()
        .find(|o| o.result_name == "reports")
        .expect("reports output");
    let body: serde_json::Value = serde_json::from_slice(&output.data).expect("reports json");
    assert_eq!(body["entries"][0]["id"], 5);
    assert_eq!(
        body["reports"][0]["raw"].as_str().map(str::len),
        Some(BIG_RAW_LEN)
    );

    // The same instance serves plain tasks afterwards.
    f.echo(&handle).await;

    handle.release().await;
    f.live.shutdown().await;
}

#[tokio::test]
async fn detonation_task_reaches_the_session_handler() {
    let f = fixture("echo-session", "persistent");
    let handle = f.acquire().await;
    let session = Arc::new(RecordingSession::default());

    let config = HashMap::from([(job_config::DETONATION_JOBS.to_owned(), String::new())]);
    let handler: Arc<dyn SessionHandler> = Arc::<RecordingSession>::clone(&session);
    let outputs = handle
        .execute_task(
            1,
            f.sample.to_str().expect("utf-8 sample path"),
            config,
            TASK_TIMEOUT,
            TaskObservers {
                session: Some(handler),
                ..TaskObservers::default()
            },
        )
        .await
        .expect("detonation task");

    assert!(outputs.is_empty(), "unexpected outputs: {outputs:?}");
    assert_eq!(
        *session.requests.lock().expect("requests poisoned"),
        [
            (
                f.id.clone(),
                SessionRequest::Note {
                    text: "echo joined the detonation".into(),
                },
            ),
            (f.id.clone(), SessionRequest::Ready),
            (
                f.id.clone(),
                SessionRequest::Wait {
                    kinds: Vec::new(),
                    timeout_ms: 500,
                },
            ),
        ]
    );

    // Outside a detonation the same instance serves plain tasks again.
    f.echo(&handle).await;

    handle.release().await;
    f.live.shutdown().await;
}
