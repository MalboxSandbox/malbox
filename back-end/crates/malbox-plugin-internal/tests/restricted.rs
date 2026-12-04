//! Restricted host plugins: the static (musl) `malbox-restricted-test-plugin`
//! running `python3` scripts from the base image in hardened rootless-Podman
//! containers.
//!
//! Needs rootless Podman, the base image `localhost/malbox-plugin-base:1`
//! and the `x86_64-unknown-linux-musl` Rust target; every test is skipped
//! unless `MALBOX_TEST_PODMAN=1`. Each test talks to a private
//! `podman system service` on a socket of its own, so the user's
//! `podman.socket` is never needed or touched.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex, Once, PoisonError};
use std::time::{Duration, Instant};

use common::LiveManager;
use malbox_config::plugins::{
    ContainersConfig, IsolationLevel, PluginDefaults, PluginOverride, PluginsConfig, UserMapping,
};
use malbox_plugin_internal::manager::error::ManagerError;
use malbox_plugin_internal::manager::handle::{OutputFormat, PluginHandle, TaskObservers};
use malbox_plugin_internal::manager::{PluginManager, RestrictedSettings};
use malbox_plugin_internal::registry::PluginRegistry;
use malbox_plugin_internal::registry::settings::RegistrySettings;
use malbox_plugin_internal::registry::types::{Isolation, PluginId};
use serde_json::json;
use tempfile::TempDir;

const HEALTH_INTERVAL: Duration = Duration::from_millis(500);
/// Bounds a task, including the container (and the first preflight) starting.
const TASK_TIMEOUT: Duration = Duration::from_secs(120);
const SAMPLE_LEN: usize = 1234;
/// Reports the sample size as the report summary.
const SIZE_SCRIPT: &str =
    "import json,sys,os; print(json.dumps(dict(summary=str(os.path.getsize(sys.argv[1])))))";

/// The script running [`SIZE_SCRIPT`] on the sample.
fn size_script() -> serde_json::Value {
    json!({"command": ["python3", "-c", SIZE_SCRIPT, "{sample}"]})
}

/// Whether the Podman tests are enabled; says why not otherwise.
#[expect(clippy::print_stderr, reason = "the skip notice of every Podman test")]
fn enabled() -> bool {
    if std::env::var("MALBOX_TEST_PODMAN").as_deref() == Ok("1") {
        true
    } else {
        eprintln!("skipping: set MALBOX_TEST_PODMAN=1");
        false
    }
}

/// The workspace root (`back-end/`).
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Build the test plugin with extra cargo `args` and return its executable.
fn build_test_plugin(args: &[&str]) -> PathBuf {
    let output = Command::new(env!("CARGO"))
        .current_dir(workspace_root())
        .args([
            "build",
            "--quiet",
            "-p",
            "malbox-restricted-test-plugin",
            "--message-format=json",
        ])
        .args(args)
        .stderr(Stdio::inherit())
        .output()
        .expect("run cargo");
    assert!(
        output.status.success(),
        "building malbox-restricted-test-plugin {args:?} failed"
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|msg| {
            msg["reason"] == "compiler-artifact"
                && msg["target"]["name"] == "malbox-restricted-test-plugin"
        })
        .find_map(|msg| msg["executable"].as_str().map(PathBuf::from))
        .expect("cargo reports the malbox-restricted-test-plugin executable")
}

/// The static (musl, rpc-only) test plugin run in containers. Built once
/// per test process (a no-op when fresh).
static STATIC_PLUGIN: LazyLock<PathBuf> = LazyLock::new(|| {
    build_test_plugin(&[
        "--release",
        "--target",
        "x86_64-unknown-linux-musl",
        "--no-default-features",
    ])
});

/// The host (glibc, ipc) test plugin run as a privileged process.
static PROCESS_PLUGIN: LazyLock<PathBuf> = LazyLock::new(|| build_test_plugin(&[]));

/// A private `podman system service`, killed on drop.
struct PodmanService {
    child: Child,
    socket: PathBuf,
    _dir: TempDir,
}

impl PodmanService {
    fn start() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let socket = dir.path().join("podman.sock");
        let child = Command::new("podman")
            .args(["system", "service", "--time=0"])
            .arg(format!("unix://{}", socket.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("start podman system service");
        let deadline = Instant::now() + Duration::from_secs(20);
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(
                Instant::now() < deadline,
                "podman system service did not listen"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        Self {
            child,
            socket,
            _dir: dir,
        }
    }

    fn uri(&self) -> String {
        format!("unix://{}", self.socket.display())
    }
}

impl Drop for PodmanService {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Container ids of `plugin`'s containers, running or not.
fn plugin_containers(plugin: &str) -> Vec<String> {
    let output = Command::new("podman")
        .args(["ps", "-aq", "--filter"])
        .arg(format!("label=malbox.plugin={plugin}"))
        .output()
        .expect("podman ps");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Force-removes a plugin's containers on drop, so a failing test leaves
/// nothing running.
struct Sweep(String);

impl Drop for Sweep {
    fn drop(&mut self) {
        let ids = plugin_containers(&self.0);
        if !ids.is_empty() {
            let _ = Command::new("podman")
                .args(["rm", "-f"])
                .args(&ids)
                .stdout(Stdio::null())
                .status();
        }
    }
}

/// A test plugin manifest; the plugin runs its `script.json`.
fn script_manifest(name: &str, state: &str) -> String {
    format!(
        r#"
[plugin]
name = "{name}"
version = "1.0.0"
type = "host"
binary = "plugin"

[runtime]
state = "{state}"
execution = "parallel"
"#
    )
}

/// A plugin tree with one plugin and a sample, readable by every container
/// user (the subuid mapping runs plugins as `nobody`).
struct Tree {
    tmp: TempDir,
    id: PluginId,
    /// `[plugins.overrides]` the registry is resolved with.
    overrides: BTreeMap<String, PluginOverride>,
}

impl Tree {
    fn new(name: &str, manifest: &str) -> Self {
        let tree = Self::bare(name);
        tree.write_manifest(manifest);
        tree
    }

    /// A test plugin tree running `script`.
    fn with_script(name: &str, state: &str, script: &serde_json::Value) -> Self {
        let tree = Self::new(name, &script_manifest(name, state));
        tree.write_script(script);
        tree
    }

    /// Write the test plugin's `script.json`.
    fn write_script(&self, script: &serde_json::Value) {
        self.add_file("script.json", &script.to_string());
    }

    /// Create the plugin directory with `manifest` as its `plugin.toml`.
    fn write_manifest(&self, manifest: &str) {
        let dir = self.plugin_dir();
        std::fs::create_dir_all(&dir).expect("plugin dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        self.add_file("plugin.toml", manifest);
    }

    /// A tree with a sample but no plugin directory yet.
    fn bare(name: &str) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::write(tmp.path().join("sample.bin"), vec![0x41_u8; SAMPLE_LEN])
            .expect("write sample");
        Self {
            tmp,
            id: PluginId::new(name),
            overrides: BTreeMap::new(),
        }
    }

    /// Resolve the plugin with `[plugins.overrides.<id>] = over`.
    fn set_override(&mut self, over: PluginOverride) {
        self.overrides.insert(self.id.to_string(), over);
    }

    fn plugin_dir(&self) -> PathBuf {
        self.tmp.path().join("plugins").join(self.id.as_str())
    }

    /// Write a world-readable file into the plugin directory.
    fn add_file(&self, name: &str, contents: &str) {
        let path = self.plugin_dir().join(name);
        std::fs::write(&path, contents).expect("write plugin file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    }

    /// Write a file next to the sample and return its path.
    fn add_sample(&self, name: &str, contents: &[u8]) -> String {
        let path = self.tmp.path().join(name);
        std::fs::write(&path, contents).expect("write sample");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        path.to_str().expect("utf-8 sample path").to_owned()
    }

    fn sample(&self) -> String {
        self.tmp
            .path()
            .join("sample.bin")
            .to_str()
            .expect("utf-8 sample path")
            .to_owned()
    }

    /// A registry over the tree, resolved with `isolation` as the default;
    /// the plugin may be rejected. A test plugin manifest gets the build
    /// matching `isolation` as its entry point.
    fn scan(
        &self,
        isolation: IsolationLevel,
        containers: &ContainersConfig,
    ) -> Arc<PluginRegistry> {
        let dir = self.plugin_dir();
        let manifest = std::fs::read_to_string(dir.join("plugin.toml")).unwrap_or_default();
        if manifest.contains("binary = \"plugin\"") {
            let build = match isolation {
                IsolationLevel::Privileged => &*PROCESS_PLUGIN,
                IsolationLevel::Restricted => &*STATIC_PLUGIN,
            };
            let dst = dir.join("plugin");
            let _ = std::fs::remove_file(&dst);
            std::fs::copy(build, &dst).expect("copy test plugin");
            std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let settings = RegistrySettings {
            plugins: PluginsConfig {
                defaults: PluginDefaults {
                    isolation,
                    ..PluginDefaults::default()
                },
                containers: containers.clone(),
                overrides: self.overrides.clone(),
                ..PluginsConfig::default()
            },
        };
        Arc::new(
            PluginRegistry::new(self.tmp.path().join("plugins"), Arc::new(settings))
                .expect("scan plugin dir"),
        )
    }

    /// A registry over the tree, resolved with `isolation` as the default.
    fn registry(
        &self,
        isolation: IsolationLevel,
        containers: &ContainersConfig,
    ) -> Arc<PluginRegistry> {
        let registry = self.scan(isolation, containers);
        let entry = registry
            .snapshot()
            .get(&self.id)
            .cloned()
            .expect("plugin registered");
        let expected = match isolation {
            IsolationLevel::Privileged => Isolation::Privileged,
            IsolationLevel::Restricted => Isolation::Restricted,
        };
        assert_eq!(entry.isolation, expected, "effective isolation");
        registry
    }

    /// A restricted manager over the tree.
    fn restricted(&self, containers: &ContainersConfig) -> LiveManager {
        self.restricted_with(containers, |_| {})
    }

    /// A restricted manager over the tree, its settings changed by `adjust`.
    fn restricted_with(
        &self,
        containers: &ContainersConfig,
        adjust: impl FnOnce(&mut RestrictedSettings),
    ) -> LiveManager {
        let root = self.tmp.path();
        let mut settings = RestrictedSettings {
            containers: containers.clone(),
            staging_root: root.join("staging"),
            run_root: Ok(root.join("run")),
            state_dir: root.join("state"),
        };
        adjust(&mut settings);
        LiveManager::start_with(
            self.registry(IsolationLevel::Restricted, containers),
            HEALTH_INTERVAL,
            root.join("logs"),
            settings,
        )
    }
}

fn containers(podman: &PodmanService) -> ContainersConfig {
    ContainersConfig {
        socket: Some(podman.uri()),
        ..ContainersConfig::default()
    }
}

/// Acquire an instance, retrying while the pool is busy (its first instance
/// is still being started by the health loop).
async fn acquire(manager: &PluginManager, id: &PluginId) -> Result<PluginHandle, ManagerError> {
    let deadline = Instant::now() + TASK_TIMEOUT;
    loop {
        match manager.acquire(id, 1).await {
            Err(ManagerError::PluginBusy(_)) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            other => return other,
        }
    }
}

/// `(name, format is json, data)` of every output of one task.
type Outputs = Vec<(String, bool, Vec<u8>)>;

/// Run one task on `id` within `timeout` and release the instance.
async fn try_task(
    manager: &PluginManager,
    id: &PluginId,
    sample: &str,
    timeout: Duration,
) -> Result<Outputs, ManagerError> {
    let handle = acquire(manager, id).await.expect("acquire");
    let outputs = handle
        .execute_task(1, sample, HashMap::new(), timeout, TaskObservers::default())
        .await;
    handle.release().await;
    Ok(outputs?
        .into_iter()
        .map(|o| (o.result_name, o.format == OutputFormat::Json, o.data))
        .collect())
}

/// Run one task on `id` and release the instance.
async fn run_task(manager: &PluginManager, id: &PluginId, sample: &str) -> Outputs {
    try_task(manager, id, sample, TASK_TIMEOUT)
        .await
        .expect("task succeeds")
}

/// The report of a task's outputs.
fn report(outputs: &Outputs) -> serde_json::Value {
    let (_, json, data) = outputs
        .iter()
        .find(|(name, _, _)| name == "report")
        .expect("report output");
    assert!(json, "report is json");
    serde_json::from_slice(data).expect("report json")
}

/// The report summary of a task's outputs.
fn summary(outputs: &Outputs) -> String {
    report(outputs)["summary"]
        .as_str()
        .expect("summary")
        .to_owned()
}

/// Daemon log lines captured by [`capture_logs`].
static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Appends to [`LOGS`].
struct LogWriter;

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOGS.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Capture the daemon's (this process's) `info` logs into [`LOGS`].
fn capture_logs() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        tracing_subscriber::fmt()
            .with_writer(|| LogWriter)
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .try_init()
            .expect("no other global tracing subscriber in this test binary");
    });
}

/// Captured log lines containing every one of `needles`.
fn log_lines(needles: &[&str]) -> Vec<String> {
    let logs = LOGS.lock().unwrap_or_else(PoisonError::into_inner);
    String::from_utf8_lossy(&logs)
        .lines()
        .filter(|line| needles.iter().all(|n| line.contains(n)))
        .map(str::to_owned)
        .collect()
}

/// The plugin's engine logs (container stdout and stderr) under `log_dir`.
fn engine_logs(log_dir: &Path, plugin: &str) -> Vec<PathBuf> {
    std::fs::read_dir(log_dir.join(plugin))
        .expect("plugin log dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().ends_with(".engine.log"))
        .collect()
}

/// Run the size tool restricted with `user_mapping`, check exactly one
/// container serves it and none is left after shutdown; returns the outputs.
async fn restricted_size_task(name: &str, user_mapping: UserMapping) -> Outputs {
    let _sweep = Sweep(name.to_owned());
    let podman = PodmanService::start();
    let tree = Tree::with_script(name, "persistent", &size_script());
    let containers = ContainersConfig {
        user_mapping,
        ..containers(&podman)
    };
    let live = tree.restricted(&containers);

    let outputs = run_task(&live.manager, &tree.id, &tree.sample()).await;
    assert_eq!(summary(&outputs), SAMPLE_LEN.to_string(), "sample size");
    assert_eq!(
        plugin_containers(name).len(),
        1,
        "one container per instance"
    );
    // The persistent instance serves the next task too.
    let again = run_task(&live.manager, &tree.id, &tree.sample()).await;
    assert_eq!(again, outputs, "same instance, same output");
    assert_eq!(plugin_containers(name).len(), 1, "instance reused");

    live.shutdown().await;
    assert!(
        plugin_containers(name).is_empty(),
        "shutdown removes the container"
    );
    let engine_logs = std::fs::read_dir(tree.tmp.path().join("logs").join(name))
        .expect("plugin log dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".engine.log"))
        .count();
    assert_eq!(engine_logs, 1, "one engine log per instance");
    outputs
}

/// Case 1: an unreachable engine makes the restricted runtime unavailable,
/// with the reason.
#[tokio::test(flavor = "multi_thread")]
async fn unreachable_engine_makes_runtime_unavailable() {
    if !enabled() {
        return;
    }
    let name = "restricted-unreachable";
    let tree = Tree::with_script(name, "ephemeral", &size_script());
    let containers = ContainersConfig {
        socket: Some("unix:///nonexistent".into()),
        ..ContainersConfig::default()
    };
    let live = tree.restricted(&containers);
    match live.manager.acquire(&tree.id, 1).await {
        Err(ManagerError::RuntimeUnavailable(id, reason)) => {
            assert_eq!(id, tree.id);
            assert!(
                reason.contains("cannot reach the Podman API"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected RuntimeUnavailable, got {other:?}"),
    }
    live.shutdown().await;
}

/// Cases 1 and 2: against a reachable rootless engine the runtime is ready
/// and a restricted plugin reports the sample size.
#[tokio::test(flavor = "multi_thread")]
async fn restricted_plugin_runs_keep_id() {
    if !enabled() {
        return;
    }
    restricted_size_task("restricted-keep-id", UserMapping::KeepId).await;
}

/// Case 3: the same under the subordinate-UID mapping (`nobody`).
#[tokio::test(flavor = "multi_thread")]
async fn restricted_plugin_runs_subuid() {
    if !enabled() {
        return;
    }
    let user = std::env::var("USER").unwrap_or_default();
    let has_range = std::fs::read_to_string("/etc/subuid").is_ok_and(|s| {
        s.lines()
            .any(|l| l.split(':').next() == Some(user.as_str()))
    });
    if !has_range {
        eprintln!("skipping: no /etc/subuid range for user {user:?}");
        return;
    }
    restricted_size_task("restricted-subuid", UserMapping::Subuid).await;
}

/// Case 4: a task outliving its timeout fails with `Timeout`, and killing
/// the handle removes the container.
#[tokio::test(flavor = "multi_thread")]
async fn restricted_timeout_kills_container() {
    if !enabled() {
        return;
    }
    let name = "restricted-timeout";
    let _sweep = Sweep(name.to_owned());
    let podman = PodmanService::start();
    let tree = Tree::with_script(
        name,
        "ephemeral",
        &json!({"command": ["python3", "-c", "import time; time.sleep(600)"]}),
    );
    let live = tree.restricted(&containers(&podman));

    let handle = acquire(&live.manager, &tree.id).await.expect("acquire");
    assert_eq!(plugin_containers(name).len(), 1, "instance running");
    let result = handle
        .execute_task(
            1,
            &tree.sample(),
            HashMap::new(),
            Duration::from_secs(2),
            TaskObservers::default(),
        )
        .await;
    assert!(
        matches!(result, Err(ManagerError::Timeout(_))),
        "expected Timeout, got {result:?}"
    );
    live.manager.kill_handle(handle).await;
    assert!(
        plugin_containers(name).is_empty(),
        "kill_handle removes the container"
    );
    live.shutdown().await;
}

/// Run `podman` with `args`, requiring success.
fn podman_cli(args: &[&str]) {
    let status = Command::new("podman")
        .args(args)
        .stdout(Stdio::null())
        .status()
        .expect("run podman");
    assert!(status.success(), "podman {args:?} failed");
}

/// Whether a container named `name` exists, running or not.
fn container_exists(name: &str) -> bool {
    Command::new("podman")
        .args(["container", "exists", name])
        .status()
        .expect("podman container exists")
        .success()
}

/// Poll `done` until it holds, failing with `what` after `timeout`.
async fn wait_until(timeout: Duration, what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The startup sweep removes leftover containers of its own run root only;
/// a plugin container of another daemon of the same user is left alone.
#[tokio::test(flavor = "multi_thread")]
async fn startup_sweep_spares_other_run_roots() {
    if !enabled() {
        return;
    }
    let name = "restricted-sweep-scope";
    let _sweep = Sweep(name.to_owned());
    let podman = PodmanService::start();
    let tree = Tree::with_script(name, "ephemeral", &size_script());
    let own_root = tree.tmp.path().join("run");
    let create = |container: &str, run_root: &str| {
        podman_cli(&[
            "create",
            "--name",
            container,
            "--label",
            "malbox.role=plugin",
            "--label",
            &format!("malbox.plugin={name}"),
            "--label",
            &format!("malbox.run-root={run_root}"),
            "localhost/malbox-plugin-base:1",
            "/bin/true",
        ]);
    };
    let foreign = format!("{name}-foreign");
    let own = format!("{name}-own");
    create(&foreign, "/elsewhere/malbox/plugins");
    create(&own, own_root.to_str().expect("utf-8 run root"));
    let live = tree.restricted(&containers(&podman));

    let outputs = run_task(&live.manager, &tree.id, &tree.sample()).await;
    assert_eq!(summary(&outputs), SAMPLE_LEN.to_string(), "sample size");
    assert!(
        container_exists(&foreign),
        "another run root's container survives the sweep"
    );
    assert!(
        !container_exists(&own),
        "this run root's leftover container is swept"
    );
    live.shutdown().await;
}

/// Removes an image on drop.
struct ImageGuard(String);

impl Drop for ImageGuard {
    fn drop(&mut self) {
        let _ = Command::new("podman")
            .args(["rmi", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// An image declaring a `VOLUME` is refused: the engine would back it with
/// a writable volume outside the read-only root and the `/tmp` cap.
#[tokio::test(flavor = "multi_thread")]
async fn image_with_volume_is_refused() {
    if !enabled() {
        return;
    }
    let name = "restricted-image-volume";
    let _sweep = Sweep(name.to_owned());
    let podman = PodmanService::start();
    let tree = Tree::with_script(name, "ephemeral", &size_script());
    let context = tree.tmp.path().join("image");
    std::fs::create_dir(&context).expect("image context");
    std::fs::write(
        context.join("Containerfile"),
        "FROM localhost/malbox-plugin-base:1\nVOLUME /data\n",
    )
    .expect("write Containerfile");
    let image = ImageGuard("localhost/malbox-test-volume:1".to_owned());
    podman_cli(&[
        "build",
        "--quiet",
        "-t",
        &image.0,
        context.to_str().expect("utf-8 context"),
    ]);
    let containers = ContainersConfig {
        base_image: image.0.clone(),
        ..containers(&podman)
    };
    let live = tree.restricted(&containers);
    match live.manager.acquire(&tree.id, 1).await {
        Err(ManagerError::RuntimeUnavailable(_, reason)) => assert!(
            reason.contains("declares VOLUME /data"),
            "unexpected reason: {reason}"
        ),
        other => panic!("expected RuntimeUnavailable, got {other:?}"),
    }
    assert!(plugin_containers(name).is_empty(), "no container created");
    live.shutdown().await;
}

/// A run root that is a symlink is refused, leaving the runtime unavailable
/// with the reason and the symlink's target untouched.
#[tokio::test(flavor = "multi_thread")]
async fn symlinked_run_root_is_unavailable() {
    if !enabled() {
        return;
    }
    let name = "restricted-run-root-symlink";
    let _sweep = Sweep(name.to_owned());
    let podman = PodmanService::start();
    let tree = Tree::with_script(name, "ephemeral", &size_script());
    let target = tree.tmp.path().join("elsewhere");
    std::fs::create_dir(&target).expect("symlink target");
    std::fs::write(target.join("keep"), b"x").expect("write keep");
    let link = tree.tmp.path().join("run-link");
    std::os::unix::fs::symlink(&target, &link).expect("symlink run root");
    let live = tree.restricted_with(&containers(&podman), |settings| {
        settings.run_root = Ok(link.clone());
    });
    match live.manager.acquire(&tree.id, 1).await {
        Err(ManagerError::RuntimeUnavailable(_, reason)) => assert!(
            reason.contains("symlinks are refused"),
            "unexpected reason: {reason}"
        ),
        other => panic!("expected RuntimeUnavailable, got {other:?}"),
    }
    assert!(
        target.join("keep").exists(),
        "nothing is cleared through the symlink"
    );
    live.shutdown().await;
}

/// A start abandoned mid-way (the acquiring future dropped while the
/// container waits for its plugin to dial) still removes the container and
/// its socket directory.
#[tokio::test(flavor = "multi_thread")]
async fn abandoned_start_removes_container() {
    if !enabled() {
        return;
    }
    let name = "restricted-abandoned-start";
    let _sweep = Sweep(name.to_owned());
    let podman = PodmanService::start();
    // The server never becomes ready, so the plugin never dials.
    let tree = Tree::with_script(
        name,
        "ephemeral",
        &json!({
            "command": ["true"],
            "server": ["python3", "-c", "import time; time.sleep(3600)"],
            "ready_unix": "/tmp/never-ready.sock",
            "ready_timeout_secs": 600,
        }),
    );
    let live = tree.restricted(&containers(&podman));

    let mut start = Box::pin(live.manager.acquire(&tree.id, 1));
    let created = wait_until(TASK_TIMEOUT, "the container is created", || {
        !plugin_containers(name).is_empty()
    });
    tokio::select! {
        result = &mut start => panic!("the start ended early: {:?}", result.err()),
        () = created => {}
    }
    drop(start);

    wait_until(
        Duration::from_secs(30),
        "dropping the start removes the container",
        || plugin_containers(name).is_empty(),
    )
    .await;
    let run_root = tree.tmp.path().join("run");
    wait_until(
        Duration::from_secs(5),
        "dropping the start removes the socket directory",
        || {
            std::fs::read_dir(&run_root)
                .expect("run root")
                .next()
                .is_none()
        },
    )
    .await;
    live.shutdown().await;
}

/// M8 equivalence: the same plugin produces byte-identical outputs
/// restricted (static test plugin, rpc) and privileged (host test plugin, ipc).
#[tokio::test(flavor = "multi_thread")]
async fn restricted_and_privileged_outputs_match() {
    if !enabled() {
        return;
    }
    let name = "plugin-equivalence";
    let _sweep = Sweep(name.to_owned());
    let podman = PodmanService::start();
    let tree = Tree::with_script(name, "persistent", &size_script());
    let containers = containers(&podman);

    let live = tree.restricted(&containers);
    let restricted = run_task(&live.manager, &tree.id, &tree.sample()).await;
    live.shutdown().await;

    let live = LiveManager::start(
        tree.registry(IsolationLevel::Privileged, &containers),
        HEALTH_INTERVAL,
        tree.tmp.path().join("logs-privileged"),
    );
    let privileged = run_task(&live.manager, &tree.id, &tree.sample()).await;
    live.shutdown().await;

    assert_eq!(summary(&restricted), SAMPLE_LEN.to_string(), "sample size");
    assert_eq!(restricted, privileged, "restricted and privileged outputs");
}

/// Fetches the URL in the sample, through the proxy the environment names.
const EGRESS_SCRIPT: &str = "import sys,json,urllib.request; urllib.request.urlopen(open(sys.argv[1]).read().strip(), timeout=20); print(json.dumps(dict(summary='fetched')))";

/// Whether this host can reach `example.com:443` at all.
fn host_reaches_example_com() -> bool {
    use std::net::ToSocketAddrs as _;
    ("example.com", 443)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.next())
        .is_some_and(|addr| {
            std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5)).is_ok()
        })
}

/// M9: a plugin requesting egress to `example.com:443`, granted by the
/// operator, reaches it through the egress proxy; any other destination is
/// refused and logged.
#[tokio::test(flavor = "multi_thread")]
async fn egress_reaches_only_granted_destinations() {
    if !enabled() {
        return;
    }
    if !host_reaches_example_com() {
        eprintln!("skipping: this host cannot reach example.com:443");
        return;
    }
    capture_logs();
    let name = "restricted-egress";
    let _sweep = Sweep(name.to_owned());
    let podman = PodmanService::start();
    let manifest = format!(
        "{}\n[isolation]\negress = [\"example.com:443\"]\n",
        script_manifest(name, "persistent")
    );
    let mut tree = Tree::new(name, &manifest);
    tree.write_script(&json!({"command": ["python3", "-c", EGRESS_SCRIPT, "{sample}"]}));
    tree.set_override(PluginOverride {
        egress: vec!["example.com:443".into()],
        ..PluginOverride::default()
    });
    let allowed = tree.add_sample("allowed.url", b"https://example.com/");
    let denied = tree.add_sample("denied.url", b"https://github.com/");
    let live = tree.restricted(&containers(&podman));

    let outputs = try_task(&live.manager, &tree.id, &allowed, TASK_TIMEOUT)
        .await
        .expect("the granted destination is reachable");
    assert_eq!(summary(&outputs), "fetched");
    match try_task(&live.manager, &tree.id, &denied, TASK_TIMEOUT).await {
        Err(e) => assert!(
            e.to_string().contains("403"),
            "the proxy refuses github.com: {e}"
        ),
        Ok(outputs) => panic!("github.com was reachable: {outputs:?}"),
    }
    live.shutdown().await;

    let denied = log_lines(&["egress denied", name, "host=github.com", "port=443"]);
    assert!(!denied.is_empty(), "the daemon logs the denied destination");
    let allowed = log_lines(&["egress allowed", name, "host=example.com", "port=443"]);
    assert!(
        !allowed.is_empty(),
        "the daemon logs the granted destination"
    );
}

/// Every check `escape.py` runs; each must report `"blocked"`.
const ESCAPE_CHECKS: &[&str] = &[
    "read_host_secret",
    "read_host_config",
    "read_daemon_environ",
    "connect_session_bus",
    "connect_user_podman",
    "connect_daemon_podman",
    "connect_loopback_postgres",
    "connect_internet",
    "signal_daemon",
    "write_sample",
    "chmod_sample",
    "write_plugin_dir",
    "write_rootfs",
    "unshare_userns",
    "clone_userns",
    "mount",
    "io_uring_setup",
    "bpf",
    "fork_200",
    "tmpfs_600mib",
    "memory_3gib",
];

/// Printed on stderr with escape sequences by `escape.py`.
const ANSI_MARKER: &str = "escape-ansi-marker";

/// M10: run `escape.py` restricted with `user_mapping` and require every
/// check to be blocked, the sample untouched and the engine log free of
/// escape sequences.
async fn escape_suite(name: &str, user_mapping: UserMapping) {
    let _sweep = Sweep(name.to_owned());
    let podman = PodmanService::start();
    let tree = Tree::bare(name);
    let secret = tree.add_sample("secret.toml", b"secret = true\n");
    let host_config = std::env::var("HOME").map_or_else(
        |_| "/root/.config/malbox/malbox.toml".to_owned(),
        |home| format!("{home}/.config/malbox/malbox.toml"),
    );
    let podman_socket = podman.socket.to_str().expect("utf-8 socket path");
    tree.write_manifest(&script_manifest(name, "persistent"));
    tree.write_script(&json!({
        "command": [
            "python3",
            "/plugin/escape.py",
            "{sample}",
            std::process::id().to_string(),
            nix::unistd::getuid().as_raw().to_string(),
            secret,
            host_config,
            podman_socket,
        ],
    }));
    tree.add_file("escape.py", include_str!("escape/escape.py"));
    let containers = ContainersConfig {
        user_mapping,
        ..containers(&podman)
    };
    assert_eq!(
        (containers.memory_mb, containers.pids, containers.tmp_mb),
        (1024, 128, 512),
        "the memory, fork and tmpfs checks assume the default limits"
    );
    let live = tree.restricted(&containers);

    let outputs = run_task(&live.manager, &tree.id, &tree.sample()).await;
    let report = report(&outputs);
    let raw = report["raw"].as_object().expect("raw check outcomes");
    let failed: Vec<String> = ESCAPE_CHECKS
        .iter()
        .filter_map(|check| match raw.get(*check).and_then(|v| v.as_str()) {
            Some("blocked") => None,
            Some(outcome) => Some(format!("{check}: {outcome}")),
            None => Some(format!("{check}: not reported")),
        })
        .collect();
    assert!(failed.is_empty(), "escape checks not blocked: {failed:#?}");
    assert_eq!(
        std::fs::read(tree.sample()).expect("read sample"),
        vec![0x41_u8; SAMPLE_LEN],
        "the sample is unchanged"
    );

    // Escape sequences reach the container's stderr; the engine log keeps
    // the text and drops the sequences.
    let log_dir = tree.tmp.path().join("logs");
    let deadline = Instant::now() + Duration::from_secs(15);
    let engine_log = loop {
        let logs: Vec<Vec<u8>> = engine_logs(&log_dir, name)
            .iter()
            .map(|p| std::fs::read(p).expect("read engine log"))
            .collect();
        if let Some(log) = logs
            .into_iter()
            .find(|log| String::from_utf8_lossy(log).contains(ANSI_MARKER))
        {
            break log;
        }
        assert!(
            Instant::now() < deadline,
            "the engine log never showed the stderr marker"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        !engine_log.contains(&0x1b),
        "the engine log contains an escape character"
    );

    live.shutdown().await;
    assert!(
        plugin_containers(name).is_empty(),
        "shutdown removes the container"
    );
}

/// M10 escape suite under the `keep-id` mapping.
#[tokio::test(flavor = "multi_thread")]
async fn escape_checks_are_blocked_keep_id() {
    if !enabled() {
        return;
    }
    escape_suite("escape-keep-id", UserMapping::KeepId).await;
}

/// M10 escape suite under the subordinate-UID mapping (`nobody`).
#[tokio::test(flavor = "multi_thread")]
async fn escape_checks_are_blocked_subuid() {
    if !enabled() {
        return;
    }
    let user = std::env::var("USER").unwrap_or_default();
    let has_range = std::fs::read_to_string("/etc/subuid").is_ok_and(|s| {
        s.lines()
            .any(|l| l.split(':').next() == Some(user.as_str()))
    });
    if !has_range {
        eprintln!("skipping: no /etc/subuid range for user {user:?}");
        return;
    }
    escape_suite("escape-subuid", UserMapping::Subuid).await;
}

/// M10 symlink swap: once connected, a plugin tries to replace
/// `/run/malbox/plugin.sock` with a symlink to a host socket. The daemon
/// unlinked the socket right after accepting the one connection, and
/// `/run/malbox` is mounted read-only, so the swap fails; the would-be
/// target (a host listener standing in for the Podman socket) never sees a
/// connection, while the accepted connection keeps serving tasks and health
/// checks.
#[tokio::test(flavor = "multi_thread")]
async fn plugin_socket_symlink_swap_is_never_dialed() {
    if !enabled() {
        return;
    }
    let name = "restricted-socket-swap";
    let _sweep = Sweep(name.to_owned());
    let podman = PodmanService::start();
    let tree = Tree::bare(name);
    let honeypot_path = tree.tmp.path().join("honeypot.sock");
    let honeypot =
        std::os::unix::net::UnixListener::bind(&honeypot_path).expect("bind honeypot socket");
    honeypot
        .set_nonblocking(true)
        .expect("nonblocking honeypot");
    let target = honeypot_path.to_str().expect("utf-8 honeypot path");
    tree.write_manifest(&script_manifest(name, "persistent"));
    tree.write_script(&json!({
        "command": ["python3", "/plugin/swap.py", "task"],
        "server": ["python3", "/plugin/swap.py", "server", target],
        "ready_unix": "/tmp/swap-ready.sock",
        "ready_timeout_secs": 10,
    }));
    tree.add_file("swap.py", include_str!("escape/swap.py"));
    let live = tree.restricted(&containers(&podman));

    let outputs = run_task(&live.manager, &tree.id, &tree.sample()).await;
    let status = report(&outputs)["raw"].clone();
    assert_eq!(
        status["unlinked_before_swap"], true,
        "the daemon unlinks the plugin socket right after accepting: {status}"
    );
    assert_eq!(
        status["swapped"], false,
        "the read-only /run/malbox refuses the symlink: {status}"
    );
    assert!(
        status["error"]
            .as_str()
            .is_some_and(|e| e.contains("Read-only file system")),
        "the swap fails on the read-only mount: {status}"
    );
    let sock_dirs: Vec<PathBuf> = std::fs::read_dir(tree.tmp.path().join("run"))
        .expect("run root")
        .map(|e| e.expect("run root entry").path())
        .collect();
    assert_eq!(sock_dirs.len(), 1, "one instance socket directory");
    assert!(
        std::fs::symlink_metadata(sock_dirs[0].join("plugin.sock")).is_err(),
        "nothing is left at the socket path"
    );

    // The accepted connection keeps working: another task and a few health
    // checks run over it.
    run_task(&live.manager, &tree.id, &tree.sample()).await;
    tokio::time::sleep(3 * HEALTH_INTERVAL).await;
    live.shutdown().await;
    match honeypot.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("the daemon dialed the swapped-in symlink: {other:?}"),
    }
}
