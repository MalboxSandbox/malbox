//! Restricted runtime: host plugins in hardened rootless-Podman containers.
//!
//! A restricted instance is a container with no network, a read-only root,
//! no capabilities and a malbox seccomp profile. The daemon listens on a
//! unix socket bind-mounted into the container; the plugin dials it once and
//! the daemon becomes the gRPC client of its `PluginService`. Samples are
//! staged per task into a read-only `/in` mount.

use std::collections::HashMap;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bollard::Docker;
use bollard::query_parameters::{
    CreateContainerOptions, KillContainerOptions, LogsOptions, RemoveContainerOptions,
};
use futures::StreamExt as _;
use malbox_config::plugins::{ContainersConfig, UserMapping};
use malbox_container::{Engine, HardenedSpec, SpecUser, seccomp, tolerate};
use malbox_plugin_transport::api::check_compatible;
use malbox_plugin_transport::env;
use malbox_plugin_transport::messages::events::Event;
use tokio::net::UnixListener;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::manager::egress::{self, EgressHandle};
use crate::manager::error::{ManagerError, Result};
use crate::manager::instance::StopMode;
use crate::manager::log_router;
use crate::registry::types::{ContainerLaunch, ImageRef, PluginEntry, PluginId};
use crate::transport::daemon::{GrpcClient, LogReplay, ShutdownMode};

/// Label marking every container the restricted runtime creates.
const ROLE_LABEL: &str = "malbox.role";
/// Value of [`ROLE_LABEL`] for plugin containers.
const ROLE_PLUGIN: &str = "plugin";
/// Label holding the run root of the daemon that created a container; the
/// startup sweep removes only containers carrying its own, never those of
/// another daemon or test of the same user.
const RUN_ROOT_LABEL: &str = "malbox.run-root";
/// Socket the plugin dials, inside the container.
const CONTAINER_PLUGIN_SOCKET: &str = "/run/malbox/plugin.sock";
/// Egress proxy socket, inside the container.
const CONTAINER_EGRESS_SOCKET: &str = "/run/malbox/egress.sock";
/// Stash directory of large results, inside the container's `/tmp`.
const CONTAINER_STASH_DIR: &str = "/tmp/malbox/stash";
/// How long a started container has to dial the daemon.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the plugin has to answer `Initialize`.
const INITIALIZE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the trial container may run during preflight.
const TRIAL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a graceful stop waits for the plugin's `Shutdown` answer.
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// Engine log lines quoted in a failed-start error.
const START_FAILURE_LOG_LINES: &str = "20";
/// Longest engine log line kept, in bytes.
const ENGINE_LOG_LINE_CAP: usize = 4096;
/// Bytes of a single line buffered before the rest of it is discarded;
/// leaves room for escape sequences stripped from a capped line.
const ENGINE_LOG_PENDING_CAP: usize = 4 * ENGINE_LOG_LINE_CAP;
/// Engine log bytes written per instance before it is truncated.
const ENGINE_LOG_CAP: u64 = 16 * 1024 * 1024;
/// Final line of a truncated engine log.
const ENGINE_LOG_TRUNCATED: &str = "[malbox] engine log truncated";

/// Host-side settings of the restricted runtime.
#[derive(Debug, Clone)]
pub struct RestrictedSettings {
    /// `[plugins.containers]`: engine socket, runtime, user mapping, base
    /// image and resource caps.
    pub containers: ContainersConfig,
    /// Root of the per-instance sample staging directories.
    pub staging_root: PathBuf,
    /// Root of the per-instance socket directories, or why no private one
    /// exists; the restricted runtime is unavailable then.
    pub run_root: std::result::Result<PathBuf, String>,
    /// Where the seccomp profile is written.
    pub state_dir: PathBuf,
}

/// Whether the restricted runtime has been checked, and its outcome.
pub(crate) enum RestrictedState {
    /// Not checked yet; the next restricted spawn runs the preflight.
    Unchecked,
    /// Preflight passed.
    Ready(Arc<ContainerRuntime>),
    /// Preflight failed for this reason.
    Unavailable(String),
}

/// A preflighted rootless engine able to run restricted plugins.
pub(crate) struct ContainerRuntime {
    engine: Engine,
    settings: RestrictedSettings,
    /// Root of the per-instance socket directories.
    run_root: PathBuf,
    /// Pinned reference of the base image.
    base_pinned: String,
    /// Host path of the malbox seccomp profile.
    seccomp_profile: PathBuf,
}

/// A running restricted plugin container and everything it owns on the host.
pub(crate) struct ContainerInstance {
    runtime: Arc<ContainerRuntime>,
    /// Container name.
    container: String,
    /// Short random id, unique per instance.
    instance_id: String,
    /// Directory bind-mounted at `/run/malbox`.
    sock_dir: PathBuf,
    /// Directory bind-mounted read-only at `/in`.
    staging: PathBuf,
    /// The container user is not the daemon user, so staged files and
    /// sockets must be world-accessible.
    subuid: bool,
    /// Egress proxy, when the plugin was granted egress.
    egress: Option<EgressHandle>,
    /// Log consumers and the event forwarder.
    tasks: Vec<JoinHandle<()>>,
    /// Container and directories are gone; dropping it has nothing to do.
    torn_down: bool,
}

/// A sample hard-linked or copied into an instance's staging directory;
/// dropping it removes the staged copy.
pub(crate) struct StagedSample {
    dir: PathBuf,
    /// The sample's path inside the container.
    pub(crate) container_path: String,
}

impl Drop for StagedSample {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            warn!(dir = %self.dir.display(), error = %e, "failed to remove staged sample");
        }
    }
}

impl ContainerRuntime {
    /// Check that restricted plugins can run on this host and prepare it.
    ///
    /// Connects to the rootless engine, checks the runtime class, pins the
    /// base image, writes the seccomp profile, creates the private run and
    /// staging roots, sweeps containers and directories left by an earlier
    /// daemon, and runs a trial container with the configured limits.
    ///
    /// # Errors
    ///
    /// A human-readable reason when any check fails.
    pub(crate) async fn preflight(
        settings: &RestrictedSettings,
    ) -> std::result::Result<Self, String> {
        let containers = &settings.containers;
        let run_root = settings.run_root.clone()?;
        let uri = containers
            .socket_uri()
            .map_err(|e| format!("cannot locate the Podman socket: {e}"))?;
        let unreachable = |e: &dyn std::fmt::Display| {
            format!(
                "cannot reach the Podman API at {uri}: {e} (enable it with: systemctl --user enable --now podman.socket)"
            )
        };
        let engine = Engine::connect(&uri).await.map_err(|e| unreachable(&e))?;
        let info = engine.info().await.map_err(|e| unreachable(&e))?;
        if !info.rootless {
            return Err(format!(
                "engine at {uri} is not rootless; restricted plugins never run on a rootful engine"
            ));
        }
        let base_pinned = engine
            .ensure_image(&containers.base_image)
            .await
            .map_err(|e| format!("base image {} unavailable: {e}", containers.base_image))?;
        check_no_volumes(engine.docker(), &base_pinned)
            .await
            .map_err(|e| format!("base image {}: {e}", containers.base_image))?;

        let seccomp_profile = std::fs::create_dir_all(&settings.state_dir)
            .and_then(|()| seccomp::write_profile(&settings.state_dir))
            .map_err(|e| {
                format!(
                    "cannot write the seccomp profile to {}: {e}",
                    settings.state_dir.display()
                )
            })?;
        for root in [&run_root, &settings.staging_root] {
            private_dir(root).map_err(|e| format!("{}: {e}", root.display()))?;
        }

        let runtime = Self {
            engine,
            settings: settings.clone(),
            run_root,
            base_pinned,
            seccomp_profile,
        };
        let removed = runtime
            .engine
            .remove_by_label(RUN_ROOT_LABEL, &runtime.run_root_label())
            .await
            .map_err(|e| format!("cannot remove leftover plugin containers: {e}"))?;
        if removed > 0 {
            info!(removed, "removed leftover restricted plugin containers");
        }
        for root in [&runtime.run_root, &settings.staging_root] {
            clear_dir(root).map_err(|e| format!("cannot clear {}: {e}", root.display()))?;
        }

        runtime
            .trial()
            .await
            .map_err(|e| format!("trial restricted container failed: {e}"))?;
        info!(engine = %uri, base_image = %runtime.base_pinned, "restricted plugin runtime ready");
        Ok(runtime)
    }

    /// Value of [`RUN_ROOT_LABEL`] on this runtime's containers.
    fn run_root_label(&self) -> String {
        self.run_root.display().to_string()
    }

    /// Labels every container of this runtime carries.
    fn labels(&self) -> HashMap<String, String> {
        HashMap::from([
            (ROLE_LABEL.to_string(), ROLE_PLUGIN.to_string()),
            (RUN_ROOT_LABEL.to_string(), self.run_root_label()),
        ])
    }

    /// Run `/bin/true` in the base image under the full hardening and
    /// limits, proving user mapping, cgroup delegation and the seccomp
    /// profile work.
    async fn trial(&self) -> std::result::Result<(), String> {
        let spec = self.spec(
            format!("malbox-plugin-trial-{}", short_id()),
            self.base_pinned.clone(),
            Some(vec!["/bin/true".into()]),
            Vec::new(),
            self.labels(),
            Vec::new(),
            self.settings.containers.memory_mb,
            self.settings.containers.cpus,
            self.settings.containers.pids,
            self.settings.containers.tmp_mb,
        );
        let docker = self.engine.docker();
        docker
            .create_container(
                Some(CreateContainerOptions {
                    name: Some(spec.name.clone()),
                    ..Default::default()
                }),
                spec.create_body(),
            )
            .await
            .map_err(|e| e.to_string())?;
        let outcome = tokio::time::timeout(TRIAL_TIMEOUT, async {
            docker
                .start_container(&spec.name, None)
                .await
                .map_err(|e| e.to_string())?;
            wait_exit(docker, &spec.name).await
        })
        .await;
        remove_container(docker, &spec.name).await;
        match outcome {
            Err(_) => Err(format!("did not exit within {}s", TRIAL_TIMEOUT.as_secs())),
            Ok(Err(e)) => Err(e),
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(code)) => Err(format!("/bin/true exited with {code}")),
        }
    }

    /// A hardened spec with this runtime's user mapping, OCI runtime and
    /// seccomp profile.
    #[expect(
        clippy::too_many_arguments,
        reason = "every per-container field of the spec"
    )]
    fn spec(
        &self,
        name: String,
        image: String,
        entrypoint: Option<Vec<String>>,
        env: Vec<String>,
        labels: HashMap<String, String>,
        binds: Vec<String>,
        memory_mb: u32,
        cpus: u32,
        pids: u32,
        tmp_mb: u32,
    ) -> HardenedSpec {
        let containers = &self.settings.containers;
        HardenedSpec {
            name,
            image,
            entrypoint,
            env,
            labels,
            binds,
            memory_mb,
            cpus,
            pids,
            tmp_mb,
            user: match containers.user_mapping {
                UserMapping::KeepId => SpecUser::KeepId,
                UserMapping::Subuid => SpecUser::Nobody,
            },
            seccomp_profile: self.seccomp_profile.clone(),
        }
    }

    /// Start a restricted instance of `entry` and connect to it.
    ///
    /// Returns the instance, the gRPC client of its `PluginService` and the
    /// path of its plugin log. Every event received on `events` is delivered
    /// to the plugin until the instance stops. Whatever was created is torn
    /// down again when starting fails.
    ///
    /// # Errors
    ///
    /// [`ManagerError::SpawnFailed`] when the container cannot be created or
    /// the plugin does not connect and answer `Initialize` in time,
    /// [`ManagerError::IncompatibleApi`] when it announces an unsupported
    /// plugin API, [`ManagerError::ExecutionFailed`] when it reports a failed
    /// initialization, and [`ManagerError::Transport`] when the connection
    /// cannot be set up.
    pub(crate) async fn start(
        self: &Arc<Self>,
        entry: &Arc<PluginEntry>,
        launch: &ContainerLaunch,
        log_dir: &Path,
        events: broadcast::Receiver<Event>,
    ) -> Result<(ContainerInstance, GrpcClient, Option<PathBuf>)> {
        let instance_id = short_id();
        let mut instance = ContainerInstance {
            runtime: Arc::clone(self),
            container: format!("malbox-plugin-{}-{instance_id}", entry.id),
            sock_dir: self.run_root.join(&instance_id),
            staging: self.settings.staging_root.join(&instance_id),
            instance_id,
            subuid: self.settings.containers.user_mapping == UserMapping::Subuid,
            egress: None,
            tasks: Vec::new(),
            torn_down: false,
        };
        match self
            .launch(&mut instance, entry, launch, log_dir, events)
            .await
        {
            Ok((client, log_path)) => Ok((instance, client, log_path)),
            Err(e) => {
                instance.teardown().await;
                Err(e)
            }
        }
    }

    /// Create the instance's directories, container and connection; see
    /// [`start`](Self::start).
    async fn launch(
        &self,
        instance: &mut ContainerInstance,
        entry: &Arc<PluginEntry>,
        launch: &ContainerLaunch,
        log_dir: &Path,
        events: broadcast::Receiver<Event>,
    ) -> Result<(GrpcClient, Option<PathBuf>)> {
        let id = &entry.id;
        let spawn_failed = |what: &str, e: &dyn std::fmt::Display| {
            ManagerError::SpawnFailed(id.clone(), format!("{what}: {e}"))
        };
        let dir_mode = if instance.subuid { 0o755 } else { 0o700 };
        for dir in [&instance.sock_dir, &instance.staging] {
            create_dir_mode(dir, dir_mode)
                .map_err(|e| spawn_failed(&dir.display().to_string(), &e))?;
        }
        let socket = instance.sock_dir.join("plugin.sock");
        let listener = UnixListener::bind(&socket)
            .map_err(|e| spawn_failed("binding the plugin socket", &e))?;
        if instance.subuid {
            std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666))
                .map_err(|e| spawn_failed("opening the plugin socket", &e))?;
        }
        let spec = self.container_spec(instance, entry, launch)?;

        let docker = self.engine.docker();
        check_no_volumes(docker, &spec.image)
            .await
            .map_err(|e| ManagerError::SpawnFailed(id.clone(), e))?;
        docker
            .create_container(
                Some(CreateContainerOptions {
                    name: Some(spec.name.clone()),
                    ..Default::default()
                }),
                spec.create_body(),
            )
            .await
            .map_err(|e| spawn_failed("creating the container", &e))?;
        docker
            .start_container(&instance.container, None)
            .await
            .map_err(|e| spawn_failed("starting the container", &e))?;

        // A plugin that exits before dialing fails the start right away
        // instead of after the full connect timeout.
        let accepted = tokio::select! {
            accepted = tokio::time::timeout(CONNECT_TIMEOUT, listener.accept()) => {
                accepted.ok().and_then(std::result::Result::ok)
            }
            _ = wait_exit(docker, &instance.container) => None,
        };
        // No second connection is ever accepted, and nothing the plugin
        // later puts at the socket path is ever dialed.
        drop(listener);
        if let Err(e) = std::fs::remove_file(&socket) {
            debug!(plugin = %id, error = %e, "failed to unlink the plugin socket");
        }
        let Some((stream, _)) = accepted else {
            let tail = log_tail(docker, &instance.container).await;
            return Err(ManagerError::SpawnFailed(
                id.clone(),
                format!(
                    "plugin did not connect within {}s: {tail}",
                    CONNECT_TIMEOUT.as_secs()
                ),
            ));
        };

        let mut client = GrpcClient::from_unix_stream(stream).await?;
        initialize(&mut client, id).await?;

        let run_id = run_id();
        let log_path = match client.stream_logs(LogReplay::IncludeBuffered).await {
            Ok(stream) => {
                let (task, path) =
                    log_router::spawn_log_consumer(id.clone(), stream, log_dir, &run_id);
                instance.tasks.push(task);
                Some(path)
            }
            Err(e) => {
                warn!(plugin = %id, error = %e, "failed to start log stream (non-fatal)");
                None
            }
        };
        instance.tasks.push(tokio::spawn(consume_engine_log(
            docker.clone(),
            instance.container.clone(),
            log_dir
                .join(id.as_str())
                .join(format!("{run_id}.engine.log")),
            id.clone(),
        )));
        instance.tasks.push(tokio::spawn(forward_events(
            events,
            client.clone(),
            id.clone(),
        )));

        info!(plugin = %id, container = %instance.container, "restricted plugin instance started");
        Ok((client, log_path))
    }

    /// The container spec of `instance`: environment, binds, image, labels,
    /// limits. Starts the egress proxy when the plugin was granted egress.
    fn container_spec(
        &self,
        instance: &mut ContainerInstance,
        entry: &PluginEntry,
        launch: &ContainerLaunch,
    ) -> Result<HardenedSpec> {
        let id = &entry.id;
        let rc = &entry.runtime_config;
        let mut env_vars = vec![
            format!("{}={id}", env::PLUGIN_ID),
            format!("{}=rpc", env::PLUGIN_CHANNEL),
            format!("{}={CONTAINER_PLUGIN_SOCKET}", env::PLUGIN_SOCKET),
            format!("{}=/plugin", env::PLUGIN_DIR),
            format!("{}={}", env::LOG_FILTER, rc.log_filter),
            format!("{}={CONTAINER_STASH_DIR}", env::STASH_DIR),
            format!(
                "{}={}",
                env::STASH_THRESHOLD_BYTES,
                rc.stash_threshold_bytes
            ),
            format!("{}={}", env::STASH_TTL_SECS, rc.stash_ttl_secs),
            "HOME=/tmp".to_string(),
        ];
        if !launch.egress.is_empty() {
            let handle = egress::start(
                &instance.sock_dir.join("egress.sock"),
                launch.egress.clone(),
                id.clone(),
                instance.subuid,
            )
            .map_err(|e| {
                ManagerError::SpawnFailed(id.clone(), format!("starting the egress proxy: {e}"))
            })?;
            instance.egress = Some(handle);
            let proxy = format!("http://127.0.0.1:{}", env::EGRESS_FORWARDER_PORT);
            env_vars.push(format!("{}={CONTAINER_EGRESS_SOCKET}", env::EGRESS_SOCKET));
            for var in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"] {
                env_vars.push(format!("{var}={proxy}"));
            }
        }

        // Read-only: the plugin only connects to the sockets in it, and
        // nothing it could create there can break the host's cleanup.
        let binds = vec![
            format!("{}:/plugin:ro", entry.plugin_dir.display()),
            format!("{}:/in:ro", instance.staging.display()),
            format!("{}:/run/malbox:ro", instance.sock_dir.display()),
        ];
        let image = match &launch.image {
            ImageRef::Pinned(reference) => reference.clone(),
            ImageRef::Base => self.base_pinned.clone(),
        };
        let mut labels = self.labels();
        labels.extend([
            ("malbox.plugin".to_string(), id.to_string()),
            ("malbox.instance".to_string(), instance.instance_id.clone()),
        ]);
        Ok(self.spec(
            instance.container.clone(),
            image,
            launch.entrypoint.clone(),
            env_vars,
            labels,
            binds,
            launch.memory_mb,
            launch.cpus,
            launch.pids,
            launch.tmp_mb,
        ))
    }
}

impl ContainerInstance {
    /// Whether the container is still running.
    pub(crate) async fn is_running(&self) -> bool {
        self.runtime
            .engine
            .docker()
            .inspect_container(&self.container, None)
            .await
            .is_ok_and(|c| c.state.and_then(|s| s.running) == Some(true))
    }

    /// Make the sample at `sample` visible to the container as
    /// `/in/<task_id>/<name>`: hard-linked (copied across filesystems) when
    /// the container user is the daemon user, otherwise copied read-only for
    /// everyone.
    pub(crate) fn stage_sample(
        &self,
        task_id: i32,
        sample: &Path,
    ) -> std::io::Result<StagedSample> {
        let name = sample
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("sample");
        let dir = self.staging.join(task_id.to_string());
        if let Err(e) = std::fs::remove_dir_all(&dir)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e);
        }
        std::fs::create_dir(&dir)?;
        let staged = StagedSample {
            container_path: format!("/in/{task_id}/{name}"),
            dir,
        };
        let target = staged.dir.join(name);
        if self.subuid {
            std::fs::set_permissions(&staged.dir, std::fs::Permissions::from_mode(0o755))?;
            std::fs::copy(sample, &target)?;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o444))?;
        } else if std::fs::hard_link(sample, &target).is_err() {
            std::fs::copy(sample, &target)?;
        }
        Ok(staged)
    }

    /// Stop the container and remove everything the instance owns. A
    /// graceful stop first asks the plugin to shut down over `client`.
    pub(crate) async fn stop(&mut self, client: Option<&mut GrpcClient>, mode: StopMode) {
        if mode == StopMode::Graceful
            && let Some(client) = client
        {
            let _ = tokio::time::timeout(
                GRACEFUL_SHUTDOWN_TIMEOUT,
                client.shutdown(ShutdownMode::Graceful),
            )
            .await;
        }
        self.teardown().await;
    }

    /// Kill and remove the container, stop the instance's tasks and egress
    /// proxy, and delete its directories.
    async fn teardown(&mut self) {
        kill_and_remove(self.runtime.engine.docker(), &self.container).await;
        for task in self.tasks.drain(..) {
            task.abort();
        }
        self.egress = None;
        remove_instance_dirs([self.sock_dir.as_path(), self.staging.as_path()]);
        self.torn_down = true;
    }
}

/// Safety net for an instance that was never stopped, e.g. because the
/// future starting or stopping it was dropped: its tasks end at once, and
/// its container and directories are removed in the background.
impl Drop for ContainerInstance {
    fn drop(&mut self) {
        if self.torn_down {
            return;
        }
        for task in self.tasks.drain(..) {
            task.abort();
        }
        self.egress = None;
        let dirs = [
            std::mem::take(&mut self.sock_dir),
            std::mem::take(&mut self.staging),
        ];
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            warn!(
                container = %self.container,
                "plugin instance dropped outside the runtime; the next startup sweep removes its container"
            );
            remove_instance_dirs([dirs[0].as_path(), dirs[1].as_path()]);
            return;
        };
        warn!(container = %self.container, "plugin instance dropped without being stopped; removing it");
        let runtime = Arc::clone(&self.runtime);
        let container = std::mem::take(&mut self.container);
        handle.spawn(async move {
            kill_and_remove(runtime.engine.docker(), &container).await;
            remove_instance_dirs([dirs[0].as_path(), dirs[1].as_path()]);
        });
    }
}

/// Send `Initialize` to a freshly connected plugin and check its answer.
async fn initialize(client: &mut GrpcClient, id: &PluginId) -> Result<()> {
    let response = tokio::time::timeout(INITIALIZE_TIMEOUT, client.initialize(0, HashMap::new()))
        .await
        .map_err(|_| {
            ManagerError::SpawnFailed(
                id.clone(),
                format!(
                    "plugin did not answer Initialize within {}s",
                    INITIALIZE_TIMEOUT.as_secs()
                ),
            )
        })??;
    check_compatible(response.plugin_api())
        .map_err(|err| ManagerError::IncompatibleApi(id.clone(), err))?;
    if !response.success {
        return Err(ManagerError::ExecutionFailed(
            id.clone(),
            format!("plugin initialization failed: {}", response.error_message),
        ));
    }
    Ok(())
}

/// First 12 hex characters of a random UUID.
fn short_id() -> String {
    let mut id = uuid::Uuid::new_v4().simple().to_string();
    id.truncate(12);
    id
}

/// Run id of a log file: milliseconds since the epoch.
fn run_id() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .to_string()
}

/// Create `dir` (and missing parents) with mode 0700 and check that it is a
/// real directory (not a symlink) owned by the daemon user, in a parent
/// owned by the daemon user or root, so no other user can swap it out.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let refuse = |why: String| std::io::Error::new(std::io::ErrorKind::PermissionDenied, why);
    let uid = nix::unistd::getuid().as_raw();
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() {
        return Err(refuse("not a directory (symlinks are refused)".into()));
    }
    if meta.uid() != uid {
        return Err(refuse(format!(
            "owned by uid {}, not the daemon user {uid}",
            meta.uid()
        )));
    }
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent_owner = std::fs::symlink_metadata(parent)?.uid();
    if parent_owner != uid && parent_owner != 0 {
        return Err(refuse(format!(
            "parent {} is owned by uid {parent_owner}, not the daemon user {uid} or root",
            parent.display()
        )));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Remove every entry inside `dir`.
fn clear_dir(dir: &Path) -> std::io::Result<()> {
    for child in std::fs::read_dir(dir)? {
        let child = child?;
        if child.file_type()?.is_dir() {
            remove_tree(&child.path())?;
        } else {
            std::fs::remove_file(child.path())?;
        }
    }
    Ok(())
}

/// Remove the directory `dir` and everything below it. When permissions
/// stand in the way (directories left unreadable or unwritable), the owner's
/// access to every directory is restored and the removal retried once.
fn remove_tree(dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            restore_owner_access(dir);
            std::fs::remove_dir_all(dir)
        }
        other => other,
    }
}

/// Add `u+rwx` to `dir` and every directory below it, never following
/// symlinks; failures surface in the removal that follows.
fn restore_owner_access(dir: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    if let Err(e) =
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(meta.mode() | 0o700))
    {
        debug!(dir = %dir.display(), error = %e, "failed to restore directory access");
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            restore_owner_access(&entry.path());
        }
    }
}

/// Delete an instance's directories, logging what cannot be removed.
fn remove_instance_dirs(dirs: [&Path; 2]) {
    for dir in dirs {
        if let Err(e) = remove_tree(dir)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            warn!(dir = %dir.display(), error = %e, "failed to remove plugin instance directory");
        }
    }
}

/// Create `dir` with exactly `mode`, whatever the umask.
fn create_dir_mode(dir: &Path, mode: u32) -> std::io::Result<()> {
    std::fs::DirBuilder::new().mode(mode).create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
}

/// Refuse an image that declares `VOLUME`s: the engine backs each with a
/// writable anonymous volume, outside the read-only root and the `/tmp` cap.
async fn check_no_volumes(docker: &Docker, image: &str) -> std::result::Result<(), String> {
    let volumes = malbox_container::image::volumes(docker, image)
        .await
        .map_err(|e| format!("cannot inspect image {image}: {e}"))?;
    if volumes.is_empty() {
        return Ok(());
    }
    let volumes: Vec<String> = volumes
        .iter()
        .map(|v| strip_terminal_controls(v.as_bytes()))
        .collect();
    Err(format!(
        "image {image} declares VOLUME {}; restricted plugins cannot run images with volumes, which would bypass the read-only root and the /tmp size limit",
        volumes.join(", ")
    ))
}

/// Kill and force-remove a container, tolerating one that is already gone.
async fn kill_and_remove(docker: &Docker, container: &str) {
    if let Err(e) = tolerate(
        docker
            .kill_container(container, None::<KillContainerOptions>)
            .await,
        &[404, 409],
    ) {
        warn!(container, error = %e, "failed to kill plugin container");
    }
    remove_container(docker, container).await;
}

/// Force-remove a container and its anonymous volumes, tolerating one that
/// is already gone.
async fn remove_container(docker: &Docker, container: &str) {
    if let Err(e) = tolerate(
        docker
            .remove_container(
                container,
                Some(RemoveContainerOptions {
                    force: true,
                    v: true,
                    ..Default::default()
                }),
            )
            .await,
        &[404],
    ) {
        warn!(container, error = %e, "failed to remove plugin container");
    }
}

/// Wait for a container to exit and return its exit code.
async fn wait_exit(docker: &Docker, container: &str) -> std::result::Result<i64, String> {
    match docker.wait_container(container, None).next().await {
        Some(Ok(response)) => Ok(response.status_code),
        // bollard reports a non-zero exit as an error carrying the code.
        Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => Ok(code),
        Some(Err(e)) => Err(e.to_string()),
        None => Err("container wait ended without an exit status".into()),
    }
}

/// The container's last log lines, sanitised, for an error message.
async fn log_tail(docker: &Docker, container: &str) -> String {
    let mut logs = docker.logs(
        container,
        Some(LogsOptions {
            stdout: true,
            stderr: true,
            tail: START_FAILURE_LOG_LINES.into(),
            ..Default::default()
        }),
    );
    let mut raw = Vec::new();
    while let Some(Ok(chunk)) = logs.next().await {
        raw.extend_from_slice(chunk.as_ref());
    }
    let lines: Vec<String> = raw
        .split(|&b| b == b'\n')
        .map(sanitize_line)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        "no output".into()
    } else {
        lines.join(" | ")
    }
}

/// Follow a container's stdout and stderr into `path`, sanitised by
/// [`EngineLog`], until the container stops or the log is full.
async fn consume_engine_log(docker: Docker, container: String, path: PathBuf, plugin: PluginId) {
    let file = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::File::create(&path));
    let file = match file {
        Ok(file) => file,
        Err(e) => {
            warn!(plugin = %plugin, path = %path.display(), error = %e, "failed to create engine log file");
            return;
        }
    };
    let mut log = EngineLog::new(std::io::BufWriter::new(file));
    let mut stream = docker.logs(
        &container,
        Some(LogsOptions {
            follow: true,
            stdout: true,
            stderr: true,
            ..Default::default()
        }),
    );
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(chunk) => {
                if !log.push(chunk.as_ref()) {
                    break;
                }
            }
            Err(e) => {
                debug!(plugin = %plugin, error = %e, "engine log stream ended");
                break;
            }
        }
    }
    log.finish();
}

/// Writes engine output line by line with escape sequences and control
/// characters removed, lines capped at [`ENGINE_LOG_LINE_CAP`] bytes and the
/// whole log capped at [`ENGINE_LOG_CAP`] bytes.
struct EngineLog<W: std::io::Write> {
    out: W,
    /// The current, unterminated line.
    pending: Vec<u8>,
    written: u64,
    full: bool,
}

impl<W: std::io::Write> EngineLog<W> {
    fn new(out: W) -> Self {
        Self {
            out,
            pending: Vec::new(),
            written: 0,
            full: false,
        }
    }

    /// Append output; returns `false` once the log is full.
    fn push(&mut self, mut bytes: &[u8]) -> bool {
        while !self.full {
            let Some(end) = bytes.iter().position(|&b| b == b'\n') else {
                let room = ENGINE_LOG_PENDING_CAP.saturating_sub(self.pending.len());
                self.pending
                    .extend_from_slice(&bytes[..bytes.len().min(room)]);
                break;
            };
            let room = ENGINE_LOG_PENDING_CAP.saturating_sub(self.pending.len());
            self.pending.extend_from_slice(&bytes[..end.min(room)]);
            bytes = &bytes[end + 1..];
            let line = std::mem::take(&mut self.pending);
            self.write_line(&line);
        }
        let _ = self.out.flush();
        !self.full
    }

    /// Write the unterminated last line, if any, and flush.
    fn finish(mut self) {
        if !self.pending.is_empty() && !self.full {
            let line = std::mem::take(&mut self.pending);
            self.write_line(&line);
        }
        let _ = self.out.flush();
    }

    fn write_line(&mut self, raw: &[u8]) {
        let line = sanitize_line(raw);
        let len = u64::try_from(line.len()).map_or(u64::MAX, |n| n + 1);
        if self.written.saturating_add(len) > ENGINE_LOG_CAP {
            let _ = writeln!(self.out, "{ENGINE_LOG_TRUNCATED}");
            self.full = true;
            return;
        }
        if writeln!(self.out, "{line}").is_ok() {
            self.written += len;
        }
    }
}

/// One line of engine output made safe for a log file:
/// [`strip_terminal_controls`], truncated to [`ENGINE_LOG_LINE_CAP`] bytes on
/// a character boundary.
fn sanitize_line(raw: &[u8]) -> String {
    let mut line = strip_terminal_controls(raw);
    if line.len() > ENGINE_LOG_LINE_CAP {
        let mut end = ENGINE_LOG_LINE_CAP;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
    }
    line
}

/// Plugin-controlled text made safe for a log file or terminal: CSI escape
/// sequences (`ESC [ params intermediates final`) and every control
/// character except tab removed, invalid UTF-8 replaced.
pub(super) fn strip_terminal_controls(raw: &[u8]) -> String {
    let mut kept = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == 0x1b && raw.get(i + 1) == Some(&b'[') {
            let mut j = i + 2;
            while raw.get(j).is_some_and(|b| (0x30..=0x3f).contains(b)) {
                j += 1;
            }
            while raw.get(j).is_some_and(|b| (0x20..=0x2f).contains(b)) {
                j += 1;
            }
            if raw.get(j).is_some_and(|b| (0x40..=0x7e).contains(b)) {
                i = j + 1;
                continue;
            }
        }
        kept.push(raw[i]);
        i += 1;
    }
    let mut line = String::from_utf8_lossy(&kept).into_owned();
    line.retain(|c| c == '\t' || !c.is_control());
    line
}

/// Deliver every daemon event to the plugin until the fan-out closes.
async fn forward_events(
    mut events: broadcast::Receiver<Event>,
    client: GrpcClient,
    plugin: PluginId,
) {
    loop {
        match events.recv().await {
            Ok(event) => {
                if let Err(e) = client.clone().deliver_event(&event).await {
                    debug!(plugin = %plugin, error = %e, "failed to deliver event");
                }
            }
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                warn!(plugin = %plugin, missed, "restricted plugin missed daemon events");
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn private_dir_creates_and_tightens() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a/b");
        private_dir(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        private_dir(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);
    }

    #[test]
    fn private_dir_refuses_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = private_dir(&link).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert_eq!(mode(&target), 0o755, "the symlink target is left alone");
    }

    #[test]
    fn clear_dir_removes_inaccessible_leftovers() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let locked = root.join("instance/locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("file"), b"x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readonly = root.join("readonly");
        std::fs::create_dir(&readonly).unwrap();
        std::fs::write(readonly.join("file"), b"x").unwrap();
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::os::unix::fs::symlink(&readonly, root.join("link")).unwrap();
        std::fs::write(root.join("plain"), b"x").unwrap();

        clear_dir(root).unwrap();
        assert_eq!(std::fs::read_dir(root).unwrap().count(), 0, "root is empty");
    }

    #[test]
    fn sanitize_strips_escapes_and_controls() {
        assert_eq!(
            sanitize_line(b"\x1b[1;31mred\x1b[0m\tok\r\x07\x1b]x"),
            "red\tok]x"
        );
        assert_eq!(sanitize_line(b"\x1b[?25l\x1b[2Jdone"), "done");
        assert_eq!(sanitize_line("caf\u{e9} \u{9b}x".as_bytes()), "caf\u{e9} x");
    }

    #[test]
    fn sanitize_caps_on_char_boundary() {
        let line = "\u{e9}".repeat(ENGINE_LOG_LINE_CAP);
        let capped = sanitize_line(line.as_bytes());
        assert_eq!(capped.len(), ENGINE_LOG_LINE_CAP);
        let odd = format!("x{line}");
        let capped = sanitize_line(odd.as_bytes());
        assert_eq!(capped.len(), ENGINE_LOG_LINE_CAP - 1);
    }

    #[test]
    fn engine_log_splits_chunks_into_lines() {
        let mut out = Vec::new();
        let mut log = EngineLog::new(&mut out);
        assert!(log.push(b"one\ntw"));
        assert!(log.push(b"o\x1b[0m\nthree"));
        log.finish();
        assert_eq!(String::from_utf8(out).unwrap(), "one\ntwo\nthree\n");
    }

    #[test]
    fn engine_log_truncates_at_cap() {
        let mut out = Vec::new();
        let mut log = EngineLog::new(&mut out);
        let mut chunk = vec![b'a'; ENGINE_LOG_LINE_CAP];
        chunk.push(b'\n');
        let mut pushes = 0_u64;
        while log.push(&chunk) {
            pushes += 1;
            assert!(pushes <= ENGINE_LOG_CAP, "log never filled");
        }
        log.finish();
        let text = String::from_utf8(out).unwrap();
        let cap = ENGINE_LOG_CAP + u64::try_from(ENGINE_LOG_TRUNCATED.len() + 1).unwrap();
        assert!(u64::try_from(text.len()).unwrap() <= cap);
        assert!(text.ends_with(&format!("{ENGINE_LOG_TRUNCATED}\n")));
        assert_eq!(
            text.lines()
                .filter(|l| l.len() > ENGINE_LOG_LINE_CAP)
                .count(),
            0
        );
    }
}
