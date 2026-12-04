//! Plugin lifecycle manager.
//!
//! The [`PluginManager`] owns every host plugin instance, grouped into one
//! pool per plugin; coordinates startup and shutdown; acquires handles for
//! task execution; and drives a background health loop that retires failed
//! instances and keeps every pool at its minimum size. It is the central
//! orchestrator that sits between the registry (static discovery) and the
//! scheduler (dynamic task assignment).

mod channel;
mod container;
mod egress;
pub mod error;
mod events;
pub mod handle;
mod health;
mod instance;
pub mod ipc_reactor;
mod limits;
mod log_router;
mod pool;
mod workload;

pub use crate::registry::types::PoolPolicy;
pub use container::RestrictedSettings;
pub use events::EventFanout;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use malbox_plugin_transport::api::check_compatible;
use malbox_plugin_transport::env;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, instrument, warn};

use crate::manager::container::{ContainerRuntime, RestrictedState};
use crate::manager::error::{ManagerError, Result};
use crate::manager::handle::PluginHandle;
use crate::manager::health::spawn_health_check_loop;
use crate::manager::instance::{PluginInstance, PluginLifecycle, StopMode, stop_instance};
use crate::manager::ipc_reactor::IpcReactorHandle;
use crate::manager::pool::Pool;
use crate::manager::workload::{Channel, Workload};
use crate::registry::PluginRegistry;
use crate::registry::manifest::{PluginStateConfig, PluginTypeConfig};
use crate::registry::snapshot::PluginSnapshot;
use crate::registry::types::{ContainerLaunch, Launch, PluginEntry, PluginId};
use crate::transport::daemon::{GrpcClient, GuestClientTls, GuestEndpoint, LogReplay};

/// Central plugin lifecycle manager.
///
/// Owns every host plugin instance, one pool per plugin, and coordinates
/// their lifecycle: spawning, health checking, acquisition for task
/// execution, and shutdown. A guest instance is owned by the handle
/// [`register_guest`](Self::register_guest) returns.
pub struct PluginManager {
    core: Arc<ManagerCore>,
    /// The background health loop; taken and awaited on shutdown.
    health_check_handle: std::sync::Mutex<Option<JoinHandle<()>>>,
    token: CancellationToken,
}

/// State shared by the manager and its health loop.
struct ManagerCore {
    pools: DashMap<PluginId, Arc<Mutex<Pool>>>,
    registry: Arc<PluginRegistry>,
    ipc: IpcReactorHandle,
    events: EventFanout,
    log_dir: PathBuf,
    /// Mutual-TLS credentials for every guest plugin connection.
    guest_tls: GuestClientTls,
    /// Counter making every instance's ipc channel key unique.
    next_instance: AtomicU64,
    /// Host settings of the restricted runtime.
    restricted_settings: RestrictedSettings,
    /// Outcome of the restricted runtime's preflight, run lazily by the
    /// first restricted spawn; held across it so it runs once.
    restricted: Mutex<RestrictedState>,
    /// Cancelled on shutdown; no pool is topped up afterwards.
    token: CancellationToken,
}

impl std::fmt::Debug for PluginManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginManager")
            .field("pools", &self.core.pools.len())
            .field("log_dir", &self.core.log_dir)
            .finish_non_exhaustive()
    }
}

impl PluginManager {
    /// Create the plugin manager and start its health loop, which first
    /// starts the minimum instances of every host plugin's pool and then
    /// health-checks every `health_check_interval`. Guest plugins are
    /// reached over mutual TLS with `guest_tls`; restricted plugins run in
    /// containers per `restricted`, checked when the first one starts.
    ///
    /// # Panics
    ///
    /// Panics when called outside a Tokio runtime.
    pub fn new(
        registry: Arc<PluginRegistry>,
        ipc: IpcReactorHandle,
        health_check_interval: Duration,
        token: CancellationToken,
        log_dir: PathBuf,
        guest_tls: GuestClientTls,
        restricted: RestrictedSettings,
    ) -> Self {
        let core = Arc::new(ManagerCore {
            pools: DashMap::new(),
            registry,
            events: EventFanout::new(ipc.clone()),
            ipc,
            log_dir,
            guest_tls,
            next_instance: AtomicU64::new(0),
            restricted_settings: restricted,
            restricted: Mutex::new(RestrictedState::Unchecked),
            token: token.child_token(),
        });
        let health_check_handle = spawn_health_check_loop(Arc::clone(&core), health_check_interval);
        info!("Plugin manager initialized");
        Self {
            core,
            health_check_handle: std::sync::Mutex::new(Some(health_check_handle)),
            token,
        }
    }

    /// Acquire a handle to a host plugin for task execution.
    ///
    /// Hands out an idle instance from the plugin's pool, or spawns a new one
    /// while the pool is below its maximum. Failed and stopped instances, and
    /// idle ones spawned from a registry entry that has since been reloaded
    /// from disk, are stopped and removed first.
    ///
    /// # Errors
    ///
    /// - [`ManagerError::PluginNotFound`] if the plugin is not registered.
    /// - [`ManagerError::InvalidState`] for a guest plugin: guests are
    ///   registered per detonation with [`register_guest`](Self::register_guest).
    /// - [`ManagerError::ScopedNotImplemented`] for scoped plugins.
    /// - [`ManagerError::PluginBusy`] if every instance is busy and the pool
    ///   is full.
    /// - [`ManagerError::SpawnFailed`] if a new process or container cannot
    ///   be started, or [`ManagerError::Transport`] /
    ///   [`ManagerError::ExecutionFailed`] if its channel cannot be set up.
    /// - [`ManagerError::RuntimeUnavailable`] if a restricted plugin's
    ///   container runtime failed its preflight.
    /// - [`ManagerError::IncompatibleApi`] if a new container instance
    ///   announces an unsupported plugin API, or
    ///   [`ManagerError::ExecutionFailed`] if it reports a failed
    ///   initialization.
    pub async fn acquire(&self, plugin_id: &PluginId, task_id: i32) -> Result<PluginHandle> {
        let snapshot = self.core.registry.snapshot();
        let entry = registered_entry(&snapshot, plugin_id)?;
        if entry.manifest.plugin.plugin_type == PluginTypeConfig::Guest {
            return Err(ManagerError::InvalidState(
                plugin_id.clone(),
                "guest plugins are registered per detonation".into(),
            ));
        }
        if entry.manifest.runtime.state == PluginStateConfig::Scoped {
            return Err(ManagerError::ScopedNotImplemented);
        }
        self.core.acquire(entry, task_id).await
    }

    /// Forcefully stop the instance behind a handle (cancellation, timeout,
    /// crash or protocol violation) and remove it from its pool; the health
    /// loop refills the pool to its minimum. Guest handles are just released.
    pub async fn kill_handle(&self, handle: PluginHandle) {
        handle.kill().await;
    }

    /// How many tasks of `plugin_id` can run at once: its pool maximum, or
    /// `1` for a plugin that is not registered.
    pub fn capacity(&self, plugin_id: &PluginId) -> usize {
        self.core
            .registry
            .snapshot()
            .get(plugin_id)
            .map_or(1, |entry| entry.pool.max)
    }

    /// The daemon's mutual-TLS credentials for guest plugin connections.
    pub fn guest_tls(&self) -> &GuestClientTls {
        &self.core.guest_tls
    }

    /// Register a guest plugin running inside a VM.
    ///
    /// Establishes mutual-TLS gRPC connections to `endpoint` and creates a
    /// [`PluginInstance`] in the [`Ready`](PluginLifecycle::Ready) state.
    /// Returns a [`PluginHandle`] that the caller owns exclusively; the
    /// instance is never pooled, so parallel tasks do not contend.
    ///
    /// # Errors
    ///
    /// - [`ManagerError::PluginNotFound`] if the plugin is not registered.
    /// - [`ManagerError::Transport`] if connecting (including the TLS
    ///   handshake) or the `Initialize` RPC fails.
    /// - [`ManagerError::IncompatibleApi`] if the guest announces an unsupported plugin API.
    /// - [`ManagerError::ExecutionFailed`] if the guest reports initialization failure.
    #[instrument(skip_all, fields(plugin = %plugin_id, addr = %endpoint.addr, server_name = %endpoint.server_name), err)]
    pub async fn register_guest(
        &self,
        plugin_id: &PluginId,
        endpoint: &GuestEndpoint,
    ) -> Result<PluginHandle> {
        let snapshot = self.core.registry.snapshot();
        let entry = registered_entry(&snapshot, plugin_id)?;

        let mut grpc_client = GrpcClient::connect(endpoint, &self.core.guest_tls).await?;
        let control_client = Arc::new(Mutex::new(
            GrpcClient::connect(endpoint, &self.core.guest_tls).await?,
        ));

        // Initialize the guest plugin (triggers on_start, decoder/provider registration).
        let init_resp = grpc_client
            .initialize(0, std::collections::HashMap::new())
            .await?;

        check_compatible(init_resp.plugin_api())
            .map_err(|err| ManagerError::IncompatibleApi(plugin_id.clone(), err))?;

        if !init_resp.success {
            return Err(ManagerError::ExecutionFailed(
                plugin_id.clone(),
                format!(
                    "guest plugin initialization failed: {}",
                    init_resp.error_message
                ),
            ));
        }

        // Start consuming the guest plugin's log stream in the background.
        let log_file_path = match grpc_client.stream_logs(LogReplay::IncludeBuffered).await {
            Ok(stream) => {
                let run_id = format!(
                    "{}",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis()
                );
                let (_handle, log_path) = log_router::spawn_log_consumer(
                    plugin_id.clone(),
                    stream,
                    &self.core.log_dir,
                    &run_id,
                );
                debug!(plugin = %plugin_id, "log stream consumer started");
                Some(log_path)
            }
            Err(e) => {
                warn!(
                    plugin = %plugin_id,
                    error = %e,
                    "failed to start log stream (non-fatal)"
                );
                None
            }
        };

        let mut instance = PluginInstance::new(
            Arc::clone(entry),
            Workload::Guest,
            Channel::Rpc(grpc_client),
        );
        instance.log_file_path = log_file_path;

        info!(plugin = %plugin_id, addr = %endpoint.addr, "guest plugin registered");

        Ok(PluginHandle::new(
            plugin_id.clone(),
            Arc::clone(entry),
            Arc::new(Mutex::new(instance)),
            Some(control_client),
            None,
        ))
    }

    /// Reconcile the pools with the current registry state. Never interrupts
    /// a task: an instance that is executing one is left alone.
    ///
    /// - Stops idle instances of plugins removed from the registry, and idle
    ///   instances spawned from a registry entry that has since been
    ///   reloaded from disk. Busy outdated instances are replaced by a later
    ///   [`acquire`](Self::acquire) once released.
    /// - Removes the pools of unregistered plugins once they are empty.
    /// - Tops every pool up to its minimum, starting newly discovered plugins.
    /// - Lets the restricted runtime be checked again if it was unavailable,
    ///   so a fixed Podman setup is picked up.
    ///
    /// Returns how many instances of no-longer-registered plugins were busy
    /// and still need stopping; call again later to retire them.
    pub async fn reconcile(&self) -> usize {
        let snapshot = self.core.registry.snapshot();
        let mut deferred = 0;
        {
            let mut restricted = self.core.restricted.lock().await;
            if matches!(*restricted, RestrictedState::Unavailable(_)) {
                *restricted = RestrictedState::Unchecked;
            }
        }

        for (plugin_id, pool_lock) in self.core.pool_list() {
            let current = snapshot.get(&plugin_id);
            let mut pool = pool_lock.lock().await;
            let retired = pool.take(|instance| {
                instance.lifecycle.is_retired()
                    || (instance.lifecycle.can_acquire()
                        && current.is_none_or(|entry| !Arc::ptr_eq(entry, &instance.entry)))
            });
            for lock in retired {
                info!(plugin = %plugin_id, registered = current.is_some(), "stopping outdated plugin instance");
                stop_instance(&mut *lock.lock().await, StopMode::Graceful).await;
            }
            if current.is_none() {
                deferred += pool.instances.len();
                drop(pool);
                self.core.pools.remove_if(&plugin_id, |_, pool| {
                    pool.try_lock().is_ok_and(|pool| pool.size() == 0)
                });
            }
        }

        self.core.fill_pools().await;
        deferred
    }

    /// Shut down the plugin manager: stop the health loop, letting an
    /// instance it is starting finish so it is stopped below rather than
    /// leaked, then kill every instance of every pool, waiting for a running
    /// task to give its instance back first. No pool is topped up afterwards.
    pub async fn shutdown(&self) {
        info!("shutting down plugin manager");

        self.token.cancel();
        let health = self
            .health_check_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(health) = health
            && let Err(e) = health.await
        {
            warn!(error = %e, "health check loop failed");
        }

        for (plugin_id, pool) in self.core.pool_list() {
            let instances = std::mem::take(&mut pool.lock().await.instances);
            for lock in instances {
                debug!(plugin = %plugin_id, "stopping plugin instance");
                stop_instance(&mut *lock.lock().await, StopMode::Kill).await;
            }
        }

        info!("all plugin instances stopped");
    }

    /// Returns a reference to the underlying plugin registry.
    pub fn registry(&self) -> &Arc<PluginRegistry> {
        &self.core.registry
    }

    /// Returns the daemon event emitter, which reaches every plugin.
    pub fn emitter(&self) -> &EventFanout {
        &self.core.events
    }
}

impl ManagerCore {
    /// The pool of `plugin_id`, created empty if missing.
    fn pool(&self, plugin_id: &PluginId) -> Arc<Mutex<Pool>> {
        Arc::clone(self.pools.entry(plugin_id.clone()).or_default().value())
    }

    /// Every pool, collected so no map guard is held across an await.
    fn pool_list(&self) -> Vec<(PluginId, Arc<Mutex<Pool>>)> {
        self.pools
            .iter()
            .map(|r| (r.key().clone(), Arc::clone(r.value())))
            .collect()
    }

    /// Hand out an idle instance of `entry`'s pool, or spawn one below the
    /// pool maximum; see [`PluginManager::acquire`].
    async fn acquire(&self, entry: &Arc<PluginEntry>, task_id: i32) -> Result<PluginHandle> {
        let policy = entry.pool;
        let pool_lock = self.pool(&entry.id);
        let mut pool = pool_lock.lock().await;

        let retired = pool.take(|instance| {
            instance.lifecycle.is_retired()
                || (instance.lifecycle.can_acquire() && !Arc::ptr_eq(&instance.entry, entry))
        });
        for lock in retired {
            debug!(plugin = %entry.id, "removing failed or outdated plugin instance");
            // Stopped under the pool lock, so its channels are dropped before
            // a replacement can open them.
            stop_instance(&mut *lock.lock().await, StopMode::Kill).await;
        }

        for lock in &pool.instances {
            let Ok(mut instance) = lock.try_lock() else {
                continue;
            };
            if instance.lifecycle.can_acquire() {
                instance.lifecycle = PluginLifecycle::Busy { task_id };
                let control_client = instance.control_client();
                return Ok(PluginHandle::new(
                    entry.id.clone(),
                    Arc::clone(entry),
                    Arc::clone(lock),
                    control_client,
                    Some(Arc::clone(&pool_lock)),
                ));
            }
        }

        if pool.size() >= policy.max {
            return Err(ManagerError::PluginBusy(entry.id.clone()));
        }
        pool.starting += 1;
        drop(pool);
        let spawned = self.spawn_instance(entry).await;
        let mut pool = pool_lock.lock().await;
        pool.starting -= 1;
        let mut instance = spawned?;
        instance.lifecycle = PluginLifecycle::Busy { task_id };
        let control_client = instance.control_client();
        let lock = Arc::new(Mutex::new(instance));
        pool.instances.push(Arc::clone(&lock));
        drop(pool);

        Ok(PluginHandle::new(
            entry.id.clone(),
            Arc::clone(entry),
            lock,
            control_client,
            Some(pool_lock),
        ))
    }

    /// Start instances until the pool of every registered host plugin holds
    /// its policy minimum. A spawn failure is logged and retried on the next
    /// pass. Starts nothing once the manager is shutting down.
    async fn fill_pools(&self) {
        let snapshot = self.registry.snapshot();
        for entry in snapshot.list() {
            let policy = entry.pool;
            if policy.min == 0 {
                continue;
            }
            let pool_lock = self.pool(&entry.id);
            loop {
                if self.token.is_cancelled() {
                    return;
                }
                let mut pool = pool_lock.lock().await;
                if pool.size() >= policy.min {
                    break;
                }
                pool.starting += 1;
                drop(pool);
                let spawned = self.spawn_instance(entry).await;
                let mut pool = pool_lock.lock().await;
                pool.starting -= 1;
                match spawned {
                    Ok(instance) => pool.instances.push(Arc::new(Mutex::new(instance))),
                    Err(e) => {
                        warn!(plugin = %entry.id, error = %e, "failed to start plugin instance, retrying on the next health check");
                        break;
                    }
                }
            }
        }
    }

    /// Spawn an instance of a host plugin as its registry entry's
    /// [`Launch`] says.
    async fn spawn_instance(&self, entry: &Arc<PluginEntry>) -> Result<PluginInstance> {
        match &entry.launch {
            Launch::Process {
                program,
                interpreter,
            } => {
                self.spawn_process(entry, program, interpreter.as_deref())
                    .await
            }
            Launch::Container(launch) => self.spawn_container(entry, launch).await,
            Launch::Guest => Err(ManagerError::InvalidState(
                entry.id.clone(),
                "guest plugins are registered per detonation".into(),
            )),
        }
    }

    /// The preflighted restricted runtime, running the preflight on first
    /// use; the reason it is unavailable otherwise.
    async fn restricted_runtime(&self) -> std::result::Result<Arc<ContainerRuntime>, String> {
        let mut state = self.restricted.lock().await;
        match &*state {
            RestrictedState::Ready(runtime) => return Ok(Arc::clone(runtime)),
            RestrictedState::Unavailable(reason) => return Err(reason.clone()),
            RestrictedState::Unchecked => {}
        }
        match ContainerRuntime::preflight(&self.restricted_settings).await {
            Ok(runtime) => {
                let runtime = Arc::new(runtime);
                *state = RestrictedState::Ready(Arc::clone(&runtime));
                Ok(runtime)
            }
            Err(reason) => {
                warn!(reason = %reason, "restricted plugin runtime unavailable");
                *state = RestrictedState::Unavailable(reason.clone());
                Err(reason)
            }
        }
    }

    /// Spawn a restricted instance: a hardened container reached over rpc
    /// on a unix socket, receiving every daemon event.
    async fn spawn_container(
        &self,
        entry: &Arc<PluginEntry>,
        launch: &ContainerLaunch,
    ) -> Result<PluginInstance> {
        let runtime = self
            .restricted_runtime()
            .await
            .map_err(|reason| ManagerError::RuntimeUnavailable(entry.id.clone(), reason))?;
        let (container, client, log_file_path) = runtime
            .start(entry, launch, &self.log_dir, self.events.subscribe())
            .await?;
        let mut instance = PluginInstance::new(
            Arc::clone(entry),
            Workload::Container(container),
            Channel::Rpc(client),
        );
        instance.log_file_path = log_file_path;
        Ok(instance)
    }

    /// Spawn a privileged instance: a native child process leading its own
    /// session (and so its own process group), reached over ipc on channels
    /// of its own.
    ///
    /// The instance's IPC channels are opened first, so the daemon is
    /// subscribed before the plugin can announce its API in the
    /// `PluginStarted` handshake. The instance starts
    /// [`Ready`](PluginLifecycle::Ready): the reactor parks a task request
    /// until the plugin's task server connects.
    async fn spawn_process(
        &self,
        entry: &Arc<PluginEntry>,
        program: &Path,
        interpreter: Option<&Path>,
    ) -> Result<PluginInstance> {
        // A dead plugin process leaves its ports registered on its services;
        // reclaim them before more instances open services.
        self.ipc.cleanup_dead_nodes().await;
        // Unique per instance and per daemon process, so sibling instances
        // and orphans of a crashed daemon never share a service.
        let key = format!(
            "{}.{}.{}",
            entry.id,
            std::process::id(),
            self.next_instance.fetch_add(1, Ordering::Relaxed)
        );
        self.ipc.open_channels(&entry.id, &key).await?;
        let mut command = plugin_command(program, interpreter);
        command
            .env(env::PLUGIN_ID, &key)
            .env(env::PLUGIN_CHANNEL, "ipc")
            .env(env::PLUGIN_DIR, &entry.plugin_dir)
            .env(env::LOG_FILTER, &entry.runtime_config.log_filter)
            .kill_on_drop(true);
        // SAFETY: the closure runs between fork and exec, where it only calls
        // `setsid`, which is async-signal-safe, and allocates nothing.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()
                    .map(drop)
                    .map_err(std::io::Error::from)
            });
        }
        let spawned = command.spawn();
        let child = match spawned {
            Ok(child) => child,
            Err(e) => {
                self.ipc.remove_channels(key);
                return Err(ManagerError::SpawnFailed(entry.id.clone(), e.to_string()));
            }
        };
        info!(plugin = %entry.id, pid = ?child.id(), key = %key, "plugin instance spawned");
        Ok(PluginInstance::new(
            Arc::clone(entry),
            Workload::Process(child),
            Channel::Ipc {
                reactor: self.ipc.clone(),
                key,
            },
        ))
    }
}

/// Look up a registered plugin; the registry holds only plugins that can run.
fn registered_entry<'a>(
    snapshot: &'a PluginSnapshot,
    plugin_id: &PluginId,
) -> Result<&'a Arc<PluginEntry>> {
    snapshot
        .get(plugin_id)
        .ok_or_else(|| ManagerError::PluginNotFound(plugin_id.clone()))
}

/// Python variables that would make a plugin's interpreter load the daemon's
/// packages instead of its own environment's.
const PYTHON_ENV_SCRUB: [&str; 3] = ["PYTHONPATH", "PYTHONHOME", "CONDA_PREFIX"];

/// The command starting a host plugin: its entry point, or, with a Python
/// environment, `<venv>/bin/python -E -s <entry>` with the environment
/// activated (its `bin` first on `PATH`, `VIRTUAL_ENV` set) so tools the
/// plugin runs resolve inside it too.
fn plugin_command(
    binary: &std::path::Path,
    interpreter: Option<&std::path::Path>,
) -> tokio::process::Command {
    let Some(interpreter) = interpreter else {
        return tokio::process::Command::new(binary);
    };
    let mut cmd = tokio::process::Command::new(interpreter);
    cmd.arg("-E").arg("-s").arg(binary);
    for var in PYTHON_ENV_SCRUB {
        cmd.env_remove(var);
    }
    if let Some(bin) = interpreter.parent() {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let dirs = std::iter::once(bin.to_path_buf()).chain(std::env::split_paths(&path));
        if let Ok(joined) = std::env::join_paths(dirs) {
            cmd.env("PATH", joined);
        }
        if let Some(venv) = bin.parent() {
            cmd.env("VIRTUAL_ENV", venv);
        }
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::path::Path;

    #[test]
    fn compiled_plugin_runs_directly() {
        let cmd = plugin_command(Path::new("/p/x/x"), None);
        let std = cmd.as_std();
        assert_eq!(std.get_program(), "/p/x/x");
        assert_eq!(std.get_args().count(), 0);
        assert_eq!(std.get_envs().count(), 0);
    }

    #[test]
    fn python_plugin_runs_in_its_environment() {
        let cmd = plugin_command(
            Path::new("/p/py/main.py"),
            Some(Path::new("/p/py/.venv/bin/python")),
        );
        let std = cmd.as_std();
        assert_eq!(std.get_program(), "/p/py/.venv/bin/python");
        let args: Vec<&OsStr> = std.get_args().collect();
        assert_eq!(args, ["-E", "-s", "/p/py/main.py"]);
        let envs: std::collections::HashMap<&OsStr, Option<&OsStr>> = std.get_envs().collect();
        assert_eq!(envs[OsStr::new("PYTHONPATH")], None, "PYTHONPATH removed");
        assert_eq!(envs[OsStr::new("PYTHONHOME")], None, "PYTHONHOME removed");
        assert_eq!(
            envs[OsStr::new("VIRTUAL_ENV")],
            Some(OsStr::new("/p/py/.venv"))
        );
        let path = envs[OsStr::new("PATH")].expect("PATH set");
        assert_eq!(
            std::env::split_paths(path).next().as_deref(),
            Some(Path::new("/p/py/.venv/bin")),
            "venv bin first on PATH"
        );
    }
}
