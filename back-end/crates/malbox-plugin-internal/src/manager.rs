//! Plugin lifecycle manager.
//!
//! The [`PluginManager`] owns all running plugin instances, coordinates startup
//! and shutdown, acquires handles for task execution, and drives background
//! health checks. It is the central orchestrator that sits between the registry
//! (static discovery) and the scheduler (dynamic task assignment).

pub mod error;
pub mod handle;
mod health;
mod instance;
pub mod ipc_reactor;
mod log_router;
mod runtime;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use malbox_plugin_transport::api::check_compatible;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, instrument, warn};

use crate::manager::error::{ManagerError, Result};
use crate::manager::handle::PluginHandle;
use crate::manager::health::spawn_health_check_loop;
use crate::manager::instance::{PluginInstance, PluginLifecycle};
use crate::manager::ipc_reactor::IpcReactorHandle;
use crate::manager::runtime::{GuestRuntime, HostRuntime, PluginRuntime};
use crate::registry::PluginRegistry;
use crate::registry::manifest::{PluginStateConfig, PluginTypeConfig};
use crate::registry::snapshot::PluginSnapshot;
use crate::registry::types::{PluginEntry, PluginId};
use crate::transport::daemon::{GrpcClient, GuestClientTls, GuestEndpoint, LogReplay};

/// Central plugin lifecycle manager.
///
/// Owns all running plugin instances and coordinates their lifecycle:
/// spawning, health checking, acquisition for task execution, and shutdown.
///
/// The `instances` map uses [`DashMap`] for concurrent access so that methods
/// like [`register_guest`] and [`reconcile`] can insert/remove entries through
/// `&self` without requiring `&mut self`.
pub struct PluginManager {
    instances: Arc<DashMap<PluginId, Arc<Mutex<PluginInstance>>>>,
    registry: Arc<PluginRegistry>,
    ipc: IpcReactorHandle,
    log_dir: PathBuf,
    /// Mutual-TLS credentials for every guest plugin connection.
    guest_tls: GuestClientTls,
    /// Held to keep the background health-check task alive for the lifetime of the manager.
    #[expect(
        dead_code,
        reason = "owned only to tie the health-check task's lifetime to the manager"
    )]
    health_check_handle: JoinHandle<()>,
    token: CancellationToken,
}

impl std::fmt::Debug for PluginManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginManager")
            .field("instances", &self.instances.len())
            .field("log_dir", &self.log_dir)
            .finish_non_exhaustive()
    }
}

impl PluginManager {
    /// Create a new plugin manager, spawning all persistent host plugins and
    /// starting the background health check loop. Guest plugins are reached
    /// over mutual TLS with `guest_tls`.
    ///
    /// # Errors
    ///
    /// Currently never fails: persistent plugins that fail to spawn are logged
    /// and skipped rather than aborting manager startup.
    #[instrument(skip_all, err)]
    pub async fn new(
        registry: Arc<PluginRegistry>,
        ipc: IpcReactorHandle,
        health_check_interval: Duration,
        token: CancellationToken,
        log_dir: PathBuf,
        guest_tls: GuestClientTls,
    ) -> Result<Self> {
        let snapshot = registry.snapshot();
        let instances: Arc<DashMap<PluginId, Arc<Mutex<PluginInstance>>>> =
            Arc::new(DashMap::new());

        // Spawn all persistent host plugins at startup.
        for entry in snapshot.list() {
            if is_persistent_host(entry) {
                info!(plugin = %entry.id, "spawning persistent host plugin");
                match spawn_host_plugin(entry, ipc.clone()).await {
                    Ok(instance) => {
                        instances.insert(entry.id.clone(), Arc::new(Mutex::new(instance)));
                    }
                    Err(e) => {
                        warn!(plugin = %entry.id, error = %e, "failed to spawn persistent plugin, skipping");
                    }
                }
            }
        }

        let health_check_handle = spawn_health_check_loop(
            Arc::clone(&instances),
            health_check_interval,
            token.child_token(),
        );

        info!(count = instances.len(), "Plugin manager initialized");

        Ok(Self {
            instances,
            registry,
            ipc,
            log_dir,
            guest_tls,
            health_check_handle,
            token,
        })
    }

    /// Acquire a handle to a plugin for task execution.
    /// The behaviour depends on the plugin's [`PluginStateConfig`]:
    ///
    /// - **Persistent**: looks up the already-running instance, checks that it
    ///   is [`Ready`](PluginLifecycle::Ready), transitions it to `Busy`, and
    ///   returns a handle.
    /// - **Ephemeral**: spawns a fresh process from the current registry
    ///   entry, marks it `Ready` then `Busy`, and returns a handle. The handle
    ///   owns the instance - it is not inserted into `self.instances`.
    /// - **Scoped**: not yet implemented.
    ///
    /// A persistent instance found in [`Failed`](PluginLifecycle::Failed), or
    /// an idle one spawned from a registry entry that has since been reloaded
    /// from disk, is restarted once and the call returns
    /// [`ManagerError::PluginBusy`]; the health loop promotes the new instance
    /// to `Ready`.
    ///
    /// # Errors
    ///
    /// - [`ManagerError::PluginNotFound`] if the plugin is not registered or a
    ///   persistent plugin has no running instance.
    /// - [`ManagerError::PluginBusy`] if the instance is not ready or was just
    ///   restarted.
    /// - [`ManagerError::SpawnFailed`] if an ephemeral or restarted process
    ///   cannot be spawned, or [`ManagerError::Transport`] /
    ///   [`ManagerError::ExecutionFailed`] if its IPC channels cannot be opened.
    /// - [`ManagerError::ScopedNotImplemented`] for scoped plugins.
    pub async fn acquire(&self, plugin_id: &PluginId, task_id: i32) -> Result<PluginHandle> {
        let snapshot = self.registry.snapshot();
        let entry = registered_entry(&snapshot, plugin_id)?;

        match entry.manifest.runtime.state {
            PluginStateConfig::Persistent => {
                let instance_lock = self
                    .instances
                    .get(plugin_id)
                    .map(|r| Arc::clone(r.value()))
                    .ok_or_else(|| ManagerError::PluginNotFound(plugin_id.clone()))?;

                let mut instance = instance_lock.lock().await;
                let outdated =
                    !Arc::ptr_eq(&instance.entry, entry) && !instance.lifecycle.is_busy();
                if instance.lifecycle.is_failed() || outdated {
                    if outdated {
                        info!(plugin = %plugin_id, "plugin changed on disk, restarting persistent instance");
                        stop_instance(&mut instance).await;
                    } else {
                        warn!(plugin = %plugin_id, "persistent plugin failed, restarting");
                    }
                    drop(instance);
                    self.restart_persistent(plugin_id).await?;
                    return Err(ManagerError::PluginBusy(plugin_id.clone()));
                }
                if !instance.lifecycle.can_acquire() {
                    return Err(ManagerError::PluginBusy(plugin_id.clone()));
                }

                instance.lifecycle = PluginLifecycle::Busy { task_id };
                drop(instance);

                Ok(PluginHandle::new(
                    plugin_id.clone(),
                    Arc::clone(entry),
                    instance_lock,
                    None,
                ))
            }
            PluginStateConfig::Ephemeral => {
                info!(plugin = %plugin_id, "spawning ephemeral plugin instance");

                // Clean up stale iceoryx2 resources from previously killed
                // plugin processes. Without this, a dead server port remains
                // registered on the service and the new process fails with
                // ExceedsMaxSupportedServers.
                self.ipc.cleanup_dead_nodes().await;

                let mut instance = spawn_host_plugin(entry, self.ipc.clone()).await?;
                instance.lifecycle = PluginLifecycle::Ready;
                instance.lifecycle = PluginLifecycle::Busy { task_id };

                let instance_lock = Arc::new(Mutex::new(instance));

                Ok(PluginHandle::new(
                    plugin_id.clone(),
                    Arc::clone(entry),
                    instance_lock,
                    None,
                ))
            }
            PluginStateConfig::Scoped => Err(ManagerError::ScopedNotImplemented),
        }
    }

    /// Forcefully stop the process behind a handle (cancellation, timeout or
    /// crash). Persistent host plugins are respawned. Guest handles are just
    /// released.
    ///
    /// # Errors
    ///
    /// Returns the [`restart_persistent`](Self::restart_persistent) error if a
    /// persistent host plugin cannot be respawned.
    pub async fn kill_handle(&self, handle: PluginHandle) -> Result<()> {
        let mut instance = handle.instance().lock().await;
        let PluginRuntime::Host(host) = &mut instance.runtime else {
            drop(instance);
            handle.release().await;
            return Ok(());
        };
        if let Err(e) = host.process.kill().await {
            debug!(plugin = %handle.plugin_id(), error = %e, "kill failed (process likely exited)");
        }
        instance.lifecycle = PluginLifecycle::Stopped;
        drop(instance);

        if handle.entry().manifest.runtime.state == PluginStateConfig::Persistent {
            self.restart_persistent(handle.plugin_id()).await?;
        }
        Ok(())
    }

    /// Respawn a persistent host plugin, replacing its instance entry with a
    /// fresh `Starting` instance.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::PluginNotFound`] if the plugin is not registered,
    /// [`ManagerError::SpawnFailed`] if the process cannot be spawned, or
    /// [`ManagerError::Transport`] / [`ManagerError::ExecutionFailed`] if its
    /// IPC channels cannot be opened.
    pub async fn restart_persistent(&self, plugin_id: &PluginId) -> Result<()> {
        let snapshot = self.registry.snapshot();
        let entry = registered_entry(&snapshot, plugin_id)?;

        self.ipc.remove_channels(plugin_id.clone());
        self.ipc.cleanup_dead_nodes().await;
        let instance = spawn_host_plugin(entry, self.ipc.clone()).await?;
        self.instances
            .insert(plugin_id.clone(), Arc::new(Mutex::new(instance)));
        info!(plugin = %plugin_id, "persistent plugin restarted");
        Ok(())
    }

    /// The daemon's mutual-TLS credentials for guest plugin connections.
    pub fn guest_tls(&self) -> &GuestClientTls {
        &self.guest_tls
    }

    /// Register a guest plugin running inside a VM.
    ///
    /// Establishes mutual-TLS gRPC connections to `endpoint` and creates a
    /// [`PluginInstance`] in the [`Ready`](PluginLifecycle::Ready) state.
    /// Returns a [`PluginHandle`] that the caller owns exclusively, bypassing
    /// the shared instances map to avoid contention between parallel tasks.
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
        let snapshot = self.registry.snapshot();
        let entry = registered_entry(&snapshot, plugin_id)?;

        let mut grpc_client = GrpcClient::connect(endpoint, &self.guest_tls)
            .await
            .map_err(ManagerError::Transport)?;
        let control_client = Arc::new(Mutex::new(
            GrpcClient::connect(endpoint, &self.guest_tls)
                .await
                .map_err(ManagerError::Transport)?,
        ));

        // Initialize the guest plugin (triggers on_start, decoder/provider registration).
        let init_resp = grpc_client
            .initialize(0, std::collections::HashMap::new())
            .await
            .map_err(ManagerError::Transport)?;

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

        let mut instance = PluginInstance {
            entry: Arc::clone(entry),
            lifecycle: PluginLifecycle::Ready,
            runtime: PluginRuntime::Guest(GuestRuntime { grpc_client }),
            started_at: Some(Instant::now()),
            last_health_check: None,
            log_file_path: None,
        };

        // Start consuming the guest plugin's log stream in the background.
        if let PluginRuntime::Guest(guest) = &mut instance.runtime {
            match guest
                .grpc_client
                .stream_logs(LogReplay::IncludeBuffered)
                .await
            {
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
                        &self.log_dir,
                        &run_id,
                    );
                    instance.log_file_path = Some(log_path);
                    debug!(plugin = %plugin_id, "log stream consumer started");
                }
                Err(e) => {
                    warn!(
                        plugin = %plugin_id,
                        error = %e,
                        "failed to start log stream (non-fatal)"
                    );
                }
            }
        }

        info!(plugin = %plugin_id, addr = %endpoint.addr, "guest plugin registered");

        let instance_lock = Arc::new(Mutex::new(instance));

        Ok(PluginHandle::new(
            plugin_id.clone(),
            Arc::clone(entry),
            instance_lock,
            Some(control_client),
        ))
    }

    /// Remove a previously registered guest plugin instance.
    ///
    /// Called after task execution to clean up stale gRPC connections when the
    /// VM that hosted the plugin is about to be reverted or destroyed.
    pub fn unregister_guest(&self, plugin_id: &PluginId) {
        if self.instances.remove(plugin_id).is_some() {
            info!(plugin = %plugin_id, "guest plugin unregistered");
        }
    }

    /// Reconcile the running instances with the current registry state.
    /// Never interrupts a task: an instance that is executing one is left
    /// alone.
    ///
    /// - Stops idle instances whose plugins have been removed from the
    ///   registry or are no longer persistent host plugins.
    /// - Restarts idle persistent instances whose plugin was reloaded from
    ///   disk. Busy ones are restarted by their next
    ///   [`acquire`](Self::acquire).
    /// - Spawns newly discovered persistent host plugins.
    ///
    /// Returns how many instances of no-longer-registered plugins were busy
    /// and still need stopping; call again later to retire them.
    pub async fn reconcile(&self) -> usize {
        let snapshot = self.registry.snapshot();
        let mut deferred = 0;

        let instances: Vec<(PluginId, Arc<Mutex<PluginInstance>>)> = self
            .instances
            .iter()
            .map(|r| (r.key().clone(), Arc::clone(r.value())))
            .collect();

        for (plugin_id, instance_lock) in instances {
            let current = snapshot
                .get(&plugin_id)
                .filter(|entry| is_persistent_host(entry));

            // A held lock means the instance is executing a task.
            let Ok(mut instance) = instance_lock.try_lock() else {
                deferred += usize::from(current.is_none());
                continue;
            };
            if current.is_some_and(|entry| Arc::ptr_eq(entry, &instance.entry)) {
                continue;
            }
            if instance.lifecycle.is_busy() {
                deferred += usize::from(current.is_none());
                continue;
            }

            stop_instance(&mut instance).await;
            drop(instance);

            if current.is_some() {
                info!(plugin = %plugin_id, "plugin changed on disk, restarting persistent instance");
                if let Err(e) = self.restart_persistent(&plugin_id).await {
                    warn!(plugin = %plugin_id, error = %e, "failed to restart reloaded persistent plugin");
                }
            } else {
                info!(plugin = %plugin_id, "plugin no longer registered as persistent host, instance stopped");
                self.instances.remove(&plugin_id);
                self.ipc.remove_channels(plugin_id.clone());
            }
        }

        // Spawn new persistent host plugins that should be running.
        for entry in snapshot.list() {
            if is_persistent_host(entry) && !self.instances.contains_key(&entry.id) {
                info!(plugin = %entry.id, "spawning newly discovered persistent host plugin");
                match spawn_host_plugin(entry, self.ipc.clone()).await {
                    Ok(instance) => {
                        self.instances
                            .insert(entry.id.clone(), Arc::new(Mutex::new(instance)));
                    }
                    Err(e) => {
                        warn!(plugin = %entry.id, error = %e, "failed to spawn new persistent plugin");
                    }
                }
            }
        }

        deferred
    }

    /// Shut down the plugin manager, stopping all running instances and the
    /// health check loop.
    pub async fn shutdown(&self) {
        info!("shutting down plugin manager");

        // Signal the health check loop to stop.
        self.token.cancel();

        // Stop all running plugin instances.
        for entry in self.instances.iter() {
            let plugin_id = entry.key();
            let mut instance = entry.value().lock().await;

            if instance.lifecycle.is_running() {
                debug!(plugin = %plugin_id, "stopping plugin instance");
                instance.lifecycle = PluginLifecycle::Stopping;

                if let PluginRuntime::Host(ref mut host) = instance.runtime {
                    let _ = host.process.kill().await;
                }

                instance.lifecycle = PluginLifecycle::Stopped;
                self.ipc.remove_channels(plugin_id.clone());
            }
        }

        info!("all plugin instances stopped");
    }

    /// Returns a reference to the underlying plugin registry.
    pub fn registry(&self) -> &Arc<PluginRegistry> {
        &self.registry
    }

    /// Returns the IPC reactor handle (also the daemon event emitter).
    pub fn emitter(&self) -> &IpcReactorHandle {
        &self.ipc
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

/// Whether the registry entry describes a plugin the manager keeps running:
/// a persistent host plugin.
fn is_persistent_host(entry: &PluginEntry) -> bool {
    entry.manifest.runtime.state == PluginStateConfig::Persistent
        && entry.manifest.plugin.plugin_type == PluginTypeConfig::Host
}

/// Stop an idle instance, killing its process if it is a host plugin.
async fn stop_instance(instance: &mut PluginInstance) {
    instance.lifecycle = PluginLifecycle::Stopping;
    if let PluginRuntime::Host(host) = &mut instance.runtime
        && let Err(e) = host.process.kill().await
    {
        debug!(plugin = %instance.entry.id, error = %e, "kill failed (process likely exited)");
    }
    instance.lifecycle = PluginLifecycle::Stopped;
}

/// Spawn a host plugin as a child process.
///
/// The plugin's IPC channels are opened first, so the daemon is subscribed
/// before the plugin can announce its API in the `PluginStarted` handshake.
/// The returned instance is in the [`Starting`](PluginLifecycle::Starting)
/// state with the process handle attached and keeps `entry` to tell whether
/// the registry has reloaded the plugin since.
async fn spawn_host_plugin(
    entry: &Arc<PluginEntry>,
    ipc: IpcReactorHandle,
) -> Result<PluginInstance> {
    ipc.open_channels(&entry.id).await?;
    let interpreter = entry.manifest.python_interpreter(&entry.plugin_dir);
    let child = plugin_command(&entry.binary_path, interpreter.as_deref())
        .env("MALBOX_PLUGIN_ID", entry.id.as_str())
        .kill_on_drop(true)
        .process_group(0)
        .spawn()
        .map_err(|e| ManagerError::SpawnFailed(entry.id.clone(), e.to_string()))?;

    Ok(PluginInstance {
        entry: Arc::clone(entry),
        lifecycle: PluginLifecycle::Starting,
        runtime: PluginRuntime::Host(HostRuntime {
            process: child,
            ipc,
        }),
        started_at: Some(Instant::now()),
        last_health_check: None,
        log_file_path: None,
    })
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
