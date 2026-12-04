//! A plugin manager on a live IPC reactor, shared by the manager tests.

use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use malbox_plugin_internal::manager::ipc_reactor::{IpcReactor, IpcReactorHandle};
use malbox_plugin_internal::manager::{PluginManager, RestrictedSettings};
use malbox_plugin_internal::registry::PluginRegistry;
use malbox_plugin_internal::transport::daemon::GuestClientTls;
use tokio_util::sync::CancellationToken;

/// A [`PluginManager`] with its own IPC reactor.
///
/// The daemon's iceoryx2 services admit one reactor per machine, so a
/// file lock serialises these managers across test threads and processes.
/// Dropping one stops the reactor thread before releasing the lock.
pub(crate) struct LiveManager {
    pub(crate) manager: PluginManager,
    ipc: IpcReactorHandle,
    reactor: Option<JoinHandle<()>>,
    _lock: File,
}

impl LiveManager {
    /// Start a manager over `registry` health-checking every `health_interval`.
    /// Its restricted runtime, never used by privileged plugins, keeps its
    /// directories under `log_dir`.
    pub(crate) fn start(
        registry: Arc<PluginRegistry>,
        health_interval: Duration,
        log_dir: PathBuf,
    ) -> Self {
        let restricted = RestrictedSettings {
            containers: malbox_config::plugins::ContainersConfig::default(),
            staging_root: log_dir.join("restricted/staging"),
            run_root: Ok(log_dir.join("restricted/run")),
            state_dir: log_dir.join("restricted/state"),
        };
        Self::start_with(registry, health_interval, log_dir, restricted)
    }

    /// [`start`](Self::start) with explicit restricted runtime settings.
    pub(crate) fn start_with(
        registry: Arc<PluginRegistry>,
        health_interval: Duration,
        log_dir: PathBuf,
        restricted: RestrictedSettings,
    ) -> Self {
        let lock = File::create(std::env::temp_dir().join("malbox-test-ipc-reactor.lock"))
            .expect("create reactor lock file");
        lock.lock().expect("take reactor lock");
        let (ipc, reactor) = IpcReactor::spawn().expect("spawn IPC reactor");
        let manager = PluginManager::new(
            registry,
            ipc.clone(),
            health_interval,
            CancellationToken::new(),
            log_dir,
            GuestClientTls::from_pem(b"", b"", b""),
            restricted,
        );
        Self {
            manager,
            ipc,
            reactor: Some(reactor),
            _lock: lock,
        }
    }

    /// Stop every plugin instance, then the reactor.
    pub(crate) async fn shutdown(self) {
        self.manager.shutdown().await;
    }
}

impl Drop for LiveManager {
    fn drop(&mut self) {
        self.ipc.shutdown();
        if let Some(reactor) = self.reactor.take() {
            let _ = reactor.join();
        }
    }
}
