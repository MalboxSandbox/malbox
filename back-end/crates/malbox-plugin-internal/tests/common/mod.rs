//! A plugin manager on a live IPC reactor, shared by the manager tests.

use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use malbox_plugin_internal::manager::PluginManager;
use malbox_plugin_internal::manager::ipc_reactor::{IpcReactor, IpcReactorHandle};
use malbox_plugin_internal::registry::PluginRegistry;
use malbox_plugin_internal::transport::daemon::GuestClientTls;
use malbox_plugin_wasm::{MemoryStore, Runtime, WasmSettings};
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
    /// Its WASM runtime keeps its code cache and secrets under `log_dir`.
    pub(crate) fn start(
        registry: Arc<PluginRegistry>,
        health_interval: Duration,
        log_dir: PathBuf,
    ) -> Self {
        let wasm = Runtime::new(WasmSettings {
            cache_dir: log_dir.join("wasm/cache"),
            secrets_dir: log_dir.join("wasm/secrets"),
            store: Arc::new(MemoryStore::new()),
        })
        .expect("start wasm runtime");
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
            wasm,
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
