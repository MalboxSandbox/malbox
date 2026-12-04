//! Plugin manager lifecycle over an empty registry and a live IPC reactor.

mod common;

use std::sync::Arc;

use common::LiveManager;
use malbox_plugin_internal::manager::error::ManagerError;
use malbox_plugin_internal::registry::PluginRegistry;
use malbox_plugin_internal::registry::types::PluginId;
use tempfile::TempDir;
use tokio::time::Duration;

/// A manager over the empty registry of `tmp`.
fn empty_manager(tmp: &TempDir) -> LiveManager {
    let registry = Arc::new(
        PluginRegistry::new(tmp.path().to_path_buf(), Arc::default())
            .expect("scan empty plugin dir"),
    );
    assert!(registry.snapshot().is_empty(), "registry not empty");
    LiveManager::start(registry, Duration::from_mins(1), tmp.path().join(".logs"))
}

/// Acquiring an unknown plugin returns [`ManagerError::PluginNotFound`].
#[tokio::test]
async fn acquire_unknown_plugin_returns_not_found() {
    let tmp = TempDir::new().unwrap();
    let live = empty_manager(&tmp);

    let result = live.manager.acquire(&PluginId::new("nonexistent"), 1).await;
    assert!(matches!(result, Err(ManagerError::PluginNotFound(_))));

    live.shutdown().await;
}

/// A manager over an empty registry starts and shuts down cleanly.
#[tokio::test]
async fn create_with_empty_registry_and_shutdown() {
    let tmp = TempDir::new().unwrap();
    let live = empty_manager(&tmp);

    assert!(live.manager.registry().snapshot().is_empty());

    live.shutdown().await;
}

/// Reconciling an empty manager has nothing to defer.
#[tokio::test]
async fn reconcile_empty_manager() {
    let tmp = TempDir::new().unwrap();
    let live = empty_manager(&tmp);

    assert_eq!(live.manager.reconcile().await, 0);

    live.shutdown().await;
}
