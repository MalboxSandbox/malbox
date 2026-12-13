pub mod error;
pub mod manifest;
mod scanner;
pub mod settings;
pub mod snapshot;
pub mod types;
mod watcher;

use arc_swap::ArcSwap;
use error::{RegistryError, ScanError};
use scanner::Scanner;
use settings::RegistrySettings;
use snapshot::{PluginSnapshot, PluginSnapshotInner};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use types::PluginId;
use watcher::Watcher;

/// Quiet period [`PluginRegistry::changed`] waits for after the last
/// filesystem event, so a plugin directory that is still being copied is
/// rescanned once it is complete.
const SETTLE: Duration = Duration::from_millis(500);

/// Tracks what changed during an `apply_pending()` call.
#[derive(Debug, Default)]
pub struct RegistryDiff {
    /// Plugins discovered for the first time.
    pub added: Vec<PluginId>,
    /// Already-known plugins whose directory changed and was rescanned.
    pub updated: Vec<PluginId>,
    /// Plugins whose directory disappeared.
    pub removed: Vec<PluginId>,
    /// Plugin directories that failed to rescan, with the error message.
    pub errors: Vec<(PathBuf, String)>,
}

impl RegistryDiff {
    /// Whether the pass changed nothing and hit no errors.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.updated.is_empty()
            && self.removed.is_empty()
            && self.errors.is_empty()
    }

    /// Whether the pass added, updated or removed at least one plugin, i.e.
    /// whether it published a new snapshot.
    pub fn changes_plugins(&self) -> bool {
        !(self.added.is_empty() && self.updated.is_empty() && self.removed.is_empty())
    }
}

/// The plugin registry: discovers, tracks, and provides access to plugins.
pub struct PluginRegistry {
    scanner: Scanner,
    watcher: Option<Watcher>,
    current: ArcSwap<PluginSnapshotInner>,
}

impl std::fmt::Debug for PluginRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginRegistry")
            .field("plugin_dir", &self.scanner.plugin_dir())
            .field("plugins", &self.current.load().plugins.len())
            .field("watching", &self.watcher.is_some())
            .finish_non_exhaustive()
    }
}

impl PluginRegistry {
    /// Create the registry and scan for existing plugins, resolving each
    /// against `settings`. The directory is not watched: the plugin set
    /// stays fixed, [`changed`](Self::changed) never completes and
    /// [`apply_pending`](Self::apply_pending) is a no-op.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Scan`] if the plugin directory is missing or
    /// unreadable.
    pub fn new(
        plugin_dir: PathBuf,
        settings: Arc<RegistrySettings>,
    ) -> Result<Self, RegistryError> {
        Self::scan(plugin_dir, settings, None)
    }

    /// Create the registry, scan for existing plugins, and watch the directory
    /// so [`changed`](Self::changed) and [`apply_pending`](Self::apply_pending)
    /// pick up plugins that are added, edited or removed later. Every plugin
    /// is resolved against `settings`.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Scan`] if the plugin directory is missing or
    /// unreadable, or [`RegistryError::Watcher`] if the filesystem watcher
    /// cannot be started.
    pub fn watching(
        plugin_dir: PathBuf,
        settings: Arc<RegistrySettings>,
    ) -> Result<Self, RegistryError> {
        if !plugin_dir.is_dir() {
            return Err(ScanError::DirectoryNotFound(plugin_dir).into());
        }
        // Watch before scanning so nothing changed during the scan is missed.
        let watcher = Watcher::start(&plugin_dir)?;
        Self::scan(plugin_dir, settings, Some(watcher))
    }

    fn scan(
        plugin_dir: PathBuf,
        settings: Arc<RegistrySettings>,
        watcher: Option<Watcher>,
    ) -> Result<Self, RegistryError> {
        let scanner = Scanner::new(plugin_dir, settings);
        let entries = scanner.scan_all()?;

        let plugins = entries
            .into_iter()
            .map(|e| (e.id.clone(), Arc::new(e)))
            .collect();
        let snapshot = PluginSnapshotInner::new(plugins);

        Ok(Self {
            scanner,
            watcher,
            current: ArcSwap::from_pointee(snapshot),
        })
    }

    /// Get the current plugin snapshot. Cheap (Arc clone).
    pub fn snapshot(&self) -> PluginSnapshot {
        PluginSnapshot::from_inner(self.current.load_full())
    }

    /// Wait until the plugin directory changed and then stayed quiet for a
    /// short settle period. Never completes when the registry is not watching.
    pub async fn changed(&self) {
        let Some(watcher) = &self.watcher else {
            return std::future::pending().await;
        };
        watcher.activity().await;
        while tokio::time::timeout(SETTLE, watcher.activity())
            .await
            .is_ok()
        {}
    }

    /// Rescan every plugin directory that changed since the last call and
    /// publish a new snapshot. Returns a diff of what changed; always empty
    /// when the registry is not watching.
    ///
    /// A directory whose `plugin.toml` is gone removes the plugin it held. A
    /// directory without a manifest that held no plugin is ignored until its
    /// manifest appears. A directory now holding a plugin that cannot run
    /// (invalid, or targeting an unsupported plugin API) removes the plugin it
    /// held. A manifest that fails to parse, or that reuses the name of a
    /// plugin from another directory, leaves the previous entry in place. Both
    /// are reported in [`RegistryDiff::errors`].
    pub fn apply_pending(&self) -> RegistryDiff {
        let Some(watcher) = &self.watcher else {
            return RegistryDiff::default();
        };
        let dirs = watcher.drain_pending();
        if dirs.is_empty() {
            return RegistryDiff::default();
        }

        let mut plugins = self.current.load().plugins.clone();
        let mut diff = RegistryDiff::default();

        for dir in dirs {
            let previous = plugins
                .values()
                .find(|e| e.plugin_dir == dir)
                .map(|e| e.id.clone());

            if !dir.join("plugin.toml").is_file() {
                if let Some(id) = previous {
                    plugins.remove(&id);
                    diff.removed.push(id);
                }
                continue;
            }

            let entry = match self.scanner.scan_one(&dir) {
                Ok(entry) => entry,
                Err(e) => {
                    // A complete plugin that cannot run must not stay
                    // registered; a half-written manifest keeps the old entry.
                    if e.is_unusable_plugin()
                        && let Some(id) = previous
                    {
                        plugins.remove(&id);
                        diff.removed.push(id);
                    }
                    diff.errors.push((dir, e.to_string()));
                    continue;
                }
            };
            let id = entry.id.clone();
            if let Some(other) = plugins.get(&id).filter(|e| e.plugin_dir != dir) {
                let message = format!(
                    "plugin name '{id}' is already registered from {}",
                    other.plugin_dir.display()
                );
                diff.errors.push((dir, message));
                continue;
            }
            if let Some(old) = previous.filter(|old| *old != id) {
                plugins.remove(&old);
                diff.removed.push(old);
            }
            if plugins.insert(id.clone(), Arc::new(entry)).is_some() {
                diff.updated.push(id);
            } else {
                diff.added.push(id);
            }
        }

        if diff.changes_plugins() {
            self.current
                .store(Arc::new(PluginSnapshotInner::new(plugins)));
        }
        diff
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    fn create_plugin(parent: &Path, name: &str) {
        let dir = parent.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("plugin.toml"),
            format!(
                r#"
[plugin]
name = "{name}"
version = "1.0.0"
type = "host"
api = "3.0"

[runtime]
state = "ephemeral"
execution = "parallel"
"#
            ),
        )
        .unwrap();
        let binary = dir.join(name);
        std::fs::write(
            &binary,
            "#!/bin/sh\necho '{\"jobs\":[\"analyze_artifact\"]}'\n",
        )
        .unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn new_discovers_existing_plugins() {
        let tmp = TempDir::new().unwrap();
        create_plugin(tmp.path(), "plugin-a");
        create_plugin(tmp.path(), "plugin-b");

        let registry = PluginRegistry::watching(tmp.path().to_path_buf(), Arc::default()).unwrap();
        let snapshot = registry.snapshot();

        assert_eq!(snapshot.len(), 2);
    }

    #[test]
    fn snapshot_is_consistent() {
        let tmp = TempDir::new().unwrap();
        create_plugin(tmp.path(), "my-plugin");

        let registry = PluginRegistry::watching(tmp.path().to_path_buf(), Arc::default()).unwrap();
        let snap1 = registry.snapshot();
        let snap2 = registry.snapshot();

        assert_eq!(snap1.len(), snap2.len());
        assert_eq!(snap1.len(), 1);
    }

    #[test]
    fn apply_pending_no_changes() {
        let tmp = TempDir::new().unwrap();
        let registry = PluginRegistry::watching(tmp.path().to_path_buf(), Arc::default()).unwrap();
        let diff = registry.apply_pending();
        assert!(diff.is_empty());
    }

    #[test]
    fn apply_pending_picks_up_new_plugin() {
        let tmp = TempDir::new().unwrap();
        let registry = PluginRegistry::watching(tmp.path().to_path_buf(), Arc::default()).unwrap();

        assert_eq!(registry.snapshot().len(), 0);

        create_plugin(tmp.path(), "new-plugin");
        thread::sleep(Duration::from_millis(800));

        let diff = registry.apply_pending();
        assert_eq!(diff.added, vec![PluginId::new("new-plugin")]);
        assert_eq!(registry.snapshot().len(), 1);
    }

    #[test]
    fn apply_pending_updates_and_removes_by_directory() {
        let tmp = TempDir::new().unwrap();
        create_plugin(tmp.path(), "plugin-dir");
        let registry = PluginRegistry::watching(tmp.path().to_path_buf(), Arc::default()).unwrap();
        let before = Arc::clone(
            registry
                .snapshot()
                .get(&PluginId::new("plugin-dir"))
                .unwrap(),
        );

        create_plugin(tmp.path(), "plugin-dir");
        thread::sleep(Duration::from_millis(800));
        let diff = registry.apply_pending();
        assert_eq!(diff.updated, vec![PluginId::new("plugin-dir")]);
        let after = Arc::clone(
            registry
                .snapshot()
                .get(&PluginId::new("plugin-dir"))
                .unwrap(),
        );
        assert!(!Arc::ptr_eq(&before, &after));

        std::fs::remove_dir_all(tmp.path().join("plugin-dir")).unwrap();
        thread::sleep(Duration::from_millis(800));
        let diff = registry.apply_pending();
        assert_eq!(diff.removed, vec![PluginId::new("plugin-dir")]);
        assert!(registry.snapshot().is_empty());
    }

    #[test]
    fn apply_pending_removes_plugin_rebuilt_for_unsupported_api() {
        let tmp = TempDir::new().unwrap();
        create_plugin(tmp.path(), "plugin-dir");
        let registry = PluginRegistry::watching(tmp.path().to_path_buf(), Arc::default()).unwrap();
        assert_eq!(registry.snapshot().len(), 1);

        let manifest = tmp.path().join("plugin-dir/plugin.toml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(&manifest, text.replace(r#"api = "3.0""#, r#"api = "99.0""#)).unwrap();
        thread::sleep(Duration::from_millis(800));

        let diff = registry.apply_pending();
        assert_eq!(diff.removed, vec![PluginId::new("plugin-dir")]);
        assert_eq!(diff.errors.len(), 1);
        assert!(registry.snapshot().is_empty());
    }

    #[test]
    fn apply_pending_rejects_duplicate_name_from_other_directory() {
        let tmp = TempDir::new().unwrap();
        create_plugin(tmp.path(), "dup");
        let registry = PluginRegistry::watching(tmp.path().to_path_buf(), Arc::default()).unwrap();

        let other = tmp.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::copy(
            tmp.path().join("dup/plugin.toml"),
            other.join("plugin.toml"),
        )
        .unwrap();
        thread::sleep(Duration::from_millis(800));

        let diff = registry.apply_pending();
        assert!(!diff.changes_plugins());
        assert_eq!(diff.errors.len(), 1);
        assert_eq!(
            registry
                .snapshot()
                .get(&PluginId::new("dup"))
                .unwrap()
                .plugin_dir,
            tmp.path().join("dup")
        );
    }

    #[tokio::test]
    async fn changed_fires_once_a_dropped_plugin_settles() {
        let tmp = TempDir::new().unwrap();
        let registry = PluginRegistry::watching(tmp.path().to_path_buf(), Arc::default()).unwrap();

        create_plugin(tmp.path(), "dropped");
        tokio::time::timeout(Duration::from_secs(5), registry.changed())
            .await
            .unwrap();

        let diff = registry.apply_pending();
        assert_eq!(diff.added, vec![PluginId::new("dropped")]);
        assert!(registry.snapshot().get(&PluginId::new("dropped")).is_some());
    }

    #[tokio::test]
    async fn unwatched_registry_ignores_changes() {
        let tmp = TempDir::new().unwrap();
        let registry = PluginRegistry::new(tmp.path().to_path_buf(), Arc::default()).unwrap();

        create_plugin(tmp.path(), "ignored");
        let changed = tokio::time::timeout(Duration::from_millis(800), registry.changed()).await;
        assert!(changed.is_err());
        assert!(registry.apply_pending().is_empty());
        assert!(registry.snapshot().is_empty());
    }

    #[test]
    fn new_with_nonexistent_dir_fails() {
        let result =
            PluginRegistry::watching(PathBuf::from("/nonexistent/plugins"), Arc::default());
        assert!(result.is_err());
    }

    #[test]
    fn empty_dir_creates_empty_registry() {
        let tmp = TempDir::new().unwrap();
        let registry = PluginRegistry::watching(tmp.path().to_path_buf(), Arc::default()).unwrap();
        assert!(registry.snapshot().is_empty());
    }
}
