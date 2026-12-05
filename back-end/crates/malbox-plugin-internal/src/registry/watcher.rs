//! Filesystem watcher that records which plugin directories changed so the
//! registry can rescan them.

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::Notify;
use tracing::error;

use super::error::WatcherError;

/// Filesystem watcher that monitors the plugin directory for changes.
///
/// Every relevant event marks the top-level plugin subdirectory it touched as
/// dirty; the registry later rescans each dirty directory as a whole, so the
/// order and kind of individual events do not matter.
pub(crate) struct Watcher {
    _backend: RecommendedWatcher,
    dirty: Arc<Mutex<HashSet<PathBuf>>>,
    activity: Arc<Notify>,
}

impl Watcher {
    pub(crate) fn start(plugin_dir: &Path) -> Result<Self, WatcherError> {
        let dirty: Arc<Mutex<HashSet<PathBuf>>> = Arc::new(Mutex::new(HashSet::new()));
        let activity = Arc::new(Notify::new());
        let dirty_clone = Arc::clone(&dirty);
        let activity_clone = Arc::clone(&activity);
        let plugin_dir_owned = plugin_dir.to_path_buf();

        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            let event = match res {
                Ok(e) => e,
                Err(e) => {
                    error!(error = %e, "Filesystem watcher error");
                    return;
                }
            };

            if !matches!(
                event.kind,
                EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
            ) {
                return;
            }

            let mut marked = false;
            {
                let mut dirty = dirty_clone.lock().unwrap_or_else(PoisonError::into_inner);
                for path in &event.paths {
                    if let Some(plugin_subdir) = resolve_plugin_dir(path, &plugin_dir_owned) {
                        dirty.insert(plugin_subdir);
                        marked = true;
                    }
                }
            }
            if marked {
                activity_clone.notify_one();
            }
        })?;

        watcher.watch(plugin_dir, RecursiveMode::Recursive)?;

        Ok(Self {
            _backend: watcher,
            dirty,
            activity,
        })
    }

    /// Wait until the watcher records a change. A change recorded while
    /// nobody was waiting completes the next call immediately.
    pub(crate) async fn activity(&self) {
        self.activity.notified().await;
    }

    /// Take every plugin directory marked dirty since the last call.
    pub(crate) fn drain_pending(&self) -> Vec<PathBuf> {
        let mut dirty = self.dirty.lock().unwrap_or_else(PoisonError::into_inner);
        dirty.drain().collect()
    }
}

/// Map an event path to the top-level plugin subdirectory it belongs to.
///
/// Returns `None` for the plugin root itself and for paths that never affect
/// a plugin: hidden files and directories (editor swap files, VCS metadata)
/// and Python bytecode caches written when a script plugin runs.
fn resolve_plugin_dir(event_path: &Path, plugin_dir: &Path) -> Option<PathBuf> {
    let relative = event_path.strip_prefix(plugin_dir).ok()?;
    let mut components = relative.components();
    let first = components.next()?;
    let is_noise = |c: Component<'_>| {
        let name = c.as_os_str().to_string_lossy();
        name.starts_with('.') || name == "__pycache__"
    };
    if is_noise(first) || components.any(is_noise) {
        return None;
    }
    Some(plugin_dir.join(first))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    #[test]
    fn drain_pending_empty_initially() {
        let tmp = TempDir::new().unwrap();
        let watcher = Watcher::start(tmp.path()).unwrap();
        let changes = watcher.drain_pending();
        assert_eq!(changes, Vec::<PathBuf>::new());
    }

    #[test]
    fn detects_new_directory() {
        let tmp = TempDir::new().unwrap();
        let watcher = Watcher::start(tmp.path()).unwrap();

        let plugin_dir = tmp.path().join("new-plugin");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(plugin_dir.join("plugin.toml"), "test").unwrap();

        thread::sleep(Duration::from_millis(800));

        let changes = watcher.drain_pending();
        assert_eq!(changes, vec![plugin_dir]);
    }

    #[test]
    fn drain_clears_pending() {
        let tmp = TempDir::new().unwrap();
        let watcher = Watcher::start(tmp.path()).unwrap();

        std::fs::create_dir_all(tmp.path().join("plugin-x")).unwrap();
        thread::sleep(Duration::from_millis(800));

        let first = watcher.drain_pending();
        assert_ne!(first, Vec::<PathBuf>::new());

        let second = watcher.drain_pending();
        assert_eq!(second, Vec::<PathBuf>::new());
    }

    #[test]
    fn resolve_ignores_root_hidden_and_bytecode_paths() {
        let root = Path::new("/plugins");
        assert_eq!(
            resolve_plugin_dir(Path::new("/plugins/a/bin/a"), root),
            Some(PathBuf::from("/plugins/a"))
        );
        assert_eq!(resolve_plugin_dir(root, root), None);
        assert_eq!(resolve_plugin_dir(Path::new("/elsewhere/a"), root), None);
        assert_eq!(resolve_plugin_dir(Path::new("/plugins/.tmp"), root), None);
        assert_eq!(
            resolve_plugin_dir(Path::new("/plugins/a/.main.py.swp"), root),
            None
        );
        assert_eq!(
            resolve_plugin_dir(Path::new("/plugins/a/__pycache__/m.pyc"), root),
            None
        );
    }
}
