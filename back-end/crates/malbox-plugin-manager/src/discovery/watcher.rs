//! The plugin directories waiting to be rescanned, and the filesystem
//! watcher that marks them.

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::Notify;
use tracing::error;

use super::error::WatcherError;

/// Plugin directories marked dirty since the registry last rescanned, by the
/// watcher or by an explicit rescan request.
///
/// The registry rescans each dirty directory as a whole, so the order and
/// kind of individual changes do not matter.
#[derive(Debug, Default)]
pub(crate) struct Pending {
    dirty: Mutex<HashSet<PathBuf>>,
    activity: Notify,
}

impl Pending {
    /// Mark the plugin directory `dir` dirty and wake [`Pending::activity`].
    pub(crate) fn mark(&self, dir: PathBuf) {
        self.dirty
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir);
        self.activity.notify_one();
    }

    /// Wait until a directory is marked. A mark made while nobody was
    /// waiting completes the next call immediately.
    pub(crate) async fn activity(&self) {
        self.activity.notified().await;
    }

    /// Take every plugin directory marked since the last call.
    pub(crate) fn drain(&self) -> Vec<PathBuf> {
        let mut dirty = self.dirty.lock().unwrap_or_else(PoisonError::into_inner);
        dirty.drain().collect()
    }
}

/// Filesystem watcher that marks the top-level plugin subdirectory every
/// relevant event touched in [`Pending`].
pub(crate) struct Watcher {
    _backend: RecommendedWatcher,
}

impl Watcher {
    pub(crate) fn start(plugin_dir: &Path, pending: Arc<Pending>) -> Result<Self, WatcherError> {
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

            for path in &event.paths {
                if let Some(plugin_subdir) = resolve_plugin_dir(path, &plugin_dir_owned) {
                    pending.mark(plugin_subdir);
                }
            }
        })?;

        watcher.watch(plugin_dir, RecursiveMode::Recursive)?;

        Ok(Self { _backend: watcher })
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

    fn watch(dir: &Path) -> (Watcher, Arc<Pending>) {
        let pending = Arc::new(Pending::default());
        let watcher = Watcher::start(dir, Arc::clone(&pending)).unwrap();
        (watcher, pending)
    }

    #[test]
    fn drain_pending_empty_initially() {
        let tmp = TempDir::new().unwrap();
        let (_watcher, pending) = watch(tmp.path());
        assert_eq!(pending.drain(), Vec::<PathBuf>::new());
    }

    #[test]
    fn detects_new_directory() {
        let tmp = TempDir::new().unwrap();
        let (_watcher, pending) = watch(tmp.path());

        let plugin_dir = tmp.path().join("new-plugin");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(plugin_dir.join("plugin.toml"), "test").unwrap();

        thread::sleep(Duration::from_millis(800));

        assert_eq!(pending.drain(), vec![plugin_dir]);
    }

    #[test]
    fn drain_clears_pending() {
        let tmp = TempDir::new().unwrap();
        let (_watcher, pending) = watch(tmp.path());

        std::fs::create_dir_all(tmp.path().join("plugin-x")).unwrap();
        thread::sleep(Duration::from_millis(800));

        let first = pending.drain();
        assert_ne!(first, Vec::<PathBuf>::new());

        let second = pending.drain();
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
