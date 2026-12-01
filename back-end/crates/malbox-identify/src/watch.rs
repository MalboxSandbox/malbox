//! Filesystem watcher for the identification source directory.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::Notify;
use tracing::error;

use crate::IdentifyError;
use crate::rules::is_rule_file;
use crate::snapshot::{CONFIG_FILE, MAGIC_DIR, RULES_DIR, is_magic_file};

/// Quiet period after the last change before [`SourcesWatcher::changed`]
/// completes, so an editor's write-and-rename or a multi-file copy reloads
/// once.
const SETTLE: Duration = Duration::from_millis(500);

/// Watches a source directory (recursively) for changes to `identify.toml`,
/// `rules/*.yar|*.yara` and `magic/*.magic` (hidden files ignored).
pub struct SourcesWatcher {
    _backend: RecommendedWatcher,
    activity: Arc<Notify>,
}

impl std::fmt::Debug for SourcesWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourcesWatcher").finish_non_exhaustive()
    }
}

impl SourcesWatcher {
    /// Starts watching `dir`, which must exist.
    ///
    /// # Errors
    ///
    /// [`IdentifyError::Io`] when `dir` cannot be resolved, and
    /// [`IdentifyError::Watch`] when the watcher backend cannot be created
    /// or `dir` cannot be watched (e.g. the inotify watch limit is reached).
    pub fn start(dir: &Path) -> Result<Self, IdentifyError> {
        // Backends may report canonical paths; match events against the
        // canonical directory so relative or symlinked paths still work.
        let dir = &dir.canonicalize().map_err(crate::error::io(dir))?;
        let watch_err = |source| IdentifyError::Watch {
            path: dir.clone(),
            source,
        };
        let activity = Arc::new(Notify::new());
        let on_change = Arc::clone(&activity);
        let root: PathBuf = dir.clone();
        let mut backend =
            notify::recommended_watcher(move |res: notify::Result<Event>| match res {
                Ok(event) if touches_source(&root, &event) => on_change.notify_one(),
                Ok(_) => {}
                Err(e) => error!(error = %e, "Identification sources watcher error"),
            })
            .map_err(watch_err)?;
        backend
            .watch(dir, RecursiveMode::Recursive)
            .map_err(watch_err)?;
        Ok(Self {
            _backend: backend,
            activity,
        })
    }

    /// Waits until a source changed and then stayed quiet for a short settle
    /// period. A change recorded while nobody was waiting completes the next
    /// call immediately.
    pub async fn changed(&self) {
        self.activity.notified().await;
        while tokio::time::timeout(SETTLE, self.activity.notified())
            .await
            .is_ok()
        {}
    }
}

fn touches_source(dir: &Path, event: &Event) -> bool {
    matches!(
        event.kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
    ) && event.paths.iter().any(|p| is_source_path(dir, p))
}

/// Whether `path` is a source under `dir`: `identify.toml` at the root, a
/// non-hidden rule file in `rules/` or magic file in `magic/`.
fn is_source_path(dir: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(dir) else {
        return false;
    };
    let mut parts = rel.components();
    match (parts.next(), parts.next(), parts.next()) {
        (Some(file), None, None) => file.as_os_str() == CONFIG_FILE,
        (Some(sub), Some(_), None) if sub.as_os_str() == RULES_DIR => is_rule_file(path),
        (Some(sub), Some(_), None) if sub.as_os_str() == MAGIC_DIR => is_magic_file(path),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_paths() {
        let dir = Path::new("/x");
        assert!(is_source_path(dir, Path::new("/x/identify.toml")));
        assert!(is_source_path(dir, Path::new("/x/rules/a.yar")));
        assert!(is_source_path(dir, Path::new("/x/rules/a.yara")));
        assert!(is_source_path(dir, Path::new("/x/magic/a.magic")));
        assert!(!is_source_path(dir, Path::new("/x/a.yar")));
        assert!(!is_source_path(dir, Path::new("/x/rules/.a.yar.swp")));
        assert!(!is_source_path(dir, Path::new("/x/rules/sub/a.yar")));
        assert!(!is_source_path(dir, Path::new("/x/magic/a.yar")));
        assert!(!is_source_path(dir, Path::new("/x/rules/identify.toml")));
    }

    #[tokio::test]
    async fn changed_fires_for_source_files_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("rules")).expect("mkdir");
        let watcher = SourcesWatcher::start(dir.path()).expect("watcher starts");

        std::fs::write(dir.path().join("notes.txt"), "x").expect("write");
        std::fs::write(dir.path().join("rules/.a.yar.swp"), "x").expect("write");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), watcher.changed())
                .await
                .is_err(),
            "non-source files must not trigger a reload"
        );

        std::fs::write(dir.path().join("rules/a.yar"), "rule a { condition: true }")
            .expect("write");
        tokio::time::timeout(Duration::from_secs(5), watcher.changed())
            .await
            .expect("writing a rule file triggers a reload");
    }
}
