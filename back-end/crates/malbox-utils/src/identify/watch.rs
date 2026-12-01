//! Filesystem watcher for the custom identification rules directory.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::Notify;
use tracing::error;

use super::{RulesError, is_rule_file};

/// Quiet period after the last change before [`RulesWatcher::changed`]
/// completes, so an editor's write-and-rename or a multi-file copy reloads
/// the rules once.
const SETTLE: Duration = Duration::from_millis(500);

/// Watches a rules directory for rule files (`*.yar`, `*.yara`) that are
/// added, edited, renamed or removed.
pub struct RulesWatcher {
    _backend: RecommendedWatcher,
    activity: Arc<Notify>,
}

impl std::fmt::Debug for RulesWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RulesWatcher").finish_non_exhaustive()
    }
}

impl RulesWatcher {
    /// Starts watching `dir`, which must exist.
    ///
    /// # Errors
    ///
    /// [`RulesError::Watch`] when the watcher backend cannot be created or
    /// `dir` cannot be watched (e.g. the inotify watch limit is reached).
    pub fn start(dir: &Path) -> Result<Self, RulesError> {
        let watch_err = |source| RulesError::Watch {
            path: dir.to_path_buf(),
            source,
        };
        let activity = Arc::new(Notify::new());
        let on_change = Arc::clone(&activity);
        let mut backend =
            notify::recommended_watcher(move |res: notify::Result<Event>| match res {
                Ok(event) if touches_rule_file(&event) => on_change.notify_one(),
                Ok(_) => {}
                Err(e) => error!(error = %e, "Identification rules watcher error"),
            })
            .map_err(watch_err)?;
        backend
            .watch(dir, RecursiveMode::NonRecursive)
            .map_err(watch_err)?;
        Ok(Self {
            _backend: backend,
            activity,
        })
    }

    /// Waits until a rule file changed and then stayed quiet for a short
    /// settle period. A change recorded while nobody was waiting completes
    /// the next call immediately.
    pub async fn changed(&self) {
        self.activity.notified().await;
        while tokio::time::timeout(SETTLE, self.activity.notified())
            .await
            .is_ok()
        {}
    }
}

fn touches_rule_file(event: &Event) -> bool {
    matches!(
        event.kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
    ) && event.paths.iter().any(|p| is_rule_file(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn changed_fires_for_rule_files_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let watcher = RulesWatcher::start(dir.path()).expect("watcher starts");

        std::fs::write(dir.path().join("notes.txt"), "x").expect("write");
        std::fs::write(dir.path().join(".a.yar.swp"), "x").expect("write");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), watcher.changed())
                .await
                .is_err(),
            "non-rule files must not trigger a reload"
        );

        std::fs::write(dir.path().join("a.yar"), "rule a { condition: true }").expect("write");
        tokio::time::timeout(Duration::from_secs(5), watcher.changed())
            .await
            .expect("writing a rule file triggers a reload");
    }
}
