//! Tests for loading configured registries and fetching git registries.

mod common;

use common::{commit_all, git, git_source, head, path_source, write_registry};
use malbox_config::RegistrySourceConfig;
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::registries::{RefreshMode, RegistrySet, Rollback, SourceKind, refresh};
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

/// The revision a git registry's cache says is in use.
fn cached_rev(cache: &Path, name: &str) -> String {
    let state: serde_json::Value = serde_json::from_slice(
        &std::fs::read(cache.join(name).join("state.json")).expect("read state.json"),
    )
    .expect("parse state.json");
    state["rev"].as_str().expect("rev is a string").to_string()
}

#[tokio::test]
async fn a_plugin_in_two_registries_needs_a_qualifier() {
    let tmp = TempDir::new().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    write_registry(&a, &[("shared", &["0.1.0"]), ("only-a", &[])]);
    write_registry(&b, &[("shared", &["0.2.0"])]);
    let sources = [path_source("a", &a), path_source("b", &b)];
    let set = RegistrySet::open(&sources, &tmp.path().join("cache"), RefreshMode::Offline)
        .await
        .unwrap();
    assert!(set.warnings.is_empty(), "{:?}", set.warnings);
    assert!(
        set.registries
            .iter()
            .all(|r| r.is_local() && r.rev.is_none())
    );
    assert!(
        !tmp.path().join("cache").exists(),
        "path registries need no cache"
    );

    let err = set.find("shared", None).unwrap_err();
    assert!(
        matches!(&err, RegistryError::AmbiguousPlugin { registries, .. } if registries == &["a", "b"]),
        "{err}"
    );
    assert!(err.to_string().contains("--registry"), "{err}");

    let (registry, record) = set.find("shared", Some("b")).unwrap();
    assert_eq!(registry.name, "b");
    assert_eq!(record.releases[0].version.to_string(), "0.2.0");
    assert_eq!(set.find("only-a", None).unwrap().0.name, "a");

    assert!(matches!(
        set.find("shared", Some("c")),
        Err(RegistryError::UnknownRegistry(name)) if name == "c"
    ));
    assert!(matches!(
        set.find("missing", None),
        Err(RegistryError::PluginNotFound(_))
    ));
    assert!(matches!(
        set.find("only-a", Some("b")),
        Err(RegistryError::PluginNotFound(_))
    ));
}

#[tokio::test]
async fn a_registry_that_cannot_load_is_a_warning() {
    let tmp = TempDir::new().unwrap();
    let good = tmp.path().join("good");
    write_registry(&good, &[("p", &["0.1.0"])]);
    std::fs::write(good.join("plugins/p/releases/0.1.0.json"), "{").unwrap();
    let sources = [
        path_source("good", &good),
        path_source("gone", &tmp.path().join("gone")),
    ];
    let set = RegistrySet::open(&sources, &tmp.path().join("cache"), RefreshMode::Force)
        .await
        .unwrap();
    assert_eq!(set.registries.len(), 1);
    assert_eq!(set.warnings.len(), 2, "{:?}", set.warnings);
    assert!(
        set.warnings[0].starts_with("registry 'good': plugins/p/releases/0.1.0.json: "),
        "{:?}",
        set.warnings
    );
    assert!(
        set.warnings[1].starts_with("registry 'gone': "),
        "{:?}",
        set.warnings
    );
}

#[tokio::test]
async fn git_registry_is_fetched_and_follows_its_branch() {
    let tmp = TempDir::new().unwrap();
    let origin = tmp.path().join("origin");
    let cache = tmp.path().join("cache");
    write_registry(&origin, &[("p", &["0.1.0"])]);
    std::fs::write(origin.join("README.md"), "not registry data\n").unwrap();
    commit_all(&origin, "one");
    let first = head(&origin);
    let sources = [git_source("team", &origin)];

    let offline = RegistrySet::open(&sources, &cache, RefreshMode::Offline)
        .await
        .unwrap();
    assert!(offline.registries.is_empty());
    assert_eq!(
        offline.warnings,
        ["registry 'team' has not been fetched; run malbox daemon plugin registry update"]
    );

    let set = RegistrySet::open(&sources, &cache, RefreshMode::Force)
        .await
        .unwrap();
    assert!(set.warnings.is_empty(), "{:?}", set.warnings);
    let registry = set.get("team").unwrap();
    assert_eq!(registry.rev.as_deref(), Some(first.as_str()));
    assert!(registry.fetched_at.is_some());
    assert!(!registry.is_local());
    assert!(
        matches!(&registry.kind, SourceKind::Git { reference, .. } if reference == "branch main")
    );
    assert_eq!(registry.catalog.plugins["p"].releases.len(), 1);
    let snapshot = cache.join("team/snapshots").join(&first);
    assert!(snapshot.join("registry.json").is_file());
    assert!(
        !snapshot.join("README.md").exists(),
        "only registry files are exported"
    );

    write_registry(&origin, &[("p", &["0.1.0", "0.2.0"])]);
    commit_all(&origin, "two");
    let second = head(&origin);

    // Fresh enough: nothing is fetched.
    let stale = RefreshMode::IfStale(std::time::Duration::from_secs(3600));
    let set = RegistrySet::open(&sources, &cache, stale).await.unwrap();
    assert_eq!(
        set.get("team").unwrap().rev.as_deref(),
        Some(first.as_str())
    );

    let set = RegistrySet::open(&sources, &cache, RefreshMode::Force)
        .await
        .unwrap();
    let registry = set.get("team").unwrap();
    assert_eq!(registry.rev.as_deref(), Some(second.as_str()));
    assert_eq!(registry.catalog.plugins["p"].releases.len(), 2);
    assert!(
        snapshot.is_dir(),
        "the previous snapshot is kept for readers of the old state"
    );

    // The branch moves back: refused until the rollback is accepted.
    git(&origin, &["reset", "-q", "--hard", "HEAD~1"]);
    let reports = refresh(&sources, &cache, None, Rollback::Reject).await;
    assert_eq!(reports.len(), 1);
    let error = reports[0].error.as_deref().expect("rollback is an error");
    assert!(error.contains("rolled back"), "{error}");
    assert_eq!(reports[0].rev.as_deref(), Some(second.as_str()));
    assert_eq!(cached_rev(&cache, "team"), second);

    // A refresh that fails leaves the earlier copy in use, with a warning.
    let set = RegistrySet::open(&sources, &cache, RefreshMode::Force)
        .await
        .unwrap();
    assert_eq!(
        set.get("team").unwrap().rev.as_deref(),
        Some(second.as_str())
    );
    assert_eq!(set.warnings.len(), 1, "{:?}", set.warnings);
    assert!(
        set.warnings[0].starts_with("registry 'team': refresh failed, using the copy from "),
        "{:?}",
        set.warnings
    );

    let reports = refresh(&sources, &cache, Some("team"), Rollback::Accept).await;
    assert_eq!(reports[0].error, None);
    assert_eq!(reports[0].previous.as_deref(), Some(second.as_str()));
    assert_eq!(reports[0].rev.as_deref(), Some(first.as_str()));
    assert_eq!(cached_rev(&cache, "team"), first);

    let reports = refresh(&sources, &cache, Some("other"), Rollback::Reject).await;
    assert!(reports[0].error.is_some(), "unknown registry");

    // Snapshots older than the previous one are removed.
    write_registry(&origin, &[("p", &["0.1.0", "0.3.0"])]);
    commit_all(&origin, "three");
    let reports = refresh(&sources, &cache, None, Rollback::Reject).await;
    assert_eq!(reports[0].error, None);
    let snapshots = cache.join("team/snapshots");
    assert!(snapshots.join(&first).is_dir(), "previous snapshot is kept");
    assert!(
        !snapshots.join(&second).exists(),
        "older snapshot is removed"
    );
}

/// A source of `repo` pinned to revision `rev`.
fn pinned_source(name: &str, repo: &Path, rev: &str) -> RegistrySourceConfig {
    RegistrySourceConfig {
        rev: Some(rev.to_string()),
        ..git_source(name, repo)
    }
}

#[tokio::test]
async fn a_pinned_git_registry_stays_on_its_revision() {
    let tmp = TempDir::new().unwrap();
    let origin = tmp.path().join("origin");
    let cache = tmp.path().join("cache");
    write_registry(&origin, &[("p", &["0.1.0"])]);
    commit_all(&origin, "one");
    let first = head(&origin);
    write_registry(&origin, &[("p", &["0.1.0", "0.2.0"])]);
    commit_all(&origin, "two");
    let second = head(&origin);
    let fresh = RefreshMode::IfStale(Duration::from_secs(3600));

    // Following the branch first, then pinning: the fresh branch copy is
    // not what is configured.
    let branch = [git_source("team", &origin)];
    let set = RegistrySet::open(&branch, &cache, RefreshMode::Force)
        .await
        .unwrap();
    assert_eq!(
        set.get("team").unwrap().rev.as_deref(),
        Some(second.as_str())
    );

    let pinned = [pinned_source("team", &origin, &first)];
    let set = RegistrySet::open(&pinned, &cache, fresh).await.unwrap();
    assert!(set.warnings.is_empty(), "{:?}", set.warnings);
    let registry = set.get("team").unwrap();
    assert_eq!(registry.rev.as_deref(), Some(first.as_str()));
    assert_eq!(registry.catalog.plugins["p"].releases.len(), 1);
    assert!(
        matches!(&registry.kind, SourceKind::Git { reference, .. } if reference == &format!("rev {first}"))
    );

    write_registry(&origin, &[("p", &["0.1.0", "0.2.0", "0.3.0"])]);
    commit_all(&origin, "three");
    let set = RegistrySet::open(&pinned, &cache, RefreshMode::Force)
        .await
        .unwrap();
    assert!(set.warnings.is_empty(), "{:?}", set.warnings);
    assert_eq!(
        set.get("team").unwrap().rev.as_deref(),
        Some(first.as_str())
    );

    // Unpinned again: the branch is followed, not the pinned copy.
    let set = RegistrySet::open(&branch, &cache, fresh).await.unwrap();
    assert_eq!(set.get("team").unwrap().rev, Some(head(&origin)));
}

#[tokio::test]
async fn a_new_url_starts_the_cache_over() {
    let tmp = TempDir::new().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    let cache = tmp.path().join("cache");
    write_registry(&a, &[("from-a", &["0.1.0"])]);
    commit_all(&a, "a");
    write_registry(&b, &[("from-b", &["0.1.0"])]);
    commit_all(&b, "b");
    let (rev_a, rev_b) = (head(&a), head(&b));

    let reports = refresh(&[git_source("team", &a)], &cache, None, Rollback::Reject).await;
    assert_eq!(reports[0].rev.as_deref(), Some(rev_a.as_str()));
    let snapshots = cache.join("team/snapshots");
    assert!(snapshots.join(&rev_a).is_dir());

    let moved = [git_source("team", &b)];
    let fresh = RefreshMode::IfStale(Duration::from_secs(3600));
    let set = RegistrySet::open(&moved, &cache, fresh).await.unwrap();
    assert!(set.warnings.is_empty(), "{:?}", set.warnings);
    let registry = set.get("team").unwrap();
    assert_eq!(registry.rev.as_deref(), Some(rev_b.as_str()));
    assert_eq!(
        registry.catalog.plugins.keys().collect::<Vec<_>>(),
        ["from-b"]
    );
    assert!(
        !snapshots.join(&rev_a).exists(),
        "the other repository's snapshot is gone"
    );
}

#[tokio::test]
async fn switching_branches_is_no_rollback() {
    let tmp = TempDir::new().unwrap();
    let origin = tmp.path().join("origin");
    let cache = tmp.path().join("cache");
    write_registry(&origin, &[("p", &["0.1.0"])]);
    commit_all(&origin, "one");
    git(&origin, &["checkout", "-q", "-b", "side"]);
    write_registry(&origin, &[("p", &["0.1.0", "0.1.1"])]);
    commit_all(&origin, "side");
    let side = head(&origin);
    git(&origin, &["checkout", "-q", "main"]);
    write_registry(&origin, &[("p", &["0.1.0", "0.2.0"])]);
    commit_all(&origin, "two");

    let reports = refresh(
        &[git_source("team", &origin)],
        &cache,
        None,
        Rollback::Reject,
    )
    .await;
    assert_eq!(reports[0].error, None);

    let side_source = [RegistrySourceConfig {
        branch: Some("side".into()),
        ..git_source("team", &origin)
    }];
    let reports = refresh(&side_source, &cache, None, Rollback::Reject).await;
    assert_eq!(reports[0].error, None, "another branch is not a rollback");
    assert_eq!(reports[0].previous, None);
    assert_eq!(reports[0].rev.as_deref(), Some(side.as_str()));
}

#[tokio::test]
async fn symlinks_in_a_git_registry_are_refused() {
    let tmp = TempDir::new().unwrap();
    let origin = tmp.path().join("origin");
    let cache = tmp.path().join("cache");
    write_registry(&origin, &[("p", &["0.1.0"])]);
    std::os::unix::fs::symlink("/etc/passwd", origin.join("plugins/p/leak.json")).unwrap();
    commit_all(&origin, "symlink");
    let sources = [git_source("team", &origin)];

    let reports = refresh(&sources, &cache, None, Rollback::Reject).await;
    let error = reports[0].error.as_deref().expect("the symlink is refused");
    assert!(
        error.contains("neither a regular file nor a directory"),
        "{error}"
    );
    assert_eq!(reports[0].rev, None);

    let set = RegistrySet::open(&sources, &cache, RefreshMode::Force)
        .await
        .unwrap();
    assert!(set.registries.is_empty());
    assert_eq!(set.warnings.len(), 1, "{:?}", set.warnings);
}
