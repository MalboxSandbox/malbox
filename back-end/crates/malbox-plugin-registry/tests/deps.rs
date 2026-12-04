//! Tests for registry dependency checks against the lockfile.

use malbox_plugin_registry::client::Cache;
use malbox_plugin_registry::deps::{
    StartupDepIssue, UnmetReason, check_soft_deps, check_startup_deps,
};
use malbox_plugin_registry::index::Dependency;
use malbox_plugin_registry::lockfile::{
    InstallMethod, InstallSource, LockedPlugin, Lockfile, PinKind,
};
use tempfile::TempDir;

fn dep(name: &str, req: &str) -> Dependency {
    Dependency {
        name: name.into(),
        version: req.parse().expect("valid test requirement"),
    }
}

fn locked(version: &str, pin: PinKind) -> LockedPlugin {
    LockedPlugin {
        version: version.into(),
        repository: "malbox-plugins/x".into(),
        source: InstallSource::Registry,
        install_method: InstallMethod::Prebuilt,
        asset: None,
        checksum: None,
        installed_at: "2026-06-07T12:00:00Z".into(),
        pin,
        commit: None,
        path: None,
        api: None,
        image: None,
        datasets: std::collections::BTreeMap::new(),
    }
}

fn lockfile(entries: &[(&str, LockedPlugin)]) -> Lockfile {
    let mut lockfile = Lockfile::empty();
    for (name, plugin) in entries {
        lockfile.plugins.insert((*name).into(), plugin.clone());
    }
    lockfile
}

#[test]
fn satisfied_dependencies_are_not_reported() {
    let lockfile = lockfile(&[("file-info", locked("0.3.1", PinKind::Release))]);
    let unmet = check_soft_deps(&[dep("file-info", ">=0.1.0, <1")], &lockfile);
    assert!(unmet.is_empty(), "{unmet:?}");
}

#[test]
fn missing_and_mismatched_versions_are_unmet() {
    let lockfile = lockfile(&[
        ("file-info", locked("0.1.0", PinKind::Release)),
        (
            "dev-dep",
            locked(
                "main",
                PinKind::Branch {
                    name: "main".into(),
                },
            ),
        ),
    ]);
    let unmet = check_soft_deps(
        &[
            dep("file-info", ">=0.2.0"),
            dep("hash-extractor", "^1"),
            dep("dev-dep", ">=0.1.0"),
        ],
        &lockfile,
    );

    assert_eq!(unmet.len(), 3);
    assert!(matches!(
        &unmet[0].reason,
        UnmetReason::VersionMismatch { installed } if installed.to_string() == "0.1.0"
    ));
    assert_eq!(unmet[1].reason, UnmetReason::Missing);
    assert!(matches!(
        &unmet[2].reason,
        UnmetReason::UnknownVersion { installed } if installed == "branch main"
    ));
    let text = unmet[0].to_string();
    assert!(text.contains(">=0.2.0") && text.contains("0.1.0"), "{text}");
}

#[test]
fn invalid_requirement_is_a_metadata_error() {
    let json = r#"{
        "schema_version": 2, "name": "p", "description": "", "repository": "o/p",
        "type": "host", "releases": [],
        "requires": [{ "name": "file-info", "version": "not a req" }]
    }"#;
    let err =
        malbox_plugin_registry::index::PluginMetadata::from_json(json.as_bytes(), "p").unwrap_err();
    assert!(
        matches!(
            err,
            malbox_plugin_registry::RegistryError::InvalidMetadata { .. }
        ),
        "{err}"
    );
}

#[test]
fn startup_check_reports_unmet_and_unreadable_metadata() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let cache_dir = tmp.path().join("cache");
    lockfile(&[
        ("needs-dep", locked("1.0.0", PinKind::Release)),
        ("broken", locked("1.0.0", PinKind::Release)),
        ("file-info", locked("0.1.0", PinKind::Release)),
    ])
    .write(&Lockfile::lockfile_path(&plugins_dir))
    .unwrap();

    let cache = Cache::new(cache_dir.clone());
    cache
        .write(
            "plugins/needs-dep.json",
            br#"{"schema_version": 2, "name": "needs-dep", "description": "", "repository": "o/needs-dep",
                "type": "host", "releases": [], "requires": [{"name": "file-info", "version": ">=0.2"}]}"#,
            None,
        )
        .unwrap();
    cache
        .write("plugins/broken.json", b"{ not json", None)
        .unwrap();

    let issues = check_startup_deps(&plugins_dir, &cache_dir);
    assert_eq!(issues.len(), 2, "{issues:?}");
    assert!(
        matches!(&issues[0], StartupDepIssue::Unreadable { path, .. } if path.ends_with("broken.json"))
    );
    assert!(matches!(
        &issues[1],
        StartupDepIssue::Unmet { plugin, dependency }
            if plugin == "needs-dep" && matches!(dependency.reason, UnmetReason::VersionMismatch { .. })
    ));
}
