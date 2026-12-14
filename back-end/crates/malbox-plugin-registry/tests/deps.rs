//! Tests for registry dependency checks against the lockfile.

mod common;

use common::{edit_json, locked, path_source, release_path, write_registry};
use malbox_plugin_registry::catalog::{Catalog, Dependency};
use malbox_plugin_registry::deps::{
    StartupDepIssue, UnmetReason, check_soft_deps, check_startup_deps,
};
use malbox_plugin_registry::lockfile::{LockedPlugin, Lockfile, PinKind};
use malbox_plugin_registry::registries::{RefreshMode, RegistrySet};
use serde_json::json;
use tempfile::TempDir;

fn dep(name: &str, req: &str) -> Dependency {
    Dependency {
        name: name.into(),
        version: req.parse().expect("valid test requirement"),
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
fn invalid_requirement_is_a_catalog_problem() {
    let tmp = TempDir::new().unwrap();
    write_registry(tmp.path(), &[("p", &[])]);
    edit_json(&tmp.path().join("plugins/p/plugin.json"), |p| {
        p["requires"] = json!([{ "name": "file-info", "version": "not a req" }]);
    });
    let catalog = Catalog::load(tmp.path()).unwrap();
    assert!(catalog.plugins.is_empty());
    assert_eq!(catalog.problems.len(), 1, "{:?}", catalog.problems);
}

#[tokio::test]
async fn startup_check_reports_unmet_dependencies_and_yanked_versions() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let registry = tmp.path().join("registry");
    write_registry(
        &registry,
        &[
            ("needs-dep", &["1.0.0"]),
            ("withdrawn", &["1.0.0"]),
            ("file-info", &["0.1.0"]),
        ],
    );
    edit_json(&registry.join("plugins/needs-dep/plugin.json"), |p| {
        p["requires"] = json!([{ "name": "file-info", "version": ">=0.2" }]);
    });
    edit_json(&release_path(&registry, "withdrawn", "1.0.0"), |r| {
        r["yanked"] = json!("leaks samples");
    });

    let elsewhere = LockedPlugin {
        registry: Some(malbox_plugin_registry::lockfile::LockedRegistry {
            name: "not-loaded".into(),
            rev: None,
        }),
        ..locked("1.0.0", PinKind::Release)
    };
    lockfile(&[
        ("needs-dep", locked("1.0.0", PinKind::Release)),
        ("withdrawn", locked("1.0.0", PinKind::Release)),
        ("file-info", locked("0.1.0", PinKind::Release)),
        ("unlisted", locked("1.0.0", PinKind::Release)),
        ("from-elsewhere", elsewhere),
    ])
    .write(&Lockfile::lockfile_path(&plugins_dir))
    .unwrap();

    let sources = [path_source("official", &registry)];
    let registries = RegistrySet::open(&sources, &tmp.path().join("cache"), RefreshMode::Offline)
        .await
        .unwrap();
    let issues = check_startup_deps(&plugins_dir, &registries);
    assert_eq!(issues.len(), 2, "{issues:?}");
    assert!(matches!(
        &issues[0],
        StartupDepIssue::Unmet { plugin, dependency }
            if plugin == "needs-dep" && matches!(dependency.reason, UnmetReason::VersionMismatch { .. })
    ));
    assert_eq!(
        issues[1].to_string(),
        "withdrawn 1.0.0 was yanked from its registry: leaks samples"
    );

    std::fs::write(Lockfile::lockfile_path(&plugins_dir), "{ not json").unwrap();
    let issues = check_startup_deps(&plugins_dir, &registries);
    assert!(
        matches!(issues.as_slice(), [StartupDepIssue::Unreadable { .. }]),
        "{issues:?}"
    );
}
