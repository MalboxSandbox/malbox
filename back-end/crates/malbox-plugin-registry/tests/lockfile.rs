//! Tests for lockfile serialization, loading and pin labels.

use malbox_plugin_manifest::api::ApiVersion;
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::lockfile::{
    InstallMethod, InstallSource, LockedAsset, LockedPlugin, LockedRegistry, Lockfile, PinKind,
};
use malbox_plugin_registry::target::Target;
use std::collections::HashMap;
use tempfile::TempDir;

fn sample_lockfile() -> Lockfile {
    let mut plugins = HashMap::new();
    plugins.insert(
        "yara-scanner".to_string(),
        LockedPlugin {
            version: "0.1.0".to_string(),
            repository: "malbox-plugins/yara-scanner".to_string(),
            source: InstallSource::Registry,
            install_method: InstallMethod::Prebuilt,
            registry: Some(LockedRegistry {
                name: "official".to_string(),
                rev: Some("c".repeat(40)),
            }),
            subdir: Some("plugins/yara-scanner".to_string()),
            assets: vec![LockedAsset {
                target: Target::WindowsX64,
                sha256: "ab".repeat(32),
            }],
            installed_at: "2026-06-07T12:00:00Z".to_string(),
            pin: PinKind::Release,
            commit: None,
            path: None,
            api: Some(ApiVersion::new(1, 0)),
            datasets: [("rules".to_string(), "ab".repeat(32))].into(),
        },
    );
    Lockfile { plugins }
}

#[test]
fn round_trip() {
    let tmp = TempDir::new().unwrap();
    let lockfile_path = tmp.path().join("plugins.lock");

    let original = sample_lockfile();
    original.write(&lockfile_path).unwrap();
    let loaded = Lockfile::load(&lockfile_path).unwrap();

    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&lockfile_path).unwrap()).unwrap();
    assert_eq!(
        written["schema_version"], 4,
        "lockfiles are always written as schema 4"
    );
    let entry = &written["plugins"]["yara-scanner"];
    assert_eq!(entry["registry"]["name"], "official");
    assert_eq!(entry["assets"][0]["target"], "windows-x64");
    assert_eq!(loaded.plugins.len(), 1);

    let plugin = &loaded.plugins["yara-scanner"];
    assert_eq!(plugin.api, Some(ApiVersion::new(1, 0)));
    assert_eq!(plugin.datasets["rules"], "ab".repeat(32));
    assert_eq!(plugin.version, "0.1.0");
    assert_eq!(plugin.repository, "malbox-plugins/yara-scanner");
    assert!(matches!(plugin.source, InstallSource::Registry));
    assert!(matches!(plugin.install_method, InstallMethod::Prebuilt));
    assert_eq!(
        plugin.registry.as_ref().and_then(|r| r.rev.clone()),
        Some("c".repeat(40))
    );
    assert_eq!(plugin.subdir.as_deref(), Some("plugins/yara-scanner"));
    assert_eq!(plugin.assets.len(), 1);
    assert_eq!(plugin.assets[0].sha256, "ab".repeat(32));
}

#[test]
fn load_missing_file_returns_empty() {
    let tmp = TempDir::new().unwrap();
    let lockfile_path = tmp.path().join("plugins.lock");

    let lockfile = Lockfile::load(&lockfile_path).unwrap();
    assert!(lockfile.plugins.is_empty());
}

#[test]
fn detect_untracked_plugins() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    std::fs::create_dir(&plugins_dir).unwrap();

    // Create two plugin directories
    std::fs::create_dir(plugins_dir.join("yara-scanner")).unwrap();
    std::fs::create_dir(plugins_dir.join("custom-plugin")).unwrap();

    // Lockfile only tracks yara-scanner
    let lockfile = sample_lockfile();
    let untracked = lockfile.untracked_plugins(&plugins_dir).unwrap();

    assert_eq!(untracked.len(), 1);
    assert_eq!(untracked[0], "custom-plugin");
}

#[test]
fn insert_and_remove() {
    let mut lockfile = Lockfile::empty();

    lockfile.plugins.insert(
        "test-plugin".to_string(),
        LockedPlugin {
            version: "1.0.0".to_string(),
            repository: "user/test-plugin".to_string(),
            source: InstallSource::Direct,
            install_method: InstallMethod::Prebuilt,
            registry: None,
            subdir: None,
            assets: Vec::new(),
            installed_at: "2026-06-07T14:00:00Z".to_string(),
            pin: PinKind::Release,
            commit: None,
            path: None,
            api: None,
            datasets: std::collections::BTreeMap::new(),
        },
    );
    assert_eq!(lockfile.plugins.len(), 1);

    lockfile.plugins.remove("test-plugin");
    assert!(lockfile.plugins.is_empty());
}

#[test]
fn source_serialization() {
    let json = serde_json::to_string(&InstallSource::Registry).unwrap();
    assert_eq!(json, "\"registry\"");

    let json = serde_json::to_string(&InstallSource::Direct).unwrap();
    assert_eq!(json, "\"direct\"");
}

#[test]
fn branch_pin_round_trips() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("plugins.lock");

    let mut plugins = HashMap::new();
    plugins.insert(
        "dev-plugin".to_string(),
        LockedPlugin {
            version: "main".to_string(),
            repository: "user/dev-plugin".to_string(),
            source: InstallSource::Direct,
            install_method: InstallMethod::Source,
            registry: None,
            subdir: None,
            assets: Vec::new(),
            installed_at: "2026-07-07T12:00:00Z".to_string(),
            pin: PinKind::Branch {
                name: "main".to_string(),
            },
            commit: Some("a1b2c3d4e5f6".to_string()),
            path: None,
            api: None,
            datasets: std::collections::BTreeMap::new(),
        },
    );
    Lockfile { plugins }.write(&path).unwrap();

    let written = std::fs::read_to_string(&path).unwrap();
    for absent in ["registry", "subdir", "assets"] {
        assert!(!written.contains(absent), "{absent} is written: {written}");
    }
    let loaded = Lockfile::load(&path).unwrap();
    let plugin = &loaded.plugins["dev-plugin"];
    assert!(matches!(&plugin.pin, PinKind::Branch { name } if name == "main"));
    assert_eq!(plugin.commit.as_deref(), Some("a1b2c3d4e5f6"));
}

#[test]
fn other_schema_versions_are_rejected() {
    // The entry layout may differ too; the schema check must win over the
    // parse error.
    for found in [3, 5] {
        let json = format!(
            r#"{{ "schema_version": {found}, "plugins": {{ "x": {{ "other_layout": true }} }} }}"#
        );
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("plugins.lock");
        std::fs::write(&path, json).unwrap();

        let err = Lockfile::load(&path).unwrap_err();
        assert!(
            matches!(
                err,
                RegistryError::UnsupportedSchema { found: f, supported: 4, .. } if f == found
            ),
            "{err}"
        );
    }
}
