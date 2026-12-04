//! Tests for extracted plugin validation and pre-install checks.

use malbox_installer::progress::NullObserver;
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::install::{StageChecks, validate_extracted_plugin};
use malbox_plugin_registry::resolve::ApiCheck;
use malbox_plugin_registry::source::install_from_local;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tempfile::TempDir;

#[test]
fn validate_good_plugin_directory() {
    let tmp = TempDir::new().unwrap();
    let plugin_dir = tmp.path().join("test-plugin");
    std::fs::create_dir(&plugin_dir).unwrap();

    std::fs::write(
        plugin_dir.join("plugin.toml"),
        r#"
[plugin]
name = "test-plugin"
version = "0.1.0"
type = "host"
[runtime]
state = "persistent"
execution = "parallel"
"#,
    )
    .unwrap();

    let binary = plugin_dir.join("test-plugin");
    std::fs::write(&binary, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(validate_extracted_plugin(&plugin_dir).is_ok());
}

#[test]
fn validate_missing_manifest() {
    let tmp = TempDir::new().unwrap();
    let plugin_dir = tmp.path().join("test-plugin");
    std::fs::create_dir(&plugin_dir).unwrap();

    let result = validate_extracted_plugin(&plugin_dir);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("plugin.toml"), "error was: {err}");
}

/// Write a prebuilt Python plugin (no build system) declaring `api`, if any.
fn write_script_plugin(dir: &Path, version: &str, api: Option<&str>) {
    std::fs::create_dir_all(dir).expect("create plugin dir");
    let api_line = api
        .map(|api| format!("api = \"{api}\"\n"))
        .unwrap_or_default();
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"py-plugin\"\nversion = \"{version}\"\ntype = \"host\"\nbinary = \"main.py\"\n{api_line}\n[runtime]\nstate = \"persistent\"\nexecution = \"parallel\"\n"
        ),
    )
    .expect("write plugin.toml");
    std::fs::write(dir.join("main.py"), "#!/usr/bin/env python3\n").expect("write main.py");
}

/// Install a compatible `py-plugin` 1.0.0 and return the plugins directory.
async fn installed_plugins_dir(tmp: &TempDir) -> std::path::PathBuf {
    let plugins_dir = tmp.path().join("plugins");
    let good = tmp.path().join("good");
    write_script_plugin(&good, "1.0.0", Some("2.0"));
    let installed = install_from_local(
        &good,
        "py-plugin",
        &plugins_dir,
        &StageChecks::default(),
        &NullObserver,
    )
    .await
    .expect("compatible plugin installs");
    assert_eq!(
        installed.api.map(|a| a.to_string()).as_deref(),
        Some("2.0"),
        "recorded API"
    );
    plugins_dir
}

#[tokio::test]
async fn failed_api_check_leaves_existing_install() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = installed_plugins_dir(&tmp).await;

    // No declaration and a script entry point: the API cannot be determined.
    let undeclared = tmp.path().join("undeclared");
    write_script_plugin(&undeclared, "2.0.0", None);
    let err = install_from_local(
        &undeclared,
        "py-plugin",
        &plugins_dir,
        &StageChecks::default(),
        &NullObserver,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RegistryError::PluginApi { .. }), "{err}");

    let manifest = std::fs::read_to_string(plugins_dir.join("py-plugin/plugin.toml")).unwrap();
    assert!(manifest.contains("version = \"1.0.0\""), "{manifest}");
    let leftovers: Vec<_> = std::fs::read_dir(&plugins_dir).unwrap().collect();
    assert_eq!(
        leftovers.len(),
        1,
        "staging directories were not cleaned up"
    );
}

#[tokio::test]
async fn ignore_api_installs_incompatible_plugin() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = installed_plugins_dir(&tmp).await;

    let future = tmp.path().join("future");
    write_script_plugin(&future, "2.0.0", Some("99.0"));
    let checks = StageChecks {
        expected_version: None,
        api_check: ApiCheck::Enforce,
        ..StageChecks::default()
    };
    let err = install_from_local(&future, "py-plugin", &plugins_dir, &checks, &NullObserver)
        .await
        .unwrap_err();
    assert!(
        matches!(err, RegistryError::IncompatibleApi { .. }),
        "{err}"
    );
    assert!(err.to_string().contains("99.0"), "{err}");

    let checks = StageChecks {
        expected_version: None,
        api_check: ApiCheck::Ignore,
        ..StageChecks::default()
    };
    let installed = install_from_local(&future, "py-plugin", &plugins_dir, &checks, &NullObserver)
        .await
        .unwrap();
    assert_eq!(
        installed.api.map(|a| a.to_string()).as_deref(),
        Some("99.0")
    );
}

#[tokio::test]
async fn release_version_must_match_manifest() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = installed_plugins_dir(&tmp).await;

    let mislabeled = tmp.path().join("mislabeled");
    write_script_plugin(&mislabeled, "1.1.0", Some("2.0"));
    let checks = StageChecks {
        expected_version: Some("1.2.0".into()),
        api_check: ApiCheck::Ignore,
        ..StageChecks::default()
    };
    let err = install_from_local(
        &mislabeled,
        "py-plugin",
        &plugins_dir,
        &checks,
        &NullObserver,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RegistryError::VersionMismatch { .. }),
        "{err}"
    );
}
