//! Tests for extracted plugin validation and pre-install checks.

use malbox_installer::progress::NullObserver;
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::install::{StageChecks, validate_extracted_plugin};
use malbox_plugin_registry::resolve::{ApiCheck, SourceRef};
use malbox_plugin_registry::source::{build_from_source, install_from_local};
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
    let api_line = api.map_or_default(|api| format!("api = \"{api}\"\n"));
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

/// Run `git` in `dir`, panicking on failure.
fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .current_dir(dir)
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {args:?} failed");
}

#[tokio::test]
async fn git_source_installs_prebuilt_wasm_component() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        repo.join("plugin.toml"),
        "[plugin]\nname = \"wasm-plugin\"\nversion = \"0.1.0\"\ntype = \"host\"\napi = \"2.2\"\ncomponent = \"plugin.wasm\"\n[runtime]\nstate = \"persistent\"\nexecution = \"sequential\"\n",
    )
    .unwrap();
    std::fs::write(repo.join("plugin.wasm"), b"\0asm\x0d\0\x01\0").unwrap();
    // Cargo sources a native build would pick up; the component must win.
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"wasm-plugin\"\n",
    )
    .unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    let plugins_dir = tmp.path().join("plugins");
    let outcome = build_from_source(
        repo.to_str().unwrap(),
        &SourceRef::Named("main".into()),
        "wasm-plugin",
        &plugins_dir,
        &StageChecks::default(),
        &NullObserver,
    )
    .await
    .expect("WASM plugin installs from a git source");
    assert_eq!(
        outcome.installed.plugin_dir,
        plugins_dir.join("wasm-plugin")
    );
    assert!(plugins_dir.join("wasm-plugin/plugin.wasm").is_file());
    assert!(!plugins_dir.join("wasm-plugin/.git").exists());
    assert_eq!(
        outcome.commit.len(),
        40,
        "commit recorded: {:?}",
        outcome.commit
    );
}
