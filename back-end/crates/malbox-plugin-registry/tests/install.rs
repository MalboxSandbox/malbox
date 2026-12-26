//! Tests for extracted plugin validation and pre-install checks.

use malbox_installer::progress::NullObserver;
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::install::{StageChecks, resolve_plugin, validate_extracted_plugin};
use malbox_plugin_registry::registries::RegistrySet;
use malbox_plugin_registry::resolve::{
    ApiCheck, InstallStrategy, RefSelector, ResolveContext, ResolveOptions, SourceRef,
    SpecifierSource, parse_specifier,
};
use malbox_plugin_registry::source::{build_from_source, install_from_local};
use malbox_plugin_registry::target::Target;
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

/// Write a prebuilt guest plugin `agent` (no build system) with the extra
/// manifest `tail` and one file per name in `binaries`.
fn write_guest_plugin(dir: &Path, tail: &str, binaries: &[&str]) {
    std::fs::create_dir_all(dir).expect("create plugin dir");
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"agent\"\nversion = \"0.1.0\"\ntype = \"guest\"\napi = \"3.0\"\n\n[runtime]\nstate = \"ephemeral\"\nexecution = \"exclusive\"\n{tail}"
        ),
    )
    .expect("write plugin.toml");
    for binary in binaries {
        std::fs::write(dir.join(binary), binary).expect("write binary");
    }
}

/// Install the guest plugin in `source` and list the installed files.
async fn install_guest(tmp: &TempDir, source: &Path) -> Result<Vec<String>, RegistryError> {
    let plugins_dir = tmp.path().join("plugins");
    let installed = install_from_local(
        source,
        "agent",
        &plugins_dir,
        &StageChecks::default(),
        &NullObserver,
    )
    .await?;
    let mut files: Vec<String> = std::fs::read_dir(installed.plugin_dir)
        .expect("read plugin dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name != malbox_plugin_core::manifest::PINS_FILE)
        .collect();
    files.sort();
    Ok(files)
}

#[tokio::test]
async fn prebuilt_guest_directory_may_hold_one_platform() {
    let tmp = TempDir::new().unwrap();
    let source = tmp.path().join("agent");
    write_guest_plugin(&source, "", &["agent.exe"]);
    let files = install_guest(&tmp, &source).await.unwrap();
    assert_eq!(files, ["agent.exe", "plugin.toml"]);
}

#[tokio::test]
async fn guest_assets_are_installed_next_to_the_binary() {
    let tmp = TempDir::new().unwrap();
    let source = tmp.path().join("agent");
    write_guest_plugin(&source, "\n[build]\nassets = \"assets\"\n", &["agent.exe"]);
    let err = install_guest(&tmp, &source).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("assets directory assets not found and no assets.lock to fetch it from"),
        "{err}"
    );

    std::fs::create_dir_all(source.join("assets/sub")).unwrap();
    std::fs::write(source.join("assets/x.txt"), "x").unwrap();
    std::fs::write(source.join("assets/sub/y.txt"), "y").unwrap();
    let files = install_guest(&tmp, &source).await.unwrap();
    assert_eq!(files, ["agent.exe", "assets", "plugin.toml"]);
    let installed = tmp.path().join("plugins/agent/assets");
    assert_eq!(
        std::fs::read_to_string(installed.join("x.txt")).unwrap(),
        "x"
    );
    assert_eq!(
        std::fs::read_to_string(installed.join("sub/y.txt")).unwrap(),
        "y"
    );
}

#[tokio::test]
async fn guest_assets_keep_directories_normally_skipped_in_sources() {
    let tmp = TempDir::new().unwrap();
    let source = tmp.path().join("agent");
    write_guest_plugin(
        &source,
        "\n[build]\nassets = \"dist/data\"\n",
        &["agent.exe"],
    );
    let file = "dist/data/target/dist/tool.txt";
    std::fs::create_dir_all(source.join("dist/data/target/dist")).unwrap();
    std::fs::write(source.join(file), "tool").unwrap();
    std::fs::write(source.join("dist/unrelated"), "not an asset").unwrap();

    install_guest(&tmp, &source).await.unwrap();
    let installed = tmp.path().join("plugins/agent");
    assert_eq!(std::fs::read(installed.join(file)).unwrap(), b"tool");
    assert!(!installed.join("dist/unrelated").exists());
}

#[tokio::test]
async fn guest_install_refuses_links_in_and_on_the_way_to_assets() {
    for link in ["data", "data/files", "data/files/dist/nested"] {
        let tmp = TempDir::new().unwrap();
        let source = tmp.path().join("agent");
        write_guest_plugin(
            &source,
            "\n[build]\nassets = \"data/files/\"\n",
            &["agent.exe"],
        );
        let external = tmp.path().join("external");
        std::fs::create_dir_all(external.join("files")).unwrap();
        let path = source.join(link);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&external, &path).unwrap();

        let err = install_guest(&tmp, &source).await.unwrap_err();
        assert!(err.to_string().contains("symlink"), "{link}: {err}");
        assert!(!tmp.path().join("plugins/agent").exists());
    }
}

#[tokio::test]
async fn packaging_a_prebuilt_guest_refuses_a_symlinked_asset_root() {
    use malbox_plugin_registry::package::{PackageOptions, package_plugin};

    let tmp = TempDir::new().unwrap();
    let source = tmp.path().join("agent");
    write_guest_plugin(&source, "\n[build]\nassets = \"assets\"\n", &["agent.exe"]);
    let external = tmp.path().join("external");
    std::fs::create_dir(&external).unwrap();
    std::fs::write(external.join("private"), "not an asset").unwrap();
    std::os::unix::fs::symlink(&external, source.join("assets")).unwrap();
    let options = PackageOptions {
        out_dir: tmp.path().join("packages"),
        commit: Some("a".repeat(40)),
        targets: vec![Target::WindowsX64],
        artifacts: [(Target::WindowsX64, source.join("agent.exe"))].into(),
        ..PackageOptions::default()
    };

    let err = package_plugin(&source, &options, &NullObserver)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("symlink"), "{err}");
    assert!(
        !options
            .out_dir
            .join("agent-0.1.0-windows-x64.tar.gz")
            .exists()
    );
}

#[tokio::test]
async fn build_artifact_name_does_not_rename_the_entry_point() {
    let tmp = TempDir::new().unwrap();
    let source = tmp.path().join("agent");
    write_guest_plugin(
        &source,
        "\n[build]\nartifact = \"agent-bin\"\n",
        &["agent", "agent.exe"],
    );
    let files = install_guest(&tmp, &source).await.unwrap();
    assert_eq!(files, ["agent", "agent.exe", "plugin.toml"]);
}

#[tokio::test]
async fn owner_repo_subdirectory_names_the_plugin() {
    let registries = RegistrySet::default();
    let ctx = ResolveContext {
        registries: &registries,
        host: Some(Target::LinuxX64),
        allow_direct: true,
        require_verified: false,
    };
    let resolve = async |path: Option<&str>| {
        let mut specifier = parse_specifier("example/monorepo").expect("specifier parses");
        specifier.selector = RefSelector::Branch("main".into());
        if let SpecifierSource::Direct { subdir, .. } = &mut specifier.source {
            *subdir = path.map(str::to_string);
        }
        resolve_plugin(&specifier, &ctx, ResolveOptions::default()).await
    };

    assert_eq!(resolve(None).await.unwrap().name, "monorepo");
    let resolved = resolve(Some("plugins/file-info")).await.unwrap();
    assert_eq!(resolved.name, "file-info");
    assert!(
        matches!(
            &resolved.strategy,
            InstallStrategy::Source { subdir: Some(dir), .. } if dir == "plugins/file-info"
        ),
        "{:?}",
        resolved.strategy
    );
    let err = resolve(Some("plugins/file.info")).await.unwrap_err();
    assert!(matches!(err, RegistryError::InvalidSpecifier(_)), "{err}");
}

/// Install a compatible `py-plugin` 1.0.0 and return the plugins directory.
async fn installed_plugins_dir(tmp: &TempDir) -> std::path::PathBuf {
    let plugins_dir = tmp.path().join("plugins");
    let good = tmp.path().join("good");
    write_script_plugin(&good, "1.0.0", Some("3.0"));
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
        Some("3.0"),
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
async fn enforced_install_rejects_a_connector_below_its_api_floor() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = installed_plugins_dir(&tmp).await;
    let connector = |api: &str| {
        let dir = tmp.path().join(format!("intel-{api}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("plugin.toml"),
            format!(
                "[plugin]\nname = \"wasm-intel\"\nversion = \"0.1.0\"\ntype = \"host\"\n\
                 api = \"{api}\"\ncomponent = \"plugin.wasm\"\n\
                 [runtime]\nstate = \"persistent\"\nexecution = \"sequential\"\n\
                 [routing]\nstage = \"review\"\n\
                 [connector]\ntrigger = \"indicator\"\nkinds = [\"network.domain\"]\n"
            ),
        )
        .unwrap();
        std::fs::write(dir.join("plugin.wasm"), b"\0asm\x0d\0\x01\0").unwrap();
        dir
    };
    let checks = StageChecks {
        api_check: ApiCheck::Enforce,
        ..StageChecks::default()
    };

    let err = install_from_local(
        &connector("3.5"),
        "wasm-intel",
        &plugins_dir,
        &checks,
        &NullObserver,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RegistryError::Manifest(_)), "{err}");
    assert!(
        err.to_string()
            .contains("a connector must target plugin API 3.6"),
        "{err}"
    );

    install_from_local(
        &connector("3.6"),
        "wasm-intel",
        &plugins_dir,
        &checks,
        &NullObserver,
    )
    .await
    .expect("a 3.6 connector installs");
}

#[tokio::test]
async fn release_version_must_match_manifest() {
    let tmp = TempDir::new().unwrap();
    let plugins_dir = installed_plugins_dir(&tmp).await;

    let mislabeled = tmp.path().join("mislabeled");
    write_script_plugin(&mislabeled, "1.1.0", Some("3.0"));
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
        "[plugin]\nname = \"wasm-plugin\"\nversion = \"0.1.0\"\ntype = \"host\"\napi = \"3.0\"\ncomponent = \"plugin.wasm\"\n[runtime]\nstate = \"persistent\"\nexecution = \"sequential\"\n",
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
        None,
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

#[tokio::test]
async fn git_source_installs_the_plugin_of_a_subdirectory() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    write_script_plugin(&repo.join("plugins/x"), "1.0.0", Some("3.0"));
    std::fs::write(repo.join("README.md"), "a monorepo\n").unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    let plugins_dir = tmp.path().join("plugins");
    let build = |subdir: Option<&'static str>| {
        let (repo, plugins_dir) = (repo.clone(), plugins_dir.clone());
        async move {
            build_from_source(
                repo.to_str().unwrap(),
                &SourceRef::Named("main".into()),
                subdir,
                "py-plugin",
                &plugins_dir,
                &StageChecks::default(),
                &NullObserver,
            )
            .await
        }
    };
    let outcome = build(Some("plugins/x")).await.expect("installs");
    assert_eq!(outcome.installed.plugin_dir, plugins_dir.join("py-plugin"));
    assert!(plugins_dir.join("py-plugin/main.py").is_file());
    assert!(!plugins_dir.join("py-plugin/README.md").exists());
    assert_eq!(outcome.commit.len(), 40, "{:?}", outcome.commit);

    for outside in ["../x", "/etc", "plugins/../.."] {
        let err = build(Some(outside)).await.unwrap_err();
        assert!(
            matches!(err, RegistryError::InvalidSpecifier(_)),
            "{outside}: {err}"
        );
    }
    let err = build(None).await.unwrap_err();
    assert!(
        err.to_string().contains("plugin.toml"),
        "the repository root holds no plugin: {err}"
    );
}
