//! Registry fixtures shared by the registry tests.
#![expect(dead_code, reason = "each test binary uses some of the fixtures")]

use malbox_config::RegistrySourceConfig;
use malbox_plugin_manifest::api::PLUGIN_API;
use malbox_plugin_registry::lockfile::{InstallMethod, InstallSource, LockedPlugin, PinKind};
use malbox_plugin_registry::package::pack_dir;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Write a Python host plugin `name` (no build system, a script entry point)
/// declaring this malbox's plugin API into `dir`.
pub(crate) fn write_script_plugin(dir: &Path, name: &str, version: &str) {
    std::fs::create_dir_all(dir).expect("create plugin dir");
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"{name}\"\nversion = \"{version}\"\ntype = \"host\"\nbinary = \"main.py\"\napi = \"{PLUGIN_API}\"\n\n[runtime]\nstate = \"persistent\"\nexecution = \"parallel\"\n"
        ),
    )
    .expect("write plugin.toml");
    std::fs::write(dir.join("main.py"), "#!/usr/bin/env python3\n").expect("write main.py");
}

/// A release archive built for a test.
pub(crate) struct Packed {
    /// Where the archive is.
    pub(crate) path: PathBuf,
    /// Its target name.
    pub(crate) target: &'static str,
    /// Its SHA-256 as lowercase hex.
    pub(crate) sha256: String,
    /// Its size in bytes.
    pub(crate) size: u64,
}

/// Pack the plugin directory `staged` as `<out>/<name>-<version>-<target>.tar.gz`.
pub(crate) fn pack(
    staged: &Path,
    out: &Path,
    name: &str,
    version: &str,
    target: &'static str,
) -> Packed {
    std::fs::create_dir_all(out).expect("create archive dir");
    let path = out.join(format!("{name}-{version}-{target}.tar.gz"));
    let (sha256, size) = pack_dir(staged, name, &path).expect("pack plugin");
    Packed {
        path,
        target,
        sha256,
        size,
    }
}

/// Pack version `version` of the script plugin `name` into `out`.
pub(crate) fn pack_script_plugin(out: &Path, name: &str, version: &str) -> Packed {
    let tmp = tempfile::tempdir().expect("tempdir");
    let staged = tmp.path().join(name);
    write_script_plugin(&staged, name, version);
    pack(&staged, out, name, version, "any")
}

/// Pack the two archives of version `version` of a guest plugin `name`: a
/// `linux-x64` one holding `<name>` and a `windows-x64` one holding
/// `<name>.exe`, both with the manifest `description`.
pub(crate) fn pack_guest_plugin(
    out: &Path,
    name: &str,
    version: &str,
    descriptions: [&str; 2],
) -> [Packed; 2] {
    let targets = [("linux-x64", ""), ("windows-x64", ".exe")];
    std::array::from_fn(|i| {
        let (target, suffix) = targets[i];
        let tmp = tempfile::tempdir().expect("tempdir");
        let staged = tmp.path().join(name);
        std::fs::create_dir_all(&staged).expect("create plugin dir");
        std::fs::write(
            staged.join("plugin.toml"),
            format!(
                "[plugin]\nname = \"{name}\"\nversion = \"{version}\"\ndescription = \"{}\"\ntype = \"guest\"\napi = \"{PLUGIN_API}\"\n\n[runtime]\nstate = \"ephemeral\"\nexecution = \"exclusive\"\n",
                descriptions[i]
            ),
        )
        .expect("write plugin.toml");
        std::fs::write(staged.join(format!("{name}{suffix}")), target).expect("write binary");
        pack(&staged, out, name, version, target)
    })
}

/// Write the release file of `plugin` `version` into the registry at `dir`,
/// pointing at `archives` through `file://` URLs.
pub(crate) fn write_release(dir: &Path, plugin: &str, version: &str, archives: &[&Packed]) {
    let mut release = release_json(plugin, version);
    release["assets"] = archives
        .iter()
        .map(|archive| {
            json!({
                "target": archive.target,
                "url": format!("file://{}", archive.path.display()),
                "sha256": archive.sha256,
                "size": archive.size,
            })
        })
        .collect();
    write_json(&release_path(dir, plugin, version), &release);
}

/// A lockfile entry of a registry plugin installed from registry `official`.
pub(crate) fn locked(version: &str, pin: PinKind) -> LockedPlugin {
    LockedPlugin {
        version: version.into(),
        repository: "malbox-plugins/x".into(),
        source: InstallSource::Registry,
        install_method: InstallMethod::Prebuilt,
        registry: Some(malbox_plugin_registry::lockfile::LockedRegistry {
            name: "official".into(),
            rev: None,
        }),
        subdir: None,
        assets: Vec::new(),
        installed_at: "2026-06-07T12:00:00Z".into(),
        pin,
        commit: None,
        path: None,
        api: None,
        datasets: std::collections::BTreeMap::new(),
    }
}

/// Run `git` in `dir`, panicking on failure.
pub(crate) fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {args:?} failed");
}

/// `HEAD` of the repository in `dir`.
pub(crate) fn head(dir: &Path) -> String {
    let output = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(dir)
        .output()
        .expect("spawn git");
    assert!(output.status.success(), "git rev-parse HEAD failed");
    String::from_utf8(output.stdout)
        .expect("utf-8")
        .trim()
        .to_string()
}

/// Make `dir` a git repository on `main` holding everything in it.
pub(crate) fn commit_all(dir: &Path, message: &str) {
    if !dir.join(".git").exists() {
        git(dir, &["init", "-q"]);
    }
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", message]);
}

fn write_json(path: &Path, value: &Value) {
    std::fs::create_dir_all(path.parent().expect("file has a parent")).expect("create dir");
    let mut text = serde_json::to_string_pretty(value).expect("serialize");
    text.push('\n');
    std::fs::write(path, text).expect("write json");
}

/// Path of a release file in the registry at `dir`.
pub(crate) fn release_path(dir: &Path, plugin: &str, version: &str) -> PathBuf {
    dir.join("plugins")
        .join(plugin)
        .join("releases")
        .join(format!("{version}.json"))
}

/// A release file of `version` with one placeholder `any` asset.
pub(crate) fn release_json(plugin: &str, version: &str) -> Value {
    json!({
        "schema_version": 1,
        "version": version,
        "api": PLUGIN_API.to_string(),
        "commit": "a".repeat(40),
        "runtime": "python",
        "provenance": "none",
        "assets": [{
            "target": "any",
            "url": format!("https://example.invalid/{plugin}-{version}-any.tar.gz"),
            "sha256": "0".repeat(64),
            "size": 1,
        }],
    })
}

/// Write `registry.json` of an empty registry into `dir`.
pub(crate) fn write_registry_info(dir: &Path) {
    write_json(
        &dir.join("registry.json"),
        &json!({"schema_version": 1, "name": "test", "owner": {"name": "tests"}}),
    );
}

/// Write the `plugin.json` of host plugin `plugin` into the registry at `dir`.
pub(crate) fn write_plugin(dir: &Path, plugin: &str) {
    write_json(
        &dir.join("plugins").join(plugin).join("plugin.json"),
        &json!({
            "schema_version": 3,
            "name": plugin,
            "description": format!("The {plugin} plugin"),
            "repository": format!("example/{plugin}"),
            "type": "host",
            "keywords": ["fixture"],
        }),
    );
}

/// Write a registry into `dir`: `registry.json`, and per `(plugin, versions)`
/// a `plugin.json` and one placeholder release file per version.
pub(crate) fn write_registry(dir: &Path, plugins: &[(&str, &[&str])]) {
    write_registry_info(dir);
    for (plugin, versions) in plugins {
        write_plugin(dir, plugin);
        for version in *versions {
            write_json(
                &release_path(dir, plugin, version),
                &release_json(plugin, version),
            );
        }
    }
}

/// Rewrite a JSON file of the registry through `edit`.
pub(crate) fn edit_json(path: &Path, edit: impl FnOnce(&mut Value)) {
    let mut value: Value =
        serde_json::from_slice(&std::fs::read(path).expect("read json")).expect("parse json");
    edit(&mut value);
    write_json(path, &value);
}

/// A registry source reading the directory `path`.
pub(crate) fn path_source(name: &str, path: &Path) -> RegistrySourceConfig {
    RegistrySourceConfig {
        name: name.into(),
        git: None,
        branch: None,
        rev: None,
        path: Some(path.to_path_buf()),
    }
}

/// A registry source following `main` of the git repository in `repo`.
pub(crate) fn git_source(name: &str, repo: &Path) -> RegistrySourceConfig {
    RegistrySourceConfig {
        name: name.into(),
        git: Some(format!("file://{}", repo.display())),
        branch: None,
        rev: None,
        path: None,
    }
}
