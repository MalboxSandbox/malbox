//! Tests for offline verification of plugin directories and release assets.

use malbox_plugin_manifest::api::{ApiVersion, PLUGIN_API};
use malbox_plugin_manifest::binary::PluginApiSource;
use malbox_plugin_registry::verify::verify_plugin;
use std::path::Path;
use tempfile::TempDir;

/// Write a Python plugin with a script entry point declaring `api`.
fn write_script_plugin(dir: &Path, api: &str) {
    std::fs::create_dir_all(dir).expect("create plugin dir");
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"py-hello\"\nversion = \"0.3.0\"\ntype = \"host\"\nbinary = \"main.py\"\napi = \"{api}\"\n\n[runtime]\nstate = \"persistent\"\nexecution = \"parallel\"\n"
        ),
    )
    .expect("write plugin.toml");
    std::fs::write(dir.join("main.py"), "#!/usr/bin/env python3\n").expect("write main.py");
}

/// Pack `dir` as `<parent>/<asset>` with `dir` as the archive's top-level directory.
fn pack(dir: &Path, asset: &str) -> std::path::PathBuf {
    let path = dir.parent().expect("plugin dir has a parent").join(asset);
    let file = std::fs::File::create(&path).expect("create tarball");
    let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    builder
        .append_dir_all(dir.file_name().expect("plugin dir has a name"), dir)
        .expect("append plugin dir");
    builder
        .into_inner()
        .expect("finish tar")
        .finish()
        .expect("finish gzip");
    path
}

#[test]
fn compatible_script_plugin_passes() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("py-hello");
    write_script_plugin(&dir, &PLUGIN_API.to_string());

    let report = verify_plugin(&dir);
    assert!(report.is_ok(), "{:?}", report.problems);
    assert!(report.compatible);
    assert_eq!(report.api, Some(PLUGIN_API));
    assert_eq!(report.api_source, Some(PluginApiSource::Manifest));

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["name"], "py-hello");
    assert_eq!(json["version"], "0.3.0");
    assert_eq!(json["type"], "host");
    assert_eq!(json["api"], PLUGIN_API.to_string());
    assert_eq!(json["api_source"], "manifest");
    assert_eq!(json["compatible"], true);
    assert_eq!(json["problems"], serde_json::json!([]));
}

#[test]
fn incompatible_script_plugin_is_reported() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("py-hello");
    let future = ApiVersion::new(PLUGIN_API.major + 1, 0);
    write_script_plugin(&dir, &future.to_string());

    let report = verify_plugin(&dir);
    assert!(!report.compatible);
    assert_eq!(report.api, Some(future));
    assert_eq!(report.name.as_deref(), Some("py-hello"));
    assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
    assert!(
        report.problems[0].contains("upgrade malbox"),
        "{:?}",
        report.problems
    );
}

#[test]
fn tarball_asset_name_must_match_manifest() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("py-hello");
    write_script_plugin(&dir, &PLUGIN_API.to_string());

    let good = pack(&dir, "py-hello-v0.3.0-x86_64-linux.tar.gz");
    let report = verify_plugin(&good);
    assert!(report.is_ok(), "{:?}", report.problems);
    assert!(report.compatible);

    let stale = pack(&dir, "py-hello-v0.2.0-x86_64-linux.tar.gz");
    let report = verify_plugin(&stale);
    assert!(report.compatible);
    assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
    assert!(
        report.problems[0].contains("asset name"),
        "{:?}",
        report.problems
    );
}

#[test]
fn other_paths_are_rejected() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("plugin.zip");
    std::fs::write(&file, b"").unwrap();
    let report = verify_plugin(&file);
    assert!(!report.is_ok());
    assert!(report.name.is_none());
}

#[test]
fn directory_named_differently_uses_installed_entry_point() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("checkout");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"py-hello\"\nversion = \"0.3.0\"\ntype = \"host\"\napi = \"{PLUGIN_API}\"\n\n[runtime]\nstate = \"persistent\"\nexecution = \"parallel\"\n"
        ),
    )
    .unwrap();
    std::fs::write(dir.join("py-hello"), "#!/usr/bin/env python3\n").unwrap();

    let report = verify_plugin(&dir);
    assert!(report.is_ok(), "{:?}", report.problems);
    assert!(report.compatible);
}
