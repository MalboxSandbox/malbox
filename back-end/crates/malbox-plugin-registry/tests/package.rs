//! Tests for packaging a plugin into reproducible release archives.

mod common;

use common::write_script_plugin;
use malbox_installer::progress::NullObserver;
use malbox_plugin_manifest::api::PLUGIN_API;
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::build::PackageKind;
use malbox_plugin_registry::package::{PackageOptions, ReleaseDraft, describe, package_plugin};
use malbox_plugin_registry::target::Target;
use malbox_plugin_registry::verify::verify_plugin;
use sha2::{Digest, Sha256};
use std::path::Path;
use tempfile::TempDir;

fn options(out_dir: &Path) -> PackageOptions {
    PackageOptions {
        out_dir: out_dir.to_path_buf(),
        commit: Some("c".repeat(40)),
        ..PackageOptions::default()
    }
}

#[tokio::test]
async fn script_plugin_packages_reproducibly() {
    let tmp = TempDir::new().unwrap();
    let source = tmp.path().join("checkout");
    write_script_plugin(&source, "py-hello", "0.1.0");
    std::fs::create_dir(source.join("rules")).unwrap();
    std::fs::write(source.join("rules/a.txt"), "a\n").unwrap();
    // Never part of a plugin.
    std::fs::create_dir(source.join(".venv")).unwrap();
    std::fs::write(source.join(".venv/pyvenv.cfg"), "").unwrap();

    let plan = describe(&source).unwrap();
    assert_eq!(plan.kind, PackageKind::Python);
    assert_eq!(plan.targets, [Target::Any]);
    assert_eq!(plan.assets, []);

    let (first, second) = (tmp.path().join("one"), tmp.path().join("two"));
    let outcome = package_plugin(&source, &options(&first), &NullObserver)
        .await
        .unwrap();
    // Timestamps must not leak into the archive.
    std::fs::write(source.join("rules/a.txt"), "a\n").unwrap();
    package_plugin(&source, &options(&second), &NullObserver)
        .await
        .unwrap();

    let file = "py-hello-0.1.0-any.tar.gz";
    assert_eq!(outcome.assets.len(), 1);
    assert_eq!(outcome.assets[0].file, file);
    let bytes = std::fs::read(first.join(file)).unwrap();
    assert_eq!(
        bytes,
        std::fs::read(second.join(file)).unwrap(),
        "archives of the same tree are byte-identical"
    );

    let report = verify_plugin(&first.join(file));
    assert!(report.is_ok(), "{:?}", report.problems);
    assert_eq!(report.name.as_deref(), Some("py-hello"));

    let draft_path = outcome.draft.expect("a draft is written");
    assert_eq!(draft_path, first.join("py-hello-0.1.0.release.json"));
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&draft_path).unwrap()).unwrap();
    assert_eq!(json["runtime"], "python");
    assert_eq!(json["capabilities"], serde_json::Value::Null);
    let draft: ReleaseDraft = serde_json::from_value(json).unwrap();
    assert_eq!(draft.name, "py-hello");
    assert_eq!(draft.version.to_string(), "0.1.0");
    assert_eq!(draft.api, PLUGIN_API);
    assert_eq!(draft.commit, "c".repeat(40));
    assert_eq!(draft.assets, outcome.assets);
    assert_eq!(draft.assets[0].target, Target::Any);
    assert_eq!(draft.assets[0].sha256, hex::encode(Sha256::digest(&bytes)));
    assert_eq!(draft.assets[0].size, u64::try_from(bytes.len()).unwrap());

    let mut names = Vec::new();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes.as_slice()));
    for entry in archive.entries().unwrap() {
        let entry = entry.unwrap();
        assert_eq!(entry.header().mtime().unwrap(), 0);
        names.push(entry.path().unwrap().to_string_lossy().into_owned());
    }
    assert_eq!(
        names,
        [
            "py-hello/",
            "py-hello/main.py",
            "py-hello/plugin.toml",
            "py-hello/rules/",
            "py-hello/rules/a.txt",
        ]
    );
}

#[tokio::test]
async fn release_tag_must_name_the_manifest_version() {
    let tmp = TempDir::new().unwrap();
    let source = tmp.path().join("py-hello");
    write_script_plugin(&source, "py-hello", "0.1.0");
    let with_tag = |tag: &str| PackageOptions {
        expect_tag: Some(tag.into()),
        ..options(&tmp.path().join("dist"))
    };

    for tag in ["v0.1.0", "py-hello-v0.1.0"] {
        package_plugin(&source, &with_tag(tag), &NullObserver)
            .await
            .unwrap_or_else(|e| panic!("{tag}: {e}"));
    }
    for tag in ["v0.2.0", "0.1.0", "other-v0.1.0"] {
        let err = package_plugin(&source, &with_tag(tag), &NullObserver)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::VersionMismatch { .. }),
            "{tag}: {err}"
        );
    }
}

#[tokio::test]
async fn unknown_targets_commits_and_symlinks_are_refused() {
    let tmp = TempDir::new().unwrap();
    let source = tmp.path().join("py-hello");
    write_script_plugin(&source, "py-hello", "0.1.0");
    let dist = tmp.path().join("dist");

    let guest_target = PackageOptions {
        targets: vec![Target::WindowsX64],
        ..options(&dist)
    };
    let err = package_plugin(&source, &guest_target, &NullObserver)
        .await
        .unwrap_err();
    assert!(matches!(err, RegistryError::BuildFailed { .. }), "{err}");

    // Not in a git repository and no commit given.
    let no_commit = PackageOptions {
        commit: None,
        ..options(&dist)
    };
    let err = package_plugin(&source, &no_commit, &NullObserver)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("--commit"), "{err}");

    std::os::unix::fs::symlink("/etc/passwd", source.join("leak")).unwrap();
    let err = package_plugin(&source, &options(&dist), &NullObserver)
        .await
        .unwrap_err();
    assert!(matches!(err, RegistryError::InvalidPlugin { .. }), "{err}");
}
