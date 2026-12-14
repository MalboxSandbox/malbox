//! Tests for registry maintenance: checking, adding releases and mirroring.

mod common;

use common::{
    commit_all, edit_json, git, pack, path_source, release_path, write_plugin, write_registry,
    write_registry_info, write_release, write_script_plugin,
};
use malbox_installer::progress::NullObserver;
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::catalog::{Provenance, ReleaseCapabilities, Runtime};
use malbox_plugin_registry::maintain::{
    CheckOptions, CheckReport, MirrorScope, add_release, check_registry, mirror_assets,
};
use malbox_plugin_registry::package::{
    PackageOptions, PackagedAsset, ReleaseDraft, package_plugin,
};
use malbox_plugin_registry::registries::{RefreshMode, RegistrySet};
use malbox_plugin_registry::target::Target;
use serde_json::json;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Package version `version` of the script plugin `name` into `dist`.
async fn package(tmp: &Path, dist: &Path, name: &str, version: &str) -> ReleaseDraft {
    let source = tmp.join("src").join(format!("{name}-{version}"));
    write_script_plugin(&source, name, version);
    let opts = PackageOptions {
        out_dir: dist.to_path_buf(),
        commit: Some("b".repeat(40)),
        ..PackageOptions::default()
    };
    let outcome = package_plugin(&source, &opts, &NullObserver)
        .await
        .expect("plugin packages");
    let draft = std::fs::read(outcome.draft.expect("a draft is written")).expect("read draft");
    serde_json::from_slice(&draft).expect("parse draft")
}

async fn check(dir: &Path, opts: CheckOptions<'_>) -> CheckReport {
    check_registry(dir, &opts, &NullObserver)
        .await
        .expect("registry check runs")
}

/// Check the registry files only.
const FILES: CheckOptions<'static> = CheckOptions {
    base: None,
    download: false,
};

/// Check the registry files and download every archive.
const DOWNLOAD: CheckOptions<'static> = CheckOptions {
    base: None,
    download: true,
};

fn file_base(dist: &Path) -> String {
    format!("file://{}", dist.display())
}

#[tokio::test]
async fn added_releases_pass_the_download_check() {
    let tmp = TempDir::new().unwrap();
    let (registry, dist) = (tmp.path().join("registry"), tmp.path().join("dist"));
    write_registry_info(&registry);
    write_plugin(&registry, "py-hello");

    let draft = package(tmp.path(), &dist, "py-hello", "0.1.0").await;
    let added = add_release(
        &registry,
        &draft,
        &format!("{}/", file_base(&dist)),
        Provenance::ReleaseWorkflow,
    )
    .unwrap();
    assert_eq!(added.path, release_path(&registry, "py-hello", "0.1.0"));
    assert!(added.sensitive_change, "a first release is reviewed");
    let release: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&added.path).unwrap()).unwrap();
    assert_eq!(release["provenance"], "malbox-release-workflow");
    assert_eq!(release["yanked"], serde_json::Value::Null);
    assert_eq!(
        release["assets"][0]["url"],
        format!("{}/py-hello-0.1.0-any.tar.gz", file_base(&dist))
    );

    let report = check(&registry, DOWNLOAD).await;
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert_eq!((report.plugins, report.releases), (1, 1));

    let err = add_release(&registry, &draft, &file_base(&dist), Provenance::None).unwrap_err();
    assert!(err.to_string().contains("release already exists"), "{err}");
    let mut unknown = draft.clone();
    unknown.name = "unknown".into();
    let err = add_release(&registry, &unknown, &file_base(&dist), Provenance::None).unwrap_err();
    assert!(matches!(err, RegistryError::PluginNotFound(_)), "{err}");

    let second = package(tmp.path(), &dist, "py-hello", "0.2.0").await;
    let added = add_release(&registry, &second, &file_base(&dist), Provenance::None).unwrap();
    assert!(!added.sensitive_change, "same capabilities as 0.1.0");

    // The archive no longer matches the release file.
    let archive = dist.join("py-hello-0.2.0-any.tar.gz");
    let first = std::fs::read(dist.join("py-hello-0.1.0-any.tar.gz")).unwrap();
    std::fs::write(&archive, first).unwrap();
    let report = check(&registry, DOWNLOAD).await;
    assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
    assert!(
        report.problems[0].starts_with(
            "plugins/py-hello/releases/0.2.0.json: py-hello-0.2.0-any.tar.gz: checksum mismatch"
        ),
        "{:?}",
        report.problems
    );
}

#[test]
fn changed_capabilities_are_a_sensitive_change() {
    let tmp = TempDir::new().unwrap();
    let registry = tmp.path().join("registry");
    write_registry_info(&registry);
    write_plugin(&registry, "conn");
    let draft = |version: &str, egress: &[&str]| ReleaseDraft {
        schema_version: ReleaseDraft::SCHEMA_VERSION,
        name: "conn".into(),
        version: version.parse().unwrap(),
        api: malbox_plugin_manifest::api::PLUGIN_API,
        commit: "c".repeat(40),
        runtime: Runtime::Wasm,
        capabilities: Some(ReleaseCapabilities {
            egress: egress.iter().map(ToString::to_string).collect(),
            ..ReleaseCapabilities::default()
        }),
        assets: vec![PackagedAsset {
            target: Target::Any,
            file: format!("conn-{version}-any.tar.gz"),
            sha256: "0".repeat(64),
            size: 1,
        }],
    };
    let add = |draft: ReleaseDraft| {
        add_release(&registry, &draft, "https://example.com", Provenance::None)
            .unwrap()
            .sensitive_change
    };
    assert!(add(draft("1.0.0", &["a:443"])));
    assert!(!add(draft("1.1.0", &["a:443"])));
    assert!(add(draft("1.2.0", &["a:443", "b:443"])));
}

#[tokio::test]
async fn published_releases_are_immutable_except_for_yanking() {
    let tmp = TempDir::new().unwrap();
    let registry = tmp.path().join("registry");
    write_registry(&registry, &[("p", &["0.1.0", "0.2.0"])]);
    commit_all(&registry, "publish");

    edit_json(&release_path(&registry, "p", "0.1.0"), |r| {
        r["yanked"] = json!("broken");
    });
    commit_all(&registry, "yank");
    let report = check(
        &registry,
        CheckOptions {
            base: Some("HEAD~1"),
            download: false,
        },
    )
    .await;
    assert!(report.problems.is_empty(), "{:?}", report.problems);

    edit_json(&release_path(&registry, "p", "0.2.0"), |r| {
        r["assets"][0]["sha256"] = json!("1".repeat(64));
    });
    commit_all(&registry, "tamper");
    let report = check(
        &registry,
        CheckOptions {
            base: Some("HEAD~1"),
            download: false,
        },
    )
    .await;
    assert_eq!(
        report.problems,
        [
            "plugins/p/releases/0.2.0.json: published releases are immutable (only yanked may be set)"
        ]
    );

    git(&registry, &["rm", "-q", "plugins/p/releases/0.1.0.json"]);
    git(&registry, &["commit", "-q", "-m", "remove"]);
    let report = check(
        &registry,
        CheckOptions {
            base: Some("HEAD~1"),
            download: false,
        },
    )
    .await;
    assert_eq!(
        report.problems,
        ["plugins/p/releases/0.1.0.json: published releases cannot be removed"]
    );

    // Only releases added since the base are downloaded: the placeholder
    // archives of the published ones are never fetched.
    let report = check(
        &registry,
        CheckOptions {
            base: Some("HEAD"),
            download: true,
        },
    )
    .await;
    assert!(report.problems.is_empty(), "{:?}", report.problems);
}

#[tokio::test]
async fn uncommitted_releases_are_checked_against_the_base() {
    let tmp = TempDir::new().unwrap();
    let (registry, dist) = (tmp.path().join("registry"), tmp.path().join("dist"));
    write_registry_info(&registry);
    write_plugin(&registry, "py-hello");
    let first = package(tmp.path(), &dist, "py-hello", "0.1.0").await;
    add_release(&registry, &first, &file_base(&dist), Provenance::None).unwrap();
    commit_all(&registry, "publish");

    // What publish-release does before committing: add a release file, here
    // one whose archive does not match it.
    let second = package(tmp.path(), &dist, "py-hello", "0.2.0").await;
    add_release(&registry, &second, &file_base(&dist), Provenance::None).unwrap();
    std::fs::write(
        dist.join("py-hello-0.2.0-any.tar.gz"),
        std::fs::read(dist.join("py-hello-0.1.0-any.tar.gz")).unwrap(),
    )
    .unwrap();
    // And an uncommitted edit of a published release.
    edit_json(&release_path(&registry, "py-hello", "0.1.0"), |r| {
        r["commit"] = json!("d".repeat(40));
    });

    let report = check(
        &registry,
        CheckOptions {
            base: Some("HEAD"),
            download: true,
        },
    )
    .await;
    let mut problems = report.problems;
    problems.sort();
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert_eq!(
        problems[0],
        "plugins/py-hello/releases/0.1.0.json: published releases are immutable (only yanked may be set)"
    );
    assert!(
        problems[1].starts_with(
            "plugins/py-hello/releases/0.2.0.json: py-hello-0.2.0-any.tar.gz: checksum mismatch"
        ),
        "{problems:?}"
    );
}

#[tokio::test]
async fn official_python_plugins_must_ship_their_requirements() {
    let tmp = TempDir::new().unwrap();
    let registry = tmp.path().join("registry");
    write_registry_info(&registry);
    write_plugin(&registry, "py-req");
    edit_json(
        &registry.join("plugins").join("py-req").join("plugin.json"),
        |p| p["official"] = json!(true),
    );
    let staged = tmp.path().join("staged").join("py-req");
    write_script_plugin(&staged, "py-req", "0.1.0");
    let manifest = staged.join("plugin.toml");
    let mut text = std::fs::read_to_string(&manifest).unwrap();
    text.push_str("\n[runtime.python]\nrequirements = \"requirements.txt\"\n");
    std::fs::write(&manifest, text).unwrap();
    let archive = pack(&staged, &tmp.path().join("dist"), "py-req", "0.1.0", "any");
    write_release(&registry, "py-req", "0.1.0", &[&archive]);

    let report = check(&registry, DOWNLOAD).await;
    assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
    assert!(
        report.problems[0].starts_with(
            "plugins/py-req/releases/0.1.0.json: py-req-0.1.0-any.tar.gz: requirements file requirements.txt: "
        ),
        "{:?}",
        report.problems
    );
}

#[test]
fn drafts_of_another_schema_are_refused() {
    let tmp = TempDir::new().unwrap();
    let registry = tmp.path().join("registry");
    write_registry_info(&registry);
    write_plugin(&registry, "conn");
    let draft = ReleaseDraft {
        schema_version: ReleaseDraft::SCHEMA_VERSION + 1,
        name: "conn".into(),
        version: "1.0.0".parse().unwrap(),
        api: malbox_plugin_manifest::api::PLUGIN_API,
        commit: "c".repeat(40),
        runtime: Runtime::Python,
        capabilities: None,
        assets: Vec::new(),
    };
    let err = add_release(&registry, &draft, "https://example.com", Provenance::None).unwrap_err();
    assert!(
        matches!(err, RegistryError::UnsupportedSchema { found, .. } if found == ReleaseDraft::SCHEMA_VERSION + 1),
        "{err}"
    );
    assert!(!release_path(&registry, "conn", "1.0.0").exists());
}

#[tokio::test]
async fn dependency_and_release_rules_are_checked() {
    let tmp = TempDir::new().unwrap();
    let registry = tmp.path().join("registry");
    write_registry(
        &registry,
        &[("a", &[]), ("b", &[]), ("c", &[]), ("guest", &["1.0.0"])],
    );
    let plugin = |name: &str| registry.join("plugins").join(name).join("plugin.json");
    edit_json(&plugin("a"), |p| {
        p["requires"] = json!([{"name": "b", "version": "*"}]);
    });
    edit_json(&plugin("b"), |p| {
        p["requires"] = json!([{"name": "a", "version": "*"}]);
    });
    edit_json(&plugin("c"), |p| {
        p["requires"] = json!([{"name": "missing", "version": "^1"}]);
    });
    edit_json(&plugin("guest"), |p| p["type"] = json!("guest"));
    edit_json(&release_path(&registry, "guest", "1.0.0"), |r| {
        r["runtime"] = json!("wasm");
        r["assets"][0]["url"] = json!("http://example.com/a.tar.gz");
    });

    let report = check(&registry, FILES).await;
    let mut problems = report.problems.clone();
    problems.sort();
    assert_eq!(
        problems,
        [
            "plugins/a/plugin.json: dependency cycle a -> b -> a",
            "plugins/c/plugin.json: requires 'missing', which this registry does not list",
            "plugins/guest/releases/1.0.0.json: a guest plugin has no any asset",
            "plugins/guest/releases/1.0.0.json: a wasm release must list its capabilities",
            "plugins/guest/releases/1.0.0.json: the any asset URL must be https://: http://example.com/a.tar.gz",
        ]
    );

    let broken = tmp.path().join("broken");
    std::fs::create_dir(&broken).unwrap();
    let report = check(&broken, FILES).await;
    assert_eq!(report.problems.len(), 1);
    assert!(report.problems[0].starts_with("registry.json: "));
}

#[tokio::test]
async fn mirror_writes_each_archive_once() {
    let tmp = TempDir::new().unwrap();
    let (registry, dist) = (tmp.path().join("registry"), tmp.path().join("dist"));
    write_registry_info(&registry);
    write_plugin(&registry, "py-hello");
    for version in ["0.1.0", "0.2.0"] {
        let draft = package(tmp.path(), &dist, "py-hello", version).await;
        add_release(&registry, &draft, &file_base(&dist), Provenance::None).unwrap();
    }
    let set = RegistrySet::open(
        &[path_source("local", &registry)],
        &tmp.path().join("cache"),
        RefreshMode::Offline,
    )
    .await
    .unwrap();
    let mirror: PathBuf = tmp.path().join("mirror");

    assert_eq!(
        mirror_assets(&set, &mirror, MirrorScope::Newest, &NullObserver)
            .await
            .unwrap(),
        1,
        "only the newest release"
    );
    assert_eq!(
        mirror_assets(&set, &mirror, MirrorScope::AllVersions, &NullObserver)
            .await
            .unwrap(),
        1,
        "the newest is mirrored already"
    );
    assert_eq!(
        mirror_assets(&set, &mirror, MirrorScope::AllVersions, &NullObserver)
            .await
            .unwrap(),
        0
    );
    let newest = &set.registries[0].catalog.plugins["py-hello"].releases[0].assets[0];
    assert!(mirror.join(&newest.sha256).is_file());
}

#[tokio::test]
async fn mirror_keeps_the_newest_stable_release_behind_a_pre_release() {
    let tmp = TempDir::new().unwrap();
    let (registry, dist) = (tmp.path().join("registry"), tmp.path().join("dist"));
    write_registry_info(&registry);
    write_plugin(&registry, "py-hello");
    for version in ["0.1.0", "0.2.0", "0.3.0-beta.1"] {
        let draft = package(tmp.path(), &dist, "py-hello", version).await;
        add_release(&registry, &draft, &file_base(&dist), Provenance::None).unwrap();
    }
    let set = RegistrySet::open(
        &[path_source("local", &registry)],
        &tmp.path().join("cache"),
        RefreshMode::Offline,
    )
    .await
    .unwrap();
    let mirror = tmp.path().join("mirror");

    assert_eq!(
        mirror_assets(&set, &mirror, MirrorScope::Newest, &NullObserver)
            .await
            .unwrap(),
        2,
        "the pre-release and the newest stable release"
    );
    let releases = &set.registries[0].catalog.plugins["py-hello"].releases;
    let mirrored = |version: &str| {
        let release = releases
            .iter()
            .find(|r| r.version.to_string() == version)
            .expect("release loaded");
        mirror.join(&release.assets[0].sha256).is_file()
    };
    assert!(mirrored("0.3.0-beta.1"));
    assert!(mirrored("0.2.0"));
    assert!(!mirrored("0.1.0"));
}
