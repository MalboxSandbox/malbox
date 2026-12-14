//! Tests for loading a registry directory and picking releases from it.

mod common;

use common::{edit_json, release_path, write_registry};
use malbox_installer::Channel;
use malbox_plugin_manifest::api::{ApiVersion, PLUGIN_API};
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::catalog::{Catalog, PluginRecord, ReleasePolicy};
use serde_json::json;
use std::path::Path;
use tempfile::TempDir;

/// An API newer than any this host supports.
const FUTURE_API: ApiVersion = ApiVersion::new(PLUGIN_API.major + 1, 0);

const ANY: ReleasePolicy = ReleasePolicy {
    require_verified: false,
};
const VERIFIED: ReleasePolicy = ReleasePolicy {
    require_verified: true,
};

/// The plugin `yara-scanner` of a registry with `releases`, loaded from disk.
fn record(releases: &[(&str, ApiVersion)]) -> PluginRecord {
    let tmp = TempDir::new().expect("tempdir");
    let versions: Vec<&str> = releases.iter().map(|(version, _)| *version).collect();
    write_registry(tmp.path(), &[("yara-scanner", &versions)]);
    for (version, api) in releases {
        edit_json(&release_path(tmp.path(), "yara-scanner", version), |r| {
            r["api"] = json!(api.to_string());
        });
    }
    let mut catalog = Catalog::load(tmp.path()).expect("registry loads");
    assert!(catalog.problems.is_empty(), "{:?}", catalog.problems);
    catalog
        .plugins
        .remove("yara-scanner")
        .expect("the plugin loads")
}

fn picked(record: &PluginRecord, channel: Channel) -> String {
    record
        .compatible_release(channel, ANY)
        .expect("a compatible release exists")
        .version
        .to_string()
}

fn problem_paths(catalog: &Catalog) -> Vec<&Path> {
    catalog.problems.iter().map(|p| p.path.as_path()).collect()
}

#[test]
fn broken_plugin_is_reported_and_the_rest_loads() {
    let tmp = TempDir::new().unwrap();
    write_registry(tmp.path(), &[("good", &["0.1.0"]), ("broken", &["0.1.0"])]);
    std::fs::write(tmp.path().join("plugins/broken/plugin.json"), "{ not json").unwrap();

    let catalog = Catalog::load(tmp.path()).unwrap();
    assert_eq!(catalog.plugins.keys().collect::<Vec<_>>(), ["good"]);
    assert_eq!(
        problem_paths(&catalog),
        [Path::new("plugins/broken/plugin.json")]
    );
    assert_eq!(catalog.plugins["good"].releases.len(), 1);
    assert_eq!(catalog.search("FIXTURE").len(), 1, "keywords are searched");
    assert!(catalog.search("nothing-matches").is_empty());
}

#[test]
fn plugin_records_must_match_their_directory_and_name_a_repository() {
    let tmp = TempDir::new().unwrap();
    write_registry(
        tmp.path(),
        &[("renamed", &[]), ("no-repo", &[]), ("escapes", &[])],
    );
    let plugin = |name: &str| tmp.path().join("plugins").join(name).join("plugin.json");
    edit_json(&plugin("renamed"), |p| p["name"] = json!("other"));
    edit_json(&plugin("no-repo"), |p| {
        p["repository"] = json!("just-a-name");
    });
    edit_json(&plugin("escapes"), |p| p["path"] = json!("../elsewhere"));

    let catalog = Catalog::load(tmp.path()).unwrap();
    assert!(catalog.plugins.is_empty(), "{:?}", catalog.plugins.keys());
    assert_eq!(catalog.problems.len(), 3, "{:?}", catalog.problems);
}

#[test]
fn bad_release_files_are_skipped() {
    let tmp = TempDir::new().unwrap();
    write_registry(
        tmp.path(),
        &[("p", &["0.1.0", "0.2.0", "0.3.0", "0.4.0", "0.5.0", "0.6.0"])],
    );
    let release = |version: &str| release_path(tmp.path(), "p", version);
    // Stem and version disagree.
    std::fs::rename(release("0.2.0"), release("0.2.1")).unwrap();
    edit_json(&release("0.3.0"), |r| r["commit"] = json!("abc123"));
    edit_json(&release("0.4.0"), |r| {
        r["assets"][0]["sha256"] = json!("A".repeat(64));
    });
    edit_json(&release("0.5.0"), |r| {
        let asset = r["assets"][0].clone();
        r["assets"].as_array_mut().unwrap().push(asset);
    });
    edit_json(&release("0.6.0"), |r| r["assets"] = json!([]));

    let catalog = Catalog::load(tmp.path()).unwrap();
    let versions: Vec<String> = catalog.plugins["p"]
        .releases
        .iter()
        .map(|r| r.version.to_string())
        .collect();
    assert_eq!(versions, ["0.1.0"]);
    assert_eq!(
        problem_paths(&catalog),
        [
            Path::new("plugins/p/releases/0.2.1.json"),
            Path::new("plugins/p/releases/0.3.0.json"),
            Path::new("plugins/p/releases/0.4.0.json"),
            Path::new("plugins/p/releases/0.5.0.json"),
            Path::new("plugins/p/releases/0.6.0.json"),
        ]
    );
}

#[test]
fn registry_json_is_required() {
    let tmp = TempDir::new().unwrap();
    let err = Catalog::load(tmp.path()).unwrap_err();
    assert!(
        matches!(&err, RegistryError::InvalidMetadata { what, .. } if what == "registry.json"),
        "{err}"
    );

    write_registry(tmp.path(), &[]);
    let catalog = Catalog::load(tmp.path()).unwrap();
    assert!(catalog.plugins.is_empty(), "no plugins directory");

    edit_json(&tmp.path().join("registry.json"), |r| {
        r["schema_version"] = json!(2);
    });
    let err = Catalog::load(tmp.path()).unwrap_err();
    assert!(
        matches!(err, RegistryError::UnsupportedSchema { found: 2, .. }),
        "{err}"
    );
}

#[test]
fn releases_are_sorted_newest_first() {
    let record = record(&[
        ("1.0.0", PLUGIN_API),
        ("1.10.0", PLUGIN_API),
        ("1.2.0", PLUGIN_API),
    ]);
    let versions: Vec<String> = record
        .releases
        .iter()
        .map(|r| r.version.to_string())
        .collect();
    assert_eq!(versions, ["1.10.0", "1.2.0", "1.0.0"]);
}

#[test]
fn picks_newest_compatible_stable_release() {
    let record = record(&[
        ("1.0.0", PLUGIN_API),
        ("1.1.0", PLUGIN_API),
        ("2.0.0", FUTURE_API),
        ("1.2.0-rc.1", PLUGIN_API),
    ]);
    assert_eq!(picked(&record, Channel::Stable), "1.1.0");
    assert_eq!(picked(&record, Channel::Nightly), "1.2.0-rc.1");
    assert_eq!(
        record
            .newest_release(Channel::Stable, ANY)
            .unwrap()
            .version
            .to_string(),
        "2.0.0",
        "the newest release ignores the plugin API"
    );
}

#[test]
fn pre_releases_only_with_pre() {
    let record = record(&[("1.0.0", FUTURE_API), ("1.1.0-beta.1", PLUGIN_API)]);
    assert_eq!(picked(&record, Channel::Nightly), "1.1.0-beta.1");
    assert!(matches!(
        record.compatible_release(Channel::Stable, ANY),
        Err(RegistryError::NoCompatibleRelease { .. })
    ));
}

#[test]
fn no_compatible_release_names_the_newest() {
    let record = record(&[("2.0.0", FUTURE_API), ("1.0.0", ApiVersion::new(0, 9))]);
    let err = record.compatible_release(Channel::Stable, ANY).unwrap_err();
    let RegistryError::NoCompatibleRelease {
        plugin,
        supported,
        newest,
    } = &err
    else {
        panic!("unexpected error: {err}");
    };
    assert_eq!(plugin, "yara-scanner");
    assert!(supported.contains(&PLUGIN_API));
    let newest = newest.as_ref().expect("a release is eligible");
    assert_eq!(newest.version.to_string(), "2.0.0");
    assert_eq!(newest.api, FUTURE_API);
    assert!(err.to_string().contains("upgrade malbox"), "{err}");
}

#[test]
fn only_pre_releases_suggests_pre() {
    let record = record(&[("1.0.0-rc.1", PLUGIN_API)]);
    let err = record.compatible_release(Channel::Stable, ANY).unwrap_err();
    assert!(
        matches!(
            &err,
            RegistryError::NoCompatibleRelease { newest: None, .. }
        ),
        "{err}"
    );
    assert!(err.to_string().contains("--pre"), "{err}");
}

#[test]
fn no_releases_is_an_error() {
    let record = record(&[]);
    assert!(matches!(
        record.compatible_release(Channel::Stable, ANY),
        Err(RegistryError::NoReleases(name)) if name == "yara-scanner"
    ));
    assert!(matches!(
        record.newest_release(Channel::Stable, ANY),
        Err(RegistryError::NoReleases(_))
    ));
}

#[test]
fn yanked_and_unverified_releases_are_not_picked() {
    let tmp = TempDir::new().unwrap();
    write_registry(tmp.path(), &[("p", &["1.0.0", "1.1.0", "1.2.0"])]);
    edit_json(&release_path(tmp.path(), "p", "1.2.0"), |r| {
        r["yanked"] = json!("broken build");
    });
    edit_json(&release_path(tmp.path(), "p", "1.0.0"), |r| {
        r["provenance"] = json!("malbox-release-workflow");
    });
    let catalog = Catalog::load(tmp.path()).unwrap();
    let record = &catalog.plugins["p"];

    let version = |policy| {
        record
            .compatible_release(Channel::Stable, policy)
            .unwrap()
            .version
            .to_string()
    };
    assert_eq!(version(ANY), "1.1.0", "1.2.0 is yanked");
    assert_eq!(version(VERIFIED), "1.0.0", "1.1.0 has no verified build");
    assert_eq!(
        record
            .newest_release(Channel::Stable, VERIFIED)
            .unwrap()
            .version
            .to_string(),
        "1.0.0"
    );
    let yanked = record.release(&"1.2.0".parse().unwrap()).unwrap();
    assert_eq!(yanked.yanked.as_deref(), Some("broken build"));
}

#[test]
fn a_releases_file_instead_of_a_directory_is_a_problem() {
    let tmp = TempDir::new().unwrap();
    write_registry(tmp.path(), &[("good", &["0.1.0"]), ("odd", &[])]);
    std::fs::write(tmp.path().join("plugins/odd/releases"), "not a directory").unwrap();

    let catalog = Catalog::load(tmp.path()).expect("one plugin does not fail the registry");
    assert_eq!(catalog.plugins.keys().collect::<Vec<_>>(), ["good"]);
    assert_eq!(problem_paths(&catalog), [Path::new("plugins/odd/releases")]);
}
