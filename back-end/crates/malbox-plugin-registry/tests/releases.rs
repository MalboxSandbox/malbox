//! Tests for picking a release by plugin API compatibility from registry metadata.

use malbox_installer::Channel;
use malbox_plugin_manifest::api::{ApiVersion, PLUGIN_API};
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::index::{PluginMetadata, ReleaseInfo};

/// An API newer than any this host supports.
const FUTURE_API: ApiVersion = ApiVersion::new(PLUGIN_API.major + 1, 0);

fn metadata(releases: &[(&str, ApiVersion)]) -> PluginMetadata {
    PluginMetadata {
        schema_version: 2,
        name: "yara-scanner".into(),
        description: String::new(),
        repository: "malbox-plugins/yara-scanner".into(),
        authors: Vec::new(),
        license: None,
        plugin_type: "guest".into(),
        categories: Vec::new(),
        keywords: Vec::new(),
        homepage: None,
        requires: Vec::new(),
        releases: releases
            .iter()
            .map(|(version, api)| ReleaseInfo {
                version: version.parse().expect("valid test version"),
                api: *api,
            })
            .collect(),
    }
}

fn picked(meta: &PluginMetadata, channel: Channel) -> String {
    meta.compatible_release(channel)
        .expect("a compatible release exists")
        .version
        .to_string()
}

#[test]
fn picks_newest_compatible_stable_release() {
    let meta = metadata(&[
        ("1.0.0", PLUGIN_API),
        ("1.1.0", PLUGIN_API),
        ("2.0.0", FUTURE_API),
        ("1.2.0-rc.1", PLUGIN_API),
    ]);
    assert_eq!(picked(&meta, Channel::Stable), "1.1.0");
    assert_eq!(picked(&meta, Channel::Nightly), "1.2.0-rc.1");
}

#[test]
fn pre_releases_only_with_pre() {
    let meta = metadata(&[("1.0.0", FUTURE_API), ("1.1.0-beta.1", PLUGIN_API)]);
    assert_eq!(picked(&meta, Channel::Nightly), "1.1.0-beta.1");
    assert!(matches!(
        meta.compatible_release(Channel::Stable),
        Err(RegistryError::NoCompatibleRelease { .. })
    ));
}

#[test]
fn no_compatible_release_names_the_newest() {
    let meta = metadata(&[("2.0.0", FUTURE_API), ("1.0.0", ApiVersion::new(0, 9))]);
    let err = meta.compatible_release(Channel::Stable).unwrap_err();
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
    let meta = metadata(&[("1.0.0-rc.1", PLUGIN_API)]);
    let err = meta.compatible_release(Channel::Stable).unwrap_err();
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
fn no_listed_releases_is_an_error() {
    let meta = metadata(&[]);
    assert!(matches!(
        meta.compatible_release(Channel::Stable),
        Err(RegistryError::NoReleases(name)) if name == "yara-scanner"
    ));
}

#[test]
fn explicit_incompatible_release_is_rejected() {
    let meta = metadata(&[("1.0.0", PLUGIN_API), ("2.0.0", FUTURE_API)]);
    assert!(meta.check_release_api("1.0.0").is_ok());
    assert!(
        meta.check_release_api("3.0.0").is_ok(),
        "unlisted: checked after fetch"
    );
    let err = meta.check_release_api("2.0.0").unwrap_err();
    assert!(
        matches!(&err, RegistryError::IncompatibleApi { version, .. } if version == "2.0.0"),
        "{err}"
    );
}
