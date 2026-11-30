//! Tests for semver update detection.

use malbox_plugin_registry::resolve::RefSelector;
use malbox_plugin_registry::update::{needs_update, release_selector};

#[test]
fn newer_version_needs_update() {
    assert!(needs_update("0.1.0", "0.2.0"));
}

#[test]
fn same_version_no_update() {
    assert!(!needs_update("0.1.0", "0.1.0"));
}

#[test]
fn older_version_no_update() {
    assert!(!needs_update("0.2.0", "0.1.0"));
}

#[test]
fn prerelease_to_release_needs_update() {
    assert!(needs_update("0.1.0-alpha.1", "0.1.0"));
}

#[test]
fn invalid_version_no_update() {
    assert!(!needs_update("not-semver", "0.1.0"));
}

#[test]
fn newer_release_selects_latest() {
    assert_eq!(
        release_selector("0.1.0", "0.2.0"),
        RefSelector::LatestRelease
    );
}

#[test]
fn forced_reinstall_keeps_installed_prerelease() {
    assert_eq!(
        release_selector("1.0.0-rc.1", "0.9.0"),
        RefSelector::Release("1.0.0-rc.1".into())
    );
    assert_eq!(
        release_selector("0.9.0", "0.9.0"),
        RefSelector::Release("0.9.0".into())
    );
}
