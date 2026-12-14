//! Tests for specifier parsing and release asset matching.

use malbox_installer::github::{Release, ReleaseAsset};
use malbox_plugin_registry::resolve::{
    RefSelector, SpecifierSource, find_matching_asset, parse_specifier,
};
use malbox_plugin_registry::target::Target;

#[test]
fn parse_registry_name() {
    let spec = parse_specifier("yara-scanner").unwrap();
    assert_eq!(spec.name, "yara-scanner");
    assert!(matches!(spec.selector, RefSelector::LatestRelease));
    assert!(matches!(spec.source, SpecifierSource::Registry));
}

#[test]
fn parse_registry_name_with_version() {
    let spec = parse_specifier("yara-scanner@0.1.0").unwrap();
    assert_eq!(spec.name, "yara-scanner");
    assert!(matches!(&spec.selector, RefSelector::Release(v) if v == "0.1.0"));
    assert!(matches!(spec.source, SpecifierSource::Registry));
}

#[test]
fn parse_direct_owner_repo() {
    let spec = parse_specifier("someuser/my-plugin").unwrap();
    assert_eq!(spec.name, "my-plugin");
    assert!(matches!(spec.selector, RefSelector::LatestRelease));
    assert_eq!(spec.registry, None);
    match &spec.source {
        SpecifierSource::Direct {
            owner,
            repo,
            subdir,
        } => {
            assert_eq!(owner, "someuser");
            assert_eq!(repo, "my-plugin");
            assert_eq!(*subdir, None);
        }
        _ => panic!("expected Direct source"),
    }
}

#[test]
fn parse_direct_with_version() {
    let spec = parse_specifier("someuser/my-plugin@2.0.0").unwrap();
    assert_eq!(spec.name, "my-plugin");
    assert!(matches!(&spec.selector, RefSelector::Release(v) if v == "2.0.0"));
    match &spec.source {
        SpecifierSource::Direct { owner, repo, .. } => {
            assert_eq!(owner, "someuser");
            assert_eq!(repo, "my-plugin");
        }
        _ => panic!("expected Direct source"),
    }
}

#[test]
fn parse_empty_is_error() {
    assert!(parse_specifier("").is_err());
}

#[test]
fn unsafe_names_are_rejected() {
    for bad in ["owner/repo/extra", "owner/..", "na me", "owner/re po@1.0.0"] {
        assert!(
            matches!(
                parse_specifier(bad),
                Err(RegistryError::InvalidSpecifier(_))
            ),
            "{bad} accepted"
        );
    }
}

fn sample_release() -> Release {
    let asset = |name: &str, size: u64| ReleaseAsset {
        name: name.to_string(),
        browser_download_url: format!("https://example.com/{name}"),
        size,
    };
    Release {
        tag_name: "v0.1.0".to_string(),
        name: Some("v0.1.0".to_string()),
        body: None,
        assets: vec![
            asset("yara-scanner-0.1.0-linux-x64.tar.gz", 5_000_000),
            asset("yara-scanner-0.1.0-linux-x64.tar.gz.sha256", 64),
            asset("yara-scanner-0.1.0-windows-x64.tar.gz", 4_800_000),
        ],
    }
}

#[test]
fn find_asset_matching_target() {
    let release = sample_release();
    let asset = find_matching_asset(&release, "yara-scanner", Target::LinuxX64).unwrap();
    assert_eq!(asset.name, "yara-scanner-0.1.0-linux-x64.tar.gz");
    let asset = find_matching_asset(&release, "yara-scanner", Target::WindowsX64).unwrap();
    assert_eq!(asset.name, "yara-scanner-0.1.0-windows-x64.tar.gz");
}

#[test]
fn find_asset_missing_target_or_other_plugin() {
    let release = sample_release();
    assert!(find_matching_asset(&release, "yara-scanner", Target::Any).is_none());
    assert!(find_matching_asset(&release, "yara", Target::LinuxX64).is_none());
}

use malbox_plugin_registry::resolve::RequestedStrategy;

#[test]
fn requested_strategy_default_is_prebuilt_with_fallback() {
    let strategy = RequestedStrategy::default();
    assert!(matches!(strategy, RequestedStrategy::PrebuiltWithFallback));
}

use malbox_plugin_registry::error::RegistryError;
use malbox_plugin_registry::resolve::resolve_selector;

#[test]
fn selector_flag_none_keeps_parsed() {
    let out = resolve_selector(RefSelector::LatestRelease, None, None, None).unwrap();
    assert!(matches!(out, RefSelector::LatestRelease));

    let out = resolve_selector(RefSelector::Release("1.2.3".into()), None, None, None).unwrap();
    assert!(matches!(out, RefSelector::Release(v) if v == "1.2.3"));
}

#[test]
fn selector_release_flag() {
    let out =
        resolve_selector(RefSelector::LatestRelease, Some("1.2.3".into()), None, None).unwrap();
    assert!(matches!(out, RefSelector::Release(v) if v == "1.2.3"));
}

#[test]
fn selector_branch_flag() {
    let out =
        resolve_selector(RefSelector::LatestRelease, None, Some("main".into()), None).unwrap();
    assert!(matches!(out, RefSelector::Branch(b) if b == "main"));
}

#[test]
fn selector_rev_flag() {
    let out = resolve_selector(
        RefSelector::LatestRelease,
        None,
        None,
        Some("a1b2c3d".into()),
    )
    .unwrap();
    assert!(matches!(out, RefSelector::Commit(c) if c == "a1b2c3d"));
}

#[test]
fn selector_at_version_plus_flag_conflicts() {
    // `foo@1.2.3 --branch main` is contradictory.
    let out = resolve_selector(
        RefSelector::Release("1.2.3".into()),
        None,
        Some("main".into()),
        None,
    );
    assert!(matches!(out, Err(RegistryError::ConflictingSelectors(_))));
}

#[test]
fn selector_multiple_flags_conflict() {
    // More than one flag set is contradictory regardless of the parsed selector,
    // and must return a conflict error rather than panicking.
    let out = resolve_selector(
        RefSelector::LatestRelease,
        Some("1.2.3".into()),
        Some("main".into()),
        None,
    );
    assert!(matches!(out, Err(RegistryError::ConflictingSelectors(_))));
}
