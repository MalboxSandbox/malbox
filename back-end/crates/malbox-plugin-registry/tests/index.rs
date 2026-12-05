//! Tests for registry index lookup, search and metadata parsing.

use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::index::{PluginMetadata, RegistryIndex};

fn sample_index() -> RegistryIndex {
    serde_json::from_str(SAMPLE_INDEX_JSON).expect("sample index JSON is valid")
}

const SAMPLE_INDEX_JSON: &str = r#"{
    "schema_version": 1,
    "generated_at": "2026-06-07T12:00:00Z",
    "plugins": [
        {
            "name": "yara-scanner",
            "description": "Scans samples using signature-based YARA rules",
            "type": "guest",
            "categories": ["analysis", "signatures"],
            "repository": "malbox-plugins/yara-scanner"
        },
        {
            "name": "file-info",
            "description": "Extracts basic file metadata and hashes",
            "type": "host",
            "categories": ["analysis"],
            "repository": "malbox-plugins/file-info"
        },
        {
            "name": "yara-updater",
            "description": "Auto-updates YARA rule sets from threat feeds",
            "type": "host",
            "categories": ["maintenance", "signatures"],
            "repository": "malbox-plugins/yara-updater"
        }
    ]
}"#;

const SAMPLE_PLUGIN_JSON: &str = r#"{
    "schema_version": 2,
    "name": "yara-scanner",
    "description": "Scans samples inside the guest VM using signature-based YARA rules",
    "repository": "malbox-plugins/yara-scanner",
    "authors": ["Malbox Team"],
    "license": "MIT",
    "type": "guest",
    "categories": ["analysis", "signatures"],
    "keywords": ["yara", "signatures", "detection", "rules"],
    "homepage": "https://github.com/malbox-plugins/yara-scanner",
    "requires": [
        { "name": "file-info", "version": ">=0.1.0" }
    ],
    "releases": [{ "version": "1.2.0", "api": "1.0" }]
}"#;

#[test]
fn parse_index() {
    let index = sample_index();
    assert_eq!(index.schema_version, 1);
    assert_eq!(index.plugins.len(), 3);
    assert_eq!(index.plugins[0].name, "yara-scanner");
    assert_eq!(index.plugins[0].repository, "malbox-plugins/yara-scanner");
}

#[test]
fn search_by_name() {
    let index = sample_index();
    let results = index.search("yara");
    assert_eq!(results.len(), 2);
    assert!(results.iter().any(|e| e.name == "yara-scanner"));
    assert!(results.iter().any(|e| e.name == "yara-updater"));
}

#[test]
fn search_by_category() {
    let index = sample_index();
    let results = index.search("signatures");
    assert_eq!(results.len(), 2);
}

#[test]
fn search_no_match() {
    let index = sample_index();
    let results = index.search("nonexistent");
    assert!(results.is_empty());
}

#[test]
fn search_case_insensitive() {
    let index = sample_index();
    let results = index.search("YARA");
    assert_eq!(results.len(), 2);
}

#[test]
fn find_by_name_exact() {
    let index = sample_index();
    let entry = index.find("yara-scanner");
    assert!(entry.is_some());
    assert_eq!(entry.unwrap().repository, "malbox-plugins/yara-scanner");
}

#[test]
fn find_by_name_missing() {
    let index = sample_index();
    assert!(index.find("nonexistent").is_none());
}

#[test]
fn parse_plugin_metadata() {
    let meta = PluginMetadata::from_json(SAMPLE_PLUGIN_JSON.as_bytes(), "yara-scanner").unwrap();
    assert_eq!(meta.name, "yara-scanner");
    assert_eq!(meta.authors, vec!["Malbox Team"]);
    assert_eq!(meta.license, Some("MIT".to_string()));
    assert_eq!(meta.requires.len(), 1);
    assert_eq!(meta.requires[0].name, "file-info");
    assert!(
        meta.requires[0]
            .version
            .matches(&semver::Version::new(0, 1, 0))
    );
    assert_eq!(meta.releases.len(), 1);
}

#[test]
fn parse_plugin_metadata_minimal() {
    let json = r#"{
        "schema_version": 2,
        "name": "simple-plugin",
        "description": "A simple plugin",
        "repository": "user/simple-plugin",
        "type": "host",
        "categories": [],
        "releases": []
    }"#;
    let meta = PluginMetadata::from_json(json.as_bytes(), "simple-plugin").unwrap();
    assert_eq!(meta.name, "simple-plugin");
    assert_eq!(meta.authors, Vec::<String>::new());
    assert!(meta.license.is_none());
    assert!(meta.requires.is_empty());
}

#[test]
fn other_schemas_are_rejected() {
    let index = r#"{ "schema_version": 2, "generated_at": "", "plugins": [] }"#;
    let err = RegistryIndex::from_json(index.as_bytes()).unwrap_err();
    assert!(
        matches!(
            err,
            RegistryError::UnsupportedSchema {
                found: 2,
                supported: 1,
                ..
            }
        ),
        "{err}"
    );

    // Older and newer layouts alike are reported as a schema problem, not a
    // parse error.
    for found in [1, 3] {
        let meta = format!(r#"{{ "schema_version": {found}, "name": 42 }}"#);
        let err = PluginMetadata::from_json(meta.as_bytes(), "p").unwrap_err();
        assert!(
            matches!(
                err,
                RegistryError::UnsupportedSchema { found: f, supported: 2, .. } if f == found
            ),
            "{err}"
        );
        assert!(err.to_string().contains("plugin metadata for 'p'"), "{err}");
    }
}

#[test]
fn v2_metadata_lists_releases() {
    let json = r#"{
        "schema_version": 2,
        "name": "p",
        "description": "",
        "repository": "o/p",
        "type": "host",
        "releases": [{ "version": "1.2.0", "api": "1.0" }]
    }"#;
    let meta = PluginMetadata::from_json(json.as_bytes(), "p").unwrap();
    assert_eq!(meta.releases.len(), 1);
    assert_eq!(meta.releases[0].version, semver::Version::new(1, 2, 0));
    assert_eq!(meta.releases[0].api.to_string(), "1.0");
}
