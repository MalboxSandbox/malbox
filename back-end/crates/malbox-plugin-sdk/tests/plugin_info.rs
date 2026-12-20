//! The SDK's plugin info record survives linking and is readable from disk.

use malbox_plugin_core::api::{ApiVersion, PLUGIN_API, info_record};
use malbox_plugin_core::manifest::ManifestError;
use malbox_plugin_core::manifest::binary::{parse_plugin_manifest, read_info_record};

#[test]
fn linked_binary_carries_readable_record() {
    assert_eq!(malbox_plugin_sdk::plugin_info::embedded_api(), PLUGIN_API);

    let exe = std::env::current_exe().expect("test executable path");
    assert_eq!(
        read_info_record(&exe).expect("record section is readable"),
        Some(PLUGIN_API)
    );
}

/// A compiled plugin built for a newer plugin API whose manifest uses a key
/// this build does not know is reported as an API problem, not a parse error.
#[test]
fn newer_api_binary_explains_unknown_manifest_keys() {
    let newer = ApiVersion::new(PLUGIN_API.major + 1, 0);
    let record = info_record::encode(PLUGIN_API);
    let mut binary =
        std::fs::read(std::env::current_exe().expect("test executable path")).expect("read exe");
    let patched = binary
        .windows(record.len())
        .position(|w| w == record)
        .expect("record bytes present in the test executable");
    binary[patched..patched + record.len()].copy_from_slice(&info_record::encode(newer));

    let dir = tempfile::tempdir().expect("temp dir");
    let plugin_dir = dir.path().join("future-plugin");
    std::fs::create_dir(&plugin_dir).expect("plugin dir");
    std::fs::write(plugin_dir.join("future-plugin"), &binary).expect("write binary");
    std::fs::write(
        plugin_dir.join("plugin.toml"),
        "[plugin]\nname = \"future-plugin\"\nversion = \"1.0.0\"\ntype = \"host\"\nkey_from_the_future = true\n\n[runtime]\nstate = \"ephemeral\"\nexecution = \"parallel\"\n",
    )
    .expect("write manifest");

    match parse_plugin_manifest(&plugin_dir) {
        Err(ManifestError::UnsupportedApi(incompatible)) => {
            assert_eq!(incompatible.plugin, newer);
        }
        other => panic!("expected UnsupportedApi, got {other:?}"),
    }
}
