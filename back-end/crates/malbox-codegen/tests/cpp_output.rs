//! Integration tests checking the C++ header emitted by the `malbox-codegen` binary.

use std::io::Write;
use std::process::Command;

#[test]
fn emits_cpp_header_with_expected_constexpr() {
    let toml = br#"
[plugin]
name = "test"
version = "1.2.3"
description = "A test plugin"
authors = ["Ada", "Grace"]
type = "guest"

[runtime]
state = "ephemeral"
execution = "exclusive"
log_filter = "debug"

[[runtime.auto_collect.artifacts.rules]]
include = ["drops/**"]
exclude = ["drops/*.tmp"]
relation = "dropped"
"#;
    let tmp = tempfile::tempdir().unwrap();
    let manifest_path = tmp.path().join("plugin.toml");
    let mut f = std::fs::File::create(&manifest_path).unwrap();
    f.write_all(toml).unwrap();

    let output_path = tmp.path().join("out.hpp");

    let status = Command::new(env!("CARGO_BIN_EXE_malbox-codegen"))
        .args([
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--lang",
            "cpp",
            "--output",
            output_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let header = std::fs::read_to_string(&output_path).unwrap();
    for expected in [
        "inline const ::malbox::PluginMeta plugin_meta{",
        r#".name        = "test""#,
        r#".version     = "1.2.3""#,
        r#".description = "A test plugin""#,
        r#".authors     = "Ada, Grace""#,
        ".state       = ::malbox::PluginState::Ephemeral",
        ".execution   = ::malbox::ExecutionContext::Exclusive",
    ] {
        assert!(
            header.contains(expected),
            "missing {expected}; got: {header}"
        );
    }
    assert!(
        header.contains(r#".log_filter             = "debug""#),
        "got: {header}"
    );
    assert!(
        header.contains(
            r#".rules         = {{.include = {"drops/**"}, .exclude = {"drops/*.tmp"}, .relation = ::malbox::ArtifactRelation::Dropped, .analyze = 1}}"#
        ),
        "got: {header}"
    );
}

#[test]
fn fails_on_invalid_runtime_section() {
    let toml = br#"
[plugin]
name = "test3"
version = "0.1.0"
type = "guest"

[runtime]
state = "ephemeral"
execution = "exclusive"
analysis_timeout = 0
"#;
    let tmp = tempfile::tempdir().unwrap();
    let manifest_path = tmp.path().join("plugin.toml");
    let mut f = std::fs::File::create(&manifest_path).unwrap();
    f.write_all(toml).unwrap();

    let output_path = tmp.path().join("out.hpp");

    let output = Command::new(env!("CARGO_BIN_EXE_malbox-codegen"))
        .args([
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--lang",
            "cpp",
            "--output",
            output_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "expected failure on invalid timeout"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("analysis_timeout"), "stderr: {stderr}");
    assert!(
        !output_path.exists(),
        "output file must not be created on error"
    );
}

#[test]
fn rejects_mismatched_declared_api() {
    let toml = br#"
[plugin]
name = "test"
version = "1.2.3"
type = "guest"
api = "999.0"

[runtime]
state = "ephemeral"
execution = "exclusive"
"#;
    let tmp = tempfile::tempdir().unwrap();
    let manifest_path = tmp.path().join("plugin.toml");
    std::fs::write(&manifest_path, toml).unwrap();
    let output_path = tmp.path().join("out.hpp");

    let out = Command::new(env!("CARGO_BIN_EXE_malbox-codegen"))
        .args([
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--lang",
            "cpp",
            "--output",
            output_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(manifest_path.to_str().unwrap()),
        "got: {stderr}"
    );
    assert!(
        stderr.contains(r#"declares api = "999.0""#),
        "got: {stderr}"
    );
    assert!(!output_path.exists());
}
