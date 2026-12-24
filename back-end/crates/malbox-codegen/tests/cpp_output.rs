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

/// Generate the C++ header of the guest fixture with `api_line` in `[plugin]`.
fn generate_guest(api_line: &str) -> (tempfile::TempDir, std::process::Output) {
    let toml = format!(
        "[plugin]\nname = \"test\"\nversion = \"1.2.3\"\ntype = \"guest\"\n{api_line}\n\n\
         [runtime]\nstate = \"ephemeral\"\nexecution = \"exclusive\"\n"
    );
    let tmp = tempfile::tempdir().expect("creating a temporary directory");
    let manifest_path = tmp.path().join("plugin.toml");
    std::fs::write(&manifest_path, toml).expect("writing the manifest");
    let out = codegen(&[
        "--manifest".as_ref(),
        manifest_path.as_ref(),
        "--lang".as_ref(),
        "cpp".as_ref(),
        "--output".as_ref(),
        tmp.path().join("out.hpp").as_ref(),
    ]);
    (tmp, out)
}

#[test]
fn accepts_absent_or_current_declared_api() {
    let current = format!(r#"api = "{}""#, malbox_plugin_core::api::PLUGIN_API);
    for api_line in ["", current.as_str()] {
        let (tmp, out) = generate_guest(api_line);
        assert!(
            out.status.success(),
            "{api_line:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let header = std::fs::read_to_string(tmp.path().join("out.hpp")).unwrap();
        assert!(header.contains("plugin_meta{"), "{api_line:?}: {header}");
        assert!(header.contains("runtime_config{"), "{api_line:?}: {header}");
    }
}

#[test]
fn rejects_older_supported_declared_api() {
    // The host still runs 3.0 plugins, but a build targets exactly one API.
    let (tmp, out) = generate_guest(r#"api = "3.0""#);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let manifest_path = tmp.path().join("plugin.toml");
    assert!(
        stderr.contains(manifest_path.to_str().unwrap()),
        "got: {stderr}"
    );
    assert!(stderr.contains(r#"declares api = "3.0""#), "got: {stderr}");
    assert!(!tmp.path().join("out.hpp").exists());
}

/// Run `malbox-codegen` with `args`.
fn codegen(args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_malbox-codegen"))
        .args(args)
        .output()
        .expect("running malbox-codegen")
}

#[test]
fn catalogue_modes_need_no_manifest() {
    for (lang, marker) in [
        ("cpp-catalogue", "enum class EventTag : int32_t"),
        ("python-catalogue", "EventKind: TypeAlias = Literal["),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let output = tmp.path().join("nested").join("out");
        let out = codegen(&[
            "--lang".as_ref(),
            lang.as_ref(),
            "--output".as_ref(),
            output.as_ref(),
        ]);
        assert!(
            out.status.success(),
            "{lang}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = std::fs::read_to_string(&output).unwrap();
        assert!(
            text.contains("AUTO-GENERATED by malbox-codegen"),
            "{lang}: {text}"
        );
        assert!(text.contains(marker), "{lang}: {text}");
    }
}

#[test]
fn wrong_manifest_use_leaves_output_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = tmp.path().join("plugin.toml");
    std::fs::write(
        &manifest,
        "[plugin]\nname = \"t\"\nversion = \"1.0.0\"\ntype = \"guest\"\n\n\
         [runtime]\nstate = \"ephemeral\"\nexecution = \"exclusive\"\n",
    )
    .unwrap();
    let output = tmp.path().join("out");
    std::fs::write(&output, "previous").unwrap();

    for lang in ["cpp-catalogue", "python-catalogue"] {
        let out = codegen(&[
            "--manifest".as_ref(),
            manifest.as_ref(),
            "--lang".as_ref(),
            lang.as_ref(),
            "--output".as_ref(),
            output.as_ref(),
        ]);
        assert!(!out.status.success(), "{lang} accepted --manifest");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("only accepted with --lang cpp"), "{stderr}");
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "previous");
    }

    let out = codegen(&[
        "--lang".as_ref(),
        "cpp".as_ref(),
        "--output".as_ref(),
        output.as_ref(),
    ]);
    assert!(!out.status.success(), "cpp ran without --manifest");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--manifest"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&output).unwrap(), "previous");
}
