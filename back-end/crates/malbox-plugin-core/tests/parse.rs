//! Tests for `plugin.toml` parsing, validation and runtime resolution.

use malbox_plugin_core::manifest::{
    AttachPolicy, AutoCollectConfig, ConnectorConfig, DetonationConfig, DetonatorCapability,
    ManifestError, ParameterKind, ParameterScope, PluginManifest, PluginStateConfig,
    PluginTypeConfig, ResolvedRuntimeConfig, RoutingConfig, RuntimeConfig, Stage, StashConfig,
    parse_manifest, validate_manifest,
};
use std::io::Write;
use std::path::{Path, PathBuf};

fn valid_manifest_toml() -> &'static str {
    r#"
[plugin]
name = "pe-parser"
version = "1.0.0"
type = "host"

[runtime]
state = "persistent"
execution = "parallel"
"#
}

#[test]
fn validate_accepts_valid_manifest() {
    let m: PluginManifest = toml::from_str(valid_manifest_toml()).unwrap();
    assert!(validate_manifest(&m).is_ok());
}

#[test]
fn validate_rejects_empty_name() {
    let toml_str = valid_manifest_toml().replace("pe-parser", "");
    let m: PluginManifest = toml::from_str(&toml_str).unwrap();
    let err = validate_manifest(&m).unwrap_err();
    assert!(
        matches!(err, ManifestError::Invalid(ref msg) if msg.contains("empty")),
        "got {err:?}"
    );
}

#[test]
fn validate_rejects_bad_version() {
    let toml_str = valid_manifest_toml().replace("1.0.0", "not-a-version");
    let m: PluginManifest = toml::from_str(&toml_str).unwrap();
    let err = validate_manifest(&m).unwrap_err();
    assert!(
        matches!(err, ManifestError::Invalid(ref msg) if msg.contains("version")),
        "got {err:?}"
    );
}

#[test]
fn validate_rejects_scoped_without_scope_section() {
    let toml_str = valid_manifest_toml().replace("persistent", "scoped");
    let m: PluginManifest = toml::from_str(&toml_str).unwrap();
    let err = validate_manifest(&m).unwrap_err();
    assert!(
        matches!(err, ManifestError::Invalid(ref msg) if msg.contains("scope")),
        "got {err:?}"
    );
}

#[test]
fn parse_manifest_with_results() {
    let toml_str = r#"
[plugin]
name = "pe-parser"
version = "1.0.0"
type = "host"

[runtime]
state = "persistent"
execution = "parallel"

[results.pe_info]
description = "Parsed PE header information"

[results.report]
description = "PE Analysis Report"
user_visible = true
display_name = "PE Analysis"
render = "json"
"#;
    let manifest: PluginManifest = toml::from_str(toml_str).unwrap();
    assert_eq!(manifest.results.len(), 2);
    assert!(manifest.results.contains_key("pe_info"));
    let report = &manifest.results["report"];
    assert_eq!(report.user_visible, Some(true));
    assert_eq!(report.display_name.as_deref(), Some("PE Analysis"));
}

#[test]
fn parse_manifest_file_not_found() {
    let result = parse_manifest(std::path::Path::new("/nonexistent/plugin.toml"));
    assert!(result.is_err());
}

fn write_toml(contents: &str) -> tempfile::NamedTempFile {
    let mut f = tempfile::NamedTempFile::new().expect("create temp file");
    f.write_all(contents.as_bytes())
        .expect("write temp manifest");
    f
}

fn manifest_with_plugin_lines(lines: &str) -> String {
    format!(
        r#"
[plugin]
name = "pe-parser"
version = "1.0.0"
type = "host"
{lines}

[runtime]
state = "persistent"
execution = "parallel"
"#
    )
}

#[test]
fn parse_accepts_supported_api() {
    let api = malbox_plugin_core::api::PLUGIN_API;
    let f = write_toml(&manifest_with_plugin_lines(&format!(r#"api = "{api}""#)));
    let m = parse_manifest(f.path()).unwrap();
    assert_eq!(m.plugin.api, Some(malbox_plugin_core::api::PLUGIN_API));
}

#[test]
fn parse_rejects_unknown_keys() {
    for toml_str in [
        manifest_with_plugin_lines("homepage = \"https://example.com\""),
        format!("{}\n[extras]\nkey = 1\n", manifest_with_plugin_lines("")),
        format!(
            "{}\n[results.x]\ndescription = \"x\"\nrenderer = \"json\"\n",
            manifest_with_plugin_lines("")
        ),
    ] {
        let f = write_toml(&toml_str);
        let err = parse_manifest(f.path()).unwrap_err();
        assert!(
            matches!(&err, ManifestError::Parse(e) if e.to_string().contains("unknown field")),
            "got {err:?}"
        );
    }
}

#[test]
fn parse_reports_unsupported_api_before_unknown_keys() {
    let f = write_toml(&manifest_with_plugin_lines(
        "api = \"4.0\"\nfuture_key = true",
    ));
    let err = parse_manifest(f.path()).unwrap_err();
    match err {
        ManifestError::UnsupportedApi(incompatible) => {
            assert_eq!(
                incompatible.plugin,
                malbox_plugin_core::api::ApiVersion::new(4, 0)
            );
            assert!(incompatible.to_string().contains("upgrade malbox"));
        }
        other => panic!("expected UnsupportedApi, got {other:?}"),
    }
}

#[test]
fn parse_rejects_malformed_api_with_format_hint() {
    let f = write_toml(&manifest_with_plugin_lines(r#"api = "one""#));
    let err = parse_manifest(f.path()).unwrap_err();
    assert!(
        matches!(&err, ManifestError::Parse(e) if e.to_string().contains("expected MAJOR.MINOR")),
        "got {err:?}"
    );
}

#[test]
fn shipped_manifests_parse() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let paths: Vec<PathBuf> = std::fs::read_dir(root.join("examples/plugins"))
        .unwrap()
        .map(|e| e.unwrap().path().join("plugin.toml"))
        .filter(|p| p.is_file())
        .collect();
    assert!(paths.len() > 1);
    for path in paths {
        if let Err(e) = parse_manifest(&path) {
            panic!("{}: {e}", path.display());
        }
    }
}

#[test]
fn parses_manifest_with_runtime_section() {
    let f = write_toml(
        r#"
[plugin]
name = "example"
version = "0.1.0"
type = "guest"

[runtime]
state = "ephemeral"
execution = "exclusive"
"#,
    );
    let m = parse_manifest(f.path()).expect("parse");
    assert_eq!(m.plugin.name, "example");
    assert_eq!(m.plugin.plugin_type, PluginTypeConfig::Guest);
    assert_eq!(m.runtime.state, PluginStateConfig::Ephemeral);
}

fn make_runtime(state: &str, execution: &str) -> RuntimeConfig {
    toml::from_str(&format!(
        r#"
state = "{state}"
execution = "{execution}"
"#
    ))
    .expect("valid runtime toml")
}

#[test]
fn resolve_fills_defaults_when_all_none() {
    let raw = make_runtime("ephemeral", "exclusive");
    let r = ResolvedRuntimeConfig::from_raw(&raw);
    assert_eq!(r.stash_threshold_bytes, 1_048_576);
    assert_eq!(r.stash_ttl_secs, 120);
    assert_eq!(r.log_filter, "info");
}

#[test]
fn resolve_respects_explicit_fields() {
    let raw = RuntimeConfig {
        state: PluginStateConfig::Ephemeral,
        execution: malbox_plugin_core::manifest::ExecutionContextConfig::Exclusive,
        stash: StashConfig {
            threshold_bytes: Some(2_000_000),
            ttl_secs: Some(300),
        },
        log_filter: Some("debug".into()),
        auto_collect: AutoCollectConfig::default(),
        python: None,
        analysis_timeout: None,
    };
    let r = ResolvedRuntimeConfig::from_raw(&raw);
    assert_eq!(r.stash_threshold_bytes, 2_000_000);
    assert_eq!(r.stash_ttl_secs, 300);
    assert_eq!(r.log_filter, "debug");
}

#[test]
fn validate_rejects_bad_log_filter() {
    let mut raw = make_runtime("ephemeral", "exclusive");
    raw.log_filter = Some("!!!not a filter!!!".into());
    let r = ResolvedRuntimeConfig::from_raw(&raw);
    assert!(r.validate().is_err());
}

#[test]
fn validate_accepts_good_config() {
    let mut raw = make_runtime("ephemeral", "exclusive");
    raw.log_filter = Some("info,hyper=warn".into());
    let r = ResolvedRuntimeConfig::from_raw(&raw);
    assert!(r.validate().is_ok());
}

#[test]
fn resolve_auto_collect_defaults() {
    let raw = make_runtime("ephemeral", "exclusive");
    let r = ResolvedRuntimeConfig::from_raw(&raw);
    assert!(r.auto_collect_artifacts.enabled);
    assert_eq!(r.auto_collect_artifacts.include, vec!["**/*"]);
    assert_eq!(r.auto_collect_artifacts.exclude, Vec::<String>::new());
    assert_eq!(r.auto_collect_artifacts.max_file_size, 50 * 1024 * 1024);
    assert!(r.auto_collect_external_logs.enabled);
}

#[test]
fn parse_auto_collect_from_toml() {
    let toml_str = r#"
state = "ephemeral"
execution = "exclusive"

[auto_collect.artifacts]
enabled = false
include = ["*.bin", "*.exe"]
exclude = ["*.tmp"]
max_file_size = 10485760

[auto_collect.external_logs]
enabled = true
exclude = ["*.lock"]
"#;
    let raw: RuntimeConfig = toml::from_str(toml_str).unwrap();
    let r = ResolvedRuntimeConfig::from_raw(&raw);
    assert!(!r.auto_collect_artifacts.enabled);
    assert_eq!(r.auto_collect_artifacts.include, vec!["*.bin", "*.exe"]);
    assert_eq!(r.auto_collect_artifacts.exclude, vec!["*.tmp"]);
    assert_eq!(r.auto_collect_artifacts.max_file_size, 10_485_760);
    assert!(r.auto_collect_external_logs.enabled);
    assert_eq!(r.auto_collect_external_logs.include, vec!["**/*"]);
    assert_eq!(r.auto_collect_external_logs.exclude, vec!["*.lock"]);
}

const HOST_HEAD: &str = r#"
[plugin]
name = "p"
version = "1.0.0"
type = "host"

[runtime]
state = "ephemeral"
execution = "parallel"
"#;

fn parse_str(extra: &str, head: &str) -> Result<PluginManifest, ManifestError> {
    let m: PluginManifest = toml::from_str(&format!("{head}{extra}"))?;
    validate_manifest(&m)?;
    Ok(m)
}

fn assert_invalid(r: Result<PluginManifest, ManifestError>, needle: &str) {
    match r {
        Err(ManifestError::Invalid(msg)) => assert!(msg.contains(needle), "{msg}"),
        other => panic!("expected Invalid({needle}), got {other:?}"),
    }
}

#[test]
fn parses_routing_and_parameters() {
    let m = parse_str(
        r#"
[routing]
stage = "extract"
category = "unpack"
accepts = "archive/.*"
rejects = "archive/iso"
sources_exclude = ["other"]
timeout = 60
cacheable = false
recursion_prevention = ["dynamic"]
uses_indicators = true
monitored_keys = ["passwords"]

[parameters.passwords]
type = "list"
default = ["a"]
description = "pw"

[parameters.deep]
type = "bool"
default = false
"#,
        HOST_HEAD,
    )
    .unwrap();
    let r = m.routing();
    assert_eq!(r.stage, Stage::Extract);
    assert_eq!(r.category(), "unpack");
    assert_eq!(r.accepts, "archive/.*");
    assert_eq!(r.rejects, "archive/iso");
    assert_eq!(r.sources_exclude, vec!["other"]);
    assert_eq!(r.timeout, Some(60));
    assert!(!r.cacheable);
    assert_eq!(r.recursion_prevention, vec!["dynamic"]);
    assert!(r.uses_indicators);
    assert_eq!(r.monitored_keys, vec!["passwords"]);
    assert_eq!(m.parameters.len(), 2);
    assert_eq!(m.parameters["passwords"].kind, ParameterKind::List);
    assert_eq!(m.parameters["passwords"].description.as_deref(), Some("pw"));
    assert_eq!(m.parameters["deep"].kind, ParameterKind::Bool);
    assert_eq!(m.parameters["deep"].default, toml::Value::Boolean(false));
}

#[test]
fn rejects_dynamic_stage() {
    assert_invalid(
        parse_str("[routing]\nstage = \"dynamic\"\n", HOST_HEAD),
        "reserved for detonation",
    );
}

#[test]
fn accepts_final_stage_on_native_host() {
    let m = parse_str("[routing]\nstage = \"final\"\ntimeout = 60\n", HOST_HEAD).unwrap();
    assert_eq!(m.routing().stage, Stage::Final);
    assert_eq!(m.routing().timeout, Some(60));
}

#[test]
fn rejects_bad_final_stage() {
    assert_invalid(
        parse_str(
            "[routing]\nstage = \"final\"\naccepts = \"pe/.*\"\n",
            HOST_HEAD,
        ),
        "may only set stage and timeout",
    );
    let routing = "[routing]\nstage = \"static\"\n";
    assert!(WASM_MANIFEST.contains(routing));
    assert_invalid(
        parse_str(
            "",
            &WASM_MANIFEST.replace(routing, "[routing]\nstage = \"final\"\n"),
        ),
        "only valid for native host plugins",
    );
}

#[test]
fn rejects_routing_on_guest() {
    let head = HOST_HEAD.replace("type = \"host\"", "type = \"guest\"");
    assert_invalid(
        parse_str("[routing]\naccepts = \"archive/zip\"\n", &head),
        "only valid for host plugins",
    );
    assert_invalid(
        parse_str("[routing]\n", &head),
        "only valid for host plugins",
    );
}

#[test]
fn rejects_bad_accepts_regex() {
    assert_invalid(
        parse_str("[routing]\naccepts = \"(\"\n", HOST_HEAD),
        "routing.accepts",
    );
}

#[test]
fn rejects_parameter_type_mismatch() {
    assert_invalid(
        parse_str(
            "[parameters.n]\ntype = \"int\"\ndefault = \"x\"\n",
            HOST_HEAD,
        ),
        "parameter n: default does not match type",
    );
}

const SCOPED_PARAMETERS: &str = r#"
[parameters.implicit]
type = "bool"
default = true

[parameters.task]
type = "int"
default = -1
scope = "task"

[parameters.admin]
type = "list"
default = ["a"]
scope = "admin"
"#;

#[test]
fn parameter_scope_defaults_to_task_for_hosts_and_guests() {
    let guest = HOST_HEAD.replace("type = \"host\"", "type = \"guest\"");
    for head in [HOST_HEAD, guest.as_str()] {
        let m = parse_str(SCOPED_PARAMETERS, head).unwrap();
        assert_eq!(m.parameters["implicit"].scope, ParameterScope::Task);
        assert_eq!(m.parameters["task"].scope, ParameterScope::Task);
        assert_eq!(m.parameters["admin"].scope, ParameterScope::Admin);
    }
}

#[test]
fn parameter_scope_rejects_unknown_values_and_wrong_admin_defaults() {
    let err = parse_str(
        "[parameters.n]\ntype = \"int\"\ndefault = 1\nscope = \"operator\"\n",
        HOST_HEAD,
    )
    .unwrap_err();
    assert!(
        matches!(&err, ManifestError::Parse(e) if e.to_string().contains("unknown variant")),
        "got {err:?}"
    );
    assert_invalid(
        parse_str(
            "[parameters.n]\ntype = \"int\"\ndefault = \"x\"\nscope = \"admin\"\n",
            HOST_HEAD,
        ),
        "parameter n: default does not match type",
    );
}

#[test]
fn shipped_policy_parameters_are_admin_only() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
    for (plugin, editable) in [
        (
            "host-archive-extractor",
            &["continue_after_extract", "passwords"][..],
        ),
        ("host-python-unpacker", &["passwords"][..]),
        (
            "host-detonation-runner",
            &["evidence", "max_runtime_secs"][..],
        ),
        ("host-ssh-process-creator", &[][..]),
        ("wasm-slack-notify", &[][..]),
    ] {
        let m = parse_manifest(&root.join(plugin).join("plugin.toml")).unwrap();
        let task: Vec<&str> = m
            .parameters
            .iter()
            .filter(|(_, p)| p.scope == ParameterScope::Task)
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(task, editable, "{plugin}");
    }
}

#[test]
fn parses_auto_collect_rules() {
    let rt = runtime_with_rules("artifacts");
    let resolved = ResolvedRuntimeConfig::from_raw(&rt);
    resolved.validate().unwrap();
    let rules = &resolved.auto_collect_artifacts.rules;
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].include, vec!["drops/**"]);
    assert_eq!(
        rules[0].relation,
        malbox_plugin_core::artifact::ArtifactRelation::Dropped
    );
    assert!(rules[0].analyze);
}

#[test]
fn rejects_rules_on_external_logs() {
    let rt = runtime_with_rules("external_logs");
    let err = ResolvedRuntimeConfig::from_raw(&rt).validate().unwrap_err();
    assert!(
        err.to_string()
            .contains("rules are only supported for auto_collect.artifacts")
    );
}

fn runtime_with_rules(section: &str) -> RuntimeConfig {
    toml::from_str(&format!(
        r#"
state = "ephemeral"
execution = "exclusive"

[[auto_collect.{section}.rules]]
include = ["drops/**"]
relation = "dropped"
"#
    ))
    .expect("valid runtime toml")
}

fn python_manifest(plugin_type: &str, python: &str) -> String {
    format!(
        r#"
[plugin]
name = "py"
version = "1.0.0"
type = "{plugin_type}"
binary = "main.py"
api = "3.0"

[runtime]
state = "ephemeral"
execution = "parallel"

[runtime.python]
{python}
"#
    )
}

#[test]
fn runtime_python_parses_with_defaults() {
    let f = write_toml(&python_manifest(
        "host",
        r#"requirements = "requirements.txt""#,
    ));
    let m = parse_manifest(f.path()).unwrap();
    let python = m.runtime.python.as_ref().expect("[runtime.python]");
    assert_eq!(
        python.requirements.as_deref(),
        Some(Path::new("requirements.txt"))
    );
    assert_eq!(
        python.requires_python(),
        malbox_plugin_core::manifest::DEFAULT_REQUIRES_PYTHON
    );
    assert_eq!(
        m.python_interpreter(Path::new("/p/py")),
        Some(PathBuf::from("/p/py/.venv/bin/python"))
    );
}

#[test]
fn runtime_python_rejects_requirements_outside_plugin_dir() {
    for bad in ["/etc/req.txt", "../req.txt", "sub/../../req.txt"] {
        let f = write_toml(&python_manifest("host", &format!("requirements = {bad:?}")));
        let err = parse_manifest(f.path()).unwrap_err();
        assert!(
            err.to_string().contains("runtime.python.requirements"),
            "{bad}: {err}"
        );
    }
}

#[test]
fn runtime_python_rejected_for_guest_plugins() {
    let f = write_toml(&python_manifest("guest", ""));
    let err = parse_manifest(f.path()).unwrap_err();
    assert!(
        err.to_string().contains("only valid for host plugins"),
        "{err}"
    );
}

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn rejects_host_only_sections_on_guests() {
    let guest = HOST_HEAD.replace("type = \"host\"", "type = \"guest\"");
    assert_invalid(
        parse_str(
            &format!("[data.d]\nurl = \"https://x\"\nsha256 = \"{SHA}\"\n"),
            &guest,
        ),
        "[data] is only valid for host plugins",
    );
}

#[test]
fn rejects_bad_datasets() {
    let ds = |name: &str, url: &str, sha: &str| {
        parse_str(
            &format!("[data.\"{name}\"]\nurl = \"{url}\"\nsha256 = \"{sha}\"\n"),
            HOST_HEAD,
        )
    };
    assert_invalid(
        ds("a b", "https://x", SHA),
        "dataset 'a b': name must match [A-Za-z0-9_-]+",
    );
    assert_invalid(
        ds("d", "https://x", &SHA.to_uppercase()),
        "dataset 'd': sha256 must be 64 lowercase hex characters",
    );
    assert_invalid(
        ds("d", "https://x", &SHA[1..]),
        "dataset 'd': sha256 must be 64 lowercase hex characters",
    );
    assert_invalid(
        ds("d", "http://x", SHA),
        "dataset 'd': url must start with https://",
    );
    let m = parse_str(
        &format!("[data.d]\nurl = \"https://x/f.bin\"\nsha256 = \"{SHA}\"\narchive = \"none\"\n"),
        HOST_HEAD,
    )
    .unwrap();
    assert_eq!(
        m.data["d"].archive,
        malbox_plugin_core::data::DatasetArchive::None
    );
}

const WASM_MANIFEST: &str = r#"
[plugin]
name = "wasm-malwarebazaar"
version = "0.1.0"
type = "host"
api = "3.0"
component = "wasm_malwarebazaar.wasm"

[runtime]
state = "persistent"
execution = "sequential"

[routing]
stage = "static"
accepts = ".*"

[capabilities]
egress = ["mb-api.abuse.ch:443"]
secrets = ["auth_key"]
rate = ["30/min"]
"#;

#[test]
fn parses_wasm_manifest() {
    let m = parse_str("", WASM_MANIFEST).unwrap();
    assert!(m.is_wasm());
    assert_eq!(m.capabilities.egress, ["mb-api.abuse.ch:443"]);
    assert_eq!(m.capabilities.secrets, ["auth_key"]);
    assert_eq!(m.capabilities.rate, ["30/min"]);
    assert!(!m.capabilities.sample);
    assert_eq!(m.capabilities.memory_mb, None);
    assert_eq!(
        m.entry_point(Path::new("/p/any")),
        PathBuf::from("/p/any/wasm_malwarebazaar.wasm")
    );
    assert_eq!(
        m.installed_entry_point(Path::new("/p/any")),
        PathBuf::from("/p/any/wasm_malwarebazaar.wasm")
    );
}

#[test]
fn rejects_bad_wasm_manifests() {
    let with = |from: &str, to: &str| {
        assert!(WASM_MANIFEST.contains(from), "{from}");
        parse_str("", &WASM_MANIFEST.replace(from, to))
    };
    let routing = "[routing]\nstage = \"static\"\naccepts = \".*\"\n";
    assert!(WASM_MANIFEST.contains(routing));
    assert_invalid(
        parse_str(
            "",
            &WASM_MANIFEST
                .replace("type = \"host\"", "type = \"guest\"")
                .replace(routing, ""),
        ),
        "[plugin] component is only valid for host plugins",
    );
    assert_invalid(
        with("api = \"3.0\"", "api = \"3.0\"\nbinary = \"x\""),
        "[plugin] component and binary are mutually exclusive",
    );
    assert_invalid(
        with(
            "execution = \"sequential\"",
            "execution = \"sequential\"\n\n[runtime.python]",
        ),
        "[plugin] component cannot use [runtime.python]",
    );
    assert_invalid(
        with("\"wasm_malwarebazaar.wasm\"", "\"../x.wasm\""),
        "[plugin] component must be a relative path inside the plugin directory",
    );
    assert_invalid(
        with("component = \"wasm_malwarebazaar.wasm\"\n", ""),
        "[capabilities] is only valid for WASM plugins ([plugin] component)",
    );
    assert_invalid(
        with("\"mb-api.abuse.ch:443\"", "\"mb-api.abuse.ch\""),
        "invalid egress entry 'mb-api.abuse.ch': ",
    );
    assert_invalid(
        with("[\"auth_key\"]", "[\"auth-key\"]"),
        "secret 'auth-key': name must match [A-Za-z0-9_]+",
    );
    assert_invalid(
        with("[\"auth_key\"]", "[\"\"]"),
        "secret '': name must match [A-Za-z0-9_]+",
    );
    assert_invalid(
        with("[\"auth_key\"]", "[\"k\", \"k\"]"),
        "secret 'k' is listed twice",
    );
    assert_invalid(
        with("[\"30/min\"]", "[\"30/month\"]"),
        "invalid rate entry '30/month': ",
    );
    assert_invalid(
        with("[\"30/min\"]", "[\"30/min\", \"5/min\"]"),
        "rate entry '5/min' repeats the window of another entry",
    );
    assert_invalid(
        with("rate = [\"30/min\"]", "rate = [\"30/min\"]\nmemory_mb = 15"),
        "[capabilities] memory_mb must be at least 16",
    );
    assert_invalid(
        with("api = \"3.0\"\n", ""),
        "[plugin] component requires [plugin] api",
    );
    let data = format!(
        "[data.rules]\nurl = \"https://example.org/r.tar.gz\"\nsha256 = \"{}\"\n\n[capabilities]",
        "a".repeat(64)
    );
    assert_invalid(
        with("[capabilities]", &data),
        "[data] is not available to WASM plugins",
    );
    with(
        "rate = [\"30/min\"]",
        "rate = [\"30/min\", \"500/day\"]\nmemory_mb = 16",
    )
    .unwrap();
    assert!(
        toml::from_str::<PluginManifest>(&format!("{WASM_MANIFEST}bogus = 1\n")).is_err(),
        "unknown [capabilities] keys are rejected"
    );
}

/// `WASM_MANIFEST` with `from` replaced by `to` and a `[connector]` table appended.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a `from` missing from the fixture is a broken test, not a manifest error"
)]
fn connector_manifest(
    from: &str,
    to: &str,
    connector: &str,
) -> Result<PluginManifest, ManifestError> {
    assert!(WASM_MANIFEST.contains(from), "{from}");
    parse_str(
        &format!("\n[connector]\n{connector}\n"),
        &WASM_MANIFEST.replace(from, to),
    )
}

const STATIC_STAGE: &str = "stage = \"static\"";

#[test]
fn parses_one_connector_per_trigger() {
    assert_eq!(parse_str("", WASM_MANIFEST).unwrap().connector, None);

    let m = connector_manifest(STATIC_STAGE, STATIC_STAGE, "trigger = \"artifact\"").unwrap();
    assert_eq!(
        m.connector,
        Some(ConnectorConfig::Artifact { max_depth: None })
    );
    let m = connector_manifest(
        STATIC_STAGE,
        STATIC_STAGE,
        "trigger = \"artifact\"\nmax_depth = 0",
    )
    .unwrap();
    assert_eq!(
        m.connector,
        Some(ConnectorConfig::Artifact { max_depth: Some(0) })
    );

    let m = connector_manifest(
        STATIC_STAGE,
        "stage = \"review\"",
        "trigger = \"indicator\"\nkinds = [\"network.domain\", \"custom.ticket\"]",
    )
    .unwrap();
    assert_eq!(
        m.connector,
        Some(ConnectorConfig::Indicator {
            kinds: vec!["network.domain".into(), "custom.ticket".into()],
            ttl_secs: 86_400,
            ttl_missing_secs: 21_600,
        })
    );

    let m = connector_manifest(
        STATIC_STAGE,
        "stage = \"review\"",
        "trigger = \"indicator\"\nkinds = [\"network.domain\"]\nttl_secs = 60\nttl_missing_secs = 0",
    )
    .unwrap();
    assert_eq!(
        m.connector,
        Some(ConnectorConfig::Indicator {
            kinds: vec!["network.domain".into()],
            ttl_secs: 60,
            ttl_missing_secs: 0,
        })
    );

    let m = connector_manifest(
        STATIC_STAGE,
        "timeout = 30\nstage = \"static\"",
        "trigger = \"task\"",
    )
    .unwrap();
    assert_eq!(m.connector, Some(ConnectorConfig::Task {}));
    assert_eq!(m.connector.as_ref().unwrap().trigger_name(), "task");
    assert_eq!(
        RoutingConfig {
            timeout: None,
            ..m.routing().clone()
        },
        RoutingConfig::default()
    );

    let m = connector_manifest(STATIC_STAGE, STATIC_STAGE, "trigger = \"fetch\"").unwrap();
    assert_eq!(m.connector, Some(ConnectorConfig::Fetch { priority: 0 }));
    let m = connector_manifest(
        STATIC_STAGE,
        STATIC_STAGE,
        "trigger = \"fetch\"\npriority = -3",
    )
    .unwrap();
    assert_eq!(m.connector, Some(ConnectorConfig::Fetch { priority: -3 }));
}

#[test]
fn rejects_bad_connector_manifests() {
    assert_invalid(
        parse_str("\n[connector]\ntrigger = \"task\"\n", HOST_HEAD),
        "[connector] is only valid for WASM plugins ([plugin] component)",
    );

    let indicator = |from: &str, to: &str, kinds: &str| {
        connector_manifest(
            from,
            to,
            &format!("trigger = \"indicator\"\nkinds = {kinds}"),
        )
    };
    assert_invalid(
        indicator(STATIC_STAGE, "stage = \"post\"", "[]"),
        "[connector] kinds must list at least one indicator kind",
    );
    assert_invalid(
        indicator(STATIC_STAGE, "stage = \"post\"", "[\"network.domian\"]"),
        "[connector] kinds: unknown indicator kind 'network.domian'",
    );
    assert_invalid(
        indicator(STATIC_STAGE, STATIC_STAGE, "[\"network.domain\"]"),
        "an indicator connector runs after the plugins whose indicators it reads: set [routing] stage to post or review",
    );
    assert_invalid(
        indicator(
            STATIC_STAGE,
            "stage = \"post\"\nuses_indicators = true",
            "[\"network.domain\"]",
        ),
        "[routing] uses_indicators cannot be combined with an indicator connector",
    );

    assert_invalid(
        connector_manifest(STATIC_STAGE, "stage = \"post\"", "trigger = \"task\""),
        "[routing] of a task connector may only set timeout",
    );
    assert_invalid(
        connector_manifest(
            "accepts = \".*\"",
            "accepts = \"archive/zip\"",
            "trigger = \"fetch\"",
        ),
        "[routing] of a fetch connector may only set timeout",
    );
    assert_invalid(
        connector_manifest(
            "rate = [\"30/min\"]",
            "rate = [\"30/min\"]\nsample = true",
            "trigger = \"fetch\"",
        ),
        "a fetch connector has no sample: remove [capabilities] sample",
    );
    // Shared answers: nothing of one task may reach an indicator connector.
    let review = WASM_MANIFEST.replace(STATIC_STAGE, "stage = \"review\"");
    let indicator_in = |head: &str, extra: &str| {
        parse_str(
            &format!(
                "\n[connector]\ntrigger = \"indicator\"\nkinds = [\"network.domain\"]\n{extra}"
            ),
            head,
        )
    };
    let indicator_with = |extra: &str| indicator_in(&review, extra);
    assert_invalid(
        indicator_in(
            &review.replace("rate = [\"30/min\"]", "rate = [\"30/min\"]\nsample = true"),
            "",
        ),
        "an indicator connector has no sample: remove [capabilities] sample",
    );
    assert_invalid(
        indicator_with("\n[parameters.feed]\ntype = \"string\"\ndefault = \"x\"\n"),
        "an indicator connector's answers are shared by every task: set scope = \"admin\" on parameter 'feed'",
    );
    assert!(
        indicator_with(
            "\n[parameters.feed]\ntype = \"string\"\ndefault = \"x\"\nscope = \"admin\"\n"
        )
        .is_ok(),
        "admin parameters are the operator's, the same for every task"
    );

    // Keys of another trigger, an unknown trigger and a missing one do not parse.
    for connector in [
        "trigger = \"task\"\nkinds = [\"network.domain\"]",
        "trigger = \"artifact\"\npriority = 1",
        "trigger = \"fetch\"\nmax_depth = 1",
        "trigger = \"indicator\"",
        "trigger = \"webhook\"",
        "priority = 1",
    ] {
        assert!(
            matches!(
                connector_manifest(STATIC_STAGE, STATIC_STAGE, connector),
                Err(ManifestError::Parse(_))
            ),
            "{connector}"
        );
    }
}

#[test]
fn connectors_must_target_the_connector_api_floor() {
    let connector = "\n[connector]\ntrigger = \"artifact\"\n";
    let f = write_toml(&format!(
        "{}{connector}",
        WASM_MANIFEST.replace("api = \"3.0\"", "api = \"3.5\"")
    ));
    let err = parse_manifest(f.path()).unwrap_err();
    assert!(
        matches!(&err, ManifestError::Invalid(msg)
            if msg.starts_with("a connector must target plugin API 3.6 or newer")),
        "got {err:?}"
    );

    let f = write_toml(&format!(
        "{}{connector}",
        WASM_MANIFEST.replace("api = \"3.0\"", "api = \"3.6\"")
    ));
    parse_manifest(f.path()).unwrap();

    let f = write_toml(WASM_MANIFEST);
    assert_eq!(
        parse_manifest(f.path())
            .unwrap()
            .plugin
            .api
            .unwrap()
            .to_string(),
        "3.0"
    );
}

#[test]
fn removed_tables_get_a_targeted_error() {
    for table in ["isolation", "package"] {
        let f = write_toml(&format!(
            "{}\n[{table}]\nmode = \"x\"\n",
            valid_manifest_toml()
        ));
        let err = parse_manifest(f.path()).unwrap_err();
        assert!(
            matches!(&err, ManifestError::Invalid(msg)
                if msg.starts_with(&format!("[{table}] was removed in plugin API 2.2"))),
            "got {err:?}"
        );
    }
}

const GUEST_HEAD: &str = r#"
[plugin]
name = "g"
version = "1.0.0"
type = "guest"
api = "3.0"

[runtime]
state = "ephemeral"
execution = "exclusive"
"#;

#[test]
fn parses_detonation_section() {
    let m = parse_str("", HOST_HEAD).unwrap();
    assert_eq!(m.detonation, DetonationConfig::default());
    let m = parse_str("\n[detonation]\n", HOST_HEAD).unwrap();
    assert_eq!(m.detonation, DetonationConfig::default());

    let m = parse_str(
        r#"
[detonation]
helper = { windows-x64 = "bin/h.exe", linux-x64 = "h" }
wrap = ["strace", "-f"]
"#,
        GUEST_HEAD,
    )
    .unwrap();
    assert_eq!(m.detonation.helper["windows-x64"], "bin/h.exe");
    assert_eq!(m.detonation.helper["linux-x64"], "h");
    assert_eq!(m.detonation.wrap, ["strace", "-f"]);
    parse_str("\n[detonation]\nwrap = [\"strace\"]\n", GUEST_HEAD).unwrap();
}

#[test]
fn old_detonation_keys_fail_to_parse() {
    for body in ["hooks = [\"monitor\"]", "role = \"driver\""] {
        let err = parse_str(&format!("\n[detonation]\n{body}\n"), HOST_HEAD)
            .expect_err(body)
            .to_string();
        assert!(err.contains("unknown field"), "{body}: {err}");
    }
}

#[test]
fn host_detonation_rejects_helper_and_wrap() {
    for extra in ["helper = { linux-x64 = \"h\" }", "wrap = [\"strace\"]"] {
        assert_invalid(
            parse_str(&format!("\n[detonation]\n{extra}\n"), HOST_HEAD),
            "[detonation] helper and wrap are only valid for guest plugins",
        );
    }
}

#[test]
fn detonation_capabilities_are_limited_by_the_detonator_kind() {
    let m = parse_str(
        "\n[detonation]\ncapabilities = [\"suspend\", \"pid\"]\n",
        HOST_HEAD,
    )
    .unwrap();
    assert_eq!(
        m.detonation.capabilities.into_iter().collect::<Vec<_>>(),
        [DetonatorCapability::Suspend, DetonatorCapability::Pid]
    );
    parse_str(
        "\n[detonation]\nhelper = { linux-x64 = \"h\" }\ncapabilities = [\"suspend\", \"exit\"]\n",
        GUEST_HEAD,
    )
    .unwrap();

    for head in [HOST_HEAD, GUEST_HEAD] {
        assert_invalid(
            parse_str("\n[detonation]\ncapabilities = [\"kill\"]\n", head),
            "[detonation] capabilities: only detonators with a helper can provide kill",
        );
    }
    assert!(
        parse_str("\n[detonation]\ncapabilities = [\"teleport\"]\n", HOST_HEAD,).is_err(),
        "unknown capability"
    );
}

#[test]
fn required_attach_is_for_guest_plugins_without_a_helper() {
    let m = parse_str("\n[detonation]\nattach = \"required\"\n", GUEST_HEAD).unwrap();
    assert_eq!(m.detonation.attach, AttachPolicy::Required);
    let m = parse_str("", GUEST_HEAD).unwrap();
    assert_eq!(m.detonation.attach, AttachPolicy::Optional);

    let rejected =
        "[detonation] attach = \"required\" is only valid for guest plugins without a helper";
    assert_invalid(
        parse_str("\n[detonation]\nattach = \"required\"\n", HOST_HEAD),
        rejected,
    );
    assert_invalid(
        parse_str(
            "\n[detonation]\nattach = \"required\"\nhelper = { linux-x64 = \"h\" }\n",
            GUEST_HEAD,
        ),
        rejected,
    );
}

#[test]
fn detonation_helper_rejects_unknown_platform() {
    assert_invalid(
        parse_str(
            "\n[detonation]\nhelper = { macos-arm64 = \"h\" }\n",
            GUEST_HEAD,
        ),
        "[detonation] helper: unknown platform 'macos-arm64'",
    );
}

#[test]
fn detonation_helper_paths_stay_inside_the_plugin_directory() {
    for path in ["/usr/bin/h", "../h", "bin/../../h"] {
        assert_invalid(
            parse_str(
                &format!("\n[detonation]\nhelper = {{ linux-x64 = \"{path}\" }}\n"),
                GUEST_HEAD,
            ),
            "[detonation] helper paths must stay inside the plugin directory",
        );
    }
}

#[test]
fn detonation_helper_requires_declared_api() {
    assert_invalid(
        parse_str(
            "\n[detonation]\nhelper = { linux-x64 = \"h\" }\n",
            &GUEST_HEAD.replace("api = \"3.0\"\n", ""),
        ),
        "[detonation] helper requires [plugin] api",
    );
}

#[test]
fn wasm_plugins_reject_detonation() {
    assert_invalid(
        parse_str("\n[detonation]\ncapabilities = [\"pid\"]\n", WASM_MANIFEST),
        "[detonation] is not supported for WASM plugins",
    );
}

#[test]
fn build_platforms_are_for_guest_plugins_and_known() {
    let m = parse_str("\n[build]\npackage = \"agent\"\n", GUEST_HEAD).unwrap();
    let build = m.build.unwrap();
    assert_eq!(build.package.as_deref(), Some("agent"));
    assert_eq!(build.platforms, None);
    assert_eq!(build.guest_platforms(), ["windows-x64", "linux-x64"]);
    let m = parse_str("\n[build]\nplatforms = [\"linux-x64\"]\n", GUEST_HEAD).unwrap();
    assert_eq!(m.build.unwrap().guest_platforms(), ["linux-x64"]);
    let m = parse_str("\n[build]\nartifact = \"tool\"\n", HOST_HEAD).unwrap();
    assert_eq!(m.build.unwrap().artifact.as_deref(), Some("tool"));
    assert_invalid(
        parse_str("\n[build]\nplatforms = [\"linux-x64\"]\n", HOST_HEAD),
        "[build] platforms is only valid for guest plugins",
    );
    assert_invalid(
        parse_str("\n[build]\nplatforms = [\"macos-arm64\"]\n", GUEST_HEAD),
        "[build] platforms: unknown platform 'macos-arm64'",
    );
}

#[test]
fn build_platforms_must_be_non_empty_and_distinct() {
    assert_invalid(
        parse_str("\n[build]\nplatforms = []\n", GUEST_HEAD),
        "[build] platforms must name at least one platform",
    );
    assert_invalid(
        parse_str(
            "\n[build]\nplatforms = [\"linux-x64\", \"windows-x64\", \"linux-x64\"]\n",
            GUEST_HEAD,
        ),
        "[build] platforms lists 'linux-x64' twice",
    );
}

#[test]
fn build_assets_are_a_guest_directory_inside_the_plugin() {
    let m = parse_str("\n[build]\nassets = \"assets\"\n", GUEST_HEAD).unwrap();
    assert_eq!(
        m.assets_dir(Path::new("/plugins/g")),
        Some(PathBuf::from("/plugins/g/assets"))
    );
    assert_eq!(
        parse_str("", GUEST_HEAD)
            .unwrap()
            .assets_dir(Path::new("/plugins/g")),
        None
    );
    assert_invalid(
        parse_str("\n[build]\nassets = \"assets\"\n", HOST_HEAD),
        "[build] assets is only valid for guest plugins",
    );
    assert_invalid(
        parse_str(
            "\n[detonation]\nhelper = { linux-x64 = \"h\" }\n[build]\nassets = \"assets\"\n",
            GUEST_HEAD,
        ),
        "[build] assets is not valid for guest plugins with a helper",
    );
    for path in ["", ".", "../x", "/abs", "dir/../x"] {
        assert_invalid(
            parse_str(&format!("\n[build]\nassets = \"{path}\"\n"), GUEST_HEAD),
            "[build] assets must be a relative path inside the plugin directory",
        );
    }
}
