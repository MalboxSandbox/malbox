//! Engine-free tests: tool files, output mapping, report combining, output
//! directory walking and datasets.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use malbox::Context;
use malbox::context::message::TaskResultMessage;
use malbox::report::{Block, CalloutLevel};
use malbox_plugin_core::data::{DatasetArchive, DatasetConfig};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::config::{Settings, Tool, ToolFile, load_tools, validate};
use crate::output::{ToolOutcome, ToolResult, combine, compile_filter, into_report, run_filter};
use crate::{Paths, Tools, datasets, outdir};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

pub(crate) fn tools_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tool-configs"))
}

/// Validate a tool file made of a minimal head plus `body`.
fn tool(body: &str) -> Result<Tool, String> {
    let text = format!("image = \"alpine\"\naccepts = \".*\"\n{body}");
    let file: ToolFile = toml::from_str(&text).map_err(|e| e.to_string())?;
    validate("t", file, &Settings::default(), tools_dir())
}

#[track_caller]
fn assert_reason(result: Result<Tool, String>, expected: &str) {
    match result {
        Ok(_) => panic!("accepted, expected {expected:?}"),
        Err(reason) => assert!(
            reason.starts_with(expected),
            "{reason:?} does not start with {expected:?}"
        ),
    }
}

const RUN: &str = "command = [\"t\", \"{sample}\"]\noutput = { format = \"report\" }\n";
const SERVED: &str = "lifetime = \"persistent\"\nready = { command = [\"probe\"] }\n";

#[test]
fn rejects_bad_placeholders() {
    assert_reason(
        tool("command = []\noutput = { format = \"text\" }\n"),
        "command must not be empty",
    );
    assert_reason(
        tool("command = [\"t\", \"{samp}\"]\noutput = { format = \"text\" }\n"),
        "command: unknown placeholder '{samp}' in '{samp}'",
    );
    assert_reason(
        tool("command = [\"t\", \"{param.level}\"]\noutput = { format = \"text\" }\n"),
        "command: unknown placeholder '{param.level}'",
    );
    assert_reason(
        tool("command = [\"t\", \"{sample\"]\noutput = { format = \"text\" }\n"),
        "command: unmatched '{' in '{sample'",
    );
    assert_reason(
        tool(&format!("{RUN}{SERVED}server = [\"s\", \"x}}\"]\n")),
        "server: unmatched '}'",
    );
    assert_reason(
        tool("command = [\"t\", \"{data.rules}\"]\noutput = { format = \"text\" }\n"),
        "command: {data.rules} names no [data.rules] dataset",
    );
    assert_reason(
        tool(&format!("{RUN}artifacts = \"{{out}}/{{data.nope}}\"\n")),
        "artifacts: {data.nope} names no [data.nope] dataset",
    );
    for arg in ["{sample}", "{out}"] {
        assert_reason(
            tool(&format!("{RUN}{SERVED}server = [\"s\", \"{arg}\"]\n")),
            "server: only {data.*} placeholders are available",
        );
        assert_reason(
            tool(&format!(
                "{RUN}lifetime = \"persistent\"\nserver = [\"s\"]\nready = {{ command = [\"p\", \"{arg}\"] }}\n"
            )),
            "ready.command: only {data.*} placeholders are available",
        );
    }
}

#[test]
fn rejects_bad_output_and_server_settings() {
    assert_reason(
        tool(&format!("{RUN}success_exit_codes = []\n")),
        "success_exit_codes must not be empty",
    );
    for output in [
        "{ from = \"file\", format = \"text\" }",
        "{ from = \"file\", path = \"/tmp/r\", format = \"text\" }",
    ] {
        assert_reason(
            tool(&format!("command = [\"t\"]\noutput = {output}\n")),
            "output.from = \"file\" needs a path starting with \"{out}/\"",
        );
    }
    assert_reason(
        tool("command = [\"t\"]\noutput = { path = \"{out}/r\", format = \"text\" }\n"),
        "output.path is only valid with from = \"file\"",
    );
    assert_reason(
        tool("command = [\"t\"]\noutput = { format = \"report\", filter = \"capa.jq\" }\n"),
        "output.filter is only valid with format = \"json\"",
    );
    for filter in ["../f.jq", "/etc/f.jq"] {
        assert_reason(
            tool(&format!(
                "command = [\"t\"]\noutput = {{ format = \"json\", filter = \"{filter}\" }}\n"
            )),
            "output.filter must be a relative path inside the tools directory",
        );
    }
    assert_reason(
        tool("command = [\"t\"]\noutput = { format = \"json\", filter = \"missing.jq\" }\n"),
        "output.filter: ",
    );
    for artifacts in ["/tmp/x", "{out}x"] {
        assert_reason(
            tool(&format!("{RUN}artifacts = \"{artifacts}\"\n")),
            "artifacts must be \"{out}\" or start with \"{out}/\"",
        );
    }
    tool(&format!("{RUN}artifacts = \"{{out}}\"\n")).expect("artifacts = {out}");
    assert_reason(
        tool(&format!(
            "{RUN}lifetime = \"persistent\"\nserver = [\"s\"]\n"
        )),
        "server and ready must be set together",
    );
    assert_reason(
        tool(&format!("{RUN}{SERVED}")),
        "server and ready must be set together",
    );
    assert_reason(
        tool(&format!(
            "{RUN}server = [\"s\"]\nready = {{ command = [\"probe\"] }}\n"
        )),
        "server needs lifetime = \"persistent\"",
    );
}

#[test]
fn rejects_bad_patterns_limits_and_datasets() {
    let with_patterns = |accepts: &str, rejects: &str| {
        let text =
            format!("image = \"alpine\"\naccepts = \"{accepts}\"\nrejects = \"{rejects}\"\n{RUN}");
        let file: ToolFile = toml::from_str(&text).expect("parses");
        validate("t", file, &Settings::default(), tools_dir())
    };
    assert_reason(with_patterns("(", "x"), "accepts is not a valid regex: ");
    assert_reason(with_patterns(".*", "("), "rejects is not a valid regex: ");
    for field in ["timeout_secs", "memory_mb", "cpus", "pids", "tmp_mb"] {
        assert_reason(
            tool(&format!("{RUN}{field} = 0\n")),
            &format!("{field} must be at least 1"),
        );
    }
    let ds = |name: &str, url: &str, sha: &str| {
        tool(&format!(
            "{RUN}[data.\"{name}\"]\nurl = \"{url}\"\nsha256 = \"{sha}\"\n"
        ))
    };
    assert_reason(
        ds("a b", "https://x", SHA),
        "dataset 'a b': name must match [A-Za-z0-9_-]+",
    );
    assert_reason(
        ds("d", "https://x", &SHA.to_uppercase()),
        "dataset 'd': sha256 must be 64 lowercase hex characters",
    );
    assert_reason(
        ds("d", "http://x", SHA),
        "dataset 'd': url must start with https://",
    );
    ds("d", "https://x", SHA).expect("valid dataset");
}

#[test]
fn server_with_persistent_lifetime_is_accepted() {
    let served = tool(&format!(
        "{RUN}{SERVED}server = [\"srv\", \"--db={{data.db}}\"]\n[data.db]\nurl = \"https://x/db.tgz\"\nsha256 = \"{SHA}\"\n"
    ))
    .expect("valid server tool");
    assert_eq!(served.lifetime, crate::config::Lifetime::Persistent);
    // The settings' lifetime is the default.
    let file: ToolFile = toml::from_str(&format!(
        "image = \"i\"\naccepts = \".*\"\n{RUN}server = [\"s\"]\nready = {{ command = [\"p\"] }}\n"
    ))
    .unwrap();
    let settings = Settings {
        lifetime: crate::config::Lifetime::Persistent,
        ..Settings::default()
    };
    validate("t", file, &settings, tools_dir()).expect("persistent by default");
}

#[test]
fn shipped_tool_files_are_valid() {
    let tools = load_tools(tools_dir(), &Settings::default());
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "capa", "die", "elf", "email", "exiftool", "floss", "oletools", "pdf", "pe",
            "suricata", "upx", "yara", "zeek"
        ]
    );
    assert!(
        tools.iter().all(|t| t.filter.is_some()),
        "every filter compiled"
    );
    let routed = |kind: &str| -> Vec<&str> {
        tools
            .iter()
            .filter(|t| t.matches(kind))
            .map(|t| t.name.as_str())
            .collect()
    };
    assert_eq!(
        routed("executable/windows/pe32"),
        ["capa", "die", "exiftool", "floss", "pe", "upx", "yara"]
    );
    assert_eq!(
        routed("executable/windows/dotnet"),
        ["capa", "die", "exiftool", "floss", "pe", "yara"]
    );
    assert_eq!(
        routed("executable/linux/elf64"),
        ["capa", "die", "elf", "exiftool", "upx", "yara"]
    );
    assert_eq!(
        routed("document/office/word"),
        ["exiftool", "oletools", "yara"]
    );
    assert_eq!(routed("document/office/onenote"), ["exiftool", "yara"]);
    assert_eq!(routed("document/pdf"), ["exiftool", "pdf", "yara"]);
    assert_eq!(routed("document/email"), ["email", "exiftool", "yara"]);
    assert_eq!(routed("archive/zip"), ["die", "exiftool", "yara"]);
    assert_eq!(
        routed("network/pcap"),
        ["exiftool", "suricata", "yara", "zeek"]
    );
    assert_eq!(
        routed("network/pcapng"),
        ["exiftool", "suricata", "yara", "zeek"]
    );
    for name in ["capa", "yara"] {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        assert_eq!(tool.file.data["rules"].archive, DatasetArchive::TarGz);
    }
}

#[test]
fn invalid_tool_files_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tools.toml"), "memory_mb = 512\n").unwrap();
    std::fs::write(
        dir.path().join("good.toml"),
        format!("image = \"i\"\naccepts = \".*\"\n{RUN}"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("bad.toml"),
        "image = \"i\"\naccepts = \".*\"\ncommand = []\noutput = { format = \"text\" }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("bad name.toml"),
        format!("image = \"i\"\naccepts = \".*\"\n{RUN}"),
    )
    .unwrap();
    std::fs::write(dir.path().join("notes.txt"), "ignored").unwrap();
    let settings = crate::config::load_settings(dir.path()).unwrap();
    assert_eq!(settings.memory_mb, 512);
    let tools = load_tools(dir.path(), &settings);
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["good"]);
}

#[test]
fn missing_settings_are_defaults_and_bad_settings_fail() {
    let dir = tempfile::tempdir().unwrap();
    let settings = crate::config::load_settings(dir.path()).unwrap();
    assert_eq!((settings.memory_mb, settings.max_out_mb), (1024, 1024));
    std::fs::write(dir.path().join("tools.toml"), "memroy_mb = 1\n").unwrap();
    let err = crate::config::load_settings(dir.path()).unwrap_err();
    assert!(err.starts_with("invalid "), "{err}");
}

#[test]
fn report_identity_is_injected_and_overwritten() {
    let report = into_report(
        json!({"summary": "ok", "plugin": {"id": "spoofed", "version": "0"}}),
        "capa",
        "0.1.0",
    )
    .expect("valid report");
    assert_eq!(report.plugin.id, "capa");
    assert_eq!(report.plugin.version, "0.1.0");
    assert_eq!(report.schema_version, malbox::SCHEMA_VERSION);
    assert_eq!(report.summary.as_deref(), Some("ok"));
}

#[test]
fn non_reports_are_rejected() {
    assert!(into_report(json!([1, 2]), "p", "1").is_err());
    let err = into_report(json!({"sections": "nope"}), "p", "1").expect_err("bad sections");
    assert!(
        err.starts_with("tool output is not a valid report: "),
        "{err}"
    );
}

#[test]
fn filter_must_yield_one_value() {
    let filter = compile_filter(".[]").expect("compiles");
    assert_eq!(
        run_filter(&filter, json!([])).expect_err("zero"),
        "filter produced no value"
    );
    assert_eq!(
        run_filter(&filter, json!([1, 2])).expect_err("two"),
        "filter produced more than one value"
    );
    assert_eq!(run_filter(&filter, json!([5])).expect("one"), json!(5));
    assert!(compile_filter(".[").is_err());
}

#[test]
fn endless_filter_output_is_not_collected() {
    let filter = compile_filter("recurse(. + 1)").expect("compiles");
    assert_eq!(
        run_filter(&filter, json!(0)).expect_err("endless"),
        "filter produced more than one value"
    );
}

/// `outcome` of tool `name`, version unknown.
fn result(name: &str, outcome: Result<ToolOutcome, String>) -> ToolResult {
    ToolResult {
        name: name.into(),
        version: None,
        outcome,
    }
}

#[test]
fn combine_prefixes_sections_and_reports_failures() {
    let a = into_report(
        json!({
            "summary": "s",
            "verdict": {"classification": "suspicious", "score": 50},
            "ttps": [{"id": "T1059", "name": "x"}],
            "sections": [{"id": "x", "title": "X", "blocks": [], "collapsed": true}],
        }),
        "a",
        "0.1.0",
    )
    .unwrap();
    let report = combine(
        "0.1.0",
        vec![
            ToolResult {
                version: Some("1.2".into()),
                ..result("a", Ok(ToolOutcome::Report(Box::new(a))))
            },
            result("b", Err("boom".into())),
        ],
    );
    assert_eq!(report.plugin.id, "malbox-container-tools");
    let ids: Vec<&str> = report.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["a-x", "b"]);
    assert_eq!(report.sections[0].title, "X");
    // Sections belong to their tool's source and keep their collapsed state.
    assert_eq!(report.sections[0].source.as_deref(), Some("a"));
    assert!(report.sections[0].collapsed);
    assert_eq!(report.sections[1].source.as_deref(), Some("b"));
    // Each tool is a source with its own version, summary and verdict.
    let a = &report.sources[0];
    assert_eq!(
        (a.id.as_str(), a.version.as_deref(), a.summary.as_deref()),
        ("a", Some("1.2"), Some("s"))
    );
    assert_eq!(a.verdict.as_ref().and_then(|v| v.score), Some(50));
    assert!(!a.failed && report.sources[1].failed);
    // A failure is a note callout plus the reason, never a signal.
    assert!(matches!(
        &report.sections[1].blocks[..],
        [Block::Callout { level: CalloutLevel::Note, text }, Block::Code { text: reason, .. }]
            if text.starts_with("b failed") && reason == "boom"
    ));
    assert_eq!(report.summary.as_deref(), Some("a: s; b: failed"));
    assert_eq!(report.ttps.len(), 1);
}

#[test]
fn image_tags_are_versions() {
    use crate::output::image_tag;
    assert_eq!(image_tag("localhost/malbox-tool-capa:9.3.1"), Some("9.3.1"));
    assert_eq!(
        image_tag("localhost:5000/tools/pe:2024.8.26@sha256:ab"),
        Some("2024.8.26")
    );
    assert_eq!(image_tag("localhost:5000/tools/pe"), None);
    assert_eq!(image_tag("alpine@sha256:ab"), None);
}

#[test]
fn combine_keeps_the_highest_verdict_and_dedupes_ttps() {
    let r = |score: Option<u8>, tool: &str| {
        let mut verdict = json!({"classification": "suspicious"});
        if let Some(score) = score {
            verdict["score"] = json!(score);
        }
        into_report(
            json!({"verdict": verdict, "ttps": [{"id": "T1", "name": tool}], "raw": {"t": tool}}),
            tool,
            "0.1.0",
        )
        .unwrap()
    };
    let report = combine(
        "0.1.0",
        vec![
            result("a", Ok(ToolOutcome::Report(Box::new(r(None, "a"))))),
            result("b", Ok(ToolOutcome::Report(Box::new(r(Some(40), "b"))))),
            result("c", Ok(ToolOutcome::Report(Box::new(r(Some(40), "c"))))),
            result("d", Ok(ToolOutcome::Text(b"hi".to_vec()))),
            result("e", Ok(ToolOutcome::Json(json!({"k": 1})))),
        ],
    );
    assert_eq!(report.verdict.and_then(|v| v.score), Some(40));
    assert_eq!(report.ttps.len(), 1);
    assert_eq!(report.ttps[0].name, "a", "the first ttp is kept");
    assert_eq!(
        report.raw,
        Some(json!({"a": {"t": "a"}, "b": {"t": "b"}, "c": {"t": "c"}}))
    );
    let Block::Code { language, text } = &report.sections[0].blocks[0] else {
        panic!("text is a code block");
    };
    assert_eq!((language.as_str(), text.as_str()), ("text", "hi"));
    assert!(matches!(
        &report.sections[1].blocks[0],
        Block::Json {
            collapsed: true,
            ..
        }
    ));
}

#[test]
fn combine_ranks_verdicts_by_severity_first() {
    let r = |classification: &str, score: Option<u8>, tool: &str| {
        let mut verdict = json!({ "classification": classification });
        if let Some(score) = score {
            verdict["score"] = json!(score);
        }
        into_report(json!({ "verdict": verdict }), tool, "0.1.0").unwrap()
    };
    let report = combine(
        "0.1.0",
        vec![
            result(
                "a",
                Ok(ToolOutcome::Report(Box::new(r(
                    "suspicious",
                    Some(90),
                    "a",
                )))),
            ),
            result(
                "b",
                Ok(ToolOutcome::Report(Box::new(r("malicious", None, "b")))),
            ),
        ],
    );
    let verdict = report.verdict.expect("a verdict");
    assert_eq!(
        verdict.classification,
        malbox::report::Classification::Malicious
    );
    assert_eq!(verdict.score, None);
}

#[test]
fn collects_regular_files_without_following_symlinks() {
    let root = tempfile::tempdir().unwrap();
    let dest = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("sub")).unwrap();
    std::fs::write(root.path().join("ok.txt"), b"ok").unwrap();
    std::fs::write(root.path().join("sub/b.txt"), b"b").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", root.path().join("leak")).unwrap();
    std::os::unix::fs::symlink("/etc", root.path().join("etc")).unwrap();
    let collected = outdir::collect_files(root.path(), dest.path(), limits(10, 100)).unwrap();
    let names: Vec<&str> = collected
        .files
        .iter()
        .map(|(rel, _)| rel.as_str())
        .collect();
    assert_eq!(names, ["ok.txt", "sub/b.txt"]);
    assert_eq!(std::fs::read(&collected.files[1].1).unwrap(), b"b");
    assert_eq!(collected.oversized, Vec::<String>::new());

    std::fs::write(root.path().join("big.bin"), vec![0u8; 11]).unwrap();
    let dest = tempfile::tempdir().unwrap();
    let collected = outdir::collect_files(root.path(), dest.path(), limits(10, 100)).unwrap();
    assert_eq!(collected.oversized, ["big.bin"]);
    assert_eq!(collected.files.len(), 2);
    assert!(!collected.truncated);
    let missing =
        outdir::collect_files(&root.path().join("nope"), dest.path(), limits(10, 100)).unwrap();
    assert_eq!(missing.files.len(), 0);
}

#[test]
fn collection_stops_at_the_total_budget() {
    let root = tempfile::tempdir().unwrap();
    for name in ["a", "b", "c"] {
        std::fs::write(root.path().join(name), vec![0u8; 4]).unwrap();
    }
    let dest = tempfile::tempdir().unwrap();
    let collected = outdir::collect_files(root.path(), dest.path(), limits(10, 10)).unwrap();
    let names: Vec<&str> = collected
        .files
        .iter()
        .map(|(rel, _)| rel.as_str())
        .collect();
    assert_eq!(names, ["a", "b"], "the third file would exceed 10 bytes");
    assert_eq!(collected.bytes, 8);
    assert!(collected.truncated);
    assert_eq!(
        std::fs::read_dir(dest.path()).unwrap().count(),
        2,
        "the partial copy is removed"
    );
}

fn limits(per_file: u64, total: u64) -> outdir::Limits {
    outdir::Limits { per_file, total }
}

#[test]
fn output_files_are_capped_and_never_followed() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("d")).unwrap();
    std::fs::write(root.path().join("d/r.json"), b"12345").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", root.path().join("leak")).unwrap();
    std::os::unix::fs::symlink("/etc", root.path().join("etc")).unwrap();
    assert_eq!(
        outdir::read_file(root.path(), Path::new("d/r.json"), 5).unwrap(),
        b"12345"
    );
    assert!(matches!(
        outdir::read_file(root.path(), Path::new("d/r.json"), 4),
        Err(outdir::ReadError::TooLarge)
    ));
    for rel in ["leak", "etc/passwd", "missing", "d"] {
        assert!(
            matches!(
                outdir::read_file(root.path(), Path::new(rel), 1 << 20),
                Err(outdir::ReadError::NotFound)
            ),
            "{rel}"
        );
    }
    assert!(outdir::read_file(root.path(), Path::new("../x"), 10).is_err());
    let usage = outdir::disk_usage(root.path()).unwrap();
    assert!(usage > 0, "{usage}");
    assert_eq!(outdir::disk_usage(&root.path().join("nope")).unwrap(), 0);
}

fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    for (path, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, path, *data).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

fn dataset(bytes: &[u8], archive: DatasetArchive) -> DatasetConfig {
    toml::from_str(&format!(
        "url = \"https://example.com/rules.tar.gz\"\nsha256 = \"{}\"\narchive = \"{}\"\n",
        hex::encode(Sha256::digest(bytes)),
        match archive {
            DatasetArchive::TarGz => "tar.gz",
            DatasetArchive::None => "none",
        }
    ))
    .unwrap()
}

#[test]
fn datasets_are_verified_flattened_and_reused() {
    let data = tempfile::tempdir().unwrap();
    let archive = tar_gz(&[("rules-1/a.yml", b"a"), ("rules-1/sub/b.yml", b"b")]);
    let ds = dataset(&archive, DatasetArchive::TarGz);
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    let mut wrong = ds.clone();
    wrong.sha256 = SHA.into();
    let err = rt
        .block_on(datasets::ensure(data.path(), "rules", &wrong, |_| async {
            Ok(archive.clone())
        }))
        .unwrap_err();
    assert!(
        err.starts_with("dataset 'rules': checksum mismatch (expected 0123"),
        "{err}"
    );

    let dir = rt
        .block_on(datasets::ensure(data.path(), "rules", &ds, |_| async {
            Ok(archive.clone())
        }))
        .unwrap();
    assert_eq!(dir, data.path().join("data").join(&ds.sha256));
    assert_eq!(std::fs::read(dir.join("a.yml")).unwrap(), b"a");
    assert_eq!(std::fs::read(dir.join("sub/b.yml")).unwrap(), b"b");
    let leftovers: Vec<_> = std::fs::read_dir(data.path().join("data"))
        .unwrap()
        .collect();
    assert_eq!(leftovers.len(), 1, "only the dataset is left");

    let again = rt
        .block_on(datasets::ensure(data.path(), "rules", &ds, |_| async {
            panic!("an installed dataset is not downloaded again")
        }))
        .unwrap();
    assert_eq!(again, dir);

    let raw = b"plain file";
    let single = dataset(raw, DatasetArchive::None);
    let dir = datasets::install(raw, "f", &single, &data.path().join("data")).unwrap();
    assert_eq!(std::fs::read(dir.join("rules.tar.gz")).unwrap(), raw);
}

#[test]
fn unmatched_artifacts_run_no_tool() {
    let root = tempfile::tempdir().unwrap();
    let config_dir = root.path().join("config");
    std::fs::create_dir(&config_dir).unwrap();
    // Never dialed: no tool runs.
    let socket = root.path().join("engine.sock");
    std::fs::write(&socket, b"").unwrap();
    std::fs::write(
        config_dir.join("tools.toml"),
        format!("socket = \"unix://{}\"\n", socket.display()),
    )
    .unwrap();
    std::fs::write(
        config_dir.join("exe.toml"),
        "image = \"i\"\naccepts = \"executable/.*\"\ncommand = [\"t\"]\noutput = { format = \"text\" }\n",
    )
    .unwrap();
    let tools = Tools::new(Paths {
        config_dir,
        data_dir: root.path().join("data"),
        state_dir: root.path().join("state"),
    })
    .unwrap();
    assert_eq!(tools.enabled.len(), 1);

    let sample = root.path().join("sample");
    std::fs::File::create(&sample)
        .unwrap()
        .write_all(b"%PDF")
        .unwrap();
    let config: HashMap<String, String> = [
        ("malbox.artifact_id", "1"),
        ("malbox.artifact_type", "document/pdf"),
        ("malbox.artifact_name", "a.pdf"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    let (tx, mut rx) = mpsc::unbounded_channel::<TaskResultMessage>();
    let ctx = Context::test_new_full(1, sample.clone(), config, Arc::new(()), Some(tx));
    tools.process(&ctx).unwrap();
    drop(ctx);
    assert!(
        rx.try_recv().is_err(),
        "no result for an unmatched artifact"
    );

    let no_artifact = Context::test_new_full(2, sample, HashMap::new(), Arc::new(()), None);
    tools.process(&no_artifact).unwrap();
    tools.stop();
}

#[test]
fn stderr_is_sanitised_and_tailed() {
    let lines = (1..=30).fold(String::new(), |mut acc, i| {
        let _ = writeln!(acc, "line{i}");
        acc
    });
    let tail = crate::log_stderr("t", lines.as_bytes());
    assert_eq!(tail.len(), 20);
    assert_eq!(tail[0], "line11");
    assert_eq!(crate::sanitize_line(b"a\x1b[31mb\tc"), "a?[31mb\tc");
    assert_eq!(crate::sanitize_line(&[b'x'; 5000]).len(), 4096);
    assert_eq!(crate::staged_name("dir/evil.exe"), "evil.exe");
    assert_eq!(crate::staged_name("../.."), "sample");
    assert_eq!(crate::staged_name(".hidden"), "sample");
    assert_eq!(crate::staged_name("a b.exe"), "sample");
}
