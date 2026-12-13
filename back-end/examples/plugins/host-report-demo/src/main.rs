//! Reproduces the sample report design (`SampleReport` in the Malbox
//! front-end design canvas) as a real plugin run.
//!
//! The report is fixed demo data for `invoice_2026_05.exe`, a UPX-packed
//! dropper; it does not read the submitted file. It exercises every report
//! block type the front-end renders, the semantic layer (verdict, indicators,
//! ATT&CK techniques) and every artifact relation, so the whole report page
//! can be checked against the design with one plugin.
//!
//! Sections are grouped by the design's topics: File, Signatures, Sections,
//! Imports, Strings and Configuration from static analysis, then Processes,
//! Events, Network, Files, Registry and Screenshots from the detonation. A
//! host plugin's results all land in the Static analysis tab; the dynamic
//! topics keep their titles so they read the same as in the design.

extern crate malbox_plugin_sdk as malbox;

mod blocks;
mod dynamic_analysis;
mod files;
mod findings;
mod static_analysis;

use malbox::prelude::*;
use serde_json::json;

const PLUGIN_ID: &str = "host-report-demo";

#[derive(Default)]
struct ReportDemo;

#[malbox::handlers]
impl ReportDemo {
    #[malbox::analyze_artifact]
    fn analyze(&self, ctx: &Context) -> Result<()> {
        ctx.progress(0.1, "writing demo artifacts")?;
        let artifacts = files::all()?;
        for artifact in &artifacts {
            push_artifact(ctx, artifact)?;
        }

        ctx.progress(0.6, "building report")?;
        let report = build_report(&artifacts);

        ctx.progress(0.9, "submitting report")?;
        ctx.results().push(report.into_plugin_result()?)?;
        info!(task_id = ctx.task().id(), "demo report submitted");
        Ok(())
    }
}

/// The demo report, referencing `artifacts` by name.
fn build_report(artifacts: &[files::DemoArtifact]) -> Report {
    let mut report = ReportBuilder::new(PLUGIN_ID, env!("CARGO_PKG_VERSION"))
        .display_name("Report Demo")
        .summary(findings::SUMMARY)
        .verdict(Classification::Malicious, Some(87), Some(Confidence::High))
        .labels(["ransomware", "dropper", "credential-theft"]);
    for indicator in findings::indicators() {
        report = report.indicator(indicator);
    }
    for ttp in findings::ttps() {
        report = report.ttp(ttp);
    }
    for artifact in artifacts {
        report = report.artifact(
            ArtifactRef::new(artifact.name, artifact.kind).description(artifact.description),
        );
    }

    report
        // Static analysis.
        .section("file", "File", static_analysis::file)
        .section("signatures", "Signatures", static_analysis::signatures)
        .section("structure", "Sections", static_analysis::structure)
        .section("imports", "Imports", static_analysis::imports)
        .section("strings", "Strings", static_analysis::strings)
        .section("config", "Configuration", static_analysis::config)
        // Dynamic analysis.
        .section("processes", "Processes", dynamic_analysis::processes)
        .section("events", "Events", dynamic_analysis::events)
        .section("network", "Network", dynamic_analysis::network)
        .section("files", "Files", dynamic_analysis::files)
        .section("registry", "Registry", dynamic_analysis::registry)
        .section("screenshots", "Screenshots", dynamic_analysis::screenshots)
        .raw(json!({
            "run": 142,
            "platform": "Windows 10 (x64)",
            "machine": "win10-detonate-03",
            "timeout_s": 120,
            "duration_s": 134,
            "demo": true
        }))
        .build()
}

/// Push one demo file. Running out of artifact budget only drops the file:
/// the report still renders, with that file's blocks showing as missing.
fn push_artifact(ctx: &Context, artifact: &files::DemoArtifact) -> Result<()> {
    let pushed = ctx.results().push_artifact(
        artifact.name,
        ArtifactSource::Bytes(artifact.bytes.clone()),
        ArtifactOpts::new(artifact.relation),
    );
    match pushed {
        Err(SdkError::ArtifactLimit { limit }) => {
            warn!(
                limit,
                artifact = artifact.name,
                "artifact budget spent; skipping demo file"
            );
            Ok(())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> serde_json::Value {
        let artifacts = files::all().expect("demo files");
        let pr = build_report(&artifacts)
            .into_plugin_result()
            .expect("serialize");
        let PluginResult::Json { name, data } = pr else {
            panic!("report is JSON");
        };
        assert_eq!(name, REPORT_RESULT_NAME);
        // The scheduler rejects a report that does not parse as a Report.
        serde_json::from_slice::<Report>(&data).expect("scheduler accepts the report");
        serde_json::from_slice(&data).expect("valid JSON")
    }

    fn blocks(report: &serde_json::Value) -> Vec<&serde_json::Value> {
        report["sections"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|s| s["blocks"].as_array().unwrap())
            .collect()
    }

    #[test]
    fn raises_the_ten_signals_of_the_design() {
        let r = report();
        let levels: Vec<&str> = blocks(&r)
            .iter()
            .filter(|b| b["type"] == "callout")
            .map(|b| b["level"].as_str().unwrap())
            .collect();
        let count = |l: &str| levels.iter().filter(|x| **x == l).count();
        assert_eq!((count("error"), count("warn"), count("info")), (3, 4, 3));
    }

    #[test]
    fn uses_every_block_type_but_the_inline_finding_lists() {
        let r = report();
        let used: std::collections::BTreeSet<&str> = blocks(&r)
            .iter()
            .map(|b| b["type"].as_str().unwrap())
            .collect();
        for t in [
            "markdown", "callout", "heading", "kv", "table", "code", "json", "hex", "image",
            "download", "tree", "timeline", "graph",
        ] {
            assert!(used.contains(t), "no {t} block");
        }
    }

    #[test]
    fn media_blocks_name_pushed_artifacts() {
        let r = report();
        let artifacts = files::all().unwrap();
        let names: Vec<&str> = artifacts.iter().map(|a| a.name).collect();
        for b in blocks(&r) {
            if b["type"] == "image" || b["type"] == "download" {
                let a = b["artifact"].as_str().unwrap();
                assert!(names.contains(&a), "{a} is not pushed");
            }
        }
    }

    #[test]
    fn carries_the_semantic_layer() {
        let r = report();
        assert_eq!(r["verdict"]["classification"], "malicious");
        assert_eq!(r["verdict"]["score"], 87);
        assert_eq!(r["indicators"].as_array().unwrap().len(), 9);
        assert_eq!(r["ttps"].as_array().unwrap().len(), 9);
    }
}
