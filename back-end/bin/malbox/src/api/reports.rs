//! What the CLI reads of task and sample reports.

use serde::Deserialize;
use serde_json::Value;

/// The report of a task or of a sample.
#[derive(Deserialize, Debug)]
pub(crate) struct ReportBody {
    /// Rollup of every plugin's report.
    pub aggregate: Aggregate,
    /// One entry per plugin result.
    pub plugins: Vec<PluginReport>,
}

/// Rollup of plugin reports.
#[derive(Deserialize, Debug)]
pub(crate) struct Aggregate {
    /// Worst verdict.
    pub verdict: Option<String>,
    /// Its score.
    pub score: Option<i64>,
    /// Indicators of every report.
    pub indicators: Vec<ReportIndicator>,
    /// ATT&CK techniques of every report.
    pub ttps: Vec<ReportTtp>,
}

/// An indicator a plugin reported.
#[derive(Deserialize, Debug)]
pub(crate) struct ReportIndicator {
    /// Dotted kind, such as `network.domain`.
    pub kind: String,
    /// The value.
    pub value: String,
    /// Where it was seen.
    pub context: Option<String>,
}

/// An ATT&CK technique a plugin reported.
#[derive(Deserialize, Debug)]
pub(crate) struct ReportTtp {
    /// Technique ID, such as `T1055`.
    pub id: String,
    /// Technique name.
    pub name: String,
    /// What shows it.
    pub evidence: Option<String>,
}

/// One plugin's report on one artifact.
#[derive(Deserialize, Debug)]
pub(crate) struct PluginReport {
    /// Plugin that reported.
    pub plugin_name: String,
    /// The report; sections only when asked for.
    pub report: Option<Value>,
    /// Whether the plugin failed, or did not run, and left no report.
    pub failed: bool,
    /// Why its job failed.
    pub error_code: Option<String>,
    /// Why its job was skipped.
    pub skip_reason: Option<String>,
    /// What canceled its job.
    pub canceled_by: Option<String>,
}

impl PluginReport {
    /// The report's classification and score.
    pub(crate) fn verdict(&self) -> (Option<&str>, Option<i64>) {
        let verdict = self.report.as_ref().and_then(|r| r.get("verdict"));
        (
            verdict
                .and_then(|v| v.get("classification"))
                .and_then(Value::as_str),
            verdict.and_then(|v| v.get("score")).and_then(Value::as_i64),
        )
    }

    /// The report's one-line summary.
    pub(crate) fn summary(&self) -> &str {
        self.report
            .as_ref()
            .and_then(|r| r.get("summary"))
            .and_then(Value::as_str)
            .unwrap_or_default()
    }
}
