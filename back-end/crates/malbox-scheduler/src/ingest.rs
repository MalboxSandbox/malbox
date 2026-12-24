//! The only writer of job outputs: reports, shared data, drop requests and
//! artifacts.

use std::sync::Arc;

use bytes::Bytes;
use malbox_database::repositories::artifacts::{self, NewArtifact, TaskArtifact};
use malbox_database::repositories::jobs::{self, Job};
use malbox_database::repositories::plugin_reports::{
    self, DbClassification, DbConfidence, InsertPluginReport,
};
use malbox_database::repositories::tasks::Task;
use malbox_plugin_core::artifact::{ArtifactMeta, ArtifactRelation};
use malbox_plugin_core::manifest::Stage;
use malbox_plugin_core::report::{
    Classification, Confidence, MIN_SUPPORTED_SCHEMA_VERSION, Report, SCHEMA_VERSION,
};
use malbox_plugin_core::{DROP_RESULT_NAME, REPORT_RESULT_NAME, SHARED_RESULT_NAME};
use malbox_plugin_manager::manager::handle::{OutputFormat, PluginOutput};
use malbox_utils::hashing;
use serde_json::{Map, Value};
use tracing::warn;

use crate::OrchestratorCore;
use crate::error::{Result, SchedulerError};

pub(crate) struct IngestContext {
    pub(crate) task: Task,
    pub(crate) job: Job,
    /// The job's input artifact.
    pub(crate) artifact: TaskArtifact,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct IngestSummary {
    /// Artifacts created, or whose analysis was newly requested.
    pub(crate) new_artifacts: Vec<i64>,
    pub(crate) had_report: bool,
    pub(crate) changed_shared_keys: Vec<String>,
    pub(crate) drop_requested: bool,
    /// Artifacts discarded by `max_artifacts_per_job`.
    pub(crate) discarded: u32,
    pub(crate) invalid_report: Option<String>,
    /// Some artifact was kept without its blob because the task's
    /// `max_total_bytes` was spent: the outputs depend on this task's budget.
    pub(crate) budget_limited: bool,
}

impl IngestSummary {
    /// Fold another plugin's summary (detonations ingest per plugin).
    pub(crate) fn merge(&mut self, other: IngestSummary) {
        for id in other.new_artifacts {
            if !self.new_artifacts.contains(&id) {
                self.new_artifacts.push(id);
            }
        }
        self.had_report |= other.had_report;
        for k in other.changed_shared_keys {
            if !self.changed_shared_keys.contains(&k) {
                self.changed_shared_keys.push(k);
            }
        }
        self.drop_requested |= other.drop_requested;
        self.discarded += other.discarded;
        self.budget_limited |= other.budget_limited;
        if self.invalid_report.is_none() {
            self.invalid_report = other.invalid_report;
        }
    }

    /// The job message for discarded artifacts, if any.
    pub(crate) fn discard_message(&self) -> Option<String> {
        (self.discarded > 0).then(|| {
            format!(
                "{} artifacts discarded: max_artifacts_per_job reached",
                self.discarded
            )
        })
    }
}

fn sdk_classification(c: Classification) -> DbClassification {
    match c {
        Classification::Clean => DbClassification::Clean,
        Classification::Unknown => DbClassification::Unknown,
        Classification::Suspicious => DbClassification::Suspicious,
        Classification::Malicious => DbClassification::Malicious,
    }
}

fn sdk_confidence(c: Confidence) -> DbConfidence {
    match c {
        Confidence::Low => DbConfidence::Low,
        Confidence::Medium => DbConfidence::Medium,
        Confidence::High => DbConfidence::High,
    }
}

/// Longest edge name stored; longer names are cut at a char boundary.
const MAX_EDGE_NAME_CHARS: usize = 1024;

/// Control results (`report`, `malbox.shared`, `malbox.drop`) are JSON
/// without artifact metadata. Names are not enough: they can come from the
/// sample (an archive entry or dropped file called `malbox.drop`), and those
/// outputs are artifacts.
fn is_control(o: &PluginOutput, name: &str) -> bool {
    o.artifact.is_none() && o.format == OutputFormat::Json && o.result_name == name
}

pub(crate) fn is_report(o: &PluginOutput) -> bool {
    is_control(o, REPORT_RESULT_NAME)
}

fn is_artifact(o: &PluginOutput) -> bool {
    !is_report(o) && !is_control(o, SHARED_RESULT_NAME) && !is_control(o, DROP_RESULT_NAME)
}

/// Edge name as stored: Postgres text rejects NUL, and names derived from
/// sample paths are unbounded.
fn edge_name(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '\0')
        .take(MAX_EDGE_NAME_CHARS)
        .collect()
}

/// Merge `update` into `current`: arrays union (insertion order kept),
/// everything else overwrites. Returns the keys whose value changed.
pub(crate) fn merge_shared(
    current: &mut Map<String, Value>,
    update: Map<String, Value>,
) -> Vec<String> {
    let mut changed = Vec::new();
    for (key, value) in update {
        let merged = match (current.get(&key), value) {
            (Some(Value::Array(old)), Value::Array(new)) => {
                let mut out = old.clone();
                for v in new {
                    if !out.contains(&v) {
                        out.push(v);
                    }
                }
                Value::Array(out)
            }
            (_, v) => v,
        };
        if current.get(&key) != Some(&merged) {
            changed.push(key.clone());
            current.insert(key, merged);
        }
    }
    changed
}

pub(crate) async fn ingest_outputs(
    core: &OrchestratorCore,
    ctx: &IngestContext,
    plugin_name: &str,
    outputs: Vec<PluginOutput>,
) -> Result<IngestSummary> {
    let mut summary = IngestSummary::default();
    let per_job_cap = usize::try_from(core.settings.max_artifacts_per_job).unwrap_or(usize::MAX);
    let artifact_count = outputs
        .iter()
        .filter(|o| is_artifact(o))
        .count()
        .min(per_job_cap);
    let mut ingested = 0usize;

    for output in outputs {
        if is_report(&output) {
            ingest_report(
                core,
                ctx,
                plugin_name,
                &output.data,
                artifact_count,
                &mut summary,
            )
            .await?;
        } else if is_control(&output, SHARED_RESULT_NAME) {
            ingest_shared(core, ctx, &output.data, &mut summary).await?;
        } else if is_control(&output, DROP_RESULT_NAME) {
            jobs::set_drop_requested(&core.db, ctx.job.id).await?;
            summary.drop_requested = true;
        } else if ingested >= per_job_cap {
            summary.discarded += 1;
        } else {
            ingested += 1;
            ingest_artifact(core, ctx, plugin_name, output, &mut summary).await?;
        }
    }
    Ok(summary)
}

/// Just the envelope version, read before the full [`Report`] so a report
/// from another schema version is rejected as such rather than by whatever
/// field fails to parse first.
#[derive(serde::Deserialize)]
struct SchemaVersionProbe {
    schema_version: u32,
}

async fn ingest_report(
    core: &OrchestratorCore,
    ctx: &IngestContext,
    plugin_name: &str,
    data: &[u8],
    artifact_count: usize,
    summary: &mut IngestSummary,
) -> Result<()> {
    let schema_version = match serde_json::from_slice::<SchemaVersionProbe>(data) {
        Ok(p) => p.schema_version,
        Err(e) => {
            warn!(task_id = ctx.task.id, plugin_name, error = %e, "invalid report");
            summary.invalid_report = Some(e.to_string());
            return Ok(());
        }
    };
    if !(MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&schema_version) {
        warn!(
            task_id = ctx.task.id,
            plugin_name, schema_version, "unsupported report schema version"
        );
        summary.invalid_report = Some(format!(
            "unsupported report schema_version {schema_version} (supported {MIN_SUPPORTED_SCHEMA_VERSION}..={SCHEMA_VERSION})"
        ));
        return Ok(());
    }
    let mut report = match serde_json::from_slice::<Report>(data) {
        Ok(r) => r,
        Err(e) => {
            warn!(task_id = ctx.task.id, plugin_name, error = %e, "invalid report");
            summary.invalid_report = Some(e.to_string());
            return Ok(());
        }
    };
    // What a final-stage job reports never moves the task verdict.
    let stored = if ctx.job.stage == Stage::Final.as_str() && report.verdict.is_some() {
        report.verdict = None;
        Bytes::from(without_verdict(data))
    } else {
        Bytes::copy_from_slice(data)
    };
    let report_path = core
        .blobs
        .put_report(ctx.task.id, ctx.artifact.id, plugin_name, stored)
        .await?;

    let labels: Vec<String> = report
        .verdict
        .as_ref()
        .map(|v| v.labels.clone())
        .unwrap_or_default();
    let indicators = serde_json::to_value(&report.indicators).unwrap_or_default();
    let ttps = serde_json::to_value(&report.ttps).unwrap_or_default();
    plugin_reports::upsert_plugin_report(
        &core.db,
        &InsertPluginReport {
            task_id: ctx.task.id,
            artifact_id: ctx.artifact.id,
            job_id: Some(ctx.job.id),
            report_path: &report_path,
            plugin_name,
            display_name: report.plugin.display_name.as_deref(),
            plugin_version: &report.plugin.version,
            classification: report
                .verdict
                .as_ref()
                .map(|v| sdk_classification(v.classification)),
            score: report.verdict.as_ref().and_then(|v| v.score.map(i16::from)),
            confidence: report
                .verdict
                .as_ref()
                .and_then(|v| v.confidence.map(sdk_confidence)),
            labels: &labels,
            indicators: &indicators,
            ttps: &ttps,
            summary: report.summary.as_deref(),
            section_count: i32::try_from(report.sections.len()).unwrap_or(i32::MAX),
            artifact_count: i32::try_from(artifact_count).unwrap_or(i32::MAX),
        },
    )
    .await?;
    summary.had_report = true;
    Ok(())
}

/// `data`, a report that decoded as [`Report`], without its top-level
/// `verdict`. Edited as JSON, so fields this build does not know survive.
fn without_verdict(data: &[u8]) -> Vec<u8> {
    let mut fields: Map<String, Value> =
        serde_json::from_slice(data).expect("a decoded report is a JSON object");
    fields.remove("verdict");
    serde_json::to_vec(&fields).expect("a JSON object serializes")
}

async fn ingest_shared(
    core: &OrchestratorCore,
    ctx: &IngestContext,
    data: &[u8],
    summary: &mut IngestSummary,
) -> Result<()> {
    let Ok(Value::Object(update)) = serde_json::from_slice::<Value>(data) else {
        warn!(
            task_id = ctx.task.id,
            job_id = ctx.job.id,
            "malbox.shared is not a JSON object, ignored"
        );
        return Ok(());
    };
    let mut tx = core.db.begin().await?;
    let mut current =
        match artifacts::fetch_task_shared_data_for_update(&mut *tx, ctx.task.id).await? {
            Value::Object(m) => m,
            _ => Map::new(),
        };
    let changed = merge_shared(&mut current, update);
    if !changed.is_empty() {
        artifacts::set_task_shared_data(&mut *tx, ctx.task.id, &Value::Object(current)).await?;
    }
    tx.commit().await?;
    for k in changed {
        if !summary.changed_shared_keys.contains(&k) {
            summary.changed_shared_keys.push(k);
        }
    }
    Ok(())
}

async fn ingest_artifact(
    core: &OrchestratorCore,
    ctx: &IngestContext,
    plugin_name: &str,
    output: PluginOutput,
    summary: &mut IngestSummary,
) -> Result<()> {
    let meta = output.artifact.unwrap_or(ArtifactMeta {
        relation: ArtifactRelation::Output,
        analyze: false,
        allow_dynamic_recursion: false,
    });
    let name = edge_name(&output.result_name);
    let data = output.data;
    let size = i64::try_from(data.len()).unwrap_or(i64::MAX);

    let identifier = Arc::clone(&core.identifier);
    let id_name = name.clone();
    let (data, sha256, ident) = tokio::task::spawn_blocking(move || {
        let sha256 = hashing::get_sha256(&data);
        let ident = identifier.identify(&data, Some(&id_name));
        (data, sha256, ident)
    })
    .await
    .map_err(|e| SchedulerError::Internal(format!("identification task failed: {e}")))?;

    // The task row stays locked until commit, so concurrent jobs of this
    // task check `max_total_bytes` one at a time.
    let mut tx = core.db.begin().await?;
    let used = artifacts::lock_task_artifact_bytes(&mut tx, ctx.task.id).await?;
    let over_budget = used.saturating_add(size) > ctx.task.max_total_bytes;
    let storage_path = if over_budget {
        None
    } else {
        Some(core.blobs.put_sample(&sha256, Bytes::from(data)).await?)
    };
    let (state, drop_reason) = if over_budget {
        summary.budget_limited = true;
        ("dropped", Some("max_total_bytes"))
    } else {
        ("stored", None)
    };

    let trace_json = serde_json::to_value(&ident.trace).ok();
    let conn = &mut *tx;
    let (child, created) = artifacts::insert_or_get_artifact(
        &mut *conn,
        &NewArtifact {
            task_id: ctx.task.id,
            sha256: &sha256,
            size_bytes: size,
            storage_path: storage_path.as_deref(),
            analyze: false,
            sample_id: None,
            depth: ctx.artifact.depth + 1,
            artifact_type: &ident.artifact_type,
            mime: &ident.mime,
            state,
            drop_reason,
            priority: ctx.artifact.priority,
            analyze_requested: meta.analyze,
            dynamic_recursion_bypass: meta.allow_dynamic_recursion,
            identification: trace_json.as_ref(),
        },
    )
    .await?;
    let newly_requested = !created && meta.analyze && !child.analyze_requested;
    if !created && meta.analyze {
        artifacts::set_analyze_requested(&mut *conn, child.id, meta.allow_dynamic_recursion)
            .await?;
    }
    artifacts::insert_edge(
        &mut *conn,
        ctx.task.id,
        ctx.artifact.id,
        child.id,
        meta.relation.as_str(),
        Some(ctx.job.id),
        Some(plugin_name),
        Some(&name),
    )
    .await?;
    tx.commit().await?;

    if (created || newly_requested) && !summary.new_artifacts.contains(&child.id) {
        summary.new_artifacts.push(child.id);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(v: &Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn without_verdict_keeps_unknown_fields() {
        let data = json!({
            "plugin": {"name": "p", "version": "1"},
            "verdict": {"classification": "malicious"},
            "future_field": [1]
        });
        let stripped = without_verdict(&serde_json::to_vec(&data).unwrap());
        assert_eq!(
            serde_json::from_slice::<Value>(&stripped).unwrap(),
            json!({"plugin": {"name": "p", "version": "1"}, "future_field": [1]})
        );
    }

    #[test]
    fn shared_arrays_union_in_order() {
        let mut cur = obj(&json!({"passwords": ["a", "b"]}));
        let changed = merge_shared(&mut cur, obj(&json!({"passwords": ["b", "c"]})));
        assert_eq!(changed, vec!["passwords"]);
        assert_eq!(cur["passwords"], json!(["a", "b", "c"]));
    }

    #[test]
    fn shared_unchanged_value_not_reported() {
        let mut cur = obj(&json!({"passwords": ["x"], "k": 1}));
        let changed = merge_shared(&mut cur, obj(&json!({"passwords": ["x"], "k": 1})));
        assert_eq!(changed, Vec::<String>::new());
    }

    #[test]
    fn shared_scalars_overwrite() {
        let mut cur = obj(&json!({"k": 1, "a": [1]}));
        let mut changed = merge_shared(&mut cur, obj(&json!({"k": 2, "a": "s", "new": true})));
        // Key order follows serde_json's Map, which `preserve_order` (enabled
        // workspace-wide by yara-x) switches from sorted to insertion order.
        changed.sort_unstable();
        assert_eq!(changed, vec!["a", "k", "new"]);
        assert_eq!(cur, obj(&json!({"k": 2, "a": "s", "new": true})));
    }

    #[test]
    fn summary_merge() {
        let mut a = IngestSummary {
            new_artifacts: vec![1],
            discarded: 1,
            ..Default::default()
        };
        a.merge(IngestSummary {
            new_artifacts: vec![1, 2],
            had_report: true,
            changed_shared_keys: vec!["k".into()],
            drop_requested: true,
            discarded: 2,
            invalid_report: Some("bad".into()),
            budget_limited: true,
        });
        assert_eq!(a.new_artifacts, vec![1, 2]);
        assert!(a.had_report && a.drop_requested && a.budget_limited);
        assert_eq!(a.discarded, 3);
        assert_eq!(
            a.discard_message().as_deref(),
            Some("3 artifacts discarded: max_artifacts_per_job reached")
        );
        assert_eq!(a.invalid_report.as_deref(), Some("bad"));
    }

    fn output(name: &str, format: OutputFormat, artifact: Option<ArtifactMeta>) -> PluginOutput {
        PluginOutput {
            result_name: name.into(),
            data: b"{}".to_vec(),
            format,
            artifact,
        }
    }

    #[test]
    fn reserved_names_from_samples_are_artifacts() {
        let meta = ArtifactMeta {
            relation: ArtifactRelation::Extracted,
            analyze: true,
            allow_dynamic_recursion: false,
        };
        for name in [DROP_RESULT_NAME, SHARED_RESULT_NAME, REPORT_RESULT_NAME] {
            // Archive entry pushed via push_artifact.
            assert!(is_artifact(&output(name, OutputFormat::Json, Some(meta))));
            // Auto-collected file without a rule: a plain byte result.
            assert!(is_artifact(&output(name, OutputFormat::Bytes, None)));
            // The SDK's own control result.
            assert!(!is_artifact(&output(name, OutputFormat::Json, None)));
        }
    }

    #[test]
    fn edge_name_strips_nul_and_caps_length() {
        assert_eq!(edge_name("a\0b"), "ab");
        let long = "é".repeat(MAX_EDGE_NAME_CHARS + 10);
        assert_eq!(edge_name(&long).chars().count(), MAX_EDGE_NAME_CHARS);
    }
}
