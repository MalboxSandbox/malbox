//! The only writer of job outputs: reports, shared data, drop requests and
//! artifacts.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use malbox_database::PgConnection;
use malbox_database::outcome::{DropReason, JobGap};
use malbox_database::repositories::artifacts::{self, NewArtifact, TaskArtifact};
use malbox_database::repositories::job_logs::{self, LogFormat, NewJobLog};
use malbox_database::repositories::jobs::{self, Job};
use malbox_database::repositories::plugin_reports::{
    self, DbClassification, DbConfidence, InsertPluginReport,
};
use malbox_database::repositories::tasks::Task;
use malbox_plugin_core::artifact::{ArtifactMeta, ArtifactRelation};
use malbox_plugin_core::manifest::Stage;
use malbox_plugin_core::report::{
    Classification, Confidence, Gap, GapCode, MIN_SUPPORTED_SCHEMA_VERSION, Report, SCHEMA_VERSION,
};
use malbox_plugin_core::{
    ANSWERS_RESULT_NAME, DROP_RESULT_NAME, REPORT_RESULT_NAME, SHARED_RESULT_NAME,
};
use malbox_plugin_manager::manager::handle::{OutputFormat, PluginOutput};
use malbox_utils::hashing;
use serde_json::{Map, Value};
use tracing::warn;

use crate::OrchestratorCore;
use crate::error::{Result, SchedulerError};
use crate::gaps::declared_gaps;
use crate::params::SubmissionParams;
use crate::policy::{ArtifactFacts, ArtifactPolicy, Decision, Disposition};

pub(crate) struct IngestContext {
    pub(crate) task: Task,
    /// The task's parsed `params`.
    pub(crate) params: SubmissionParams,
    pub(crate) job: Job,
    /// The job's input artifact.
    pub(crate) artifact: TaskArtifact,
    /// The task's compiled `params.artifact_rules`.
    pub(crate) policy: ArtifactPolicy,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct IngestSummary {
    /// Artifacts created, or whose analysis was newly requested.
    pub(crate) new_artifacts: Vec<i64>,
    /// Plugins whose report was stored.
    pub(crate) reported: Vec<String>,
    pub(crate) changed_shared_keys: Vec<String>,
    pub(crate) drop_requested: bool,
    /// What the plugins' results are missing.
    pub(crate) gaps: Vec<JobGap>,
    pub(crate) invalid_report: Option<String>,
    /// Some artifact was kept without its blob (`max_total_bytes` spent or
    /// an artifact rule discarded it): the outputs depend on this task.
    pub(crate) task_dependent: bool,
}

impl IngestSummary {
    /// Fold another plugin's summary (detonations ingest per plugin).
    pub(crate) fn merge(&mut self, other: IngestSummary) {
        for id in other.new_artifacts {
            if !self.new_artifacts.contains(&id) {
                self.new_artifacts.push(id);
            }
        }
        self.reported.extend(other.reported);
        for k in other.changed_shared_keys {
            if !self.changed_shared_keys.contains(&k) {
                self.changed_shared_keys.push(k);
            }
        }
        self.drop_requested |= other.drop_requested;
        self.gaps.extend(other.gaps);
        self.task_dependent |= other.task_dependent;
        if self.invalid_report.is_none() {
            self.invalid_report = other.invalid_report;
        }
    }
}

pub(crate) fn sdk_classification(c: Classification) -> DbClassification {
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
/// Most gaps stored of one plugin's report.
pub(crate) const MAX_REPORT_GAPS: usize = 64;
/// Longest text stored in each field of a gap.
const MAX_GAP_CHARS: usize = 500;

/// Control results (`report`, `malbox.shared`, `malbox.drop`) are JSON
/// without artifact metadata. Names are not enough: they can come from the
/// sample (an archive entry or dropped file called `malbox.drop`), and those
/// outputs are artifacts.
fn is_control(o: &PluginOutput, name: &str) -> bool {
    !o.log && o.artifact.is_none() && o.format == OutputFormat::Json && o.result_name == name
}

pub(crate) fn is_report(o: &PluginOutput) -> bool {
    is_control(o, REPORT_RESULT_NAME)
}

/// The answers of an indicator connector.
pub(crate) fn is_answers(o: &PluginOutput) -> bool {
    is_control(o, ANSWERS_RESULT_NAME)
}

fn is_artifact(o: &PluginOutput) -> bool {
    !o.log
        && !is_report(o)
        && !is_control(o, SHARED_RESULT_NAME)
        && !is_control(o, DROP_RESULT_NAME)
}

/// The logs of one plugin a run did not store whole.
#[derive(Debug, Default)]
struct LostLogs {
    /// Cut short, by the budget or by their producer.
    cut: u64,
    /// Not stored at all.
    dropped: u64,
    /// Whether the budget cut or dropped any of them.
    over_budget: bool,
}

/// Bytes of logs a job run may still store, and what did not fit.
#[derive(Debug)]
pub(crate) struct LogBudget {
    remaining: u64,
    /// By plugin name.
    lost: BTreeMap<String, LostLogs>,
}

impl LogBudget {
    pub(crate) fn new(bytes: u64) -> Self {
        Self {
            remaining: bytes,
            lost: BTreeMap::new(),
        }
    }

    /// One gap per plugin with logs that were cut short or not stored.
    pub(crate) fn into_gaps(self) -> impl Iterator<Item = JobGap> {
        self.lost.into_iter().map(|(plugin, lost)| {
            let message = match (lost.cut, lost.dropped) {
                (cut, 0) => format!("{} cut short", logs(cut)),
                (0, dropped) => format!("{} not stored", logs(dropped)),
                (cut, dropped) => format!("{} cut short, {dropped} not stored", logs(cut)),
            };
            let mut gap = Gap::new(GapCode::LogLimit, message).count(lost.cut + lost.dropped);
            if lost.over_budget {
                gap = gap.setting("max_job_log_bytes");
            }
            JobGap { plugin, gap }
        })
    }
}

fn logs(n: u64) -> String {
    if n == 1 {
        "1 log".to_owned()
    } else {
        format!("{n} logs")
    }
}

/// One log of a job, as a plugin pushed it or a guest streamed it.
pub(crate) struct LogInput<'a> {
    /// Plugin that produced the log.
    pub(crate) plugin: &'a str,
    /// Name of the log.
    pub(crate) name: &'a str,
    /// The log's bytes.
    pub(crate) data: Vec<u8>,
    /// Format the producer declared; JSON is kept only when it parses.
    pub(crate) format: OutputFormat,
    /// Whether the producer already cut the log short.
    pub(crate) truncated: bool,
}

/// A log as it is stored, after [`fit_log`].
#[derive(Debug, PartialEq)]
struct FittedLog {
    data: Vec<u8>,
    format: LogFormat,
    /// Cut short by the budget.
    truncated: bool,
}

/// The stored bytes, format and truncation of a log declared as `declared`
/// when `remaining` bytes may be stored; `None` when that is none.
fn fit_log(mut data: Vec<u8>, declared: OutputFormat, remaining: u64) -> Option<FittedLog> {
    if remaining == 0 {
        return None;
    }
    let utf8 = std::str::from_utf8(&data).ok();
    let text = utf8.is_some();
    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let (format, truncated) = if len <= remaining {
        let json = declared == OutputFormat::Json
            && serde_json::from_slice::<serde::de::IgnoredAny>(&data).is_ok();
        let format = if json {
            LogFormat::Json
        } else if text {
            LogFormat::Text
        } else {
            LogFormat::Bytes
        };
        (format, false)
    } else {
        // `remaining` < `data.len()`, so it fits a usize.
        let cut = usize::try_from(remaining).unwrap_or(usize::MAX);
        let cut = utf8.map_or(cut, |s| s.floor_char_boundary(cut));
        data.truncate(cut);
        // Truncated JSON is no longer JSON.
        let format = if text {
            LogFormat::Text
        } else {
            LogFormat::Bytes
        };
        (format, true)
    };
    Some(FittedLog {
        data,
        format,
        truncated,
    })
}

/// Store one log of the job, charged to `logs`. Logs are diagnostics: a log
/// the budget has no room for, or that cannot be stored, is dropped with a
/// warning and counted in `logs`, and never fails the job.
pub(crate) async fn ingest_log(
    core: &OrchestratorCore,
    ctx: &IngestContext,
    log: LogInput<'_>,
    logs: &mut LogBudget,
) {
    let (plugin_name, name) = (log.plugin, log.name);
    if let Err(e) = store_log(core, ctx, log, logs).await {
        warn!(
            task_id = ctx.task.id,
            job_id = ctx.job.id,
            plugin_name,
            name,
            error = %e,
            "job log not stored"
        );
        logs.lost.entry(plugin_name.to_owned()).or_default().dropped += 1;
    }
}

async fn store_log(
    core: &OrchestratorCore,
    ctx: &IngestContext,
    log: LogInput<'_>,
    logs: &mut LogBudget,
) -> Result<()> {
    let LogInput {
        plugin: plugin_name,
        name,
        data,
        format: declared,
        truncated: already_truncated,
    } = log;
    // Validating and hashing can take a while for large logs.
    let remaining = logs.remaining;
    let fitted = tokio::task::spawn_blocking(move || {
        fit_log(data, declared, remaining).map(|f| {
            let sha256 = hashing::get_sha256(&f.data);
            (f, sha256)
        })
    })
    .await
    .map_err(|e| SchedulerError::Internal(format!("job log task failed: {e}")))?;
    let Some((fitted, sha256)) = fitted else {
        let lost = logs.lost.entry(plugin_name.to_owned()).or_default();
        lost.dropped += 1;
        lost.over_budget = true;
        warn!(
            task_id = ctx.task.id,
            job_id = ctx.job.id,
            plugin_name,
            name,
            "job log dropped: max_job_log_bytes reached"
        );
        return Ok(());
    };
    let stored = u64::try_from(fitted.data.len()).unwrap_or(u64::MAX);
    logs.remaining = logs.remaining.saturating_sub(stored);
    let truncated = fitted.truncated || already_truncated;
    let size_bytes = i64::try_from(fitted.data.len()).unwrap_or(i64::MAX);
    let storage_key = core
        .blobs
        .put_job_log(ctx.task.id, ctx.job.id, &sha256, Bytes::from(fitted.data))
        .await?;
    job_logs::insert_job_log(
        &core.db,
        &NewJobLog {
            task_id: ctx.task.id,
            job_id: ctx.job.id,
            attempt: ctx.job.attempts,
            plugin_name,
            name: &edge_name(name),
            format: fitted.format,
            size_bytes,
            truncated,
            storage_key: &storage_key,
        },
    )
    .await?;
    if truncated {
        let lost = logs.lost.entry(plugin_name.to_owned()).or_default();
        lost.cut += 1;
        lost.over_budget |= fitted.truncated;
    }
    Ok(())
}

/// `text` as stored: Postgres rejects NUL, and what plugins send is
/// unbounded.
fn stored_text(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| *c != '\0')
        .take(max_chars)
        .collect()
}

/// Edge name as stored.
fn edge_name(name: &str) -> String {
    stored_text(name, MAX_EDGE_NAME_CHARS)
}

/// `gap` of `plugin` as stored, each text cut to [`MAX_GAP_CHARS`].
pub(crate) fn stored_gap(plugin: String, gap: &Gap) -> JobGap {
    let clip = |text: &str| stored_text(text, MAX_GAP_CHARS);
    JobGap {
        plugin,
        gap: Gap {
            code: gap.code,
            message: clip(&gap.message),
            count: gap.count,
            setting: gap.setting.as_deref().map(clip),
            source: gap.source.as_deref().map(clip),
            section: gap.section.as_deref().map(clip),
        },
    }
}

/// What `report` of `plugin` is missing, as stored: the first
/// [`MAX_REPORT_GAPS`] gaps.
fn report_gaps(plugin: &str, report: &Report) -> Vec<JobGap> {
    declared_gaps(report)
        .take(MAX_REPORT_GAPS)
        .map(|gap| stored_gap(plugin.to_owned(), &gap))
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
    logs: &mut LogBudget,
) -> Result<IngestSummary> {
    let mut summary = IngestSummary::default();
    let per_job_cap = usize::try_from(core.settings.max_artifacts_per_job).unwrap_or(usize::MAX);
    let artifact_count = outputs
        .iter()
        .filter(|o| is_artifact(o))
        .count()
        .min(per_job_cap);
    let mut ingested = 0usize;
    let mut discarded = 0u64;

    for output in outputs {
        if output.log {
            let log = LogInput {
                plugin: plugin_name,
                name: &output.result_name,
                data: output.data,
                format: output.format,
                truncated: false,
            };
            ingest_log(core, ctx, log, logs).await;
        } else if is_report(&output) {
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
            discarded += 1;
        } else {
            ingested += 1;
            ingest_artifact(core, ctx, plugin_name, output, &mut summary).await?;
        }
    }
    if discarded > 0 {
        let files = if discarded == 1 { "file" } else { "files" };
        summary.gaps.push(JobGap {
            plugin: plugin_name.to_owned(),
            gap: Gap::new(
                GapCode::FileLimit,
                format!("{discarded} {files} not stored: at most {per_job_cap} are kept per job"),
            )
            .count(discarded)
            .setting("max_artifacts_per_job"),
        });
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

    match record_report(
        core,
        ctx,
        plugin_name,
        &report,
        &report_path,
        artifact_count,
    )
    .await
    {
        Ok(replaced) => discard_reports(core, replaced).await,
        Err(e) => {
            discard_reports(core, [report_path]).await;
            return Err(e);
        }
    }
    summary.reported.push(plugin_name.to_owned());
    // A plugin's last report replaces its earlier ones.
    summary.gaps = report_gaps(plugin_name, &report);
    Ok(())
}

/// Delete the stored reports at `paths` that no row points to anymore.
/// Failures leave the files behind.
pub(crate) async fn discard_reports(
    core: &OrchestratorCore,
    paths: impl IntoIterator<Item = String>,
) {
    for path in paths {
        let deleted = match plugin_reports::is_report_path_used(&core.db, &path).await {
            Ok(true) => continue,
            Ok(false) => core.blobs.delete_report(&path).await.map_err(Into::into),
            Err(e) => Err(SchedulerError::from(e)),
        };
        if let Err(e) = deleted {
            warn!(path, error = %e, "failed to delete a replaced report");
        }
    }
}

/// Store the row and the sightings of `report`, whose file is at
/// `report_path`. Returns the path of the report it replaced.
async fn record_report(
    core: &OrchestratorCore,
    ctx: &IngestContext,
    plugin_name: &str,
    report: &Report,
    report_path: &str,
    artifact_count: usize,
) -> Result<Option<String>> {
    let labels: Vec<String> = report
        .verdict
        .as_ref()
        .map(|v| v.labels.clone())
        .unwrap_or_default();
    let indicators = serde_json::to_value(&report.indicators).unwrap_or_default();
    let ttps = serde_json::to_value(&report.ttps).unwrap_or_default();
    // The report and its sightings commit together.
    let mut tx = core.db.begin().await?;
    let replaced = plugin_reports::lock_report_path(&mut tx, ctx.artifact.id, plugin_name).await?;
    let stored_report = plugin_reports::upsert_plugin_report(
        &mut *tx,
        &InsertPluginReport {
            task_id: ctx.task.id,
            artifact_id: ctx.artifact.id,
            job_id: Some(ctx.job.id),
            report_path,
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
    crate::enrichment::record_sightings(
        &mut tx,
        stored_report.id,
        ctx.task.id,
        ctx.artifact.sample_id,
        &report.indicators,
        time::OffsetDateTime::now_utc(),
    )
    .await?;
    tx.commit().await?;
    Ok(replaced)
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

/// Headers of the recordings the collector plugins push as telemetry, and the
/// types that route them to their analyser.
const RECORDING_TYPES: [(&[u8], &str); 2] = [
    (b"MBXRSTL\x01", "metadata/sandbox/rustinel-recording"),
    (b"MBXCAPE\x01", "metadata/sandbox/cape-logs"),
];

/// Type of a collector's recording; `None` for any other artifact. The header
/// alone proves nothing, since a sample can drop a file that starts with it.
fn recording_type(relation: ArtifactRelation, data: &[u8]) -> Option<&'static str> {
    if relation != ArtifactRelation::Telemetry {
        return None;
    }
    RECORDING_TYPES
        .iter()
        .find(|(header, _)| data.starts_with(header))
        .map(|&(_, artifact_type)| artifact_type)
}

/// What an artifact was found to be.
struct TypedArtifact {
    artifact_type: String,
    mime: String,
    /// How identification decided; `None` for recordings, which skip it.
    trace: Option<Value>,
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
    let (data, sha256, typed) = tokio::task::spawn_blocking(move || {
        let sha256 = hashing::get_sha256(&data);
        let typed = if let Some(artifact_type) = recording_type(meta.relation, &data) {
            TypedArtifact {
                artifact_type: artifact_type.to_owned(),
                mime: "application/octet-stream".to_owned(),
                trace: None,
            }
        } else {
            let ident = identifier.identify(&data, Some(&id_name));
            TypedArtifact {
                trace: serde_json::to_value(&ident.trace).ok(),
                artifact_type: ident.artifact_type,
                mime: ident.mime,
            }
        };
        (data, sha256, typed)
    })
    .await
    .map_err(|e| SchedulerError::Internal(format!("identification task failed: {e}")))?;

    let decision = ctx.policy.decide(&ArtifactFacts {
        relation: meta.relation.as_str(),
        source: Some(plugin_name),
        name: Some(&name),
        artifact_type: &typed.artifact_type,
        depth: ctx.artifact.depth + 1,
        size_bytes: size,
        requested: meta.analyze,
    });
    let discard = decision.disposition == Disposition::Discard;

    // The task row stays locked until commit, so concurrent jobs of this
    // task check `max_total_bytes` one at a time.
    let mut tx = core.db.begin().await?;
    let used = artifacts::lock_task_artifact_bytes(&mut tx, ctx.task.id).await?;
    let over_budget = !discard && used.saturating_add(size) > ctx.task.max_total_bytes;
    let storage_path = if discard || over_budget {
        summary.task_dependent = true;
        None
    } else {
        Some(core.blobs.put_sample(&sha256, Bytes::from(data)).await?)
    };
    let blob = match &storage_path {
        Some(path) => Blob::Stored(path),
        None if discard => Blob::Missing(DropReason::Discarded),
        None => Blob::Missing(DropReason::MaxTotalBytes),
    };

    let revisit = record_child(
        &mut tx,
        &NewChild {
            parent: &ctx.artifact,
            sha256: &sha256,
            size_bytes: size,
            blob,
            artifact_type: &typed.artifact_type,
            mime: &typed.mime,
            identification: typed.trace.as_ref(),
            decision,
            bypass: meta.allow_dynamic_recursion,
            relation: meta.relation.as_str(),
            source_job_id: ctx.job.id,
            source_plugin: Some(plugin_name),
            name: Some(&name),
            plugin_analyze: meta.analyze,
        },
    )
    .await?;
    tx.commit().await?;

    if let Some(id) = revisit
        && !summary.new_artifacts.contains(&id)
    {
        summary.new_artifacts.push(id);
    }
    Ok(())
}

/// Whether a child's blob was stored.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Blob<'a> {
    /// Stored at this path, relative to the data directory.
    Stored(&'a str),
    /// Not stored, for this reason.
    Missing(DropReason),
}

/// A job's child artifact and the edge leading to it, as [`record_child`]
/// writes them.
pub(crate) struct NewChild<'a> {
    /// The job's input artifact.
    pub(crate) parent: &'a TaskArtifact,
    pub(crate) sha256: &'a str,
    pub(crate) size_bytes: i64,
    pub(crate) blob: Blob<'a>,
    pub(crate) artifact_type: &'a str,
    pub(crate) mime: &'a str,
    pub(crate) identification: Option<&'a Value>,
    /// What the artifact rules decided for this edge.
    pub(crate) decision: Decision,
    /// Whether dynamic analysis may run despite the recursion limit.
    pub(crate) bypass: bool,
    pub(crate) relation: &'a str,
    pub(crate) source_job_id: i64,
    pub(crate) source_plugin: Option<&'a str>,
    pub(crate) name: Option<&'a str>,
    /// The emitting plugin's own analyze flag.
    pub(crate) plugin_analyze: bool,
}

/// Insert or update a job's child and its edge. Returns the child id when
/// admission must look at it again: it was created, gained its blob, or its
/// analysis was newly requested.
pub(crate) async fn record_child(conn: &mut PgConnection, c: &NewChild<'_>) -> Result<Option<i64>> {
    let analyze = c.decision.disposition == Disposition::Analyze;
    let (storage_path, state, drop_reason) = match c.blob {
        Blob::Stored(path) => (Some(path), "stored", None),
        Blob::Missing(reason) => (None, "dropped", Some(reason)),
    };
    let parent = c.parent;
    let (child, created) = artifacts::insert_or_get_artifact(
        &mut *conn,
        &NewArtifact {
            task_id: parent.task_id,
            sha256: c.sha256,
            size_bytes: c.size_bytes,
            storage_path,
            analyze: false,
            sample_id: None,
            depth: parent.depth + 1,
            artifact_type: c.artifact_type,
            mime: c.mime,
            state,
            drop_reason,
            priority: parent.priority,
            analyze_requested: analyze,
            dynamic_recursion_bypass: c.bypass,
            artifact_rule: c.decision.rule,
            identification: c.identification,
        },
    )
    .await?;
    let mut revisit = created;
    if !created {
        if let Some(path) = storage_path
            && child.storage_path.is_none()
        {
            revisit |= artifacts::attach_artifact_blob(&mut *conn, child.id, path).await?;
        }
        if analyze {
            revisit |= !child.analyze_requested;
            artifacts::set_analyze_requested(&mut *conn, child.id, c.bypass, c.decision.rule)
                .await?;
        }
    }
    artifacts::insert_edge(
        &mut *conn,
        parent.task_id,
        parent.id,
        child.id,
        c.relation,
        Some(c.source_job_id),
        c.source_plugin,
        c.name,
        c.plugin_analyze,
    )
    .await?;
    Ok(revisit.then_some(child.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(v: &Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn only_telemetry_is_typed_as_a_recording() {
        for (data, artifact_type) in [
            (
                &b"MBXRSTL\x01data"[..],
                "metadata/sandbox/rustinel-recording",
            ),
            (b"MBXCAPE\x01data", "metadata/sandbox/cape-logs"),
        ] {
            assert_eq!(
                recording_type(ArtifactRelation::Telemetry, data),
                Some(artifact_type)
            );
            assert_eq!(recording_type(ArtifactRelation::Dropped, data), None);
        }
        assert_eq!(recording_type(ArtifactRelation::Telemetry, b"other"), None);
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
        let gap = |plugin: &str| JobGap {
            plugin: plugin.into(),
            gap: Gap::new(GapCode::FileLimit, "files left out"),
        };
        let mut a = IngestSummary {
            new_artifacts: vec![1],
            gaps: vec![gap("a")],
            ..Default::default()
        };
        a.merge(IngestSummary {
            new_artifacts: vec![1, 2],
            reported: vec!["b".into()],
            changed_shared_keys: vec!["k".into()],
            drop_requested: true,
            gaps: vec![gap("b")],
            invalid_report: Some("bad".into()),
            task_dependent: true,
        });
        assert_eq!(a.new_artifacts, vec![1, 2]);
        assert!(a.drop_requested && a.task_dependent);
        assert_eq!(a.reported, ["b"]);
        assert_eq!(a.gaps, [gap("a"), gap("b")]);
        assert_eq!(a.invalid_report.as_deref(), Some("bad"));
    }

    fn output(name: &str, format: OutputFormat, artifact: Option<ArtifactMeta>) -> PluginOutput {
        PluginOutput {
            result_name: name.into(),
            data: b"{}".to_vec(),
            format,
            artifact,
            log: false,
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
    fn log_outputs_are_neither_control_nor_artifacts() {
        let log = PluginOutput {
            log: true,
            ..output(REPORT_RESULT_NAME, OutputFormat::Json, None)
        };
        assert!(!is_report(&log));
        assert!(!is_artifact(&log));
    }

    /// A log stored whole.
    fn kept(data: &[u8], format: LogFormat) -> FittedLog {
        FittedLog {
            data: data.to_vec(),
            format,
            truncated: false,
        }
    }

    /// A log cut short to `data`.
    fn cut(data: &[u8], format: LogFormat) -> FittedLog {
        FittedLog {
            data: data.to_vec(),
            format,
            truncated: true,
        }
    }

    #[test]
    fn fit_log_keeps_what_fits_exactly() {
        let status = br#"{"ok":true}"#;
        assert_eq!(
            fit_log(status.to_vec(), OutputFormat::Json, 11),
            Some(kept(status, LogFormat::Json))
        );
    }

    #[test]
    fn declared_json_that_does_not_parse_is_text() {
        assert_eq!(
            fit_log(b"{not json".to_vec(), OutputFormat::Json, 64),
            Some(kept(b"{not json", LogFormat::Text))
        );
        assert_eq!(
            fit_log(vec![0xff], OutputFormat::Json, 64),
            Some(kept(&[0xff], LogFormat::Bytes))
        );
    }

    #[test]
    fn truncated_json_becomes_text() {
        assert_eq!(
            fit_log(br#"{"ok":true}"#.to_vec(), OutputFormat::Json, 4),
            Some(cut(b"{\"ok", LogFormat::Text))
        );
    }

    #[test]
    fn truncation_does_not_split_a_char() {
        assert_eq!(
            fit_log("aé".as_bytes().to_vec(), OutputFormat::Bytes, 2),
            Some(cut(b"a", LogFormat::Text))
        );
    }

    #[test]
    fn non_utf8_logs_stay_bytes() {
        assert_eq!(
            fit_log(vec![0xff, 0xfe], OutputFormat::Bytes, 10),
            Some(kept(&[0xff, 0xfe], LogFormat::Bytes))
        );
        assert_eq!(
            fit_log(vec![0xff; 20], OutputFormat::Bytes, 8),
            Some(cut(&[0xff; 8], LogFormat::Bytes))
        );
    }

    #[test]
    fn spent_budget_keeps_nothing() {
        assert_eq!(fit_log(b"x".to_vec(), OutputFormat::Bytes, 0), None);
    }

    #[test]
    fn only_a_log_limit_reached_by_the_job_names_the_setting() {
        let mut budget = LogBudget::new(0);
        budget.lost.insert(
            "mon".into(),
            LostLogs {
                cut: 1,
                dropped: 2,
                over_budget: true,
            },
        );
        budget.lost.insert(
            "net".into(),
            LostLogs {
                cut: 1,
                ..Default::default()
            },
        );
        let gaps: Vec<JobGap> = budget.into_gaps().collect();
        assert_eq!(
            gaps.iter()
                .map(|g| (
                    g.gap.message.as_str(),
                    g.gap.count,
                    g.gap.setting.as_deref()
                ))
                .collect::<Vec<_>>(),
            [
                (
                    "1 log cut short, 2 not stored",
                    Some(3),
                    Some("max_job_log_bytes")
                ),
                ("1 log cut short", Some(1), None),
            ]
        );
    }

    #[test]
    fn declared_gaps_are_bounded_and_storable() {
        use malbox_plugin_core::report::ReportBuilder;

        let mut builder = ReportBuilder::new("p", "1");
        for _ in 0..MAX_REPORT_GAPS + 5 {
            builder = builder.gap(
                Gap::new(GapCode::EventLimit, "é\0".repeat(MAX_GAP_CHARS + 1)).section("a\0b"),
            );
        }
        let gaps = report_gaps("p", &builder.build());
        assert_eq!(gaps.len(), MAX_REPORT_GAPS);
        assert_eq!(gaps[0].plugin, "p");
        assert_eq!(gaps[0].gap.message, "é".repeat(MAX_GAP_CHARS));
        assert_eq!(gaps[0].gap.section.as_deref(), Some("ab"));
    }

    #[test]
    fn edge_name_strips_nul_and_caps_length() {
        assert_eq!(edge_name("a\0b"), "ab");
        let long = "é".repeat(MAX_EDGE_NAME_CHARS + 10);
        assert_eq!(edge_name(&long).chars().count(), MAX_EDGE_NAME_CHARS);
    }
}
