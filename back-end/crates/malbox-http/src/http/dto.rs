//! Shared response DTOs for the task and sample surfaces.
//!
//! These replace the previously-duplicated `SampleInfo` (x3), `TaskResponse`
//! (x2), and `SinglePluginReportResponse` (x2) structs. Task and sample reports
//! serialize the same `ReportBody` (flattened) under different subject keys.

use malbox_database::PgPool;
use malbox_database::repositories::artifacts::fetch_root_artifact_ids;
use malbox_database::repositories::samples::{SampleEntity, fetch_sample_by_id};
use malbox_database::repositories::tasks::{Task, TaskVisibility};
use malbox_database::utc_rfc3339;
use malbox_plugin_core::report::{Indicator, Ttp};
use malbox_scheduler::aggregate::ReportRollup;
use malbox_scheduler::gaps::TaskGap;
use serde::Serialize;
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::http::Result;
use crate::http::gaps::{JobOutcome, TaskGapSchema, fetch_task_gaps};
use crate::http::report_service::ArtifactLink;

/// A stored sample file: its size, type description and digests.
// `Clone` so the task-list batch loader can attach one sample to several tasks.
#[derive(Serialize, Clone, utoipa::ToSchema)]
pub(crate) struct SampleDto {
    /// Sample id.
    pub id: i64,
    /// Size in bytes.
    pub file_size: i64,
    /// Human-readable file type description from libmagic, for example
    /// `PE32 executable (GUI) Intel 80386, for MS Windows`.
    pub file_type: String,
    /// MD5 digest, lowercase hex.
    pub md5: String,
    /// CRC-32 checksum, 8 lowercase hex digits.
    pub crc32: String,
    /// SHA-1 digest, lowercase hex.
    pub sha1: String,
    /// SHA-256 digest, lowercase hex. Identifies the sample in `/v1/samples/{sha256}`.
    pub sha256: String,
    /// SHA-512 digest, lowercase hex.
    pub sha512: String,
    /// ssdeep fuzzy hash.
    pub ssdeep: String,
}

impl From<SampleEntity> for SampleDto {
    fn from(s: SampleEntity) -> Self {
        SampleDto {
            id: s.id,
            file_size: s.file_size,
            file_type: s.file_type,
            md5: s.md5,
            crc32: s.crc32,
            sha1: s.sha1,
            sha256: s.sha256,
            sha512: s.sha512,
            ssdeep: s.ssdeep,
        }
    }
}

/// An analysis task.
// `sample`, `root_artifact_id` and `gaps` are attached by the handler, not by
// `From<Task>`.
#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct TaskDto {
    /// Task id.
    pub id: i32,
    /// Lifecycle status: `pending`, `running`, `completed`, `failed` or `canceled`.
    pub status: String,
    /// What was submitted, usually the sample's file name.
    pub target: String,
    /// Guest platform the task must run on (`windows` or `linux`); an empty
    /// string when none was requested.
    pub platform: String,
    /// Per-detonation timeout, in seconds.
    pub timeout: i64,
    /// Scheduling priority; higher runs first.
    pub priority: i64,
    /// Username of the submitter at submission time; a label, not an authority.
    pub owner: Option<String>,
    /// The user the task belongs to; `null` for tasks created before accounts existed.
    pub owner_id: Option<Uuid>,
    /// Who besides the owner sees the task.
    pub visibility: TaskVisibility,
    /// Machine the task must run on; `null` when any machine may be used.
    pub machine_id: Option<i32>,
    /// Plugins explicitly requested; empty means every routed plugin.
    pub plugins: Vec<String>,
    /// Tags given at submission; `null` when none were given.
    pub tags: Option<Vec<String>>,
    /// When the task was submitted, as an RFC 3339 timestamp in UTC.
    #[schema(format = DateTime, example = "2026-12-14T09:03:07.123456Z")]
    pub created_on: String,
    /// When the task first started running, as an RFC 3339 timestamp in UTC;
    /// `null` until then.
    #[schema(format = DateTime, example = "2026-12-14T09:03:12Z")]
    pub started_on: Option<String>,
    /// When the task finished, as an RFC 3339 timestamp in UTC; `null` while
    /// it is pending or running.
    #[schema(format = DateTime, example = "2026-12-14T09:08:40Z")]
    pub completed_on: Option<String>,
    /// The submission's analysis parameters as stored.
    #[schema(value_type = malbox_scheduler::SubmissionParams)]
    pub params: serde_json::Value,
    /// Plugins excluded at submission.
    pub excluded_plugins: Vec<String>,
    /// Effective maximum artifact depth below the root.
    pub max_depth: i32,
    /// Effective maximum number of analysed artifacts.
    pub max_artifacts: i32,
    /// Effective maximum number of detonations.
    pub max_detonations: i32,
    /// Number of failed jobs, excluding task connectors. Set when the task finishes.
    pub error_count: i32,
    /// Number of analysed artifacts. Set when the task finishes.
    pub artifact_count: i32,
    /// Whether the results are incomplete: data was cut off, lost or never
    /// collected, a job failed, or a limit or a cancel left work undone. Set
    /// when the task finishes; `gaps` says what is missing.
    pub partial: bool,
    /// What the results are missing; empty when nothing is. Omitted in task
    /// lists.
    #[schema(value_type = Option<Vec<TaskGapSchema>>)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gaps: Option<Vec<TaskGap>>,
    /// Task this one was promoted from; `null` for a direct submission.
    pub parent_task_id: Option<i32>,
    /// The task's verdict, set when the task finishes; `null` before that or
    /// when no plugin report carries a classification.
    pub verdict: Option<VerdictDto>,
    /// Id of the root artifact (the submitted sample); `null` if the task has none.
    pub root_artifact_id: Option<i64>,
    /// The submitted sample; omitted when the task has no sample.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample: Option<SampleDto>,
}

/// A task's verdict: the most severe classification any plugin report in the
/// artifact tree gave, with the score of the deciding report (on ties, the
/// higher score, then the lower artifact id).
#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct VerdictDto {
    /// `clean`, `unknown`, `suspicious` or `malicious`.
    pub classification: String,
    /// Threat score (0-100) of the deciding report; `null` when it has none.
    pub score: Option<i16>,
    /// Artifact the deciding report is about.
    pub artifact_id: Option<i64>,
}

impl From<Task> for TaskDto {
    fn from(t: Task) -> Self {
        TaskDto {
            id: t.id,
            status: t.status.as_str().to_string(),
            target: t.target,
            platform: t
                .platform
                .map(|p| format!("{p:?}").to_lowercase())
                .unwrap_or_default(),
            timeout: t.timeout,
            priority: t.priority,
            owner: t.owner,
            owner_id: t.owner_id,
            visibility: t.visibility,
            machine_id: t.machine_id,
            plugins: t.plugins,
            tags: t.tags,
            created_on: utc_rfc3339::format(t.created_on),
            started_on: t.started_on.map(utc_rfc3339::format),
            completed_on: t.completed_on.map(utc_rfc3339::format),
            params: t.params,
            excluded_plugins: t.excluded_plugins,
            max_depth: t.max_depth,
            max_artifacts: t.max_artifacts,
            max_detonations: t.max_detonations,
            error_count: t.error_count,
            artifact_count: t.artifact_count,
            partial: t.partial,
            gaps: None,
            parent_task_id: t.parent_task_id,
            verdict: t.verdict_classification.map(|c| VerdictDto {
                classification: c.label().to_string(),
                score: t.verdict_score,
                artifact_id: t.verdict_artifact_id,
            }),
            root_artifact_id: None,
            sample: None,
        }
    }
}

/// Rollup of the plugin reports in a report's scope.
///
/// A task report rolls up every report of the task's artifact tree, or of the
/// selected artifact with `artifact_id`. A sample report rolls up each
/// plugin's latest report over the tasks you can see.
// Identical wire shape to the front end's `AggregateView`.
#[derive(Serialize, Default, utoipa::ToSchema)]
pub(crate) struct Aggregate {
    /// Most severe classification among the reports: `clean`, `unknown`,
    /// `suspicious` or `malicious`. `null` when no report has a verdict.
    #[schema(example = "malicious")]
    pub verdict: Option<String>,
    /// Highest score among the reports, from 0 to 100. `null` when no report
    /// has a score.
    #[schema(maximum = 100)]
    pub score: Option<u8>,
    /// Number of reports per classification label, for reports with a verdict.
    #[schema(example = json!({"malicious": 2, "clean": 1}))]
    pub classifications: BTreeMap<String, u32>,
    /// Indicators of compromise from every report, deduplicated by `kind` and
    /// `value`.
    #[schema(value_type = Vec<ReportIndicator>)]
    pub indicators: Vec<Indicator>,
    /// MITRE ATT&CK techniques from every report, deduplicated by `id`.
    #[schema(value_type = Vec<ReportTtp>)]
    pub ttps: Vec<Ttp>,
    /// Number of distinct plugins. On a task report: plugins with a view in
    /// `plugins` or a report in the rollup. On a sample report: the entries of
    /// `plugins`.
    pub plugin_count: u32,
    /// Number of reports rolled up.
    pub report_count: u32,
}

/// An indicator of compromise a plugin reported.
///
/// See [Indicator](/reference/plugins/results#indicator) in the plugin report
/// reference.
#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "OpenAPI description of `malbox_plugin_core::report::Indicator`"
)]
pub(crate) struct ReportIndicator {
    /// Indicator kind, a dotted wire name such as `hash.sha256` or
    /// `network.domain`, or `custom.<name>` for a plugin-specific kind.
    #[schema(example = "network.domain")]
    kind: String,
    /// The observed value.
    #[schema(example = "evil.example.com")]
    value: String,
    /// Where or how the indicator was observed. Omitted when the plugin gave
    /// none.
    context: Option<String>,
    /// ISO 8601 timestamp of the first observation. Omitted when the plugin
    /// gave none.
    first_seen: Option<String>,
}

/// A MITRE ATT&CK technique a plugin observed.
///
/// See [Ttp](/reference/plugins/results#ttp) in the plugin report reference.
#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "OpenAPI description of `malbox_plugin_core::report::Ttp`"
)]
pub(crate) struct ReportTtp {
    /// Technique id, `T####` or `T####.###` for a sub-technique.
    #[schema(example = "T1055")]
    id: String,
    /// Technique name.
    #[schema(example = "Process Injection")]
    name: String,
    /// Free-text evidence for the observation. Omitted when the plugin gave
    /// none.
    evidence: Option<String>,
}

impl Aggregate {
    /// `rollup` on the wire; `plugin_count` is the caller's (declared
    /// plugins for a task, distinct reported plugins for a sample).
    pub(crate) fn new(rollup: ReportRollup, plugin_count: u32) -> Self {
        Self {
            verdict: rollup.verdict.map(|c| c.label().to_string()),
            score: rollup.score,
            classifications: rollup.classifications,
            indicators: rollup.indicators,
            ttps: rollup.ttps,
            plugin_count,
            report_count: rollup.report_count,
        }
    }
}

/// One plugin's result within a task or sample report.
#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct PluginReportView {
    /// Plugin name.
    #[schema(example = "yara")]
    pub plugin_name: String,
    /// The plugin's report, shaped by the `include` query parameter.
    ///
    /// Without `include`: a summary of the stored report without its
    /// sections, with `schema_version`, `plugin` (`id`, `version`,
    /// `display_name`) and, when present, `verdict`, `indicators`, `ttps` and
    /// `summary`; `null` when the plugin has not reported. With
    /// `include=sections`: the full [report](/reference/plugins/results#reports),
    /// synthesized when the stored one is missing or invalid; `null` only when
    /// the plugin failed without a report. With `include=outline`: the full
    /// report with only the outline blocks of each section.
    #[schema(value_type = Option<Object>)]
    pub report: Option<Box<serde_json::value::RawValue>>,
    /// Whether `report` was built from the plugin's output artifacts because
    /// its stored report is missing or invalid or it has not reported yet.
    /// Always `false` without `include`.
    pub synthesized: bool,
    /// Whether the plugin failed without producing a report: its job failed,
    /// was canceled or skipped, or the detonation that ran it finished
    /// without its report. Always `false` on a sample report.
    pub failed: bool,
    /// Why its job ended, when `failed`. All `null` for a plugin that took
    /// part in a completed detonation without reporting: the task's `gaps`
    /// say what happened to it.
    #[serde(flatten)]
    pub outcome: JobOutcome,
    /// Stored output artifacts the plugin emitted on this artifact.
    /// Populated on a sample report only with `include`.
    pub artifacts: Vec<ArtifactLink>,
    /// The task whose report this view shows. Present on sample reports only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_task_id: Option<i32>,
}

/// Rollup and per-plugin results shared by task and sample reports.
// Flattened under a subject key by the wrappers below.
#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct ReportBody {
    /// Rollup of the reports in scope.
    pub aggregate: Aggregate,
    /// One entry per plugin result.
    pub plugins: Vec<PluginReportView>,
}

/// A task's report.
#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct TaskReportResponse {
    /// The task.
    pub task: TaskDto,
    #[serde(flatten)]
    pub body: ReportBody,
}

/// A sample's report.
#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct SampleReportResponse {
    /// The sample.
    pub sample: SampleDto,
    #[serde(flatten)]
    pub body: ReportBody,
}

/// One plugin's full report on one artifact.
// One definition for the task and sample surfaces.
#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct SinglePluginReportResponse {
    /// Plugin name.
    #[schema(example = "yara")]
    pub plugin_name: String,
    /// The task the report belongs to: the path's task on the task endpoint,
    /// and on the sample endpoint the newest visible task with a report from
    /// this plugin.
    pub task_id: i32,
    /// The plugin's full [report](/reference/plugins/results#reports), with
    /// sections, filtered to the requested top-level sections with `sections`.
    /// Synthesized from the plugin's output artifacts when the stored report is
    /// missing or invalid or the plugin has not reported yet. `null` when the
    /// plugin failed without a report.
    #[schema(value_type = Option<Object>)]
    pub report: Option<Box<serde_json::value::RawValue>>,
    /// Whether `report` was built from the plugin's output artifacts.
    pub synthesized: bool,
    /// Whether the plugin failed without producing a report.
    pub failed: bool,
    /// Why its latest job ended, when `failed`. All `null` for a plugin that
    /// took part in a completed detonation without reporting: the task's
    /// `gaps` say what happened to it.
    #[serde(flatten)]
    pub outcome: JobOutcome,
    /// Stored output artifacts the plugin emitted on this artifact.
    pub artifacts: Vec<ArtifactLink>,
}

/// Build a `TaskDto` for a single task, attaching its sample, root artifact and
/// gaps.
///
/// `task` is one the caller was already authorised to see, which is what makes
/// its sample visible, so the sample is loaded without a visibility check.
///
/// # Errors
///
/// Returns [`Error::Internal`](crate::http::Error::Internal) when the gaps
/// cannot be read: leaving them out would present the results as complete.
pub(crate) async fn attach_one_task(pool: &PgPool, task: Task) -> Result<TaskDto> {
    let sample_id = task.sample_id;
    let task_id = task.id;
    let mut dto = TaskDto::from(task);
    if let Some(sid) = sample_id
        && let Ok(Some(s)) = fetch_sample_by_id(pool, sid).await
    {
        dto.sample = Some(SampleDto::from(s));
    }
    if let Ok(roots) = fetch_root_artifact_ids(pool, &[task_id]).await {
        dto.root_artifact_id = roots.get(&task_id).copied();
    }
    dto.gaps = Some(fetch_task_gaps(pool, task_id).await?);
    Ok(dto)
}

#[cfg(test)]
mod tests {
    use malbox_database::repositories::tasks::TaskState;
    use time::macros::{datetime, offset};

    use super::*;

    #[test]
    fn task_timestamps_serialize_as_utc_rfc3339() {
        let task = Task {
            id: 1,
            target: "t".into(),
            plugins: vec![],
            excluded_plugins: vec![],
            timeout: 60,
            priority: 0,
            machine_id: None,
            platform: None,
            snapshot_id: None,
            params: serde_json::json!({}),
            max_depth: 1,
            max_artifacts: 1,
            max_detonations: 1,
            max_total_bytes: 1,
            created_on: datetime!(2026-12-14 9:03:07.123456),
            started_on: Some(datetime!(2026-12-14 9:03:12)),
            completed_on: None,
            updated_at: None,
            deadline: datetime!(2026-12-14 10:00).assume_offset(offset!(UTC)),
            status: TaskState::Running,
            sample_id: None,
            parent_task_id: None,
            owner: None,
            tags: None,
            error_count: 0,
            artifact_count: 0,
            partial: false,
            shared_data: serde_json::json!({}),
            verdict_classification: None,
            verdict_score: None,
            verdict_artifact_id: None,
            owner_id: None,
            visibility: TaskVisibility::Private,
        };
        let json = serde_json::to_value(TaskDto::from(task)).unwrap();
        assert_eq!(json["created_on"], "2026-12-14T09:03:07.123456Z");
        assert_eq!(json["started_on"], "2026-12-14T09:03:12Z");
        assert_eq!(json["completed_on"], serde_json::Value::Null);
        assert_eq!(json.get("gaps"), None, "lists do not compute gaps");
    }
}
