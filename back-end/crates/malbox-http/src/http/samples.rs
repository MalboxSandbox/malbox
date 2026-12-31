use axum::{
    Json,
    extract::{Path, Query, State},
};
use malbox_auth::Permission;
use malbox_database::repositories::{
    artifacts::fetch_sample_appearances,
    plugin_reports::{
        fetch_latest_plugin_report_for_sample, fetch_latest_plugin_reports_for_sample,
    },
    sample_verdicts::fetch_sample_verdict_by_sha256,
    samples::{SampleEntity, fetch_sample_by_hash, is_sample_visible},
    tasks::{Task, fetch_tasks_by_sample_id, fetch_tasks_for_sample},
};
use serde::{Deserialize, Serialize};

use super::AppState;
use crate::http::auth::principal::Principal;
use crate::http::auth::routes::{Access, Routes};
use crate::http::dto::{
    Aggregate, ReportBody, SampleDto, SampleReportResponse, SinglePluginReportResponse,
};
use crate::http::report_service::{
    ReportDetail, ReportInclude, sample_plugin_views, single_plugin_view,
};
use crate::http::{Result, error::Error};
use malbox_scheduler::aggregate::rollup_plugin_reports;

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    list_samples,
    get_sample_overview,
    get_sample_report,
    get_sample_plugin_report
))]
pub(crate) struct ApiDoc;

pub(crate) fn routes() -> Routes {
    let read = Access::Permission(Permission::TaskRead);
    Routes::new()
        .get("/v1/samples", read, list_samples)
        .get("/v1/samples/{sha256}", read, get_sample_overview)
        .get("/v1/samples/{sha256}/report", read, get_sample_report)
        .get(
            "/v1/samples/{sha256}/report/plugins/{plugin_name}",
            read,
            get_sample_plugin_report,
        )
}

/// The sample with this hash, if `principal` can see it: some task visible to
/// it contains the sample. Otherwise 404, the same as for an unknown hash.
pub(crate) async fn visible_sample(
    state: &AppState,
    principal: &Principal,
    hash_type: &str,
    hash_value: &str,
) -> Result<SampleEntity> {
    let sample = fetch_sample_by_hash(&state.pool, hash_type, hash_value)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
        .ok_or(Error::NotFound)?;
    if !is_sample_visible(&state.pool, &principal.viewer(), sample.id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
    {
        return Err(Error::NotFound);
    }
    Ok(sample)
}

// Exactly one hash is used, checked in the order sha256, sha1, md5, sha512.
#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct ListParams {
    /// MD5 digest, lowercase hex.
    md5: Option<String>,
    /// SHA-1 digest, lowercase hex.
    sha1: Option<String>,
    /// SHA-256 digest, lowercase hex.
    sha256: Option<String>,
    /// SHA-512 digest, lowercase hex.
    sha512: Option<String>,
}

/// A task that analysed the sample as its submitted file.
#[derive(Serialize, utoipa::ToSchema)]
struct TaskSummary {
    /// Task id.
    id: i32,
    /// Lifecycle state: `pending`, `running`, `completed`, `failed` or
    /// `canceled`.
    #[schema(example = "completed")]
    status: String,
    /// Guest platform the task must run on, `windows` or `linux`; empty when
    /// the task does not require one.
    #[schema(example = "windows")]
    platform: String,
    /// Plugins requested explicitly; empty means the defaults.
    plugins: Vec<String>,
    /// Per-detonation timeout in seconds.
    timeout: i64,
    /// Username of the submitter at submission time, as a label.
    owner: Option<String>,
    /// User-assigned tags.
    tags: Option<Vec<String>>,
    /// When the task was submitted, as an RFC 3339 timestamp in UTC.
    #[schema(format = DateTime, example = "2026-12-14T14:03:07.123456Z")]
    created_on: String,
    /// When the task started running, as an RFC 3339 timestamp in UTC;
    /// `null` before it starts.
    #[schema(format = DateTime, example = "2026-12-14T14:03:12Z")]
    started_on: Option<String>,
    /// When the task finished, as an RFC 3339 timestamp in UTC; `null` until
    /// it completes, fails or is canceled.
    #[schema(format = DateTime, example = "2026-12-14T14:08:40Z")]
    completed_on: Option<String>,
    /// Whether the results are incomplete; `gaps` of `GET /v1/tasks/{id}` says
    /// what is missing.
    partial: bool,
    /// Number of jobs that failed.
    error_count: i32,
    /// Number of artifacts in the task's artifact tree.
    artifact_count: i32,
}

impl From<Task> for TaskSummary {
    fn from(t: Task) -> Self {
        TaskSummary {
            id: t.id,
            status: t.status.as_str().to_string(),
            platform: t
                .platform
                .map(|p| format!("{p:?}").to_lowercase())
                .unwrap_or_default(),
            plugins: t.plugins,
            timeout: t.timeout,
            owner: t.owner,
            tags: t.tags,
            created_on: malbox_database::utc_rfc3339::format(t.created_on),
            started_on: t.started_on.map(malbox_database::utc_rfc3339::format),
            completed_on: t.completed_on.map(malbox_database::utc_rfc3339::format),
            partial: t.partial,
            error_count: t.error_count,
            artifact_count: t.artifact_count,
        }
    }
}

/// Where the sample was found below the root of a task's artifact tree, for
/// example extracted from an archive or dropped by another file.
#[derive(Serialize, utoipa::ToSchema)]
struct SampleAppearance {
    /// Task whose artifact tree contains the sample.
    task_id: i32,
    /// The artifact that is the sample.
    artifact_id: i64,
    /// Distance from the task's root artifact; at least 1.
    depth: i32,
}

/// A sample found by hash and the tasks that analysed it.
#[derive(Serialize, utoipa::ToSchema)]
struct SampleLookupResponse {
    /// The sample.
    sample: SampleDto,
    /// Ids of the tasks visible to you that were submitted with this sample,
    /// newest first. Tasks that only contain it deeper in their artifact
    /// tree are not listed.
    task_ids: Vec<i32>,
}

/// The sample's cached verdict over every task of the instance.
///
/// All zero and `null` when no verdict has been computed yet.
#[derive(Serialize, Default, utoipa::ToSchema)]
struct SampleVerdictView {
    /// Worst classification across the sample's reports: `clean`, `unknown`,
    /// `suspicious` or `malicious`; `null` when none has a verdict.
    #[schema(example = "malicious")]
    worst_verdict: Option<String>,
    /// Aggregated threat score across the sample's reports; `null` when no
    /// report has a score.
    worst_score: Option<u8>,
    /// Total indicators across the sample's reports.
    indicator_count: i32,
    /// Total MITRE ATT&CK techniques across the sample's reports.
    ttp_count: i32,
    /// Plugins that contributed a report.
    plugin_names: Vec<String>,
    /// Number of tasks that analysed the sample, across the instance.
    task_count: i32,
}

/// A sample's overview.
#[derive(Serialize, utoipa::ToSchema)]
struct SampleOverviewResponse {
    /// The sample.
    sample: SampleDto,
    /// Tasks visible to you that were submitted with this sample, newest
    /// first.
    tasks: Vec<TaskSummary>,
    /// Cached verdict over every task of the instance, including tasks you
    /// cannot see.
    aggregate: SampleVerdictView,
    /// Where the sample appears below the root of the artifact trees of tasks
    /// visible to you, newest task first.
    appearances: Vec<SampleAppearance>,
}

/// Find a sample by hash
///
/// Looks up a sample by one of the `sha256`, `sha1`, `md5` or `sha512` query
/// parameters and returns it with the tasks that were submitted with it.
/// When you pass several, only the first of `sha256`, `sha1`, `md5`, `sha512`
/// is used. The hash must match exactly; digests are stored as lowercase hex.
///
/// You only find samples that some task visible to you contains, at any
/// depth of its artifact tree: your own tasks, tasks with `instance`
/// visibility, or every task with `task:all`. Knowing a hash does not grant
/// access; an invisible sample answers `404` like an unknown one. The
/// endpoint returns at most one sample and does not paginate.
#[utoipa::path(
    get,
    path = "/v1/samples",
    tag = "samples",
    operation_id = "find_sample",
    params(ListParams),
    responses(
        (status = 200, description = "The sample and the tasks submitted with it.",
            body = SampleLookupResponse),
        (status = 400, description = "None of `sha256`, `sha1`, `md5` or `sha512` is given.",
            body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No sample with this hash is visible to you.",
            body = crate::http::openapi::ErrorBody),
    )
)]
async fn list_samples(
    State(state): State<AppState>,
    principal: Principal,
    Query(params): Query<ListParams>,
) -> Result<Json<SampleLookupResponse>> {
    let (hash_type, hash_value) = if let Some(v) = &params.sha256 {
        ("sha256", v.as_str())
    } else if let Some(v) = &params.sha1 {
        ("sha1", v.as_str())
    } else if let Some(v) = &params.md5 {
        ("md5", v.as_str())
    } else if let Some(v) = &params.sha512 {
        ("sha512", v.as_str())
    } else {
        return Err(Error::BadRequest(
            "provide one of: sha256, sha1, md5, sha512".to_string(),
        ));
    };

    let sample = visible_sample(&state, &principal, hash_type, hash_value).await?;
    let task_ids = fetch_tasks_by_sample_id(&state.pool, &principal.viewer(), sample.id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;

    Ok(Json(SampleLookupResponse {
        sample: SampleDto::from(sample),
        task_ids,
    }))
}

/// Get a sample's overview
///
/// Returns the sample, the tasks visible to you that were submitted with it,
/// where it appears deeper in the artifact trees of visible tasks, and its
/// cached verdict.
///
/// The verdict in `aggregate`, including `task_count`, is instance-wide: it
/// covers every task that analysed the sample, also tasks you cannot see, so
/// it can differ from the sample report. For a report built only from tasks
/// you can see, use `GET /v1/samples/{sha256}/report`.
///
/// You need to see the sample: some task visible to you contains it, at any
/// depth of its artifact tree. An invisible sample answers `404` like an
/// unknown one.
#[utoipa::path(
    get,
    path = "/v1/samples/{sha256}",
    tag = "samples",
    operation_id = "get_sample",
    params(
        ("sha256" = String, Path, description = "SHA-256 digest of the sample, lowercase hex."),
    ),
    responses(
        (status = 200, description = "The sample's overview.", body = SampleOverviewResponse),
        (status = 404, description = "No sample with this SHA-256 is visible to you.",
            body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_sample_overview(
    State(state): State<AppState>,
    principal: Principal,
    Path(sha256): Path<String>,
) -> Result<Json<SampleOverviewResponse>> {
    let viewer = principal.viewer();
    let sample = visible_sample(&state, &principal, "sha256", &sha256).await?;
    // The sample verdict is instance-wide by design: whoever holds the sample
    // sees the verdict aggregated over every task, including `task_count`.
    let verdict = fetch_sample_verdict_by_sha256(&state.pool, &sha256)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    let tasks = fetch_tasks_for_sample(&state.pool, &viewer, sample.id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    let appearances = fetch_sample_appearances(&state.pool, &viewer, sample.id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
        .into_iter()
        .map(|(task_id, artifact_id, depth)| SampleAppearance {
            task_id,
            artifact_id,
            depth,
        })
        .collect();

    let aggregate = match verdict {
        Some(v) => SampleVerdictView {
            worst_verdict: v.classification.map(|c| c.label().to_string()),
            worst_score: v.score.map(|s| {
                u8::try_from(s.clamp(0, i16::from(u8::MAX))).expect("clamped into u8 range")
            }),
            indicator_count: v.indicator_count,
            ttp_count: v.ttp_count,
            plugin_names: v.plugin_names,
            task_count: v.task_count,
        },
        None => SampleVerdictView::default(),
    };

    Ok(Json(SampleOverviewResponse {
        appearances,
        sample: SampleDto::from(sample),
        tasks: tasks.into_iter().map(TaskSummary::from).collect(),
        aggregate,
    }))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct ReportQuery {
    /// Embed every plugin's full report: `sections` for the complete
    /// reports, `outline` for the reports with only the outline blocks of
    /// each section. Omit it for summaries without sections.
    #[param(inline, value_type = Option<ReportInclude>)]
    include: Option<String>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct PluginReportQuery {
    /// Comma-separated top-level section ids. The report keeps only those
    /// sections, their nested sections included. Unknown ids match nothing.
    #[param(example = "overview,strings")]
    sections: Option<String>,
}

/// Get a sample's report
///
/// Returns the sample, each plugin's latest report on it, and a rollup of
/// those reports in `aggregate`. For each plugin, Malbox picks the report
/// from the newest finished (completed, failed or canceled) task visible to
/// you in which an artifact with this sample ran the plugin, so a rescan
/// adds new plugins and replaces the results of plugins it reran. Each entry
/// of `plugins` names that task in `source_task_id`.
///
/// Only tasks you can see contribute, unlike the instance-wide verdict of
/// `GET /v1/samples/{sha256}`.
///
/// Each plugin's `report` is a summary without sections unless you pass
/// `include`. With `include=sections`, each entry equals
/// `GET /v1/tasks/{source_task_id}/report/plugins/{plugin_name}?artifact_id=...`
/// for the artifact its report is on; while a rescan is running it can
/// differ from `GET /v1/samples/{sha256}/report/plugins/{plugin_name}`, which
/// includes running tasks. When a stored report is missing or invalid,
/// Malbox builds one from the plugin's output artifacts and sets
/// `synthesized`. `include=outline` returns the same full reports with only
/// callouts, images and process trees, at every depth of nested sections;
/// each section that lost blocks gets `omitted_blocks`, the number left out.
#[utoipa::path(
    get,
    path = "/v1/samples/{sha256}/report",
    tag = "samples",
    operation_id = "get_sample_report",
    params(
        ("sha256" = String, Path, description = "SHA-256 digest of the sample, lowercase hex."),
        ReportQuery,
    ),
    responses(
        (status = 200, description = "The sample's report.", body = SampleReportResponse),
        (status = 404, description = "No sample with this SHA-256 is visible to you.",
            body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`include` is neither `sections` nor `outline`.",
            body = crate::http::openapi::ValidationErrorBody),
        (status = 503, description = "Blob storage is unreachable, so full reports cannot be \
            read. Only with `include`.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_sample_report(
    State(state): State<AppState>,
    principal: Principal,
    Path(sha256): Path<String>,
    Query(q): Query<ReportQuery>,
) -> Result<Json<SampleReportResponse>> {
    let detail = ReportDetail::from_include(q.include.as_deref())?;
    let sample = visible_sample(&state, &principal, "sha256", &sha256).await?;

    let reports =
        fetch_latest_plugin_reports_for_sample(&state.pool, &principal.viewer(), sample.id)
            .await
            .map_err(|e| Error::Internal(e.to_string()))?;

    // Per-plugin views (borrowed pass) before `rollup_plugin_reports` consumes `reports`.
    let plugins = sample_plugin_views(&state.pool, &state.blobs, &reports, detail).await?;
    let plugin_count = u32::try_from(plugins.len()).unwrap_or(u32::MAX);
    let aggregate = Aggregate::new(rollup_plugin_reports(reports), plugin_count);

    Ok(Json(SampleReportResponse {
        sample: SampleDto::from(sample),
        body: ReportBody { aggregate, plugins },
    }))
}

/// Get a plugin's sample report
///
/// Returns one plugin's latest full report on the sample, with sections, and
/// the stored output artifacts the plugin emitted there. The report comes
/// from the newest task visible to you, running tasks included, in which an
/// artifact with this sample has a report from the plugin; `task_id` names
/// that task.
///
/// When the stored report is missing or invalid, Malbox builds one from the
/// plugin's output artifacts and sets `synthesized`. Use `sections` to load
/// only some top-level sections of a large report.
///
/// You need to see the sample: some task visible to you contains it. An
/// invisible sample answers `404` like an unknown one.
#[utoipa::path(
    get,
    path = "/v1/samples/{sha256}/report/plugins/{plugin_name}",
    tag = "samples",
    operation_id = "get_sample_plugin_report",
    params(
        ("sha256" = String, Path, description = "SHA-256 digest of the sample, lowercase hex."),
        ("plugin_name" = String, Path, description = "Plugin name."),
        PluginReportQuery,
    ),
    responses(
        (status = 200, description = "The plugin's report.", body = SinglePluginReportResponse),
        (status = 404, description = "No sample with this SHA-256 is visible to you, or no task \
            visible to you has a report from this plugin on it.",
            body = crate::http::openapi::ErrorBody),
        (status = 503, description = "Blob storage is unreachable.",
            body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_sample_plugin_report(
    State(state): State<AppState>,
    principal: Principal,
    Path((sha256, plugin_name)): Path<(String, String)>,
    Query(q): Query<PluginReportQuery>,
) -> Result<Json<SinglePluginReportResponse>> {
    let sample = visible_sample(&state, &principal, "sha256", &sha256).await?;

    let (pr, task_id) = fetch_latest_plugin_report_for_sample(
        &state.pool,
        &principal.viewer(),
        sample.id,
        &plugin_name,
    )
    .await
    .map_err(|e| Error::Internal(e.to_string()))?
    .ok_or(Error::NotFound)?;

    let sections: Option<Vec<&str>> = q.sections.as_deref().map(|s| s.split(',').collect());
    let view = single_plugin_view(
        &state.pool,
        &state.blobs,
        task_id,
        pr.artifact_id,
        &plugin_name,
        sections.as_deref(),
    )
    .await?
    .ok_or(Error::NotFound)?;

    Ok(Json(SinglePluginReportResponse {
        plugin_name,
        task_id,
        report: view.report,
        synthesized: view.synthesized,
        failed: view.failed,
        outcome: view.outcome,
        artifacts: view.artifacts,
    }))
}
