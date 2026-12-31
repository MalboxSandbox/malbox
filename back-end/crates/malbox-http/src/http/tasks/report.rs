use axum::{
    Json,
    extract::{Path, Query, State},
};
use malbox_auth::Permission;
use malbox_database::repositories::{
    artifacts::{TaskArtifact, fetch_artifact, fetch_root_artifact},
    indicators::fetch_task_indicator_drift,
    plugin_reports::{fetch_plugin_reports_for_artifact, fetch_plugin_reports_for_task},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use time::OffsetDateTime;

use super::super::AppState;
use super::access::ReadableTask;
use crate::http::auth::routes::{Access, Routes};
use crate::http::dto::{
    Aggregate, ReportBody, SinglePluginReportResponse, TaskReportResponse, attach_one_task,
};
use crate::http::report_service::{
    ReportDetail, ReportInclude, plugin_views_for_artifact, single_plugin_view,
};
use crate::http::{Result, error::Error};
use malbox_scheduler::aggregate::rollup_plugin_reports;

pub(crate) fn routes() -> Routes {
    let read = Access::Permission(Permission::TaskRead);
    Routes::new()
        .get("/v1/tasks/{id}/report", read, get_task_report)
        .get(
            "/v1/tasks/{id}/report/plugins/{plugin_name}",
            read,
            get_plugin_report,
        )
        .get("/v1/tasks/{id}/indicators", read, get_task_indicators)
}

/// A connector whose classification of an indicator changed since the
/// task's analysis.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = EnrichmentChange)]
pub(crate) struct EnrichmentChangeDto {
    /// The indicator connector, one that ran in the task.
    connector: String,
    /// Its classification when the task was analysed.
    analysis_verdict: Option<String>,
    /// Its classification now.
    live_verdict: Option<String>,
    /// When the live answer was fetched (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    fetched_on: OffsetDateTime,
}

/// An indicator seen in the task, with its live verdict.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = TaskIndicator)]
pub(crate) struct TaskIndicatorDto {
    indicator_id: i64,
    /// Dotted indicator kind.
    kind: String,
    /// Canonical value.
    value: String,
    /// Live verdict over every stored answer: `clean`, `unknown`,
    /// `suspicious` or `malicious`.
    verdict: Option<String>,
    /// Live score.
    score: Option<i16>,
    /// The task's indicator connectors whose classification changed since.
    changes: Vec<EnrichmentChangeDto>,
}

/// The indicators of a task.
#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct TaskIndicatorsResponse {
    indicators: Vec<TaskIndicatorDto>,
    total: u32,
}

/// Get a task's indicators
///
/// Returns each distinct indicator the task's reports contain, by kind and
/// value, with its live verdict, and for each indicator connector that ran
/// in the task whether its classification changed since the analysis. The
/// task's reports stay as they were at analysis time.
///
/// You need to see the task: it is yours, its visibility is `instance`, or
/// you hold `task:all`.
#[utoipa::path(
    get,
    path = "/v1/tasks/{id}/indicators",
    tag = "reports",
    operation_id = "get_task_indicators",
    params(("id" = i32, Path, description = "Task id.")),
    responses(
        (status = 200, description = "The task's indicators.", body = TaskIndicatorsResponse),
        (status = 400, description = "The task id is not an integer.",
            body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No task with this id is visible to you.",
            body = crate::http::openapi::ErrorBody),
    )
)]
pub(crate) async fn get_task_indicators(
    ReadableTask(task): ReadableTask,
    State(state): State<AppState>,
) -> Result<Json<TaskIndicatorsResponse>> {
    let rows = fetch_task_indicator_drift(&state.pool, task.id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    let label = |c: Option<malbox_database::repositories::plugin_reports::DbClassification>| {
        c.map(|c| c.label().to_owned())
    };
    let indicators: Vec<TaskIndicatorDto> = rows
        .into_iter()
        .map(|r| TaskIndicatorDto {
            indicator_id: r.indicator_id,
            kind: r.kind,
            value: r.value,
            verdict: label(r.classification),
            score: r.score,
            changes: r
                .changes
                .into_iter()
                .map(|c| EnrichmentChangeDto {
                    connector: c.connector,
                    analysis_verdict: label(c.analysis),
                    live_verdict: label(c.live),
                    fetched_on: c.fetched_on,
                })
                .collect(),
        })
        .collect();
    Ok(Json(TaskIndicatorsResponse {
        total: u32::try_from(indicators.len()).unwrap_or(u32::MAX),
        indicators,
    }))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct PluginReportQuery {
    /// Artifact of the task to read the plugin's report on. Defaults to the
    /// task's root artifact, the submitted sample.
    artifact_id: Option<i64>,
    /// Comma-separated top-level section ids. The report keeps only those
    /// sections, their nested sections included. Unknown ids match nothing.
    #[param(example = "overview,strings")]
    sections: Option<String>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct ReportQuery {
    /// Artifact of the task to report on. Defaults to the task's root
    /// artifact. With it, `aggregate` covers only this artifact instead of
    /// the whole artifact tree.
    artifact_id: Option<i64>,
    /// Embed every plugin's full report: `sections` for the complete
    /// reports, `outline` for the reports with only the outline blocks of
    /// each section. Omit it for summaries without sections.
    #[param(inline, value_type = Option<ReportInclude>)]
    include: Option<String>,
}

/// The requested artifact of `task_id`, or its root when none is given.
async fn resolve_artifact(
    state: &AppState,
    task_id: i32,
    artifact_id: Option<i64>,
) -> Result<Option<TaskArtifact>> {
    let artifact = match artifact_id {
        Some(id) => {
            let a = fetch_artifact(&state.pool, id)
                .await
                .map_err(|e| Error::Internal(e.to_string()))?
                .ok_or(Error::NotFound)?;
            if a.task_id != task_id {
                return Err(Error::NotFound);
            }
            Some(a)
        }
        None => fetch_root_artifact(&state.pool, task_id)
            .await
            .map_err(|e| Error::Internal(e.to_string()))?,
    };
    Ok(artifact)
}

/// Get a task's report
///
/// Returns the task, a rollup of its plugin reports in `aggregate`, and one
/// entry per plugin result on an artifact in `plugins`.
///
/// Without `artifact_id`, `plugins` shows the root artifact (the submitted
/// sample) and `aggregate` covers every report of the task's artifact tree.
/// With `artifact_id`, both cover only that artifact. A task without a root
/// artifact yet returns an empty `plugins`.
///
/// Each plugin's `report` is a summary without sections unless you pass
/// `include`. With `include=sections`, each entry's `report` and `artifacts`
/// equal what `GET /v1/tasks/{id}/report/plugins/{plugin_name}` returns for
/// that artifact; when the stored report is missing or invalid,
/// or the plugin has not reported yet, Malbox builds one from the plugin's
/// output artifacts and sets `synthesized`. `include=outline` returns the
/// same full reports with only callouts, images and process trees, at every
/// depth of nested sections; each section that lost blocks gets
/// `omitted_blocks`, the number left out.
///
/// You need to see the task: it is yours, its visibility is `instance`, or
/// you hold `task:all`.
#[utoipa::path(
    get,
    path = "/v1/tasks/{id}/report",
    tag = "reports",
    operation_id = "get_task_report",
    params(
        ("id" = i32, Path, description = "Task id."),
        ReportQuery,
    ),
    responses(
        (status = 200, description = "The task's report.", body = TaskReportResponse),
        (status = 400, description = "The task id or `artifact_id` is not an integer.",
            body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No task with this id is visible to you, or `artifact_id` \
            does not name an artifact of the task.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`include` is neither `sections` nor `outline`.",
            body = crate::http::openapi::ValidationErrorBody),
        (status = 503, description = "Blob storage is unreachable, so full reports cannot be \
            read. Only with `include`.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_task_report(
    ReadableTask(task): ReadableTask,
    State(state): State<AppState>,
    Query(q): Query<ReportQuery>,
) -> Result<Json<TaskReportResponse>> {
    let detail = ReportDetail::from_include(q.include.as_deref())?;
    let task_id = task.id;

    let artifact = resolve_artifact(&state, task_id, q.artifact_id).await?;
    let plugins = match &artifact {
        Some(a) => {
            plugin_views_for_artifact(&state.pool, &state.blobs, task_id, a.id, detail).await?
        }
        None => Vec::new(),
    };

    // With an artifact: that artifact only. Without: the whole tree.
    let reports = match (q.artifact_id, &artifact) {
        (Some(_), Some(a)) => fetch_plugin_reports_for_artifact(&state.pool, a.id).await,
        _ => fetch_plugin_reports_for_task(&state.pool, task_id).await,
    }
    .map_err(|e| Error::Internal(e.to_string()))?;

    let plugin_names: BTreeSet<&str> = plugins
        .iter()
        .map(|v| v.plugin_name.as_str())
        .chain(reports.iter().map(|r| r.plugin_name.as_str()))
        .collect();
    let plugin_count = u32::try_from(plugin_names.len()).unwrap_or(u32::MAX);
    let aggregate = Aggregate::new(rollup_plugin_reports(reports), plugin_count);
    let task_dto = attach_one_task(&state.pool, task).await?;

    Ok(Json(TaskReportResponse {
        task: task_dto,
        body: ReportBody { aggregate, plugins },
    }))
}

/// Get a plugin's task report
///
/// Returns one plugin's full report, with sections, on one artifact of the
/// task, and the stored output artifacts the plugin emitted there. Without
/// `artifact_id`, the artifact is the task's root artifact (the submitted
/// sample).
///
/// When the plugin's stored report is missing or invalid, or the plugin has
/// not reported yet, Malbox builds a report from its output artifacts and
/// sets `synthesized`. `report` is `null` and `failed` is `true` when the
/// plugin failed without a report; `error_code`, `skip_reason` or
/// `canceled_by` then says why.
///
/// Use `sections` to load only some top-level sections of a large report,
/// for example a section that `GET /v1/tasks/{id}/report?include=outline`
/// left blocks out of.
///
/// You need to see the task: it is yours, its visibility is `instance`, or
/// you hold `task:all`.
#[utoipa::path(
    get,
    path = "/v1/tasks/{id}/report/plugins/{plugin_name}",
    tag = "reports",
    operation_id = "get_task_plugin_report",
    params(
        ("id" = i32, Path, description = "Task id."),
        ("plugin_name" = String, Path, description = "Plugin name."),
        PluginReportQuery,
    ),
    responses(
        (status = 200, description = "The plugin's report.", body = SinglePluginReportResponse),
        (status = 400, description = "The task id or `artifact_id` is not an integer.",
            body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No task with this id is visible to you, `artifact_id` does \
            not name an artifact of the task, the task has no root artifact yet, or the plugin \
            neither ran nor reported on the artifact.", body = crate::http::openapi::ErrorBody),
        (status = 503, description = "Blob storage is unreachable.",
            body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_plugin_report(
    ReadableTask(task): ReadableTask,
    State(state): State<AppState>,
    // A named binding: `#[utoipa::path]` rejects `_` inside a tuple pattern.
    Path((_task_id, plugin_name)): Path<(i32, String)>,
    Query(q): Query<PluginReportQuery>,
) -> Result<Json<SinglePluginReportResponse>> {
    let task_id = task.id;
    let artifact = resolve_artifact(&state, task_id, q.artifact_id)
        .await?
        .ok_or(Error::NotFound)?;

    let sections: Option<Vec<&str>> = q.sections.as_deref().map(|s| s.split(',').collect());
    let view = single_plugin_view(
        &state.pool,
        &state.blobs,
        task_id,
        artifact.id,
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
