use axum::{
    Json,
    extract::{Query, State},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use malbox_auth::Permission;
use malbox_database::PgPool;
use malbox_database::repositories::artifacts::fetch_root_artifact_ids;
use malbox_database::repositories::machinery::MachinePlatform;
use malbox_database::repositories::samples::fetch_samples_by_ids;
use malbox_database::repositories::tasks::{
    Task, TaskFilter, TaskState, TaskVisibility, count_tasks, fetch_tasks_page, set_task_visibility,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use time::PrimitiveDateTime;
use time::format_description::well_known::Iso8601;

use super::super::AppState;
use super::access::{ReadableTask, WritableTask};
use super::parse_visibility;
use crate::http::Result;
use crate::http::audit::{self, Actor};
use crate::http::auth::principal::Principal;
use crate::http::auth::routes::{Access, Routes};
use crate::http::dto::{SampleDto, TaskDto, attach_one_task};
use crate::http::error::Error;

/// Filters of the task list and count. Values that don't parse are ignored.
#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct ListParams {
    /// Comma-separated statuses to include: `pending`, `running`, `completed`,
    /// `failed`, `canceled`. Unknown values are skipped.
    status: Option<String>,
    /// Only tasks for this guest platform: `windows` or `linux`.
    platform: Option<String>,
    /// Only tasks submitted by this username.
    owner: Option<String>,
    /// Only tasks carrying this tag.
    tag: Option<String>,
    /// Only tasks submitted at or after this time, as an ISO 8601 date and
    /// time read as UTC, for example `2026-12-01T00:00:00`. A UTC offset is
    /// accepted but not applied; a date without a time is ignored.
    after: Option<String>,
    /// Only tasks submitted at or before this UTC time, in the format of `after`.
    before: Option<String>,
    /// `next_cursor` of the previous page. Without it, or when it is invalid,
    /// the list starts at the newest task. Ignored by the count.
    cursor: Option<String>,
    /// Page size, from 1 to 200; values outside are clamped. Defaults to 50.
    /// Ignored by the count.
    limit: Option<i64>,
}

/// One page of tasks, newest first.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = TaskPage)]
struct PaginatedResponse {
    /// Tasks on this page.
    items: Vec<TaskDto>,
    /// Pass as `cursor` to fetch the next page; `null` on the last page.
    next_cursor: Option<String>,
    /// Whether more tasks follow this page.
    has_more: bool,
}

// Opaque keyset cursor. `ts` is serialized via `time`'s default serde
// representation (a component array) so it round-trips exactly; the cursor is
// base64'd JSON and never parsed as a human-readable string.
#[derive(Serialize, Deserialize)]
struct Cursor {
    ts: PrimitiveDateTime,
    id: i32,
}

pub(crate) fn routes() -> Routes {
    let read = Access::Permission(Permission::TaskRead);
    Routes::new()
        .get("/v1/tasks", read, list_tasks)
        .get("/v1/tasks/count", read, get_task_count)
        .get("/v1/tasks/{id}", read, get_task)
        .patch(
            "/v1/tasks/{id}",
            Access::Permission(Permission::TaskCreate),
            patch_task,
        )
}

fn parse_statuses(csv: &str) -> Vec<TaskState> {
    csv.split(',')
        .filter_map(|s| match s.trim() {
            "pending" => Some(TaskState::Pending),
            "running" => Some(TaskState::Running),
            "completed" => Some(TaskState::Completed),
            "failed" => Some(TaskState::Failed),
            "canceled" => Some(TaskState::Canceled),
            _ => None,
        })
        .collect()
}

fn parse_platform(s: &str) -> Option<MachinePlatform> {
    match s {
        "windows" => Some(MachinePlatform::Windows),
        "linux" => Some(MachinePlatform::Linux),
        _ => None,
    }
}

fn parse_iso_datetime(s: &str) -> Option<PrimitiveDateTime> {
    PrimitiveDateTime::parse(s, &Iso8601::DEFAULT).ok()
}

fn decode_cursor(encoded: &str) -> Option<Cursor> {
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn encode_cursor(task: &Task) -> String {
    let cursor = Cursor {
        ts: task.created_on,
        id: task.id,
    };
    let json = serde_json::to_vec(&cursor).unwrap_or_default();
    URL_SAFE_NO_PAD.encode(&json)
}

fn build_filter(params: &ListParams) -> TaskFilter {
    let statuses = params
        .status
        .as_deref()
        .map(parse_statuses)
        .filter(|v| !v.is_empty());

    let platform = params.platform.as_deref().and_then(parse_platform);

    let (cursor_created_on, cursor_id) = params
        .cursor
        .as_deref()
        .and_then(decode_cursor)
        .map_or((None, None), |c| (Some(c.ts), Some(c.id)));

    TaskFilter {
        statuses,
        platform,
        owner: params.owner.clone(),
        tag: params.tag.clone(),
        after: params.after.as_deref().and_then(parse_iso_datetime),
        before: params.before.as_deref().and_then(parse_iso_datetime),
        cursor_created_on,
        cursor_id,
        limit: params.limit.unwrap_or(50),
    }
}

/// Attach each task's sample and root artifact id via batched queries (no N+1).
///
/// `tasks` are ones the caller was already authorised to see, which is what
/// makes their samples visible, so those are loaded without a visibility check.
async fn attach_samples(pool: &PgPool, tasks: Vec<Task>) -> Vec<TaskDto> {
    let task_ids: Vec<i32> = tasks.iter().map(|t| t.id).collect();
    let roots = fetch_root_artifact_ids(pool, &task_ids)
        .await
        .unwrap_or_default();
    let ids: Vec<i64> = tasks.iter().filter_map(|t| t.sample_id).collect();
    let mut by_id: HashMap<i64, SampleDto> = HashMap::new();
    if !ids.is_empty()
        && let Ok(samples) = fetch_samples_by_ids(pool, &ids).await
    {
        for s in samples {
            by_id.insert(s.id, SampleDto::from(s));
        }
    }
    tasks
        .into_iter()
        .map(|t| {
            let sample_id = t.sample_id;
            let task_id = t.id;
            let mut dto = TaskDto::from(t);
            dto.root_artifact_id = roots.get(&task_id).copied();
            if let Some(sid) = sample_id {
                dto.sample = by_id.get(&sid).cloned();
            }
            dto
        })
        .collect()
}

/// List tasks
///
/// Returns the tasks you can see, newest first, one page at a time. Filters
/// combine with AND. To page through the results, pass each response's
/// `next_cursor` as `cursor` with the same filters until `has_more` is `false`.
#[utoipa::path(
    get,
    path = "/v1/tasks",
    tag = "tasks",
    operation_id = "list_tasks",
    params(ListParams),
    responses(
        (status = 200, description = "One page of matching tasks.", body = PaginatedResponse),
        (
            status = 400,
            description = "`limit` is not an integer.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn list_tasks(
    State(state): State<AppState>,
    principal: Principal,
    Query(params): Query<ListParams>,
) -> Result<Json<PaginatedResponse>> {
    let filter = build_filter(&params);
    let page = fetch_tasks_page(&state.pool, &principal.viewer(), &filter)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    let next_cursor = if page.has_more {
        page.items.last().map(encode_cursor)
    } else {
        None
    };
    let items = attach_samples(&state.pool, page.items).await;
    Ok(Json(PaginatedResponse {
        items,
        next_cursor,
        has_more: page.has_more,
    }))
}

/// Number of matching tasks, in total and per status.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = TaskCount)]
struct CountResponse {
    /// Number of matching tasks.
    total: i64,
    /// Number of matching tasks per status (`pending`, `running`, `completed`,
    /// `failed`, `canceled`); statuses without tasks are absent.
    by_status: std::collections::BTreeMap<String, i64>,
}

/// Count tasks
///
/// Counts the tasks you can see that match the same filters as `GET /v1/tasks`.
/// `cursor` and `limit` are ignored.
#[utoipa::path(
    get,
    path = "/v1/tasks/count",
    tag = "tasks",
    operation_id = "count_tasks",
    params(ListParams),
    responses(
        (status = 200, description = "Task counts.", body = CountResponse),
        (
            status = 400,
            description = "`limit` is not an integer.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn get_task_count(
    State(state): State<AppState>,
    principal: Principal,
    Query(params): Query<ListParams>,
) -> Result<Json<CountResponse>> {
    let filter = build_filter(&params);
    let counts = count_tasks(&state.pool, &principal.viewer(), &filter)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    let by_status: std::collections::BTreeMap<String, i64> = counts.by_status.into_iter().collect();
    Ok(Json(CountResponse {
        total: counts.total,
        by_status,
    }))
}

/// Get a task
///
/// Returns one task with its submitted sample, its root artifact id, and in
/// `gaps` what its results are missing. An incomplete analysis has `partial`
/// set and at least one gap.
#[utoipa::path(
    get,
    path = "/v1/tasks/{id}",
    tag = "tasks",
    operation_id = "get_task",
    params(("id" = i32, Path, description = "Task id.")),
    responses(
        (status = 200, description = "The task.", body = TaskDto),
        (
            status = 400,
            description = "The task id is not an integer.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "No task with this id is visible to you.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn get_task(
    ReadableTask(task): ReadableTask,
    State(state): State<AppState>,
) -> Result<Json<TaskDto>> {
    Ok(Json(attach_one_task(&state.pool, task).await?))
}

/// New visibility of a task.
#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = TaskVisibilityChange)]
struct PatchTaskBody {
    /// `private` or `instance`.
    #[schema(value_type = TaskVisibility)]
    visibility: String,
}

/// Change task visibility
///
/// Sets who besides the owner sees the task: `private` limits it to you and
/// users with `task:all`; `instance` shares it with every user who holds
/// `task:read`. Sharing does not let others change the task.
///
/// You must own the task or hold `task:all`. Tasks created before accounts
/// existed have no owner and cannot be made private. Setting the current
/// visibility again changes nothing; an actual change is recorded in the
/// audit log as `task.visibility_changed`.
#[utoipa::path(
    patch,
    path = "/v1/tasks/{id}",
    tag = "tasks",
    operation_id = "update_task_visibility",
    params(("id" = i32, Path, description = "Task id.")),
    request_body = PatchTaskBody,
    responses(
        (status = 200, description = "The task with its new visibility.", body = TaskDto),
        (
            status = 400,
            description = "The task id is not an integer, or the body is not valid JSON.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 403,
            description = "You can see the task but neither own it nor hold `task:all`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "No task with this id is visible to you.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 415,
            description = "The request lacks `Content-Type: application/json`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "`visibility` is neither `private` nor `instance`, or the task \
                has no owner and cannot be made private (keyed by field, `errors`). A \
                missing or non-string `visibility` answers with a single `error` \
                message instead.",
            body = crate::http::openapi::UnprocessableBody
        ),
    )
)]
async fn patch_task(
    WritableTask(mut task): WritableTask,
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<PatchTaskBody>,
) -> Result<Json<TaskDto>> {
    let visibility = parse_visibility(&body.visibility).ok_or_else(|| {
        Error::unprocessable_entity([("visibility", "must be private or instance")])
    })?;
    if visibility == TaskVisibility::Private && task.owner_id.is_none() {
        return Err(Error::unprocessable_entity([(
            "visibility",
            "a task without an owner cannot be private",
        )]));
    }
    if visibility != task.visibility {
        set_task_visibility(&state.pool, task.id, visibility)
            .await
            .map_err(|e| Error::Internal(e.to_string()))?;
        audit::record(
            &state.pool,
            Actor::from(&principal),
            "task.visibility_changed",
            Some(&format!("task:{}", task.id)),
            json!({ "from": task.visibility.as_str(), "to": visibility.as_str() }),
        )
        .await;
        task.visibility = visibility;
    }
    Ok(Json(attach_one_task(&state.pool, task).await?))
}
