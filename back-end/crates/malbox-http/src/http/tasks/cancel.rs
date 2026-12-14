use axum::{Json, extract::State};
use malbox_auth::Permission;
use tracing::info;

use super::super::AppState;
use super::access::WritableTask;
use super::control_error;
use crate::http::Result;
use crate::http::auth::routes::{Access, Routes};

pub(crate) fn routes() -> Routes {
    Routes::new().post(
        "/v1/tasks/{id}/cancel",
        Access::Permission(Permission::TaskControl),
        cancel_task,
    )
}

/// Body of a successful task cancellation.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the JSON built by `cancel_task`")]
struct TaskCanceled {
    /// Always `canceled`.
    #[schema(example = "canceled")]
    status: String,
    /// Id of the canceled task.
    task_id: i32,
}

/// Cancel a task
///
/// Cancels every unfinished artifact and job of the task, including its task
/// connectors. Queued jobs stop at once; running jobs are told to stop, and
/// the task ends as `canceled` once they have. Artifacts canceled this way
/// carry `canceled_by: task_canceled`. To stop only part of the analysis,
/// cancel an artifact or a job instead.
///
/// You must own the task or hold `task:all`. A rescan reopens a canceled task.
#[utoipa::path(
    post,
    path = "/v1/tasks/{id}/cancel",
    tag = "tasks",
    operation_id = "cancel_task",
    params(("id" = i32, Path, description = "Task id.")),
    responses(
        (status = 200, description = "Cancellation was applied.", body = TaskCanceled),
        (
            status = 400,
            description = "The task id is not an integer.",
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
            status = 409,
            description = "The task has already finished.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn cancel_task(
    WritableTask(task): WritableTask,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>> {
    let id = task.id;
    state
        .orchestrator
        .cancel_task(id)
        .await
        .map_err(control_error)?;
    info!(task_id = id, "Task cancellation requested");
    Ok(Json(
        serde_json::json!({ "status": "canceled", "task_id": id }),
    ))
}
