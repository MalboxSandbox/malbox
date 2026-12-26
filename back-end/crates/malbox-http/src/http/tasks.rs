pub(crate) mod access;
pub(crate) mod artifacts;
pub(crate) mod cancel;
pub(crate) mod create;
pub(crate) mod get;
pub(crate) mod logs;
pub(crate) mod report;

/// OpenAPI operations of `/v1/tasks/*` (all submodules).
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    get::list_tasks,
    create::create_task,
    get::get_task_count,
    get::get_task,
    get::patch_task,
    cancel::cancel_task,
    artifacts::get_tree,
    artifacts::get_artifact_content,
    artifacts::patch_artifact,
    artifacts::cancel_artifact,
    artifacts::rescan_artifact,
    artifacts::promote_artifact,
    artifacts::get_jobs,
    artifacts::cancel_job,
    logs::list_job_logs,
    logs::get_job_log_content,
    report::get_task_report,
    report::get_plugin_report,
    report::get_task_indicators,
))]
pub(crate) struct ApiDoc;

use malbox_database::repositories::tasks::TaskVisibility;
use malbox_scheduler::ControlError;

use crate::http::error::Error;

/// The visibility named by a request field, `None` for anything else.
pub(super) fn parse_visibility(s: &str) -> Option<TaskVisibility> {
    match s {
        "private" => Some(TaskVisibility::Private),
        "instance" => Some(TaskVisibility::Instance),
        _ => None,
    }
}

/// Map an orchestrator control error onto the HTTP error surface.
pub(super) fn control_error(e: ControlError) -> Error {
    match e {
        ControlError::TaskNotFound | ControlError::ArtifactNotFound | ControlError::JobNotFound => {
            Error::NotFound
        }
        ControlError::Conflict(msg) => Error::Conflict(msg),
        e @ (ControlError::Internal(_) | ControlError::Unavailable(_)) => {
            Error::Internal(e.to_string())
        }
    }
}
