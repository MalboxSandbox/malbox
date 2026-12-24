//! Logs of a task's jobs: plugin-pushed logs and guest log streams.

use axum::{
    Json,
    body::Body,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use malbox_auth::Permission;
use malbox_database::repositories::{
    job_logs::{self, JobLog, LogFormat},
    jobs::{self, Job},
};
use malbox_scheduler::package::sanitize_file_name;
use malbox_utils::blob::StorageError;
use serde::Serialize;
use time::format_description::well_known::Rfc3339;

use super::super::AppState;
use super::access::ReadableTask;
use super::artifacts::FileContent;
use crate::http::auth::routes::{Access, Routes};
use crate::http::{Result, error::Error};

pub(crate) fn routes() -> Routes {
    let read = Access::Permission(Permission::LogRead);
    Routes::new()
        .get("/v1/tasks/{id}/jobs/{job_id}/logs", read, list_job_logs)
        .get(
            "/v1/tasks/{id}/jobs/{job_id}/logs/{log_id}/content",
            read,
            get_job_log_content,
        )
}

/// A diagnostic log a job produced: one a plugin pushed, or what a guest
/// plugin logged during one boot of a detonation (`guest-boot<n>.log`).
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = JobLog)]
struct JobLogDto {
    /// Log id.
    id: i64,
    /// Job that produced the log.
    job_id: i64,
    /// Plugin that produced the log.
    plugin: String,
    /// Name of the log.
    name: String,
    /// `json`, `text` (UTF-8) or `bytes`.
    format: &'static str,
    /// Stored size in bytes, after truncation.
    size_bytes: i64,
    /// `true` when the log was cut short by a size limit.
    truncated: bool,
    /// The job's attempt that produced the log.
    attempt: i16,
    /// When the log was stored (RFC 3339).
    #[schema(format = DateTime)]
    created_on: String,
    /// Path of `GET /v1/tasks/{id}/jobs/{job_id}/logs/{log_id}/content`.
    content_url: String,
}

impl From<JobLog> for JobLogDto {
    fn from(l: JobLog) -> Self {
        JobLogDto {
            content_url: format!(
                "/v1/tasks/{}/jobs/{}/logs/{}/content",
                l.task_id, l.job_id, l.id
            ),
            id: l.id,
            job_id: l.job_id,
            plugin: l.plugin_name,
            name: l.name,
            format: l.format.as_str(),
            size_bytes: l.size_bytes,
            truncated: l.truncated,
            attempt: l.attempt,
            created_on: l.created_on.format(&Rfc3339).unwrap_or_default(),
        }
    }
}

/// `Content-Type` of a log of `format`.
fn log_content_type(format: LogFormat) -> &'static str {
    match format {
        LogFormat::Json => "application/json",
        LogFormat::Text => "text/plain; charset=utf-8",
        LogFormat::Bytes => "application/octet-stream",
    }
}

/// `job` when it belongs to task `task_id`; otherwise not found, so a job id
/// of another task reveals nothing.
fn job_of_task(job: Option<Job>, task_id: i32) -> Result<Job> {
    job.filter(|j| j.task_id == task_id).ok_or(Error::NotFound)
}

/// `log` when it belongs to job `job_id` of task `task_id`; otherwise not
/// found, so a log id of another job or task reveals nothing.
fn log_of_job(log: Option<JobLog>, task_id: i32, job_id: i64) -> Result<JobLog> {
    log.filter(|l| l.task_id == task_id && l.job_id == job_id)
        .ok_or(Error::NotFound)
}

/// List a job's logs
///
/// Returns the logs the job's plugins pushed and, for a detonation, what each
/// guest plugin logged during each boot, oldest first. Logs of every attempt
/// are kept. A job replayed from the result cache has no logs of its own.
#[utoipa::path(
    get,
    path = "/v1/tasks/{id}/jobs/{job_id}/logs",
    tag = "jobs",
    operation_id = "list_job_logs",
    params(
        ("id" = i32, Path, description = "Task id."),
        ("job_id" = i64, Path, description = "Job id."),
    ),
    responses(
        (status = 200, description = "The job's logs.", body = Vec<JobLogDto>),
        (
            status = 400,
            description = "A path id is not an integer.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "No task with this id is visible to you, or the task has no such job.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn list_job_logs(
    ReadableTask(task): ReadableTask,
    State(state): State<AppState>,
    Path((_task_id, job_id)): Path<(i32, i64)>,
) -> Result<Json<Vec<JobLogDto>>> {
    let db = |e: malbox_database::error::DatabaseError| Error::Internal(e.to_string());
    job_of_task(
        jobs::fetch_job(&state.pool, job_id).await.map_err(db)?,
        task.id,
    )?;
    let logs = job_logs::fetch_job_logs(&state.pool, job_id)
        .await
        .map_err(db)?;
    Ok(Json(logs.into_iter().map(JobLogDto::from).collect()))
}

/// Download a job log
///
/// Streams the content of a job log as an attachment. The `Content-Type`
/// follows the log's format: `application/json`, `text/plain;
/// charset=utf-8` or `application/octet-stream`.
#[utoipa::path(
    get,
    path = "/v1/tasks/{id}/jobs/{job_id}/logs/{log_id}/content",
    tag = "jobs",
    operation_id = "download_job_log",
    params(
        ("id" = i32, Path, description = "Task id."),
        ("job_id" = i64, Path, description = "Job id."),
        ("log_id" = i64, Path, description = "Log id."),
    ),
    responses(
        (
            status = 200,
            description = "The log's content.",
            body = inline(FileContent),
            content_type = "application/octet-stream",
            headers(
                ("Content-Disposition" = String, description = "`attachment; filename=\"<name>\"`."),
                ("Content-Length" = i64, description = "Content size in bytes."),
            )
        ),
        (
            status = 400,
            description = "A path id is not an integer.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "No task with this id is visible to you, or the job has no such log.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn get_job_log_content(
    ReadableTask(task): ReadableTask,
    State(state): State<AppState>,
    Path((_task_id, job_id, log_id)): Path<(i32, i64, i64)>,
) -> Result<Response> {
    let log = log_of_job(
        job_logs::fetch_job_log(&state.pool, log_id)
            .await
            .map_err(|e| Error::Internal(e.to_string()))?,
        task.id,
        job_id,
    )?;
    let stream = state
        .blobs
        .job_log_stream(&log.storage_key)
        .await
        .map_err(|e| match e {
            StorageError::NotFound(_) => Error::NotFound,
            e => Error::Internal(format!("job log unavailable: {e}")),
        })?;

    let mut file_name = sanitize_file_name(log.name.rsplit('/').next().unwrap_or_default());
    if file_name.is_empty() {
        file_name = format!("log-{}", log.id);
    }
    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                log_content_type(log.format).to_owned(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{file_name}\""),
            ),
            (header::CONTENT_LENGTH, log.size_bytes.to_string()),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_type_follows_the_format() {
        assert_eq!(log_content_type(LogFormat::Json), "application/json");
        assert_eq!(
            log_content_type(LogFormat::Text),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            log_content_type(LogFormat::Bytes),
            "application/octet-stream"
        );
    }

    fn log(task_id: i32, job_id: i64) -> JobLog {
        JobLog {
            id: 1,
            task_id,
            job_id,
            attempt: 1,
            plugin_name: "mon".into(),
            name: "status".into(),
            format: LogFormat::Json,
            size_bytes: 2,
            truncated: false,
            storage_key: "job-logs/1/2/x".into(),
            created_on: time::OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn a_log_is_served_only_under_its_own_task_and_job() {
        assert!(log_of_job(Some(log(1, 2)), 1, 2).is_ok());
        for (task_id, job_id) in [(9, 2), (1, 9), (9, 9)] {
            assert!(
                matches!(
                    log_of_job(Some(log(1, 2)), task_id, job_id),
                    Err(Error::NotFound)
                ),
                "task {task_id}, job {job_id}"
            );
        }
        assert!(matches!(log_of_job(None, 1, 2), Err(Error::NotFound)));
    }
}
