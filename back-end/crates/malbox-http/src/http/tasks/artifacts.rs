//! Artifact tree, job listing and per-artifact control endpoints.

use axum::{
    Json,
    body::Body,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use malbox_auth::Permission;
use malbox_database::outcome::{CancelCause, DetonationEnd, DropReason, JobGap};
use malbox_database::repositories::{
    artifacts::{
        ArtifactEdge, TaskArtifact, fetch_artifact, fetch_task_artifacts, fetch_task_edges,
        set_promoted_task,
    },
    job_logs::count_task_job_logs,
    jobs::{Job, fetch_task_jobs},
    plugin_reports::{DbClassification, fetch_plugin_reports_for_task},
    tasks::Task,
};
use malbox_scheduler::gaps::{TaskGap, task_gaps};
use malbox_scheduler::{
    CacheUse, DescendantPolicy, JobProgress, PriorityScope, ensure_sample_for_artifact,
    package::sanitize_file_name,
};
use malbox_utils::blob::StorageError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::super::AppState;
use super::access::{ReadableTask, WritableTask};
use super::control_error;
use super::create::{
    SubmitOptions, SubmitOptionsBody, created_response, identify_blocking, submit,
};
use crate::http::auth::principal::Principal;
use crate::http::auth::routes::{Access, Routes};
use crate::http::gaps::{JobGapSchema, JobOutcome, TaskGapSchema};
use crate::http::{Result, error::Error};

pub(crate) fn routes() -> Routes {
    let read = Access::Permission(Permission::TaskRead);
    let control = Access::Permission(Permission::TaskControl);
    Routes::new()
        .get("/v1/tasks/{id}/tree", read, get_tree)
        .get("/v1/tasks/{id}/jobs", read, get_jobs)
        .patch(
            "/v1/tasks/{id}/artifacts/{artifact_id}",
            control,
            patch_artifact,
        )
        .get(
            "/v1/tasks/{id}/artifacts/{artifact_id}/content",
            Access::Permission(Permission::ArtifactDownload),
            get_artifact_content,
        )
        .post(
            "/v1/tasks/{id}/artifacts/{artifact_id}/cancel",
            control,
            cancel_artifact,
        )
        .post(
            "/v1/tasks/{id}/artifacts/{artifact_id}/rescan",
            control,
            rescan_artifact,
        )
        .post(
            "/v1/tasks/{id}/artifacts/{artifact_id}/promote",
            Access::Permission(Permission::TaskCreate),
            promote_artifact,
        )
        .post("/v1/tasks/{id}/jobs/{job_id}/cancel", control, cancel_job)
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

/// An artifact's verdict over the plugin reports about it.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = ArtifactVerdict)]
struct ArtifactVerdictDto {
    /// Most severe classification of the reports: `clean`, `unknown`,
    /// `suspicious` or `malicious`.
    classification: String,
    /// Highest threat score (0-100) of the reports; `null` when none has a score.
    score: Option<i16>,
}

/// A file of the task: the submitted sample or one produced during analysis.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = Artifact)]
struct ArtifactDto {
    /// Artifact id.
    id: i64,
    /// SHA-256 of the content, lowercase hex. Unique within the task.
    sha256: String,
    /// Content size in bytes.
    size_bytes: i64,
    /// `true` when the artifact is analysed by plugins; `false` when it is
    /// only stored.
    analyze: bool,
    /// Sample registered for an analysed artifact; `null` for a stored-only one.
    sample_id: Option<i64>,
    /// Distance from the root artifact, which has depth 0.
    depth: i32,
    /// Malbox artifact type, for example `executable/windows/pe32`.
    artifact_type: String,
    /// Detected MIME type.
    mime: String,
    /// Analysis state: `stored`, `dropped`, `pending`, `running`, `done` or `canceled`.
    state: String,
    /// Which limit prevented analysis, or `discarded` (blob not stored because
    /// an artifact rule discards it); `null` when no limit applied.
    drop_reason: Option<DropReason>,
    /// Index of the task's `params.artifact_rules` entry that decided this
    /// artifact; null when no rule matched.
    artifact_rule: Option<i16>,
    /// Scheduling priority of the artifact's jobs; higher runs first.
    priority: i64,
    /// What canceled the artifact; `null` unless it was canceled.
    canceled_by: Option<CancelCause>,
    /// Task most recently created by promoting this artifact; `null` if it was
    /// never promoted.
    promoted_task_id: Option<i32>,
    /// Display name: the name on the artifact's earliest incoming edge, the
    /// task target for the root, or the SHA-256 when there is none.
    name: String,
    /// Relation of the earliest incoming edge (`extracted`, `dropped`,
    /// `unpacked`, `memdump`, `downloaded`, `pcap`, `output` or `telemetry`);
    /// `root` for the root.
    relation: String,
    /// Verdict of the plugin reports about this artifact; `null` until a
    /// report carries a classification.
    verdict: Option<ArtifactVerdictDto>,
    /// Path of `GET /v1/tasks/{id}/artifacts/{artifact_id}/content`; `null`
    /// when the content was not stored.
    content_url: Option<String>,
    /// How the type was identified; `null` for the sandbox's own recordings,
    /// and for artifacts created before identification traces were recorded.
    #[schema(value_type = Option<malbox_file_identification::IdentifyTrace>)]
    identification: Option<serde_json::Value>,
}

/// A parent-to-child link between two artifacts. An artifact can have several
/// parents.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = ArtifactEdge)]
struct EdgeDto {
    /// Artifact the child was derived from.
    parent_artifact_id: i64,
    /// Artifact derived from the parent.
    child_artifact_id: i64,
    /// How the child was produced: `extracted`, `dropped`, `unpacked`,
    /// `memdump`, `downloaded`, `pcap`, `output` or `telemetry`.
    relation: String,
    /// Name the child had in the parent, for example an archive entry path.
    name: Option<String>,
    /// Job that produced the child, if a job did.
    source_job_id: Option<i64>,
    /// Plugin that produced the child, if a plugin did.
    source_plugin: Option<String>,
}

impl From<ArtifactEdge> for EdgeDto {
    fn from(e: ArtifactEdge) -> Self {
        EdgeDto {
            parent_artifact_id: e.parent_artifact_id,
            child_artifact_id: e.child_artifact_id,
            relation: e.relation,
            name: e.name,
            source_job_id: e.source_job_id,
            source_plugin: e.source_plugin,
        }
    }
}

/// One plugin's work on one artifact.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = TaskJob)]
struct JobDto {
    /// Job id.
    id: i64,
    /// Artifact the job analyses.
    artifact_id: i64,
    /// Where the job runs: `host` or `detonation`.
    kind: String,
    /// Plugin that runs the job.
    analyzer: String,
    /// Analysis stage: `filter`, `extract`, `static`, `dynamic`, `post`,
    /// `review` or `final` (final-stage plugins and task connectors).
    stage: String,
    /// Job state: `blocked`, `ready`, `running`, `completed`, `failed`,
    /// `skipped`, `cached` or `canceled`.
    state: String,
    /// Attempts started so far.
    attempts: i16,
    /// Attempts allowed before the job fails for good.
    max_attempts: i16,
    /// Times the job was reset by a rescan.
    reruns: i16,
    #[serde(flatten)]
    outcome: JobOutcome,
    /// What the results of this completed job are missing; empty when nothing
    /// is.
    #[schema(value_type = Vec<JobGapSchema>)]
    gaps: Vec<JobGap>,
    /// How a detonation's observation of the sample ended; `null` for host
    /// jobs and before the observation ended. A sample still running at the
    /// end is not a gap.
    detonation_end: Option<DetonationEnd>,
    /// Job whose cached result this job reused.
    cached_from_job_id: Option<i64>,
    /// Machine assigned to a detonation job.
    machine_id: Option<i32>,
    /// When the current attempt started (RFC 3339).
    #[schema(format = DateTime)]
    started_on: Option<String>,
    /// When the job finished (RFC 3339).
    #[schema(format = DateTime)]
    completed_on: Option<String>,
    /// Latest progress of each plugin of the running job, sorted by plugin
    /// name; empty when the job is not running or reported no progress.
    progress: Vec<ProgressDto>,
    /// Number of stored logs of this job.
    log_count: i64,
}

/// Latest progress one plugin reported for a running job.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = PluginProgress)]
struct ProgressDto {
    /// Plugin that reported the progress; for detonations, the guest plugin.
    plugin: String,
    /// Completion fraction from `0.0` to `1.0`.
    #[schema(minimum = 0.0, maximum = 1.0)]
    progress: f64,
    /// Status message the plugin attached, at most 512 bytes.
    message: String,
}

fn rfc3339(t: Option<OffsetDateTime>) -> Option<String> {
    t.and_then(|t| t.format(&Rfc3339).ok())
}

impl JobDto {
    /// DTO of `j`, taking its live progress out of `progress`.
    fn new(j: Job, progress: &mut HashMap<i64, Vec<JobProgress>>, log_count: i64) -> Self {
        let progress = progress
            .remove(&j.id)
            .unwrap_or_default()
            .into_iter()
            .map(|p| ProgressDto {
                plugin: p.plugin,
                progress: p.progress,
                message: p.message,
            })
            .collect();
        JobDto {
            id: j.id,
            artifact_id: j.artifact_id,
            kind: j.kind,
            analyzer: j.analyzer,
            stage: j.stage,
            state: j.state,
            attempts: j.attempts,
            max_attempts: j.max_attempts,
            reruns: j.reruns,
            outcome: JobOutcome {
                error_code: j.error_code,
                skip_reason: j.skip_reason,
                canceled_by: j.canceled_by,
                error_message: j.error_message,
            },
            gaps: j.gaps.0,
            detonation_end: j.detonation_end.map(|end| end.0),
            cached_from_job_id: j.cached_from_job_id,
            machine_id: j.machine_id,
            started_on: rfc3339(j.started_on),
            completed_on: rfc3339(j.completed_on),
            progress,
            log_count,
        }
    }
}

/// DTOs of a task's jobs with the live progress of the running ones and
/// their number of logs.
fn job_dtos(
    state: &AppState,
    task_id: i32,
    jobs: Vec<Job>,
    log_counts: &HashMap<i64, i64>,
) -> Vec<JobDto> {
    let mut progress = state.orchestrator.job_progress(task_id);
    jobs.into_iter()
        .map(|j| {
            let logs = log_counts.get(&j.id).copied().unwrap_or(0);
            JobDto::new(j, &mut progress, logs)
        })
        .collect()
}

/// A task's artifacts, the links between them, and their jobs.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = ArtifactTree)]
struct TreeResponse {
    /// Task id.
    task_id: i32,
    /// Id of the root artifact (the submitted sample); `null` if the task has none.
    root_artifact_id: Option<i64>,
    /// Every artifact of the task, oldest first.
    artifacts: Vec<ArtifactDto>,
    /// Every parent-to-child link, oldest first.
    edges: Vec<EdgeDto>,
    /// Every job of the task, oldest first.
    jobs: Vec<JobDto>,
    /// What the task's results are missing; empty when the analysis is
    /// complete.
    #[schema(value_type = Vec<TaskGapSchema>)]
    gaps: Vec<TaskGap>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn load_artifact(state: &AppState, task_id: i32, artifact_id: i64) -> Result<TaskArtifact> {
    match fetch_artifact(&state.pool, artifact_id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
    {
        Some(a) if a.task_id == task_id => Ok(a),
        _ => Err(Error::NotFound),
    }
}

/// `(name, relation)` of an artifact: its earliest incoming edge, or the
/// task target and `root` for the root.
fn artifact_label(
    task: &Task,
    artifact: &TaskArtifact,
    edges: &[ArtifactEdge],
) -> (String, String) {
    if artifact.depth == 0 {
        return (task.target.clone(), "root".to_string());
    }
    match edges
        .iter()
        .filter(|e| e.child_artifact_id == artifact.id)
        .min_by_key(|e| e.created_on)
    {
        Some(e) => (
            e.name.clone().unwrap_or_else(|| artifact.sha256.clone()),
            e.relation.clone(),
        ),
        None => (artifact.sha256.clone(), "output".to_string()),
    }
}

fn content_url(task_id: i32, a: &TaskArtifact) -> Option<String> {
    a.storage_path
        .as_ref()
        .map(|_| format!("/v1/tasks/{}/artifacts/{}/content", task_id, a.id))
}

// ---------------------------------------------------------------------------
// Read endpoints
// ---------------------------------------------------------------------------

/// Get a task's artifact tree
///
/// Returns every artifact of the task, the parent-to-child links between
/// them, every job, with the live progress of running jobs, and in `gaps` what
/// the results are missing. Fetch it when
/// you start following a task's events, and again after a `resync` event.
#[utoipa::path(
    get,
    path = "/v1/tasks/{id}/tree",
    tag = "artifacts",
    operation_id = "get_artifact_tree",
    params(("id" = i32, Path, description = "Task id.")),
    responses(
        (status = 200, description = "The task's artifact tree.", body = TreeResponse),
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
async fn get_tree(
    ReadableTask(task): ReadableTask,
    State(state): State<AppState>,
) -> Result<Json<TreeResponse>> {
    let task_id = task.id;
    let db = |e: malbox_database::error::DatabaseError| Error::Internal(e.to_string());
    let artifacts = fetch_task_artifacts(&state.pool, task_id)
        .await
        .map_err(db)?;
    let edges = fetch_task_edges(&state.pool, task_id).await.map_err(db)?;
    let jobs = fetch_task_jobs(&state.pool, task_id).await.map_err(db)?;
    let log_counts = count_task_job_logs(&state.pool, task_id)
        .await
        .map_err(db)?;
    let reports = fetch_plugin_reports_for_task(&state.pool, task_id)
        .await
        .map_err(db)?;

    let mut verdicts: HashMap<i64, (Option<DbClassification>, Option<i16>)> = HashMap::new();
    for r in &reports {
        let entry = verdicts.entry(r.artifact_id).or_insert((None, None));
        if let Some(c) = r.classification
            && entry.0.is_none_or(|w| c.severity() > w.severity())
        {
            entry.0 = Some(c);
        }
        if let Some(s) = r.score {
            entry.1 = Some(entry.1.map_or(s, |m| m.max(s)));
        }
    }

    let gaps = task_gaps(&artifacts, &jobs);
    let root_artifact_id = artifacts.iter().find(|a| a.depth == 0).map(|a| a.id);
    let artifact_dtos = artifacts
        .iter()
        .map(|a| {
            let (name, relation) = artifact_label(&task, a, &edges);
            let verdict = verdicts.get(&a.id).and_then(|(c, s)| {
                c.map(|c| ArtifactVerdictDto {
                    classification: c.label().to_string(),
                    score: *s,
                })
            });
            ArtifactDto {
                id: a.id,
                sha256: a.sha256.clone(),
                size_bytes: a.size_bytes,
                analyze: a.analyze,
                sample_id: a.sample_id,
                depth: a.depth,
                artifact_type: a.artifact_type.clone(),
                mime: a.mime.clone(),
                state: a.state.clone(),
                drop_reason: a.drop_reason,
                artifact_rule: a.artifact_rule,
                priority: a.priority,
                canceled_by: a.canceled_by,
                promoted_task_id: a.promoted_task_id,
                name,
                relation,
                verdict,
                content_url: content_url(task_id, a),
                identification: a.identification.clone(),
            }
        })
        .collect();

    Ok(Json(TreeResponse {
        task_id,
        root_artifact_id,
        artifacts: artifact_dtos,
        edges: edges.into_iter().map(EdgeDto::from).collect(),
        jobs: job_dtos(&state, task_id, jobs, &log_counts),
        gaps,
    }))
}

/// List a task's jobs
///
/// Returns every job of the task, oldest first, with the live progress of
/// running jobs. The same jobs are part of `GET /v1/tasks/{id}/tree`.
#[utoipa::path(
    get,
    path = "/v1/tasks/{id}/jobs",
    tag = "jobs",
    operation_id = "list_task_jobs",
    params(("id" = i32, Path, description = "Task id.")),
    responses(
        (status = 200, description = "The task's jobs.", body = Vec<JobDto>),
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
async fn get_jobs(
    ReadableTask(task): ReadableTask,
    State(state): State<AppState>,
) -> Result<Json<Vec<JobDto>>> {
    let task_id = task.id;
    let db = |e: malbox_database::error::DatabaseError| Error::Internal(e.to_string());
    let jobs = fetch_task_jobs(&state.pool, task_id).await.map_err(db)?;
    let log_counts = count_task_job_logs(&state.pool, task_id)
        .await
        .map_err(db)?;
    Ok(Json(job_dtos(&state, task_id, jobs, &log_counts)))
}

/// Raw file content.
// Hand-written: utoipa describes byte vectors as integer arrays.
pub(super) struct FileContent;

impl utoipa::PartialSchema for FileContent {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::schema::{KnownFormat, ObjectBuilder, SchemaFormat, Type};
        ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(SchemaFormat::KnownFormat(KnownFormat::Binary)))
            .into()
    }
}

impl utoipa::ToSchema for FileContent {}

/// Download an artifact
///
/// Streams the stored content of an artifact as an attachment. The
/// `Content-Type` is the artifact's detected MIME type, and the file name in
/// `Content-Disposition` is the artifact's name with unsafe characters
/// removed, or its SHA-256. Any task you can see qualifies; ownership is not
/// required.
#[utoipa::path(
    get,
    path = "/v1/tasks/{id}/artifacts/{artifact_id}/content",
    tag = "artifacts",
    operation_id = "download_artifact",
    params(
        ("id" = i32, Path, description = "Task id."),
        ("artifact_id" = i64, Path, description = "Artifact id."),
    ),
    responses(
        (
            status = 200,
            description = "The artifact's content.",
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
            description = "No task with this id is visible to you, the task has no such \
                artifact, or the artifact's content was not stored.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn get_artifact_content(
    ReadableTask(task): ReadableTask,
    State(state): State<AppState>,
    Path((_task_id, artifact_id)): Path<(i32, i64)>,
) -> Result<Response> {
    let task_id = task.id;
    let artifact = load_artifact(&state, task_id, artifact_id).await?;
    if artifact.storage_path.is_none() {
        return Err(Error::NotFound);
    }
    let edges = fetch_task_edges(&state.pool, task_id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    let (name, _) = artifact_label(&task, &artifact, &edges);

    let stream = state
        .blobs
        .sample_stream(&artifact.sha256)
        .await
        .map_err(|e| match e {
            StorageError::NotFound(_) => Error::NotFound,
            e => Error::Internal(format!("artifact file unavailable: {e}")),
        })?;
    let body = Body::from_stream(stream);

    let mut file_name = sanitize_file_name(&name);
    if file_name.is_empty() {
        file_name.clone_from(&artifact.sha256);
    }
    let disposition = format!("attachment; filename=\"{file_name}\"");

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, artifact.mime.clone()),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CONTENT_LENGTH, artifact.size_bytes.to_string()),
        ],
        body,
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Control endpoints
// ---------------------------------------------------------------------------

/// How to cancel an artifact.
#[derive(Deserialize, Default, utoipa::ToSchema)]
#[schema(as = CancelArtifactRequest)]
struct CancelArtifactBody {
    /// What happens to the artifact's descendants. Defaults to `cancel`.
    #[serde(default)]
    descendants: DescendantPolicy,
}

/// Body of a successful artifact or job cancellation.
#[derive(Serialize, utoipa::ToSchema)]
struct Canceled {
    /// Always `canceled`.
    #[schema(example = "canceled")]
    status: &'static str,
}

const CANCELED: Canceled = Canceled { status: "canceled" };

/// Cancel an artifact
///
/// Cancels the artifact's unfinished jobs, including running ones, and marks
/// it `canceled` with `canceled_by: user`. With `descendants: cancel` (the
/// default), each child whose parents are all canceled is canceled too, with
/// `canceled_by: parent_canceled`, recursively. The body is optional: send
/// none, and no `Content-Type`, for the defaults.
///
/// You must own the task or hold `task:all`.
#[utoipa::path(
    post,
    path = "/v1/tasks/{id}/artifacts/{artifact_id}/cancel",
    tag = "artifacts",
    operation_id = "cancel_artifact",
    params(
        ("id" = i32, Path, description = "Task id."),
        ("artifact_id" = i64, Path, description = "Artifact id."),
    ),
    request_body = Option<CancelArtifactBody>,
    responses(
        (status = 200, description = "The artifact was canceled.", body = Canceled),
        (
            status = 400,
            description = "A path id is not an integer, or the body is not valid JSON.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 403,
            description = "You can see the task but neither own it nor hold `task:all`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "No task with this id is visible to you, or the task has no \
                such artifact.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 409,
            description = "The task or the artifact has already finished.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 415,
            description = "A body was sent without `Content-Type: application/json`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "`descendants` is neither `cancel` nor `keep`.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn cancel_artifact(
    WritableTask(task): WritableTask,
    State(state): State<AppState>,
    Path((_task_id, artifact_id)): Path<(i32, i64)>,
    body: Option<Json<CancelArtifactBody>>,
) -> Result<Json<Canceled>> {
    let body = body.map(|Json(b)| b).unwrap_or_default();
    state
        .orchestrator
        .cancel_artifact(task.id, artifact_id, body.descendants)
        .await
        .map_err(control_error)?;
    Ok(Json(CANCELED))
}

/// Cancel a job
///
/// Cancels one job of the task. A queued job is canceled at once; a running
/// job is told to stop. Other jobs of the artifact continue.
///
/// You must own the task or hold `task:all`.
#[utoipa::path(
    post,
    path = "/v1/tasks/{id}/jobs/{job_id}/cancel",
    tag = "jobs",
    operation_id = "cancel_job",
    params(
        ("id" = i32, Path, description = "Task id."),
        ("job_id" = i64, Path, description = "Job id."),
    ),
    responses(
        (status = 200, description = "The job was canceled.", body = Canceled),
        (
            status = 400,
            description = "A path id is not an integer.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 403,
            description = "You can see the task but neither own it nor hold `task:all`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "No task with this id is visible to you, or the task has no \
                such job.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 409,
            description = "The task or the job has already finished.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn cancel_job(
    WritableTask(task): WritableTask,
    State(state): State<AppState>,
    Path((_task_id, job_id)): Path<(i32, i64)>,
) -> Result<Json<Canceled>> {
    state
        .orchestrator
        .cancel_job(task.id, job_id)
        .await
        .map_err(control_error)?;
    Ok(Json(CANCELED))
}

/// New priority of an artifact.
#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = ArtifactPriorityChange)]
struct PatchArtifactBody {
    /// New scheduling priority; higher runs first.
    priority: i64,
    /// Also apply the priority to every descendant. Defaults to `false`.
    #[serde(default)]
    subtree: bool,
}

/// Body of a successful priority change.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the JSON built by `patch_artifact`")]
struct PriorityUpdated {
    /// Always `updated`.
    #[schema(example = "updated")]
    status: String,
    /// The priority that was set.
    priority: i64,
}

/// Change an artifact's priority
///
/// Sets the artifact's priority and that of its queued (`blocked` or `ready`)
/// jobs; running and finished jobs keep theirs. With `subtree: true`, the same
/// applies to every descendant.
///
/// You must own the task or hold `task:all`.
#[utoipa::path(
    patch,
    path = "/v1/tasks/{id}/artifacts/{artifact_id}",
    tag = "artifacts",
    operation_id = "update_artifact_priority",
    params(
        ("id" = i32, Path, description = "Task id."),
        ("artifact_id" = i64, Path, description = "Artifact id."),
    ),
    request_body = PatchArtifactBody,
    responses(
        (status = 200, description = "The priority was changed.", body = PriorityUpdated),
        (
            status = 400,
            description = "A path id is not an integer, or the body is not valid JSON.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 403,
            description = "You can see the task but neither own it nor hold `task:all`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "No task with this id is visible to you, or the task has no \
                such artifact.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 409,
            description = "The task has already finished.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 415,
            description = "The request lacks `Content-Type: application/json`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "`priority` is missing or not an integer.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn patch_artifact(
    WritableTask(task): WritableTask,
    State(state): State<AppState>,
    Path((_task_id, artifact_id)): Path<(i32, i64)>,
    Json(body): Json<PatchArtifactBody>,
) -> Result<Json<serde_json::Value>> {
    state
        .orchestrator
        .set_artifact_priority(
            task.id,
            artifact_id,
            body.priority,
            if body.subtree {
                PriorityScope::Subtree
            } else {
                PriorityScope::Artifact
            },
        )
        .await
        .map_err(control_error)?;
    Ok(Json(
        serde_json::json!({ "status": "updated", "priority": body.priority }),
    ))
}

fn default_true() -> bool {
    true
}

/// What to rescan.
#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = RescanRequest)]
struct RescanBody {
    /// Plugins to run again; empty (the default) means every plugin.
    #[serde(default)]
    plugins: Vec<String>,
    /// Run the jobs even when a cached result exists. Defaults to `true`.
    #[serde(default = "default_true")]
    #[schema(default = true)]
    ignore_cache: bool,
}

/// Body of an accepted rescan.
#[derive(Serialize, utoipa::ToSchema)]
struct RescanQueued {
    /// Always `queued`.
    #[schema(example = "queued")]
    status: &'static str,
}

impl Default for RescanBody {
    fn default() -> Self {
        RescanBody {
            plugins: Vec::new(),
            ignore_cache: true,
        }
    }
}

/// Rescan an artifact
///
/// Runs plugins on the artifact again, within the same task:
///
/// - For an analysed artifact, its finished jobs of the named plugins (all
///   plugins when `plugins` is empty) are reset and run again. Jobs still
///   queued or running are left alone.
/// - For a stored-only artifact, the artifact is analysed now: it is
///   registered as a sample and gets jobs from the named plugins, or from
///   every routed plugin.
///
/// A finished task is reopened (`running`), even a canceled one, and its task
/// connectors run again once it completes. A rejected rescan (`404`, `409`)
/// leaves the task as it was. Progress is reported through the event stream.
/// The body is optional: send none, and no `Content-Type`, for the defaults.
///
/// You must own the task or hold `task:all`.
#[utoipa::path(
    post,
    path = "/v1/tasks/{id}/artifacts/{artifact_id}/rescan",
    tag = "artifacts",
    operation_id = "rescan_artifact",
    params(
        ("id" = i32, Path, description = "Task id."),
        ("artifact_id" = i64, Path, description = "Artifact id."),
    ),
    request_body = Option<RescanBody>,
    responses(
        (status = 202, description = "The rescan was queued.", body = RescanQueued),
        (
            status = 400,
            description = "A path id is not an integer, or the body is not valid JSON.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 403,
            description = "You can see the task but neither own it nor hold `task:all`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "No task with this id is visible to you, or the task has no \
                such artifact.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 409,
            description = "The artifact's content was not stored, or no finished job \
                matches `plugins`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 415,
            description = "A body was sent without `Content-Type: application/json`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "A body key has the wrong type.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn rescan_artifact(
    WritableTask(task): WritableTask,
    State(state): State<AppState>,
    Path((_task_id, artifact_id)): Path<(i32, i64)>,
    body: Option<Json<RescanBody>>,
) -> Result<Response> {
    let body = body.map(|Json(b)| b).unwrap_or_default();
    state
        .orchestrator
        .rescan_artifact(
            task.id,
            artifact_id,
            body.plugins,
            if body.ignore_cache {
                CacheUse::Bypass
            } else {
                CacheUse::Reuse
            },
        )
        .await
        .map_err(control_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(RescanQueued { status: "queued" }),
    )
        .into_response())
}

/// Promote an artifact to a task
///
/// Submits the artifact's stored content as a new task whose parent is this
/// task, and records the new task as the artifact's `promoted_task_id`. The
/// body takes the same submission options as the JSON form of `POST /v1/tasks`,
/// without `source`; send none, and no `Content-Type`, for the defaults. The
/// new task belongs to you and takes this task's visibility unless the
/// options set one. Promotion works on finished tasks too.
///
/// You must own this task or hold `task:all`. Use a rescan instead to keep the
/// analysis within this task.
#[utoipa::path(
    post,
    path = "/v1/tasks/{id}/artifacts/{artifact_id}/promote",
    tag = "artifacts",
    operation_id = "promote_artifact",
    params(
        ("id" = i32, Path, description = "Task id."),
        ("artifact_id" = i64, Path, description = "Artifact id."),
    ),
    request_body = Option<SubmitOptionsBody>,
    responses(
        (
            status = 201,
            description = "The new task was created and queued.",
            body = super::create::CreateTaskResponse
        ),
        (
            status = 400,
            description = "A path id is not an integer, or the body is not valid JSON.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 403,
            description = "You can see the task but neither own it nor hold `task:all`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "No task with this id is visible to you, or the task has no \
                such artifact.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 409,
            description = "The artifact's content was not stored.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 415,
            description = "A body was sent without `Content-Type: application/json`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "An option is invalid: `visibility`, `platform`, `snapshot_id`, \
                `machine_id`, `timeout` or `params.*` (keyed by field, `errors`). A missing \
                or mistyped key answers with a single `error` message instead.",
            body = crate::http::openapi::UnprocessableBody
        ),
    )
)]
#[tracing::instrument(skip_all, fields(task_id = tracing::field::Empty))]
async fn promote_artifact(
    WritableTask(task): WritableTask,
    State(state): State<AppState>,
    principal: Principal,
    Path((_task_id, artifact_id)): Path<(i32, i64)>,
    body: Option<Json<SubmitOptionsBody>>,
) -> Result<Response> {
    let mut options = body.map(|Json(b)| b).unwrap_or_default();
    let task_id = task.id;
    let artifact = load_artifact(&state, task_id, artifact_id).await?;
    if artifact.storage_path.is_none() {
        return Err(Error::Conflict(
            "artifact has no stored content".to_string(),
        ));
    }
    let target_filename = options.target_filename.take();
    let opts = SubmitOptions::from(options)
        .validate(&state, &principal)
        .await?;

    let sample = ensure_sample_for_artifact(state.orchestrator.core(), &artifact)
        .await
        .map_err(|e| Error::Internal(format!("Failed to prepare sample: {e}")))?;

    let edges = fetch_task_edges(&state.pool, task_id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    let (name, _) = artifact_label(&task, &artifact, &edges);
    let target = target_filename.unwrap_or(name);

    let data = state
        .blobs
        .get_sample(&artifact.sha256)
        .await
        .map_err(|e| match e {
            StorageError::NotFound(_) => {
                Error::Conflict("artifact has no stored content".to_string())
            }
            e => Error::Internal(format!("Failed to read artifact content: {e}")),
        })?;
    let identification =
        identify_blocking(Arc::clone(&state.identifier), data, Some(target.clone())).await?;

    // The new task belongs to the caller and inherits the parent's
    // visibility unless the body sets one.
    let (new_task, root) = submit(
        &state,
        &principal,
        sample.clone(),
        identification,
        target,
        opts,
        Some(&task),
    )
    .await?;

    set_promoted_task(&state.pool, artifact.id, new_task.id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;

    Ok(created_response(&new_task, &root, sample))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::report_service::tests::make_job;
    use malbox_database::outcome::{ErrorCode, SkipReason, StopReason};
    use malbox_plugin_core::report::{Gap, GapCode};
    use serde_json::{Value, json};

    fn wire(job: Job) -> Value {
        serde_json::to_value(JobDto::new(job, &mut HashMap::new(), 0)).unwrap()
    }

    #[test]
    fn jobs_carry_their_codes_gaps_and_end() {
        let mut detonation = make_job(1, 1, 1, "detonation", "win10");
        detonation.gaps.0 = vec![JobGap {
            plugin: "sysmon".into(),
            gap: Gap::new(GapCode::EventsLost, "3 events were lost").count(3),
        }];
        detonation.detonation_end = Some(sqlx::types::Json(DetonationEnd {
            reason: StopReason::Timeout,
            observed_secs: 300,
            window_secs: 300,
            sample_running: Some(true),
        }));
        let job = wire(detonation);
        assert_eq!(
            job["gaps"],
            json!([{"plugin": "sysmon", "code": "events_lost",
                    "message": "3 events were lost", "count": 3}])
        );
        assert_eq!(
            job["detonation_end"],
            json!({"reason": "timeout", "observed_secs": 300, "window_secs": 300,
                   "sample_running": true})
        );
        assert_eq!(job["error_code"], Value::Null);

        let mut ended = make_job(2, 1, 1, "host", "yara");
        ended.error_code = Some(ErrorCode::PluginCrashed);
        ended.skip_reason = Some(SkipReason::NotEnoughTime);
        ended.canceled_by = Some(CancelCause::TaskDeadline);
        ended.error_message = Some("m".into());
        let job = wire(ended);
        assert_eq!(job["error_code"], "plugin_crashed");
        assert_eq!(job["skip_reason"], "not_enough_time");
        assert_eq!(job["canceled_by"], "task_deadline");
        assert_eq!(job["error_message"], "m");
        assert_eq!(job["gaps"], json!([]));
        assert_eq!(job["detonation_end"], Value::Null);
    }
}
