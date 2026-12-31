use super::parse_visibility;
use crate::http::auth::principal::Principal;
use crate::http::auth::routes::{Access, Routes};
use crate::http::dto::SampleDto;
use crate::http::{AppState, Result, error::Error};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, routing::post};
use axum_typed_multipart::{FieldData, TryFromMultipart, TypedMultipart};
use malbox_auth::{Permission, PermissionSet};
use malbox_config::Route;
use malbox_config::orchestration::OrchestrationConfig;
use malbox_database::repositories::{
    artifacts::TaskArtifact,
    machinery::{MachinePlatform, fetch_machine},
    samples::{
        Sample, SampleEntity, fetch_sample_by_hash, fetch_sample_by_id, insert_sample,
        is_sample_visible,
    },
    tasks::{Task, TaskVisibility},
};
use malbox_file_identification::{Identification, Identifier, Identify};
use malbox_scheduler::fetch::FetchError;
use malbox_scheduler::{
    NewSubmission, RoutingTable, SubmissionParams, TaskOwner,
    create_task as orchestrator_create_task,
};
use malbox_utils::blob::StorageError;
use malbox_utils::hashing::{get_crc32, get_md5, get_sha1, get_sha256, get_sha512, get_ssdeep};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::info;
use uuid::Uuid;

/// Routes of task creation; uploads are capped at `max_upload_size` bytes.
pub(crate) fn routes(max_upload_size: usize) -> Routes {
    Routes::new().route(
        Method::POST,
        "/v1/tasks",
        Access::Permission(Permission::TaskCreate),
        post(create_task).layer(DefaultBodyLimit::max(max_upload_size)),
    )
}

/// The task a submission created.
// The FE reads `task_id` and `sample.sha256`.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(super) struct CreateTaskResponse {
    /// Id of the new task.
    pub task_id: i32,
    /// Id of the new task's root artifact (the submitted file).
    pub root_artifact_id: i64,
    /// The submitted sample.
    pub sample: SampleDto,
}

fn split_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

// Multipart upload form; `TaskUpload` describes it in the OpenAPI document.
#[derive(TryFromMultipart)]
struct UploadFields {
    #[form_data(limit = "unlimited")]
    file: FieldData<Bytes>,
    timeout: Option<i64>,
    priority: Option<i64>,
    platform: Option<String>,
    tags: Option<String>,
    // `private` or `instance`; the configured default when absent.
    visibility: Option<String>,
    target_filename: Option<String>,
    plugins: Option<String>,
    excluded_plugins: Option<String>,
    snapshot_id: Option<String>,
    machine_id: Option<i32>,
    // JSON-encoded `SubmissionParams`.
    params: Option<String>,
}

/// A sample upload with its submission options.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "OpenAPI description of the multipart form")]
struct TaskUpload {
    /// The sample file. Its file name is the task target unless
    /// `target_filename` is set (`data.bin` when the part has no file name).
    #[schema(value_type = String, format = Binary)]
    file: Vec<u8>,
    /// Per-detonation timeout in seconds, at least 1. Defaults to 300.
    #[schema(minimum = 1)]
    timeout: Option<i64>,
    /// Scheduling priority; higher runs first. Defaults to 1.
    priority: Option<i64>,
    /// Guest platform the task must run on: `windows` or `linux`.
    platform: Option<String>,
    /// Comma-separated tags.
    tags: Option<String>,
    /// `private` or `instance`. Defaults to `[auth] default_task_visibility`.
    #[schema(value_type = Option<malbox_database::repositories::tasks::TaskVisibility>)]
    visibility: Option<String>,
    /// Task target and file name used for identification, instead of the
    /// uploaded file's name.
    target_filename: Option<String>,
    /// Comma-separated plugins (host or guest) to run instead of every routed plugin.
    plugins: Option<String>,
    /// Comma-separated plugins never to run.
    excluded_plugins: Option<String>,
    /// UUID of the snapshot the task must run on.
    #[schema(format = Uuid)]
    snapshot_id: Option<String>,
    /// Id of the machine the task must run on.
    machine_id: Option<i32>,
    /// Analysis parameters as a JSON-encoded `SubmissionParams` object.
    #[schema(content_media_type = "application/json")]
    params: Option<String>,
}

/// A list of names: one comma-separated string, or an array of strings.
/// Blank entries are dropped and the rest trimmed.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(untagged)]
pub(super) enum StringList {
    /// Comma-separated names.
    Csv(String),
    /// One name per item.
    List(Vec<String>),
}

impl StringList {
    fn into_vec(self) -> Vec<String> {
        match self {
            StringList::Csv(s) => split_csv(&s),
            StringList::List(v) => v
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        }
    }
}

/// The sample to analyse. Give exactly one key.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
enum TaskSource {
    /// Id of a stored sample you can see.
    SampleId(i64),
    // Deserialized to keep the request contract; ingestion by URL is
    // unimplemented and rejected at runtime.
    /// A URL to download the sample from. Not implemented: answers `501`.
    #[expect(dead_code, reason = "URL ingestion is unimplemented")]
    Url(String),
    /// MD5, SHA-1 or SHA-256 hex digest (case-insensitive). A stored sample
    /// you can see is reused; otherwise the fetch connectors are asked for it.
    Hash(String),
}

/// Submission options. Every field is optional.
// Shared by the JSON reference body and the promote body.
#[derive(Deserialize, Default, utoipa::ToSchema)]
#[schema(as = SubmitOptions)]
pub(super) struct SubmitOptionsBody {
    /// Per-detonation timeout in seconds, at least 1. Defaults to 300.
    #[schema(minimum = 1)]
    pub timeout: Option<i64>,
    /// Scheduling priority; higher runs first. Defaults to 1.
    pub priority: Option<i64>,
    /// Guest platform the task must run on: `windows` or `linux`.
    pub platform: Option<String>,
    /// Tags of the task.
    pub tags: Option<StringList>,
    /// `private` or `instance`. Defaults to the source task's visibility for a
    /// promotion, else to `[auth] default_task_visibility`.
    #[schema(value_type = Option<malbox_database::repositories::tasks::TaskVisibility>)]
    pub visibility: Option<String>,
    /// Task target and file name used for identification. Defaults to the
    /// sample's SHA-256 for a stored sample, the given digest (lowercased) for
    /// a sample fetched by `hash`, and the artifact's name for a promotion.
    pub target_filename: Option<String>,
    /// Plugins (host or guest) to run instead of every routed plugin.
    pub plugins: Option<StringList>,
    /// Plugins never to run.
    pub excluded_plugins: Option<StringList>,
    /// UUID of the snapshot the task must run on.
    #[schema(format = Uuid)]
    pub snapshot_id: Option<String>,
    /// Id of the machine the task must run on.
    pub machine_id: Option<i32>,
    /// Analysis parameters.
    pub params: Option<SubmissionParams>,
}

/// A submission of a stored, or fetchable, sample.
#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = TaskReferenceSubmission)]
struct ReferenceBody {
    /// The sample to analyse.
    source: TaskSource,
    #[serde(flatten)]
    options: SubmitOptionsBody,
}

/// One handler, two body encodings, selected by `Content-Type`.
enum CreateTaskBody {
    Upload(UploadFields),
    Reference(ReferenceBody),
}

impl<S> FromRequest<S> for CreateTaskBody
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> std::result::Result<Self, Self::Rejection> {
        let content_type = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();

        if content_type.starts_with("multipart/form-data") {
            let TypedMultipart(fields) = TypedMultipart::<UploadFields>::from_request(req, state)
                .await
                .map_err(IntoResponse::into_response)?;
            Ok(CreateTaskBody::Upload(fields))
        } else if content_type.starts_with("application/json") {
            let Json(body) = Json::<ReferenceBody>::from_request(req, state)
                .await
                .map_err(IntoResponse::into_response)?;
            Ok(CreateTaskBody::Reference(body))
        } else {
            Err((
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Json(serde_json::json!({
                    "error": "expected multipart/form-data or application/json"
                })),
            )
                .into_response())
        }
    }
}

/// Raw submission options, before validation.
pub(super) struct SubmitOptions {
    pub timeout: Option<i64>,
    pub priority: Option<i64>,
    pub platform: Option<String>,
    pub tags: Option<Vec<String>>,
    pub visibility: Option<String>,
    pub plugins: Vec<String>,
    pub excluded_plugins: Vec<String>,
    pub snapshot_id: Option<String>,
    pub machine_id: Option<i32>,
    pub params: SubmissionParams,
}

impl From<SubmitOptionsBody> for SubmitOptions {
    fn from(b: SubmitOptionsBody) -> Self {
        SubmitOptions {
            timeout: b.timeout,
            priority: b.priority,
            platform: b.platform,
            tags: b.tags.map(StringList::into_vec),
            visibility: b.visibility,
            plugins: b.plugins.map(StringList::into_vec).unwrap_or_default(),
            excluded_plugins: b
                .excluded_plugins
                .map(StringList::into_vec)
                .unwrap_or_default(),
            snapshot_id: b.snapshot_id,
            machine_id: b.machine_id,
            params: b.params.unwrap_or_default(),
        }
    }
}

type FieldErrors = HashMap<Cow<'static, str>, Vec<Cow<'static, str>>>;

fn push_error(
    errors: &mut FieldErrors,
    field: impl Into<Cow<'static, str>>,
    msg: impl Into<Cow<'static, str>>,
) {
    errors.entry(field.into()).or_default().push(msg.into());
}

fn parse_platform(s: &str) -> Option<MachinePlatform> {
    match s {
        "linux" => Some(MachinePlatform::Linux),
        "windows" => Some(MachinePlatform::Windows),
        _ => None,
    }
}

/// Submission options that passed validation, defaults applied.
pub(super) struct ValidOptions {
    timeout: i64,
    priority: i64,
    platform: Option<MachinePlatform>,
    tags: Option<Vec<String>>,
    visibility: Option<TaskVisibility>,
    plugins: Vec<String>,
    excluded_plugins: Vec<String>,
    snapshot_id: Option<Uuid>,
    machine_id: Option<i32>,
    params: SubmissionParams,
}

impl SubmitOptions {
    /// Validate every option, reporting all invalid ones in one `422`.
    ///
    /// Changes nothing, so callers run it before storing anything for the
    /// submission.
    pub(super) async fn validate(
        self,
        state: &AppState,
        principal: &Principal,
    ) -> Result<ValidOptions> {
        let mut errors = FieldErrors::new();
        if let Some(machine_id) = self.machine_id
            && fetch_machine(&state.pool, machine_id)
                .await
                .map_err(|e| Error::Internal(format!("Failed to fetch machine: {e}")))?
                .is_none()
        {
            push_error(&mut errors, "machine_id", "unknown machine");
        }
        self.check(
            &state.config.orchestration,
            &state.orchestrator.routing(),
            principal.permissions,
            errors,
        )
        .map_err(|errors| Error::UnprocessableEntity { errors })
    }

    /// The checks that need no database, on top of the problems already in
    /// `errors`.
    ///
    /// Only a route the submission names needs `network:live`: the operator
    /// chose those of profiles and the default route.
    fn check(
        self,
        settings: &OrchestrationConfig,
        routing: &RoutingTable,
        permissions: PermissionSet,
        mut errors: FieldErrors,
    ) -> std::result::Result<ValidOptions, FieldErrors> {
        let visibility = self.visibility.as_deref().and_then(|v| {
            let parsed = parse_visibility(v);
            if parsed.is_none() {
                push_error(&mut errors, "visibility", "must be private or instance");
            }
            parsed
        });
        let platform = self.platform.as_deref().and_then(|p| {
            let parsed = parse_platform(p);
            if parsed.is_none() {
                push_error(&mut errors, "platform", "must be windows or linux");
            }
            parsed
        });
        let snapshot_id = self.snapshot_id.as_deref().and_then(|s| {
            let parsed = Uuid::parse_str(s).ok();
            if parsed.is_none() {
                push_error(&mut errors, "snapshot_id", "invalid uuid");
            }
            parsed
        });
        if self.timeout.is_some_and(|t| t < 1) {
            push_error(&mut errors, "timeout", "must be at least 1");
        }
        if let Err(pairs) = self.params.validate(settings, routing) {
            for (field, msg) in pairs {
                push_error(&mut errors, field, msg);
            }
        }
        let live = self
            .params
            .detonation
            .route
            .as_deref()
            .and_then(|name| routing.network().route(name))
            .is_some_and(Route::is_live);
        if live && !permissions.contains(Permission::NetworkLive) {
            push_error(
                &mut errors,
                "params.detonation.route",
                "needs the network:live permission",
            );
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(ValidOptions {
            timeout: self.timeout.unwrap_or(300),
            priority: self.priority.unwrap_or(1),
            platform,
            tags: self.tags,
            visibility,
            plugins: self.plugins,
            excluded_plugins: self.excluded_plugins,
            snapshot_id,
            machine_id: self.machine_id,
            params: self.params,
        })
    }
}

/// Create the task with its root artifact, then hand it to the orchestrator.
///
/// The task belongs to `principal`. Its visibility is the requested one, else
/// that of `parent` (the task it is promoted from), else the configured default.
pub(super) async fn submit(
    state: &AppState,
    principal: &Principal,
    sample: SampleEntity,
    identification: Identification,
    target: String,
    opts: ValidOptions,
    parent: Option<&Task>,
) -> Result<(Task, TaskArtifact)> {
    let (task, root) = orchestrator_create_task(
        state.orchestrator.core(),
        NewSubmission {
            sample,
            identification,
            target,
            plugins: opts.plugins,
            excluded_plugins: opts.excluded_plugins,
            timeout: opts.timeout,
            priority: opts.priority,
            platform: opts.platform,
            snapshot_id: opts.snapshot_id,
            machine_id: opts.machine_id,
            owner: Some(TaskOwner {
                id: principal.user_id,
                username: principal.username.clone(),
            }),
            visibility: opts
                .visibility
                .or(parent.map(|p| p.visibility))
                .unwrap_or(state.auth.settings.default_visibility),
            tags: opts.tags,
            params: opts.params,
            parent_task_id: parent.map(|p| p.id),
        },
    )
    .await
    .map_err(|e| Error::Internal(format!("Failed to create task: {e}")))?;

    tracing::Span::current().record("task_id", task.id);
    state.orchestrator.submit(task.id);
    info!(task_id = task.id, "Task submitted to orchestrator");
    Ok((task, root))
}

pub(super) fn created_response(task: &Task, root: &TaskArtifact, sample: SampleEntity) -> Response {
    (
        StatusCode::CREATED,
        Json(CreateTaskResponse {
            task_id: task.id,
            root_artifact_id: root.id,
            sample: SampleDto::from(sample),
        }),
    )
        .into_response()
}

/// Identify a blob off the async runtime.
pub(super) async fn identify_blocking(
    identifier: Arc<Identifier>,
    data: Bytes,
    name: Option<String>,
) -> Result<Identification> {
    tokio::task::spawn_blocking(move || identifier.identify(&data, name.as_deref()))
        .await
        .map_err(|e| Error::Internal(format!("identification task failed: {e}")))
}

/// Validate the options, then store the uploaded sample and submit it. A
/// rejected submission stores nothing.
async fn create_from_upload(
    state: &AppState,
    principal: &Principal,
    request: UploadFields,
) -> Result<Response> {
    let UploadFields {
        file,
        timeout,
        priority,
        platform,
        tags,
        visibility,
        target_filename,
        plugins,
        excluded_plugins,
        snapshot_id,
        machine_id,
        params,
    } = request;
    let params = match params.as_deref() {
        None => SubmissionParams::default(),
        Some(raw) => serde_json::from_str::<SubmissionParams>(raw)
            .map_err(|e| Error::unprocessable_entity([("params", e.to_string())]))?,
    };
    let opts = SubmitOptions {
        timeout,
        priority,
        platform,
        tags: tags.as_deref().map(split_csv),
        visibility,
        plugins: plugins.as_deref().map(split_csv).unwrap_or_default(),
        excluded_plugins: excluded_plugins
            .as_deref()
            .map(split_csv)
            .unwrap_or_default(),
        snapshot_id,
        machine_id,
        params,
    }
    .validate(state, principal)
    .await?;

    let file_name = file
        .metadata
        .file_name
        .unwrap_or_else(|| "data.bin".to_string());
    let target = target_filename.unwrap_or_else(|| file_name.clone());
    let (sample, identification) = store_sample(state, file.contents, file_name).await?;

    // Uploading a file grants access to its sample: the new task contains it.
    let (task, root) = submit(
        state,
        principal,
        sample.clone(),
        identification,
        target,
        opts,
        None,
    )
    .await?;
    Ok(created_response(&task, &root, sample))
}

/// Hash, identify (as `name`) and store `contents`, and record the sample.
async fn store_sample(
    state: &AppState,
    contents: Bytes,
    name: String,
) -> Result<(SampleEntity, Identification)> {
    let data = contents.clone();
    let identifier = Arc::clone(&state.identifier);
    let (sample, identification) = tokio::task::spawn_blocking(move || {
        let identification = identifier.identify(&data, Some(&name));
        let sample = Sample {
            file_size: i64::try_from(data.len()).expect("in-memory buffer length fits in i64"),
            file_type: identification.description.clone(),
            md5: get_md5(&data),
            crc32: get_crc32(&data),
            sha1: get_sha1(&data),
            sha256: get_sha256(&data),
            sha512: get_sha512(&data),
            ssdeep: get_ssdeep(&data),
        };
        (sample, identification)
    })
    .await
    .map_err(|e| Error::Internal(format!("hashing task failed: {e}")))?;

    state
        .blobs
        .put_sample(&sample.sha256, contents)
        .await
        .map_err(|e| Error::Internal(format!("Failed to store sample file: {e}")))?;

    let sample = insert_sample(&state.pool, sample)
        .await
        .map_err(|e| Error::Internal(format!("Failed to insert sample: {e}")))?;
    Ok((sample, identification))
}

/// Submit the sample with `hash`: the stored one when the caller can see it,
/// else one the fetch connectors return. A stored sample the caller cannot
/// see is treated exactly like an unknown hash, so the endpoint does not
/// reveal which hashes the instance holds.
async fn create_from_hash(
    state: &AppState,
    principal: &Principal,
    hash: &str,
    mut options: SubmitOptionsBody,
) -> Result<Response> {
    let hash = hash.trim().to_ascii_lowercase();
    let column = match hash.len() {
        32 => "md5",
        40 => "sha1",
        64 => "sha256",
        _ => "",
    };
    if column.is_empty() || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::unprocessable_entity([(
            "source.hash",
            "expected an MD5, SHA-1 or SHA-256 hex digest",
        )]));
    }

    let known = fetch_sample_by_hash(&state.pool, column, &hash)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch sample: {e}")))?;
    if let Some(sample) = known
        && is_sample_visible(&state.pool, &principal.viewer(), sample.id)
            .await
            .map_err(|e| Error::Internal(format!("Failed to check sample access: {e}")))?
        && state
            .blobs
            .sample_exists(&sample.sha256)
            .await
            .map_err(|e| Error::Internal(format!("Failed to check sample store: {e}")))?
    {
        return create_from_sample(state, principal, sample.id, options).await;
    }

    let fetched = match state.orchestrator.fetch_sample(&hash).await {
        Ok(Some(fetched)) => fetched,
        Ok(None) => {
            return Err(Error::unprocessable_entity([(
                "source.hash",
                "no fetch connector has a sample with this hash",
            )]));
        }
        Err(FetchError::NoConnector) => {
            return Err(Error::NotImplemented(
                "hash ingestion needs a fetch connector; none is installed".to_string(),
            ));
        }
        Err(FetchError::InvalidHash(_)) => {
            return Err(Error::unprocessable_entity([(
                "source.hash",
                "expected an MD5, SHA-1 or SHA-256 hex digest",
            )]));
        }
        Err(e) => return Err(Error::ServiceUnavailable(e.to_string())),
    };
    if fetched.data.len() > state.config.http.max_upload_size {
        return Err(Error::unprocessable_entity([(
            "source.hash",
            "the fetched sample exceeds the upload size limit",
        )]));
    }
    info!(connector = %fetched.connector, %hash, "fetched sample by hash");

    let target = options.target_filename.take().unwrap_or(hash);
    let opts = SubmitOptions::from(options)
        .validate(state, principal)
        .await?;
    let (sample, identification) =
        store_sample(state, Bytes::from(fetched.data), target.clone()).await?;
    let (task, root) = submit(
        state,
        principal,
        sample.clone(),
        identification,
        target,
        opts,
        None,
    )
    .await?;
    Ok(created_response(&task, &root, sample))
}

async fn create_from_sample(
    state: &AppState,
    principal: &Principal,
    sample_id: i64,
    mut options: SubmitOptionsBody,
) -> Result<Response> {
    let sample = fetch_sample_by_id(&state.pool, sample_id)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch sample: {e}")))?
        .ok_or(Error::NotFound)?;
    if !is_sample_visible(&state.pool, &principal.viewer(), sample.id)
        .await
        .map_err(|e| Error::Internal(format!("Failed to check sample access: {e}")))?
    {
        return Err(Error::NotFound);
    }

    let missing =
        || Error::unprocessable_entity([("sample", "Sample file no longer exists on disk")]);
    if !state
        .blobs
        .sample_exists(&sample.sha256)
        .await
        .map_err(|e| Error::Internal(format!("Failed to check sample store: {e}")))?
    {
        return Err(missing());
    }
    let data = state
        .blobs
        .get_sample(&sample.sha256)
        .await
        .map_err(|e| match e {
            StorageError::NotFound(_) => missing(),
            e => Error::Internal(format!("Failed to read sample: {e}")),
        })?;

    let target = options
        .target_filename
        .take()
        .unwrap_or_else(|| sample.sha256.clone());
    let opts = SubmitOptions::from(options)
        .validate(state, principal)
        .await?;
    let identification =
        identify_blocking(Arc::clone(&state.identifier), data, Some(target.clone())).await?;

    let (task, root) = submit(
        state,
        principal,
        sample.clone(),
        identification,
        target,
        opts,
        None,
    )
    .await?;
    Ok(created_response(&task, &root, sample))
}

/// Submit a task
///
/// Creates an analysis task for one sample and queues it. The task belongs to
/// you. Send the sample in one of two encodings, chosen by `Content-Type`:
///
/// - `multipart/form-data`: upload the file with the options as form fields.
///   `params` is a JSON-encoded string.
/// - `application/json`: name a sample in `source`, with the options as
///   top-level keys and `params` as an object. `source.sample_id` submits a
///   stored sample you can see. `source.hash` submits the stored sample with
///   that digest when you can see it; otherwise the daemon asks the fetch
///   connectors in priority order, checks the digest of what they return,
///   and stores the first match. The fetch runs within the request.
///   `source.url` is not implemented.
///
/// The request body, and a fetched sample, may not exceed
/// `[http] max_upload_size` (100 MiB by default). Uploading a file gives you
/// access to its sample. Invalid options are reported together in one `422`
/// response, keyed by field (`params.*` for analysis parameters); a rejected
/// submission stores neither the uploaded nor a fetched sample.
#[utoipa::path(
    post,
    path = "/v1/tasks",
    tag = "tasks",
    operation_id = "create_task",
    request_body(
        description = "The sample and its submission options.",
        content(
            (TaskUpload = "multipart/form-data"),
            (ReferenceBody = "application/json"),
        )
    ),
    responses(
        (status = 201, description = "The task was created and queued.", body = CreateTaskResponse),
        (
            status = 400,
            description = "The multipart form is malformed, lacks `file`, or has a field of \
                the wrong type; or the JSON body is malformed.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 404,
            description = "`source.sample_id` names no sample you can see.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 413,
            description = "The request body exceeds `[http] max_upload_size`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 415,
            description = "`Content-Type` is neither `multipart/form-data` nor `application/json`.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "An option is invalid: `visibility`, `platform`, `snapshot_id` \
                (not a UUID), `machine_id` (unknown machine), `timeout` (below 1), or \
                `params.*` (for `params.detonation.route` also a live route without the \
                `network:live` permission); `params` is not valid JSON (multipart); \
                `source.hash` is not \
                an MD5, SHA-1 or SHA-256 digest, no fetch connector has it, or the fetched \
                sample exceeds the upload limit; or the stored file of `source.sample_id` \
                is gone (`sample`). These are keyed by field (`errors`). A JSON body with \
                a missing or mistyped key answers with a single `error` message instead.",
            body = crate::http::openapi::UnprocessableBody
        ),
        (
            status = 501,
            description = "`source.url` was given, or `source.hash` needs a fetch connector \
                and none is installed.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 503,
            description = "No fetch connector returned the sample and at least one failed \
                or returned a sample with another digest.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
#[tracing::instrument(skip_all, fields(task_id = tracing::field::Empty))]
async fn create_task(
    State(state): State<AppState>,
    principal: Principal,
    body: CreateTaskBody,
) -> Result<Response> {
    match body {
        CreateTaskBody::Upload(fields) => create_from_upload(&state, &principal, fields).await,
        CreateTaskBody::Reference(body) => match body.source {
            TaskSource::SampleId(id) => {
                create_from_sample(&state, &principal, id, body.options).await
            }
            TaskSource::Hash(hash) => {
                create_from_hash(&state, &principal, &hash, body.options).await
            }
            TaskSource::Url(_) => Err(Error::NotImplemented(
                "url ingestion not implemented".to_string(),
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(
        opts: SubmitOptions,
        errors: FieldErrors,
    ) -> std::result::Result<ValidOptions, FieldErrors> {
        opts.check(
            &OrchestrationConfig::default(),
            &RoutingTable::default(),
            PermissionSet::empty(),
            errors,
        )
    }

    #[test]
    fn live_routes_need_their_permission() {
        use malbox_auth::Role;

        let submit = |route: &str, role: Role| {
            let mut opts = SubmitOptions::from(SubmitOptionsBody::default());
            opts.params.detonation.route = Some(route.into());
            opts.check(
                &OrchestrationConfig::default(),
                &RoutingTable::default(),
                role.permissions(),
                FieldErrors::new(),
            )
        };
        let Err(errors) = submit("open", Role::Submitter) else {
            panic!("a submitter reached the internet");
        };
        assert_eq!(
            errors.get("params.detonation.route"),
            Some(&vec!["needs the network:live permission".into()])
        );
        assert_eq!(errors.len(), 1);
        assert!(submit("open", Role::Analyst).is_ok());
        assert!(submit("drop", Role::Submitter).is_ok());
    }

    #[test]
    fn every_invalid_option_is_reported_together() {
        let opts = SubmitOptions {
            visibility: Some("public".into()),
            platform: Some("macos".into()),
            snapshot_id: Some("not-a-uuid".into()),
            timeout: Some(0),
            ..SubmitOptions::from(SubmitOptionsBody::default())
        };
        let mut found = FieldErrors::new();
        push_error(&mut found, "machine_id", "unknown machine");

        let Err(errors) = check(opts, found) else {
            panic!("invalid options were accepted");
        };
        let mut fields: Vec<&str> = errors.keys().map(AsRef::as_ref).collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "machine_id",
                "platform",
                "snapshot_id",
                "timeout",
                "visibility"
            ]
        );
    }

    #[test]
    fn guest_parameters_are_checked_like_host_ones() {
        use malbox_plugin_core::manifest::{ParameterConfig, ParameterKind, ParameterScope};
        use std::collections::BTreeMap;

        let declaration = |scope| ParameterConfig {
            kind: ParameterKind::Bool,
            default: true.into(),
            description: None,
            scope,
        };
        let routing = RoutingTable::new(
            Vec::new(),
            BTreeMap::from([(
                "guest-exec-checker".to_string(),
                BTreeMap::from([
                    (
                        "include_process_listing".to_string(),
                        declaration(ParameterScope::Task),
                    ),
                    ("hidden".to_string(), declaration(ParameterScope::Admin)),
                ]),
            )]),
            Vec::new(),
        );
        let submit = |values: serde_json::Value| {
            let opts = SubmitOptions {
                params: serde_json::from_value(serde_json::json!({
                    "plugin_params": {"guest-exec-checker": values}
                }))
                .expect("params"),
                ..SubmitOptions::from(SubmitOptionsBody::default())
            };
            opts.check(
                &OrchestrationConfig::default(),
                &routing,
                PermissionSet::empty(),
                FieldErrors::new(),
            )
        };
        let valid = submit(serde_json::json!({"include_process_listing": false}))
            .unwrap_or_else(|e| panic!("valid rejected: {e:?}"));
        assert_eq!(
            valid.params.plugin_params["guest-exec-checker"]["include_process_listing"],
            serde_json::json!(false)
        );
        let Err(errors) = submit(serde_json::json!({
            "include_process_listing": "false", "hidden": true, "missing": true
        })) else {
            panic!("invalid guest parameters were accepted");
        };
        let field = |key: &str| {
            errors
                .get(format!("params.plugin_params.guest-exec-checker.{key}").as_str())
                .cloned()
        };
        assert_eq!(
            field("include_process_listing"),
            Some(vec!["expected bool".into()])
        );
        assert_eq!(field("hidden"), Some(vec!["unknown parameter".into()]));
        assert_eq!(field("hidden"), field("missing"));
        assert_eq!(errors.len(), 3);
    }

    #[test]
    fn an_earlier_problem_alone_rejects_valid_options() {
        let mut found = FieldErrors::new();
        push_error(&mut found, "machine_id", "unknown machine");
        assert!(check(SubmitOptionsBody::default().into(), found).is_err());
    }

    #[test]
    fn valid_options_take_their_values_or_defaults() {
        let defaults = check(SubmitOptionsBody::default().into(), FieldErrors::new())
            .unwrap_or_else(|e| panic!("defaults rejected: {e:?}"));
        assert_eq!((defaults.timeout, defaults.priority), (300, 1));

        let snapshot = Uuid::nil();
        let opts = SubmitOptions {
            visibility: Some("instance".into()),
            platform: Some("linux".into()),
            snapshot_id: Some(snapshot.to_string()),
            timeout: Some(60),
            priority: Some(5),
            ..SubmitOptions::from(SubmitOptionsBody::default())
        };
        let valid =
            check(opts, FieldErrors::new()).unwrap_or_else(|e| panic!("valid rejected: {e:?}"));
        assert_eq!((valid.timeout, valid.priority), (60, 5));
        assert_eq!(valid.visibility, Some(TaskVisibility::Instance));
        assert!(matches!(valid.platform, Some(MachinePlatform::Linux)));
        assert_eq!(valid.snapshot_id, Some(snapshot));
    }
}
