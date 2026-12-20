//! `/v1/identify`: identification status, source listings, rule/magic file
//! and `identify.toml` editing with etag preconditions, draft validation and
//! test identification.

use crate::http::auth::principal::Principal;
use crate::http::auth::routes::{Access, Routes};
use crate::http::samples::visible_sample;
use crate::http::{AppState, Result, error::Error};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::header::IF_MATCH;
use axum::http::{HeaderMap, Method};
use axum::routing::{delete, get, post, put};
use axum_typed_multipart::{FieldData, TryFromMultipart, TypedMultipart};
use malbox_auth::Permission;
use malbox_file_identification::{
    Draft, Identification, Identifier, IdentifyError, Origin, SourceContent, SourceKind, Sources,
    Status, StockView, TypeEntry, UserConfig,
};
use malbox_utils::blob::StorageError;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

/// Body limit of single-source writes: a 1 MiB source survives JSON
/// escaping (up to 6x for control characters), so oversized content gets
/// the identifier's 422 rather than a bare 413.
const SOURCE_BODY_LIMIT: usize = 8 << 20;

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    status,
    get_config,
    put_config,
    sources,
    stock,
    types,
    test,
    validate,
    get_source,
    put_source,
    delete_source,
))]
pub(crate) struct ApiDoc;

/// Routes under `/v1/identify`; test uploads and drafts are capped at
/// `max_upload_size` bytes.
pub(crate) fn routes(max_upload_size: usize) -> Routes {
    let upload_limit = DefaultBodyLimit::max(max_upload_size);
    let source_limit = DefaultBodyLimit::max(SOURCE_BODY_LIMIT);
    let read = Access::Authenticated;
    let manage = Access::Permission(Permission::IdentifyManage);
    Routes::new()
        .get("/v1/identify", read, status)
        .get("/v1/identify/sources", read, sources)
        .get("/v1/identify/stock", read, stock)
        .get("/v1/identify/types", read, types)
        .route(
            Method::GET,
            "/v1/identify/config",
            read,
            get(get_config).layer(source_limit),
        )
        .route(
            Method::PUT,
            "/v1/identify/config",
            manage,
            put(put_config).layer(source_limit),
        )
        .route(
            Method::POST,
            "/v1/identify/validate",
            manage,
            post(validate).layer(upload_limit),
        )
        .route(
            Method::POST,
            "/v1/identify/test",
            manage,
            post(test).layer(upload_limit),
        )
        .route(
            Method::GET,
            "/v1/identify/{kind}/{file}",
            read,
            get(get_source).layer(source_limit),
        )
        .route(
            Method::PUT,
            "/v1/identify/{kind}/{file}",
            manage,
            put(put_source).layer(source_limit),
        )
        .route(
            Method::DELETE,
            "/v1/identify/{kind}/{file}",
            manage,
            delete(delete_source).layer(source_limit),
        )
}

/// Maps identification errors to API errors: invalid sources become 422
/// keyed by source (`rules/<file>`, `identify.toml`, ...).
fn identify_error(e: IdentifyError) -> Error {
    match e {
        IdentifyError::Sources(errors) => {
            let mut by_source: HashMap<Cow<'static, str>, Vec<Cow<'static, str>>> = HashMap::new();
            for e in errors {
                by_source
                    .entry(e.source.into())
                    .or_default()
                    .push(e.message.into());
            }
            Error::UnprocessableEntity { errors: by_source }
        }
        IdentifyError::InvalidName(name) => Error::unprocessable_entity([(
            "name",
            format!(
                "`{name}` must be lowercase letters, digits, `-` or `_` (at most 64, starting with a letter or digit) plus the file extension"
            ),
        )]),
        IdentifyError::TooLarge { limit } => {
            Error::unprocessable_entity([("content", format!("must be at most {limit} bytes"))])
        }
        IdentifyError::NotFound(_) => Error::NotFound,
        IdentifyError::PreconditionFailed(reason) => Error::PreconditionFailed(reason),
        other => Error::Internal(other.to_string()),
    }
}

/// The `If-Match` header, if present and non-empty.
fn if_match(headers: &HeaderMap) -> Option<String> {
    headers
        .get(IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn source_kind(kind: &str) -> Result<SourceKind> {
    match kind {
        "rules" => Ok(SourceKind::Rules),
        "magic" => Ok(SourceKind::Magic),
        _ => Err(Error::NotFound),
    }
}

/// Runs `f` on the identifier off the async runtime.
async fn blocking<T: Send + 'static>(
    state: &AppState,
    f: impl FnOnce(&Identifier) -> std::result::Result<T, IdentifyError> + Send + 'static,
) -> Result<T> {
    let identifier = Arc::clone(&state.identifier);
    tokio::task::spawn_blocking(move || f(&identifier))
        .await
        .map_err(|e| Error::Internal(format!("identification task failed: {e}")))?
        .map_err(identify_error)
}

/// Get the identification status
///
/// Returns the generation of the loaded identification sources, the error of
/// the last failed reload, whether the Magika model is available, and counts
/// of the loaded sources. The generation increases with every applied change;
/// changes also arrive as `identify` events on `GET /v1/events`.
#[utoipa::path(
    get,
    path = "/v1/identify",
    tag = "identify",
    operation_id = "get_identify_status",
    responses(
        (status = 200, description = "The identification status.", body = Status),
    )
)]
async fn status(State(state): State<AppState>) -> Result<Json<Status>> {
    blocking(&state, |id| Ok(id.status())).await.map(Json)
}

/// List identification source files
///
/// Lists the YARA rule files and libmagic files: your files from the source
/// directory, then the read-only stock file of each kind (`al4.yar`,
/// `al4.magic`). Each entry has the etag you need to replace or delete the
/// file, and YARA files list their loaded rules. Also returns the etag of
/// `identify.toml`.
#[utoipa::path(
    get,
    path = "/v1/identify/sources",
    tag = "identify",
    operation_id = "list_identify_sources",
    responses(
        (status = 200, description = "The rule and magic files and the `identify.toml` etag.", body = Sources),
    )
)]
async fn sources(State(state): State<AppState>) -> Result<Json<Sources>> {
    blocking(&state, Identifier::sources).await.map(Json)
}

/// Get the stock identification tables
///
/// Returns the tables shipped with Malbox: the mapping rows, the Magika
/// label map, the untrusted MIME map, and the per-type settings. Your
/// `identify.toml` entries are consulted before these.
#[utoipa::path(
    get,
    path = "/v1/identify/stock",
    tag = "identify",
    operation_id = "get_identify_stock",
    responses(
        (status = 200, description = "The stock tables.", body = StockView),
    )
)]
async fn stock(State(state): State<AppState>) -> Result<Json<StockView>> {
    blocking(&state, |id| Ok(id.stock())).await.map(Json)
}

/// List artifact types
///
/// Returns every artifact type the loaded sources can assign, sorted by
/// name, with its canonical extension. Mapping types with a
/// `{mime_subtype}` placeholder are not listed.
#[utoipa::path(
    get,
    path = "/v1/identify/types",
    tag = "identify",
    operation_id = "list_artifact_types",
    responses(
        (status = 200, description = "Every known artifact type, sorted by name.", body = Vec<TypeEntry>),
    )
)]
async fn types(State(state): State<AppState>) -> Result<Json<Vec<TypeEntry>>> {
    blocking(&state, |id| Ok(id.types())).await.map(Json)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct OriginQuery {
    /// Which file to read: `user` (default) for a file in the source
    /// directory, `stock` for the stock file (`al4.yar` or `al4.magic`).
    origin: Option<Origin>,
}

/// Get an identification source file
///
/// Returns the contents and etag of one YARA rule file (`kind` = `rules`) or
/// libmagic file (`kind` = `magic`). Pass `origin=stock` to read the stock
/// file.
#[utoipa::path(
    get,
    path = "/v1/identify/{kind}/{file}",
    tag = "identify",
    operation_id = "get_identify_source",
    params(
        ("kind" = String, Path, description = "Source kind: `rules` (YARA) or `magic` (libmagic)."),
        ("file" = String, Path, description = "File name, for example `custom.yar`, `custom.magic`, or the stock `al4.yar` / `al4.magic`."),
        OriginQuery,
    ),
    responses(
        (status = 200, description = "The file's contents and etag.", body = SourceContent),
        (status = 404, description = "`kind` is not `rules` or `magic`, the user file does not exist, or `origin=stock` names a file other than the stock one.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The user file name is invalid (key `name`).", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn get_source(
    State(state): State<AppState>,
    Path((kind, file)): Path<(String, String)>,
    Query(query): Query<OriginQuery>,
) -> Result<Json<SourceContent>> {
    let kind = source_kind(&kind)?;
    let origin = query.origin.unwrap_or(Origin::User);
    blocking(&state, move |id| id.read_source(kind, origin, &file))
        .await
        .map(Json)
}

/// New contents of a source file. Unknown fields are rejected.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct PutSourceRequest {
    /// Complete file contents, at most 1 MiB.
    content: String,
}

/// The applied write.
#[derive(Serialize, utoipa::ToSchema)]
struct PutSourceResponse {
    /// File name.
    name: String,
    /// The file's new etag, for the next `If-Match`.
    etag: Option<String>,
    /// Generation now loaded.
    generation: u64,
}

/// Create or replace an identification source file
///
/// Writes a YARA rule file (`kind` = `rules`, name ending in `.yar` or
/// `.yara`) or libmagic file (`kind` = `magic`, name ending in `.magic`) in
/// the source directory. File names are lowercase letters, digits, `-` and
/// `_`, at most 64 characters and starting with a letter or digit, plus the
/// extension. The stock files are never changed.
///
/// To create a file, send no `If-Match`. To replace one, send its current
/// etag (from `GET /v1/identify/sources`, a read, or a previous write) or
/// `*`. Malbox compiles all sources with the change first and writes nothing
/// if they do not compile. A successful write reloads the sources at once and
/// sends an `identify` event on `GET /v1/events`.
///
/// The request body is limited to 8 MiB and the file contents to 1 MiB.
#[utoipa::path(
    put,
    path = "/v1/identify/{kind}/{file}",
    tag = "identify",
    operation_id = "put_identify_source",
    params(
        ("kind" = String, Path, description = "Source kind: `rules` (YARA) or `magic` (libmagic)."),
        ("file" = String, Path, description = "File name, for example `custom.yar` or `custom.magic`."),
        ("If-Match" = Option<String>, Header, description = "Required to replace an existing file: its etag (quotes optional) or `*`. Omit it to create a file."),
    ),
    request_body = PutSourceRequest,
    responses(
        (status = 200, description = "The file was written and the sources reloaded.", body = PutSourceResponse),
        (status = 404, description = "`kind` is not `rules` or `magic`.", body = crate::http::openapi::ErrorBody),
        (status = 412, description = "The file exists and no `If-Match` was sent, the etag does not match the file on disk, or `If-Match` was sent for a file that does not exist.", body = crate::http::openapi::ErrorBody),
        (status = 413, description = "The request body exceeds 8 MiB.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The file name is invalid (key `name`), the contents exceed 1 MiB (key `content`), or the sources do not compile with the change; compile errors are keyed by source, for example `rules/custom.yar`. Nothing was written.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn put_source(
    State(state): State<AppState>,
    Path((kind, file)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<PutSourceRequest>,
) -> Result<Json<PutSourceResponse>> {
    let kind = source_kind(&kind)?;
    let tag = if_match(&headers);
    let name = file.clone();
    let applied = blocking(&state, move |id| {
        id.put_source(kind, &file, &body.content, tag.as_deref())
    })
    .await?;
    Ok(Json(PutSourceResponse {
        name,
        etag: applied.etag,
        generation: applied.generation,
    }))
}

/// The applied deletion.
#[derive(Serialize, utoipa::ToSchema)]
struct GenerationResponse {
    /// Generation now loaded.
    generation: u64,
}

/// Delete an identification source file
///
/// Deletes one of your YARA rule or libmagic files once the remaining
/// sources compile; the stock files are never changed. Send the file's etag (or
/// `*`) in `If-Match`. A successful delete reloads the sources at once and
/// sends an `identify` event on `GET /v1/events`.
#[utoipa::path(
    delete,
    path = "/v1/identify/{kind}/{file}",
    tag = "identify",
    operation_id = "delete_identify_source",
    params(
        ("kind" = String, Path, description = "Source kind: `rules` (YARA) or `magic` (libmagic)."),
        ("file" = String, Path, description = "File name, for example `custom.yar` or `custom.magic`."),
        ("If-Match" = String, Header, description = "The file's etag (quotes optional) or `*`."),
    ),
    responses(
        (status = 200, description = "The file was deleted and the sources reloaded.", body = GenerationResponse),
        (status = 404, description = "`kind` is not `rules` or `magic`, or the file does not exist.", body = crate::http::openapi::ErrorBody),
        (status = 412, description = "`If-Match` is missing, or the etag does not match the file on disk.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The file name is invalid (key `name`), or the remaining sources do not compile; compile errors are keyed by source. Nothing was deleted.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn delete_source(
    State(state): State<AppState>,
    Path((kind, file)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<GenerationResponse>> {
    let kind = source_kind(&kind)?;
    let tag = if_match(&headers).ok_or_else(|| {
        Error::PreconditionFailed("send If-Match with the file's etag".to_string())
    })?;
    let applied = blocking(&state, move |id| id.delete_source(kind, &file, &tag)).await?;
    Ok(Json(GenerationResponse {
        generation: applied.generation,
    }))
}

/// `identify.toml` and its etag.
#[derive(Serialize, utoipa::ToSchema)]
struct ConfigResponse {
    /// The configuration; empty when the file does not exist.
    config: UserConfig,
    /// Etag of `identify.toml`; `null` when the file does not exist.
    etag: Option<String>,
}

/// Get the identification configuration
///
/// Returns your `identify.toml` as JSON (mapping rows, Magika labels,
/// untrusted MIME types, type settings, disabled stock rules) with its etag.
/// A missing file is an empty configuration with a `null` etag.
#[utoipa::path(
    get,
    path = "/v1/identify/config",
    tag = "identify",
    operation_id = "get_identify_config",
    responses(
        (status = 200, description = "The configuration and its etag.", body = ConfigResponse),
        (status = 422, description = "`identify.toml` on disk does not parse (key `identify.toml`).", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn get_config(State(state): State<AppState>) -> Result<Json<ConfigResponse>> {
    let (config, etag) = blocking(&state, Identifier::config).await?;
    Ok(Json(ConfigResponse { config, etag }))
}

/// A replacement `identify.toml`. Unknown fields are rejected.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct PutConfigRequest {
    /// The complete new configuration.
    config: UserConfig,
}

/// The applied configuration.
#[derive(Serialize, utoipa::ToSchema)]
struct PutConfigResponse {
    /// The new etag of `identify.toml`, for the next `If-Match`.
    etag: Option<String>,
    /// Generation now loaded.
    generation: u64,
}

/// Replace the identification configuration
///
/// Writes `identify.toml` from JSON once all sources compile with it.
/// Malbox rewrites the whole file, so comments in a hand-edited file are
/// lost. If the file exists, send its etag (from `GET /v1/identify/config`
/// or `GET /v1/identify/sources`) or `*` in `If-Match`; if it does not,
/// send no `If-Match`. A successful write reloads the sources at once and
/// sends an `identify` event on `GET /v1/events`.
///
/// The request body is limited to 8 MiB and the written file to 256 KiB.
#[utoipa::path(
    put,
    path = "/v1/identify/config",
    tag = "identify",
    operation_id = "put_identify_config",
    params(
        ("If-Match" = Option<String>, Header, description = "Required when `identify.toml` exists: its etag (quotes optional) or `*`. Omit it when the file does not exist."),
    ),
    request_body = PutConfigRequest,
    responses(
        (status = 200, description = "The configuration was written and the sources reloaded.", body = PutConfigResponse),
        (status = 412, description = "The file exists and no `If-Match` was sent, the etag does not match the file on disk, or `If-Match` was sent while the file does not exist.", body = crate::http::openapi::ErrorBody),
        (status = 413, description = "The request body exceeds 8 MiB.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The written file would exceed 256 KiB (key `content`), or the sources do not compile with it; errors are keyed by source, for example `identify.toml`. Nothing was written.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn put_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PutConfigRequest>,
) -> Result<Json<PutConfigResponse>> {
    let tag = if_match(&headers);
    let applied = blocking(&state, move |id| {
        id.put_config(&body.config, tag.as_deref())
    })
    .await?;
    Ok(Json(PutConfigResponse {
        etag: applied.etag,
        generation: applied.generation,
    }))
}

/// A successful check.
#[derive(Serialize, utoipa::ToSchema)]
struct OkResponse {
    /// Always `true`.
    ok: bool,
}

/// Validate unsaved identification changes
///
/// Applies a draft on top of the sources on disk and checks that the result
/// compiles, without writing or loading anything. Use it to check edits
/// before saving them with the `PUT` endpoints, and `POST
/// /v1/identify/test` to see how a draft identifies a file.
///
/// The request body is limited to `[http] max_upload_size`. Concurrent
/// validations and draft tests run one at a time.
#[utoipa::path(
    post,
    path = "/v1/identify/validate",
    tag = "identify",
    operation_id = "validate_identify_draft",
    request_body = Draft,
    responses(
        (status = 200, description = "The sources compile with the draft applied.", body = OkResponse),
        (status = 413, description = "The request body exceeds `[http] max_upload_size`.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "A draft file name is invalid (key `name`), a file exceeds 1 MiB or the configuration 256 KiB (key `content`), or the sources do not compile; compile errors are keyed by source, for example `rules/custom.yar` or `identify.toml`.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn validate(
    State(state): State<AppState>,
    Json(draft): Json<Draft>,
) -> Result<Json<OkResponse>> {
    blocking(&state, move |id| id.validate(&draft)).await?;
    Ok(Json(OkResponse { ok: true }))
}

/// Multipart form of `POST /v1/identify/test`.
#[derive(TryFromMultipart)]
struct TestFields {
    #[form_data(limit = "unlimited")]
    file: Option<FieldData<Bytes>>,
    sha256: Option<String>,
    name: Option<String>,
    /// JSON-encoded [`Draft`].
    draft: Option<String>,
}

/// Multipart form of `POST /v1/identify/test`.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "OpenAPI description of the multipart form")]
struct TestForm {
    /// File to identify. Send exactly one of `file` and `sha256`.
    #[schema(value_type = Option<String>, format = Binary)]
    file: Option<Vec<u8>>,
    /// SHA-256 of a stored sample you can see, as 64 hexadecimal characters.
    /// Send exactly one of `file` and `sha256`.
    sha256: Option<String>,
    /// File name whose extension the identification uses. Defaults to the
    /// uploaded file's name; a sample given by `sha256` has none.
    name: Option<String>,
    /// JSON-encoded draft, as the body of `POST /v1/identify/validate`, to
    /// identify the file with unsaved changes as well.
    draft: Option<String>,
}

/// Identifications of a test file.
#[derive(Serialize, utoipa::ToSchema)]
struct TestResponse {
    /// Identification with the loaded sources.
    saved: Identification,
    /// Identification with the sources on disk plus the draft (trace
    /// generation `0`); `null` without a draft.
    draft: Option<Identification>,
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Test file identification
///
/// Identifies an uploaded file, or a stored sample by SHA-256, with the
/// loaded sources and, when you send a `draft`, also with the sources on
/// disk plus the draft. Nothing is saved: the file is not stored and the
/// draft is not written. A sample given by `sha256` must be one you can
/// see.
///
/// The request body is limited to `[http] max_upload_size`. Concurrent
/// draft tests and validations compile one at a time.
#[utoipa::path(
    post,
    path = "/v1/identify/test",
    tag = "identify",
    operation_id = "test_identification",
    request_body(content = TestForm, content_type = "multipart/form-data"),
    responses(
        (status = 200, description = "The identification with the saved sources and, with a draft, with the draft.", body = TestResponse),
        (status = 400, description = "The body is not a valid multipart form.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No sample with this `sha256` is visible to you, or its file is missing from storage.", body = crate::http::openapi::ErrorBody),
        (status = 413, description = "The request body exceeds `[http] max_upload_size`.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "Not exactly one of `file` and `sha256` was sent (key `file`), `sha256` is not 64 hexadecimal characters (key `sha256`), `draft` is not a valid draft (key `draft`), or the draft is invalid or does not compile (keys as for validation).", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn test(
    State(state): State<AppState>,
    principal: Principal,
    TypedMultipart(fields): TypedMultipart<TestFields>,
) -> Result<Json<TestResponse>> {
    let draft = fields
        .draft
        .as_deref()
        .map(serde_json::from_str::<Draft>)
        .transpose()
        .map_err(|e| Error::unprocessable_entity([("draft", e.to_string())]))?;
    let (data, default_name) = match (fields.file, fields.sha256) {
        (Some(file), None) => (file.contents, file.metadata.file_name),
        (None, Some(sha256)) => {
            if !is_sha256(&sha256) {
                return Err(Error::unprocessable_entity([(
                    "sha256",
                    "must be 64 hexadecimal characters",
                )]));
            }
            // A stored sample is test input only for those who can see it.
            let sha256 = sha256.to_ascii_lowercase();
            visible_sample(&state, &principal, "sha256", &sha256).await?;
            let data = state.blobs.get_sample(&sha256).await.map_err(|e| match e {
                StorageError::NotFound(_) => Error::NotFound,
                e => Error::Internal(format!("Failed to read sample: {e}")),
            })?;
            (data, None)
        }
        _ => {
            return Err(Error::unprocessable_entity([(
                "file",
                "send exactly one of file or sha256",
            )]));
        }
    };
    let name = fields.name.or(default_name);
    let (saved, draft) = blocking(&state, move |id| {
        id.test(&data, name.as_deref(), draft.as_ref())
    })
    .await?;
    Ok(Json(TestResponse { saved, draft }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use malbox_file_identification::SourceError;

    async fn body(e: Error) -> (StatusCode, serde_json::Value) {
        let response = e.into_response();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).expect("json body"))
    }

    #[tokio::test]
    async fn source_errors_are_keyed_by_source() {
        let e = identify_error(IdentifyError::Sources(vec![
            SourceError {
                source: "rules/a.yar".into(),
                message: "one".into(),
            },
            SourceError {
                source: "rules/a.yar".into(),
                message: "two".into(),
            },
            SourceError {
                source: "identify.toml".into(),
                message: "three".into(),
            },
        ]));
        let (status, json) = body(e).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            json["errors"]["rules/a.yar"],
            serde_json::json!(["one", "two"])
        );
        assert_eq!(
            json["errors"]["identify.toml"],
            serde_json::json!(["three"])
        );
    }

    #[tokio::test]
    async fn other_errors_map_to_statuses() {
        let (status, json) = body(identify_error(IdentifyError::PreconditionFailed(
            "file changed on disk".into(),
        )))
        .await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED);
        assert!(
            json["error"]
                .as_str()
                .is_some_and(|m| m.contains("file changed on disk"))
        );
        let (status, json) = body(identify_error(IdentifyError::TooLarge { limit: 10 })).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            json["errors"]["content"],
            serde_json::json!(["must be at most 10 bytes"])
        );
        let (status, json) = body(identify_error(IdentifyError::InvalidName("A".into()))).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(json["errors"]["name"].is_array());
        let (status, _) = body(identify_error(IdentifyError::NotFound("x".into()))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn if_match_header() {
        let mut headers = HeaderMap::new();
        assert_eq!(if_match(&headers), None);
        headers.insert(IF_MATCH, HeaderValue::from_static("  "));
        assert_eq!(if_match(&headers), None);
        headers.insert(IF_MATCH, HeaderValue::from_static(" \"abc\" "));
        assert_eq!(if_match(&headers).as_deref(), Some("\"abc\""));
    }
}
