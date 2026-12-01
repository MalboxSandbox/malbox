//! `/v1/identify`: identification status, source listings, rule/magic file
//! and `identify.toml` editing with etag preconditions, draft validation and
//! test identification.

use crate::http::{AppState, Result, error::Error};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::HeaderMap;
use axum::http::header::IF_MATCH;
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_typed_multipart::{FieldData, TryFromMultipart, TypedMultipart};
use malbox_identify::{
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

/// Routes under `/v1/identify`; test uploads and drafts are capped at
/// `max_upload_size` bytes.
pub(crate) fn router(max_upload_size: usize) -> Router<AppState> {
    let upload_limit = DefaultBodyLimit::max(max_upload_size);
    let source_limit = DefaultBodyLimit::max(SOURCE_BODY_LIMIT);
    Router::new()
        .route("/v1/identify", get(status))
        .route("/v1/identify/sources", get(sources))
        .route("/v1/identify/stock", get(stock))
        .route("/v1/identify/types", get(types))
        .route(
            "/v1/identify/config",
            get(get_config).put(put_config).layer(source_limit),
        )
        .route("/v1/identify/validate", post(validate).layer(upload_limit))
        .route("/v1/identify/test", post(test).layer(upload_limit))
        .route(
            "/v1/identify/{kind}/{file}",
            get(get_source)
                .put(put_source)
                .delete(delete_source)
                .layer(source_limit),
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

async fn status(State(state): State<AppState>) -> Result<Json<Status>> {
    blocking(&state, |id| Ok(id.status())).await.map(Json)
}

async fn sources(State(state): State<AppState>) -> Result<Json<Sources>> {
    blocking(&state, Identifier::sources).await.map(Json)
}

async fn stock(State(state): State<AppState>) -> Result<Json<StockView>> {
    blocking(&state, |id| Ok(id.stock())).await.map(Json)
}

async fn types(State(state): State<AppState>) -> Result<Json<Vec<TypeEntry>>> {
    blocking(&state, |id| Ok(id.types())).await.map(Json)
}

#[derive(Deserialize)]
struct OriginQuery {
    origin: Option<Origin>,
}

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutSourceRequest {
    content: String,
}

#[derive(Serialize)]
struct PutSourceResponse {
    name: String,
    etag: Option<String>,
    generation: u64,
}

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

#[derive(Serialize)]
struct GenerationResponse {
    generation: u64,
}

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

#[derive(Serialize)]
struct ConfigResponse {
    config: UserConfig,
    etag: Option<String>,
}

async fn get_config(State(state): State<AppState>) -> Result<Json<ConfigResponse>> {
    let (config, etag) = blocking(&state, Identifier::config).await?;
    Ok(Json(ConfigResponse { config, etag }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutConfigRequest {
    config: UserConfig,
}

#[derive(Serialize)]
struct PutConfigResponse {
    etag: Option<String>,
    generation: u64,
}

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

#[derive(Serialize)]
struct OkResponse {
    ok: bool,
}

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

#[derive(Serialize)]
struct TestResponse {
    saved: Identification,
    draft: Option<Identification>,
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn test(
    State(state): State<AppState>,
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
            let data = state
                .blobs
                .get_sample(&sha256.to_ascii_lowercase())
                .await
                .map_err(|e| match e {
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
    use malbox_identify::SourceError;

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
