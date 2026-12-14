//! JSON bodies for the error responses axum produces on its own.
//!
//! Extractor rejections (malformed JSON, a wrong `Content-Type`, an invalid
//! path or query parameter, an oversized body) and unmatched methods answer
//! with a plain-text or empty body. [`json_error_bodies`] rewrites those into
//! the API's `{"error": "..."}` form, keeping the status and headers, so every
//! API error has the same shape as an [`Error`].

use axum::body::{self, Body};
use axum::extract::Request;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;

use super::error::Error;

/// Largest error body read for rewriting. axum's rejection messages are a
/// few hundred bytes; a longer body keeps only the status's reason phrase.
const MAX_REWRITTEN_BODY: usize = 64 * 1024;

/// Rewrite an error response whose body is plain text or absent into
/// `{"error": <body>}`, falling back to the status's reason phrase when the
/// body is empty.
///
/// Successful responses, JSON bodies and error bodies of any other media type
/// pass through untouched, as do every header but `Content-Type` and
/// `Content-Length` (`Allow`, `Retry-After`, `WWW-Authenticate` are kept).
pub(crate) async fn json_error_bodies(req: Request, next: Next) -> Response {
    let response = next.run(req).await;
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error())
        || !is_plain_or_absent(response.headers())
    {
        return response;
    }

    let (mut parts, body) = response.into_parts();
    let text = body::to_bytes(body, MAX_REWRITTEN_BODY)
        .await
        .ok()
        .and_then(|bytes| String::from_utf8(bytes.into()).ok())
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| status.canonical_reason().unwrap_or("Error").to_owned());

    let json = serde_json::json!({ "error": text }).to_string();
    parts.headers.remove(CONTENT_LENGTH);
    parts
        .headers
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Response::from_parts(parts, Body::from(json))
}

/// Whether the response body is `text/plain` or carries no `Content-Type`.
fn is_plain_or_absent(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers.get(CONTENT_TYPE) else {
        return true;
    };
    content_type.to_str().is_ok_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("text/plain"))
    })
}

/// Fallback for paths under `/v1` that match no route.
pub(crate) async fn not_found() -> Error {
    Error::NotFound
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::extract::{Json, Path, Query};
    use axum::http::header::{ALLOW, RETRY_AFTER};
    use axum::http::{Method, StatusCode};
    use axum::middleware;
    use axum::routing::{any, get, post};
    use http_body_util::BodyExt;
    use serde::Deserialize;
    use tower::ServiceExt;

    use super::*;

    #[derive(Deserialize)]
    struct Item {
        #[expect(dead_code, reason = "only deserialization is exercised")]
        name: String,
    }

    #[derive(Deserialize)]
    struct Page {
        #[expect(dead_code, reason = "only deserialization is exercised")]
        limit: u32,
    }

    fn app() -> Router {
        Router::new()
            .route("/v1/items", post(|Json(_): Json<Item>| async { "created" }))
            .route("/v1/items/{id}", get(|Path(_): Path<i32>| async { "item" }))
            .route("/v1/page", get(|Query(_): Query<Page>| async { "page" }))
            .route(
                "/v1/throttled",
                get(|| async {
                    Error::TooManyRequests {
                        retry_after_secs: 7,
                    }
                }),
            )
            .route(
                "/v1/blob",
                get(|| async {
                    (
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        [(CONTENT_TYPE, "application/octet-stream")],
                        "raw",
                    )
                }),
            )
            .route("/v1", any(not_found))
            .route("/v1/{*rest}", any(not_found))
            .layer(middleware::from_fn(json_error_bodies))
    }

    async fn send(method: Method, uri: &str, content_type: Option<&str>, body: &str) -> Response {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(content_type) = content_type {
            req = req.header(CONTENT_TYPE, content_type);
        }
        let req = req
            .body(Body::from(body.to_owned()))
            .expect("valid request");
        app().oneshot(req).await.expect("infallible router")
    }

    async fn into_parts(response: Response) -> (StatusCode, HeaderMap, Vec<u8>) {
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.expect("body").to_bytes().to_vec();
        (parts.status, parts.headers, bytes)
    }

    /// The `error` message of a JSON error body, asserting its media type.
    fn error_message(headers: &HeaderMap, body: &[u8]) -> String {
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        let value: serde_json::Value = serde_json::from_slice(body).expect("JSON body");
        value["error"].as_str().expect("`error` string").to_owned()
    }

    #[tokio::test]
    async fn extractor_rejections_keep_their_status_and_message_as_json() {
        let cases = [
            (
                Method::POST,
                "/v1/items",
                Some("application/json"),
                "{",
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::POST,
                "/v1/items",
                None,
                "{}",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                Method::POST,
                "/v1/items",
                Some("application/json"),
                "{}",
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                Method::GET,
                "/v1/items/abc",
                None,
                "",
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::GET,
                "/v1/page?limit=x",
                None,
                "",
                StatusCode::BAD_REQUEST,
            ),
        ];
        for (method, uri, content_type, body, want) in cases {
            let (status, headers, bytes) =
                into_parts(send(method.clone(), uri, content_type, body).await).await;
            assert_eq!(status, want, "{method} {uri} {body:?}");
            let message = error_message(&headers, &bytes);
            assert!(!message.is_empty(), "{method} {uri}: empty message");
        }
    }

    #[tokio::test]
    async fn missing_field_message_names_the_field() {
        let (_, headers, bytes) =
            into_parts(send(Method::POST, "/v1/items", Some("application/json"), "{}").await).await;
        assert!(error_message(&headers, &bytes).contains("name"));
    }

    #[tokio::test]
    async fn unmatched_method_answers_json_and_keeps_allow() {
        let (status, headers, bytes) =
            into_parts(send(Method::DELETE, "/v1/items", None, "").await).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(headers[ALLOW], "POST");
        assert_eq!(error_message(&headers, &bytes), "Method Not Allowed");
    }

    #[tokio::test]
    async fn unknown_api_paths_answer_json_not_found() {
        for uri in ["/v1", "/v1/nope", "/v1/items/1/extra"] {
            let (status, headers, bytes) = into_parts(send(Method::GET, uri, None, "").await).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
            assert_eq!(
                error_message(&headers, &bytes),
                Error::NotFound.to_string(),
                "{uri}"
            );
        }
    }

    #[tokio::test]
    async fn json_errors_keep_their_body_and_headers() {
        let (status, headers, bytes) =
            into_parts(send(Method::GET, "/v1/throttled", None, "").await).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(headers[RETRY_AFTER], "7");
        assert_eq!(
            error_message(&headers, &bytes),
            Error::TooManyRequests {
                retry_after_secs: 7
            }
            .to_string()
        );
    }

    #[tokio::test]
    async fn successes_and_other_media_types_pass_through() {
        let (status, headers, bytes) =
            into_parts(send(Method::GET, "/v1/items/1", None, "").await).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers[CONTENT_TYPE]
                .to_str()
                .expect("ascii")
                .starts_with("text/plain")
        );
        assert_eq!(bytes, b"item");

        let (status, headers, bytes) =
            into_parts(send(Method::GET, "/v1/blob", None, "").await).await;
        assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(headers[CONTENT_TYPE], "application/octet-stream");
        assert_eq!(bytes, b"raw");
    }
}
