//! HTTP client for the malbox daemon REST API.
//!
//! Requests return the daemon's JSON as sent, so `--format json` prints every
//! field; commands read the fields they show through the view types in the
//! submodules.

pub(crate) mod marketplace;
pub(crate) mod reports;
mod sse;
pub(crate) mod tasks;

pub(crate) use sse::{EventStream, ServerEvent};

use crate::error::{CliError, Result};
use reqwest::header::{AUTHORIZATION, COOKIE, HeaderMap, HeaderValue, ORIGIN, SET_COOKIE};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode, Url, multipart};
use serde_json::{Value, json};
use std::error::Error as _;
use std::time::Duration;

/// Longest wait for a connection. Requests themselves have no limit:
/// provisioning answers after minutes and event streams stay open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Client for the daemon's `/v1` HTTP API rooted at a base URL.
#[derive(Debug, Clone)]
pub(crate) struct ApiClient {
    client: Client,
    base: Url,
    /// Why the API token could not be used; returned by every request instead of
    /// sending one without the intended credential.
    token_error: Option<String>,
}

/// Query parameters; absent values are left out.
#[derive(Debug, Default, Clone)]
pub(crate) struct Query(Vec<(&'static str, String)>);

impl Query {
    /// Adds `key` when `value` is `Some`.
    pub(crate) fn with(mut self, key: &'static str, value: Option<impl ToString>) -> Self {
        if let Some(value) = value {
            self.0.push((key, value.to_string()));
        }
        self
    }
}

/// How an endpoint splits its list into pages.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Paging {
    /// Query parameter naming where the page starts.
    pub cursor: &'static str,
    /// Response field holding the next page's `cursor`; null on the last page.
    pub next: &'static str,
    /// Largest page the endpoint serves.
    pub max: usize,
}

/// Items read from a paged endpoint.
#[derive(Debug)]
pub(crate) struct Listing {
    /// The items as sent.
    pub items: Value,
    /// Whether more items follow.
    pub more: bool,
    /// The last page's `total`, for endpoints that report one.
    pub total: Option<Value>,
}

impl ApiClient {
    /// Creates a client for the daemon at `base_url`; a trailing `/` is ignored.
    ///
    /// When `token` holds a token, every request carries it as
    /// `Authorization: Bearer <token>`. A token that failed to load, or is not a valid
    /// header value, does not fail here: every request then returns
    /// [`CliError::Token`], so commands that never call the API still work.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::InvalidArgument`] if `base_url` is not an HTTP URL and
    /// [`CliError::Http`] if the HTTP client cannot be initialised.
    pub(crate) fn new(
        base_url: &str,
        token: Result<Option<String>, malbox_config::ConfigError>,
    ) -> Result<Self> {
        let base = Url::parse(base_url)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
            .ok_or_else(|| {
                CliError::InvalidArgument(format!(
                    "'{base_url}' is not a daemon URL such as http://127.0.0.1:8080"
                ))
            })?;
        let mut headers = HeaderMap::new();
        let mut token_error = None;
        match token {
            Ok(Some(token)) => match sensitive(&format!("Bearer {token}")) {
                Some(value) => {
                    headers.insert(AUTHORIZATION, value);
                }
                None => token_error = Some("it contains invalid characters".to_string()),
            },
            Ok(None) => {}
            Err(e) => token_error = Some(e.to_string()),
        }
        Ok(Self {
            client: build_client(headers)?,
            base,
            token_error,
        })
    }

    /// The daemon's base URL, without a trailing `/`.
    pub(crate) fn base_url(&self) -> &str {
        self.base.as_str().trim_end_matches('/')
    }

    /// `<base>/v1/<path>`, each segment percent-encoded.
    fn endpoint(&self, path: &[&str]) -> Url {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("http URLs have path segments")
            .pop_if_empty()
            .push("v1")
            .extend(path);
        url
    }

    fn request(&self, method: Method, url: Url) -> Result<RequestBuilder> {
        match &self.token_error {
            Some(error) => Err(CliError::Token(error.clone())),
            None => Ok(self.client.request(method, url)),
        }
    }

    /// Sends `request` and turns transport failures and error statuses into errors.
    async fn execute(&self, request: RequestBuilder) -> Result<Response> {
        let response = request.send().await.map_err(|e| self.transport_error(e))?;
        check(response).await
    }

    fn transport_error(&self, e: reqwest::Error) -> CliError {
        if !(e.is_connect() || e.is_timeout()) {
            return CliError::Http(e);
        }
        let mut reason = e.to_string();
        let mut source = e.source();
        while let Some(inner) = source {
            reason = inner.to_string();
            source = inner.source();
        }
        CliError::Unreachable {
            url: self.base_url().to_owned(),
            reason,
        }
    }

    /// `GET /v1/<path>`.
    pub(crate) async fn get(&self, path: &[&str]) -> Result<Value> {
        self.get_with(path, &Query::default()).await
    }

    /// `GET /v1/<path>?<query>`.
    pub(crate) async fn get_with(&self, path: &[&str], query: &Query) -> Result<Value> {
        let url = with_query(self.endpoint(path), query);
        let response = self.execute(self.request(Method::GET, url)?).await?;
        Ok(response.json().await?)
    }

    /// Reads up to `limit` items (all when `None`) of a paged list.
    pub(crate) async fn list(
        &self,
        path: &[&str],
        query: &Query,
        paging: Paging,
        limit: Option<usize>,
    ) -> Result<Listing> {
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let left = limit.map_or(paging.max, |limit| limit - items.len());
            let page_query = query
                .clone()
                .with("limit", Some(left.min(paging.max)))
                .with(paging.cursor, cursor);
            let mut page = self.get_with(path, &page_query).await?;
            if let Some(Value::Array(page_items)) = page.get_mut("items").map(Value::take) {
                items.extend(page_items);
            }
            cursor = match page.get(paging.next) {
                Some(Value::String(next)) => Some(next.clone()),
                Some(Value::Number(next)) => Some(next.to_string()),
                _ => None,
            };
            if cursor.is_none() || limit.is_some_and(|limit| items.len() >= limit) {
                return Ok(Listing {
                    items: Value::Array(items),
                    more: cursor.is_some(),
                    total: page.get_mut("total").map(Value::take),
                });
            }
        }
    }

    /// Sends `body` to `/v1/<path>`; `Null` when the daemon answers without one.
    pub(crate) async fn send(
        &self,
        method: Method,
        path: &[&str],
        body: Option<&Value>,
    ) -> Result<Value> {
        let mut request = self.request(method, self.endpoint(path))?;
        if let Some(body) = body {
            request = request.json(body);
        }
        read_json(self.execute(request).await?).await
    }

    /// `POST /v1/<path>` with a JSON body.
    pub(crate) async fn post(&self, path: &[&str], body: &Value) -> Result<Value> {
        self.send(Method::POST, path, Some(body)).await
    }

    /// `DELETE /v1/<path>`.
    pub(crate) async fn delete(&self, path: &[&str]) -> Result<Value> {
        self.send(Method::DELETE, path, None).await
    }

    /// Like [`Self::send`], with an `If-Match` header.
    pub(crate) async fn send_if_match(
        &self,
        method: Method,
        path: &[&str],
        body: Option<&Value>,
        etag: Option<&str>,
    ) -> Result<Value> {
        let mut request = self.request(method, self.endpoint(path))?;
        if let Some(body) = body {
            request = request.json(body);
        }
        if let Some(etag) = etag {
            request = request.header(reqwest::header::IF_MATCH, etag);
        }
        read_json(self.execute(request).await?).await
    }

    /// `POST /v1/<path>` with a multipart form.
    pub(crate) async fn upload(&self, path: &[&str], form: multipart::Form) -> Result<Value> {
        let request = self
            .request(Method::POST, self.endpoint(path))?
            .multipart(form);
        read_json(self.execute(request).await?).await
    }

    /// The raw body of `GET /v1/<path>`.
    pub(crate) async fn download(&self, path: &[&str]) -> Result<Vec<u8>> {
        let request = self.request(Method::GET, self.endpoint(path))?;
        Ok(self.execute(request).await?.bytes().await?.to_vec())
    }

    /// Opens the event stream `GET /v1/<path>?<query>`.
    pub(crate) async fn events(&self, path: &[&str], query: &Query) -> Result<EventStream> {
        let url = with_query(self.endpoint(path), query);
        let response = self.execute(self.request(Method::GET, url)?).await?;
        Ok(EventStream::new(response))
    }

    /// Sends a request to `path` (starting with `/`) as typed, and returns the
    /// response whatever its status.
    pub(crate) async fn raw(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Response> {
        // Appending to the base keeps the credential on the configured host.
        let url = Some(path)
            .filter(|path| path.starts_with('/'))
            .and_then(|path| Url::parse(&format!("{}{path}", self.base_url())).ok())
            .ok_or_else(|| {
                CliError::InvalidArgument(format!("'{path}' is not a path such as /v1/tasks"))
            })?;
        let mut request = self.request(method, url)?;
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        request.send().await.map_err(|e| self.transport_error(e))
    }

    /// Whether requests, passwords included, cross a network unencrypted.
    pub(crate) fn is_exposed(&self) -> bool {
        self.base.scheme() == "http" && !is_loopback(&self.base)
    }

    /// Whether the daemon answers its health check.
    pub(crate) async fn health(&self) -> Result<()> {
        // The health check needs no credential, so a broken token does not
        // hide whether the daemon runs.
        let url = Url::parse(&format!("{}/healthz", self.base_url()))
            .expect("a path appended to a valid URL is valid");
        let request = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(CONNECT_TIMEOUT)
            .build()?
            .get(url);
        self.execute(request).await.map(drop)
    }

    /// Signs in with a password and returns a client using that session.
    ///
    /// The daemon only lets a password session manage a user's own keys and
    /// sessions. End it with [`Self::sign_out`].
    ///
    /// # Errors
    ///
    /// Returns [`CliError::WrongPassword`] when the daemon rejects the credentials.
    pub(crate) async fn sign_in(&self, username: &str, password: &str) -> Result<Self> {
        let mut headers = HeaderMap::new();
        // The daemon takes logins and cookies from its own origin only, so
        // other websites cannot use a browser's session. The CLI has no
        // other website to protect from and names the daemon's origin.
        let origin = HeaderValue::from_str(&self.base.origin().ascii_serialization())
            .map_err(|_| CliError::InvalidArgument("the daemon URL has no origin".into()))?;
        headers.insert(ORIGIN, origin);
        let anonymous = Self {
            client: build_client(headers.clone())?,
            base: self.base.clone(),
            token_error: None,
        };
        let request = anonymous
            .request(Method::POST, anonymous.endpoint(&["auth", "login"]))?
            .json(&json!({ "username": username, "password": password }));
        let response = anonymous.execute(request).await.map_err(|e| match e {
            CliError::Unauthenticated => CliError::WrongPassword,
            other => other,
        })?;
        let cookie = response
            .headers()
            .get(SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .and_then(sensitive)
            .ok_or_else(|| {
                CliError::CommandFailed("the daemon started no session for this login".into())
            })?;
        headers.insert(COOKIE, cookie);
        Ok(Self {
            client: build_client(headers)?,
            ..anonymous
        })
    }

    /// Ends the session of a client returned by [`Self::sign_in`].
    pub(crate) async fn sign_out(&self) -> Result<()> {
        self.send(Method::POST, &["auth", "logout"], None)
            .await
            .map(drop)
    }
}

/// Whether `url` names this machine.
pub(crate) fn is_loopback(url: &Url) -> bool {
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    })
}

fn build_client(headers: HeaderMap) -> Result<Client> {
    Ok(Client::builder()
        .default_headers(headers)
        .connect_timeout(CONNECT_TIMEOUT)
        .build()?)
}

/// `value` as a header left out of debug output.
fn sensitive(value: &str) -> Option<HeaderValue> {
    let mut value = HeaderValue::from_str(value).ok()?;
    value.set_sensitive(true);
    Some(value)
}

fn with_query(mut url: Url, query: &Query) -> Url {
    if !query.0.is_empty() {
        url.query_pairs_mut().extend_pairs(&query.0);
    }
    url
}

async fn read_json(response: Response) -> Result<Value> {
    let body = response.bytes().await?;
    if body.is_empty() {
        return Ok(Value::Null);
    }
    Ok(serde_json::from_slice(&body)?)
}

/// Returns a successful response unchanged and the error of any other.
async fn check(response: Response) -> Result<Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response.text().await.unwrap_or_default();
    Err(status_error(status, &body))
}

/// The error a non-success `status` with `body` stands for.
pub(crate) fn status_error(status: StatusCode, body: &str) -> CliError {
    let message = error_message(body).unwrap_or_else(|| {
        status
            .canonical_reason()
            .map_or_else(|| status.to_string(), str::to_lowercase)
    });
    match status {
        StatusCode::UNAUTHORIZED => CliError::Unauthenticated,
        StatusCode::FORBIDDEN => CliError::Forbidden(message),
        // The daemon answers unknown IDs and unknown paths alike.
        StatusCode::NOT_FOUND if message == "Request path not found" => CliError::NotFound(
            "not found: it does not exist, or your account may not see it".into(),
        ),
        StatusCode::NOT_FOUND => CliError::NotFound(message),
        _ => CliError::Api {
            status: status.as_u16(),
            message,
        },
    }
}

/// The message of an `{"error": …}` body, or one line per field of a
/// validation body `{"errors": {field: [message, …]}}`.
fn error_message(body: &str) -> Option<String> {
    let body: Value = serde_json::from_str(body).ok()?;
    if let Some(error) = body.get("error").and_then(Value::as_str) {
        return Some(error.to_owned());
    }
    let lines: Vec<String> = body
        .get("errors")?
        .as_object()?
        .iter()
        .flat_map(|(field, messages)| {
            let messages = match messages {
                Value::Array(messages) => messages.as_slice(),
                one => std::slice::from_ref(one),
            };
            messages.iter().map(move |message| {
                let message = message
                    .as_str()
                    .map_or_else(|| message.to_string(), str::to_owned);
                format!("{field}: {message}")
            })
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(base: &str) -> ApiClient {
        ApiClient::new(base, Ok(None)).unwrap()
    }

    #[test]
    fn endpoints_encode_segments_and_keep_the_base_path() {
        let url = client("http://h:1/malbox/").endpoint(&["images", "win 10/x?y"]);
        assert_eq!(url.as_str(), "http://h:1/malbox/v1/images/win%2010%2Fx%3Fy");
    }

    #[test]
    fn a_base_url_needs_http_and_a_host() {
        for bad in ["localhost:8080", "ftp://h", "nonsense"] {
            assert!(ApiClient::new(bad, Ok(None)).is_err(), "{bad}");
        }
    }

    #[test]
    fn validation_errors_name_their_fields() {
        let error = status_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            r#"{"errors":{"platform":["unknown platform"],"timeout":"must be at least 1"}}"#,
        );
        assert_eq!(
            error.to_string(),
            "platform: unknown platform\ntimeout: must be at least 1"
        );
    }
}
