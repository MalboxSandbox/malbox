//! Typed HTTP client for the malbox daemon REST API.

pub(crate) mod auth;
pub(crate) mod images;
pub(crate) mod machines;
pub(crate) mod plugins;
pub(crate) mod search;
pub(crate) mod tasks;
pub(crate) mod users;

use crate::error::{CliError, Result};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, StatusCode};
use serde::Deserialize;

/// Client for the daemon's `/v1` HTTP API rooted at a base URL.
#[derive(Debug)]
pub(crate) struct ApiClient {
    client: Client,
    base_url: String,
    /// Why the API token could not be used; returned by every request instead of
    /// sending one without the intended credential.
    token_error: Option<String>,
}

/// Standard error body returned by the malbox API.
#[derive(Deserialize)]
struct ApiErrorBody {
    error: String,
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
    /// Returns [`CliError::Http`] if the HTTP client cannot be initialised.
    pub(crate) fn new(
        base_url: &str,
        token: std::result::Result<Option<String>, malbox_config::ConfigError>,
    ) -> Result<Self> {
        let mut headers = HeaderMap::new();
        let mut token_error = None;
        match token {
            Ok(Some(token)) => match HeaderValue::from_str(&format!("Bearer {token}")) {
                Ok(mut value) => {
                    value.set_sensitive(true);
                    headers.insert(AUTHORIZATION, value);
                }
                Err(_) => token_error = Some("it contains invalid characters".to_string()),
            },
            Ok(None) => {}
            Err(e) => token_error = Some(e.to_string()),
        }
        Ok(Self {
            client: Client::builder().default_headers(headers).build()?,
            base_url: base_url.trim_end_matches('/').to_string(),
            token_error,
        })
    }

    /// The HTTP client, or [`CliError::Token`] if the API token could not be used.
    fn client(&self) -> Result<&Client> {
        match &self.token_error {
            Some(error) => Err(CliError::Token(error.clone())),
            None => Ok(&self.client),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// Check a response for API-level errors (4xx/5xx with JSON body).
    /// Returns the response unchanged if status is success.
    async fn check_response(&self, response: reqwest::Response) -> Result<reqwest::Response> {
        if response.status().is_success() {
            return Ok(response);
        }

        let status = response.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(CliError::Unauthenticated);
        }

        let body = response.text().await.unwrap_or_default();
        let message = serde_json::from_str::<ApiErrorBody>(&body).map_or(body, |b| b.error);

        if status == StatusCode::FORBIDDEN {
            Err(CliError::Forbidden(message))
        } else {
            Err(CliError::Api(format!("{status}: {message}")))
        }
    }
}
