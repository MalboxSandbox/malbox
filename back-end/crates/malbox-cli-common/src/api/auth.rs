//! Identity endpoints for the credential the CLI authenticates with.

use super::ApiClient;
use crate::error::Result;
use serde::Deserialize;

/// The authenticated principal as returned by `GET /v1/auth/me`.
#[derive(Deserialize, Debug)]
pub struct Me {
    /// User identifier (UUID).
    pub id: String,
    /// Login name.
    pub username: String,
    /// Optional human-readable name.
    pub display_name: Option<String>,
    /// Roles assigned to the user.
    pub roles: Vec<String>,
    /// Effective permissions of the credential in use.
    pub permissions: Vec<String>,
    /// Kind of credential in use: `session` or `api_key`.
    pub credential: String,
    /// Whether the user must change their password before doing anything else.
    pub password_change_required: bool,
}

impl ApiClient {
    /// Fetches the principal the configured token authenticates as.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Http`](crate::error::CliError::Http) if the request fails or the
    /// response cannot be decoded, [`CliError::Unauthenticated`](crate::error::CliError::Unauthenticated)
    /// if no valid token was sent, and [`CliError::Api`](crate::error::CliError::Api) if
    /// the daemon answers with another error status.
    pub async fn whoami(&self) -> Result<Me> {
        let response = self.client()?.get(self.url("/v1/auth/me")).send().await?;
        let response = self.check_response(response).await?;
        Ok(response.json().await?)
    }
}
