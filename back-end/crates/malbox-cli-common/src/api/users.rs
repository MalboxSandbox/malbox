//! User administration endpoints.

use super::ApiClient;
use crate::error::Result;
use crate::types::Role;
use serde::{Deserialize, Serialize};

/// A user account as returned by the daemon.
#[derive(Deserialize, Debug)]
pub struct User {
    /// User identifier (UUID).
    pub id: String,
    /// Login name.
    pub username: String,
    /// Optional human-readable name.
    pub display_name: Option<String>,
    /// Roles assigned to the user.
    pub roles: Vec<String>,
    /// Whether the account is disabled.
    pub disabled: bool,
    /// Whether the user must change their password at next login.
    pub password_change_required: bool,
    /// Creation timestamp (RFC 3339).
    pub created_on: String,
}

/// Body of `POST /v1/users`.
#[derive(Serialize)]
pub struct CreateUserRequest {
    /// Login name; immutable after creation.
    pub username: String,
    /// Optional human-readable name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Initial password; the user must change it at first login.
    pub password: String,
    /// Roles to assign.
    pub roles: Vec<Role>,
}

impl std::fmt::Debug for CreateUserRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateUserRequest")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("password", &"<redacted>")
            .field("roles", &self.roles)
            .finish()
    }
}

/// Body of `PATCH /v1/users/{id}`; absent fields are left unchanged.
#[derive(Serialize, Debug, Default)]
pub struct UpdateUserRequest {
    /// New human-readable name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Replacement role set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<Role>>,
    /// `true` disables the account, `false` re-enables it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
}

/// Body of `POST /v1/users/{id}/password`.
#[derive(Serialize)]
struct ResetPasswordRequest<'a> {
    password: &'a str,
}

impl ApiClient {
    /// Lists all user accounts, ordered by username.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Http`](crate::error::CliError::Http) if the request fails or the
    /// response cannot be decoded, [`CliError::Forbidden`](crate::error::CliError::Forbidden)
    /// if the credential lacks `user:manage`, and [`CliError::Api`](crate::error::CliError::Api)
    /// if the daemon answers with another error status.
    pub async fn list_users(&self) -> Result<Vec<User>> {
        let response = self.client()?.get(self.url("/v1/users")).send().await?;
        let response = self.check_response(response).await?;
        Ok(response.json().await?)
    }

    /// Creates a user account and returns the stored record.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Http`](crate::error::CliError::Http) if the request fails or the
    /// response cannot be decoded, [`CliError::Forbidden`](crate::error::CliError::Forbidden)
    /// if the credential lacks `user:manage`, and [`CliError::Api`](crate::error::CliError::Api)
    /// if the daemon rejects the account (invalid field, duplicate username).
    pub async fn create_user(&self, request: &CreateUserRequest) -> Result<User> {
        let response = self
            .client()?
            .post(self.url("/v1/users"))
            .json(request)
            .send()
            .await?;
        let response = self.check_response(response).await?;
        Ok(response.json().await?)
    }

    /// Applies a partial update to the user with the given id and returns the new record.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Http`](crate::error::CliError::Http) if the request fails or the
    /// response cannot be decoded, [`CliError::Forbidden`](crate::error::CliError::Forbidden)
    /// if the credential lacks `user:manage`, and [`CliError::Api`](crate::error::CliError::Api)
    /// if the daemon rejects the change (e.g. it would leave no enabled admin).
    pub async fn update_user(&self, id: &str, request: &UpdateUserRequest) -> Result<User> {
        let response = self
            .client()?
            .patch(self.url(&format!("/v1/users/{id}")))
            .json(request)
            .send()
            .await?;
        let response = self.check_response(response).await?;
        Ok(response.json().await?)
    }

    /// Sets a new password for the user with the given id and revokes their sessions.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Http`](crate::error::CliError::Http) if the request fails,
    /// [`CliError::Forbidden`](crate::error::CliError::Forbidden) if the credential lacks
    /// `user:manage`, and [`CliError::Api`](crate::error::CliError::Api) if the daemon
    /// rejects the password.
    pub async fn reset_user_password(&self, id: &str, password: &str) -> Result<()> {
        let response = self
            .client()?
            .post(self.url(&format!("/v1/users/{id}/password")))
            .json(&ResetPasswordRequest { password })
            .send()
            .await?;
        self.check_response(response).await?;
        Ok(())
    }
}
