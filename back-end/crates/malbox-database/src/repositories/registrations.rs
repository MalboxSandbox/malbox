//! `registration_requests`: self-registered accounts waiting for an administrator.

use std::fmt;

use crate::error::{AuthError, DatabaseError, Result};
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

/// A row of `registration_requests`.
#[derive(Clone, FromRow)]
pub struct RegistrationRequest {
    /// Database primary key.
    pub id: Uuid,
    /// Requested login name.
    pub username: String,
    /// Requested name shown in the UI.
    pub display_name: Option<String>,
    /// PHC hash of the password the requester chose.
    pub password_hash: String,
    /// When the request was made.
    pub created_on: OffsetDateTime,
}

impl fmt::Debug for RegistrationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationRequest")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("created_on", &self.created_on)
            .finish_non_exhaustive()
    }
}

/// Column values for inserting a [`RegistrationRequest`].
#[derive(Clone)]
pub struct NewRegistration<'a> {
    /// Requested login name.
    pub username: &'a str,
    /// Requested name shown in the UI.
    pub display_name: Option<&'a str>,
    /// PHC password hash.
    pub password_hash: &'a str,
}

impl fmt::Debug for NewRegistration<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewRegistration")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .finish_non_exhaustive()
    }
}

fn failed(message: &str, source: sqlx::Error) -> DatabaseError {
    AuthError::QueryFailed {
        message: message.to_string(),
        source,
    }
    .into()
}

const COLUMNS: &str = "id, username, display_name, password_hash, created_on";

/// Insert a request unless `limit` requests are already pending; `None` when
/// they are.
///
/// # Errors
///
/// Returns [`AuthError::UsernameTaken`] when a request for the username is
/// pending and [`AuthError::QueryFailed`] when the statement fails.
pub async fn insert_registration(
    pool: &PgPool,
    r: &NewRegistration<'_>,
    limit: i64,
) -> Result<Option<RegistrationRequest>> {
    sqlx::query_as::<_, RegistrationRequest>(sqlx::AssertSqlSafe(format!(
        "insert into registration_requests (username, display_name, password_hash) \
         select $1, $2, $3 where (select count(*) from registration_requests) < $4 \
         returning {COLUMNS}"
    )))
    .bind(r.username)
    .bind(r.display_name)
    .bind(r.password_hash)
    .bind(limit)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        if e.as_database_error()
            .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
        {
            AuthError::UsernameTaken.into()
        } else {
            failed("failed to insert registration request", e)
        }
    })
}

/// Number of pending requests.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn count_registrations(pool: &PgPool) -> Result<i64> {
    sqlx::query_scalar::<_, i64>("select count(*) from registration_requests")
        .fetch_one(pool)
        .await
        .map_err(|e| failed("failed to count registration requests", e))
}

/// Whether a request for `username` is pending.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn registration_exists(pool: &PgPool, username: &str) -> Result<bool> {
    sqlx::query_scalar::<_, bool>(
        "select exists (select 1 from registration_requests where username = $1)",
    )
    .bind(username)
    .fetch_one(pool)
    .await
    .map_err(|e| failed("failed to look up registration request", e))
}

/// Every pending request, oldest first.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn fetch_registrations(pool: &PgPool) -> Result<Vec<RegistrationRequest>> {
    sqlx::query_as::<_, RegistrationRequest>(sqlx::AssertSqlSafe(format!(
        "select {COLUMNS} from registration_requests order by created_on, username"
    )))
    .fetch_all(pool)
    .await
    .map_err(|e| failed("failed to fetch registration requests", e))
}

/// Delete a request and return it, `None` when it does not exist. Inside a
/// transaction, the request comes back if the transaction rolls back.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the statement fails.
pub async fn take_registration(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<Option<RegistrationRequest>> {
    sqlx::query_as::<_, RegistrationRequest>(sqlx::AssertSqlSafe(format!(
        "delete from registration_requests where id = $1 returning {COLUMNS}"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(|e| failed("failed to delete registration request", e))
}
