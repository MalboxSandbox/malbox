//! `api_keys`: long-lived bearer credentials, looked up by the SHA-256 of their token.

use super::users::ROLES_OF_U;
use crate::error::{AuthError, DatabaseError, Result};
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

/// Name of the unique constraint on `api_keys (user_id, name)`.
const NAME_CONSTRAINT: &str = "api_keys_user_id_name_key";

/// Who a valid API key authenticates.
#[derive(Debug, Clone, FromRow)]
pub struct ApiKeyPrincipal {
    /// The key.
    pub key_id: Uuid,
    /// The user owning the key.
    pub user_id: Uuid,
    /// Login name of the owner.
    pub username: String,
    /// Role names granted to the owner, sorted.
    pub roles: Vec<String>,
    /// Permissions the key is restricted to; `None` means all of the owner's.
    pub permissions: Option<Vec<String>>,
    /// When the key last recorded a use.
    pub last_used_on: Option<OffsetDateTime>,
}

/// A row of `api_keys` as shown to users; the token hash is never read back.
#[derive(Debug, Clone, FromRow)]
pub struct ApiKey {
    /// Database primary key.
    pub id: Uuid,
    /// Name chosen by the owner, unique per user.
    pub name: String,
    /// Leading characters of the token, to recognise the key.
    pub token_prefix: String,
    /// Permissions the key is restricted to; `None` means all of the owner's.
    pub permissions: Option<Vec<String>>,
    /// When the key was created.
    pub created_on: OffsetDateTime,
    /// When the key stops working; `None` means never.
    pub expires_on: Option<OffsetDateTime>,
    /// When the key last recorded a use.
    pub last_used_on: Option<OffsetDateTime>,
}

/// Column values for inserting an [`ApiKey`].
#[derive(Debug, Clone)]
pub struct NewApiKey<'a> {
    /// User the key belongs to.
    pub user_id: Uuid,
    /// Name chosen by the owner.
    pub name: &'a str,
    /// SHA-256 of the full token.
    pub token_hash: &'a [u8],
    /// Leading characters of the token.
    pub token_prefix: &'a str,
    /// Permissions to restrict the key to; `None` for all of the owner's.
    pub permissions: Option<&'a [String]>,
    /// When the key stops working; `None` for never.
    pub expires_on: Option<OffsetDateTime>,
}

const KEY_COLUMNS: &str =
    "id, name, token_prefix, permissions, created_on, expires_on, last_used_on";

fn failed(message: &str, source: sqlx::Error) -> DatabaseError {
    AuthError::QueryFailed {
        message: message.to_string(),
        source,
    }
    .into()
}

/// Insert an API key.
///
/// # Errors
///
/// Returns [`AuthError::KeyNameTaken`] when the user already has a key with
/// this name and [`AuthError::QueryFailed`] when the insert fails otherwise.
pub async fn insert_api_key(conn: &mut PgConnection, k: &NewApiKey<'_>) -> Result<ApiKey> {
    let sql = format!(
        "insert into api_keys (user_id, name, token_hash, token_prefix, permissions, expires_on) \
         values ($1, $2, $3, $4, $5, $6) returning {KEY_COLUMNS}"
    );
    sqlx::query_as::<_, ApiKey>(AssertSqlSafe(sql))
        .bind(k.user_id)
        .bind(k.name)
        .bind(k.token_hash)
        .bind(k.token_prefix)
        .bind(k.permissions)
        .bind(k.expires_on)
        .fetch_one(conn)
        .await
        .map_err(|e| {
            if e.as_database_error()
                .is_some_and(|db| db.constraint() == Some(NAME_CONSTRAINT))
            {
                AuthError::KeyNameTaken.into()
            } else {
                failed("failed to insert API key", e)
            }
        })
}

/// The principal of the key with this token hash, or `None` when there is
/// none, its owner is disabled, or it has expired.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn resolve_api_key(pool: &PgPool, token_hash: &[u8]) -> Result<Option<ApiKeyPrincipal>> {
    let sql = format!(
        "select k.id as key_id, u.id as user_id, u.username, {ROLES_OF_U} as roles, \
         k.permissions, k.last_used_on \
         from api_keys k join users u on u.id = k.user_id \
         where k.token_hash = $1 and u.disabled_at is null \
         and (k.expires_on is null or k.expires_on > now())"
    );
    sqlx::query_as::<_, ApiKeyPrincipal>(AssertSqlSafe(sql))
        .bind(token_hash)
        .fetch_optional(pool)
        .await
        .map_err(|e| failed("failed to resolve API key", e))
}

/// Record that a key was used.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the update fails.
pub async fn touch_api_key(pool: &PgPool, id: Uuid) -> Result<()> {
    sqlx::query("update api_keys set last_used_on = now() where id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| failed("failed to touch API key", e))?;
    Ok(())
}

/// Keys of a user, newest first.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn fetch_api_keys_for_user(pool: &PgPool, user_id: Uuid) -> Result<Vec<ApiKey>> {
    let sql = format!(
        "select {KEY_COLUMNS} from api_keys where user_id = $1 order by created_on desc, id"
    );
    sqlx::query_as::<_, ApiKey>(AssertSqlSafe(sql))
        .bind(user_id)
        .fetch_all(pool)
        .await
        .map_err(|e| failed("failed to fetch API keys", e))
}

/// Delete one key of a user. Returns whether a row was deleted.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the delete fails.
pub async fn delete_api_key(pool: &PgPool, id: Uuid, user_id: Uuid) -> Result<bool> {
    let result = sqlx::query("delete from api_keys where id = $1 and user_id = $2")
        .bind(id)
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(|e| failed("failed to delete API key", e))?;
    Ok(result.rows_affected() > 0)
}

/// Delete every key of a user. Returns the number deleted.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the delete fails.
pub async fn delete_api_keys_for_user(conn: &mut PgConnection, user_id: Uuid) -> Result<u64> {
    let result = sqlx::query("delete from api_keys where user_id = $1")
        .bind(user_id)
        .execute(conn)
        .await
        .map_err(|e| failed("failed to delete API keys of user", e))?;
    Ok(result.rows_affected())
}
