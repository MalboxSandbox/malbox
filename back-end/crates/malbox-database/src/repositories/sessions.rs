//! `sessions`: server-side browser sessions, looked up by the SHA-256 of their token.

use super::users::ROLES_OF_U;
use crate::error::{AuthError, DatabaseError, Result};
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

/// Who a live session authenticates.
#[derive(Debug, Clone, FromRow)]
pub struct SessionPrincipal {
    /// The session.
    pub session_id: Uuid,
    /// The logged-in user.
    pub user_id: Uuid,
    /// Login name of the user.
    pub username: String,
    /// Role names granted to the user, sorted.
    pub roles: Vec<String>,
    /// Whether the user must change the password before doing anything else.
    pub password_change_required: bool,
    /// When the session last recorded activity.
    pub last_seen_on: OffsetDateTime,
}

/// A row of `sessions` as shown to its owner; the token hash is never read back.
#[derive(Debug, Clone, FromRow)]
pub struct Session {
    /// Database primary key.
    pub id: Uuid,
    /// When the user logged in.
    pub created_on: OffsetDateTime,
    /// When the session last recorded activity.
    pub last_seen_on: OffsetDateTime,
    /// Absolute expiry, regardless of activity.
    pub expires_on: OffsetDateTime,
    /// `User-Agent` of the browser that logged in.
    pub user_agent: Option<String>,
}

fn failed(message: &str, source: sqlx::Error) -> DatabaseError {
    AuthError::QueryFailed {
        message: message.to_string(),
        source,
    }
    .into()
}

/// Insert a session and return its id.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the insert fails.
pub async fn insert_session(
    pool: &PgPool,
    user_id: Uuid,
    token_hash: &[u8],
    expires_on: OffsetDateTime,
    user_agent: Option<&str>,
) -> Result<Uuid> {
    sqlx::query_scalar::<_, Uuid>(
        "insert into sessions (user_id, token_hash, expires_on, user_agent) \
         values ($1, $2, $3, $4) returning id",
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(expires_on)
    .bind(user_agent)
    .fetch_one(pool)
    .await
    .map_err(|e| failed("failed to insert session", e))
}

/// The principal of the session with this token hash, or `None` when there is
/// none, its user is disabled, it passed its absolute expiry, or it was idle
/// for `idle_secs` or longer.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn resolve_session(
    pool: &PgPool,
    token_hash: &[u8],
    idle_secs: i64,
) -> Result<Option<SessionPrincipal>> {
    let sql = format!(
        "select s.id as session_id, u.id as user_id, u.username, {ROLES_OF_U} as roles, \
         u.password_change_required, s.last_seen_on \
         from sessions s join users u on u.id = s.user_id \
         where s.token_hash = $1 and u.disabled_at is null and s.expires_on > now() \
         and s.last_seen_on > now() - $2 * interval '1 second'"
    );
    sqlx::query_as::<_, SessionPrincipal>(AssertSqlSafe(sql))
        .bind(token_hash)
        .bind(idle_secs)
        .fetch_optional(pool)
        .await
        .map_err(|e| failed("failed to resolve session", e))
}

/// Record activity on a session, restarting its idle timer.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the update fails.
pub async fn touch_session(pool: &PgPool, id: Uuid) -> Result<()> {
    sqlx::query("update sessions set last_seen_on = now() where id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| failed("failed to touch session", e))?;
    Ok(())
}

/// Replace a session's token, invalidating the old one.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the update fails.
pub async fn rotate_session(conn: &mut PgConnection, id: Uuid, token_hash: &[u8]) -> Result<()> {
    sqlx::query("update sessions set token_hash = $2, last_seen_on = now() where id = $1")
        .bind(id)
        .bind(token_hash)
        .execute(conn)
        .await
        .map_err(|e| failed("failed to rotate session", e))?;
    Ok(())
}

/// Sessions of a user, most recently active first.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn fetch_sessions_for_user(pool: &PgPool, user_id: Uuid) -> Result<Vec<Session>> {
    sqlx::query_as::<_, Session>(
        "select id, created_on, last_seen_on, expires_on, user_agent from sessions \
         where user_id = $1 order by last_seen_on desc, id",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| failed("failed to fetch sessions", e))
}

/// Delete one session of a user. Returns whether a row was deleted.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the delete fails.
pub async fn delete_session(pool: &PgPool, id: Uuid, user_id: Uuid) -> Result<bool> {
    let result = sqlx::query("delete from sessions where id = $1 and user_id = $2")
        .bind(id)
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(|e| failed("failed to delete session", e))?;
    Ok(result.rows_affected() > 0)
}

/// Delete every session of a user except `except`. Returns the number deleted.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the delete fails.
pub async fn delete_sessions_for_user(
    conn: &mut PgConnection,
    user_id: Uuid,
    except: Option<Uuid>,
) -> Result<u64> {
    let result =
        sqlx::query("delete from sessions where user_id = $1 and ($2::uuid is null or id <> $2)")
            .bind(user_id)
            .bind(except)
            .execute(conn)
            .await
            .map_err(|e| failed("failed to delete sessions of user", e))?;
    Ok(result.rows_affected())
}

/// Delete sessions past their absolute expiry or idle for `idle_secs` or
/// longer. Returns the number deleted.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the delete fails.
pub async fn purge_expired_sessions(pool: &PgPool, idle_secs: i64) -> Result<u64> {
    let result = sqlx::query(
        "delete from sessions where expires_on <= now() \
         or last_seen_on <= now() - $1 * interval '1 second'",
    )
    .bind(idle_secs)
    .execute(pool)
    .await
    .map_err(|e| failed("failed to purge expired sessions", e))?;
    Ok(result.rows_affected())
}
