//! `users` and `user_roles`: local accounts and the roles granted to them.

use std::fmt;

use crate::error::{AuthError, DatabaseError, Result};
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

/// Role names of the user row aliased `u`, sorted; an SQL expression shared by
/// every query that resolves a principal.
pub(crate) const ROLES_OF_U: &str = "coalesce((select array_agg(role order by role) \
    from user_roles where user_id = u.id), '{}')";

/// A row of `users` with its role names.
#[derive(Clone, FromRow)]
pub struct User {
    /// Database primary key.
    pub id: Uuid,
    /// Login name; immutable after creation.
    pub username: String,
    /// Name shown in the UI instead of the username.
    pub display_name: Option<String>,
    /// PHC password hash; `None` when the account has no local password.
    pub password_hash: Option<String>,
    /// Whether the user must change the password before doing anything else.
    pub password_change_required: bool,
    /// When the account was disabled; `None` while it is enabled.
    pub disabled_at: Option<OffsetDateTime>,
    /// When the account was created.
    pub created_on: OffsetDateTime,
    /// Granted role names, sorted.
    pub roles: Vec<String>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("has_password", &self.password_hash.is_some())
            .field("password_change_required", &self.password_change_required)
            .field("disabled_at", &self.disabled_at)
            .field("created_on", &self.created_on)
            .field("roles", &self.roles)
            .finish()
    }
}

/// Column values for inserting a [`User`].
#[derive(Clone)]
pub struct NewUser<'a> {
    /// Login name.
    pub username: &'a str,
    /// Name shown in the UI.
    pub display_name: Option<&'a str>,
    /// PHC password hash.
    pub password_hash: &'a str,
    /// Whether the first login must change the password.
    pub password_change_required: bool,
    /// Role names to grant.
    pub roles: &'a [String],
}

impl fmt::Debug for NewUser<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewUser")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("password_change_required", &self.password_change_required)
            .field("roles", &self.roles)
            .finish_non_exhaustive()
    }
}

/// What the next login of a user whose password was just set must do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NextLogin {
    /// Nothing special: the user chose the password.
    Normal,
    /// Change the password first: somebody else chose it.
    MustChangePassword,
}

fn failed(message: &str, source: sqlx::Error) -> DatabaseError {
    AuthError::QueryFailed {
        message: message.to_string(),
        source,
    }
    .into()
}

fn user_query(tail: &str) -> AssertSqlSafe<String> {
    AssertSqlSafe(format!(
        "select u.id, u.username, u.display_name, u.password_hash, u.password_change_required, \
         u.disabled_at, u.created_on, {ROLES_OF_U} as roles from users u {tail}"
    ))
}

/// Insert a user and grant its roles. Run inside a transaction so a failed role
/// insert does not leave a role-less account behind.
///
/// # Errors
///
/// Returns [`AuthError::UsernameTaken`] when the username exists and
/// [`AuthError::QueryFailed`] when a statement fails.
pub async fn insert_user(conn: &mut PgConnection, u: &NewUser<'_>) -> Result<User> {
    let id: Uuid = sqlx::query_scalar(
        "insert into users (username, display_name, password_hash, password_change_required) \
         values ($1, $2, $3, $4) returning id",
    )
    .bind(u.username)
    .bind(u.display_name)
    .bind(u.password_hash)
    .bind(u.password_change_required)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| {
        if e.as_database_error()
            .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
        {
            AuthError::UsernameTaken.into()
        } else {
            failed("failed to insert user", e)
        }
    })?;
    set_user_roles(&mut *conn, id, u.roles).await?;
    sqlx::query_as::<_, User>(user_query("where u.id = $1"))
        .bind(id)
        .fetch_one(conn)
        .await
        .map_err(|e| failed("failed to fetch inserted user", e))
}

/// Fetch a user by id, `None` when it does not exist.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn fetch_user(pool: &PgPool, id: Uuid) -> Result<Option<User>> {
    sqlx::query_as::<_, User>(user_query("where u.id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| failed("failed to fetch user", e))
}

/// Fetch a user by login name, `None` when it does not exist.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn fetch_user_by_username(pool: &PgPool, username: &str) -> Result<Option<User>> {
    sqlx::query_as::<_, User>(user_query("where u.username = $1"))
        .bind(username)
        .fetch_optional(pool)
        .await
        .map_err(|e| failed("failed to fetch user by username", e))
}

/// Every user, ordered by username.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn fetch_users(pool: &PgPool) -> Result<Vec<User>> {
    sqlx::query_as::<_, User>(user_query("order by u.username"))
        .fetch_all(pool)
        .await
        .map_err(|e| failed("failed to fetch users", e))
}

/// Number of accounts, enabled or not.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn count_users(pool: &PgPool) -> Result<i64> {
    sqlx::query_scalar::<_, i64>("select count(*) from users")
        .fetch_one(pool)
        .await
        .map_err(|e| failed("failed to count users", e))
}

/// Number of enabled users holding the `admin` role. Locks their `users` rows
/// until the transaction ends: call it before changing roles or the disabled
/// state so concurrent changes are serialised, then again to see the outcome.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn count_enabled_admins(conn: &mut PgConnection) -> Result<i64> {
    sqlx::query_scalar::<_, i64>(
        "select count(*) from (select u.id from users u \
         where u.disabled_at is null \
         and exists (select 1 from user_roles r where r.user_id = u.id and r.role = 'admin') \
         for update of u) admins",
    )
    .fetch_one(conn)
    .await
    .map_err(|e| failed("failed to count enabled admins", e))
}

/// Replace the roles granted to a user.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when a statement fails.
pub async fn set_user_roles(conn: &mut PgConnection, id: Uuid, roles: &[String]) -> Result<()> {
    sqlx::query("delete from user_roles where user_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(|e| failed("failed to clear user roles", e))?;
    sqlx::query("insert into user_roles (user_id, role) select distinct $1, unnest($2::varchar[])")
        .bind(id)
        .bind(roles)
        .execute(conn)
        .await
        .map_err(|e| failed("failed to insert user roles", e))?;
    Ok(())
}

/// Set or clear the name shown in the UI.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the update fails.
pub async fn set_user_display_name(
    conn: &mut PgConnection,
    id: Uuid,
    display_name: Option<&str>,
) -> Result<()> {
    sqlx::query("update users set display_name = $2 where id = $1")
        .bind(id)
        .bind(display_name)
        .execute(conn)
        .await
        .map_err(|e| failed("failed to set display name", e))?;
    Ok(())
}

/// Disable an account and end its browser sessions. Its API keys stop
/// resolving while it is disabled.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when a statement fails.
pub async fn disable_user(conn: &mut PgConnection, id: Uuid) -> Result<()> {
    sqlx::query("update users set disabled_at = now() where id = $1 and disabled_at is null")
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(|e| failed("failed to disable user", e))?;
    sqlx::query("delete from sessions where user_id = $1")
        .bind(id)
        .execute(conn)
        .await
        .map_err(|e| failed("failed to delete sessions of disabled user", e))?;
    Ok(())
}

/// Re-enable a disabled account.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the update fails.
pub async fn enable_user(conn: &mut PgConnection, id: Uuid) -> Result<()> {
    sqlx::query("update users set disabled_at = null where id = $1")
        .bind(id)
        .execute(conn)
        .await
        .map_err(|e| failed("failed to enable user", e))?;
    Ok(())
}

/// Store a new password hash and whether the next login must change it.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the update fails.
pub async fn set_password(
    conn: &mut PgConnection,
    id: Uuid,
    password_hash: &str,
    next: NextLogin,
) -> Result<()> {
    sqlx::query("update users set password_hash = $2, password_change_required = $3 where id = $1")
        .bind(id)
        .bind(password_hash)
        .bind(next == NextLogin::MustChangePassword)
        .execute(conn)
        .await
        .map_err(|e| failed("failed to set password", e))?;
    Ok(())
}
