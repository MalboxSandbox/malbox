//! `audit_events`: append-only log of security-relevant actions.

use crate::error::{AuthError, DatabaseError, Result};
use sqlx::{FromRow, PgPool, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

/// Column values for one audit event.
#[derive(Debug, Clone)]
pub struct NewAuditEvent<'a> {
    /// Acting user; `None` for failed logins and system actions.
    pub actor_id: Option<Uuid>,
    /// Username of the actor at the time.
    pub actor: Option<&'a str>,
    /// How the actor authenticated: `session`, `api_key`, `none` or `system`.
    pub credential: &'a str,
    /// Dotted action name, e.g. `auth.login`.
    pub action: &'a str,
    /// What the action applied to, e.g. `user:<id>`.
    pub target: Option<&'a str>,
    /// Action-specific details as a JSON object.
    pub detail: serde_json::Value,
}

/// A row of `audit_events`.
#[derive(Debug, Clone, FromRow)]
pub struct AuditEvent {
    /// Database primary key; increases with time.
    pub id: i64,
    /// When the action happened.
    pub occurred_on: OffsetDateTime,
    /// Username of the actor at the time.
    pub actor: Option<String>,
    /// How the actor authenticated.
    pub credential: String,
    /// Dotted action name.
    pub action: String,
    /// What the action applied to.
    pub target: Option<String>,
    /// Action-specific details.
    pub detail: serde_json::Value,
}

fn failed(message: &str, source: sqlx::Error) -> DatabaseError {
    AuthError::QueryFailed {
        message: message.to_string(),
        source,
    }
    .into()
}

/// Append an audit event.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the insert fails.
pub async fn record(pool: &PgPool, e: &NewAuditEvent<'_>) -> Result<()> {
    sqlx::query(
        "insert into audit_events (actor_id, actor, credential, action, target, detail) \
         values ($1, $2, $3, $4, $5, $6)",
    )
    .bind(e.actor_id)
    .bind(e.actor)
    .bind(e.credential)
    .bind(e.action)
    .bind(e.target)
    .bind(&e.detail)
    .execute(pool)
    .await
    .map_err(|err| failed("failed to record audit event", err))?;
    Ok(())
}

/// One page of audit events, newest first.
///
/// `before` is an exclusive id cursor, `action_prefix` keeps events whose action
/// starts with it, `actor` keeps events of that username.
///
/// # Errors
///
/// Returns [`AuthError::QueryFailed`] when the query fails.
pub async fn fetch_audit_page(
    pool: &PgPool,
    before: Option<i64>,
    limit: i64,
    action_prefix: Option<&str>,
    actor: Option<&str>,
) -> Result<Vec<AuditEvent>> {
    let mut qb: QueryBuilder<sqlx::Postgres> = QueryBuilder::new(
        "select id, occurred_on, actor, credential, action, target, detail \
         from audit_events where true",
    );
    if let Some(before) = before {
        qb.push(" and id < ");
        qb.push_bind(before);
    }
    if let Some(prefix) = action_prefix {
        // A `like` pattern, unlike `starts_with`, can use the action index.
        let pattern = prefix
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        qb.push(" and action like ");
        qb.push_bind(format!("{pattern}%"));
        qb.push(" escape '\\'");
    }
    if let Some(actor) = actor {
        qb.push(" and actor = ");
        qb.push_bind(actor.to_string());
    }
    qb.push(" order by id desc limit ");
    qb.push_bind(limit);
    qb.build_query_as::<AuditEvent>()
        .fetch_all(pool)
        .await
        .map_err(|e| failed("failed to fetch audit events", e))
}
