//! Audit log: recording security-relevant actions, and `GET /v1/audit`.

use axum::Json;
use axum::extract::{FromRef, Query, State};
use malbox_auth::Permission;
use malbox_database::PgPool;
use malbox_database::repositories::audit::{self, AuditEvent, NewAuditEvent};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;

use super::auth::principal::Principal;
use super::auth::routes::{Access, Routes};
use super::auth::{AuthState, db_error};
use super::{Result, error::Error};

/// Events per page when the request does not say.
const DEFAULT_PAGE_LEN: i64 = 50;
/// Largest page a request may ask for.
const MAX_PAGE_LEN: i64 = 200;

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
#[openapi(paths(list_events))]
pub(crate) struct ApiDoc;

pub(crate) fn routes<S>() -> Routes<S>
where
    S: Clone + Send + Sync + 'static,
    AuthState: FromRef<S>,
{
    Routes::new().get(
        "/v1/audit",
        Access::Permission(Permission::AuditRead),
        list_events,
    )
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct AuditQuery {
    /// Return only events older than this event ID. Pass the previous page's
    /// `next_before` to get the next page; omit it for the newest events.
    before: Option<i64>,
    /// Events per page, from 1 to 200. Defaults to 50.
    #[param(minimum = 1, maximum = 200, default = 50)]
    limit: Option<i64>,
    /// Return only events whose action starts with this prefix, such as `user.`
    /// or `auth.login`. An empty value does not filter.
    action: Option<String>,
    /// Return only events performed by this exact username. An empty value does
    /// not filter.
    actor: Option<String>,
}

/// A recorded security event.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = AuditEvent)]
struct AuditEventDto {
    /// Event ID; higher IDs are newer.
    id: i64,
    /// When the action happened (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    occurred_on: OffsetDateTime,
    /// Username of who performed the action; `null` for an unauthenticated
    /// caller (a failed login or a registration request).
    actor: Option<String>,
    /// Credential the actor used.
    #[schema(value_type = AuditCredential)]
    credential: String,
    /// What happened: `auth.login`, `auth.login_failed`, `auth.logout`,
    /// `auth.password_changed`, `api_key.created`, `api_key.revoked`,
    /// `session.revoked`, `user.created`, `user.updated`, `user.password_reset`,
    /// `registration.requested`, `registration.approved`,
    /// `registration.rejected`, `task.visibility_changed`,
    /// `registry.refreshed`, `plugin.installed`, `plugin.install_failed`,
    /// `plugin.updated`, `plugin.update_failed`, `plugin.removed`,
    /// `plugin.remove_failed`, `hunt.create`, `hunt.version`, `hunt.update`,
    /// `hunt.delete`, `hunt.run` or `hunt.run_cancel`.
    action: String,
    /// What the action applied to, as `<kind>:<id>` (for example
    /// `user:<uuid>`, `api_key:<uuid>`, `registration:<uuid>`); `null` when the
    /// action has no target, such as a login.
    target: Option<String>,
    /// Action-specific details, such as the changed fields of `user.updated`
    /// or the attempted username of `auth.login_failed`. `{}` when there are
    /// none.
    #[schema(value_type = Object)]
    detail: serde_json::Value,
}

/// The credential an audited action was performed with.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
#[expect(dead_code, reason = "OpenAPI description of `Actor::credential`")]
enum AuditCredential {
    /// A browser session.
    Session,
    /// An API key.
    ApiKey,
    /// No credential: a failed login or a registration request.
    None,
}

impl From<AuditEvent> for AuditEventDto {
    fn from(e: AuditEvent) -> Self {
        Self {
            id: e.id,
            occurred_on: e.occurred_on,
            actor: e.actor,
            credential: e.credential,
            action: e.action,
            target: e.target,
            detail: e.detail,
        }
    }
}

/// One page of audit events.
#[derive(Serialize, utoipa::ToSchema)]
struct AuditPage {
    /// Events of this page, newest first.
    items: Vec<AuditEventDto>,
    /// Pass as `before` to get the next, older page; `null` on the last page.
    next_before: Option<i64>,
}

/// List audit events
///
/// Returns security events newest first, one page at a time: logins and
/// failed logins of existing accounts, logouts, password changes and resets,
/// API key and session changes, user administration, registration requests
/// and their approval or rejection, and task visibility changes. Failed logins
/// for usernames that do not exist are not recorded.
///
/// To page through the log, pass each response's `next_before` as `before` of
/// the next request, keeping the same filters, until `next_before` is `null`.
#[utoipa::path(
    get,
    path = "/v1/audit",
    tag = "audit",
    operation_id = "list_audit_events",
    params(AuditQuery),
    responses(
        (status = 200, description = "A page of events, newest first.", body = AuditPage),
        (
            status = 422,
            description = "`limit` is outside 1 to 200.",
            body = crate::http::openapi::ValidationErrorBody
        ),
    )
)]
async fn list_events(
    State(auth): State<AuthState>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditPage>> {
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_LEN);
    if !(1..=MAX_PAGE_LEN).contains(&limit) {
        return Err(Error::unprocessable_entity([(
            "limit",
            format!("must be between 1 and {MAX_PAGE_LEN}"),
        )]));
    }
    // One extra row tells whether another page follows.
    let mut events = audit::fetch_audit_page(
        &auth.pool,
        query.before,
        limit + 1,
        query.action.as_deref().filter(|a| !a.is_empty()),
        query.actor.as_deref().filter(|a| !a.is_empty()),
    )
    .await
    .map_err(db_error)?;
    let page_len = usize::try_from(limit).unwrap_or(usize::MAX);
    let has_more = events.len() > page_len;
    events.truncate(page_len);
    let next_before = has_more.then(|| events.last().map(|e| e.id)).flatten();
    Ok(Json(AuditPage {
        items: events.into_iter().map(AuditEventDto::from).collect(),
        next_before,
    }))
}

/// Who performed an audited action.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Actor<'a> {
    pub id: Option<Uuid>,
    pub name: Option<&'a str>,
    /// `session`, `api_key` or `none`.
    pub credential: &'a str,
}

impl Actor<'static> {
    /// A caller that did not authenticate (a failed login).
    pub(crate) const ANONYMOUS: Self = Self {
        id: None,
        name: None,
        credential: "none",
    };
}

impl<'a> From<&'a Principal> for Actor<'a> {
    fn from(p: &'a Principal) -> Self {
        Self {
            id: Some(p.user_id),
            name: Some(&p.username),
            credential: p.credential_label(),
        }
    }
}

/// Append an audit event. Best effort: the action already happened, so a
/// failed write is logged and does not fail the request.
pub(crate) async fn record(
    pool: &PgPool,
    actor: Actor<'_>,
    action: &str,
    target: Option<&str>,
    detail: serde_json::Value,
) {
    let event = NewAuditEvent {
        actor_id: actor.id,
        actor: actor.name,
        credential: actor.credential,
        action,
        target,
        detail,
    };
    if let Err(e) = audit::record(pool, &event).await {
        warn!(action, error = %e, "failed to record audit event");
    }
}
