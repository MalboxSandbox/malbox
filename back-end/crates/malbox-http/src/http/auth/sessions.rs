//! The caller's own browser sessions.

use axum::Json;
use axum::extract::{FromRef, Path, State};
use axum::http::StatusCode;
use malbox_database::repositories::sessions::{self, Session};
use serde::Serialize;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::principal::Principal;
use super::routes::{Access, Routes};
use super::{AuthState, db_error};
use crate::http::audit::{self, Actor};
use crate::http::{Result, error::Error};

pub(super) fn routes<S>() -> Routes<S>
where
    S: Clone + Send + Sync + 'static,
    AuthState: FromRef<S>,
{
    Routes::new()
        .get("/v1/auth/sessions", Access::Session, list)
        .delete("/v1/auth/sessions/{id}", Access::Session, revoke)
}

/// One of your browser sessions. Never contains the session token.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = Session)]
struct SessionDto {
    /// Session ID, used to end the session.
    id: Uuid,
    /// When you signed in (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    created_on: OffsetDateTime,
    /// When the session last made a request (RFC 3339), recorded at most about
    /// once a minute. The session ends `[auth] session_idle_secs` after this.
    #[serde(with = "time::serde::rfc3339")]
    last_seen_on: OffsetDateTime,
    /// When the session ends regardless of activity (RFC 3339):
    /// `session_absolute_secs` after login.
    #[serde(with = "time::serde::rfc3339")]
    expires_on: OffsetDateTime,
    /// `User-Agent` of the login request, cut to 256 characters; `null` when it
    /// sent none.
    user_agent: Option<String>,
    /// Whether this is the session that made the current request.
    current: bool,
}

impl SessionDto {
    fn new(s: Session, current: Option<Uuid>) -> Self {
        Self {
            current: current == Some(s.id),
            id: s.id,
            created_on: s.created_on,
            last_seen_on: s.last_seen_on,
            expires_on: s.expires_on,
            user_agent: s.user_agent,
        }
    }
}

/// List your sessions
///
/// Returns your active browser sessions, most recently used first. Sessions
/// that expired or went idle are left out.
///
/// Requires a browser session.
#[utoipa::path(
    get,
    path = "/v1/auth/sessions",
    tag = "sessions",
    operation_id = "list_sessions",
    responses(
        (status = 200, description = "Your active sessions.", body = Vec<SessionDto>),
    )
)]
async fn list(
    State(auth): State<AuthState>,
    principal: Principal,
) -> Result<Json<Vec<SessionDto>>> {
    let now = OffsetDateTime::now_utc();
    let idle = auth.settings.session_idle;
    let sessions = sessions::fetch_sessions_for_user(&auth.pool, principal.user_id)
        .await
        .map_err(db_error)?;
    Ok(Json(
        sessions
            .into_iter()
            // Rows of sessions that already ended linger until the next purge.
            .filter(|s| s.expires_on > now && now - s.last_seen_on < idle)
            .map(|s| SessionDto::new(s, principal.session_id()))
            .collect(),
    ))
}

/// End a session
///
/// Signs out one of your browser sessions, for example one on a device you no
/// longer use. You can end the current session too; its cookie then stops
/// working. To end every session of another user, administrators use
/// `DELETE /v1/users/{id}/sessions`.
///
/// Requires a browser session.
#[utoipa::path(
    delete,
    path = "/v1/auth/sessions/{id}",
    tag = "sessions",
    operation_id = "revoke_session",
    params(("id" = Uuid, Path, description = "ID of the session to end.")),
    responses(
        (status = 204, description = "The session ended."),
        (
            status = 404,
            description = "You have no session with this ID.",
            body = crate::http::openapi::ErrorBody
        ),
    )
)]
async fn revoke(
    State(auth): State<AuthState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    if !sessions::delete_session(&auth.pool, id, principal.user_id)
        .await
        .map_err(db_error)?
    {
        return Err(Error::NotFound);
    }
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "session.revoked",
        Some(&format!("session:{id}")),
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
