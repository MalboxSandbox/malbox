//! Login, logout, the caller's own identity, and password change.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, FromRef, State};
use axum::http::header::{SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use cookie::{Cookie, SameSite};
use malbox_auth::{PermissionSet, SessionToken, permissions_of, validate_password};
use malbox_database::repositories::sessions;
use malbox_database::repositories::users::{self, NextLogin, User};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;

use super::csrf::is_same_origin;
use super::principal::Principal;
use super::routes::{Access, Routes};
use super::{AuthSettings, AuthState, db_error, hash, verify};
use crate::http::audit::{self, Actor};
use crate::http::{Result, error::Error};

/// Longest `User-Agent` stored with a session, in characters.
const MAX_USER_AGENT_CHARS: usize = 256;
/// Longest attempted username kept in the audit log, in characters.
const MAX_AUDITED_USERNAME_CHARS: usize = 64;

pub(super) fn routes<S>() -> Routes<S>
where
    S: Clone + Send + Sync + 'static,
    AuthState: FromRef<S>,
{
    Routes::new()
        .post("/v1/auth/login", Access::Public, login)
        .post("/v1/auth/logout", Access::Account, logout)
        .get("/v1/auth/me", Access::Account, me)
        .post("/v1/auth/password", Access::Account, change_password)
}

/// Your identity and the effective rights of the credential you used.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = Identity)]
struct MeResponse {
    /// Your user ID.
    id: Uuid,
    /// Your username: lowercase, immutable.
    username: String,
    /// Your display name; `null` when unset.
    display_name: Option<String>,
    /// Your account's built-in roles.
    #[schema(value_type = Vec<malbox_auth::Role>)]
    roles: Vec<String>,
    /// Effective permissions of the credential used for this request. For a
    /// restricted API key these can be fewer than the roles grant.
    #[schema(value_type = Vec<malbox_auth::Permission>)]
    permissions: Vec<&'static str>,
    /// The kind of credential used for this request.
    #[schema(value_type = CredentialKind)]
    credential: &'static str,
    /// Whether you must replace a temporary password before using anything but
    /// login, logout, `GET /v1/auth/me` and `POST /v1/auth/password`. Always
    /// `false` for API-key requests.
    password_change_required: bool,
}

/// The kind of credential a request authenticated with.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
#[expect(
    dead_code,
    reason = "OpenAPI description of `Principal::credential_label`"
)]
enum CredentialKind {
    /// A browser session cookie.
    Session,
    /// An API key sent as `Authorization: Bearer <token>`.
    ApiKey,
}

fn permission_names(set: PermissionSet) -> Vec<&'static str> {
    set.iter().map(malbox_auth::Permission::as_str).collect()
}

/// The `Set-Cookie` value carrying `value` for `max_age`; an empty value
/// with a zero age removes the cookie.
fn session_cookie(settings: &AuthSettings, value: &str, max_age: Duration) -> Result<HeaderValue> {
    let max_age = cookie::time::Duration::try_from(max_age)
        .map_err(|e| Error::Internal(format!("session lifetime out of range: {e}")))?;
    let cookie = Cookie::build((settings.cookie_name, value))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .secure(settings.cookie_secure)
        .max_age(max_age)
        .build();
    HeaderValue::from_str(&cookie.to_string())
        .map_err(|e| Error::Internal(format!("invalid session cookie: {e}")))
}

/// Credentials for a browser login.
#[derive(Deserialize, utoipa::ToSchema)]
struct LoginRequest {
    /// Your username. Surrounding whitespace is ignored and it is matched
    /// case-insensitively.
    username: String,
    /// Your password.
    #[schema(format = Password)]
    password: String,
}

/// A refused attempt of the login throttle as the error it answers with.
fn throttled(wait: Duration) -> Error {
    Error::TooManyRequests {
        retry_after_secs: wait.as_secs().max(1),
    }
}

/// Sign in with a password
///
/// Checks the username and password and starts a browser session. The
/// response sets the session cookie and returns your identity, the same object
/// as `GET /v1/auth/me`. Scripts and the CLI use API keys instead of logging
/// in.
///
/// The request must come from a page of the API's own origin: it needs
/// `Sec-Fetch-Site: same-origin`, or, without `Sec-Fetch-Site`, an `Origin`
/// header whose host and port match `Host`. Any other request answers `403`,
/// even with correct credentials.
///
/// An unknown username, a wrong password and a disabled account all answer
/// `401` and take the same time. Failed attempts are throttled per username
/// and client address: after five consecutive failures, each further attempt is
/// refused with `429` for a delay that starts at one second and doubles with
/// each failure, up to five minutes. A successful login clears the count.
///
/// The session ends after `[auth] session_idle_secs` without a request (default
/// two hours) and at the latest `session_absolute_secs` after login (default
/// 24 hours). An account with a temporary password can sign in, but must call
/// `POST /v1/auth/password` before using other endpoints.
#[utoipa::path(
    post,
    path = "/v1/auth/login",
    tag = "auth",
    operation_id = "login",
    request_body = LoginRequest,
    responses(
        (
            status = 200,
            description = "Signed in. The body is your identity with `credential` set to `session`.",
            body = MeResponse,
            headers((
                "Set-Cookie" = String,
                description = "The session cookie: `__Host-malbox_session` when cookies are \
                    `Secure` (`[auth] cookie_secure`, by default following `http.tls_enabled`), \
                    otherwise `malbox_session`. `HttpOnly`, `SameSite=Strict`, `Path=/`, and \
                    `Max-Age` equal to `session_absolute_secs`."
            ))
        ),
        (
            status = 401,
            description = "Unknown username, wrong password, or disabled account.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 403,
            description = "The request did not come from a page of the API's own origin \
                (`Sec-Fetch-Site` is not `same-origin`, or `Origin` does not match `Host`), \
                even without a session cookie.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 429,
            description = "Too many failed attempts for this username from your address.",
            body = crate::http::openapi::ErrorBody,
            headers((
                "Retry-After" = u64,
                description = "Seconds to wait before the next attempt is accepted (at least 1)."
            ))
        ),
    )
)]
async fn login(
    State(auth): State<AuthState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Result<Response> {
    // Login sets a cookie, so like every cookie-backed write it is only
    // accepted from a page of this origin.
    if !is_same_origin(&headers) {
        return Err(Error::Forbidden);
    }
    // Usernames are lowercase by construction.
    let username = body.username.trim().to_lowercase();
    auth.throttle
        .begin_attempt(&username, peer.ip(), Instant::now())
        .map_err(throttled)?;

    let found = users::fetch_user_by_username(&auth.pool, &username)
        .await
        .map_err(db_error)?;
    let known = found.is_some();
    let user = found.filter(|u| u.disabled_at.is_none());
    // Unknown and disabled users verify against a dummy hash, so every
    // failure costs the same time.
    let phc = user.as_ref().and_then(|u| u.password_hash.clone());
    let verified = verify(&auth, body.password, phc).await?;
    let Some(user) = user.filter(|_| verified) else {
        // Only failures against an existing account are audited: anyone can
        // spray made-up usernames, which would grow the log without bound.
        if known {
            let attempted: String = username.chars().take(MAX_AUDITED_USERNAME_CHARS).collect();
            audit::record(
                &auth.pool,
                Actor::ANONYMOUS,
                "auth.login_failed",
                None,
                json!({ "username": attempted }),
            )
            .await;
        }
        return Err(Error::Unauthorized);
    };
    auth.throttle.record_success(&username, peer.ip());

    let idle_secs = i64::try_from(auth.settings.session_idle.as_secs()).unwrap_or(i64::MAX);
    if let Err(e) = sessions::purge_expired_sessions(&auth.pool, idle_secs).await {
        warn!(error = %e, "failed to purge expired sessions");
    }
    let token = SessionToken::generate();
    let user_agent: Option<String> = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.chars().take(MAX_USER_AGENT_CHARS).collect());
    sessions::insert_session(
        &auth.pool,
        user.id,
        &token.digest(),
        OffsetDateTime::now_utc() + auth.settings.session_absolute,
        user_agent.as_deref(),
    )
    .await
    .map_err(db_error)?;
    audit::record(
        &auth.pool,
        Actor {
            id: Some(user.id),
            name: Some(&user.username),
            credential: "session",
        },
        "auth.login",
        None,
        json!({}),
    )
    .await;

    let cookie = session_cookie(
        &auth.settings,
        token.expose(),
        auth.settings.session_absolute,
    )?;
    let permissions = permissions_of(user.roles.iter().map(String::as_str));
    Ok((
        [(SET_COOKIE, cookie)],
        Json(me_response(user, permissions, "session")),
    )
        .into_response())
}

fn me_response(user: User, permissions: PermissionSet, credential: &'static str) -> MeResponse {
    MeResponse {
        id: user.id,
        username: user.username,
        display_name: user.display_name,
        roles: user.roles,
        permissions: permission_names(permissions),
        credential,
        password_change_required: user.password_change_required,
    }
}

/// Sign out
///
/// With a browser session, ends that session and clears its cookie. Your other
/// sessions stay signed in; end them with `DELETE /v1/auth/sessions/{id}`.
///
/// With an API key, does nothing: the key stays valid. Revoke it with
/// `DELETE /v1/auth/api-keys/{id}` from a browser session.
///
/// Available while a password change is pending.
#[utoipa::path(
    post,
    path = "/v1/auth/logout",
    tag = "auth",
    operation_id = "logout",
    responses(
        (
            status = 204,
            description = "Signed out. With a session, the response clears the cookie.",
            headers((
                "Set-Cookie" = String,
                description = "Sent only for a session: the session cookie with an empty \
                    value and `Max-Age=0`."
            ))
        ),
    )
)]
async fn logout(State(auth): State<AuthState>, principal: Principal) -> Result<Response> {
    let Some(session_id) = principal.session_id() else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    sessions::delete_session(&auth.pool, session_id, principal.user_id)
        .await
        .map_err(db_error)?;
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "auth.logout",
        None,
        json!({}),
    )
    .await;
    let expired = session_cookie(&auth.settings, "", Duration::ZERO)?;
    Ok((StatusCode::NO_CONTENT, [(SET_COOKIE, expired)]).into_response())
}

/// Get your identity
///
/// Returns your account and the effective permissions of the credential used
/// for this request. With an API key, `permissions` is the intersection of the
/// key's restriction and your account's current roles.
///
/// Available while a password change is pending, so a client can detect it
/// through `password_change_required`.
#[utoipa::path(
    get,
    path = "/v1/auth/me",
    tag = "auth",
    operation_id = "get_me",
    responses(
        (status = 200, description = "Your identity.", body = MeResponse),
    )
)]
async fn me(State(auth): State<AuthState>, principal: Principal) -> Result<Json<MeResponse>> {
    let user = users::fetch_user(&auth.pool, principal.user_id)
        .await
        .map_err(db_error)?
        .ok_or(Error::Unauthorized)?;
    Ok(Json(MeResponse {
        id: user.id,
        username: user.username,
        display_name: user.display_name,
        roles: principal.roles.clone(),
        // The principal's, not the user's: an API key may hold fewer.
        permissions: permission_names(principal.permissions),
        credential: principal.credential_label(),
        password_change_required: principal.password_change_required,
    }))
}

/// Your current password and its replacement.
#[derive(Deserialize, utoipa::ToSchema)]
struct ChangePasswordRequest {
    /// Your current password, temporary or not.
    #[schema(format = Password)]
    current_password: String,
    /// The new password: 12 to 128 characters, with no composition rules.
    #[schema(format = Password, min_length = 12, max_length = 128)]
    new_password: String,
}

/// Change your password
///
/// Replaces your password after checking the current one. This also completes
/// a required password change: it is available while one is pending, and
/// afterwards the whole API is usable again.
///
/// Requires a browser session: an API key answers `403`. On success your
/// current session continues under a new token, delivered as a replacement
/// cookie (a copy of the old cookie stops working), and every other session of
/// yours ends. Your API keys stay valid.
///
/// Wrong current passwords count toward the same throttle as failed logins for
/// your username and address, and are refused with `429` once it applies.
#[utoipa::path(
    post,
    path = "/v1/auth/password",
    tag = "auth",
    operation_id = "change_password",
    request_body = ChangePasswordRequest,
    responses(
        (
            status = 204,
            description = "Password changed; your other sessions ended.",
            headers((
                "Set-Cookie" = String,
                description = "The replacement session cookie for the current session, \
                    with the same attributes as the one set at login."
            ))
        ),
        (
            status = 403,
            description = "The request used an API key, which cannot change your password.",
            body = crate::http::openapi::ErrorBody
        ),
        (
            status = 422,
            description = "`current_password` is incorrect, or `new_password` is not 12 to \
                128 characters.",
            body = crate::http::openapi::ValidationErrorBody
        ),
        (
            status = 429,
            description = "Too many wrong current passwords for your username from your address.",
            body = crate::http::openapi::ErrorBody,
            headers((
                "Retry-After" = u64,
                description = "Seconds to wait before the next attempt is accepted (at least 1)."
            ))
        ),
    )
)]
async fn change_password(
    State(auth): State<AuthState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    principal: Principal,
    Json(body): Json<ChangePasswordRequest>,
) -> Result<Response> {
    let session_id = principal.session_id().ok_or(Error::Forbidden)?;
    let user = users::fetch_user(&auth.pool, principal.user_id)
        .await
        .map_err(db_error)?
        .ok_or(Error::Unauthorized)?;
    // The current password is throttled like a login: a stolen session must
    // not become a password-guessing oracle.
    auth.throttle
        .begin_attempt(&user.username, peer.ip(), Instant::now())
        .map_err(throttled)?;
    if !verify(&auth, body.current_password, user.password_hash).await? {
        return Err(Error::unprocessable_entity([(
            "current_password",
            "is incorrect",
        )]));
    }
    auth.throttle.record_success(&user.username, peer.ip());
    validate_password(&body.new_password)
        .map_err(|e| Error::unprocessable_entity([("new_password", e.to_string())]))?;
    let phc = hash(&auth, body.new_password).await?;

    let mut tx = auth.pool.begin().await?;
    users::set_password(&mut tx, user.id, &phc, NextLogin::Normal)
        .await
        .map_err(db_error)?;
    sessions::delete_sessions_for_user(&mut tx, user.id, Some(session_id))
        .await
        .map_err(db_error)?;
    // A fresh token for the surviving session: a copy of the old cookie
    // stops working together with the old password.
    let token = SessionToken::generate();
    sessions::rotate_session(&mut tx, session_id, &token.digest())
        .await
        .map_err(db_error)?;
    tx.commit().await?;
    audit::record(
        &auth.pool,
        Actor::from(&principal),
        "auth.password_changed",
        None,
        json!({}),
    )
    .await;
    let cookie = session_cookie(
        &auth.settings,
        token.expose(),
        auth.settings.session_absolute,
    )?;
    Ok((StatusCode::NO_CONTENT, [(SET_COOKIE, cookie)]).into_response())
}
