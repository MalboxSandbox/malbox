//! Authentication and authorisation of API requests: principals, browser
//! sessions, API keys, and the per-route access guard.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::FromRef;
use malbox_auth::{hash_password, verify_password};
use malbox_database::PgPool;
use malbox_database::repositories::tasks::TaskVisibility;
use tokio::sync::Semaphore;

use self::routes::Routes;
use self::throttle::LoginThrottle;
use crate::http::{AppState, Result, error::Error};

pub(crate) mod api_keys;
pub(crate) mod authenticate;
pub(crate) mod csrf;
pub(crate) mod principal;
pub(crate) mod routes;
mod session;
mod sessions;
mod throttle;

#[cfg(test)]
pub(crate) mod testdb;
#[cfg(test)]
mod tests;

/// Argon2 computations allowed at once; each holds 19 MiB.
const CONCURRENT_HASHES: usize = 4;

/// Settings of sessions and cookies, fixed at startup.
#[derive(Debug)]
pub(crate) struct AuthSettings {
    /// Name of the session cookie (`__Host-` prefixed when secure).
    pub cookie_name: &'static str,
    /// Whether the session cookie carries `Secure`.
    pub cookie_secure: bool,
    /// A session ends after this long without a request.
    pub session_idle: Duration,
    /// A session ends this long after login regardless of activity.
    pub session_absolute: Duration,
    /// Visibility of tasks submitted without an explicit one.
    pub default_visibility: TaskVisibility,
    /// Whether `POST /v1/auth/register` accepts account requests.
    pub allow_registration: bool,
}

/// What the authentication, account, user and audit handlers need; a subset of
/// [`AppState`] so they run without the orchestrator.
#[derive(Clone)]
pub(crate) struct AuthState {
    pub pool: PgPool,
    pub settings: Arc<AuthSettings>,
    pub throttle: Arc<LoginThrottle>,
    /// Bounds concurrent Argon2 computations, and with them their memory.
    pub hashing: Arc<Semaphore>,
}

impl AuthState {
    pub(crate) fn new(pool: PgPool, settings: AuthSettings) -> Self {
        Self {
            pool,
            settings: Arc::new(settings),
            throttle: Arc::new(LoginThrottle::default()),
            hashing: Arc::new(Semaphore::new(CONCURRENT_HASHES)),
        }
    }
}

impl FromRef<AppState> for AuthState {
    fn from_ref(state: &AppState) -> Self {
        state.auth.clone()
    }
}

/// A repository failure the handler has no better answer for: logged, 500.
#[expect(
    clippy::needless_pass_by_value,
    reason = "a `map_err` adapter, which hands over the error by value"
)]
pub(crate) fn db_error(e: malbox_database::error::DatabaseError) -> Error {
    Error::Internal(e.to_string())
}

/// Runs an Argon2 computation off the async runtime, under a `hashing` permit.
async fn argon2<T: Send + 'static>(
    auth: &AuthState,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T> {
    // The permit moves into the blocking task: a dropped request does not
    // free it while Argon2 is still running.
    let permit = Arc::clone(&auth.hashing)
        .acquire_owned()
        .await
        .map_err(|e| Error::Internal(format!("hashing semaphore closed: {e}")))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|e| Error::Internal(format!("password hashing task failed: {e}")))
}

/// Hash `password` into a PHC string.
pub(crate) async fn hash(auth: &AuthState, password: String) -> Result<String> {
    argon2(auth, move || hash_password(&password))
        .await?
        .map_err(|e| Error::Internal(format!("password hashing failed: {e}")))
}

/// Whether `password` matches `phc`; `None` costs the same time and is `false`.
pub(crate) async fn verify(
    auth: &AuthState,
    password: String,
    phc: Option<String>,
) -> Result<bool> {
    argon2(auth, move || verify_password(&password, phc.as_deref())).await
}

/// OpenAPI operations of `/v1/auth/*` (session, API key and session handlers).
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    session::login,
    session::logout,
    session::me,
    session::change_password,
    api_keys::list,
    api_keys::create,
    api_keys::revoke,
    sessions::list,
    sessions::revoke,
))]
pub(crate) struct ApiDoc;

/// `/v1/auth/*`: login, logout, own account, own API keys and own sessions.
pub(crate) fn routes<S>() -> Routes<S>
where
    S: Clone + Send + Sync + 'static,
    AuthState: FromRef<S>,
{
    session::routes()
        .merge(api_keys::routes())
        .merge(sessions::routes())
}
