//! Extractors that load the task of a `/v1/tasks/{id}...` route with the
//! caller's eyes, so a handler cannot reach a task without an access check.

use axum::extract::{FromRequestParts, RawPathParams};
use axum::http::request::Parts;
use malbox_database::repositories::tasks::{Task, fetch_visible_task};

use crate::http::AppState;
use crate::http::auth::principal::Principal;
use crate::http::error::Error;

/// The task named by the `{id}` path parameter; 404 when the caller cannot see it.
pub(crate) struct ReadableTask(pub Task);

/// Like [`ReadableTask`], and 403 when the caller sees the task but may not
/// change it (it is neither its owner nor a holder of `task:all`).
pub(crate) struct WritableTask(pub Task);

async fn visible_task(parts: &mut Parts, state: &AppState) -> Result<(Principal, Task), Error> {
    let principal = parts
        .extensions
        .get::<Principal>()
        .cloned()
        .ok_or(Error::Unauthorized)?;
    let params = RawPathParams::from_request_parts(parts, state)
        .await
        .map_err(|e| Error::BadRequest(e.to_string()))?;
    let id = params
        .iter()
        .find_map(|(name, value)| (name == "id").then_some(value))
        .ok_or_else(|| Error::Internal("task route without an `id` parameter".to_string()))?
        .parse::<i32>()
        .map_err(|_| Error::BadRequest("task id must be an integer".to_string()))?;
    // An invisible task answers exactly like a missing one.
    let task = fetch_visible_task(&state.pool, &principal.viewer(), id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
        .ok_or(Error::NotFound)?;
    Ok((principal, task))
}

impl FromRequestParts<AppState> for ReadableTask {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let (_, task) = visible_task(parts, state).await?;
        Ok(Self(task))
    }
}

impl FromRequestParts<AppState> for WritableTask {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let (principal, task) = visible_task(parts, state).await?;
        if !principal.can_write(&task) {
            return Err(Error::Forbidden);
        }
        Ok(Self(task))
    }
}
