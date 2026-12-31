//! `/v1/alerts`: the caller's inbox of livehunt matches.

use std::ops::RangeInclusive;

use axum::{
    Json,
    extract::{FromRef, Query, State},
};
use malbox_auth::Permission;
use malbox_database::repositories::hunts::{self, AlertFilter, AlertRow, AlertState};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::auth::db_error;
use super::auth::principal::Principal;
use super::auth::routes::{Access, Routes};
use super::hunts::{FileDto, HuntState, split_page};
use super::indicators::page_limit;
use super::{Result, error::Error};

/// Alerts one request may change.
const IDS_PER_REQUEST: RangeInclusive<usize> = 1..=500;

#[derive(utoipa::OpenApi)]
#[openapi(paths(list_alerts, set_alert_state))]
pub(crate) struct ApiDoc;

pub(crate) fn routes<S>() -> Routes<S>
where
    S: Clone + Send + Sync + 'static,
    HuntState: FromRef<S>,
{
    Routes::new()
        .get(
            "/v1/alerts",
            Access::Permission(Permission::TaskRead),
            list_alerts,
        )
        .post(
            "/v1/alerts/state",
            Access::Permission(Permission::HuntWrite),
            set_alert_state,
        )
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct AlertQuery {
    /// Only alerts in this state.
    state: Option<AlertState>,
    /// Only alerts of this hunt.
    hunt_id: Option<i64>,
    /// Cursor: only alerts with a lower id, from `next_cursor`.
    before: Option<i64>,
    /// Page size, 1 to 200. Defaults to 50.
    limit: Option<u32>,
}

/// A new file that one of your livehunts matched.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = Alert)]
struct AlertDto {
    /// Alert id.
    id: i64,
    /// The hunt.
    hunt_id: i64,
    /// Name of the hunt.
    hunt_name: String,
    /// Number of the version that matched.
    version: i32,
    /// SHA-256 of the file.
    sha256: String,
    file: FileDto,
    /// Names of the rules that matched.
    rules: Vec<String>,
    state: AlertState,
    /// When it was raised (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    created_on: OffsetDateTime,
    /// When its state last changed (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    updated_at: Option<OffsetDateTime>,
}

impl From<AlertRow> for AlertDto {
    fn from(a: AlertRow) -> Self {
        Self {
            id: a.id,
            hunt_id: a.hunt_id,
            hunt_name: a.hunt_name,
            version: a.version,
            sha256: a.sha256,
            file: a.file.into(),
            rules: a.rules,
            state: a.state,
            created_on: a.created_on,
            updated_at: a.updated_at,
        }
    }
}

/// A page of alerts, newest first.
#[derive(Serialize, utoipa::ToSchema)]
struct AlertPage {
    items: Vec<AlertDto>,
    /// `before` of the next page; `null` on the last page.
    next_cursor: Option<i64>,
    /// Your alerts in state `new`, whatever the filter.
    new_count: i64,
}

/// List your alerts
///
/// Returns the alerts of your livehunts, newest first. A hunt raises one alert
/// per file. Alerts about files that are no longer in a task you can see are
/// left out.
#[utoipa::path(
    get,
    path = "/v1/alerts",
    tag = "alerts",
    operation_id = "list_alerts",
    params(AlertQuery),
    responses(
        (status = 200, description = "A page of alerts.", body = AlertPage),
        (status = 400, description = "`state` is not `new`, `acknowledged` or `dismissed`.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`limit` out of range.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn list_alerts(
    State(state): State<HuntState>,
    principal: Principal,
    Query(q): Query<AlertQuery>,
) -> Result<Json<AlertPage>> {
    let limit = page_limit(q.limit)?;
    let viewer = principal.viewer();
    let filter = AlertFilter {
        user_id: principal.user_id,
        state: q.state,
        hunt_id: q.hunt_id,
        before: q.before,
        limit,
    };
    let rows = hunts::fetch_alerts_page(&state.pool, &viewer, &filter)
        .await
        .map_err(db_error)?;
    let new_count = hunts::count_new_alerts(&state.pool, &viewer, principal.user_id)
        .await
        .map_err(db_error)?;
    let (rows, next_cursor) = split_page(rows, limit, |a| a.id);
    Ok(Json(AlertPage {
        items: rows.into_iter().map(Into::into).collect(),
        next_cursor,
        new_count,
    }))
}

/// A state for some of your alerts.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct AlertStateRequest {
    /// Alert ids, 1 to 500.
    #[schema(min_items = 1, max_items = 500)]
    ids: Vec<i64>,
    /// Their new state.
    state: AlertState,
}

/// How many alerts now have the state.
#[derive(Serialize, utoipa::ToSchema)]
struct AlertStateResponse {
    /// Your alerts among `ids`.
    updated: u64,
}

/// Change alert states
///
/// Sets the state of your alerts among `ids`. Ids that are not yours are
/// ignored.
#[utoipa::path(
    post,
    path = "/v1/alerts/state",
    tag = "alerts",
    operation_id = "set_alert_state",
    request_body = AlertStateRequest,
    responses(
        (status = 200, description = "The states are changed.", body = AlertStateResponse),
        (status = 422, description = "No or over 500 ids, or an unknown state.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn set_alert_state(
    State(state): State<HuntState>,
    principal: Principal,
    Json(req): Json<AlertStateRequest>,
) -> Result<Json<AlertStateResponse>> {
    if !IDS_PER_REQUEST.contains(&req.ids.len()) {
        return Err(Error::unprocessable_entity([(
            "ids",
            format!(
                "must have {} to {} entries",
                IDS_PER_REQUEST.start(),
                IDS_PER_REQUEST.end()
            ),
        )]));
    }
    let updated = hunts::set_alert_state(&state.pool, principal.user_id, &req.ids, req.state)
        .await
        .map_err(db_error)?;
    Ok(Json(AlertStateResponse { updated }))
}
