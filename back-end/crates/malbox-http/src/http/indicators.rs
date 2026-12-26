//! `/v1/indicators`: indicators of compromise, what the indicator connectors
//! answered about them, where they were seen, and manual lookups.

use std::collections::{HashMap, VecDeque};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use malbox_auth::Permission;
use malbox_database::repositories::indicators::{
    self, EnrichmentRow, HistoryRow, IndicatorAccess, IndicatorFilter, IndicatorListRow,
    SightingRow,
};
use malbox_database::repositories::plugin_reports::DbClassification;
use malbox_plugin_core::report::{Enrichment, IndicatorKind, Ttp};
use malbox_scheduler::{EnrichmentError, LookupMode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::AppState;
use super::audit::{self, Actor};
use super::auth::db_error;
use super::auth::principal::Principal;
use super::auth::routes::{Access, Routes};
use super::{Result, error::Error};

/// Longest indicator value a lookup accepts, in bytes.
const MAX_VALUE_BYTES: usize = 4096;
/// Default and largest page size.
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;
/// Lookups and refreshes one user may queue per [`LOOKUP_WINDOW`]: each one
/// sends the value to third-party services and spends their quotas.
const LOOKUPS_PER_WINDOW: usize = 30;
const LOOKUP_WINDOW: Duration = Duration::from_secs(60);
/// Users tracked before idle ones are pruned.
const PRUNE_ABOVE: usize = 10_000;

/// Per-user limit of lookups and refreshes, a sliding window in memory.
#[derive(Debug, Default)]
pub(crate) struct LookupThrottle {
    recent: Mutex<HashMap<Uuid, VecDeque<Instant>>>,
}

impl LookupThrottle {
    /// Count one lookup or refresh by `user` at `now`; refused with the wait
    /// until the oldest one in the window expires.
    fn admit(&self, user: Uuid, now: Instant) -> std::result::Result<(), Duration> {
        let mut recent = self.recent.lock().expect("lookup throttle lock poisoned");
        if recent.len() > PRUNE_ABOVE {
            recent.retain(|_, times| {
                times
                    .back()
                    .is_some_and(|t| now.duration_since(*t) < LOOKUP_WINDOW)
            });
        }
        let times = recent.entry(user).or_default();
        while times
            .front()
            .is_some_and(|t| now.duration_since(*t) >= LOOKUP_WINDOW)
        {
            times.pop_front();
        }
        if times.len() >= LOOKUPS_PER_WINDOW {
            let oldest = times.front().copied().unwrap_or(now);
            return Err(LOOKUP_WINDOW.saturating_sub(now.duration_since(oldest)));
        }
        times.push_back(now);
        Ok(())
    }
}

/// 429 when `principal` queued too many lookups and refreshes lately.
fn throttle(state: &AppState, principal: &Principal) -> Result<()> {
    state
        .lookups
        .admit(principal.user_id, Instant::now())
        .map_err(|wait| Error::TooManyRequests {
            retry_after_secs: wait.as_secs().max(1),
        })
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_indicators,
        get_indicator,
        get_indicator_sightings,
        get_indicator_history,
        lookup_indicator,
        refresh_indicator,
        forget_indicator_lookup,
    ),
    components(schemas(
        IndicatorPage,
        IndicatorSummaryDto,
        IndicatorDetailDto,
        EnrichmentDto,
        KeyValueDto,
        RelatedIndicatorDto,
        SightingPage,
        SightingDto,
        EnrichmentHistoryDto,
        LookupRequest,
        RefreshRequest,
        LookupResponse,
    ))
)]
pub(crate) struct ApiDoc;

pub(crate) fn routes() -> Routes {
    let read = Access::Permission(Permission::TaskRead);
    let lookup = Access::Permission(Permission::IndicatorLookup);
    Routes::new()
        .get("/v1/indicators", read, list_indicators)
        .post("/v1/indicators/lookup", lookup, lookup_indicator)
        .get("/v1/indicators/{id}", read, get_indicator)
        .get(
            "/v1/indicators/{id}/sightings",
            read,
            get_indicator_sightings,
        )
        .get("/v1/indicators/{id}/history", read, get_indicator_history)
        .post("/v1/indicators/{id}/refresh", lookup, refresh_indicator)
        .delete("/v1/indicators/{id}/lookup", read, forget_indicator_lookup)
}

/// `limit`, defaulting to 50; 422 outside 1..=200.
fn page_limit(limit: Option<u32>) -> Result<i64> {
    match limit.unwrap_or(DEFAULT_LIMIT) {
        n @ 1..=MAX_LIMIT => Ok(i64::from(n)),
        _ => Err(Error::unprocessable_entity([(
            "limit",
            format!("must be between 1 and {MAX_LIMIT}"),
        )])),
    }
}

fn parse_kind(kind: &str) -> Result<IndicatorKind> {
    IndicatorKind::from_str(kind)
        .map_err(|e| Error::unprocessable_entity([("kind", e.to_string())]))
}

fn parse_verdict(verdict: &str) -> Result<DbClassification> {
    match verdict {
        "clean" => Ok(DbClassification::Clean),
        "unknown" => Ok(DbClassification::Unknown),
        "suspicious" => Ok(DbClassification::Suspicious),
        "malicious" => Ok(DbClassification::Malicious),
        _ => Err(Error::unprocessable_entity([(
            "verdict",
            "must be clean, unknown, suspicious or malicious",
        )])),
    }
}

/// How the caller may see indicator `id`; 404 when they may not.
async fn access(state: &AppState, principal: &Principal, id: i64) -> Result<IndicatorAccess> {
    indicators::fetch_indicator_access(
        &state.pool,
        &principal.viewer(),
        Some(principal.user_id),
        id,
    )
    .await
    .map_err(db_error)?
    .ok_or(Error::NotFound)
}

/// The connectors to ask about `kind`: every indicator connector looking it
/// up, or the requested ones (at least one).
fn connectors_for(state: &AppState, kind: &str, only: Option<&[String]>) -> Result<Vec<String>> {
    if only.is_some_and(<[String]>::is_empty) {
        return Err(Error::unprocessable_entity([(
            "connectors",
            "must not be empty; omit it to ask every indicator connector",
        )]));
    }
    state
        .orchestrator
        .indicator_connectors(kind, only)
        .map_err(|e| match e {
            EnrichmentError::NoConnector(_) => {
                Error::unprocessable_entity([("kind", e.to_string())])
            }
            EnrichmentError::UnsupportedConnector { .. } => {
                Error::unprocessable_entity([("connectors", e.to_string())])
            }
            other => Error::Internal(other.to_string()),
        })
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct IndicatorListQuery {
    /// Only indicators of this kind, such as `network.domain`.
    kind: Option<String>,
    /// Only the indicator with this value; needs `kind`. Compared after the
    /// kind's canonicalization (domains lowercased without a trailing dot,
    /// addresses in standard notation).
    value: Option<String>,
    /// Only indicators with this verdict: `clean`, `unknown`, `suspicious`
    /// or `malicious`.
    verdict: Option<String>,
    /// Only the indicators you looked up.
    mine: Option<bool>,
    /// Cursor: only indicators with a lower id, from `next_cursor`.
    before: Option<i64>,
    /// Page size, 1 to 200. Defaults to 50.
    limit: Option<u32>,
}

/// An indicator in a list.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = IndicatorSummary)]
struct IndicatorSummaryDto {
    /// Indicator id.
    id: i64,
    /// Dotted indicator kind, such as `network.domain`.
    kind: String,
    /// Canonical value.
    value: String,
    /// Worst classification of the stored found answers you may see:
    /// `clean`, `unknown`, `suspicious` or `malicious`.
    verdict: Option<String>,
    /// Highest score of those answers.
    score: Option<i16>,
    /// Reports in tasks you can see that contain the indicator.
    sighting_count: i64,
    /// First sighting in a task you can see (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    first_seen: Option<OffsetDateTime>,
    /// Latest sighting in a task you can see (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    last_seen: Option<OffsetDateTime>,
    /// Whether you looked it up.
    looked_up: bool,
}

impl From<IndicatorListRow> for IndicatorSummaryDto {
    fn from(r: IndicatorListRow) -> Self {
        Self {
            id: r.id,
            kind: r.kind,
            value: r.value,
            verdict: r.classification.map(|c| c.label().to_owned()),
            score: r.score,
            sighting_count: r.sighting_count,
            first_seen: r.first_seen,
            last_seen: r.last_seen,
            looked_up: r.looked_up,
        }
    }
}

/// A page of indicators, newest first.
#[derive(Serialize, utoipa::ToSchema)]
struct IndicatorPage {
    items: Vec<IndicatorSummaryDto>,
    /// `before` of the next page; `null` on the last page.
    next_cursor: Option<i64>,
}

/// List indicators
///
/// Returns the indicators seen in tasks you can see, and those you looked
/// up, newest first. For an indicator you only looked up, the verdict covers
/// the answers fetched since your lookup.
#[utoipa::path(
    get,
    path = "/v1/indicators",
    tag = "indicators",
    operation_id = "list_indicators",
    params(IndicatorListQuery),
    responses(
        (status = 200, description = "A page of indicators.", body = IndicatorPage),
        (status = 422, description = "`value` without `kind`, an unknown kind or verdict, or a `limit` out of range.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn list_indicators(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<IndicatorListQuery>,
) -> Result<Json<IndicatorPage>> {
    let limit = page_limit(q.limit)?;
    let kind = q.kind.as_deref().map(parse_kind).transpose()?;
    let value = match (&q.value, &kind) {
        (Some(_), None) => {
            return Err(Error::unprocessable_entity([("value", "requires kind")]));
        }
        (Some(v), Some(k)) => Some(k.canonical_value(v)),
        (None, _) => None,
    };
    let verdict = q.verdict.as_deref().map(parse_verdict).transpose()?;
    let filter = IndicatorFilter {
        kind: kind.map(|k| k.as_str().to_owned()),
        value,
        verdict,
        mine: q.mine.unwrap_or(false),
        before_id: q.before,
        limit,
    };
    let mut rows = indicators::fetch_indicators_page(
        &state.pool,
        &principal.viewer(),
        Some(principal.user_id),
        &filter,
    )
    .await
    .map_err(db_error)?;
    let has_more = rows.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let next_cursor = has_more.then(|| rows.last().map(|r| r.id)).flatten();
    Ok(Json(IndicatorPage {
        items: rows.into_iter().map(Into::into).collect(),
        next_cursor,
    }))
}

/// A key/value an indicator connector reported.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = IndicatorField)]
struct KeyValueDto {
    key: String,
    value: String,
}

/// What one indicator connector answered about an indicator.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = IndicatorEnrichment)]
struct EnrichmentDto {
    /// The indicator connector.
    connector: String,
    /// Its version when it answered.
    connector_version: String,
    /// `found`, `not_found` or `failed`.
    answer: String,
    /// Its classification: `clean`, `unknown`, `suspicious` or `malicious`.
    verdict: Option<String>,
    /// Its score.
    score: Option<i16>,
    /// One line on what it knows.
    summary: Option<String>,
    /// Labels (families, tags).
    labels: Vec<String>,
    /// Key/values it reported, in order.
    fields: Vec<KeyValueDto>,
    /// Techniques it associates with the indicator.
    #[schema(value_type = Vec<crate::http::dto::ReportTtp>)]
    ttps: Vec<Ttp>,
    /// The last failure; `null` after a successful answer.
    error: Option<String>,
    /// When the answer was fetched (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    fetched_on: OffsetDateTime,
    /// When the answer goes stale (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    refresh_after: OffsetDateTime,
    /// Whether it is stale: the next task or refresh asks again.
    stale: bool,
}

/// The parts of a stored `report::Enrichment` an API response shows.
fn enrichment_parts(json: Option<&serde_json::Value>) -> Enrichment {
    json.and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default()
}

impl EnrichmentDto {
    fn new(row: EnrichmentRow, now: OffsetDateTime) -> Self {
        let e = enrichment_parts(row.enrichment.as_ref());
        Self {
            connector: row.connector,
            connector_version: row.connector_version,
            answer: row.answer,
            verdict: row.classification.map(|c| c.label().to_owned()),
            score: row.score,
            summary: e.summary,
            labels: e.labels,
            fields: e
                .fields
                .into_iter()
                .map(|(key, value)| KeyValueDto { key, value })
                .collect(),
            ttps: e.ttps,
            error: row.error,
            fetched_on: row.fetched_on,
            refresh_after: row.refresh_after,
            stale: row.refresh_after <= now,
        }
    }
}

/// An indicator a connector relates to this one.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = RelatedIndicator)]
struct RelatedIndicatorDto {
    kind: String,
    value: String,
    /// What the connector said about the relation.
    context: Option<String>,
    /// The connector that related them.
    connector: String,
    /// Its id, when you may open it; `null` otherwise.
    indicator_id: Option<i64>,
}

/// An indicator, with what the indicator connectors answered about it.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = IndicatorDetail)]
struct IndicatorDetailDto {
    id: i64,
    /// Dotted indicator kind.
    kind: String,
    /// Canonical value.
    value: String,
    /// Worst classification of the found answers below.
    verdict: Option<String>,
    /// Highest score of the found answers below.
    score: Option<i16>,
    /// Reports in tasks you can see that contain the indicator.
    sighting_count: i64,
    /// Tasks you can see that contain the indicator.
    task_count: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    first_seen: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    last_seen: Option<OffsetDateTime>,
    /// Whether you looked it up.
    looked_up: bool,
    /// One stored answer per connector. When you only looked the indicator
    /// up, those fetched since your lookup.
    enrichments: Vec<EnrichmentDto>,
    /// Indicators those answers relate it to. Never looked up automatically.
    related: Vec<RelatedIndicatorDto>,
    /// Connectors with a queued lookup.
    pending: Vec<String>,
}

/// Get an indicator
///
/// Returns an indicator seen in a task you can see, or one you looked up,
/// with each indicator connector's stored answer.
#[utoipa::path(
    get,
    path = "/v1/indicators/{id}",
    tag = "indicators",
    operation_id = "get_indicator",
    params(("id" = i64, Path, description = "Indicator id.")),
    responses(
        (status = 200, description = "The indicator.", body = IndicatorDetailDto),
        (status = 404, description = "No indicator with this id is visible to you.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_indicator(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<i64>,
) -> Result<Json<IndicatorDetailDto>> {
    let access = access(&state, &principal, id).await?;
    let d = indicators::fetch_indicator_detail(&state.pool, &principal.viewer(), id, &access)
        .await
        .map_err(db_error)?;
    let now = OffsetDateTime::now_utc();
    Ok(Json(IndicatorDetailDto {
        id: d.id,
        kind: d.kind,
        value: d.value,
        verdict: d.classification.map(|c| c.label().to_owned()),
        score: d.score,
        sighting_count: d.sighting_count,
        task_count: d.task_count,
        first_seen: d.first_seen,
        last_seen: d.last_seen,
        looked_up: d.looked_up,
        enrichments: d
            .enrichments
            .into_iter()
            .map(|e| EnrichmentDto::new(e, now))
            .collect(),
        related: d
            .related
            .into_iter()
            .map(|r| RelatedIndicatorDto {
                kind: r.kind,
                value: r.value,
                context: r.context,
                connector: r.connector,
                indicator_id: r.indicator_id,
            })
            .collect(),
        pending: d.pending,
    }))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct SightingQuery {
    /// Cursor: only sightings in reports with a lower id, from `next_cursor`.
    before: Option<i32>,
    /// Page size, 1 to 200. Defaults to 50.
    limit: Option<u32>,
}

/// A report that contains the indicator.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = IndicatorSighting)]
struct SightingDto {
    report_id: i32,
    task_id: i32,
    /// The plugin whose report contains it.
    plugin_name: String,
    /// SHA-256 of the report's artifact.
    artifact_sha256: String,
    /// Sample of the report's artifact.
    sample_id: Option<i64>,
    #[serde(with = "time::serde::rfc3339")]
    seen_on: OffsetDateTime,
}

impl From<SightingRow> for SightingDto {
    fn from(r: SightingRow) -> Self {
        Self {
            report_id: r.report_id,
            task_id: r.task_id,
            plugin_name: r.plugin_name,
            artifact_sha256: r.artifact_sha256,
            sample_id: r.sample_id,
            seen_on: r.seen_on,
        }
    }
}

/// A page of sightings, newest report first.
#[derive(Serialize, utoipa::ToSchema)]
struct SightingPage {
    items: Vec<SightingDto>,
    /// `before` of the next page; `null` on the last page.
    next_cursor: Option<i32>,
}

/// List an indicator's sightings
///
/// Returns the reports, in tasks you can see, that contain the indicator,
/// newest first.
#[utoipa::path(
    get,
    path = "/v1/indicators/{id}/sightings",
    tag = "indicators",
    operation_id = "get_indicator_sightings",
    params(("id" = i64, Path, description = "Indicator id."), SightingQuery),
    responses(
        (status = 200, description = "A page of sightings.", body = SightingPage),
        (status = 404, description = "No indicator with this id is visible to you.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`limit` out of range.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn get_indicator_sightings(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<i64>,
    Query(q): Query<SightingQuery>,
) -> Result<Json<SightingPage>> {
    let limit = page_limit(q.limit)?;
    access(&state, &principal, id).await?;
    let mut rows = indicators::fetch_indicator_sightings(
        &state.pool,
        &principal.viewer(),
        id,
        q.before,
        limit + 1,
    )
    .await
    .map_err(db_error)?;
    let page = usize::try_from(limit).unwrap_or(usize::MAX);
    let has_more = rows.len() > page;
    rows.truncate(page);
    let next_cursor = has_more.then(|| rows.last().map(|r| r.report_id)).flatten();
    Ok(Json(SightingPage {
        items: rows.into_iter().map(Into::into).collect(),
        next_cursor,
    }))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct HistoryQuery {
    /// Only the answers of this connector.
    connector: Option<String>,
    /// Entries returned, 1 to 200. Defaults to 50.
    limit: Option<u32>,
}

/// An earlier answer of a connector: a new entry is kept each time its
/// answer changes, at most 50 per connector.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = EnrichmentHistoryEntry)]
struct EnrichmentHistoryDto {
    connector: String,
    connector_version: String,
    /// `found` or `not_found`.
    answer: String,
    verdict: Option<String>,
    score: Option<i16>,
    summary: Option<String>,
    labels: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    fetched_on: OffsetDateTime,
}

impl From<HistoryRow> for EnrichmentHistoryDto {
    fn from(r: HistoryRow) -> Self {
        let e = enrichment_parts(r.enrichment.as_ref());
        Self {
            connector: r.connector,
            connector_version: r.connector_version,
            answer: r.answer,
            verdict: r.classification.map(|c| c.label().to_owned()),
            score: r.score,
            summary: e.summary,
            labels: e.labels,
            fetched_on: r.fetched_on,
        }
    }
}

/// Get an indicator's answer history
///
/// Returns how the connectors' answers about the indicator changed, newest
/// first. When you only looked the indicator up, the answers fetched since
/// your lookup.
#[utoipa::path(
    get,
    path = "/v1/indicators/{id}/history",
    tag = "indicators",
    operation_id = "get_indicator_history",
    params(("id" = i64, Path, description = "Indicator id."), HistoryQuery),
    responses(
        (status = 200, description = "The history, newest first.", body = Vec<EnrichmentHistoryDto>),
        (status = 404, description = "No indicator with this id is visible to you.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`limit` out of range.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn get_indicator_history(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<i64>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<Vec<EnrichmentHistoryDto>>> {
    let limit = page_limit(q.limit)?;
    let access = access(&state, &principal, id).await?;
    let rows = indicators::fetch_indicator_history(
        &state.pool,
        id,
        q.connector.as_deref(),
        access.since,
        limit,
    )
    .await
    .map_err(db_error)?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

/// An indicator to look up.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct LookupRequest {
    /// Dotted indicator kind, such as `network.domain`.
    kind: String,
    /// The value; canonicalized for the kind.
    value: String,
    /// Connectors to ask, at least one; every indicator connector looking up
    /// the kind when omitted.
    connectors: Option<Vec<String>>,
}

/// Connectors to ask again.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct RefreshRequest {
    /// Connectors to ask, at least one; every indicator connector looking up
    /// the kind when omitted.
    connectors: Option<Vec<String>>,
}

/// Lookups queued.
#[derive(Serialize, utoipa::ToSchema)]
struct LookupResponse {
    indicator_id: i64,
    /// The connectors asked, by name.
    queued: Vec<String>,
}

/// Look up an indicator
///
/// Queues a lookup of the indicator by the indicator connectors, outside any
/// task, and records that you looked it up so you can open it. A fresh
/// stored answer is reused when you can see a task that contains the
/// indicator; otherwise the connectors are asked again. Sends the value to
/// the services the connectors call. Poll `GET /v1/indicators/{id}` until
/// `pending` is empty.
///
/// Lookups and refreshes are limited to 30 a minute per user. Indicator ids
/// are assigned in creation order: an id lower than those of indicators you
/// created shows that the indicator was stored earlier, possibly from a task
/// you cannot see.
#[utoipa::path(
    post,
    path = "/v1/indicators/lookup",
    tag = "indicators",
    operation_id = "lookup_indicator",
    request_body = LookupRequest,
    responses(
        (status = 202, description = "The lookups are queued.", body = LookupResponse),
        (status = 422, description = "An unknown kind, an empty or too long value, no connector for the kind, an empty `connectors`, or a connector that does not look it up.", body = crate::http::openapi::UnprocessableBody),
        (status = 429, description = "Over 30 lookups and refreshes in the last minute; retry after `Retry-After` seconds.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn lookup_indicator(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<LookupRequest>,
) -> Result<(StatusCode, Json<LookupResponse>)> {
    let kind = parse_kind(&req.kind)?;
    let value = kind.canonical_value(&req.value);
    if value.is_empty() {
        return Err(Error::unprocessable_entity([(
            "value",
            "must not be empty",
        )]));
    }
    if value.len() > MAX_VALUE_BYTES {
        return Err(Error::unprocessable_entity([(
            "value",
            format!("at most {MAX_VALUE_BYTES} bytes"),
        )]));
    }
    let connectors = connectors_for(&state, kind.as_str(), req.connectors.as_deref())?;
    throttle(&state, &principal)?;
    // One transaction: the indicator stays locked against the retention
    // sweep until the lookup refers to it.
    let mut tx = state.pool.begin().await?;
    let id = indicators::ensure_indicators(&mut tx, &[(kind.as_str(), value.as_str())])
        .await
        .map_err(db_error)?
        .first()
        .copied()
        .ok_or_else(|| Error::Internal("indicator not stored".into()))?;
    indicators::add_lookup(&mut *tx, id, principal.user_id)
        .await
        .map_err(db_error)?;
    tx.commit().await?;
    // Without a visible sighting the caller sees only answers fetched after
    // the lookup, so a fresh answer from before it must be fetched again.
    let mode = if access(&state, &principal, id).await?.since.is_some() {
        LookupMode::Force
    } else {
        LookupMode::IfStale
    };
    state
        .orchestrator
        .enqueue_enrichment(id, &connectors, mode, Some(principal.user_id))
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    audit::record(
        &state.pool,
        Actor::from(&principal),
        "indicator.lookup",
        Some(&format!("indicator:{id}")),
        json!({ "kind": kind.as_str(), "connectors": connectors }),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(LookupResponse {
            indicator_id: id,
            queued: connectors,
        }),
    ))
}

/// Refresh an indicator
///
/// Queues the indicator connectors to look the indicator up again, even
/// when their stored answers are fresh. Sends the value to the services the
/// connectors call. Lookups and refreshes are limited to 30 a minute per
/// user.
#[utoipa::path(
    post,
    path = "/v1/indicators/{id}/refresh",
    tag = "indicators",
    operation_id = "refresh_indicator",
    params(("id" = i64, Path, description = "Indicator id.")),
    request_body = RefreshRequest,
    responses(
        (status = 202, description = "The lookups are queued.", body = LookupResponse),
        (status = 404, description = "No indicator with this id is visible to you.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "No connector for the indicator's kind, an empty `connectors`, or a connector that does not look it up.", body = crate::http::openapi::UnprocessableBody),
        (status = 429, description = "Over 30 lookups and refreshes in the last minute; retry after `Retry-After` seconds.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn refresh_indicator(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<i64>,
    Json(req): Json<RefreshRequest>,
) -> Result<(StatusCode, Json<LookupResponse>)> {
    access(&state, &principal, id).await?;
    let (kind, _) = indicators::fetch_indicator_key(&state.pool, id)
        .await
        .map_err(db_error)?
        .ok_or(Error::NotFound)?;
    let connectors = connectors_for(&state, &kind, req.connectors.as_deref())?;
    throttle(&state, &principal)?;
    state
        .orchestrator
        .enqueue_enrichment(id, &connectors, LookupMode::Force, Some(principal.user_id))
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
    audit::record(
        &state.pool,
        Actor::from(&principal),
        "indicator.refresh",
        Some(&format!("indicator:{id}")),
        json!({ "kind": kind, "connectors": connectors }),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(LookupResponse {
            indicator_id: id,
            queued: connectors,
        }),
    ))
}

/// Forget your lookup of an indicator
///
/// Removes the indicator from the ones you looked up. You keep seeing it
/// while it appears in a task you can see.
#[utoipa::path(
    delete,
    path = "/v1/indicators/{id}/lookup",
    tag = "indicators",
    operation_id = "forget_indicator_lookup",
    params(("id" = i64, Path, description = "Indicator id.")),
    responses(
        (status = 204, description = "The lookup is forgotten."),
        (status = 404, description = "You did not look this indicator up.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn forget_indicator_lookup(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<i64>,
) -> Result<StatusCode> {
    if indicators::remove_lookup(&state.pool, id, principal.user_id)
        .await
        .map_err(db_error)?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(Error::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_limits_are_bounded() {
        assert_eq!(page_limit(None).unwrap(), 50);
        assert_eq!(page_limit(Some(200)).unwrap(), 200);
        assert!(page_limit(Some(0)).is_err());
        assert!(page_limit(Some(201)).is_err());
    }

    #[test]
    fn lookups_are_limited_per_user_in_a_sliding_window() {
        let throttle = LookupThrottle::default();
        let (alice, bob) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let start = Instant::now();
        for _ in 0..LOOKUPS_PER_WINDOW {
            assert!(throttle.admit(alice, start).is_ok());
        }
        let wait = throttle
            .admit(alice, start + Duration::from_secs(20))
            .unwrap_err();
        assert_eq!(wait, Duration::from_secs(40));
        assert!(throttle.admit(bob, start).is_ok(), "limits are per user");
        assert!(
            throttle.admit(alice, start + LOOKUP_WINDOW).is_ok(),
            "the window slides"
        );
    }

    #[test]
    fn verdicts_parse_by_label() {
        for c in [
            DbClassification::Clean,
            DbClassification::Unknown,
            DbClassification::Suspicious,
            DbClassification::Malicious,
        ] {
            assert_eq!(parse_verdict(c.label()).unwrap(), c);
        }
        assert!(parse_verdict("bad").is_err());
    }
}
