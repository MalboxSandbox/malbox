//! `/v1/hunts`: saved YARA rules, their versions, their runs over stored
//! files, and what they matched or skipped.

use std::collections::HashMap;

use axum::{
    Json,
    extract::{DefaultBodyLimit, FromRef, Path, Query, State},
    http::{Method, StatusCode},
    routing::post,
};
use malbox_auth::Permission;
use malbox_database::PgPool;
use malbox_database::repositories::hunts::{
    self, Hunt, HuntLive, HuntRun, HuntRunStatus, HuntScope, HuntSkipReason, HuntUpdate,
    HuntVersion, MatchFilter, MatchRow, NewHunt, NewRun, RunFilter, SkipRow, VisibleFile,
};
use malbox_hunt::{HuntError, HuntHandle, RuleCheck, StringMatch, WorkerFailure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use super::AppState;
use super::audit::{self, Actor};
use super::auth::db_error;
use super::auth::principal::Principal;
use super::auth::routes::{Access, Routes};
use super::indicators::page_limit;
use super::{Result, error::Error};

/// Longest hunt name, in characters.
const MAX_NAME_CHARS: usize = 200;
/// Longest YARA source, in bytes.
const MAX_SOURCE_BYTES: usize = 1 << 20;
/// Body limit of requests with a source: 1 MiB survives JSON escaping (up to
/// 6x for control characters), so a longer source gets a 422, not a bare 413.
const SOURCE_BODY_LIMIT: usize = 8 << 20;
/// Type patterns a run filter may hold, and their longest length.
const MAX_TYPE_PATTERNS: usize = 20;
const MAX_TYPE_PATTERN_CHARS: usize = 128;

#[derive(utoipa::OpenApi)]
#[openapi(paths(
    create_hunt,
    list_hunts,
    validate_rules,
    estimate_run,
    get_hunt,
    update_hunt,
    delete_hunt,
    create_version,
    list_versions,
    start_run,
    list_runs,
    get_run,
    cancel_run,
    list_matches,
    list_skips,
))]
pub(crate) struct ApiDoc;

/// What the hunt and alert handlers need; a subset of [`AppState`] so they run
/// without the orchestrator.
#[derive(Clone)]
pub(crate) struct HuntState {
    pub(super) pool: PgPool,
    pub(super) hunts: HuntHandle,
}

impl FromRef<AppState> for HuntState {
    fn from_ref(state: &AppState) -> Self {
        Self {
            pool: state.pool.clone(),
            hunts: state.hunts.clone(),
        }
    }
}

pub(crate) fn routes<S>() -> Routes<S>
where
    S: Clone + Send + Sync + 'static,
    HuntState: FromRef<S>,
{
    let read = Access::Permission(Permission::TaskRead);
    let write = Access::Permission(Permission::HuntWrite);
    let source_limit = DefaultBodyLimit::max(SOURCE_BODY_LIMIT);
    Routes::new()
        .route(
            Method::POST,
            "/v1/hunts",
            write,
            post(create_hunt).layer(source_limit),
        )
        .get("/v1/hunts", read, list_hunts)
        .route(
            Method::POST,
            "/v1/hunts/validate",
            write,
            post(validate_rules).layer(source_limit),
        )
        .post("/v1/hunts/estimate", write, estimate_run)
        .get("/v1/hunts/{id}", read, get_hunt)
        .patch("/v1/hunts/{id}", write, update_hunt)
        .delete("/v1/hunts/{id}", write, delete_hunt)
        .route(
            Method::POST,
            "/v1/hunts/{id}/versions",
            write,
            post(create_version).layer(source_limit),
        )
        .get("/v1/hunts/{id}/versions", read, list_versions)
        .post("/v1/hunts/{id}/runs", write, start_run)
        .get("/v1/hunts/{id}/runs", read, list_runs)
        .get("/v1/hunts/{id}/runs/{run_id}", read, get_run)
        .post("/v1/hunts/{id}/runs/{run_id}/cancel", write, cancel_run)
        .get("/v1/hunts/{id}/matches", read, list_matches)
        .get("/v1/hunts/{id}/skips", read, list_skips)
}

/// Whether `p` may see `h`: shared hunts, its own, or all with `hunt:manage`.
fn can_read(p: &Principal, h: &Hunt) -> bool {
    h.scope == HuntScope::Shared || can_write(p, h)
}

/// Whether `p` may change or delete `h`: its own, or any with `hunt:manage`.
fn can_write(p: &Principal, h: &Hunt) -> bool {
    h.owner_id == p.user_id || p.has(Permission::HuntManage)
}

fn hunt_not_found() -> Error {
    Error::ResourceNotFound("Hunt not found".to_owned())
}

/// The hunt `id`; 404 when the caller may not see it.
async fn readable(state: &HuntState, principal: &Principal, id: i64) -> Result<Hunt> {
    hunts::fetch_hunt(&state.pool, id)
        .await
        .map_err(db_error)?
        .filter(|h| can_read(principal, h))
        .ok_or_else(hunt_not_found)
}

/// The hunt `id`; 404 when the caller may not see it, 403 when it may not
/// change it.
async fn writable(state: &HuntState, principal: &Principal, id: i64) -> Result<Hunt> {
    let hunt = readable(state, principal, id).await?;
    if can_write(principal, &hunt) {
        Ok(hunt)
    } else {
        Err(Error::Forbidden)
    }
}

/// The run `run_id` of a hunt the caller can see. Its counters cover files
/// that only its starter may see, so to anyone else but a `hunt:manage`
/// holder it does not exist.
async fn readable_run(
    state: &HuntState,
    principal: &Principal,
    hunt_id: i64,
    run_id: i64,
) -> Result<HuntRun> {
    readable(state, principal, hunt_id).await?;
    hunts::fetch_run(&state.pool, run_id)
        .await
        .map_err(db_error)?
        .filter(|r| {
            r.hunt_id == hunt_id
                && (r.started_by == principal.user_id || principal.has(Permission::HuntManage))
        })
        .ok_or_else(|| Error::ResourceNotFound("Run not found".to_owned()))
}

/// Splits the row fetched beyond `limit` off, and returns the `before` of the
/// next page when there was one.
pub(super) fn split_page<T>(
    mut rows: Vec<T>,
    limit: i64,
    id: impl Fn(&T) -> i64,
) -> (Vec<T>, Option<i64>) {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let has_more = rows.len() > limit;
    rows.truncate(limit);
    let next_cursor = has_more.then(|| rows.last().map(id)).flatten();
    (rows, next_cursor)
}

/// 422 when `text` has a NUL character, which `PostgreSQL` cannot store.
fn check_nul(field: &'static str, text: &str) -> Result<()> {
    if text.contains('\0') {
        return Err(Error::unprocessable_entity([(
            field,
            "must not contain NUL characters",
        )]));
    }
    Ok(())
}

fn check_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(Error::unprocessable_entity([("name", "must not be blank")]));
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(Error::unprocessable_entity([(
            "name",
            format!("at most {MAX_NAME_CHARS} characters"),
        )]));
    }
    check_nul("name", name)
}

fn check_filter(filter: &RunFilter) -> Result<()> {
    if filter.types.len() > MAX_TYPE_PATTERNS {
        return Err(Error::unprocessable_entity([(
            "types",
            format!("at most {MAX_TYPE_PATTERNS} patterns"),
        )]));
    }
    for pattern in &filter.types {
        if !(1..=MAX_TYPE_PATTERN_CHARS).contains(&pattern.chars().count()) {
            return Err(Error::unprocessable_entity([(
                "types",
                format!("each pattern must have 1 to {MAX_TYPE_PATTERN_CHARS} characters"),
            )]));
        }
        check_nul("types", pattern)?;
    }
    if filter.max_size.is_some_and(|size| size < 1) {
        return Err(Error::unprocessable_entity([(
            "max_size",
            "must be at least 1",
        )]));
    }
    if let (Some(after), Some(before)) = (filter.stored_after, filter.stored_before)
        && after >= before
    {
        return Err(Error::unprocessable_entity([(
            "stored_after",
            "must be before stored_before",
        )]));
    }
    Ok(())
}

/// Compiles `source` in a scan worker; 422 when it is no plausible source or
/// the worker breaks over it.
async fn check_rules(hunts: &HuntHandle, source: &str) -> Result<RuleCheck> {
    if source.trim().is_empty() {
        return Err(Error::unprocessable_entity([(
            "source",
            "must not be blank",
        )]));
    }
    if source.len() > MAX_SOURCE_BYTES {
        return Err(Error::unprocessable_entity([(
            "source",
            format!("at most {MAX_SOURCE_BYTES} bytes"),
        )]));
    }
    check_nul("source", source)?;
    hunts.check(source).await.map_err(|e| match e {
        // Nothing the rules could be blamed for.
        HuntError::Worker(WorkerFailure::Spawn(_)) => Error::Internal(e.to_string()),
        HuntError::Worker(failure) => {
            Error::unprocessable_entity([("source", format!("cannot be compiled: {failure}"))])
        }
        other => Error::Internal(other.to_string()),
    })
}

/// The names of the rules in `source` that are not private; 422 when it does
/// not compile or has none.
async fn rule_names(hunts: &HuntHandle, source: &str) -> Result<Vec<String>> {
    let check = check_rules(hunts, source).await?;
    if !check.errors.is_empty() {
        let reports = check.errors.into_iter().map(|e| e.report.into()).collect();
        return Err(Error::UnprocessableEntity {
            errors: HashMap::from([("source".into(), reports)]),
        });
    }
    if check.rules.is_empty() {
        return Err(Error::unprocessable_entity([(
            "source",
            "must contain at least one rule that is not private",
        )]));
    }
    Ok(check.rules.into_iter().map(|r| r.name).collect())
}

/// 409 when `owner` may not have another livehunt besides the hunt `except`.
async fn check_live_limit(state: &HuntState, owner: uuid::Uuid, except: Option<i64>) -> Result<()> {
    let live = hunts::count_live_hunts(&state.pool, owner, except)
        .await
        .map_err(db_error)?;
    if live >= i64::from(state.hunts.settings().max_live_hunts_per_user) {
        return Err(Error::Conflict(format!(
            "the owner already has {live} livehunts"
        )));
    }
    Ok(())
}

async fn record(
    state: &HuntState,
    p: &Principal,
    action: &str,
    id: i64,
    detail: serde_json::Value,
) {
    let target = format!("hunt:{id}");
    audit::record(&state.pool, Actor::from(p), action, Some(&target), detail).await;
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct PageQuery {
    /// Cursor: only items with a lower id, from `next_cursor`.
    before: Option<i64>,
    /// Page size, 1 to 200. Defaults to 50.
    limit: Option<u32>,
}

/// A hunt.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = HuntSummary)]
struct SummaryDto {
    /// Hunt id.
    id: i64,
    /// Display name.
    name: String,
    /// Free-form description.
    description: Option<String>,
    /// Username of the owner.
    owner: String,
    /// Who can see the hunt.
    scope: HuntScope,
    /// Whether it scans newly stored files.
    live: HuntLive,
    /// Why Malbox changed `live`: `alert_limit` (muted: too many alerts in 24
    /// hours), `scan_failures` (off: the rules could not cope with several
    /// files in a row) or `invalid_rules` (off: they no longer compile).
    /// `null` when a user set it.
    live_reason: Option<String>,
    /// Number of the current version.
    version: i32,
    /// Names of its rules that are not private.
    rules: Vec<String>,
    /// When the hunt was created (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    created_on: OffsetDateTime,
    /// When its settings last changed (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    updated_at: Option<OffsetDateTime>,
}

impl From<Hunt> for SummaryDto {
    fn from(h: Hunt) -> Self {
        Self {
            id: h.id,
            name: h.name,
            description: h.description,
            owner: h.owner,
            scope: h.scope,
            live: h.live,
            live_reason: h.live_reason,
            version: h.version,
            rules: h.rules,
            created_on: h.created_on,
            updated_at: h.updated_at,
        }
    }
}

/// A hunt with its current rules.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = HuntDetail)]
struct DetailDto {
    #[serde(flatten)]
    summary: SummaryDto,
    /// YARA source of the current version.
    source: String,
    /// Files you can see that the current version matched.
    matched_files: i64,
}

async fn detail(state: &HuntState, principal: &Principal, hunt: Hunt) -> Result<DetailDto> {
    let version = hunts::fetch_current_version(&state.pool, hunt.id)
        .await
        .map_err(db_error)?
        .ok_or_else(hunt_not_found)?;
    let matched_files = hunts::count_matched_files(&state.pool, &principal.viewer(), version.id)
        .await
        .map_err(db_error)?;
    Ok(DetailDto {
        summary: SummaryDto {
            version: version.number,
            rules: version.rules,
            ..hunt.into()
        },
        source: version.source,
        matched_files,
    })
}

/// A new hunt.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CreateHuntRequest {
    /// Display name, 1 to 200 characters.
    name: String,
    /// Free-form description.
    description: Option<String>,
    /// Who can see the hunt.
    scope: HuntScope,
    /// YARA rules, at most 1 MiB. `include` is not supported.
    source: String,
    /// Whether to scan newly stored files. Defaults to `false`.
    #[serde(default)]
    live: bool,
}

/// Create a hunt
///
/// Saves YARA rules as version 1 of a new hunt that you own. A `personal` hunt
/// is visible to you and to users with `hunt:manage`; a `shared` one to every
/// user with `task:read`, rules included. Matches only ever show files the
/// reader can see.
///
/// With `live`, every file stored from now on that you can see is scanned, and
/// a match raises an alert. Start a run to scan the files stored so far.
#[utoipa::path(
    post,
    path = "/v1/hunts",
    tag = "hunts",
    operation_id = "create_hunt",
    request_body = CreateHuntRequest,
    responses(
        (status = 201, description = "The created hunt.", body = DetailDto),
        (status = 409, description = "You already have the most livehunts allowed.", body = crate::http::openapi::ErrorBody),
        (status = 413, description = "The request body exceeds 8 MiB.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The name is blank or too long, or the rules do not compile, exceed 1 MiB, or are all private.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn create_hunt(
    State(state): State<HuntState>,
    principal: Principal,
    Json(req): Json<CreateHuntRequest>,
) -> Result<(StatusCode, Json<DetailDto>)> {
    check_name(&req.name)?;
    if let Some(description) = &req.description {
        check_nul("description", description)?;
    }
    let live = if req.live {
        check_live_limit(&state, principal.user_id, None).await?;
        HuntLive::On
    } else {
        HuntLive::Off
    };
    let rules = rule_names(&state.hunts, &req.source).await?;

    let mut tx = state.pool.begin().await?;
    let id = hunts::insert_hunt(
        &mut tx,
        &NewHunt {
            name: &req.name,
            description: req.description.as_deref(),
            owner_id: principal.user_id,
            scope: req.scope,
            live,
        },
    )
    .await
    .map_err(db_error)?;
    hunts::insert_version(&mut tx, id, &req.source, &rules, principal.user_id)
        .await
        .map_err(db_error)?;
    tx.commit().await?;

    record(
        &state,
        &principal,
        "hunt.create",
        id,
        json!({ "name": req.name, "scope": req.scope, "live": live }),
    )
    .await;
    let hunt = readable(&state, &principal, id).await?;
    let detail = detail(&state, &principal, hunt).await?;
    Ok((StatusCode::CREATED, Json(detail)))
}

/// A page of hunts, newest first.
#[derive(Serialize, utoipa::ToSchema)]
struct HuntPage {
    items: Vec<SummaryDto>,
    /// `before` of the next page; `null` on the last page.
    next_cursor: Option<i64>,
}

/// List hunts
///
/// Returns your hunts and the shared ones, or every hunt with `hunt:manage`,
/// newest first.
#[utoipa::path(
    get,
    path = "/v1/hunts",
    tag = "hunts",
    operation_id = "list_hunts",
    params(PageQuery),
    responses(
        (status = 200, description = "A page of hunts.", body = HuntPage),
        (status = 422, description = "`limit` out of range.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn list_hunts(
    State(state): State<HuntState>,
    principal: Principal,
    Query(q): Query<PageQuery>,
) -> Result<Json<HuntPage>> {
    let limit = page_limit(q.limit)?;
    let reader = (!principal.has(Permission::HuntManage)).then_some(principal.user_id);
    let rows = hunts::fetch_hunts_page(&state.pool, reader, q.before, limit)
        .await
        .map_err(db_error)?;
    let (rows, next_cursor) = split_page(rows, limit, |h| h.id);
    Ok(Json(HuntPage {
        items: rows.into_iter().map(Into::into).collect(),
        next_cursor,
    }))
}

/// YARA rules.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct RuleSourceRequest {
    /// YARA rules, at most 1 MiB. `include` is not supported.
    source: String,
}

/// Validate YARA rules
///
/// Compiles rules without saving them, and returns the rules found and every
/// error and warning. Rules with errors are a successful validation: check
/// `errors`.
#[utoipa::path(
    post,
    path = "/v1/hunts/validate",
    tag = "hunts",
    operation_id = "validate_hunt_rules",
    request_body = RuleSourceRequest,
    responses(
        (status = 200, description = "What the compiler says about the rules.", body = RuleCheck),
        (status = 413, description = "The request body exceeds 8 MiB.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The rules are blank, exceed 1 MiB, or broke the compiler.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn validate_rules(
    State(state): State<HuntState>,
    Json(req): Json<RuleSourceRequest>,
) -> Result<Json<RuleCheck>> {
    check_rules(&state.hunts, &req.source).await.map(Json)
}

/// How much a run would scan.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = HuntRunEstimate)]
struct EstimateDto {
    /// Distinct files.
    files: i64,
    /// Their total size in bytes.
    bytes: i64,
}

/// Estimate a hunt run
///
/// Counts the stored files you can see that a run with this filter would scan
/// now. A run reads all of them; with S3 storage it downloads them.
#[utoipa::path(
    post,
    path = "/v1/hunts/estimate",
    tag = "hunts",
    operation_id = "estimate_hunt_run",
    request_body = RunFilter,
    responses(
        (status = 200, description = "Number and size of the files.", body = EstimateDto),
        (status = 422, description = "The filter is invalid.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn estimate_run(
    State(state): State<HuntState>,
    principal: Principal,
    Json(filter): Json<RunFilter>,
) -> Result<Json<EstimateDto>> {
    check_filter(&filter)?;
    let totals = hunts::estimate(&state.pool, &principal.viewer(), &filter)
        .await
        .map_err(db_error)?;
    Ok(Json(EstimateDto {
        files: totals.files,
        bytes: totals.bytes,
    }))
}

/// Get a hunt
///
/// Returns a hunt with the rules of its current version.
#[utoipa::path(
    get,
    path = "/v1/hunts/{id}",
    tag = "hunts",
    operation_id = "get_hunt",
    params(("id" = i64, Path, description = "Hunt id.")),
    responses(
        (status = 200, description = "The hunt.", body = DetailDto),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`).", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_hunt(
    State(state): State<HuntState>,
    principal: Principal,
    Path(id): Path<i64>,
) -> Result<Json<DetailDto>> {
    let hunt = readable(&state, &principal, id).await?;
    detail(&state, &principal, hunt).await.map(Json)
}

/// Changes to a hunt. Omitted or `null` fields keep their current value.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct UpdateHuntRequest {
    /// New display name, 1 to 200 characters.
    name: Option<String>,
    /// New description. Send an empty one to clear it.
    description: Option<String>,
    /// Who can see the hunt.
    scope: Option<HuntScope>,
    /// Whether to scan newly stored files: `off`, `on`, or `muted` to store
    /// matches without raising alerts. Clears `live_reason`.
    live: Option<HuntLive>,
}

/// Update a hunt
///
/// Changes the fields you send and keeps the others. You can change your own
/// hunts; with `hunt:manage` you can change any. Save new rules with `POST
/// /v1/hunts/{id}/versions`.
#[utoipa::path(
    patch,
    path = "/v1/hunts/{id}",
    tag = "hunts",
    operation_id = "update_hunt",
    params(("id" = i64, Path, description = "Hunt id.")),
    request_body = UpdateHuntRequest,
    responses(
        (status = 200, description = "The updated hunt.", body = DetailDto),
        (status = 403, description = "The hunt is shared but not yours, and you lack `hunt:manage`.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`).", body = crate::http::openapi::ErrorBody),
        (status = 409, description = "The hunt's owner already has the most livehunts allowed.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The name is blank or too long, or a value is unknown.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn update_hunt(
    State(state): State<HuntState>,
    principal: Principal,
    Path(id): Path<i64>,
    Json(req): Json<UpdateHuntRequest>,
) -> Result<Json<DetailDto>> {
    let hunt = writable(&state, &principal, id).await?;
    if let Some(name) = &req.name {
        check_name(name)?;
    }
    if let Some(description) = &req.description {
        check_nul("description", description)?;
    }
    if hunt.live == HuntLive::Off && req.live.is_some_and(|live| live != HuntLive::Off) {
        check_live_limit(&state, hunt.owner_id, Some(id)).await?;
    }
    let update = HuntUpdate {
        name: req.name.as_deref(),
        description: req.description.as_deref(),
        scope: req.scope,
        live: req.live,
    };
    if !hunts::update_hunt(&state.pool, id, &update)
        .await
        .map_err(db_error)?
    {
        return Err(hunt_not_found());
    }
    record(
        &state,
        &principal,
        "hunt.update",
        id,
        json!({
            "name": req.name.as_deref().unwrap_or(&hunt.name),
            "scope": req.scope,
            "live": req.live,
        }),
    )
    .await;
    let hunt = readable(&state, &principal, id).await?;
    detail(&state, &principal, hunt).await.map(Json)
}

/// Delete a hunt
///
/// Deletes the hunt with all its versions, runs, matches and alerts, and stops
/// its unfinished runs. You can delete your own hunts; with `hunt:manage` you
/// can delete any.
#[utoipa::path(
    delete,
    path = "/v1/hunts/{id}",
    tag = "hunts",
    operation_id = "delete_hunt",
    params(("id" = i64, Path, description = "Hunt id.")),
    responses(
        (status = 204, description = "The hunt is deleted."),
        (status = 403, description = "The hunt is shared but not yours, and you lack `hunt:manage`.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`).", body = crate::http::openapi::ErrorBody),
    )
)]
async fn delete_hunt(
    State(state): State<HuntState>,
    principal: Principal,
    Path(id): Path<i64>,
) -> Result<StatusCode> {
    let hunt = writable(&state, &principal, id).await?;
    if !hunts::delete_hunt(&state.pool, id)
        .await
        .map_err(db_error)?
    {
        return Err(hunt_not_found());
    }
    record(
        &state,
        &principal,
        "hunt.delete",
        id,
        json!({ "name": hunt.name, "owner": hunt.owner }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// One saved version of a hunt's rules.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = HuntVersion)]
struct VersionDto {
    /// 1 for the first version, then counting up.
    number: i32,
    /// YARA source.
    source: String,
    /// Names of the rules that are not private.
    rules: Vec<String>,
    /// Username of who saved it.
    created_by: String,
    /// When it was saved (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    created_on: OffsetDateTime,
}

impl From<HuntVersion> for VersionDto {
    fn from(v: HuntVersion) -> Self {
        Self {
            number: v.number,
            source: v.source,
            rules: v.rules,
            created_by: v.author,
            created_on: v.created_on,
        }
    }
}

/// Change a hunt's rules
///
/// Saves rules as the hunt's next version, which new runs and the livehunt use
/// from then on. Earlier versions, their matches and running runs stay as they
/// are. The livehunt does not raise a second alert for a file the hunt already
/// raised one for.
#[utoipa::path(
    post,
    path = "/v1/hunts/{id}/versions",
    tag = "hunts",
    operation_id = "create_hunt_version",
    params(("id" = i64, Path, description = "Hunt id.")),
    request_body = RuleSourceRequest,
    responses(
        (status = 201, description = "The new version.", body = VersionDto),
        (status = 403, description = "The hunt is shared but not yours, and you lack `hunt:manage`.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`).", body = crate::http::openapi::ErrorBody),
        (status = 409, description = "The rules are identical to the current version.", body = crate::http::openapi::ErrorBody),
        (status = 413, description = "The request body exceeds 8 MiB.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The rules do not compile, exceed 1 MiB, or are all private.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn create_version(
    State(state): State<HuntState>,
    principal: Principal,
    Path(id): Path<i64>,
    Json(req): Json<RuleSourceRequest>,
) -> Result<(StatusCode, Json<VersionDto>)> {
    writable(&state, &principal, id).await?;
    let current = hunts::fetch_current_version(&state.pool, id)
        .await
        .map_err(db_error)?
        .ok_or_else(hunt_not_found)?;
    if current.source == req.source {
        return Err(Error::Conflict(format!(
            "the rules are identical to version {}",
            current.number
        )));
    }
    let rules = rule_names(&state.hunts, &req.source).await?;

    let mut tx = state.pool.begin().await?;
    let version = hunts::insert_version(&mut tx, id, &req.source, &rules, principal.user_id)
        .await
        .map_err(db_error)?
        .ok_or_else(hunt_not_found)?;
    tx.commit().await?;
    record(
        &state,
        &principal,
        "hunt.version",
        id,
        json!({ "version": version.number }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(version.into())))
}

/// List hunt versions
///
/// Returns every version of the hunt's rules, newest first.
#[utoipa::path(
    get,
    path = "/v1/hunts/{id}/versions",
    tag = "hunts",
    operation_id = "list_hunt_versions",
    params(("id" = i64, Path, description = "Hunt id.")),
    responses(
        (status = 200, description = "The versions, newest first.", body = Vec<VersionDto>),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`).", body = crate::http::openapi::ErrorBody),
    )
)]
async fn list_versions(
    State(state): State<HuntState>,
    principal: Principal,
    Path(id): Path<i64>,
) -> Result<Json<Vec<VersionDto>>> {
    readable(&state, &principal, id).await?;
    let versions = hunts::fetch_versions(&state.pool, id)
        .await
        .map_err(db_error)?;
    Ok(Json(versions.into_iter().map(Into::into).collect()))
}

/// One scan of a hunt version over the stored files.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = HuntRun)]
struct RunDto {
    /// Run id.
    id: i64,
    /// The hunt.
    hunt_id: i64,
    /// Number of the version it scans with.
    version: i32,
    /// Username of who started it. It scans only files this user can see.
    started_by: String,
    /// Which files it scans.
    filter: RunFilter,
    status: HuntRunStatus,
    /// Files to scan; `null` until they are counted. Files of tasks deleted
    /// or hidden since are not scanned.
    files_total: Option<i64>,
    /// Their total size in bytes.
    bytes_total: Option<i64>,
    /// Files scanned so far.
    files_scanned: i64,
    /// Bytes scanned so far.
    bytes_scanned: i64,
    /// Files that could not be scanned; see `GET /v1/hunts/{id}/skips`.
    files_skipped: i64,
    /// Matches so far, one per file and rule, including those an earlier run
    /// or the livehunt had already found.
    matches: i64,
    /// Whether the run stopped at the match limit, leaving files unscanned.
    truncated: bool,
    /// Why the run failed.
    error: Option<String>,
    /// When it was queued (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    created_on: OffsetDateTime,
    /// When it started scanning (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    started_on: Option<OffsetDateTime>,
    /// When it ended (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    completed_on: Option<OffsetDateTime>,
}

impl From<HuntRun> for RunDto {
    fn from(r: HuntRun) -> Self {
        Self {
            id: r.id,
            hunt_id: r.hunt_id,
            version: r.version,
            started_by: r.starter,
            filter: r.filter,
            status: r.status,
            files_total: r.files_total,
            bytes_total: r.bytes_total,
            files_scanned: r.files_scanned,
            bytes_scanned: r.bytes_scanned,
            files_skipped: r.files_skipped,
            matches: r.matches,
            truncated: r.truncated,
            error: r.error,
            created_on: r.created_on,
            started_on: r.started_on,
            completed_on: r.completed_on,
        }
    }
}

/// Run a hunt
///
/// Queues a scan of the stored files with the hunt's current version. You can
/// run every hunt you can see. The run scans only files that you can see: a
/// file in tasks hidden from you is never read, and one that becomes visible
/// to you later needs another run. Files stored after the run was queued are
/// not scanned. Send `{}` to scan everything else.
///
/// Follow it with `GET /v1/hunts/{id}/runs/{run_id}` or the `hunt_run` events
/// of `GET /v1/events`.
#[utoipa::path(
    post,
    path = "/v1/hunts/{id}/runs",
    tag = "hunts",
    operation_id = "start_hunt_run",
    params(("id" = i64, Path, description = "Hunt id.")),
    request_body = RunFilter,
    responses(
        (status = 202, description = "The queued run.", body = RunDto),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`).", body = crate::http::openapi::ErrorBody),
        (status = 409, description = "You already have the most unfinished runs allowed.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The filter is invalid.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn start_run(
    State(state): State<HuntState>,
    principal: Principal,
    Path(id): Path<i64>,
    Json(filter): Json<RunFilter>,
) -> Result<(StatusCode, Json<RunDto>)> {
    readable(&state, &principal, id).await?;
    check_filter(&filter)?;
    let version = hunts::fetch_current_version(&state.pool, id)
        .await
        .map_err(db_error)?
        .ok_or_else(hunt_not_found)?;
    let max_active = state.hunts.settings().max_active_runs_per_user;
    let run = hunts::insert_run(
        &state.pool,
        &NewRun {
            hunt_id: id,
            version_id: version.id,
            started_by: principal.user_id,
            all_tasks: principal.has(Permission::TaskAll),
            filter: &filter,
        },
        i64::from(max_active),
    )
    .await
    .map_err(db_error)?
    .ok_or_else(|| {
        Error::Conflict(format!(
            "you already have {max_active} unfinished hunt runs"
        ))
    })?;
    state.hunts.wake();
    record(
        &state,
        &principal,
        "hunt.run",
        id,
        json!({ "run_id": run.id, "version": run.version }),
    )
    .await;
    Ok((StatusCode::ACCEPTED, Json(run.into())))
}

/// A page of hunt runs, newest first.
#[derive(Serialize, utoipa::ToSchema)]
struct HuntRunPage {
    items: Vec<RunDto>,
    /// `before` of the next page; `null` on the last page.
    next_cursor: Option<i64>,
}

/// List hunt runs
///
/// Returns the runs of the hunt that you started, or every run with
/// `hunt:manage`, newest first.
#[utoipa::path(
    get,
    path = "/v1/hunts/{id}/runs",
    tag = "hunts",
    operation_id = "list_hunt_runs",
    params(("id" = i64, Path, description = "Hunt id."), PageQuery),
    responses(
        (status = 200, description = "A page of runs.", body = HuntRunPage),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`).", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`limit` out of range.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn list_runs(
    State(state): State<HuntState>,
    principal: Principal,
    Path(id): Path<i64>,
    Query(q): Query<PageQuery>,
) -> Result<Json<HuntRunPage>> {
    let limit = page_limit(q.limit)?;
    readable(&state, &principal, id).await?;
    let starter = (!principal.has(Permission::HuntManage)).then_some(principal.user_id);
    let rows = hunts::fetch_runs_page(&state.pool, id, starter, q.before, limit)
        .await
        .map_err(db_error)?;
    let (rows, next_cursor) = split_page(rows, limit, |r| r.id);
    Ok(Json(HuntRunPage {
        items: rows.into_iter().map(Into::into).collect(),
        next_cursor,
    }))
}

/// Get a hunt run
///
/// Returns the status and counters of a run that you started, or of any run
/// with `hunt:manage`.
#[utoipa::path(
    get,
    path = "/v1/hunts/{id}/runs/{run_id}",
    tag = "hunts",
    operation_id = "get_hunt_run",
    params(
        ("id" = i64, Path, description = "Hunt id."),
        ("run_id" = i64, Path, description = "Run id."),
    ),
    responses(
        (status = 200, description = "The run.", body = RunDto),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`), or it has no such run, or another user started it and you lack `hunt:manage` (`Run not found`).", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_run(
    State(state): State<HuntState>,
    principal: Principal,
    Path((id, run_id)): Path<(i64, i64)>,
) -> Result<Json<RunDto>> {
    let run = readable_run(&state, &principal, id, run_id).await?;
    Ok(Json(run.into()))
}

/// Cancel a hunt run
///
/// Stops a queued or running run that you started, or any with `hunt:manage`.
/// Matches found so far are kept.
#[utoipa::path(
    post,
    path = "/v1/hunts/{id}/runs/{run_id}/cancel",
    tag = "hunts",
    operation_id = "cancel_hunt_run",
    params(
        ("id" = i64, Path, description = "Hunt id."),
        ("run_id" = i64, Path, description = "Run id."),
    ),
    responses(
        (status = 200, description = "The canceled run.", body = RunDto),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`), or it has no such run, or another user started it and you lack `hunt:manage` (`Run not found`).", body = crate::http::openapi::ErrorBody),
        (status = 409, description = "The run already finished.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn cancel_run(
    State(state): State<HuntState>,
    principal: Principal,
    Path((id, run_id)): Path<(i64, i64)>,
) -> Result<Json<RunDto>> {
    readable_run(&state, &principal, id, run_id).await?;
    let run = state
        .hunts
        .cancel_run(run_id)
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
        .ok_or_else(|| Error::Conflict("the run already finished".to_owned()))?;
    record(
        &state,
        &principal,
        "hunt.run_cancel",
        id,
        json!({ "run_id": run_id }),
    )
    .await;
    Ok(Json(run.into()))
}

/// Where you find a file: the newest artifact with its content in a task you
/// can see.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = HuntFile)]
pub(super) struct FileDto {
    task_id: i32,
    artifact_id: i64,
    /// Its sample; `null` for a file that was stored but not analysed.
    sample_id: Option<i64>,
    /// Detected artifact type.
    artifact_type: String,
    size_bytes: i64,
}

impl From<VisibleFile> for FileDto {
    fn from(f: VisibleFile) -> Self {
        Self {
            task_id: f.task_id,
            artifact_id: f.artifact_id,
            sample_id: f.sample_id,
            artifact_type: f.artifact_type,
            size_bytes: f.size_bytes,
        }
    }
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct MatchQuery {
    /// Only matches of the version with this number.
    version: Option<i32>,
    /// Only matches of the rule with this name.
    rule: Option<String>,
    /// Only matches that this run found first.
    run_id: Option<i64>,
    /// Cursor: only matches with a lower id, from `next_cursor`.
    before: Option<i64>,
    /// Page size, 1 to 200. Defaults to 50.
    limit: Option<u32>,
}

/// A rule that matched a file. Kept once per version, file and rule.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = HuntMatch)]
struct MatchDto {
    /// Match id.
    id: i64,
    /// Number of the version that matched.
    version: i32,
    /// The run that found it first; `null` for the livehunt.
    run_id: Option<i64>,
    /// SHA-256 of the file.
    sha256: String,
    file: FileDto,
    /// Name of the rule.
    rule: String,
    /// Tags of the rule.
    tags: Vec<String>,
    /// Some of the matching strings: at most 20, and 3 per pattern.
    #[schema(value_type = Vec<StringMatch>)]
    strings: serde_json::Value,
    /// When it was found (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    matched_on: OffsetDateTime,
}

impl From<MatchRow> for MatchDto {
    fn from(m: MatchRow) -> Self {
        Self {
            id: m.id,
            version: m.version,
            run_id: m.run_id,
            sha256: m.sha256,
            file: m.file.into(),
            rule: m.rule,
            tags: m.tags,
            strings: m.strings,
            matched_on: m.matched_on,
        }
    }
}

/// A page of matches, newest first.
#[derive(Serialize, utoipa::ToSchema)]
struct HuntMatchPage {
    items: Vec<MatchDto>,
    /// `before` of the next page; `null` on the last page.
    next_cursor: Option<i64>,
}

/// List hunt matches
///
/// Returns what the hunt's runs and its livehunt matched, newest first,
/// limited to files in tasks you can see.
#[utoipa::path(
    get,
    path = "/v1/hunts/{id}/matches",
    tag = "hunts",
    operation_id = "list_hunt_matches",
    params(("id" = i64, Path, description = "Hunt id."), MatchQuery),
    responses(
        (status = 200, description = "A page of matches.", body = HuntMatchPage),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`).", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`limit` out of range.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn list_matches(
    State(state): State<HuntState>,
    principal: Principal,
    Path(id): Path<i64>,
    Query(q): Query<MatchQuery>,
) -> Result<Json<HuntMatchPage>> {
    let limit = page_limit(q.limit)?;
    if let Some(rule) = &q.rule {
        check_nul("rule", rule)?;
    }
    readable(&state, &principal, id).await?;
    let filter = MatchFilter {
        hunt_id: id,
        version: q.version,
        rule: q.rule.as_deref(),
        run_id: q.run_id,
        before: q.before,
        limit,
    };
    let rows = hunts::fetch_matches_page(&state.pool, &principal.viewer(), &filter)
        .await
        .map_err(db_error)?;
    let (rows, next_cursor) = split_page(rows, limit, |m| m.id);
    Ok(Json(HuntMatchPage {
        items: rows.into_iter().map(Into::into).collect(),
        next_cursor,
    }))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct SkipQuery {
    /// Files this run skipped. Without it, those the livehunt skipped.
    run_id: Option<i64>,
    /// Cursor: only skips with a lower id, from `next_cursor`.
    before: Option<i64>,
    /// Page size, 1 to 200. Defaults to 50.
    limit: Option<u32>,
}

/// A file that was not scanned.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = HuntSkip)]
struct SkipDto {
    /// Skip id.
    id: i64,
    /// Number of the version.
    version: i32,
    /// The run; `null` for the livehunt.
    run_id: Option<i64>,
    /// SHA-256 of the file.
    sha256: String,
    file: FileDto,
    /// `too_large`, `missing` (from the blob store), `timeout` or `failed`.
    reason: HuntSkipReason,
    /// What went wrong in detail.
    detail: Option<String>,
    /// When (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    skipped_on: OffsetDateTime,
}

impl From<SkipRow> for SkipDto {
    fn from(s: SkipRow) -> Self {
        Self {
            id: s.id,
            version: s.version,
            run_id: s.run_id,
            sha256: s.sha256,
            file: s.file.into(),
            reason: s.reason,
            detail: s.detail,
            skipped_on: s.skipped_on,
        }
    }
}

/// A page of skipped files, newest first.
#[derive(Serialize, utoipa::ToSchema)]
struct HuntSkipPage {
    items: Vec<SkipDto>,
    /// `before` of the next page; `null` on the last page.
    next_cursor: Option<i64>,
}

/// List skipped files
///
/// Returns the files that a run, or without `run_id` the livehunt, could not
/// scan, newest first, limited to files in tasks you can see.
#[utoipa::path(
    get,
    path = "/v1/hunts/{id}/skips",
    tag = "hunts",
    operation_id = "list_hunt_skips",
    params(("id" = i64, Path, description = "Hunt id."), SkipQuery),
    responses(
        (status = 200, description = "A page of skipped files.", body = HuntSkipPage),
        (status = 404, description = "No hunt with this id is visible to you (`Hunt not found`).", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`limit` out of range.", body = crate::http::openapi::ValidationErrorBody),
    )
)]
async fn list_skips(
    State(state): State<HuntState>,
    principal: Principal,
    Path(id): Path<i64>,
    Query(q): Query<SkipQuery>,
) -> Result<Json<HuntSkipPage>> {
    let limit = page_limit(q.limit)?;
    readable(&state, &principal, id).await?;
    let viewer = principal.viewer();
    let rows = hunts::fetch_skips_page(&state.pool, &viewer, id, q.run_id, q.before, limit)
        .await
        .map_err(db_error)?;
    let (rows, next_cursor) = split_page(rows, limit, |s| s.id);
    Ok(Json(HuntSkipPage {
        items: rows.into_iter().map(Into::into).collect(),
        next_cursor,
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::http::header::CONTENT_TYPE;
    use http_body_util::BodyExt;
    use malbox_config::HuntsConfig;
    use malbox_database::repositories::users::{self, NewUser};
    use malbox_hunt::{HuntCore, WorkerCommand};
    use malbox_utils::BlobStore;
    use serde_json::Value;
    use tempfile::TempDir;
    use tower::ServiceExt;

    use super::*;
    use crate::http::auth::principal::testing::session;
    use crate::http::auth::testdb::TestDb;

    /// A worker that finds one valid rule, `r`, in every source.
    const VALID: &str = r#"read -r _; echo '{"Loaded":{"sets":[{"id":0,"check":{"rules":[{"name":"r","tags":[]}],"errors":[],"warnings":[]}}]}}'"#;
    /// A worker that finds two errors in every source.
    const BROKEN: &str = r#"read -r _; echo '{"Loaded":{"sets":[{"id":0,"check":{"rules":[],"errors":[{"code":"E001","title":"t","report":"first"},{"code":"E002","title":"t","report":"second"}],"warnings":[]}}]}}'"#;
    /// A worker that finds only private rules in every source.
    const PRIVATE: &str = r#"read -r _; echo '{"Loaded":{"sets":[{"id":0,"check":{"rules":[],"errors":[],"warnings":[]}}]}}'"#;

    /// The hunt and alert routes without the loops that execute hunts.
    struct Api {
        state: HuntState,
        app: Router,
        _blobs: TempDir,
    }

    impl Api {
        /// `worker` is a shell script that stands in for the scan worker.
        fn new(pool: &PgPool, worker: &str) -> Self {
            let blobs = tempfile::tempdir().unwrap();
            let state = HuntState {
                pool: pool.clone(),
                hunts: HuntHandle::new(HuntCore {
                    db: pool.clone(),
                    blobs: Arc::new(BlobStore::local(blobs.path()).unwrap()),
                    settings: Arc::new(HuntsConfig {
                        max_live_hunts_per_user: 1,
                        ..HuntsConfig::default()
                    }),
                    worker: WorkerCommand {
                        program: "/bin/sh".into(),
                        args: vec!["-c".into(), worker.into()],
                    },
                }),
            };
            let app = routes::<HuntState>()
                .merge(crate::http::alerts::routes())
                .into_router()
                .with_state(state.clone());
            Self {
                state,
                app,
                _blobs: blobs,
            }
        }

        /// Sends a request as `principal`, past authentication.
        async fn call(
            &self,
            principal: &Principal,
            method: Method,
            path: &str,
            body: Value,
        ) -> (StatusCode, Value) {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header(CONTENT_TYPE, "application/json")
                .extension(principal.clone())
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = self.app.clone().oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            )
        }

        async fn create(&self, owner: &Principal, scope: &str, live: HuntLive) -> String {
            let live = live == HuntLive::On;
            let body = json!({"name": "h", "scope": scope, "source": "rule r", "live": live});
            let (status, hunt) = self.call(owner, Method::POST, "/v1/hunts", body).await;
            assert_eq!(status, StatusCode::CREATED, "{hunt}");
            format!("/v1/hunts/{}", hunt["id"])
        }
    }

    async fn user(pool: &PgPool, username: &str, role: &str) -> Principal {
        let mut conn = pool.acquire().await.unwrap();
        let user = users::insert_user(
            &mut conn,
            &NewUser {
                username,
                display_name: None,
                password_hash: "not-a-real-hash",
                password_change_required: false,
                roles: &[role.to_owned()],
            },
        )
        .await
        .unwrap();
        session(user.id, &[role])
    }

    #[tokio::test]
    async fn access_follows_owner_scope_and_permissions() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let api = Api::new(&db.pool, VALID);
        let alice = user(&db.pool, "alice", "analyst").await;
        let bob = user(&db.pool, "bob", "analyst").await;
        let operator = user(&db.pool, "olga", "operator").await;
        let submitter = user(&db.pool, "sam", "submitter").await;

        let body = json!({"name": "h", "scope": "shared", "source": "rule r"});
        let (status, _) = api.call(&submitter, Method::POST, "/v1/hunts", body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let personal = api.create(&alice, "personal", HuntLive::Off).await;
        let shared = api.create(&alice, "shared", HuntLive::Off).await;
        let rename = || json!({"name": "renamed"});
        for (who, path, read, write) in [
            (&alice, &personal, StatusCode::OK, StatusCode::OK),
            (
                &bob,
                &personal,
                StatusCode::NOT_FOUND,
                StatusCode::NOT_FOUND,
            ),
            (&bob, &shared, StatusCode::OK, StatusCode::FORBIDDEN),
            (&operator, &personal, StatusCode::OK, StatusCode::OK),
        ] {
            let (status, _) = api.call(who, Method::GET, path, Value::Null).await;
            assert_eq!(status, read, "GET {path}");
            let (status, _) = api.call(who, Method::PATCH, path, rename()).await;
            assert_eq!(status, write, "PATCH {path}");
        }
        let count = async |who: &Principal| {
            let (_, page) = api.call(who, Method::GET, "/v1/hunts", Value::Null).await;
            page["items"].as_array().unwrap().len()
        };
        assert_eq!(count(&bob).await, 1);
        assert_eq!(count(&operator).await, 2);

        // Bob runs alice's shared hunt; the run is his.
        let runs = format!("{shared}/runs");
        let (status, run) = api.call(&bob, Method::POST, &runs, json!({})).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{run}");
        assert_eq!(
            (&run["status"], &run["started_by"]),
            (&json!("queued"), &json!("bob"))
        );
        assert!(run.get("all_tasks").is_none() && run.get("cursor_sha256").is_none());
        let run = format!("{runs}/{}", run["id"]);
        let not_found = (StatusCode::NOT_FOUND, json!({"error": "Run not found"}));
        assert_eq!(
            api.call(&alice, Method::GET, &run, Value::Null).await,
            not_found
        );
        let cancel = format!("{run}/cancel");
        assert_eq!(
            api.call(&alice, Method::POST, &cancel, Value::Null).await,
            not_found
        );
        let (_, listed) = api.call(&alice, Method::GET, &runs, Value::Null).await;
        assert_eq!(listed["items"], json!([]));
        let (status, _) = api.call(&operator, Method::GET, &run, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        let elsewhere = run.replace(&shared, &personal);
        assert_eq!(
            api.call(&operator, Method::GET, &elsewhere, Value::Null)
                .await,
            not_found,
            "a run belongs to its hunt"
        );

        let (status, canceled) = api.call(&bob, Method::POST, &cancel, Value::Null).await;
        assert_eq!(
            (status, &canceled["status"]),
            (StatusCode::OK, &json!("canceled"))
        );
        let (status, _) = api.call(&bob, Method::POST, &cancel, Value::Null).await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (status, _) = api.call(&bob, Method::DELETE, &shared, Value::Null).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = api.call(&alice, Method::DELETE, &shared, Value::Null).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let actions: Vec<String> =
            sqlx::query_scalar("select distinct action from audit_events order by action")
                .fetch_all(&db.pool)
                .await
                .unwrap();
        assert_eq!(
            actions,
            [
                "hunt.create",
                "hunt.delete",
                "hunt.run",
                "hunt.run_cancel",
                "hunt.update"
            ]
        );
        db.drop().await;
    }

    #[tokio::test]
    async fn limits_and_identical_rules_conflict() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let api = Api::new(&db.pool, VALID);
        let alice = user(&db.pool, "alice", "analyst").await;
        let operator = user(&db.pool, "olga", "operator").await;
        let conflict = |reason: &str| {
            (
                StatusCode::CONFLICT,
                json!({"error": format!("Conflict: {reason}")}),
            )
        };

        let live = api.create(&alice, "personal", HuntLive::On).await;
        let idle = api.create(&alice, "personal", HuntLive::Off).await;
        let turn = |state: &str| json!({ "live": state });
        for who in [&alice, &operator] {
            assert_eq!(
                api.call(who, Method::PATCH, &idle, turn("muted")).await,
                conflict("the owner already has 1 livehunts"),
                "the limit is the owner's"
            );
        }
        let (status, _) = api.call(&alice, Method::PATCH, &live, turn("muted")).await;
        assert_eq!(status, StatusCode::OK, "a livehunt may be muted");
        let (_, off) = api.call(&alice, Method::PATCH, &live, turn("off")).await;
        assert_eq!(off["live"], "off");
        let (status, _) = api.call(&alice, Method::PATCH, &idle, turn("on")).await;
        assert_eq!(status, StatusCode::OK);

        let versions = format!("{live}/versions");
        let same = json!({"source": "rule r"});
        assert_eq!(
            api.call(&alice, Method::POST, &versions, same).await,
            conflict("the rules are identical to version 1")
        );
        let (status, version) = api
            .call(
                &alice,
                Method::POST,
                &versions,
                json!({"source": "rule r2"}),
            )
            .await;
        assert_eq!(
            (status, &version["number"]),
            (StatusCode::CREATED, &json!(2))
        );
        let (_, hunt) = api.call(&alice, Method::GET, &live, Value::Null).await;
        assert_eq!(
            (&hunt["version"], &hunt["source"]),
            (&json!(2), &json!("rule r2"))
        );
        assert_eq!(
            (&hunt["rules"], &hunt["matched_files"]),
            (&json!(["r"]), &json!(0))
        );

        let runs = format!("{live}/runs");
        for _ in 0..2 {
            let (status, _) = api.call(&alice, Method::POST, &runs, json!({})).await;
            assert_eq!(status, StatusCode::ACCEPTED);
        }
        assert_eq!(
            api.call(&alice, Method::POST, &runs, json!({})).await,
            conflict("you already have 2 unfinished hunt runs")
        );
        let page = format!("{runs}?limit=1");
        let (_, first) = api.call(&alice, Method::GET, &page, Value::Null).await;
        let next = format!("{page}&before={}", first["next_cursor"]);
        let (_, second) = api.call(&alice, Method::GET, &next, Value::Null).await;
        assert_ne!(first["items"][0]["id"], second["items"][0]["id"]);
        assert_eq!(second["next_cursor"], Value::Null);
        db.drop().await;
    }

    #[tokio::test]
    async fn invalid_input_is_reported_by_field() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let alice = user(&db.pool, "alice", "analyst").await;
        let api = Api::new(&db.pool, VALID);
        let hunt =
            |name: &str, source: &str| json!({"name": name, "scope": "personal", "source": source});
        let long_name = "x".repeat(MAX_NAME_CHARS + 1);
        let long_source = "x".repeat(MAX_SOURCE_BYTES + 1);
        for (body, field) in [
            (hunt(" ", "rule r"), "name"),
            (hunt(&long_name, "rule r"), "name"),
            (hunt("a\0b", "rule r"), "name"),
            (hunt("h", "\n "), "source"),
            (hunt("h", "rule \0"), "source"),
            (hunt("h", &long_source), "source"),
        ] {
            let (status, reply) = api.call(&alice, Method::POST, "/v1/hunts", body).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {reply}");
            assert!(reply["errors"][field].is_array(), "{field}: {reply}");
        }
        for (filter, field) in [
            (json!({"types": vec!["a"; MAX_TYPE_PATTERNS + 1]}), "types"),
            (json!({"types": [""]}), "types"),
            (json!({"types": ["a\0"]}), "types"),
            (json!({"max_size": 0}), "max_size"),
            (
                json!({"stored_after": "2026-01-01T00:00:00Z", "stored_before": "2026-01-01T00:00:00Z"}),
                "stored_after",
            ),
        ] {
            let path = "/v1/hunts/estimate";
            let (status, reply) = api.call(&alice, Method::POST, path, filter).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {reply}");
            assert!(reply["errors"][field].is_array(), "{field}: {reply}");
        }
        let path = "/v1/hunts/estimate";
        assert_eq!(
            api.call(&alice, Method::POST, path, json!({})).await,
            (StatusCode::OK, json!({"files": 0, "bytes": 0}))
        );
        for ids in [vec![], vec![1; 501]] {
            let body = json!({"ids": ids, "state": "dismissed"});
            let (status, _) = api
                .call(&alice, Method::POST, "/v1/alerts/state", body)
                .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        }

        for (worker, expected) in [
            (BROKEN, json!(["first", "second"])),
            (
                PRIVATE,
                json!(["must contain at least one rule that is not private"]),
            ),
            (
                "exit 9",
                json!(["cannot be compiled: the scan process ended unexpectedly (exit status: 9)"]),
            ),
        ] {
            let api = Api::new(&db.pool, worker);
            let (status, reply) = api
                .call(&alice, Method::POST, "/v1/hunts", hunt("h", "rule r"))
                .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(reply["errors"]["source"], expected);
        }
        let broken = Api::new(&db.pool, BROKEN);
        let source = json!({"source": "rule r"});
        let (status, check) = broken
            .call(&alice, Method::POST, "/v1/hunts/validate", source)
            .await;
        assert_eq!(status, StatusCode::OK, "errors are a successful validation");
        assert_eq!(check["errors"][1]["code"], "E002");
        let stored: i64 = sqlx::query_scalar("select count(*) from hunts")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(stored, 0, "nothing invalid was stored");
        db.drop().await;
    }

    #[tokio::test]
    async fn the_inbox_lists_and_changes_only_your_alerts() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let api = Api::new(&db.pool, VALID);
        let alice = user(&db.pool, "alice", "analyst").await;
        let bob = user(&db.pool, "bob", "analyst").await;
        api.create(&alice, "shared", HuntLive::On).await;
        let pool = &api.state.pool;
        let live = hunts::fetch_live_hunts(pool).await.unwrap().remove(0);
        for sha256 in ["aa", "bb"] {
            seed_file(pool, sha256).await;
            let queued = hunts::fetch_live_batch(pool, 1).await.unwrap().remove(0);
            let result = hunts::LiveResult {
                hunt_id: live.hunt_id,
                version_id: live.version_id,
                matches: vec![hunts::NewMatch {
                    sha256: sha256.into(),
                    rule: "r".into(),
                    tags: vec![],
                    strings: json!([]),
                }],
                skip: None,
            };
            let raised = hunts::settle_live(pool, &queued, &[result], 10).await;
            assert_eq!(raised.unwrap().len(), 1);
        }

        let list = "/v1/alerts";
        let (status, inbox) = api.call(&alice, Method::GET, list, Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{inbox}");
        assert_eq!(inbox["new_count"], 2);
        assert_eq!(inbox["items"][0]["sha256"], "bb", "newest first");
        assert_eq!(inbox["items"][0]["file"]["artifact_type"], "data");
        let ids = json!([inbox["items"][0]["id"], i64::MAX]);
        let dismiss = json!({"ids": ids, "state": "dismissed"});
        for (who, updated) in [(&bob, 0), (&alice, 1)] {
            assert_eq!(
                api.call(who, Method::POST, "/v1/alerts/state", dismiss.clone())
                    .await,
                (StatusCode::OK, json!({"updated": updated}))
            );
        }
        let new = "/v1/alerts?state=new";
        let (_, inbox) = api.call(&alice, Method::GET, new, Value::Null).await;
        assert_eq!(inbox["new_count"], 1);
        assert_eq!(inbox["items"].as_array().unwrap().len(), 1);
        assert_eq!(inbox["items"][0]["sha256"], "aa");
        let (_, theirs) = api.call(&bob, Method::GET, list, Value::Null).await;
        assert_eq!(theirs["items"], json!([]), "a shared hunt alerts its owner");
        db.drop().await;
    }

    /// Stores a file in a new instance-visible task without an owner.
    async fn seed_file(pool: &PgPool, sha256: &str) {
        sqlx::query(
            "with t as (insert into tasks (target, max_depth, max_artifacts, max_detonations, \
                 max_total_bytes, created_on, deadline, visibility) \
                 values ('t', 1, 1, 1, 1, now(), now(), 'instance') returning id) \
             insert into task_artifacts (task_id, sha256, size_bytes, storage_path, \"analyze\", \
                 depth, artifact_type, mime, state, priority) \
             select id, $1, 1, 'x', false, 0, 'data', 'm', 'stored', 1 from t",
        )
        .bind(sha256)
        .execute(pool)
        .await
        .unwrap();
    }
}
