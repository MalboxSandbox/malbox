//! `hunts` and the tables about them: rule versions, runs over stored files,
//! the livehunt queue, matches, skipped files and alerts.
//!
//! Which files a scan may read, and which files a reader is told about, both
//! follow [`Viewer::push_task_predicate`](crate::Viewer::push_task_predicate):
//! `push_candidates` selects the former and `push_visible_file` filters the
//! latter.

use serde::{Deserialize, Serialize};
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool, Postgres, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Viewer;
use crate::error::{DatabaseError, HuntError, Result};
use crate::repositories::tasks::TaskVisibility;
use crate::repositories::users::ROLES_OF_U;

/// Rows per multi-row insert, which keeps statements far below the limit of
/// 65535 bind parameters.
const INSERT_CHUNK: usize = 1000;

fn fetch_failed(target: impl Into<String>) -> impl FnOnce(sqlx::Error) -> DatabaseError {
    let target = target.into();
    move |source| HuntError::FetchFailed { target, source }.into()
}

fn insert_failed(target: impl Into<String>) -> impl FnOnce(sqlx::Error) -> DatabaseError {
    let target = target.into();
    move |source| HuntError::InsertFailed { target, source }.into()
}

fn update_failed(target: impl Into<String>) -> impl FnOnce(sqlx::Error) -> DatabaseError {
    let target = target.into();
    move |source| HuntError::UpdateFailed { target, source }.into()
}

fn delete_failed(target: impl Into<String>) -> impl FnOnce(sqlx::Error) -> DatabaseError {
    let target = target.into();
    move |source| HuntError::DeleteFailed { target, source }.into()
}

// Mirrors the `hunt_scope` Postgres enum.
/// Who can see a hunt.
#[derive(
    sqlx::Type, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema,
)]
#[sqlx(type_name = "hunt_scope", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "mirrors the hunt_scope Postgres enum"
)]
pub enum HuntScope {
    /// Visible to its owner and to users with `hunt:manage`.
    Personal,
    /// Visible to every user.
    Shared,
}

// Mirrors the `hunt_live` Postgres enum.
/// Whether a hunt scans newly stored files.
#[derive(
    sqlx::Type, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema,
)]
#[sqlx(type_name = "hunt_live", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "mirrors the hunt_live Postgres enum"
)]
pub enum HuntLive {
    /// New files are not scanned.
    Off,
    /// New files are scanned, and matches raise alerts.
    On,
    /// New files are scanned and matches stored, without alerts.
    Muted,
}

// Mirrors the `hunt_run_status` Postgres enum.
/// Progress of a hunt run.
#[derive(
    sqlx::Type, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema,
)]
#[sqlx(type_name = "hunt_run_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "mirrors the hunt_run_status Postgres enum"
)]
pub enum HuntRunStatus {
    /// Waiting for a free executor.
    Queued,
    /// Scanning files.
    Running,
    /// Every file was settled, or the match limit was reached.
    Completed,
    /// Stopped by an error.
    Failed,
    /// Stopped by a user.
    Canceled,
}

// Mirrors the `hunt_skip_reason` Postgres enum.
/// Why a hunt did not scan a file.
#[derive(
    sqlx::Type, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema,
)]
#[sqlx(type_name = "hunt_skip_reason", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "mirrors the hunt_skip_reason Postgres enum"
)]
pub enum HuntSkipReason {
    /// The file is larger than the configured limit.
    TooLarge,
    /// The file is no longer in the blob store.
    Missing,
    /// The scan ran into its time limit.
    Timeout,
    /// The scan failed.
    Failed,
}

// Mirrors the `alert_state` Postgres enum.
/// What a user did with an alert.
#[derive(
    sqlx::Type, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema,
)]
#[sqlx(type_name = "alert_state", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "mirrors the alert_state Postgres enum"
)]
pub enum AlertState {
    /// Not handled yet.
    New,
    /// Seen and kept.
    Acknowledged,
    /// Judged irrelevant.
    Dismissed,
}

/// Why the daemon changed a hunt's `live` setting, as stored in
/// `hunts.live_reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LiveStop {
    /// Several scans in a row timed out or failed.
    ScanFailures,
    /// The stored rules no longer compile.
    InvalidRules,
}

impl LiveStop {
    /// The value stored in `hunts.live_reason`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScanFailures => "scan_failures",
            Self::InvalidRules => "invalid_rules",
        }
    }
}

/// Which stored files a run scans. Without fields, every file you can see.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RunFilter {
    /// Only files whose artifact type matches one of these patterns, where
    /// `*` stands for any characters: `executable/*`. At most 20 patterns of
    /// 1 to 128 characters.
    pub types: Vec<String>,
    /// Only files of at most this many bytes.
    #[schema(minimum = 1)]
    pub max_size: Option<i64>,
    /// Only files stored at or after this time (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    pub stored_after: Option<OffsetDateTime>,
    /// Only files stored before this time (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    pub stored_before: Option<OffsetDateTime>,
}

/// Column values for inserting a hunt.
#[derive(Debug, Clone, Copy)]
pub struct NewHunt<'a> {
    /// Display name.
    pub name: &'a str,
    /// Free-form description.
    pub description: Option<&'a str>,
    /// User who owns the hunt.
    pub owner_id: Uuid,
    /// Who can see the hunt.
    pub scope: HuntScope,
    /// Whether it scans newly stored files.
    pub live: HuntLive,
}

/// A hunt with its owner's name and its current rules.
#[derive(FromRow, Debug, Clone)]
pub struct Hunt {
    /// Database primary key.
    pub id: i64,
    /// Display name.
    pub name: String,
    /// Free-form description.
    pub description: Option<String>,
    /// User who owns the hunt.
    pub owner_id: Uuid,
    /// Username of the owner.
    pub owner: String,
    /// Who can see the hunt.
    pub scope: HuntScope,
    /// Whether it scans newly stored files.
    pub live: HuntLive,
    /// Why the daemon muted or stopped the livehunt.
    pub live_reason: Option<String>,
    /// Number of the current version.
    pub version: i32,
    /// Names of the current version's non-private rules.
    pub rules: Vec<String>,
    /// When the hunt was created.
    pub created_on: OffsetDateTime,
    /// When the hunt was last changed.
    pub updated_at: Option<OffsetDateTime>,
}

/// One immutable version of a hunt's rules.
#[derive(FromRow, Debug, Clone)]
pub struct HuntVersion {
    /// Database primary key.
    pub id: i64,
    /// The hunt.
    pub hunt_id: i64,
    /// 1 for the first version, then counting up.
    pub number: i32,
    /// YARA source.
    pub source: String,
    /// Names of the non-private rules.
    pub rules: Vec<String>,
    /// Username of the version's author.
    pub author: String,
    /// When the version was saved.
    pub created_on: OffsetDateTime,
}

/// Partial update of a hunt; `None` fields keep their stored value.
#[derive(Debug, Clone, Copy, Default)]
pub struct HuntUpdate<'a> {
    /// New display name.
    pub name: Option<&'a str>,
    /// New description.
    pub description: Option<&'a str>,
    /// New visibility.
    pub scope: Option<HuntScope>,
    /// New livehunt setting; clears `live_reason`.
    pub live: Option<HuntLive>,
}

/// Insert a hunt and return its id. Insert its first version in the same
/// transaction: a hunt without one is not returned by the fetch functions.
///
/// # Errors
///
/// Returns [`HuntError::InsertFailed`] when the insert fails.
pub async fn insert_hunt(conn: &mut PgConnection, hunt: &NewHunt<'_>) -> Result<i64> {
    sqlx::query_scalar(
        "insert into hunts (name, description, owner_id, scope, live) \
         values ($1, $2, $3, $4, $5) returning id",
    )
    .bind(hunt.name)
    .bind(hunt.description)
    .bind(hunt.owner_id)
    .bind(hunt.scope)
    .bind(hunt.live)
    .fetch_one(conn)
    .await
    .map_err(insert_failed(format!("hunt '{}'", hunt.name)))
}

/// Save new rules as the next version of a hunt, `None` when the hunt does
/// not exist. Run inside a transaction: the hunt row stays locked until it
/// ends, so version numbers never collide.
///
/// # Errors
///
/// Returns [`HuntError::InsertFailed`] when a query fails.
pub async fn insert_version(
    conn: &mut PgConnection,
    hunt_id: i64,
    source: &str,
    rules: &[String],
    created_by: Uuid,
) -> Result<Option<HuntVersion>> {
    let target = || format!("version of hunt {hunt_id}");
    let hunt: Option<i64> = sqlx::query_scalar("select id from hunts where id = $1 for update")
        .bind(hunt_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(insert_failed(target()))?;
    if hunt.is_none() {
        return Ok(None);
    }
    sqlx::query_as(
        "with v as (insert into hunt_versions (hunt_id, number, source, rules, created_by) \
             values ($1, (select coalesce(max(number), 0) + 1 from hunt_versions \
                          where hunt_id = $1), $2, $3, $4) returning *) \
         select v.id, v.hunt_id, v.number, v.source, v.rules, u.username as author, \
         v.created_on from v join users u on u.id = v.created_by",
    )
    .bind(hunt_id)
    .bind(source)
    .bind(rules)
    .bind(created_by)
    .fetch_one(conn)
    .await
    .map(Some)
    .map_err(insert_failed(target()))
}

/// Hunts `h` with their owner `u` and current version `v`.
const SELECT_HUNT: &str = "select h.id, h.name, h.description, h.owner_id, u.username as owner, \
     h.scope, h.live, h.live_reason, v.number as version, v.rules, h.created_on, h.updated_at \
     from hunts h join users u on u.id = h.owner_id \
     join lateral (select number, rules from hunt_versions where hunt_id = h.id \
                   order by number desc limit 1) v on true";

/// Fetch a hunt by id, `None` when it does not exist.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_hunt(pool: &PgPool, id: i64) -> Result<Option<Hunt>> {
    sqlx::query_as(AssertSqlSafe(format!("{SELECT_HUNT} where h.id = $1")))
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(fetch_failed(format!("hunt {id}")))
}

/// Up to `limit + 1` hunts, newest first, with ids below `before`: all of
/// them, or with a `reader` the shared ones and the reader's own.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_hunts_page(
    pool: &PgPool,
    reader: Option<Uuid>,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<Hunt>> {
    sqlx::query_as(AssertSqlSafe(format!(
        "{SELECT_HUNT} where ($1::uuid is null or h.scope = 'shared' or h.owner_id = $1) \
         and ($2::bigint is null or h.id < $2) order by h.id desc limit $3"
    )))
    .bind(reader)
    .bind(before)
    .bind(limit + 1)
    .fetch_all(pool)
    .await
    .map_err(fetch_failed("hunts page"))
}

const SELECT_VERSION: &str = "select v.id, v.hunt_id, v.number, v.source, v.rules, \
     u.username as author, v.created_on \
     from hunt_versions v join users u on u.id = v.created_by";

/// The current (highest) version of a hunt, `None` when there is no such hunt.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_current_version(pool: &PgPool, hunt_id: i64) -> Result<Option<HuntVersion>> {
    sqlx::query_as(AssertSqlSafe(format!(
        "{SELECT_VERSION} where v.hunt_id = $1 order by v.number desc limit 1"
    )))
    .bind(hunt_id)
    .fetch_optional(pool)
    .await
    .map_err(fetch_failed(format!("current version of hunt {hunt_id}")))
}

/// Fetch a version by id, `None` when it does not exist.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_version(pool: &PgPool, id: i64) -> Result<Option<HuntVersion>> {
    sqlx::query_as(AssertSqlSafe(format!("{SELECT_VERSION} where v.id = $1")))
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(fetch_failed(format!("hunt version {id}")))
}

/// Every version of a hunt, newest first.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_versions(pool: &PgPool, hunt_id: i64) -> Result<Vec<HuntVersion>> {
    sqlx::query_as(AssertSqlSafe(format!(
        "{SELECT_VERSION} where v.hunt_id = $1 order by v.number desc"
    )))
    .bind(hunt_id)
    .fetch_all(pool)
    .await
    .map_err(fetch_failed(format!("versions of hunt {hunt_id}")))
}

/// Apply `update` to a hunt; `false` when it does not exist.
///
/// # Errors
///
/// Returns [`HuntError::UpdateFailed`] when the update fails.
pub async fn update_hunt(pool: &PgPool, id: i64, update: &HuntUpdate<'_>) -> Result<bool> {
    sqlx::query(
        "update hunts set name = coalesce($2, name), description = coalesce($3, description), \
         scope = coalesce($4, scope), live = coalesce($5, live), \
         live_reason = case when $5 is null then live_reason end where id = $1",
    )
    .bind(id)
    .bind(update.name)
    .bind(update.description)
    .bind(update.scope)
    .bind(update.live)
    .execute(pool)
    .await
    .map(|r| r.rows_affected() > 0)
    .map_err(update_failed(format!("hunt {id}")))
}

/// Delete a hunt with its versions, runs, matches, skips and alerts; `false`
/// when it does not exist.
///
/// # Errors
///
/// Returns [`HuntError::DeleteFailed`] when the delete fails.
pub async fn delete_hunt(pool: &PgPool, id: i64) -> Result<bool> {
    sqlx::query("delete from hunts where id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map(|r| r.rows_affected() > 0)
        .map_err(delete_failed(format!("hunt {id}")))
}

/// How many hunts of `owner` scan new files, not counting the hunt `except`.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn count_live_hunts(pool: &PgPool, owner: Uuid, except: Option<i64>) -> Result<i64> {
    sqlx::query_scalar(
        "select count(*) from hunts \
         where owner_id = $1 and live <> 'off' and id is distinct from $2",
    )
    .bind(owner)
    .bind(except)
    .fetch_one(pool)
    .await
    .map_err(fetch_failed(format!("livehunts of user {owner}")))
}

/// How many files visible to `viewer` a version matched.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn count_matched_files(pool: &PgPool, viewer: &Viewer, version_id: i64) -> Result<i64> {
    let mut qb = QueryBuilder::new(
        "select count(*) from (select distinct sha256 from hunt_matches where version_id = ",
    );
    qb.push_bind(version_id);
    qb.push(") m");
    push_visible_file(&mut qb, viewer, "m");
    qb.build_query_scalar()
        .fetch_one(pool)
        .await
        .map_err(fetch_failed(format!(
            "files matched by version {version_id}"
        )))
}

/// The `LIKE` pattern of an artifact type pattern, in which only `*` is
/// special.
fn type_like(pattern: &str) -> String {
    let mut like = String::with_capacity(pattern.len());
    for c in pattern.chars() {
        match c {
            '\\' | '%' | '_' => like.extend(['\\', c]),
            '*' => like.push('%'),
            c => like.push(c),
        }
    }
    like
}

/// Pushes the grouped query of the files a scan with `viewer`'s eyes may
/// read, `(sha256, size_bytes)` once per content, without an order.
fn push_candidates(
    qb: &mut QueryBuilder<Postgres>,
    viewer: &Viewer,
    filter: &RunFilter,
    upto_artifact_id: i64,
    after_sha256: Option<&str>,
) {
    qb.push(
        "select ta.sha256, max(ta.size_bytes) as size_bytes \
         from task_artifacts ta join tasks t on t.id = ta.task_id \
         where ta.storage_path is not null and ta.id <= ",
    );
    qb.push_bind(upto_artifact_id);
    qb.push(" and ");
    viewer.push_task_predicate(qb, "t");
    if !filter.types.is_empty() {
        let patterns: Vec<String> = filter.types.iter().map(|p| type_like(p)).collect();
        qb.push(" and ta.artifact_type like any(");
        qb.push_bind(patterns);
        qb.push(")");
    }
    if let Some(max_size) = filter.max_size {
        qb.push(" and ta.size_bytes <= ");
        qb.push_bind(max_size);
    }
    if let Some(after) = filter.stored_after {
        qb.push(" and ta.created_on >= ");
        qb.push_bind(after);
    }
    if let Some(before) = filter.stored_before {
        qb.push(" and ta.created_on < ");
        qb.push_bind(before);
    }
    if let Some(cursor) = after_sha256 {
        qb.push(" and ta.sha256 > ");
        qb.push_bind(cursor.to_owned());
    }
    qb.push(" group by ta.sha256");
}

/// Pushes a join that keeps only rows of `row` whose `sha256` is a stored file
/// in some task `viewer` sees, and adds that file's newest artifact as `f`.
///
/// `row` is spliced into the SQL text: pass a compile-time alias from the
/// call site, never user input.
fn push_visible_file(qb: &mut QueryBuilder<Postgres>, viewer: &Viewer, row: &str) {
    qb.push(format_args!(
        " join lateral (select ta.task_id, ta.id as artifact_id, ta.sample_id, \
         ta.artifact_type, ta.size_bytes \
         from task_artifacts ta join tasks t on t.id = ta.task_id \
         where ta.sha256 = {row}.sha256 and ta.storage_path is not null and "
    ));
    viewer.push_task_predicate(qb, "t");
    qb.push(" order by ta.id desc limit 1) f on true");
}

/// Files and bytes a set of candidates holds.
#[derive(FromRow, Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileTotals {
    /// Distinct files.
    pub files: i64,
    /// Their total size.
    pub bytes: i64,
}

async fn count_candidates(
    pool: &PgPool,
    viewer: &Viewer,
    filter: &RunFilter,
    upto_artifact_id: i64,
) -> std::result::Result<FileTotals, sqlx::Error> {
    let mut qb = QueryBuilder::new(
        "select count(*) as files, coalesce(sum(c.size_bytes), 0)::bigint as bytes from (",
    );
    push_candidates(&mut qb, viewer, filter, upto_artifact_id, None);
    qb.push(") c");
    qb.build_query_as().fetch_one(pool).await
}

/// How much a run with this filter, started now by `viewer`, would scan.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn estimate(pool: &PgPool, viewer: &Viewer, filter: &RunFilter) -> Result<FileTotals> {
    count_candidates(pool, viewer, filter, i64::MAX)
        .await
        .map_err(fetch_failed("hunt run estimate"))
}

/// Column values for queuing a run.
#[derive(Debug, Clone, Copy)]
pub struct NewRun<'a> {
    /// The hunt.
    pub hunt_id: i64,
    /// The version to scan with.
    pub version_id: i64,
    /// User starting the run, with whose eyes it reads files.
    pub started_by: Uuid,
    /// Whether that user sees every task.
    pub all_tasks: bool,
    /// Which files to scan.
    pub filter: &'a RunFilter,
}

/// One scan of a hunt version over the stored files.
#[derive(FromRow, Debug, Clone)]
pub struct HuntRun {
    /// Database primary key.
    pub id: i64,
    /// The hunt.
    pub hunt_id: i64,
    /// The version scanned with.
    pub version_id: i64,
    /// Number of that version.
    pub version: i32,
    /// User who started the run.
    pub started_by: Uuid,
    /// Username of that user.
    pub starter: String,
    /// Whether that user saw every task when starting it.
    pub all_tasks: bool,
    /// Which files it scans.
    #[sqlx(json)]
    pub filter: RunFilter,
    /// Newest artifact when the run was created; later ones are not scanned.
    pub upto_artifact_id: i64,
    /// Progress.
    pub status: HuntRunStatus,
    /// Hash of the last settled file.
    pub cursor_sha256: Option<String>,
    /// Files to scan, once counted.
    pub files_total: Option<i64>,
    /// Bytes to scan, once counted.
    pub bytes_total: Option<i64>,
    /// Files scanned so far.
    pub files_scanned: i64,
    /// Bytes scanned so far.
    pub bytes_scanned: i64,
    /// Files skipped so far.
    pub files_skipped: i64,
    /// Matches so far, one per file and rule.
    pub matches: i64,
    /// Whether the run stopped at the match limit.
    pub truncated: bool,
    /// Why the run failed.
    pub error: Option<String>,
    /// When the run was queued.
    pub created_on: OffsetDateTime,
    /// When it was first picked up.
    pub started_on: Option<OffsetDateTime>,
    /// When it ended.
    pub completed_on: Option<OffsetDateTime>,
}

impl HuntRun {
    /// With whose eyes the run reads files.
    pub fn viewer(&self) -> Viewer {
        if self.all_tasks {
            Viewer::All
        } else {
            Viewer::User(self.started_by)
        }
    }
}

/// A query of [`HuntRun`] rows from the relation `runs`, which is
/// `hunt_runs` or a CTE of `prefix` returning its columns.
fn run_query(prefix: &str, runs: &str, tail: &str) -> AssertSqlSafe<String> {
    AssertSqlSafe(format!(
        "{prefix} select r.*, v.number as version, u.username as starter \
         from {runs} r join hunt_versions v on v.id = r.version_id \
         join users u on u.id = r.started_by {tail}"
    ))
}

/// Queue a run over the files stored so far, `None` when the user already
/// has `max_active` unfinished runs.
///
/// # Errors
///
/// Returns [`HuntError::InsertFailed`] when a query fails.
pub async fn insert_run(
    pool: &PgPool,
    run: &NewRun<'_>,
    max_active: i64,
) -> Result<Option<HuntRun>> {
    let target = || format!("run of hunt {}", run.hunt_id);
    let mut tx = pool.begin().await.map_err(insert_failed(target()))?;
    // Serializes one user's starts, so concurrent ones cannot pass the limit.
    sqlx::query("select id from users where id = $1 for no key update")
        .bind(run.started_by)
        .execute(&mut *tx)
        .await
        .map_err(insert_failed(target()))?;
    let inserted = sqlx::query_as(run_query(
        "with r as (insert into hunt_runs \
             (hunt_id, version_id, started_by, all_tasks, filter, upto_artifact_id) \
             select $1, $2, $3, $4, $5, (select coalesce(max(id), 0) from task_artifacts) \
             where (select count(*) from hunt_runs where started_by = $3 \
                    and status in ('queued', 'running')) < $6 returning *)",
        "r",
        "",
    ))
    .bind(run.hunt_id)
    .bind(run.version_id)
    .bind(run.started_by)
    .bind(run.all_tasks)
    .bind(sqlx::types::Json(run.filter))
    .bind(max_active)
    .fetch_optional(&mut *tx)
    .await
    .map_err(insert_failed(target()))?;
    tx.commit().await.map_err(insert_failed(target()))?;
    Ok(inserted)
}

/// Fetch a run by id, `None` when it does not exist.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_run(pool: &PgPool, id: i64) -> Result<Option<HuntRun>> {
    sqlx::query_as(run_query("", "hunt_runs", "where r.id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(fetch_failed(format!("hunt run {id}")))
}

/// Up to `limit + 1` runs of a hunt, newest first, with ids below `before`:
/// all of them, or only those `started_by` a user.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_runs_page(
    pool: &PgPool,
    hunt_id: i64,
    started_by: Option<Uuid>,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<HuntRun>> {
    sqlx::query_as(run_query(
        "",
        "hunt_runs",
        "where r.hunt_id = $1 and ($2::uuid is null or r.started_by = $2) \
         and ($3::bigint is null or r.id < $3) order by r.id desc limit $4",
    ))
    .bind(hunt_id)
    .bind(started_by)
    .bind(before)
    .bind(limit + 1)
    .fetch_all(pool)
    .await
    .map_err(fetch_failed(format!("runs of hunt {hunt_id}")))
}

/// Queue the runs again that a stopped daemon left running; they resume after
/// their cursor. Returns how many there were.
///
/// # Errors
///
/// Returns [`HuntError::UpdateFailed`] when the update fails.
pub async fn recover_runs(pool: &PgPool) -> Result<u64> {
    sqlx::query("update hunt_runs set status = 'queued' where status = 'running'")
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
        .map_err(update_failed("interrupted hunt runs"))
}

/// Mark the oldest queued run as running and return it, `None` when no run
/// is queued.
///
/// # Errors
///
/// Returns [`HuntError::UpdateFailed`] when the query fails.
pub async fn claim_run(pool: &PgPool) -> Result<Option<HuntRun>> {
    sqlx::query_as(run_query(
        "with r as (update hunt_runs set status = 'running', \
             started_on = coalesce(started_on, now()) \
             where id = (select id from hunt_runs where status = 'queued' \
                         order by id limit 1 for update skip locked) returning *)",
        "r",
        "",
    ))
    .fetch_optional(pool)
    .await
    .map_err(update_failed("queued hunt run"))
}

/// Count the files of a run and store the totals.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] or [`HuntError::UpdateFailed`] when a
/// query fails.
pub async fn set_run_totals(pool: &PgPool, run: &HuntRun) -> Result<FileTotals> {
    let totals = count_candidates(pool, &run.viewer(), &run.filter, run.upto_artifact_id)
        .await
        .map_err(fetch_failed(format!("files of hunt run {}", run.id)))?;
    sqlx::query("update hunt_runs set files_total = $2, bytes_total = $3 where id = $1")
        .bind(run.id)
        .bind(totals.files)
        .bind(totals.bytes)
        .execute(pool)
        .await
        .map_err(update_failed(format!("hunt run {}", run.id)))?;
    Ok(totals)
}

/// A stored file a run has to scan.
#[derive(FromRow, Debug, Clone, PartialEq, Eq)]
pub struct CandidateFile {
    /// Hex SHA-256 of the content.
    pub sha256: String,
    /// Size in bytes.
    pub size_bytes: i64,
}

/// The next `n` files of a run after its cursor, in hash order. Follows the
/// starter's current visibility.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_run_batch(pool: &PgPool, run: &HuntRun, n: i64) -> Result<Vec<CandidateFile>> {
    let mut qb = QueryBuilder::new("");
    push_candidates(
        &mut qb,
        &run.viewer(),
        &run.filter,
        run.upto_artifact_id,
        run.cursor_sha256.as_deref(),
    );
    qb.push(" order by ta.sha256 limit ");
    qb.push_bind(n);
    qb.build_query_as()
        .fetch_all(pool)
        .await
        .map_err(fetch_failed(format!("files of hunt run {}", run.id)))
}

/// A rule that matched a file.
#[derive(Debug, Clone, PartialEq)]
pub struct NewMatch {
    /// Hash of the file.
    pub sha256: String,
    /// Name of the rule.
    pub rule: String,
    /// Tags of the rule.
    pub tags: Vec<String>,
    /// The matching strings, as a JSON array.
    pub strings: serde_json::Value,
}

/// A file that was not scanned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSkip {
    /// Hash of the file.
    pub sha256: String,
    /// Why.
    pub reason: HuntSkipReason,
    /// What went wrong in detail.
    pub detail: Option<String>,
}

/// Which hunt, version and run (`None` for a livehunt) found something.
#[derive(Debug, Clone, Copy)]
struct Origin {
    hunt: i64,
    version: i64,
    run: Option<i64>,
}

/// Store matches that are not stored yet, and return the rules of the new
/// rows.
async fn insert_matches(
    conn: &mut PgConnection,
    origin: Origin,
    matches: &[NewMatch],
) -> Result<Vec<String>> {
    let mut inserted = Vec::new();
    for chunk in matches.chunks(INSERT_CHUNK) {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "insert into hunt_matches (hunt_id, version_id, run_id, sha256, rule, tags, strings) ",
        );
        qb.push_values(chunk, |mut row, m| {
            row.push_bind(origin.hunt)
                .push_bind(origin.version)
                .push_bind(origin.run)
                .push_bind(&m.sha256)
                .push_bind(&m.rule)
                .push_bind(&m.tags)
                .push_bind(&m.strings);
        });
        qb.push(" on conflict (version_id, sha256, rule) do nothing returning rule");
        let rules: Vec<String> = qb
            .build_query_scalar()
            .fetch_all(&mut *conn)
            .await
            .map_err(insert_failed(format!("matches of hunt {}", origin.hunt)))?;
        inserted.extend(rules);
    }
    Ok(inserted)
}

async fn insert_skips(conn: &mut PgConnection, origin: Origin, skips: &[NewSkip]) -> Result<()> {
    for chunk in skips.chunks(INSERT_CHUNK) {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "insert into hunt_skips (hunt_id, version_id, run_id, sha256, reason, detail) ",
        );
        qb.push_values(chunk, |mut row, s| {
            row.push_bind(origin.hunt)
                .push_bind(origin.version)
                .push_bind(origin.run)
                .push_bind(&s.sha256)
                .push_bind(s.reason)
                .push_bind(&s.detail);
        });
        qb.push(" on conflict do nothing");
        qb.build()
            .execute(&mut *conn)
            .await
            .map_err(insert_failed(format!(
                "skipped files of hunt {}",
                origin.hunt
            )))?;
    }
    Ok(())
}

/// Store the progress of `run` (its cursor and counters) together with the
/// matches and skips found since the last checkpoint. `false`, with nothing
/// written, when the run is no longer running: canceled or deleted.
///
/// # Errors
///
/// Returns [`HuntError::UpdateFailed`] or [`HuntError::InsertFailed`] when a
/// query fails.
pub async fn checkpoint_run(
    pool: &PgPool,
    run: &HuntRun,
    matches: &[NewMatch],
    skips: &[NewSkip],
) -> Result<bool> {
    let target = || format!("hunt run {}", run.id);
    let mut tx = pool.begin().await.map_err(update_failed(target()))?;
    // Deleting a hunt locks its row before its runs; taking the locks in the
    // same order keeps the two from deadlocking.
    sqlx::query("select id from hunts where id = $1 for key share")
        .bind(run.hunt_id)
        .execute(&mut *tx)
        .await
        .map_err(update_failed(target()))?;
    let updated = sqlx::query(
        "update hunt_runs set cursor_sha256 = $2, files_scanned = $3, bytes_scanned = $4, \
         files_skipped = $5, matches = $6 where id = $1 and status = 'running'",
    )
    .bind(run.id)
    .bind(&run.cursor_sha256)
    .bind(run.files_scanned)
    .bind(run.bytes_scanned)
    .bind(run.files_skipped)
    .bind(run.matches)
    .execute(&mut *tx)
    .await
    .map_err(update_failed(target()))?;
    if updated.rows_affected() == 0 {
        return Ok(false);
    }
    let origin = Origin {
        hunt: run.hunt_id,
        version: run.version_id,
        run: Some(run.id),
    };
    insert_matches(&mut tx, origin, matches).await?;
    insert_skips(&mut tx, origin, skips).await?;
    tx.commit().await.map_err(update_failed(target()))?;
    Ok(true)
}

/// How a run ends by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunEnd<'a> {
    /// Every file was settled.
    Completed,
    /// The match limit was reached.
    Truncated,
    /// An error stopped it; holds the message for the user.
    Failed(&'a str),
}

/// End a running run; `None` when it is not running anymore.
///
/// # Errors
///
/// Returns [`HuntError::UpdateFailed`] when the update fails.
pub async fn finish_run(pool: &PgPool, id: i64, end: RunEnd<'_>) -> Result<Option<HuntRun>> {
    let (status, error) = match end {
        RunEnd::Completed | RunEnd::Truncated => (HuntRunStatus::Completed, None),
        RunEnd::Failed(error) => (HuntRunStatus::Failed, Some(error)),
    };
    sqlx::query_as(run_query(
        "with r as (update hunt_runs set status = $2, truncated = $3, error = $4, \
             completed_on = now() where id = $1 and status = 'running' returning *)",
        "r",
        "",
    ))
    .bind(id)
    .bind(status)
    .bind(end == RunEnd::Truncated)
    .bind(error)
    .fetch_optional(pool)
    .await
    .map_err(update_failed(format!("hunt run {id}")))
}

/// Cancel a queued or running run; `None` when it already ended.
///
/// # Errors
///
/// Returns [`HuntError::UpdateFailed`] when the update fails.
pub async fn cancel_run(pool: &PgPool, id: i64) -> Result<Option<HuntRun>> {
    sqlx::query_as(run_query(
        "with r as (update hunt_runs set status = 'canceled', completed_on = now() \
             where id = $1 and status in ('queued', 'running') returning *)",
        "r",
        "",
    ))
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(update_failed(format!("hunt run {id}")))
}

/// A hunt that scans new files, with what decides whose files those are.
#[derive(FromRow, Debug, Clone, PartialEq, Eq)]
pub struct LiveHunt {
    /// The hunt.
    pub hunt_id: i64,
    /// Its owner, with whose eyes it reads files.
    pub owner_id: Uuid,
    /// Role names of the owner.
    pub owner_roles: Vec<String>,
    /// Its current version.
    pub version_id: i64,
}

/// Every hunt that scans new files and whose owner is not disabled, by id.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_live_hunts(pool: &PgPool) -> Result<Vec<LiveHunt>> {
    sqlx::query_as(AssertSqlSafe(format!(
        "select h.id as hunt_id, h.owner_id, {ROLES_OF_U} as owner_roles, v.id as version_id \
         from hunts h join users u on u.id = h.owner_id \
         join lateral (select id from hunt_versions where hunt_id = h.id \
                       order by number desc limit 1) v on true \
         where h.live <> 'off' and u.disabled_at is null order by h.id"
    )))
    .fetch_all(pool)
    .await
    .map_err(fetch_failed("livehunts"))
}

/// A newly stored file waiting for the livehunts.
#[derive(FromRow, Debug, Clone, PartialEq, Eq)]
pub struct LiveFile {
    /// The artifact.
    pub artifact_id: i64,
    /// Hex SHA-256 of the content.
    pub sha256: String,
    /// Size in bytes.
    pub size_bytes: i64,
    /// Visibility of the artifact's task.
    pub visibility: TaskVisibility,
    /// Owner of the artifact's task.
    pub owner_id: Option<Uuid>,
}

/// The first `n` files waiting for the livehunts.
///
/// Fetch the livehunts after this, not before: then every hunt that was live
/// when a file of the batch was stored is among them.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_live_batch(pool: &PgPool, n: i64) -> Result<Vec<LiveFile>> {
    sqlx::query_as(
        "select ta.id as artifact_id, ta.sha256, ta.size_bytes, t.visibility, t.owner_id \
         from hunt_live_queue q join task_artifacts ta on ta.id = q.artifact_id \
         join tasks t on t.id = ta.task_id order by q.artifact_id limit $1",
    )
    .bind(n)
    .fetch_all(pool)
    .await
    .map_err(fetch_failed("files waiting for livehunts"))
}

/// Take files that no livehunt has to scan off the queue.
///
/// # Errors
///
/// Returns [`HuntError::DeleteFailed`] when the delete fails.
pub async fn discard_live_files(pool: &PgPool, artifact_ids: &[i64]) -> Result<()> {
    sqlx::query("delete from hunt_live_queue where artifact_id = any($1)")
        .bind(artifact_ids)
        .execute(pool)
        .await
        .map(drop)
        .map_err(delete_failed("files waiting for livehunts"))
}

/// Turn a livehunt off because of a problem the owner has to solve. Nothing
/// happens when the hunt has a newer version than `version_id`.
///
/// # Errors
///
/// Returns [`HuntError::UpdateFailed`] when the update fails.
pub async fn stop_live(
    pool: &PgPool,
    hunt_id: i64,
    version_id: i64,
    reason: LiveStop,
) -> Result<()> {
    sqlx::query(
        "update hunts set live = 'off', live_reason = $3 where id = $1 and live <> 'off' \
         and not exists (select 1 from hunt_versions where hunt_id = $1 and id > $2)",
    )
    .bind(hunt_id)
    .bind(version_id)
    .bind(reason.as_str())
    .execute(pool)
    .await
    .map(drop)
    .map_err(update_failed(format!("hunt {hunt_id}")))
}

/// What one livehunt made of a file.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveResult {
    /// The hunt.
    pub hunt_id: i64,
    /// The version scanned with.
    pub version_id: i64,
    /// Rules that matched.
    pub matches: Vec<NewMatch>,
    /// Set when the file was not scanned.
    pub skip: Option<NewSkip>,
}

/// An alert that was just stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaisedAlert {
    /// The alert.
    pub alert_id: i64,
    /// Its hunt.
    pub hunt_id: i64,
    /// Name of the hunt.
    pub hunt_name: String,
    /// The hunt's owner, who gets the alert.
    pub user_id: Uuid,
}

/// Store what the livehunts made of a queued file and take it off the queue,
/// in one transaction.
///
/// A hunt that is `on` raises one alert per file, when a match is new. One
/// that raised `alert_limit` alerts in the last 24 hours is muted instead.
///
/// # Errors
///
/// Returns the [`HuntError`] of the query that failed; nothing is stored then.
pub async fn settle_live(
    pool: &PgPool,
    file: &LiveFile,
    results: &[LiveResult],
    alert_limit: i64,
) -> Result<Vec<RaisedAlert>> {
    let target = || format!("livehunt results of artifact {}", file.artifact_id);
    let mut tx = pool.begin().await.map_err(insert_failed(target()))?;
    let mut raised = Vec::new();
    for result in results {
        // The lock also keeps the hunt from being deleted under its matches.
        let hunt: Option<(String, Uuid, HuntLive)> = sqlx::query_as(
            "select name, owner_id, live from hunts where id = $1 for no key update",
        )
        .bind(result.hunt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(fetch_failed(format!("hunt {}", result.hunt_id)))?;
        let Some((hunt_name, user_id, live)) = hunt else {
            continue;
        };
        let origin = Origin {
            hunt: result.hunt_id,
            version: result.version_id,
            run: None,
        };
        insert_skips(&mut tx, origin, result.skip.as_slice()).await?;
        let new_rules = insert_matches(&mut tx, origin, &result.matches).await?;
        if live == HuntLive::On
            && !new_rules.is_empty()
            && let Some(alert_id) = raise_alert(&mut tx, file, result, user_id, alert_limit).await?
        {
            raised.push(RaisedAlert {
                alert_id,
                hunt_id: result.hunt_id,
                hunt_name,
                user_id,
            });
        }
    }
    sqlx::query("delete from hunt_live_queue where artifact_id = $1")
        .bind(file.artifact_id)
        .execute(&mut *tx)
        .await
        .map_err(delete_failed(target()))?;
    tx.commit().await.map_err(insert_failed(target()))?;
    Ok(raised)
}

/// Store an alert for a matched file and return its id. `None` when the file
/// has one already, or when the hunt reached `alert_limit`, which mutes it.
async fn raise_alert(
    conn: &mut PgConnection,
    file: &LiveFile,
    result: &LiveResult,
    user_id: Uuid,
    alert_limit: i64,
) -> Result<Option<i64>> {
    let target = || format!("alert of hunt {}", result.hunt_id);
    let (recent, known): (i64, bool) = sqlx::query_as(
        "select count(*) filter (where created_on > now() - interval '24 hours'), \
         coalesce(bool_or(sha256 = $2), false) from alerts where hunt_id = $1",
    )
    .bind(result.hunt_id)
    .bind(&file.sha256)
    .fetch_one(&mut *conn)
    .await
    .map_err(fetch_failed(target()))?;
    if known {
        return Ok(None);
    }
    if recent >= alert_limit {
        sqlx::query("update hunts set live = 'muted', live_reason = 'alert_limit' where id = $1")
            .bind(result.hunt_id)
            .execute(conn)
            .await
            .map_err(update_failed(format!("hunt {}", result.hunt_id)))?;
        return Ok(None);
    }
    let rules: Vec<&str> = result.matches.iter().map(|m| m.rule.as_str()).collect();
    sqlx::query_scalar(
        "insert into alerts (user_id, hunt_id, version_id, sha256, rules) \
         values ($1, $2, $3, $4, $5) on conflict (hunt_id, sha256) do nothing returning id",
    )
    .bind(user_id)
    .bind(result.hunt_id)
    .bind(result.version_id)
    .bind(&file.sha256)
    .bind(rules)
    .fetch_optional(conn)
    .await
    .map_err(insert_failed(target()))
}

/// The newest artifact visible to the reader that holds a file.
#[derive(FromRow, Debug, Clone, PartialEq, Eq)]
pub struct VisibleFile {
    /// Task of the artifact.
    pub task_id: i32,
    /// The artifact.
    pub artifact_id: i64,
    /// Its sample, for analysed artifacts.
    pub sample_id: Option<i64>,
    /// Detected artifact type.
    pub artifact_type: String,
    /// Size in bytes.
    pub size_bytes: i64,
}

/// Selected columns of a [`VisibleFile`], from [`push_visible_file`].
const FILE_COLUMNS: &str = "f.task_id, f.artifact_id, f.sample_id, f.artifact_type, f.size_bytes";

/// Which matches of a hunt to list.
#[derive(Debug, Clone, Copy)]
pub struct MatchFilter<'a> {
    /// The hunt.
    pub hunt_id: i64,
    /// Only matches of the version with this number.
    pub version: Option<i32>,
    /// Only matches of this rule.
    pub rule: Option<&'a str>,
    /// Only matches this run found first.
    pub run_id: Option<i64>,
    /// Only matches with a lower id.
    pub before: Option<i64>,
    /// Page size; one more row is fetched.
    pub limit: i64,
}

/// A rule of a hunt that matched a file visible to the reader.
#[derive(FromRow, Debug, Clone)]
pub struct MatchRow {
    /// Database primary key.
    pub id: i64,
    /// Number of the version that matched.
    pub version: i32,
    /// Run that found it first; `None` for a livehunt.
    pub run_id: Option<i64>,
    /// Hash of the file.
    pub sha256: String,
    /// Name of the rule.
    pub rule: String,
    /// Tags of the rule.
    pub tags: Vec<String>,
    /// The matching strings, as a JSON array.
    pub strings: serde_json::Value,
    /// When it was found.
    pub matched_on: OffsetDateTime,
    /// The file.
    #[sqlx(flatten)]
    pub file: VisibleFile,
}

fn push_before(qb: &mut QueryBuilder<Postgres>, id: &str, before: Option<i64>, limit: i64) {
    if let Some(before) = before {
        qb.push(format_args!(" and {id} < "));
        qb.push_bind(before);
    }
    qb.push(format_args!(" order by {id} desc limit "));
    qb.push_bind(limit + 1);
}

/// Up to `limit + 1` matches of a hunt in files `viewer` sees, newest first.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_matches_page(
    pool: &PgPool,
    viewer: &Viewer,
    filter: &MatchFilter<'_>,
) -> Result<Vec<MatchRow>> {
    let mut qb = QueryBuilder::new(format!(
        "select m.id, v.number as version, m.run_id, m.sha256, m.rule, m.tags, m.strings, \
         m.matched_on, {FILE_COLUMNS} \
         from hunt_matches m join hunt_versions v on v.id = m.version_id"
    ));
    push_visible_file(&mut qb, viewer, "m");
    qb.push(" where m.hunt_id = ");
    qb.push_bind(filter.hunt_id);
    if let Some(version) = filter.version {
        qb.push(" and v.number = ");
        qb.push_bind(version);
    }
    if let Some(rule) = filter.rule {
        qb.push(" and m.rule = ");
        qb.push_bind(rule);
    }
    if let Some(run_id) = filter.run_id {
        qb.push(" and m.run_id = ");
        qb.push_bind(run_id);
    }
    push_before(&mut qb, "m.id", filter.before, filter.limit);
    qb.build_query_as()
        .fetch_all(pool)
        .await
        .map_err(fetch_failed(format!("matches of hunt {}", filter.hunt_id)))
}

/// A file visible to the reader that a hunt did not scan.
#[derive(FromRow, Debug, Clone)]
pub struct SkipRow {
    /// Database primary key.
    pub id: i64,
    /// Number of the version.
    pub version: i32,
    /// The run; `None` for a livehunt.
    pub run_id: Option<i64>,
    /// Hash of the file.
    pub sha256: String,
    /// Why it was not scanned.
    pub reason: HuntSkipReason,
    /// What went wrong in detail.
    pub detail: Option<String>,
    /// When.
    pub skipped_on: OffsetDateTime,
    /// The file.
    #[sqlx(flatten)]
    pub file: VisibleFile,
}

/// Up to `limit + 1` files `viewer` sees that a run of a hunt, or with no
/// `run_id` its livehunt, did not scan, newest first.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_skips_page(
    pool: &PgPool,
    viewer: &Viewer,
    hunt_id: i64,
    run_id: Option<i64>,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<SkipRow>> {
    let mut qb = QueryBuilder::new(format!(
        "select s.id, v.number as version, s.run_id, s.sha256, s.reason, s.detail, \
         s.skipped_on, {FILE_COLUMNS} \
         from hunt_skips s join hunt_versions v on v.id = s.version_id"
    ));
    push_visible_file(&mut qb, viewer, "s");
    qb.push(" where s.hunt_id = ");
    qb.push_bind(hunt_id);
    qb.push(" and s.run_id is not distinct from ");
    qb.push_bind(run_id);
    push_before(&mut qb, "s.id", before, limit);
    qb.build_query_as()
        .fetch_all(pool)
        .await
        .map_err(fetch_failed(format!("skipped files of hunt {hunt_id}")))
}

/// Which of a user's alerts to list.
#[derive(Debug, Clone, Copy)]
pub struct AlertFilter {
    /// The user whose alerts they are.
    pub user_id: Uuid,
    /// Only alerts in this state.
    pub state: Option<AlertState>,
    /// Only alerts of this hunt.
    pub hunt_id: Option<i64>,
    /// Only alerts with a lower id.
    pub before: Option<i64>,
    /// Page size; one more row is fetched.
    pub limit: i64,
}

/// A livehunt match in the inbox of the hunt's owner.
#[derive(FromRow, Debug, Clone)]
pub struct AlertRow {
    /// Database primary key.
    pub id: i64,
    /// The hunt.
    pub hunt_id: i64,
    /// Name of the hunt.
    pub hunt_name: String,
    /// Number of the version that matched.
    pub version: i32,
    /// Hash of the file.
    pub sha256: String,
    /// Rules that matched.
    pub rules: Vec<String>,
    /// What the user did with it.
    pub state: AlertState,
    /// When it was raised.
    pub created_on: OffsetDateTime,
    /// When its state was last changed.
    pub updated_at: Option<OffsetDateTime>,
    /// The file.
    #[sqlx(flatten)]
    pub file: VisibleFile,
}

/// Up to `limit + 1` alerts of a user about files `viewer` sees, newest
/// first.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn fetch_alerts_page(
    pool: &PgPool,
    viewer: &Viewer,
    filter: &AlertFilter,
) -> Result<Vec<AlertRow>> {
    let mut qb = QueryBuilder::new(format!(
        "select a.id, a.hunt_id, h.name as hunt_name, v.number as version, a.sha256, a.rules, \
         a.state, a.created_on, a.updated_at, {FILE_COLUMNS} \
         from alerts a join hunts h on h.id = a.hunt_id \
         join hunt_versions v on v.id = a.version_id"
    ));
    push_visible_file(&mut qb, viewer, "a");
    qb.push(" where a.user_id = ");
    qb.push_bind(filter.user_id);
    if let Some(state) = filter.state {
        qb.push(" and a.state = ");
        qb.push_bind(state);
    }
    if let Some(hunt_id) = filter.hunt_id {
        qb.push(" and a.hunt_id = ");
        qb.push_bind(hunt_id);
    }
    push_before(&mut qb, "a.id", filter.before, filter.limit);
    qb.build_query_as()
        .fetch_all(pool)
        .await
        .map_err(fetch_failed(format!("alerts of user {}", filter.user_id)))
}

/// How many `new` alerts about files `viewer` sees a user has.
///
/// # Errors
///
/// Returns [`HuntError::FetchFailed`] when the query fails.
pub async fn count_new_alerts(pool: &PgPool, viewer: &Viewer, user_id: Uuid) -> Result<i64> {
    let mut qb = QueryBuilder::new("select count(*) from alerts a");
    push_visible_file(&mut qb, viewer, "a");
    qb.push(" where a.state = 'new' and a.user_id = ");
    qb.push_bind(user_id);
    qb.build_query_scalar()
        .fetch_one(pool)
        .await
        .map_err(fetch_failed(format!("new alerts of user {user_id}")))
}

/// Set the state of the user's alerts among `ids`; returns how many there are.
///
/// # Errors
///
/// Returns [`HuntError::UpdateFailed`] when the update fails.
pub async fn set_alert_state(
    pool: &PgPool,
    user_id: Uuid,
    ids: &[i64],
    state: AlertState,
) -> Result<u64> {
    sqlx::query("update alerts set state = $3 where user_id = $1 and id = any($2)")
        .bind(user_id)
        .bind(ids)
        .bind(state)
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
        .map_err(update_failed(format!("alerts of user {user_id}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_star_is_special_in_type_patterns() {
        assert_eq!(type_like("executable/*"), "executable/%");
        assert_eq!(type_like("*"), "%");
        assert_eq!(type_like(r"a_b%c\d*"), r"a\_b\%c\\d%");
    }

    #[test]
    fn run_filters_round_trip_and_reject_unknown_fields() {
        let json = serde_json::json!({
            "types": ["document/*"], "stored_after": "2026-12-01T00:00:00Z"
        });
        let filter: RunFilter = serde_json::from_value(json).unwrap();
        assert_eq!(filter.types, ["document/*"]);
        assert_eq!(filter.stored_before, None);
        let back = serde_json::from_value(serde_json::to_value(&filter).unwrap()).unwrap();
        assert_eq!(filter, back);
        assert!(serde_json::from_str::<RunFilter>(r#"{"type": "x"}"#).is_err());
        assert_eq!(
            serde_json::from_str::<RunFilter>("{}").unwrap(),
            RunFilter::default()
        );
    }
}
