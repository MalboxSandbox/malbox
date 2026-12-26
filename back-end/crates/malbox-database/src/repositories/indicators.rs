//! `indicators` and the tables about them: sightings in reports, stored
//! connector answers with their history, relations, manual lookups, the
//! lookup queue and the sightings backfill cursor.
//!
//! Values can exceed the btree row limit, so value equality always pairs
//! `indicator_key(value) = indicator_key($v)` (SHA-256) with `value = $v`.
//!
//! Answers are written through [`LockedIndicators`], which holds the
//! indicators' row locks in a transaction, so verdict rollups never race.

use std::collections::HashMap;
use std::fmt;

use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool, Postgres, QueryBuilder, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Viewer;
use crate::error::{DatabaseError, IndicatorError, Result};
use crate::repositories::plugin_reports::DbClassification;

/// History rows kept per indicator and connector.
pub const HISTORY_LIMIT: i64 = 50;

/// Attempts to resolve ids in [`ensure_indicators`] when a concurrent sweep
/// deletes a row between its insert and its select.
const ENSURE_ATTEMPTS: usize = 3;

/// Advisory lock key of connector `$1`'s stored answers: shared by answer
/// writers, exclusive while [`purge_connector`] deletes them.
const CONNECTOR_LOCK_KEY: &str = "hashtextextended('malbox.indicator-connector:' || $1, 0)";

fn fetch_failed(target: impl Into<String>) -> impl FnOnce(sqlx::Error) -> DatabaseError {
    let target = target.into();
    move |source| IndicatorError::FetchFailed { target, source }.into()
}

fn insert_failed(target: impl Into<String>) -> impl FnOnce(sqlx::Error) -> DatabaseError {
    let target = target.into();
    move |source| IndicatorError::InsertFailed { target, source }.into()
}

fn update_failed(target: impl Into<String>) -> impl FnOnce(sqlx::Error) -> DatabaseError {
    let target = target.into();
    move |source| IndicatorError::UpdateFailed { target, source }.into()
}

fn delete_failed(target: impl Into<String>) -> impl FnOnce(sqlx::Error) -> DatabaseError {
    let target = target.into();
    move |source| IndicatorError::DeleteFailed { target, source }.into()
}

/// Seconds as a Postgres `make_interval` argument.
fn secs(value: u32) -> f64 {
    f64::from(value)
}

/// Insert the `(kind, value)` pairs that do not exist yet and return the id
/// of each pair, in input order. Values must be canonical.
///
/// The rows are locked `for key share` until the caller's transaction ends,
/// so [`sweep_indicators`] cannot delete one before the caller refers to it.
/// Outside a transaction the lock ends with the statement.
///
/// # Errors
///
/// Returns [`IndicatorError::InsertFailed`] or [`IndicatorError::FetchFailed`]
/// when a query fails.
pub async fn ensure_indicators(conn: &mut PgConnection, keys: &[(&str, &str)]) -> Result<Vec<i64>> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let mut ids: HashMap<(&str, &str), i64> = HashMap::with_capacity(keys.len());
    for _ in 0..ENSURE_ATTEMPTS {
        let missing: Vec<(&str, &str)> = keys
            .iter()
            .copied()
            .filter(|k| !ids.contains_key(k))
            .collect();
        if missing.is_empty() {
            break;
        }
        let kinds: Vec<&str> = missing.iter().map(|(k, _)| *k).collect();
        let values: Vec<&str> = missing.iter().map(|(_, v)| *v).collect();
        sqlx::query(
            "insert into indicators (kind, value) \
             select distinct k, v from unnest($1::text[], $2::text[]) as t(k, v) \
             on conflict (kind, indicator_key(value)) do nothing",
        )
        .bind(&kinds)
        .bind(&values)
        .execute(&mut *conn)
        .await
        .map_err(insert_failed("indicators"))?;
        // A row a concurrent sweep deleted while this waited on its lock is
        // left out, and inserted again by the next attempt.
        let found: Vec<(i64, i64)> = sqlx::query_as(
            "select i.id, t.ord from unnest($1::text[], $2::text[]) with ordinality as t(k, v, ord) \
             join indicators i on i.kind = t.k and indicator_key(i.value) = indicator_key(t.v) \
                 and i.value = t.v \
             for key share of i",
        )
        .bind(&kinds)
        .bind(&values)
        .fetch_all(&mut *conn)
        .await
        .map_err(fetch_failed("indicators"))?;
        for (id, ord) in found {
            let key = usize::try_from(ord - 1)
                .ok()
                .and_then(|n| missing.get(n).copied());
            if let Some(key) = key {
                ids.insert(key, id);
            }
        }
    }
    keys.iter()
        .map(|k| {
            ids.get(k).copied().ok_or_else(|| {
                IndicatorError::FetchFailed {
                    target: format!("indicator {}:{}", k.0, k.1),
                    source: sqlx::Error::RowNotFound,
                }
                .into()
            })
        })
        .collect()
}

/// Replace the sightings of report `report_id` with one per distinct id.
///
/// # Errors
///
/// Returns [`IndicatorError::DeleteFailed`] or [`IndicatorError::InsertFailed`]
/// when a query fails.
pub async fn replace_report_sightings(
    conn: &mut PgConnection,
    report_id: i32,
    task_id: i32,
    sample_id: Option<i64>,
    indicator_ids: &[i64],
    seen_on: OffsetDateTime,
) -> Result<()> {
    let target = || format!("sightings of report {report_id}");
    sqlx::query("delete from indicator_sightings where report_id = $1")
        .bind(report_id)
        .execute(&mut *conn)
        .await
        .map_err(delete_failed(target()))?;
    if indicator_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "insert into indicator_sightings (indicator_id, report_id, task_id, sample_id, seen_on) \
         select distinct id, $2, $3, $4, $5 from unnest($1::bigint[]) as t(id) \
         on conflict do nothing",
    )
    .bind(indicator_ids)
    .bind(report_id)
    .bind(task_id)
    .bind(sample_id)
    .bind(seen_on)
    .execute(&mut *conn)
    .await
    .map_err(insert_failed(target()))?;
    Ok(())
}

/// A stored connector answer: a row of `indicator_enrichments`.
#[derive(FromRow, Debug, Clone)]
pub struct EnrichmentRow {
    /// The indicator.
    pub indicator_id: i64,
    /// Name of the indicator connector that answered.
    pub connector: String,
    /// Its version at the time of the stored answer.
    pub connector_version: String,
    /// `found`, `not_found` or `failed`.
    pub answer: String,
    /// `found` only: the `report::Enrichment` JSON.
    pub enrichment: Option<Value>,
    /// The connector's classification.
    pub classification: Option<DbClassification>,
    /// The connector's score.
    pub score: Option<i16>,
    /// The last failure; `None` after a successful answer.
    pub error: Option<String>,
    /// Time of the stored answer.
    pub fetched_on: OffsetDateTime,
    /// When the answer goes stale.
    pub refresh_after: OffsetDateTime,
}

/// Every column of `indicator_enrichments`, `answer` as text.
const ENRICHMENT_COLUMNS: &str = "indicator_id, connector, connector_version, answer::text as answer, \
    enrichment, classification, score, error, fetched_on, refresh_after";

/// The stored answers of `connector` for `indicator_ids`.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn fetch_enrichments(
    pool: &PgPool,
    connector: &str,
    indicator_ids: &[i64],
) -> Result<Vec<EnrichmentRow>> {
    let sql = format!(
        "select {ENRICHMENT_COLUMNS} from indicator_enrichments \
         where connector = $1 and indicator_id = any($2)"
    );
    sqlx::query_as::<_, EnrichmentRow>(sqlx::AssertSqlSafe(sql))
        .bind(connector)
        .bind(indicator_ids)
        .fetch_all(pool)
        .await
        .map_err(fetch_failed(format!("enrichments of {connector}")))
}

/// Hold connector `connector`'s answers against [`purge_connector`] until the
/// transaction ends: a writer that gets the lock after a purge must check
/// that the connector is still installed before storing anything.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn hold_connector(tx: &mut Transaction<'_, Postgres>, connector: &str) -> Result<()> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "select pg_advisory_xact_lock_shared({CONNECTOR_LOCK_KEY})"
    )))
    .bind(connector)
    .execute(&mut **tx)
    .await
    .map_err(fetch_failed(format!("lock of connector {connector}")))?;
    Ok(())
}

/// Indicators locked in a transaction: the only way to store answers and
/// recompute verdicts. Dropping it keeps the locks until the transaction ends.
pub struct LockedIndicators<'t, 'c> {
    tx: &'t mut Transaction<'c, Postgres>,
    /// Sorted, distinct.
    ids: Vec<i64>,
    previous: Vec<(i64, Option<DbClassification>)>,
}

impl fmt::Debug for LockedIndicators<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedIndicators")
            .field("ids", &self.ids)
            .field("previous", &self.previous)
            .finish_non_exhaustive()
    }
}

/// Lock `ids` in id order, `for no key update`: concurrent writers serialize
/// without deadlocking, and foreign-key checks of relations to them still
/// proceed.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn lock_indicators<'t, 'c>(
    tx: &'t mut Transaction<'c, Postgres>,
    ids: &[i64],
) -> Result<LockedIndicators<'t, 'c>> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let previous = sqlx::query_as(
        "select id, classification from indicators where id = any($1) \
         order by id for no key update",
    )
    .bind(&ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(fetch_failed("indicators to lock"))?;
    Ok(LockedIndicators { tx, ids, previous })
}

impl LockedIndicators<'_, '_> {
    /// The locked indicators that exist, with their classification when
    /// they were locked, by id.
    #[must_use]
    pub fn previous(&self) -> &[(i64, Option<DbClassification>)] {
        &self.previous
    }

    /// The transaction's connection, for other writes in it.
    pub fn conn(&mut self) -> &mut PgConnection {
        self.tx
    }

    /// Store one connector answer for a locked indicator.
    ///
    /// A found or not-found answer replaces the stored one, records a
    /// history row when the content changed (pruned to [`HISTORY_LIMIT`])
    /// and replaces the connector's relations of the indicator. A failure
    /// keeps a stored found or not-found answer and only records the error
    /// and when to try again.
    ///
    /// # Errors
    ///
    /// Returns an [`IndicatorError`] when a query fails.
    pub async fn store_answer(&mut self, a: &StoredAnswer<'_>) -> Result<()> {
        debug_assert!(
            self.ids.binary_search(&a.indicator_id).is_ok(),
            "indicator {} answered without its lock",
            a.indicator_id
        );
        store_answer(self.tx, a).await
    }

    /// Recompute the verdict rollup of the locked indicators: the worst
    /// classification and the highest score over their found answers.
    /// Returns the new values.
    ///
    /// # Errors
    ///
    /// Returns [`IndicatorError::UpdateFailed`] or
    /// [`IndicatorError::FetchFailed`] when a query fails.
    pub async fn recompute_verdicts(
        self,
    ) -> Result<Vec<(i64, Option<DbClassification>, Option<i16>)>> {
        recompute_verdicts(self.tx, &self.ids).await
    }
}

/// What a connector answered for one indicator, for [`LockedIndicators::store_answer`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum AnswerOutcome<'a> {
    /// The service knows the indicator.
    Found {
        /// The `report::Enrichment` JSON.
        enrichment: &'a Value,
        /// Its classification.
        classification: Option<DbClassification>,
        /// Its score.
        score: Option<i16>,
        /// Related indicators by id, with their context.
        related: &'a [(i64, Option<&'a str>)],
    },
    /// The service does not know the indicator.
    NotFound,
    /// The lookup failed.
    Failed {
        /// Why.
        error: &'a str,
    },
}

/// One answer to store with [`LockedIndicators::store_answer`].
#[derive(Debug, Clone, Copy)]
pub struct StoredAnswer<'a> {
    /// The indicator.
    pub indicator_id: i64,
    /// Name of the connector that answered.
    pub connector: &'a str,
    /// Its version.
    pub connector_version: &'a str,
    /// What it answered.
    pub outcome: AnswerOutcome<'a>,
    /// Seconds a found answer stays fresh.
    pub ttl_secs: u32,
    /// Seconds a not-found or failed answer stays fresh.
    pub ttl_missing_secs: u32,
}

/// [`LockedIndicators::store_answer`].
async fn store_answer(conn: &mut PgConnection, a: &StoredAnswer<'_>) -> Result<()> {
    let target = || format!("{} answer for indicator {}", a.connector, a.indicator_id);
    let (answer, enrichment, classification, score, ttl, related) = match a.outcome {
        AnswerOutcome::Failed { error } => return store_failure(conn, a, error).await,
        AnswerOutcome::Found {
            enrichment,
            classification,
            score,
            related,
        } => (
            "found",
            Some(enrichment),
            classification,
            score,
            a.ttl_secs,
            related,
        ),
        AnswerOutcome::NotFound => ("not_found", None, None, None, a.ttl_missing_secs, &[][..]),
    };

    sqlx::query(
        "insert into indicator_enrichment_history \
         (indicator_id, connector, connector_version, answer, enrichment, classification, score, \
          fetched_on) \
         select $1, $2, $3, $4::indicator_answer, $5, $6, $7, now() \
         where not exists (select 1 from indicator_enrichments e \
             where e.indicator_id = $1 and e.connector = $2 \
             and e.answer = $4::indicator_answer and e.enrichment is not distinct from $5)",
    )
    .bind(a.indicator_id)
    .bind(a.connector)
    .bind(a.connector_version)
    .bind(answer)
    .bind(enrichment)
    .bind(classification)
    .bind(score)
    .execute(&mut *conn)
    .await
    .map_err(insert_failed(format!("history of {}", target())))?;

    sqlx::query(
        "delete from indicator_enrichment_history \
         where indicator_id = $1 and connector = $2 and id not in ( \
             select id from indicator_enrichment_history \
             where indicator_id = $1 and connector = $2 order by id desc limit $3)",
    )
    .bind(a.indicator_id)
    .bind(a.connector)
    .bind(HISTORY_LIMIT)
    .execute(&mut *conn)
    .await
    .map_err(delete_failed(format!("history of {}", target())))?;

    sqlx::query(
        "insert into indicator_enrichments \
         (indicator_id, connector, connector_version, answer, enrichment, classification, score, \
          error, fetched_on, refresh_after) \
         values ($1, $2, $3, $4::indicator_answer, $5, $6, $7, null, now(), \
                 now() + make_interval(secs => $8)) \
         on conflict (indicator_id, connector) do update set \
             connector_version = excluded.connector_version, answer = excluded.answer, \
             enrichment = excluded.enrichment, classification = excluded.classification, \
             score = excluded.score, error = null, fetched_on = excluded.fetched_on, \
             refresh_after = excluded.refresh_after",
    )
    .bind(a.indicator_id)
    .bind(a.connector)
    .bind(a.connector_version)
    .bind(answer)
    .bind(enrichment)
    .bind(classification)
    .bind(score)
    .bind(secs(ttl))
    .execute(&mut *conn)
    .await
    .map_err(insert_failed(target()))?;

    sqlx::query("delete from indicator_relations where indicator_id = $1 and connector = $2")
        .bind(a.indicator_id)
        .bind(a.connector)
        .execute(&mut *conn)
        .await
        .map_err(delete_failed(format!("relations of {}", target())))?;
    let (related_ids, contexts): (Vec<i64>, Vec<Option<&str>>) = related
        .iter()
        .filter(|(id, _)| *id != a.indicator_id)
        .copied()
        .unzip();
    if !related_ids.is_empty() {
        sqlx::query(
            "insert into indicator_relations (indicator_id, related_id, connector, context) \
             select $1, r, $2, c from unnest($3::bigint[], $4::text[]) as t(r, c) \
             on conflict do nothing",
        )
        .bind(a.indicator_id)
        .bind(a.connector)
        .bind(&related_ids)
        .bind(&contexts)
        .execute(&mut *conn)
        .await
        .map_err(insert_failed(format!("relations of {}", target())))?;
    }
    Ok(())
}

/// The failure half of [`store_answer`].
async fn store_failure(conn: &mut PgConnection, a: &StoredAnswer<'_>, error: &str) -> Result<()> {
    let target = || format!("{} failure for indicator {}", a.connector, a.indicator_id);
    let kept = sqlx::query(
        "update indicator_enrichments set error = $3, \
             refresh_after = now() + make_interval(secs => $4) \
         where indicator_id = $1 and connector = $2 and answer in ('found', 'not_found')",
    )
    .bind(a.indicator_id)
    .bind(a.connector)
    .bind(error)
    .bind(secs(a.ttl_missing_secs))
    .execute(&mut *conn)
    .await
    .map_err(update_failed(target()))?
    .rows_affected();
    if kept > 0 {
        return Ok(());
    }
    sqlx::query(
        "insert into indicator_enrichments \
         (indicator_id, connector, connector_version, answer, enrichment, classification, score, \
          error, fetched_on, refresh_after) \
         values ($1, $2, $3, 'failed', null, null, null, $4, now(), \
                 now() + make_interval(secs => $5)) \
         on conflict (indicator_id, connector) do update set \
             connector_version = excluded.connector_version, answer = 'failed', \
             enrichment = null, classification = null, score = null, error = excluded.error, \
             fetched_on = excluded.fetched_on, refresh_after = excluded.refresh_after",
    )
    .bind(a.indicator_id)
    .bind(a.connector)
    .bind(a.connector_version)
    .bind(error)
    .bind(secs(a.ttl_missing_secs))
    .execute(&mut *conn)
    .await
    .map_err(insert_failed(target()))?;
    Ok(())
}

/// [`LockedIndicators::recompute_verdicts`].
async fn recompute_verdicts(
    conn: &mut PgConnection,
    ids: &[i64],
) -> Result<Vec<(i64, Option<DbClassification>, Option<i16>)>> {
    sqlx::query(
        "update indicators i set classification = agg.c, score = agg.s \
         from (select x.id, \
                 (select max(e.classification) from indicator_enrichments e \
                  where e.indicator_id = x.id and e.answer = 'found') as c, \
                 (select max(e.score) from indicator_enrichments e \
                  where e.indicator_id = x.id and e.answer = 'found') as s \
               from unnest($1::bigint[]) as x(id)) agg \
         where i.id = agg.id \
           and (i.classification is distinct from agg.c or i.score is distinct from agg.s)",
    )
    .bind(ids)
    .execute(&mut *conn)
    .await
    .map_err(update_failed("indicator verdicts"))?;
    sqlx::query_as("select id, classification, score from indicators where id = any($1)")
        .bind(ids)
        .fetch_all(conn)
        .await
        .map_err(fetch_failed("indicator verdicts"))
}

/// When a queued lookup asks the connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "mirrors the `force` column of `indicator_enrichment_queue`"
)]
pub enum LookupMode {
    /// Only when the stored answer is missing or stale.
    IfStale,
    /// Even when the stored answer is fresh.
    Force,
}

/// What a delayed queue row does with the attempt its claim counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the attempt of a claim is either kept or given back"
)]
pub enum ClaimedAttempt {
    /// It counts: the run failed.
    Keep,
    /// It does not count: the connector asked to wait.
    Refund,
}

/// Queue lookups of `indicator_id` by `connectors`. A queued row is kept,
/// made due now and given a new generation, so a worker running it settles
/// nothing and it runs again; [`LookupMode::Force`] is sticky.
///
/// # Errors
///
/// Returns [`IndicatorError::InsertFailed`] when the query fails.
pub async fn enqueue_enrichment(
    pool: &PgPool,
    indicator_id: i64,
    connectors: &[String],
    mode: LookupMode,
    requested_by: Option<Uuid>,
) -> Result<()> {
    sqlx::query(
        "insert into indicator_enrichment_queue as q (indicator_id, connector, force, requested_by) \
         select $1, c, $3, $4 from unnest($2::text[]) as t(c) \
         on conflict (indicator_id, connector) do update set \
             force = q.force or excluded.force, \
             not_before = least(q.not_before, now()), \
             generation = q.generation + 1, \
             requested_by = coalesce(excluded.requested_by, q.requested_by)",
    )
    .bind(indicator_id)
    .bind(connectors)
    .bind(mode == LookupMode::Force)
    .bind(requested_by)
    .execute(pool)
    .await
    .map_err(insert_failed(format!("lookups of indicator {indicator_id}")))?;
    Ok(())
}

/// A claimed row of the lookup queue.
#[derive(FromRow, Debug, Clone)]
pub struct QueuedLookup {
    /// Queue row id.
    pub id: i64,
    /// The indicator.
    pub indicator_id: i64,
    /// The connector to ask.
    pub connector: String,
    /// Ask even when the stored answer is fresh.
    pub force: bool,
    /// Claims so far, this one included.
    pub attempts: i16,
    /// Generation of the claim.
    pub generation: i64,
    /// The indicator's kind.
    pub kind: String,
    /// The indicator's value.
    pub value: String,
}

impl QueuedLookup {
    /// What settles this claim.
    #[must_use]
    pub fn claim(&self) -> QueueClaim {
        QueueClaim {
            id: self.id,
            generation: self.generation,
        }
    }
}

/// A claimed queue row at its claim's generation: settling it does nothing
/// once the lookup was requested again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueClaim {
    id: i64,
    generation: i64,
}

fn claim_columns(claims: &[QueueClaim]) -> (Vec<i64>, Vec<i64>) {
    claims.iter().map(|c| (c.id, c.generation)).unzip()
}

/// Claim up to `limit` due rows of one connector, the one of the oldest due
/// row, leasing them for `lease_secs`. Rows come back in queue order.
///
/// # Errors
///
/// Returns [`IndicatorError::UpdateFailed`] when the query fails.
pub async fn claim_enrichment_batch(
    pool: &PgPool,
    limit: i64,
    lease_secs: u32,
) -> Result<Vec<QueuedLookup>> {
    let mut rows: Vec<QueuedLookup> = sqlx::query_as(
        "with head as ( \
             select connector from indicator_enrichment_queue where not_before <= now() \
             order by not_before, id limit 1), \
         picked as ( \
             select q.id from indicator_enrichment_queue q join head on head.connector = q.connector \
             where q.not_before <= now() order by q.not_before, q.id limit $1 \
             for update of q skip locked) \
         update indicator_enrichment_queue q \
         set not_before = now() + make_interval(secs => $2), attempts = q.attempts + 1, \
             generation = q.generation + 1 \
         from picked, indicators i \
         where q.id = picked.id and i.id = q.indicator_id \
         returning q.id, q.indicator_id, q.connector, q.force, q.attempts, q.generation, \
             i.kind, i.value",
    )
    .bind(limit)
    .bind(secs(lease_secs))
    .fetch_all(pool)
    .await
    .map_err(update_failed("indicator lookup queue"))?;
    rows.sort_by_key(|r| r.id);
    Ok(rows)
}

/// Delete claimed queue rows not requested again since their claim.
///
/// # Errors
///
/// Returns [`IndicatorError::DeleteFailed`] when the query fails.
pub async fn delete_queued(pool: &PgPool, claims: &[QueueClaim]) -> Result<()> {
    let (ids, generations) = claim_columns(claims);
    sqlx::query(
        "delete from indicator_enrichment_queue \
         where (id, generation) in (select * from unnest($1::bigint[], $2::bigint[]))",
    )
    .bind(ids)
    .bind(generations)
    .execute(pool)
    .await
    .map_err(delete_failed("indicator lookup queue rows"))?;
    Ok(())
}

/// Make claimed queue rows not requested again since their claim due at
/// `not_before`, keeping or refunding the claim's attempt.
///
/// # Errors
///
/// Returns [`IndicatorError::UpdateFailed`] when the query fails.
pub async fn delay_queued(
    pool: &PgPool,
    claims: &[QueueClaim],
    not_before: OffsetDateTime,
    attempt: ClaimedAttempt,
) -> Result<()> {
    let (ids, generations) = claim_columns(claims);
    sqlx::query(
        "update indicator_enrichment_queue set not_before = $3, \
             attempts = case when $4 then greatest(attempts - 1, 0)::smallint else attempts end \
         where (id, generation) in (select * from unnest($1::bigint[], $2::bigint[]))",
    )
    .bind(ids)
    .bind(generations)
    .bind(not_before)
    .bind(attempt == ClaimedAttempt::Refund)
    .execute(pool)
    .await
    .map_err(update_failed("indicator lookup queue rows"))?;
    Ok(())
}

/// Connectors with a queued lookup of `indicator_id`, by name.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn fetch_pending_connectors(pool: &PgPool, indicator_id: i64) -> Result<Vec<String>> {
    sqlx::query_scalar(
        "select connector from indicator_enrichment_queue where indicator_id = $1 \
         order by connector",
    )
    .bind(indicator_id)
    .fetch_all(pool)
    .await
    .map_err(fetch_failed(format!(
        "queued lookups of indicator {indicator_id}"
    )))
}

/// Record that `user_id` looked `indicator_id` up; the first lookup's time is
/// kept. Run it in the transaction of the [`ensure_indicators`] that returned
/// `indicator_id`, so a sweep cannot delete the indicator in between.
///
/// # Errors
///
/// Returns [`IndicatorError::InsertFailed`] when the query fails.
pub async fn add_lookup<'e>(
    executor: impl PgExecutor<'e>,
    indicator_id: i64,
    user_id: Uuid,
) -> Result<()> {
    sqlx::query(
        "insert into indicator_lookups (indicator_id, user_id) values ($1, $2) \
         on conflict do nothing",
    )
    .bind(indicator_id)
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(insert_failed(format!("lookup of indicator {indicator_id}")))?;
    Ok(())
}

/// Forget `user_id`'s lookup of `indicator_id`; `false` when there was none.
///
/// # Errors
///
/// Returns [`IndicatorError::DeleteFailed`] when the query fails.
pub async fn remove_lookup(pool: &PgPool, indicator_id: i64, user_id: Uuid) -> Result<bool> {
    let deleted =
        sqlx::query("delete from indicator_lookups where indicator_id = $1 and user_id = $2")
            .bind(indicator_id)
            .bind(user_id)
            .execute(pool)
            .await
            .map_err(delete_failed(format!("lookup of indicator {indicator_id}")))?
            .rows_affected();
    Ok(deleted > 0)
}

/// Up to `limit` distinct tasks `indicator_id` was seen in, latest sighting
/// first, without `exclude_task`.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn recent_sighting_tasks(
    pool: &PgPool,
    indicator_id: i64,
    exclude_task: Option<i32>,
    limit: i64,
) -> Result<Vec<i32>> {
    sqlx::query_scalar(
        "select task_id from indicator_sightings \
         where indicator_id = $1 and ($2::integer is null or task_id <> $2) \
         group by task_id order by max(seen_on) desc limit $3",
    )
    .bind(indicator_id)
    .bind(exclude_task)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(fetch_failed(format!("tasks of indicator {indicator_id}")))
}

/// A report whose sightings the backfill records.
#[derive(FromRow, Debug, Clone)]
pub struct BackfillReport {
    /// The report.
    pub id: i32,
    /// Its task.
    pub task_id: i32,
    /// Its artifact's sample.
    pub sample_id: Option<i64>,
    /// Its indicators as a JSON array.
    pub indicators: Value,
    /// When it was stored.
    pub created_on: OffsetDateTime,
}

/// The next `limit` reports of the backfill range, by id.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn fetch_backfill_batch(pool: &PgPool, limit: i64) -> Result<Vec<BackfillReport>> {
    sqlx::query_as(
        "select pr.id, pr.task_id, ta.sample_id, pr.indicators, pr.created_on \
         from indicator_backfill b \
         join plugin_reports pr on pr.id between b.next_report_id and b.last_report_id \
         join task_artifacts ta on ta.id = pr.artifact_id \
         where b.id = 1 order by pr.id limit $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(fetch_failed("indicator backfill reports"))
}

/// Move the backfill cursor to report `next`.
///
/// # Errors
///
/// Returns [`IndicatorError::UpdateFailed`] when the query fails.
pub async fn advance_backfill(pool: &PgPool, next: i32) -> Result<()> {
    sqlx::query("update indicator_backfill set next_report_id = $1 where id = 1")
        .bind(next)
        .execute(pool)
        .await
        .map_err(update_failed("indicator backfill cursor"))?;
    Ok(())
}

/// Delete indicators older than `retention_days` that nothing refers to: no
/// sighting, lookup or queued lookup, and no relation from an indicator that
/// has a sighting or a lookup. Returns how many were deleted.
///
/// # Errors
///
/// Returns [`IndicatorError::DeleteFailed`] when the query fails.
pub async fn sweep_indicators(pool: &PgPool, retention_days: u32) -> Result<u64> {
    /// Whether `i` is unreferenced and older than `$1` days.
    const UNREFERENCED: &str = "i.created_on < now() - make_interval(days => $1) \
           and not exists (select 1 from indicator_sightings s where s.indicator_id = i.id) \
           and not exists (select 1 from indicator_lookups l where l.indicator_id = i.id) \
           and not exists (select 1 from indicator_enrichment_queue q where q.indicator_id = i.id) \
           and not exists (select 1 from indicator_relations r where r.related_id = i.id and ( \
               exists (select 1 from indicator_sightings s where s.indicator_id = r.indicator_id) \
               or exists (select 1 from indicator_lookups l where l.indicator_id = r.indicator_id)))";
    let days = i32::try_from(retention_days).unwrap_or(i32::MAX);
    let target = "unreferenced indicators";
    let mut tx = pool.begin().await.map_err(delete_failed(target))?;
    // Lock the candidates first, skipping those a writer holds (a sighting or
    // lookup being added locks its indicator `for key share`). Writers that
    // come later wait for this transaction. The delete then checks again on
    // a snapshot taken after the locks, so it sees every reference committed
    // before them, and never cascades over one.
    let candidates: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "select i.id from indicators i where {UNREFERENCED} order by i.id for update skip locked"
    )))
    .bind(days)
    .fetch_all(&mut *tx)
    .await
    .map_err(delete_failed(target))?;
    if candidates.is_empty() {
        return Ok(0);
    }
    let deleted = sqlx::query(sqlx::AssertSqlSafe(format!(
        "delete from indicators i where i.id = any($2) and {UNREFERENCED}"
    )))
    .bind(days)
    .bind(&candidates)
    .execute(&mut *tx)
    .await
    .map_err(delete_failed(target))?
    .rows_affected();
    tx.commit().await.map_err(delete_failed(target))?;
    Ok(deleted)
}

/// Delete everything `connector` stored (queued lookups, relations, history,
/// answers) and recompute the verdicts it contributed to.
///
/// Waits for the writers holding the connector ([`hold_connector`]); a
/// writer that starts later must find the connector uninstalled, so remove
/// it from routing before purging.
///
/// # Errors
///
/// Returns an [`IndicatorError`] when a query fails.
pub async fn purge_connector(pool: &PgPool, connector: &str) -> Result<()> {
    let target = || format!("indicator data of {connector}");
    let mut tx = pool.begin().await.map_err(delete_failed(target()))?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "select pg_advisory_xact_lock({CONNECTOR_LOCK_KEY})"
    )))
    .bind(connector)
    .execute(&mut *tx)
    .await
    .map_err(delete_failed(target()))?;
    let ids: Vec<i64> = sqlx::query_scalar(
        "select indicator_id from indicator_enrichments where connector = $1 order by 1",
    )
    .bind(connector)
    .fetch_all(&mut *tx)
    .await
    .map_err(delete_failed(target()))?;
    let mut locked = lock_indicators(&mut tx, &ids).await?;
    for table in [
        "indicator_enrichment_queue",
        "indicator_relations",
        "indicator_enrichment_history",
        "indicator_enrichments",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "delete from {table} where connector = $1"
        )))
        .bind(connector)
        .execute(locked.conn())
        .await
        .map_err(delete_failed(target()))?;
    }
    locked.recompute_verdicts().await?;
    tx.commit().await.map_err(delete_failed(target()))?;
    Ok(())
}

/// The kind and value of indicator `id`, `None` when it does not exist.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn fetch_indicator_key(pool: &PgPool, id: i64) -> Result<Option<(String, String)>> {
    sqlx::query_as("select kind, value from indicators where id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(fetch_failed(format!("indicator {id}")))
}

/// How a viewer may see an indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndicatorAccess {
    /// `None`: through a visible sighting (or as `Viewer::All`), everything
    /// stored is shown. `Some(t)`: only through the viewer's lookup made at
    /// `t`; only answers fetched since are shown.
    pub since: Option<OffsetDateTime>,
    /// Whether the user looked the indicator up.
    pub looked_up: bool,
}

/// How `viewer` (user `user_id`) may see indicator `id`; `None` when it may
/// not, or the indicator does not exist.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn fetch_indicator_access(
    pool: &PgPool,
    viewer: &Viewer,
    user_id: Option<Uuid>,
    id: i64,
) -> Result<Option<IndicatorAccess>> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("select ");
    viewer.push_indicator_predicate(&mut qb, "i.id");
    qb.push(
        " as visible, (select l.created_on from indicator_lookups l \
         where l.indicator_id = i.id and l.user_id = ",
    );
    qb.push_bind(user_id);
    qb.push(") as lookup from indicators i where i.id = ");
    qb.push_bind(id);
    let row: Option<(bool, Option<OffsetDateTime>)> = qb
        .build_query_as()
        .fetch_optional(pool)
        .await
        .map_err(fetch_failed(format!("access to indicator {id}")))?;
    Ok(row.and_then(|(visible, lookup)| {
        if visible {
            Some(IndicatorAccess {
                since: None,
                looked_up: lookup.is_some(),
            })
        } else {
            lookup.map(|t| IndicatorAccess {
                since: Some(t),
                looked_up: true,
            })
        }
    }))
}

/// An indicator related to another by a connector.
#[derive(Debug, Clone)]
pub struct RelatedRow {
    /// Its kind.
    pub kind: String,
    /// Its value.
    pub value: String,
    /// What the connector said about the relation.
    pub context: Option<String>,
    /// The connector that related them.
    pub connector: String,
    /// Its id, when the viewer may open it.
    pub indicator_id: Option<i64>,
}

/// An indicator as a viewer sees it.
#[derive(Debug, Clone)]
pub struct IndicatorDetail {
    /// Database id.
    pub id: i64,
    /// Kind wire name.
    pub kind: String,
    /// Canonical value.
    pub value: String,
    /// Worst classification of the visible found answers.
    pub classification: Option<DbClassification>,
    /// Highest score of the visible found answers.
    pub score: Option<i16>,
    /// Visible sightings.
    pub sighting_count: i64,
    /// Distinct visible tasks it was seen in.
    pub task_count: i64,
    /// First visible sighting.
    pub first_seen: Option<OffsetDateTime>,
    /// Latest visible sighting.
    pub last_seen: Option<OffsetDateTime>,
    /// Whether the user looked it up.
    pub looked_up: bool,
    /// Visible stored answers, by connector.
    pub enrichments: Vec<EnrichmentRow>,
    /// Indicators the visible answers relate it to.
    pub related: Vec<RelatedRow>,
    /// Connectors with a queued lookup.
    pub pending: Vec<String>,
}

/// Indicator `id` as `viewer` with `access` sees it.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when a query fails.
pub async fn fetch_indicator_detail(
    pool: &PgPool,
    viewer: &Viewer,
    id: i64,
    access: &IndicatorAccess,
) -> Result<IndicatorDetail> {
    let target = || format!("indicator {id}");
    let (kind, value, stored_classification, stored_score): (
        String,
        String,
        Option<DbClassification>,
        Option<i16>,
    ) = sqlx::query_as("select kind, value, classification, score from indicators where id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .map_err(fetch_failed(target()))?;

    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "select count(*)::bigint, count(distinct s.task_id)::bigint, min(s.seen_on), \
         max(s.seen_on) from indicator_sightings s join tasks t on t.id = s.task_id \
         where s.indicator_id = ",
    );
    qb.push_bind(id);
    qb.push(" and ");
    viewer.push_task_predicate(&mut qb, "t");
    let (sighting_count, task_count, first_seen, last_seen): (
        i64,
        i64,
        Option<OffsetDateTime>,
        Option<OffsetDateTime>,
    ) = qb
        .build_query_as()
        .fetch_one(pool)
        .await
        .map_err(fetch_failed(format!("sightings of {}", target())))?;

    let sql = format!(
        "select {ENRICHMENT_COLUMNS} from indicator_enrichments \
         where indicator_id = $1 and ($2::timestamptz is null or fetched_on >= $2) \
         order by connector"
    );
    let enrichments: Vec<EnrichmentRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .bind(access.since)
        .fetch_all(pool)
        .await
        .map_err(fetch_failed(format!("enrichments of {}", target())))?;

    let (classification, score) = if access.since.is_none() {
        (stored_classification, stored_score)
    } else {
        let found = enrichments.iter().filter(|e| e.answer == "found");
        (
            found
                .clone()
                .filter_map(|e| e.classification)
                .max_by_key(|c| c.severity()),
            found.filter_map(|e| e.score).max(),
        )
    };

    let connectors: Vec<String> = enrichments.iter().map(|e| e.connector.clone()).collect();
    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new("select ri.kind, ri.value, r.context, r.connector, ri.id, (");
    viewer.push_indicator_predicate(&mut qb, "ri.id");
    qb.push(" or exists (select 1 from indicator_lookups l where l.indicator_id = ri.id and l.user_id = ");
    qb.push_bind(viewer_user(viewer));
    qb.push(")) as reachable from indicator_relations r join indicators ri on ri.id = r.related_id where r.indicator_id = ");
    qb.push_bind(id);
    qb.push(" and r.connector = any(");
    qb.push_bind(connectors);
    qb.push(") order by r.connector, ri.kind, ri.value");
    let related = qb
        .build_query_as::<(String, String, Option<String>, String, i64, bool)>()
        .fetch_all(pool)
        .await
        .map_err(fetch_failed(format!("relations of {}", target())))?
        .into_iter()
        .map(
            |(kind, value, context, connector, rid, reachable)| RelatedRow {
                kind,
                value,
                context,
                connector,
                indicator_id: reachable.then_some(rid),
            },
        )
        .collect();

    let pending = fetch_pending_connectors(pool, id).await?;
    Ok(IndicatorDetail {
        id,
        kind,
        value,
        classification,
        score,
        sighting_count,
        task_count,
        first_seen,
        last_seen,
        looked_up: access.looked_up,
        enrichments,
        related,
        pending,
    })
}

/// The user of a per-user viewer.
fn viewer_user(viewer: &Viewer) -> Option<Uuid> {
    match viewer {
        Viewer::User(id) => Some(*id),
        Viewer::All => None,
    }
}

/// Filters and page of [`fetch_indicators_page`].
#[derive(Debug, Clone, Default)]
pub struct IndicatorFilter {
    /// Only this kind.
    pub kind: Option<String>,
    /// Only this canonical value.
    pub value: Option<String>,
    /// Only this (visible) verdict.
    pub verdict: Option<DbClassification>,
    /// Only the indicators the user looked up.
    pub mine: bool,
    /// Only ids below this one.
    pub before_id: Option<i64>,
    /// Page size; one more row is returned when there is a next page.
    pub limit: i64,
}

/// An indicator in a list.
#[derive(FromRow, Debug, Clone)]
pub struct IndicatorListRow {
    /// Database id.
    pub id: i64,
    /// Kind wire name.
    pub kind: String,
    /// Canonical value.
    pub value: String,
    /// The verdict the viewer may see.
    pub classification: Option<DbClassification>,
    /// The score the viewer may see.
    pub score: Option<i16>,
    /// Visible sightings.
    pub sighting_count: i64,
    /// First visible sighting.
    pub first_seen: Option<OffsetDateTime>,
    /// Latest visible sighting.
    pub last_seen: Option<OffsetDateTime>,
    /// Whether the user looked it up.
    pub looked_up: bool,
}

/// A page of the indicators `viewer` (user `user_id`) may see, newest first:
/// those with a visible sighting or the user's lookup. A lookup-only
/// indicator shows the verdict of the answers fetched since the lookup.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn fetch_indicators_page(
    pool: &PgPool,
    viewer: &Viewer,
    user_id: Option<Uuid>,
    filter: &IndicatorFilter,
) -> Result<Vec<IndicatorListRow>> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "select i.id, i.kind, i.value, v.classification, v.score, st.n as sighting_count, \
         st.first as first_seen, st.last as last_seen, lk.created_on is not null as looked_up \
         from indicators i \
         left join indicator_lookups lk on lk.indicator_id = i.id and lk.user_id = ",
    );
    qb.push_bind(user_id);
    qb.push(" cross join lateral (select ");
    viewer.push_indicator_predicate(&mut qb, "i.id");
    qb.push(
        " as visible) vz \
         cross join lateral (select count(*)::bigint as n, min(s.seen_on) as first, \
         max(s.seen_on) as last from indicator_sightings s join tasks t on t.id = s.task_id \
         where s.indicator_id = i.id and ",
    );
    viewer.push_task_predicate(&mut qb, "t");
    qb.push(
        ") st \
         cross join lateral (select \
             case when vz.visible then i.classification else ( \
                 select max(e.classification) from indicator_enrichments e \
                 where e.indicator_id = i.id and e.answer = 'found' \
                 and e.fetched_on >= lk.created_on) end as classification, \
             case when vz.visible then i.score else ( \
                 select max(e.score) from indicator_enrichments e \
                 where e.indicator_id = i.id and e.answer = 'found' \
                 and e.fetched_on >= lk.created_on) end as score) v \
         where ",
    );
    if filter.mine {
        qb.push("lk.created_on is not null");
    } else {
        qb.push("(vz.visible or lk.created_on is not null)");
    }
    if let Some(kind) = &filter.kind {
        qb.push(" and i.kind = ");
        qb.push_bind(kind.clone());
    }
    if let Some(value) = &filter.value {
        qb.push(" and indicator_key(i.value) = indicator_key(");
        qb.push_bind(value.clone());
        qb.push(") and i.value = ");
        qb.push_bind(value.clone());
    }
    if let Some(verdict) = filter.verdict {
        qb.push(" and v.classification = ");
        qb.push_bind(verdict);
    }
    if let Some(before) = filter.before_id {
        qb.push(" and i.id < ");
        qb.push_bind(before);
    }
    qb.push(" order by i.id desc limit ");
    qb.push_bind(filter.limit + 1);
    qb.build_query_as::<IndicatorListRow>()
        .fetch_all(pool)
        .await
        .map_err(fetch_failed("indicators page"))
}

/// A sighting of an indicator.
#[derive(FromRow, Debug, Clone)]
pub struct SightingRow {
    /// The report it was seen in.
    pub report_id: i32,
    /// The report's task.
    pub task_id: i32,
    /// The plugin that reported it.
    pub plugin_name: String,
    /// SHA-256 of the report's artifact.
    pub artifact_sha256: String,
    /// The artifact's sample.
    pub sample_id: Option<i64>,
    /// When it was seen.
    pub seen_on: OffsetDateTime,
}

/// The sightings of indicator `id` in tasks `viewer` may see, newest report
/// first, below `before_report_id`.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn fetch_indicator_sightings(
    pool: &PgPool,
    viewer: &Viewer,
    id: i64,
    before_report_id: Option<i32>,
    limit: i64,
) -> Result<Vec<SightingRow>> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "select s.report_id, s.task_id, pr.plugin_name, ta.sha256 as artifact_sha256, \
         s.sample_id, s.seen_on from indicator_sightings s \
         join plugin_reports pr on pr.id = s.report_id \
         join task_artifacts ta on ta.id = pr.artifact_id \
         join tasks t on t.id = s.task_id where s.indicator_id = ",
    );
    qb.push_bind(id);
    qb.push(" and ");
    viewer.push_task_predicate(&mut qb, "t");
    if let Some(before) = before_report_id {
        qb.push(" and s.report_id < ");
        qb.push_bind(before);
    }
    qb.push(" order by s.report_id desc limit ");
    qb.push_bind(limit);
    qb.build_query_as::<SightingRow>()
        .fetch_all(pool)
        .await
        .map_err(fetch_failed(format!("sightings of indicator {id}")))
}

/// A history entry of a connector's answers for an indicator.
#[derive(FromRow, Debug, Clone)]
pub struct HistoryRow {
    /// The connector.
    pub connector: String,
    /// Its version at the time.
    pub connector_version: String,
    /// `found` or `not_found`.
    pub answer: String,
    /// `found` only: the `report::Enrichment` JSON.
    pub enrichment: Option<Value>,
    /// The classification.
    pub classification: Option<DbClassification>,
    /// The score.
    pub score: Option<i16>,
    /// When the answer was fetched.
    pub fetched_on: OffsetDateTime,
}

/// The answer history of indicator `id`, newest first, optionally of one
/// connector and from `since` on.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when the query fails.
pub async fn fetch_indicator_history(
    pool: &PgPool,
    id: i64,
    connector: Option<&str>,
    since: Option<OffsetDateTime>,
    limit: i64,
) -> Result<Vec<HistoryRow>> {
    sqlx::query_as(
        "select connector, connector_version, answer::text as answer, enrichment, \
         classification, score, fetched_on from indicator_enrichment_history \
         where indicator_id = $1 and ($2::text is null or connector = $2) \
         and ($3::timestamptz is null or fetched_on >= $3) \
         order by id desc limit $4",
    )
    .bind(id)
    .bind(connector)
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(fetch_failed(format!("history of indicator {id}")))
}

/// A connector whose answer for an indicator changed since a task's analysis.
#[derive(Debug, Clone)]
pub struct IndicatorDrift {
    /// The connector.
    pub connector: String,
    /// Its classification at analysis time.
    pub analysis: Option<DbClassification>,
    /// Its classification now.
    pub live: Option<DbClassification>,
    /// When the live answer was fetched.
    pub fetched_on: OffsetDateTime,
}

/// An indicator seen in a task, with its live verdict and what changed.
#[derive(Debug, Clone)]
pub struct TaskIndicatorRow {
    /// Database id.
    pub indicator_id: i64,
    /// Kind wire name.
    pub kind: String,
    /// Canonical value.
    pub value: String,
    /// Live verdict.
    pub classification: Option<DbClassification>,
    /// Live score.
    pub score: Option<i16>,
    /// Indicator connectors of the task whose classification changed since.
    pub changes: Vec<IndicatorDrift>,
}

/// Each distinct indicator seen in task `task_id`, with the live verdict and,
/// per indicator connector that ran in the task, whether its classification
/// differs from the one at analysis time (the latest history entry fetched
/// before the connector's report). Ordered by kind and value.
///
/// # Errors
///
/// Returns [`IndicatorError::FetchFailed`] when a query fails.
pub async fn fetch_task_indicator_drift(
    pool: &PgPool,
    task_id: i32,
) -> Result<Vec<TaskIndicatorRow>> {
    #[derive(FromRow)]
    struct Seen {
        id: i64,
        kind: String,
        value: String,
        classification: Option<DbClassification>,
        score: Option<i16>,
    }
    #[derive(FromRow)]
    struct Drift {
        indicator_id: i64,
        connector: String,
        analysis: Option<DbClassification>,
        live: Option<DbClassification>,
        fetched_on: OffsetDateTime,
    }
    let target = || format!("indicators of task {task_id}");
    let indicators: Vec<Seen> = sqlx::query_as(
        "select i.id, i.kind, i.value, i.classification, i.score from indicators i \
         where i.id in (select indicator_id from indicator_sightings where task_id = $1) \
         order by i.kind, i.value",
    )
    .bind(task_id)
    .fetch_all(pool)
    .await
    .map_err(fetch_failed(target()))?;
    let drift: Vec<Drift> = sqlx::query_as(
        "select e.indicator_id, e.connector, h.classification as analysis, \
                    e.classification as live, e.fetched_on \
             from (select s.indicator_id, pr.plugin_name, max(pr.created_on) as created_on \
                   from indicator_sightings s \
                   join plugin_reports src on src.id = s.report_id \
                   join plugin_reports pr on pr.task_id = $1 and pr.artifact_id = src.artifact_id \
                   where s.task_id = $1 \
                   group by s.indicator_id, pr.plugin_name) base \
             join indicator_enrichments e on e.indicator_id = base.indicator_id \
                 and e.connector = base.plugin_name \
             cross join lateral (select h.classification from indicator_enrichment_history h \
                 where h.indicator_id = e.indicator_id and h.connector = e.connector \
                 and h.fetched_on <= base.created_on order by h.id desc limit 1) h \
             where h.classification is distinct from e.classification \
             order by e.indicator_id, e.connector",
    )
    .bind(task_id)
    .fetch_all(pool)
    .await
    .map_err(fetch_failed(format!("drift of {}", target())))?;
    let mut changes: HashMap<i64, Vec<IndicatorDrift>> = HashMap::new();
    for d in drift {
        changes
            .entry(d.indicator_id)
            .or_default()
            .push(IndicatorDrift {
                connector: d.connector,
                analysis: d.analysis,
                live: d.live,
                fetched_on: d.fetched_on,
            });
    }
    Ok(indicators
        .into_iter()
        .map(|s| TaskIndicatorRow {
            changes: changes.remove(&s.id).unwrap_or_default(),
            indicator_id: s.id,
            kind: s.kind,
            value: s.value,
            classification: s.classification,
            score: s.score,
        })
        .collect())
}
