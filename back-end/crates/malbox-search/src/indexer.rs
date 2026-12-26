//! Outbox draining, full reindex requests, and the background indexer loop.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use malbox_config::SearchBackendKind;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::backend::{Batch, SearchBackend};
use crate::error::SearchError;
use crate::index::SearchIndex;

/// Version of the derived index shape. Bump whenever the `OpenSearch`
/// mappings, the document shape, or the `search_indicators` contents change;
/// the daemon then requests a full reindex at startup.
pub const MAPPING_VERSION: i32 = 5;

/// Outbox rows drained per batch by the indexer loop.
const BATCH_SIZE: i64 = 500;

/// Queue a full rebuild for `backend` and reset the index before the next
/// batch. Every result is enqueued; samples and tasks only for backends that
/// store documents (`OpenSearch`), since `PostgreSQL` queries those tables
/// directly. The same flag tells the database triggers what to enqueue.
/// Queued changes are replaced: the reset wipes the index and the backfill
/// covers every live entity, so repeated requests queue one backfill.
///
/// Returns the outbox id the rebuild is complete at, or 0 when nothing is queued.
///
/// # Errors
///
/// [`SearchError::Database`] when the transaction fails.
pub async fn request_reindex(
    pool: &PgPool,
    backend: SearchBackendKind,
) -> Result<i64, SearchError> {
    let index_documents = backend != SearchBackendKind::Postgres;
    let mut tx = pool.begin().await?;
    // First statement: the upsert takes the state row lock that `drain_once`
    // holds while dequeuing, so no batch is in flight while the outbox is replaced.
    sqlx::query(
        "INSERT INTO search_state (id, backend, mapping_version, needs_reset, index_documents, reindex_requested_at, reindex_completed_at) \
         VALUES (1, $1, $2, true, $3, now(), NULL) \
         ON CONFLICT (id) DO UPDATE SET backend = $1, mapping_version = $2, needs_reset = true, \
             index_documents = $3, reindex_requested_at = now(), reindex_completed_at = NULL",
    )
    .bind(backend.as_str())
    .bind(MAPPING_VERSION)
    .bind(index_documents)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM search_outbox")
        .execute(&mut *tx)
        .await?;
    if index_documents {
        // PostgreSQL must not keep a stale second index while OpenSearch is active.
        sqlx::query("TRUNCATE search_indicators")
            .execute(&mut *tx)
            .await?;
        for stmt in [
            "INSERT INTO search_outbox (entity, entity_id, op) SELECT 'sample', id, 'upsert' FROM samples",
            "INSERT INTO search_outbox (entity, entity_id, op) SELECT 'task', id, 'upsert' FROM tasks",
            "INSERT INTO search_outbox (entity, entity_id, op) SELECT 'indicator', id, 'upsert' FROM indicators",
        ] {
            sqlx::query(stmt).execute(&mut *tx).await?;
        }
    }
    sqlx::query(
        "INSERT INTO search_outbox (entity, entity_id, op) SELECT 'result', id, 'upsert' FROM plugin_reports",
    )
    .execute(&mut *tx)
    .await?;
    // With nothing queued there is no outbox id to wait for: the rebuild is
    // complete as soon as it is requested (the reset still runs on the next drain).
    let target: Option<i64> = sqlx::query_scalar(
        "UPDATE search_state SET reindex_target_outbox_id = m.id, \
             reindex_completed_at = CASE WHEN m.id IS NULL THEN now() END \
         FROM (SELECT max(id) AS id FROM search_outbox) m \
         RETURNING reindex_target_outbox_id",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(target.unwrap_or(0))
}

fn entity_index(entity: &str) -> Option<SearchIndex> {
    match entity {
        "sample" => Some(SearchIndex::Samples),
        "task" => Some(SearchIndex::Tasks),
        "result" => Some(SearchIndex::Results),
        "indicator" => Some(SearchIndex::Indicators),
        _ => None,
    }
}

/// Coalesce drained outbox rows `(id, entity, entity_id, op)`: the latest row
/// per entity decides upsert or delete.
fn coalesce(rows: Vec<(i64, String, i64, String)>) -> Batch {
    let mut latest: HashMap<(SearchIndex, i64), (i64, bool)> = HashMap::new();
    for (id, entity, entity_id, op) in rows {
        let Some(index) = entity_index(&entity) else {
            warn!(entity, "search outbox: unknown entity");
            continue;
        };
        let delete = op == "delete";
        latest
            .entry((index, entity_id))
            .and_modify(|cur| {
                if id > cur.0 {
                    *cur = (id, delete);
                }
            })
            .or_insert((id, delete));
    }
    let mut batch = Batch::default();
    for ((index, entity_id), (_, delete)) in latest {
        let target = if delete {
            &mut batch.deletes
        } else {
            &mut batch.upserts
        };
        target.entry(index).or_default().push(entity_id);
    }
    for list in batch.upserts.values_mut().chain(batch.deletes.values_mut()) {
        list.sort_unstable();
    }
    batch
}

/// Drain up to `batch_size` outbox rows into `backend`.
///
/// Resets the backend first when a reindex asked for it. On failure the
/// drained rows are rolled back into the outbox.
///
/// Returns the number of outbox rows consumed.
///
/// # Errors
///
/// Any database or backend failure.
pub async fn drain_once(
    pool: &PgPool,
    backend: &dyn SearchBackend,
    batch_size: i64,
) -> Result<usize, SearchError> {
    // The reset flag is read under the state row lock in the dequeue
    // transaction: `request_reindex` takes the same lock, so a reindex cannot
    // commit between the check and the dequeue (its reset would wipe this batch).
    let mut tx = loop {
        let mut tx = pool.begin().await?;
        let needs_reset: Option<bool> =
            sqlx::query_scalar("SELECT needs_reset FROM search_state WHERE id = 1 FOR UPDATE")
                .fetch_optional(&mut *tx)
                .await?;
        if needs_reset != Some(true) {
            break tx;
        }
        tx.rollback().await?;
        backend.reset().await?;
        sqlx::query("UPDATE search_state SET needs_reset = false")
            .execute(pool)
            .await?;
    };
    let rows: Vec<(i64, String, i64, String)> = sqlx::query_as(
        "DELETE FROM search_outbox WHERE id IN \
           (SELECT id FROM search_outbox ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED) \
         RETURNING id, entity::text, entity_id, op::text",
    )
    .bind(batch_size)
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        tx.commit().await?;
        return Ok(0);
    }
    let count = rows.len();
    let batch = coalesce(rows);
    backend.apply(&mut tx, &batch).await?;
    sqlx::query(
        "UPDATE search_state SET reindex_completed_at = now(), reindex_target_outbox_id = NULL \
         WHERE reindex_target_outbox_id IS NOT NULL \
           AND NOT EXISTS (SELECT 1 FROM search_outbox o WHERE o.id <= search_state.reindex_target_outbox_id)",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(count)
}

/// Health of the background indexer, shared with the search service.
#[derive(Debug, Default)]
pub struct IndexerStatus {
    last_error: Mutex<Option<&'static str>>,
    ready: AtomicBool,
}

impl IndexerStatus {
    /// A status with no error that is not yet ready.
    pub fn new() -> Self {
        Self::default()
    }

    /// A client-safe summary of the last indexing error, if the most recent
    /// attempt failed; the full error is logged.
    pub fn last_error(&self) -> Option<&'static str> {
        *self
            .last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the backend has been prepared.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn set_error(&self, error: Option<&'static str>) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = error;
    }
}

const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// The backend created its storage empty: queue a full reindex unless one is
/// already pending (its reset and backfill cover the new storage).
async fn reindex_created(pool: &PgPool, backend: &dyn SearchBackend) -> Result<(), SearchError> {
    let needs_reset: Option<bool> =
        sqlx::query_scalar("SELECT needs_reset FROM search_state WHERE id = 1")
            .fetch_optional(pool)
            .await?;
    if needs_reset != Some(true) {
        request_reindex(pool, backend.kind()).await?;
        info!("search: index storage was created empty; full reindex requested");
    }
    Ok(())
}

/// Keep `backend` in sync with the outbox until `token` is cancelled.
pub async fn run_indexer(
    pool: PgPool,
    backend: Arc<dyn SearchBackend>,
    status: Arc<IndexerStatus>,
    token: CancellationToken,
) {
    let mut backoff = Duration::from_secs(1);
    // Whether the last attempt failed, so recovery is logged once.
    let mut failing = false;
    // Set once `ensure_ready` created storage; kept until the reindex is queued
    // so a failed request is retried (the storage no longer looks new then).
    let mut reindex_pending = false;
    loop {
        let result = async {
            if !status.is_ready() {
                reindex_pending |= backend.ensure_ready().await?;
                status.ready.store(true, Ordering::Release);
            }
            if reindex_pending {
                reindex_created(&pool, backend.as_ref()).await?;
                reindex_pending = false;
            }
            drain_once(&pool, backend.as_ref(), BATCH_SIZE).await
        }
        .await;
        if result.is_ok() {
            if std::mem::take(&mut failing) {
                info!("search backend reachable again");
            }
            status.set_error(None);
            backoff = Duration::from_secs(1);
        }
        let sleep = match result {
            Ok(0) => Some(Duration::from_secs(1)),
            Ok(_) => None,
            Err(e) => {
                let wait = backoff;
                error!(
                    error = %e,
                    retry_in_secs = wait.as_secs(),
                    "search indexer failed; retrying"
                );
                status.set_error(Some(e.summary()));
                failing = true;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                Some(wait)
            }
        };
        if token.is_cancelled() {
            break;
        }
        if let Some(wait) = sleep {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = token.cancelled() => break,
            }
        }
    }
    debug!("search indexer received shutdown");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_latest_op_per_entity() {
        let batch = coalesce(vec![
            (1, "sample".into(), 7, "upsert".into()),
            (3, "sample".into(), 7, "delete".into()),
            (2, "result".into(), 9, "upsert".into()),
            (4, "result".into(), 9, "upsert".into()),
            (5, "task".into(), 1, "delete".into()),
            (6, "task".into(), 1, "upsert".into()),
        ]);
        assert_eq!(batch.deletes[&SearchIndex::Samples], vec![7]);
        assert_eq!(batch.upserts[&SearchIndex::Results], vec![9]);
        assert_eq!(batch.upserts[&SearchIndex::Tasks], vec![1]);
        assert!(!batch.upserts.contains_key(&SearchIndex::Samples));
    }
}
