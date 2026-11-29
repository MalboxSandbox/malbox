//! Search over samples, tasks and plugin results.
//!
//! Search indices are derived data: database triggers enqueue every change
//! in `search_outbox`, and a background indexer applies them to the active
//! [`SearchBackend`]. Switching backend is a full reindex.

pub mod backend;
pub mod cursor;
mod docs;
pub mod error;
pub mod fields;
pub mod hits;
pub mod index;
pub mod indexer;
pub mod opensearch;
pub mod pg;
pub mod query;
pub mod service;

use std::sync::Arc;

use malbox_config::{SearchBackendKind, SearchConfig};
use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::info;

pub use self::opensearch::OpenSearchBackend;
pub use backend::SearchBackend;
pub use error::SearchError;
pub use index::SearchIndex;
pub use indexer::{IndexerStatus, MAPPING_VERSION, drain_once, request_reindex, run_indexer};
pub use pg::PostgresBackend;
pub use service::{Capabilities, SearchService};

/// Build the configured backend, request a reindex when the stored index
/// state does not match it, and spawn the indexer.
///
/// The backend is not contacted here, so an unreachable search engine never
/// blocks startup; the indexer retries in the background.
///
/// # Errors
///
/// [`SearchError::Config`] for an unusable configuration and
/// [`SearchError::Database`] when the index state cannot be read or updated.
pub async fn start(
    cfg: &SearchConfig,
    pool: PgPool,
    token: CancellationToken,
) -> Result<(Arc<SearchService>, JoinHandle<()>), SearchError> {
    let backend: Arc<dyn SearchBackend> = match cfg.backend {
        SearchBackendKind::Postgres => Arc::new(PostgresBackend::new(
            pool.clone(),
            cfg.postgres.facet_window_days,
        )),
        SearchBackendKind::Opensearch => {
            let os = cfg.opensearch.as_ref().ok_or_else(|| {
                SearchError::Config("backend = \"opensearch\" requires [search.opensearch]".into())
            })?;
            Arc::new(OpenSearchBackend::new(os)?)
        }
        other => {
            return Err(SearchError::Config(format!(
                "search backend `{}` is not supported",
                other.as_str()
            )));
        }
    };
    let stored: Option<(String, i32)> =
        sqlx::query_as("SELECT backend, mapping_version FROM search_state WHERE id = 1")
            .fetch_optional(&pool)
            .await?;
    let stale = match &stored {
        None => true,
        Some((kind, version)) => kind != backend.kind().as_str() || *version != MAPPING_VERSION,
    };
    if stale {
        request_reindex(&pool, backend.kind()).await?;
        info!("search: full reindex requested");
    }
    let status = Arc::new(IndexerStatus::new());
    let service = Arc::new(SearchService::new(
        Arc::clone(&backend),
        pool.clone(),
        Arc::clone(&status),
    ));
    let join = tokio::spawn(run_indexer(pool, backend, status, token));
    Ok((service, join))
}
