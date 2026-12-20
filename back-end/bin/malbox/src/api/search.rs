//! Search backend status and maintenance endpoints.

use super::ApiClient;
use crate::error::Result;
use serde::Deserialize;

/// Subset of `GET /v1/search/capabilities` the CLI displays.
#[derive(Deserialize, Debug)]
pub(crate) struct SearchCapabilitiesInfo {
    /// Active backend: `postgres` or `opensearch`.
    pub backend: String,
    /// Index state: `ready`, `reindexing` or `degraded`.
    pub state: String,
    /// Queued index updates not yet applied.
    pub pending_updates: i64,
    /// Last indexer error, if the backend is degraded.
    pub last_error: Option<String>,
    /// Days covered by facet counts (`PostgreSQL` only).
    pub facet_window_days: Option<u32>,
    /// Whether the `pg_trgm` extension is installed (`PostgreSQL` only).
    pub trigram_index: Option<bool>,
}

/// Response of `POST /v1/search/reindex`.
#[derive(Deserialize, Debug)]
pub(crate) struct ReindexInfo {
    /// Outbox id the reindex completes at; 0 when there was nothing to index.
    pub reindex_target_outbox_id: i64,
}

impl ApiClient {
    /// Fetches the search backend status.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Http`](crate::error::CliError::Http) if the request fails or the
    /// response cannot be decoded, and [`CliError::Api`](crate::error::CliError::Api) if the
    /// daemon answers with an error status.
    pub(crate) async fn search_capabilities(&self) -> Result<SearchCapabilitiesInfo> {
        let response = self
            .client()?
            .get(self.url("/v1/search/capabilities"))
            .send()
            .await?;
        let response = self.check_response(response).await?;
        Ok(response.json().await?)
    }

    /// Queues a full rebuild of the search indices.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Http`](crate::error::CliError::Http) if the request fails or the
    /// response cannot be decoded, and [`CliError::Api`](crate::error::CliError::Api) if the
    /// daemon answers with an error status.
    pub(crate) async fn search_reindex(&self) -> Result<ReindexInfo> {
        let response = self
            .client()?
            .post(self.url("/v1/search/reindex"))
            .send()
            .await?;
        let response = self.check_response(response).await?;
        Ok(response.json().await?)
    }
}
