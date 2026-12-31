//! Fetching samples by hash from the fetch connectors.

use std::collections::HashMap;
use std::sync::Arc;

use malbox_database::outcome::ErrorCode;
use malbox_plugin_core::job_config;
use malbox_utils::hashing;
use serde_json::Value;
use tracing::warn;

use crate::OrchestratorHandle;
use crate::params::{SubmissionParams, resolve_plugin_params};
use crate::runner::JobRunError;

/// A sample a fetch connector returned, its digest checked.
#[derive(Debug)]
pub struct FetchedSample {
    /// The sample's bytes.
    pub data: Vec<u8>,
    /// Name of the connector that had it.
    pub connector: String,
}

/// No fetch connector returned the sample, and why.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FetchError {
    /// There is no fetch connector to ask.
    #[error("no fetch connector is installed")]
    NoConnector,
    /// The hash is not MD5, SHA-1 or SHA-256 hex.
    #[error("not an MD5, SHA-1 or SHA-256 hex digest: {0:?}")]
    InvalidHash(String),
    /// Every connector that answered failed; `name: error` joined with `; `.
    #[error("{0}")]
    Failed(String),
}

impl OrchestratorHandle {
    /// Ask the fetch connectors, highest priority first, for the sample with
    /// `hash` (hex MD5, SHA-1 or SHA-256, any case), and return the first
    /// one whose digest matches. `Ok(None)` when every connector answered
    /// that it does not have it.
    ///
    /// Each connector runs to completion even when the returned future is
    /// dropped, so its plugin instance is always given back.
    ///
    /// # Errors
    ///
    /// [`FetchError::InvalidHash`] for anything but such a digest;
    /// [`FetchError::NoConnector`] without fetch connectors;
    /// [`FetchError::Failed`] when none had it and at least one failed or
    /// returned a sample with another digest.
    pub async fn fetch_sample(&self, hash: &str) -> Result<Option<FetchedSample>, FetchError> {
        let hash = hash.trim().to_ascii_lowercase();
        if !matches!(hash.len(), 32 | 40 | 64) || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(FetchError::InvalidHash(hash));
        }
        let routing = self.routing();
        let fetchers = routing.fetchers();
        if fetchers.is_empty() {
            return Err(FetchError::NoConnector);
        }
        let mut errors = Vec::new();
        for spec in fetchers {
            let params = resolve_plugin_params(spec, &SubmissionParams::default());
            let config = HashMap::from([
                (job_config::FETCH_HASH.to_owned(), hash.clone()),
                (
                    job_config::PARAMS.to_owned(),
                    Value::Object(params).to_string(),
                ),
            ]);
            // Detached: a dropped request (client gone) must not abandon the
            // plugin instance in the middle of a run.
            let host = Arc::clone(&self.host);
            let owned = spec.clone();
            let result = tokio::spawn(async move { host.fetch(&owned, config).await })
                .await
                .unwrap_or_else(|e| {
                    Err(JobRunError::failed(
                        ErrorCode::Internal,
                        format!("fetch task failed: {e}"),
                    ))
                });
            match result {
                Ok(Some(data)) => {
                    let actual = digest(&data, hash.len());
                    if actual == hash {
                        return Ok(Some(FetchedSample {
                            data,
                            connector: spec.name.clone(),
                        }));
                    }
                    errors.push(format!(
                        "{}: returned a sample whose digest is {actual}",
                        spec.name
                    ));
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(connector = %spec.name, error = %e, "fetch connector failed");
                    errors.push(format!("{}: {e}", spec.name));
                }
            }
        }
        if errors.is_empty() {
            Ok(None)
        } else {
            Err(FetchError::Failed(errors.join("; ")))
        }
    }
}

/// The digest of `data` with the algorithm a `len`-digit hex hash names.
fn digest(data: &[u8], len: usize) -> String {
    match len {
        32 => hashing::get_md5(data),
        40 => hashing::get_sha1(data),
        _ => hashing::get_sha256(data),
    }
}
