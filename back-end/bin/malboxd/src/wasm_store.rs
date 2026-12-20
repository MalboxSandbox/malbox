//! The WASM plugins' key/value store and rate limits, kept in Postgres so
//! they survive restarts and are shared by every instance of a plugin.

use std::time::Duration;

use async_trait::async_trait;
use malbox_database::PgPool;
use malbox_database::repositories::plugin_store;
use malbox_plugin_core::manifest::RateLimit;
use malbox_plugin_wasm::{HostStore, StoreError};
use time::OffsetDateTime;

/// Keys one plugin may hold.
const MAX_KEYS: i64 = 10_000;

/// [`HostStore`] over the `plugin_kv` and `plugin_rate_windows` tables.
pub(crate) struct DbHostStore {
    pub(crate) db: PgPool,
}

#[async_trait]
impl HostStore for DbHostStore {
    async fn kv_get(&self, plugin: &str, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        plugin_store::kv_get(&self.db, plugin, key)
            .await
            .map_err(StoreError::new)
    }

    async fn kv_put(
        &self,
        plugin: &str,
        key: &str,
        value: &[u8],
        ttl: Option<Duration>,
    ) -> Result<bool, StoreError> {
        let expires_on = ttl
            .map(|ttl| {
                time::Duration::try_from(ttl)
                    .ok()
                    .and_then(|ttl| OffsetDateTime::now_utc().checked_add(ttl))
                    .ok_or_else(|| StoreError::new("ttl out of range"))
            })
            .transpose()?;
        plugin_store::kv_put(&self.db, plugin, key, value, expires_on, MAX_KEYS)
            .await
            .map_err(StoreError::new)
    }

    async fn rate_acquire(
        &self,
        plugin: &str,
        limits: &[RateLimit],
    ) -> Result<Option<u32>, StoreError> {
        let limits: Vec<(i32, i32)> = limits
            .iter()
            .map(|l| {
                // A count above `i32::MAX` can never be reached anyway.
                let count = i32::try_from(l.count).unwrap_or(i32::MAX);
                let window = i32::try_from(l.window_secs)
                    .map_err(|_| StoreError::new("rate window out of range"))?;
                Ok((count, window))
            })
            .collect::<Result<_, StoreError>>()?;
        let wait = plugin_store::rate_acquire(&self.db, plugin, &limits)
            .await
            .map_err(StoreError::new)?;
        Ok(wait.map(|secs| u32::try_from(secs).unwrap_or(u32::MAX)))
    }
}
