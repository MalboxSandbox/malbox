//! Persistent state shared by every instance of a plugin: its key/value
//! store and its rate-limit windows.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;

use malbox_plugin_core::manifest::RateLimit;

/// Keys a plugin may hold in [`MemoryStore`].
const MEMORY_STORE_MAX_KEYS: usize = 10_000;

/// A [`HostStore`] could not complete an operation; wraps the backend's error.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct StoreError(Box<dyn std::error::Error + Send + Sync>);

impl StoreError {
    /// Wrap the backend error `source`.
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self(source.into())
    }
}

/// Where the host keeps a plugin's key/value pairs and rate-limit windows.
#[async_trait]
pub trait HostStore: Send + Sync {
    /// The live value of `key`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the backend fails.
    async fn kv_get(&self, plugin: &str, key: &str) -> Result<Option<Vec<u8>>, StoreError>;

    /// Store `value` under `key`, expiring after `ttl` when set. `Ok(false)`
    /// when the plugin's key quota is full.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the backend fails.
    async fn kv_put(
        &self,
        plugin: &str,
        key: &str,
        value: &[u8],
        ttl: Option<Duration>,
    ) -> Result<bool, StoreError>;

    /// `Ok(None)`: one request counted against every limit. `Ok(Some(secs))`:
    /// denied, retry after `secs`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the backend fails.
    async fn rate_acquire(
        &self,
        plugin: &str,
        limits: &[RateLimit],
    ) -> Result<Option<u32>, StoreError>;
}

/// Values by `(plugin, key)`, with their expiry.
type KvMap = HashMap<(String, String), (Vec<u8>, Option<Instant>)>;

/// In-process [`HostStore`] with the same semantics as the daemon's database
/// store, for tests: fixed windows starting at the first request, at most
/// 10 000 keys per plugin.
#[derive(Debug, Default)]
pub struct MemoryStore {
    kv: Mutex<KvMap>,
    windows: Mutex<HashMap<(String, u32), (Instant, u32)>>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl HostStore for MemoryStore {
    async fn kv_get(&self, plugin: &str, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let kv = self.kv.lock().expect("memory store lock poisoned");
        let now = Instant::now();
        Ok(kv
            .get(&(plugin.to_owned(), key.to_owned()))
            .filter(|(_, expires)| expires.is_none_or(|at| at > now))
            .map(|(value, _)| value.clone()))
    }

    async fn kv_put(
        &self,
        plugin: &str,
        key: &str,
        value: &[u8],
        ttl: Option<Duration>,
    ) -> Result<bool, StoreError> {
        let mut kv = self.kv.lock().expect("memory store lock poisoned");
        let now = Instant::now();
        kv.retain(|(p, _), (_, expires)| p != plugin || expires.is_none_or(|at| at > now));
        let id = (plugin.to_owned(), key.to_owned());
        if !kv.contains_key(&id)
            && kv.keys().filter(|(p, _)| p == plugin).count() >= MEMORY_STORE_MAX_KEYS
        {
            return Ok(false);
        }
        kv.insert(id, (value.to_vec(), ttl.map(|ttl| now + ttl)));
        Ok(true)
    }

    async fn rate_acquire(
        &self,
        plugin: &str,
        limits: &[RateLimit],
    ) -> Result<Option<u32>, StoreError> {
        let mut windows = self.windows.lock().expect("memory store lock poisoned");
        let now = Instant::now();
        let mut wait: Option<u32> = None;
        for limit in limits {
            let length = Duration::from_secs(u64::from(limit.window_secs));
            let window = windows
                .entry((plugin.to_owned(), limit.window_secs))
                .or_insert((now, 0));
            if now >= window.0 + length {
                *window = (now, 0);
            }
            if window.1 >= limit.count {
                let left = (window.0 + length).saturating_duration_since(now);
                let secs = u32::try_from(left.as_secs()).unwrap_or(u32::MAX).max(1);
                wait = Some(wait.map_or(secs, |w| w.max(secs)));
            }
        }
        if wait.is_some() {
            return Ok(wait);
        }
        for limit in limits {
            if let Some(window) = windows.get_mut(&(plugin.to_owned(), limit.window_secs)) {
                window.1 += 1;
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rate_limit_denies_once_a_window_is_used_up() {
        let store = MemoryStore::new();
        let limits = [
            RateLimit {
                count: 2,
                window_secs: 60,
            },
            RateLimit {
                count: 3,
                window_secs: 86_400,
            },
        ];
        let acquire = |plugin| store.rate_acquire(plugin, &limits);
        assert_eq!(acquire("p").await.expect("acquire"), None);
        assert_eq!(acquire("p").await.expect("acquire"), None);
        let wait = acquire("p").await.expect("acquire").expect("denied");
        assert!((1..=60).contains(&wait), "{wait}");
        assert_eq!(acquire("other").await.expect("acquire"), None);
    }

    #[tokio::test]
    async fn expired_values_are_gone() {
        let store = MemoryStore::new();
        let put = |key, ttl| store.kv_put("p", key, b"v", ttl);
        assert!(put("k", None).await.expect("put"));
        assert_eq!(
            store.kv_get("p", "k").await.expect("get"),
            Some(b"v".to_vec())
        );
        assert!(put("t", Some(Duration::ZERO)).await.expect("put"));
        assert_eq!(store.kv_get("p", "t").await.expect("get"), None);
        assert_eq!(store.kv_get("q", "k").await.expect("get"), None);
    }
}
