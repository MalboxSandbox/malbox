//! The plugin's key/value store, shared by all its instances and kept
//! across jobs and restarts. Keys up to 256 bytes, values up to 1 MiB, at
//! most 10 000 live keys per plugin. There is no delete: put the key with a
//! `ttl_secs` of 0 to expire it at once.

use crate::Failure;
use crate::bindings::malbox::plugin::host;

/// The value of `key`, if set and not expired.
///
/// # Errors
///
/// [`Failure::Transient`] when the store is unavailable, so a plugin that
/// uses the store to avoid repeating work retries instead of repeating it;
/// [`Failure::Failed`] for an oversized key.
pub fn get(key: &str) -> Result<Option<Vec<u8>>, Failure> {
    host::kv_get(key).map_err(|reason| Failure::retry(0, reason))
}

/// Set `key` to `value`, expiring after `ttl_secs` when given.
///
/// # Errors
///
/// [`Failure::Failed`] for an oversized key or value, a full store (10 000
/// keys) or an unavailable store.
pub fn put(key: &str, value: &[u8], ttl_secs: Option<u32>) -> Result<(), Failure> {
    host::kv_put(key, value, ttl_secs).map_err(Failure::Failed)
}
