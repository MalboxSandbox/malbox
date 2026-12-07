//! Answers cached in the plugin's key/value store.

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Failure, kv, log};

/// Longest key the host stores, in bytes.
const MAX_KEY_BYTES: usize = 256;

/// The JSON value cached under `key`, else `fetch()`'s result, stored for
/// `ttl_secs`. A failed `fetch` is not cached.
///
/// `ttl_secs` of 0 or a key over 256 bytes skips the cache. A cached value
/// that no longer deserializes into `T` counts as a miss; a value the store
/// refuses (full, or over 1 MiB) is logged and not cached.
///
/// # Errors
///
/// `fetch`'s failure, or [`Failure::Transient`] when the store is
/// unavailable.
pub fn cached<T: Serialize + DeserializeOwned>(
    key: &str,
    ttl_secs: u32,
    fetch: impl FnOnce() -> Result<T, Failure>,
) -> Result<T, Failure> {
    if ttl_secs == 0 || key.len() > MAX_KEY_BYTES {
        return fetch();
    }
    if let Some(value) = kv::get(key)?.and_then(|bytes| serde_json::from_slice(&bytes).ok()) {
        return Ok(value);
    }
    let value = fetch()?;
    let stored = serde_json::to_vec(&value)
        .map_err(|e| e.to_string())
        .and_then(|bytes| kv::put(key, &bytes, Some(ttl_secs)).map_err(|e| format!("{e:?}")));
    if let Err(reason) = stored {
        log::warn(&format!("not caching {key}: {reason}"));
    }
    Ok(value)
}
