//! `plugin_kv` and `plugin_rate_windows`: the persistent key/value store and
//! the fixed rate-limit windows of WASM plugins, shared by all instances of a
//! plugin.

use crate::error::{PluginStoreError, Result};
use sqlx::PgPool;
use time::OffsetDateTime;

fn fetch_err(target: String, source: sqlx::Error) -> crate::error::DatabaseError {
    PluginStoreError::FetchFailed { target, source }.into()
}

fn update_err(target: String, source: sqlx::Error) -> crate::error::DatabaseError {
    PluginStoreError::UpdateFailed { target, source }.into()
}

/// The live value of `plugin`'s `key`, if any.
///
/// # Errors
///
/// Returns [`PluginStoreError::FetchFailed`] when the query fails.
pub async fn kv_get(pool: &PgPool, plugin: &str, key: &str) -> Result<Option<Vec<u8>>> {
    sqlx::query_scalar::<_, Vec<u8>>(
        "select value from plugin_kv where plugin = $1 and key = $2 \
         and (expires_on is null or expires_on > now())",
    )
    .bind(plugin)
    .bind(key)
    .fetch_optional(pool)
    .await
    .map_err(|e| fetch_err(format!("key {key} of plugin {plugin}"), e))
}

/// Store `value` under `plugin`'s `key`, expiring at `expires_on` when set.
/// Expired keys of the plugin are deleted first. Returns `false`, storing
/// nothing, when `key` is new and the plugin already holds `max_keys` keys.
///
/// # Errors
///
/// Returns [`PluginStoreError::UpdateFailed`] when a statement fails.
pub async fn kv_put(
    pool: &PgPool,
    plugin: &str,
    key: &str,
    value: &[u8],
    expires_on: Option<OffsetDateTime>,
    max_keys: i64,
) -> Result<bool> {
    let err = |e| update_err(format!("key {key} of plugin {plugin}"), e);
    let mut tx = pool.begin().await.map_err(err)?;
    // Serialize the plugin's puts: under READ COMMITTED, concurrent puts of
    // distinct new keys would each count below `max_keys` and all insert.
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(plugin)
        .execute(&mut *tx)
        .await
        .map_err(err)?;
    sqlx::query("delete from plugin_kv where plugin = $1 and expires_on <= now()")
        .bind(plugin)
        .execute(&mut *tx)
        .await
        .map_err(err)?;
    let exists: bool =
        sqlx::query_scalar("select exists(select 1 from plugin_kv where plugin = $1 and key = $2)")
            .bind(plugin)
            .bind(key)
            .fetch_one(&mut *tx)
            .await
            .map_err(err)?;
    if !exists {
        let keys: i64 = sqlx::query_scalar("select count(*) from plugin_kv where plugin = $1")
            .bind(plugin)
            .fetch_one(&mut *tx)
            .await
            .map_err(err)?;
        if keys >= max_keys {
            tx.rollback().await.map_err(err)?;
            return Ok(false);
        }
    }
    sqlx::query(
        "insert into plugin_kv (plugin, key, value, expires_on) values ($1, $2, $3, $4) \
         on conflict (plugin, key) do update set value = excluded.value, \
         expires_on = excluded.expires_on",
    )
    .bind(plugin)
    .bind(key)
    .bind(value)
    .bind(expires_on)
    .execute(&mut *tx)
    .await
    .map_err(err)?;
    tx.commit().await.map_err(err)?;
    Ok(true)
}

/// Count one request of `plugin` against every `(count, window_secs)` limit.
///
/// Each limit has a fixed window starting at its first request. Returns
/// `None` when every window had room (each is charged), else, charging
/// nothing, the seconds until the last exhausted window ends (at least 1).
///
/// # Errors
///
/// Returns [`PluginStoreError::UpdateFailed`] when a statement fails.
pub async fn rate_acquire(
    pool: &PgPool,
    plugin: &str,
    limits: &[(i32, i32)],
) -> Result<Option<i64>> {
    let err = |e| update_err(format!("rate windows of plugin {plugin}"), e);
    // Same lock order in every transaction, so concurrent calls cannot
    // deadlock.
    let mut limits = limits.to_vec();
    limits.sort_by_key(|&(_, window)| window);
    let mut tx = pool.begin().await.map_err(err)?;
    let mut wait: Option<i64> = None;
    for &(count, window) in &limits {
        let (used, left): (i32, i64) = sqlx::query_as(
            "insert into plugin_rate_windows (plugin, window_secs, window_start, used) \
             values ($1, $2, now(), 0) \
             on conflict (plugin, window_secs) do update set \
               window_start = case when plugin_rate_windows.window_start \
                 + make_interval(secs => plugin_rate_windows.window_secs) <= now() \
                 then now() else plugin_rate_windows.window_start end, \
               used = case when plugin_rate_windows.window_start \
                 + make_interval(secs => plugin_rate_windows.window_secs) <= now() \
                 then 0 else plugin_rate_windows.used end \
             returning used, ceil(extract(epoch from \
               window_start + make_interval(secs => window_secs) - now()))::bigint",
        )
        .bind(plugin)
        .bind(window)
        .fetch_one(&mut *tx)
        .await
        .map_err(err)?;
        if used >= count {
            let left = left.max(1);
            wait = Some(wait.map_or(left, |w| w.max(left)));
        }
    }
    if wait.is_some() {
        tx.rollback().await.map_err(err)?;
        return Ok(wait);
    }
    let windows: Vec<i32> = limits.iter().map(|&(_, window)| window).collect();
    sqlx::query(
        "update plugin_rate_windows set used = used + 1 \
         where plugin = $1 and window_secs = any($2)",
    )
    .bind(plugin)
    .bind(&windows)
    .execute(&mut *tx)
    .await
    .map_err(err)?;
    tx.commit().await.map_err(err)?;
    Ok(None)
}

/// Delete every key and rate window of `plugin`, for a plugin that was
/// uninstalled.
///
/// # Errors
///
/// Returns [`PluginStoreError::UpdateFailed`] when a statement fails.
pub async fn purge(pool: &PgPool, plugin: &str) -> Result<()> {
    let err = |e| update_err(format!("store of plugin {plugin}"), e);
    let mut tx = pool.begin().await.map_err(err)?;
    sqlx::query("delete from plugin_kv where plugin = $1")
        .bind(plugin)
        .execute(&mut *tx)
        .await
        .map_err(err)?;
    sqlx::query("delete from plugin_rate_windows where plugin = $1")
        .bind(plugin)
        .execute(&mut *tx)
        .await
        .map_err(err)?;
    tx.commit().await.map_err(err)
}

/// Delete the expired keys of every plugin. Returns how many were deleted.
///
/// # Errors
///
/// Returns [`PluginStoreError::UpdateFailed`] when the statement fails.
pub async fn sweep_expired(pool: &PgPool) -> Result<u64> {
    sqlx::query("delete from plugin_kv where expires_on <= now()")
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
        .map_err(|e| update_err("expired plugin keys".to_owned(), e))
}
