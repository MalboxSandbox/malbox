//! WASM plugin key/value store and rate windows against a real Postgres.
//! Gated on `MALBOX_TEST_DATABASE_URL`.

mod common;

use common::TestDb;
use malbox_database::repositories::plugin_store;
use time::OffsetDateTime;

#[tokio::test]
async fn rate_limit_counts_requests_per_window() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = &db.pool;
    let per_minute = [(2, 60)];
    assert_eq!(
        plugin_store::rate_acquire(pool, "p", &per_minute)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        plugin_store::rate_acquire(pool, "p", &per_minute)
            .await
            .unwrap(),
        None
    );
    let wait = plugin_store::rate_acquire(pool, "p", &per_minute)
        .await
        .unwrap()
        .expect("the third request in a minute is denied");
    assert!((1..=60).contains(&wait), "{wait}");
    assert_eq!(
        plugin_store::rate_acquire(pool, "other", &per_minute)
            .await
            .unwrap(),
        None,
        "windows are per plugin"
    );
    db.drop().await;
}

#[tokio::test]
async fn longest_exhausted_window_denies() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = &db.pool;
    let limits = [(2, 60), (3, 86_400)];
    assert_eq!(
        plugin_store::rate_acquire(pool, "p", &limits)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        plugin_store::rate_acquire(pool, "p", &limits)
            .await
            .unwrap(),
        None
    );
    // Start a fresh minute window: the day window keeps its two requests.
    sqlx::query(
        "update plugin_rate_windows set window_start = now() - interval '61 seconds' \
         where plugin = 'p' and window_secs = 60",
    )
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(
        plugin_store::rate_acquire(pool, "p", &limits)
            .await
            .unwrap(),
        None
    );
    let wait = plugin_store::rate_acquire(pool, "p", &limits)
        .await
        .unwrap()
        .expect("the fourth request of the day is denied");
    assert!(wait > 60, "the day window decides the wait: {wait}");
    let used: Vec<i32> = sqlx::query_scalar(
        "select used from plugin_rate_windows where plugin = 'p' order by window_secs",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(used, [1, 3], "a denied request charges no window");
    db.drop().await;
}

#[tokio::test]
async fn expired_values_are_not_returned() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = &db.pool;
    assert!(
        plugin_store::kv_put(pool, "p", "k", b"v", None, 10)
            .await
            .unwrap()
    );
    assert_eq!(
        plugin_store::kv_get(pool, "p", "k")
            .await
            .unwrap()
            .as_deref(),
        Some(&b"v"[..])
    );
    let past = OffsetDateTime::now_utc() - time::Duration::seconds(1);
    assert!(
        plugin_store::kv_put(pool, "p", "old", b"v", Some(past), 10)
            .await
            .unwrap()
    );
    assert_eq!(plugin_store::kv_get(pool, "p", "old").await.unwrap(), None);
    assert_eq!(plugin_store::kv_get(pool, "q", "k").await.unwrap(), None);
    db.drop().await;
}

#[tokio::test]
async fn key_quota_rejects_new_keys_only() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = &db.pool;
    assert!(
        plugin_store::kv_put(pool, "p", "a", b"1", None, 2)
            .await
            .unwrap()
    );
    assert!(
        plugin_store::kv_put(pool, "p", "b", b"1", None, 2)
            .await
            .unwrap()
    );
    assert!(
        !plugin_store::kv_put(pool, "p", "c", b"1", None, 2)
            .await
            .unwrap()
    );
    assert!(
        plugin_store::kv_put(pool, "p", "a", b"2", None, 2)
            .await
            .unwrap()
    );
    assert_eq!(
        plugin_store::kv_get(pool, "p", "a")
            .await
            .unwrap()
            .as_deref(),
        Some(&b"2"[..])
    );
    db.drop().await;
}

#[tokio::test]
async fn concurrent_new_keys_respect_quota() {
    const MAX_KEYS: i64 = 3;
    let Some(db) = TestDb::create().await else {
        return;
    };
    let puts: Vec<_> = (0..8)
        .map(|i| {
            let pool = db.pool.clone();
            tokio::spawn(async move {
                plugin_store::kv_put(&pool, "p", &format!("k{i}"), b"v", None, MAX_KEYS).await
            })
        })
        .collect();
    let mut stored = 0;
    for put in puts {
        if put.await.unwrap().unwrap() {
            stored += 1;
        }
    }
    let keys: i64 = sqlx::query_scalar("select count(*) from plugin_kv where plugin = 'p'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(keys, MAX_KEYS, "concurrent puts never exceed the quota");
    assert_eq!(stored, MAX_KEYS, "every accepted put is stored");
    db.drop().await;
}

#[tokio::test]
async fn purge_deletes_only_the_plugins_rows() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = &db.pool;
    let limits = [(1, 60)];
    for plugin in ["p", "q"] {
        assert!(
            plugin_store::kv_put(pool, plugin, "k", b"v", None, 10)
                .await
                .unwrap()
        );
        assert_eq!(
            plugin_store::rate_acquire(pool, plugin, &limits)
                .await
                .unwrap(),
            None
        );
    }
    plugin_store::purge(pool, "p").await.unwrap();
    assert_eq!(plugin_store::kv_get(pool, "p", "k").await.unwrap(), None);
    assert_eq!(
        plugin_store::rate_acquire(pool, "p", &limits)
            .await
            .unwrap(),
        None,
        "the purged plugin starts with fresh windows"
    );
    assert_eq!(
        plugin_store::kv_get(pool, "q", "k")
            .await
            .unwrap()
            .as_deref(),
        Some(&b"v"[..])
    );
    assert!(
        plugin_store::rate_acquire(pool, "q", &limits)
            .await
            .unwrap()
            .is_some(),
        "other plugins keep their windows"
    );
    db.drop().await;
}

#[tokio::test]
async fn sweep_deletes_expired_keys_of_every_plugin() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = &db.pool;
    let past = OffsetDateTime::now_utc() - time::Duration::seconds(1);
    let future = OffsetDateTime::now_utc() + time::Duration::hours(1);
    assert!(
        plugin_store::kv_put(pool, "q", "live", b"v", Some(future), 10)
            .await
            .unwrap()
    );
    assert!(
        plugin_store::kv_put(pool, "q", "forever", b"v", None, 10)
            .await
            .unwrap()
    );
    // Last: a put sweeps its own plugin's expired keys.
    assert!(
        plugin_store::kv_put(pool, "p", "old", b"v", Some(past), 10)
            .await
            .unwrap()
    );
    assert!(
        plugin_store::kv_put(pool, "q", "old", b"v", Some(past), 10)
            .await
            .unwrap()
    );
    assert_eq!(plugin_store::sweep_expired(pool).await.unwrap(), 2);
    let keys: Vec<String> = sqlx::query_scalar("select key from plugin_kv order by plugin, key")
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(keys, ["forever", "live"]);
    db.drop().await;
}
