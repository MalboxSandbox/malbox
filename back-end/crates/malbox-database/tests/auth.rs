//! User, session, API key and audit repositories against a real Postgres.
//! Gated on `MALBOX_TEST_DATABASE_URL`.

mod common;

use common::TestDb;
use malbox_database::error::{AuthError, DatabaseError};
use malbox_database::repositories::api_keys::{self, NewApiKey};
use malbox_database::repositories::audit::{self, NewAuditEvent};
use malbox_database::repositories::sessions;
use malbox_database::repositories::users::{self, NewUser, NextLogin};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const IDLE_SECS: i64 = 7200;

async fn seed_user(pool: &PgPool, username: &str, roles: &[&str]) -> Uuid {
    let roles: Vec<String> = roles.iter().map(ToString::to_string).collect();
    let mut conn = pool.acquire().await.expect("acquire");
    users::insert_user(
        &mut conn,
        &NewUser {
            username,
            display_name: None,
            password_hash: "not-a-real-hash",
            password_change_required: false,
            roles: &roles,
        },
    )
    .await
    .expect("insert user")
    .id
}

fn in_one_day() -> OffsetDateTime {
    OffsetDateTime::now_utc() + Duration::days(1)
}

#[tokio::test]
async fn session_resolves_until_expired_or_idle() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let user = seed_user(&pool, "alice", &["viewer", "analyst"]).await;

    let live = sessions::insert_session(&pool, user, b"live", in_one_day(), Some("agent"))
        .await
        .unwrap();
    let principal = sessions::resolve_session(&pool, b"live", IDLE_SECS)
        .await
        .unwrap()
        .expect("live session resolves");
    assert_eq!(principal.session_id, live);
    assert_eq!(principal.user_id, user);
    assert_eq!(principal.username, "alice");
    assert_eq!(principal.roles, ["analyst", "viewer"], "roles are sorted");
    assert!(
        sessions::resolve_session(&pool, b"other", IDLE_SECS)
            .await
            .unwrap()
            .is_none(),
        "unknown token"
    );

    sessions::insert_session(
        &pool,
        user,
        b"expired",
        OffsetDateTime::now_utc() - Duration::seconds(1),
        None,
    )
    .await
    .unwrap();
    assert!(
        sessions::resolve_session(&pool, b"expired", IDLE_SECS)
            .await
            .unwrap()
            .is_none(),
        "past absolute expiry"
    );

    let idle = sessions::insert_session(&pool, user, b"idle", in_one_day(), None)
        .await
        .unwrap();
    sqlx::query("update sessions set last_seen_on = now() - interval '3 hours' where id = $1")
        .bind(idle)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        sessions::resolve_session(&pool, b"idle", IDLE_SECS)
            .await
            .unwrap()
            .is_none(),
        "idle longer than the timeout"
    );
    sessions::touch_session(&pool, idle).await.unwrap();
    assert!(
        sessions::resolve_session(&pool, b"idle", IDLE_SECS)
            .await
            .unwrap()
            .is_some(),
        "touching restarts the idle timer"
    );

    db.drop().await;
}

#[tokio::test]
async fn session_rotation_purge_and_disable() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let user = seed_user(&pool, "alice", &["analyst"]).await;
    let live = sessions::insert_session(&pool, user, b"live", in_one_day(), None)
        .await
        .unwrap();
    sessions::insert_session(&pool, user, b"other", in_one_day(), None)
        .await
        .unwrap();
    sessions::insert_session(
        &pool,
        user,
        b"expired",
        OffsetDateTime::now_utc() - Duration::seconds(1),
        None,
    )
    .await
    .unwrap();

    sessions::rotate_session(&mut pool.acquire().await.unwrap(), live, b"rotated")
        .await
        .unwrap();
    assert!(
        sessions::resolve_session(&pool, b"live", IDLE_SECS)
            .await
            .unwrap()
            .is_none(),
        "the old token stops working after rotation"
    );
    assert!(
        sessions::resolve_session(&pool, b"rotated", IDLE_SECS)
            .await
            .unwrap()
            .is_some()
    );

    assert_eq!(
        sessions::purge_expired_sessions(&pool, IDLE_SECS)
            .await
            .unwrap(),
        1,
        "only the expired session is purged"
    );
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        sessions::delete_sessions_for_user(&mut conn, user, Some(live))
            .await
            .unwrap(),
        1,
        "every session but the excepted one"
    );
    assert!(
        sessions::resolve_session(&pool, b"rotated", IDLE_SECS)
            .await
            .unwrap()
            .is_some()
    );

    users::disable_user(&mut conn, user).await.unwrap();
    assert!(
        sessions::resolve_session(&pool, b"rotated", IDLE_SECS)
            .await
            .unwrap()
            .is_none(),
        "disabling ends the user's sessions"
    );
    users::enable_user(&mut conn, user).await.unwrap();
    drop(conn);
    sessions::insert_session(&pool, user, b"again", in_one_day(), None)
        .await
        .unwrap();
    sqlx::query("update users set disabled_at = now() where id = $1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        sessions::resolve_session(&pool, b"again", IDLE_SECS)
            .await
            .unwrap()
            .is_none(),
        "a session of a disabled user does not resolve even if its row survives"
    );

    db.drop().await;
}

#[tokio::test]
async fn api_key_names_are_unique_per_user() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let user = seed_user(&pool, "alice", &["analyst"]).await;
    let other = seed_user(&pool, "bob", &["viewer"]).await;
    let mut conn = pool.acquire().await.unwrap();
    api_keys::insert_api_key(
        &mut conn,
        &NewApiKey {
            user_id: user,
            name: "ci",
            token_hash: b"key-1",
            token_prefix: "mbx_12345678",
            permissions: None,
            expires_on: None,
        },
    )
    .await
    .unwrap();

    let duplicate = api_keys::insert_api_key(
        &mut conn,
        &NewApiKey {
            user_id: user,
            name: "ci",
            token_hash: b"key-2",
            token_prefix: "mbx_12345678",
            permissions: None,
            expires_on: None,
        },
    )
    .await;
    assert!(
        matches!(duplicate, Err(DatabaseError::Auth(AuthError::KeyNameTaken))),
        "{duplicate:?}"
    );
    api_keys::insert_api_key(
        &mut conn,
        &NewApiKey {
            user_id: other,
            name: "ci",
            token_hash: b"key-3",
            token_prefix: "mbx_12345678",
            permissions: None,
            expires_on: None,
        },
    )
    .await
    .expect("key names are unique per user, not globally");

    drop(conn);
    db.drop().await;
}

#[tokio::test]
async fn deleting_api_keys_for_user_leaves_other_users_keys() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let alice = seed_user(&pool, "alice", &["analyst"]).await;
    let bob = seed_user(&pool, "bob", &["analyst"]).await;
    let mut conn = pool.acquire().await.unwrap();
    for (user_id, name, token_hash) in [
        (alice, "ci", b"key-a1"),
        (alice, "laptop", b"key-a2"),
        (bob, "ci", b"key-b1"),
    ] {
        api_keys::insert_api_key(
            &mut conn,
            &NewApiKey {
                user_id,
                name,
                token_hash,
                token_prefix: "mbx_12345678",
                permissions: None,
                expires_on: None,
            },
        )
        .await
        .unwrap();
    }

    let deleted = api_keys::delete_api_keys_for_user(&mut conn, alice)
        .await
        .unwrap();
    assert_eq!(deleted, 2);
    assert!(
        api_keys::fetch_api_keys_for_user(&pool, alice)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        api_keys::fetch_api_keys_for_user(&pool, bob)
            .await
            .unwrap()
            .len(),
        1
    );

    drop(conn);
    db.drop().await;
}

#[tokio::test]
async fn api_key_resolves_until_expired_disabled_or_deleted() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let user = seed_user(&pool, "alice", &["analyst"]).await;
    let other = seed_user(&pool, "bob", &["viewer"]).await;
    let scoped = vec!["task:read".to_string()];
    let mut conn = pool.acquire().await.unwrap();

    let key = api_keys::insert_api_key(
        &mut conn,
        &NewApiKey {
            user_id: user,
            name: "ci",
            token_hash: b"key-1",
            token_prefix: "mbx_12345678",
            permissions: Some(&scoped),
            expires_on: Some(in_one_day()),
        },
    )
    .await
    .unwrap();
    assert_eq!(key.permissions.as_deref(), Some(scoped.as_slice()));
    assert!(key.last_used_on.is_none());

    let principal = api_keys::resolve_api_key(&pool, b"key-1")
        .await
        .unwrap()
        .expect("live key resolves");
    assert_eq!(principal.key_id, key.id);
    assert_eq!(principal.username, "alice");
    assert_eq!(principal.roles, ["analyst"]);
    assert_eq!(principal.permissions.as_deref(), Some(scoped.as_slice()));

    api_keys::insert_api_key(
        &mut conn,
        &NewApiKey {
            user_id: user,
            name: "old",
            token_hash: b"key-expired",
            token_prefix: "mbx_12345678",
            permissions: None,
            expires_on: Some(OffsetDateTime::now_utc() - Duration::seconds(1)),
        },
    )
    .await
    .unwrap();
    assert!(
        api_keys::resolve_api_key(&pool, b"key-expired")
            .await
            .unwrap()
            .is_none(),
        "expired key"
    );

    api_keys::touch_api_key(&pool, key.id).await.unwrap();
    let listed = api_keys::fetch_api_keys_for_user(&pool, user)
        .await
        .unwrap();
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .any(|k| k.id == key.id && k.last_used_on.is_some())
    );

    assert!(
        !api_keys::delete_api_key(&pool, key.id, other)
            .await
            .unwrap(),
        "another user cannot delete the key"
    );

    users::disable_user(&mut conn, user).await.unwrap();
    assert!(
        api_keys::resolve_api_key(&pool, b"key-1")
            .await
            .unwrap()
            .is_none(),
        "key of a disabled user"
    );
    users::enable_user(&mut conn, user).await.unwrap();
    assert!(
        api_keys::resolve_api_key(&pool, b"key-1")
            .await
            .unwrap()
            .is_some()
    );
    assert!(api_keys::delete_api_key(&pool, key.id, user).await.unwrap());
    assert!(
        api_keys::resolve_api_key(&pool, b"key-1")
            .await
            .unwrap()
            .is_none(),
        "deleted key"
    );

    drop(conn);
    db.drop().await;
}

#[tokio::test]
async fn users_roles_and_admin_count() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let admin = seed_user(&pool, "root", &["admin"]).await;
    let second = seed_user(&pool, "second", &["admin", "viewer"]).await;
    seed_user(&pool, "viewer", &["viewer"]).await;
    assert_eq!(users::count_users(&pool).await.unwrap(), 3);

    let mut conn = pool.acquire().await.unwrap();
    let taken = users::insert_user(
        &mut conn,
        &NewUser {
            username: "root",
            display_name: None,
            password_hash: "x",
            password_change_required: true,
            roles: &[],
        },
    )
    .await;
    assert!(
        matches!(taken, Err(DatabaseError::Auth(AuthError::UsernameTaken))),
        "{taken:?}"
    );
    let invalid = users::insert_user(
        &mut conn,
        &NewUser {
            username: "Not Valid",
            display_name: None,
            password_hash: "x",
            password_change_required: true,
            roles: &[],
        },
    )
    .await;
    assert!(
        matches!(
            invalid,
            Err(DatabaseError::Auth(AuthError::QueryFailed { .. }))
        ),
        "the schema rejects malformed usernames: {invalid:?}"
    );

    assert_eq!(users::count_enabled_admins(&mut conn).await.unwrap(), 2);
    users::set_user_roles(&mut conn, second, &["viewer".to_string()])
        .await
        .unwrap();
    assert_eq!(users::count_enabled_admins(&mut conn).await.unwrap(), 1);
    users::disable_user(&mut conn, admin).await.unwrap();
    assert_eq!(users::count_enabled_admins(&mut conn).await.unwrap(), 0);
    users::enable_user(&mut conn, admin).await.unwrap();

    users::set_password(&mut conn, second, "new-hash", NextLogin::MustChangePassword)
        .await
        .unwrap();
    users::set_user_display_name(&mut conn, second, Some("Second"))
        .await
        .unwrap();
    drop(conn);

    let fetched = users::fetch_user_by_username(&pool, "second")
        .await
        .unwrap()
        .expect("user exists");
    assert_eq!(fetched.id, second);
    assert_eq!(fetched.roles, ["viewer"]);
    assert_eq!(fetched.password_hash.as_deref(), Some("new-hash"));
    assert!(fetched.password_change_required);
    assert_eq!(fetched.display_name.as_deref(), Some("Second"));
    assert!(
        !format!("{fetched:?}").contains("new-hash"),
        "Debug must not print the password hash"
    );

    let names: Vec<String> = users::fetch_users(&pool)
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.username)
        .collect();
    assert_eq!(names, ["root", "second", "viewer"], "ordered by username");
    assert!(
        users::fetch_user(&pool, Uuid::new_v4())
            .await
            .unwrap()
            .is_none()
    );

    db.drop().await;
}

#[tokio::test]
async fn audit_page_filters_and_paginates_newest_first() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let pool = db.pool.clone();
    let user = seed_user(&pool, "alice", &["admin"]).await;
    for (action, actor) in [
        ("auth.login", Some("alice")),
        ("user.created", Some("alice")),
        ("user_created", Some("alice")),
        ("user.updated", Some("bob")),
        ("auth.login_failed", None),
    ] {
        audit::record(
            &pool,
            &NewAuditEvent {
                actor_id: actor.filter(|a| *a == "alice").map(|_| user),
                actor,
                credential: "session",
                action,
                target: Some("user:1"),
                detail: serde_json::json!({ "n": 1 }),
            },
        )
        .await
        .unwrap();
    }

    let all = audit::fetch_audit_page(&pool, None, 50, None, None)
        .await
        .unwrap();
    let actions: Vec<&str> = all.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(
        actions,
        [
            "auth.login_failed",
            "user.updated",
            "user_created",
            "user.created",
            "auth.login"
        ],
        "newest first"
    );
    assert_eq!(all[0].detail, serde_json::json!({ "n": 1 }));

    let page = audit::fetch_audit_page(&pool, None, 2, None, None)
        .await
        .unwrap();
    let next = audit::fetch_audit_page(&pool, Some(page[1].id), 2, None, None)
        .await
        .unwrap();
    assert_eq!(next[0].action, "user_created", "cursor is exclusive");

    let user_events = audit::fetch_audit_page(&pool, None, 50, Some("user."), None)
        .await
        .unwrap();
    let actions: Vec<&str> = user_events.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(
        actions,
        ["user.updated", "user.created"],
        "the prefix is literal, not a pattern"
    );

    let underscore = audit::fetch_audit_page(&pool, None, 50, Some("user_"), None)
        .await
        .unwrap();
    let actions: Vec<&str> = underscore.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["user_created"], "`_` is not a wildcard");
    let percent = audit::fetch_audit_page(&pool, None, 50, Some("%"), None)
        .await
        .unwrap();
    assert!(percent.is_empty(), "`%` is not a wildcard");

    let by_actor = audit::fetch_audit_page(&pool, None, 50, Some("user."), Some("bob"))
        .await
        .unwrap();
    assert_eq!(by_actor.len(), 1);
    assert_eq!(by_actor[0].action, "user.updated");

    db.drop().await;
}
