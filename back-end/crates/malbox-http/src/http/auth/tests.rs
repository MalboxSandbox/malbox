//! Authentication end to end: the auth routes behind the `authenticate`
//! middleware, against a real Postgres. Gated on `MALBOX_TEST_DATABASE_URL`.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::LazyLock;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::middleware;
use http_body_util::BodyExt;
use malbox_database::PgPool;
use malbox_database::repositories::tasks::TaskVisibility;
use malbox_database::repositories::users::{self, NewUser, NextLogin};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use super::authenticate::authenticate;
use super::testdb::TestDb;
use super::{AuthSettings, AuthState};

const PASSWORD: &str = "correct horse battery";
const NEW_PASSWORD: &str = "staple battery horse";

/// Argon2 is slow in debug builds: hash the shared test password once.
static PASSWORD_HASH: LazyLock<String> =
    LazyLock::new(|| malbox_auth::hash_password(PASSWORD).expect("hash"));

fn settings() -> AuthSettings {
    AuthSettings {
        cookie_name: "malbox_session",
        cookie_secure: false,
        session_idle: Duration::from_secs(7200),
        session_absolute: Duration::from_hours(24),
        default_visibility: TaskVisibility::Private,
        allow_registration: false,
    }
}

fn auth_state(pool: &PgPool) -> AuthState {
    AuthState::new(pool.clone(), settings())
}

/// An app whose `[auth] allow_registration` is on.
fn registering_app(pool: &PgPool) -> Router {
    app(&AuthState::new(
        pool.clone(),
        AuthSettings {
            allow_registration: true,
            ..settings()
        },
    ))
}

async fn register(app: &Router, body: Value) -> Reply {
    call(
        app,
        Method::POST,
        "/v1/auth/register",
        Cred::None,
        Some(body),
    )
    .await
}

/// The pending registration requests, as the admin session `cookie` lists them.
async fn pending_registrations(app: &Router, cookie: &str) -> Vec<Value> {
    let reply = call(
        app,
        Method::GET,
        "/v1/registrations",
        Cred::Cookie(cookie),
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply.body.as_array().expect("array").clone()
}

/// The auth, user and audit routes, wired like `serve` wires the API, with
/// every request coming from one client address.
fn app(auth: &AuthState) -> Router {
    super::routes::<AuthState>()
        .merge(crate::http::users::routes())
        .merge(crate::http::registrations::routes())
        .merge(crate::http::audit::routes())
        .into_router()
        .route_layer(middleware::from_fn_with_state(auth.clone(), authenticate))
        .with_state(auth.clone())
        .layer(MockConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 1))))
}

async fn seed_user(pool: &PgPool, username: &str, roles: &[&str]) -> Uuid {
    seed_user_with(pool, username, roles, NextLogin::Normal).await
}

async fn seed_user_with(
    pool: &PgPool,
    username: &str,
    roles: &[&str],
    next_login: NextLogin,
) -> Uuid {
    let roles: Vec<String> = roles.iter().map(ToString::to_string).collect();
    let mut conn = pool.acquire().await.expect("acquire");
    users::insert_user(
        &mut conn,
        &NewUser {
            username,
            display_name: None,
            password_hash: &PASSWORD_HASH,
            password_change_required: next_login == NextLogin::MustChangePassword,
            roles: &roles,
        },
    )
    .await
    .expect("insert user")
    .id
}

/// The credential a test request carries.
#[derive(Clone, Copy)]
enum Cred<'a> {
    None,
    /// A `name=value` cookie pair, sent like a same-origin browser page does.
    Cookie(&'a str),
    /// A cookie pair with an explicit `Sec-Fetch-Site` value, or none at all.
    CookieFrom(&'a str, Option<&'a str>),
    Bearer(&'a str),
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    /// The `name=value` pair of the `Set-Cookie` header.
    fn cookie(&self) -> String {
        let set = self.headers[SET_COOKIE].to_str().expect("ascii cookie");
        set.split(';').next().expect("cookie pair").to_string()
    }
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    cred: Cred<'_>,
    body: Option<Value>,
) -> Reply {
    let mut req = Request::builder().method(method).uri(path);
    match cred {
        Cred::None => {}
        Cred::Cookie(pair) => {
            req = req
                .header(COOKIE, pair)
                .header("sec-fetch-site", "same-origin");
        }
        Cred::CookieFrom(pair, site) => {
            req = req.header(COOKIE, pair);
            if let Some(site) = site {
                req = req.header("sec-fetch-site", site);
            }
        }
        Cred::Bearer(token) => req = req.header(AUTHORIZATION, format!("Bearer {token}")),
    }
    let req = match body {
        Some(body) => req
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => req.body(Body::empty()),
    }
    .expect("request");
    send(app, req).await
}

/// Run `req` through `app`; a body that is not JSON reads as `Null`.
async fn send(app: &Router, req: Request<Body>) -> Reply {
    let response = app.clone().oneshot(req).await.expect("infallible");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    Reply {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

async fn login_as(app: &Router, username: &str, password: &str, site: Option<&str>) -> Reply {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json");
    if let Some(site) = site {
        req = req.header("sec-fetch-site", site);
    }
    let req = req
        .body(Body::from(
            json!({ "username": username, "password": password }).to_string(),
        ))
        .expect("request");
    send(app, req).await
}

/// Log in from a same-origin page and return the session cookie pair.
async fn login(app: &Router, username: &str) -> String {
    let reply = login_as(app, username, PASSWORD, Some("same-origin")).await;
    assert_eq!(reply.status, StatusCode::OK, "login of {username}");
    reply.cookie()
}

async fn me(app: &Router, cred: Cred<'_>) -> Reply {
    call(app, Method::GET, "/v1/auth/me", cred, None).await
}

/// Create an API key over the session `cookie` and return its token.
async fn create_key(app: &Router, cookie: &str, body: Value) -> String {
    let reply = call(
        app,
        Method::POST,
        "/v1/auth/api-keys",
        Cred::Cookie(cookie),
        Some(body),
    )
    .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    reply.body["token"].as_str().expect("token").to_string()
}

#[tokio::test]
async fn login_sets_a_strict_http_only_cookie_that_authenticates() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    let alice = seed_user(&db.pool, "alice", &["analyst"]).await;

    let wrong = login_as(&app, "alice", "not the password", Some("same-origin")).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.headers.get(SET_COOKIE).is_none());
    let unknown = login_as(&app, "nobody", PASSWORD, Some("same-origin")).await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    for site in [None, Some("cross-site")] {
        let foreign = login_as(&app, "alice", PASSWORD, site).await;
        assert_eq!(
            foreign.status,
            StatusCode::FORBIDDEN,
            "login from {site:?} is refused"
        );
    }

    let ok = login_as(&app, "Alice", PASSWORD, Some("same-origin")).await;
    assert_eq!(ok.status, StatusCode::OK);
    let set_cookie = ok.headers[SET_COOKIE].to_str().unwrap();
    assert!(set_cookie.starts_with("malbox_session="), "{set_cookie}");
    for attribute in ["HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=86400"] {
        assert!(set_cookie.contains(attribute), "{attribute}: {set_cookie}");
    }
    assert!(!set_cookie.contains("Secure"), "{set_cookie}");
    assert_eq!(ok.body["username"], "alice");
    assert_eq!(ok.body["credential"], "session");
    assert_eq!(ok.body["password_change_required"], false);

    let cookie = ok.cookie();
    let who = me(&app, Cred::Cookie(&cookie)).await;
    assert_eq!(who.status, StatusCode::OK);
    assert_eq!(who.body["id"], alice.to_string());
    assert_eq!(who.body["roles"], json!(["analyst"]));
    assert!(
        who.body["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("artifact:download"))
    );

    assert_eq!(me(&app, Cred::None).await.status, StatusCode::UNAUTHORIZED);
    let forged = format!("malbox_session={}", "0".repeat(64));
    assert_eq!(
        me(&app, Cred::Cookie(&forged)).await.status,
        StatusCode::UNAUTHORIZED
    );

    let out = call(
        &app,
        Method::POST,
        "/v1/auth/logout",
        Cred::Cookie(&cookie),
        None,
    )
    .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert!(
        out.headers[SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(
        me(&app, Cred::Cookie(&cookie)).await.status,
        StatusCode::UNAUTHORIZED,
        "the session is gone after logout"
    );

    let actions: Vec<String> = sqlx::query_scalar("select action from audit_events order by id")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        actions,
        ["auth.login_failed", "auth.login", "auth.logout"],
        "the failure of an unknown username is not audited"
    );

    db.drop().await;
}

#[tokio::test]
async fn cookie_writes_must_be_same_origin() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "alice", &["analyst"]).await;
    let cookie = login(&app, "alice").await;

    for site in [Some("cross-site"), Some("same-site"), None] {
        let reply = call(
            &app,
            Method::POST,
            "/v1/auth/logout",
            Cred::CookieFrom(&cookie, site),
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "POST from {site:?}");
    }
    assert_eq!(
        me(&app, Cred::CookieFrom(&cookie, Some("cross-site")))
            .await
            .status,
        StatusCode::OK,
        "reads are not subject to the origin check, and the refused logouts left the session"
    );

    db.drop().await;
}

#[tokio::test]
async fn api_key_is_limited_to_its_permissions_and_cannot_manage_credentials() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "alice", &["analyst"]).await;
    let cookie = login(&app, "alice").await;

    let token = create_key(
        &app,
        &cookie,
        json!({ "name": "ci", "permissions": ["task:read"], "expires_in_days": 30 }),
    )
    .await;
    assert!(token.starts_with("mbx_"));

    let who = me(&app, Cred::Bearer(&token)).await;
    assert_eq!(who.status, StatusCode::OK);
    assert_eq!(who.body["permissions"], json!(["task:read"]));
    assert_eq!(who.body["credential"], "api_key");

    let mint = call(
        &app,
        Method::POST,
        "/v1/auth/api-keys",
        Cred::Bearer(&token),
        Some(json!({ "name": "second" })),
    )
    .await;
    assert_eq!(
        mint.status,
        StatusCode::FORBIDDEN,
        "a key cannot mint another key"
    );
    let list = call(
        &app,
        Method::GET,
        "/v1/auth/sessions",
        Cred::Bearer(&token),
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::FORBIDDEN);

    // A bad Bearer token is final, even next to a valid cookie.
    let req = Request::builder()
        .uri("/v1/auth/me")
        .header(AUTHORIZATION, "Bearer mbx_wrong")
        .header(COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, req).await.status, StatusCode::UNAUTHORIZED);

    let keys = call(
        &app,
        Method::GET,
        "/v1/auth/api-keys",
        Cred::Cookie(&cookie),
        None,
    )
    .await;
    let listed = keys.body.as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["name"], "ci");
    assert_eq!(listed[0]["prefix"], token[..12]);
    assert!(
        !keys.body.to_string().contains(&token),
        "the token is never listed"
    );
    assert!(listed[0]["last_used_on"].is_string(), "use was recorded");

    let duplicate = call(
        &app,
        Method::POST,
        "/v1/auth/api-keys",
        Cred::Cookie(&cookie),
        Some(json!({ "name": "ci" })),
    )
    .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);

    let id = listed[0]["id"].as_str().unwrap();
    let revoke = call(
        &app,
        Method::DELETE,
        &format!("/v1/auth/api-keys/{id}"),
        Cred::Cookie(&cookie),
        None,
    )
    .await;
    assert_eq!(revoke.status, StatusCode::NO_CONTENT);
    assert_eq!(
        me(&app, Cred::Bearer(&token)).await.status,
        StatusCode::UNAUTHORIZED,
        "a revoked key stops working"
    );
    let again = call(
        &app,
        Method::DELETE,
        &format!("/v1/auth/api-keys/{id}"),
        Cred::Cookie(&cookie),
        None,
    )
    .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);

    db.drop().await;
}

#[tokio::test]
async fn key_never_exceeds_its_owners_current_permissions() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    let alice = seed_user(&db.pool, "alice", &["analyst"]).await;
    let cookie = login(&app, "alice").await;

    for (body, field) in [
        (
            json!({ "name": "k", "permissions": ["user:manage"] }),
            "permissions",
        ),
        (
            json!({ "name": "k", "permissions": ["no:such"] }),
            "permissions",
        ),
        (json!({ "name": " " }), "name"),
        (
            json!({ "name": "k", "expires_in_days": 0 }),
            "expires_in_days",
        ),
        (
            json!({ "name": "k", "expires_in_days": 3651 }),
            "expires_in_days",
        ),
    ] {
        let reply = call(
            &app,
            Method::POST,
            "/v1/auth/api-keys",
            Cred::Cookie(&cookie),
            Some(body.clone()),
        )
        .await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(
            reply.body["errors"][field].is_array(),
            "{body}: {}",
            reply.body
        );
    }

    let token = create_key(&app, &cookie, json!({ "name": "all" })).await;
    let before = me(&app, Cred::Bearer(&token)).await;
    assert!(
        before.body["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("task:create"))
    );

    let mut conn = db.pool.acquire().await.unwrap();
    users::set_user_roles(&mut conn, alice, &["viewer".to_string()])
        .await
        .unwrap();
    drop(conn);
    let after = me(&app, Cred::Bearer(&token)).await;
    assert_eq!(
        after.body["permissions"],
        json!(["task:read"]),
        "the key follows its owner's demotion"
    );

    db.drop().await;
}

#[tokio::test]
async fn expired_sessions_and_disabled_users_are_rejected() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    let alice = seed_user(&db.pool, "alice", &["analyst"]).await;
    let cookie = login(&app, "alice").await;
    let token = create_key(&app, &cookie, json!({ "name": "k" })).await;

    sqlx::query("update sessions set expires_on = now() - interval '1 second'")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        me(&app, Cred::Cookie(&cookie)).await.status,
        StatusCode::UNAUTHORIZED,
        "past absolute expiry"
    );

    let cookie = login(&app, "alice").await;
    sqlx::query("update sessions set last_seen_on = now() - interval '3 hours'")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        me(&app, Cred::Cookie(&cookie)).await.status,
        StatusCode::UNAUTHORIZED,
        "idle longer than the timeout"
    );

    let cookie = login(&app, "alice").await;
    assert_eq!(me(&app, Cred::Cookie(&cookie)).await.status, StatusCode::OK);
    // Only the flag: the session row survives, as it would for a concurrent request.
    sqlx::query("update users set disabled_at = now() where id = $1")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        me(&app, Cred::Cookie(&cookie)).await.status,
        StatusCode::UNAUTHORIZED,
        "cookie of a disabled user"
    );
    assert_eq!(
        me(&app, Cred::Bearer(&token)).await.status,
        StatusCode::UNAUTHORIZED,
        "key of a disabled user"
    );
    assert_eq!(
        login_as(&app, "alice", PASSWORD, Some("same-origin"))
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "a disabled user cannot log in"
    );

    db.drop().await;
}

#[tokio::test]
async fn password_change_rotates_the_session_and_ends_the_others() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "alice", &["analyst"]).await;
    let cookie = login(&app, "alice").await;
    let other_device = login(&app, "alice").await;

    let change = |current: &'static str, new: &'static str| {
        call(
            &app,
            Method::POST,
            "/v1/auth/password",
            Cred::Cookie(&cookie),
            Some(json!({ "current_password": current, "new_password": new })),
        )
    };
    let wrong = change("not the password", NEW_PASSWORD).await;
    assert_eq!(wrong.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(wrong.body["errors"]["current_password"].is_array());
    let weak = change(PASSWORD, "short").await;
    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(weak.body["errors"]["new_password"].is_array());

    let changed = change(PASSWORD, NEW_PASSWORD).await;
    assert_eq!(changed.status, StatusCode::NO_CONTENT);
    let new_cookie = changed.cookie();
    assert_ne!(new_cookie, cookie);

    assert_eq!(
        me(&app, Cred::Cookie(&cookie)).await.status,
        StatusCode::UNAUTHORIZED,
        "the old cookie is dead"
    );
    assert_eq!(
        me(&app, Cred::Cookie(&other_device)).await.status,
        StatusCode::UNAUTHORIZED,
        "other sessions are ended"
    );
    assert_eq!(
        me(&app, Cred::Cookie(&new_cookie)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        login_as(&app, "alice", PASSWORD, Some("same-origin"))
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "the old password no longer works"
    );
    assert_eq!(
        login_as(&app, "alice", NEW_PASSWORD, Some("same-origin"))
            .await
            .status,
        StatusCode::OK
    );

    db.drop().await;
}

#[tokio::test]
async fn pending_password_change_confines_the_user_to_account_routes() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user_with(&db.pool, "alice", &["admin"], NextLogin::MustChangePassword).await;
    let cookie = login(&app, "alice").await;

    let who = me(&app, Cred::Cookie(&cookie)).await;
    assert_eq!(who.status, StatusCode::OK);
    assert_eq!(who.body["password_change_required"], true);
    let sessions = call(
        &app,
        Method::GET,
        "/v1/auth/sessions",
        Cred::Cookie(&cookie),
        None,
    )
    .await;
    assert_eq!(sessions.status, StatusCode::FORBIDDEN);

    let changed = call(
        &app,
        Method::POST,
        "/v1/auth/password",
        Cred::Cookie(&cookie),
        Some(json!({ "current_password": PASSWORD, "new_password": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(changed.status, StatusCode::NO_CONTENT);
    let cookie = changed.cookie();
    let sessions = call(
        &app,
        Method::GET,
        "/v1/auth/sessions",
        Cred::Cookie(&cookie),
        None,
    )
    .await;
    assert_eq!(sessions.status, StatusCode::OK, "the confinement is lifted");
    let listed = sessions.body.as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["current"], true);

    db.drop().await;
}

#[tokio::test]
async fn repeated_bad_logins_are_throttled() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "alice", &["analyst"]).await;

    for attempt in 1..=5 {
        let reply = login_as(&app, "alice", "not the password", Some("same-origin")).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
    }
    let sixth = login_as(&app, "alice", "not the password", Some("same-origin")).await;
    assert_eq!(sixth.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(sixth.headers[RETRY_AFTER], "1");
    assert_eq!(
        login_as(&app, "alice", PASSWORD, Some("same-origin"))
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS,
        "the right password is refused too while throttled"
    );
    assert_eq!(
        login_as(&app, "bob", "x", Some("same-origin")).await.status,
        StatusCode::UNAUTHORIZED,
        "other usernames are unaffected"
    );

    db.drop().await;
}

#[tokio::test]
async fn other_authorization_schemes_are_not_ours() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "alice", &["analyst"]).await;
    let cookie = login(&app, "alice").await;

    // As a proxy's own basic authentication sends it.
    let basic = "Basic YWxpY2U6c2VjcmV0";
    let req = Request::builder()
        .uri("/v1/auth/me")
        .header(AUTHORIZATION, basic)
        .header(COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let reply = send(&app, req).await;
    assert_eq!(reply.status, StatusCode::OK, "the cookie authenticates");
    assert_eq!(reply.body["credential"], "session");
    let req = Request::builder()
        .uri("/v1/auth/me")
        .header(AUTHORIZATION, basic)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&app, req).await.status,
        StatusCode::UNAUTHORIZED,
        "alone it is no credential, refused by the route guard"
    );

    db.drop().await;
}

#[tokio::test]
async fn concurrent_bad_logins_past_the_free_budget_verify_one() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "alice", &["analyst"]).await;

    for _ in 0..5 {
        login_as(&app, "alice", "not the password", Some("same-origin")).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let replies = futures::future::join_all(
        (0..6).map(|_| login_as(&app, "alice", "not the password", Some("same-origin"))),
    )
    .await;
    let verified = replies
        .iter()
        .filter(|r| r.status == StatusCode::UNAUTHORIZED)
        .count();
    let throttled = replies
        .iter()
        .filter(|r| r.status == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!(
        (verified, throttled),
        (1, 5),
        "attempts in flight count against the budget"
    );

    db.drop().await;
}

#[tokio::test]
async fn a_session_can_be_revoked_from_another() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "alice", &["analyst"]).await;
    seed_user(&db.pool, "bob", &["analyst"]).await;
    let here = login(&app, "alice").await;
    let there = login(&app, "alice").await;
    let bob = login(&app, "bob").await;

    let list = call(
        &app,
        Method::GET,
        "/v1/auth/sessions",
        Cred::Cookie(&here),
        None,
    )
    .await;
    let sessions = list.body.as_array().unwrap();
    assert_eq!(sessions.len(), 2, "only the caller's own sessions");
    let other = sessions
        .iter()
        .find(|s| s["current"] == false)
        .expect("the other session")["id"]
        .as_str()
        .unwrap()
        .to_string();

    let foreign = call(
        &app,
        Method::DELETE,
        &format!("/v1/auth/sessions/{other}"),
        Cred::Cookie(&bob),
        None,
    )
    .await;
    assert_eq!(
        foreign.status,
        StatusCode::NOT_FOUND,
        "another user's session does not exist for the caller"
    );
    let revoked = call(
        &app,
        Method::DELETE,
        &format!("/v1/auth/sessions/{other}"),
        Cred::Cookie(&here),
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(
        me(&app, Cred::Cookie(&there)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(me(&app, Cred::Cookie(&here)).await.status, StatusCode::OK);

    db.drop().await;
}

#[tokio::test]
async fn user_administration_requires_user_manage() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "alice", &["analyst"]).await;
    let cookie = login(&app, "alice").await;
    let token = create_key(&app, &cookie, json!({ "name": "k" })).await;

    let new_user = json!({ "username": "mallory", "password": PASSWORD, "roles": ["admin"] });
    for cred in [Cred::Bearer(&token), Cred::Cookie(&cookie)] {
        let reply = call(
            &app,
            Method::POST,
            "/v1/users",
            cred,
            Some(new_user.clone()),
        )
        .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        let list = call(&app, Method::GET, "/v1/users", cred, None).await;
        assert_eq!(list.status, StatusCode::FORBIDDEN);
        let log = call(&app, Method::GET, "/v1/audit", cred, None).await;
        assert_eq!(log.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        call(&app, Method::GET, "/v1/users", Cred::None, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    let roles = call(&app, Method::GET, "/v1/roles", Cred::Bearer(&token), None).await;
    assert_eq!(roles.status, StatusCode::OK, "any principal may list roles");
    let names: Vec<&str> = roles
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["viewer", "submitter", "analyst", "operator", "admin"]
    );
    assert_eq!(roles.body[0]["permissions"], json!(["task:read"]));

    db.drop().await;
}

#[tokio::test]
async fn user_creation_validates_its_fields() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "root", &["admin"]).await;
    let admin = login(&app, "root").await;

    for (body, field) in [
        (
            json!({ "username": "Bad Name", "password": PASSWORD, "roles": [] }),
            "username",
        ),
        (
            json!({ "username": "carol", "password": "short", "roles": [] }),
            "password",
        ),
        (
            json!({ "username": "carol", "password": PASSWORD, "roles": ["wizard"] }),
            "roles",
        ),
    ] {
        let reply = call(
            &app,
            Method::POST,
            "/v1/users",
            Cred::Cookie(&admin),
            Some(body.clone()),
        )
        .await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(
            reply.body["errors"][field].is_array(),
            "{body}: {}",
            reply.body
        );
    }
    let listed = call(&app, Method::GET, "/v1/users", Cred::Cookie(&admin), None).await;
    assert_eq!(
        listed.body.as_array().map(Vec::len),
        Some(1),
        "a rejected request creates nothing"
    );

    db.drop().await;
}

#[tokio::test]
async fn admin_creates_a_user_who_must_change_the_password() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "root", &["admin"]).await;
    let admin = login(&app, "root").await;

    let body = json!({
        "username": "carol",
        "display_name": " Carol ",
        "password": PASSWORD,
        "roles": ["analyst"],
    });
    let created = call(
        &app,
        Method::POST,
        "/v1/users",
        Cred::Cookie(&admin),
        Some(body.clone()),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["username"], "carol");
    assert_eq!(created.body["display_name"], "Carol");
    assert_eq!(created.body["roles"], json!(["analyst"]));
    assert_eq!(created.body["disabled"], false);
    assert_eq!(created.body["password_change_required"], true);
    assert!(
        created.body.get("password_hash").is_none(),
        "the hash is never returned"
    );
    let id = created.body["id"].as_str().unwrap().to_string();

    let duplicate = call(
        &app,
        Method::POST,
        "/v1/users",
        Cred::Cookie(&admin),
        Some(body),
    )
    .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);

    let first_login = login_as(&app, "carol", PASSWORD, Some("same-origin")).await;
    assert_eq!(first_login.status, StatusCode::OK);
    assert_eq!(first_login.body["password_change_required"], true);
    let carol = first_login.cookie();
    let confined = call(
        &app,
        Method::GET,
        "/v1/auth/sessions",
        Cred::Cookie(&carol),
        None,
    )
    .await;
    assert_eq!(
        confined.status,
        StatusCode::FORBIDDEN,
        "nothing but account routes before the password is changed"
    );

    let log = call(
        &app,
        Method::GET,
        "/v1/audit?action=user.",
        Cred::Cookie(&admin),
        None,
    )
    .await;
    assert_eq!(log.status, StatusCode::OK);
    let items = log.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{}", log.body);
    assert_eq!(items[0]["action"], "user.created");
    assert_eq!(items[0]["actor"], "root");
    assert_eq!(items[0]["credential"], "session");
    assert_eq!(items[0]["target"], format!("user:{id}"));
    assert_eq!(log.body["next_before"], Value::Null);

    db.drop().await;
}

#[tokio::test]
async fn registration_is_refused_unless_enabled() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let app = app(&auth_state(&db.pool));
    seed_user(&db.pool, "root", &["admin"]).await;
    let admin = login(&app, "root").await;

    let reply = register(&app, json!({ "username": "dave", "password": PASSWORD })).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(
        pending_registrations(&app, &admin).await.is_empty(),
        "a refused request stores nothing"
    );

    db.drop().await;
}

#[tokio::test]
async fn registration_signs_in_nobody_until_an_admin_approves_it() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let app = registering_app(&db.pool);
    seed_user(&db.pool, "root", &["admin"]).await;
    seed_user(&db.pool, "alice", &["analyst"]).await;
    let admin = login(&app, "root").await;
    let analyst = login(&app, "alice").await;

    let reply = register(
        &app,
        json!({ "username": " Dave ", "display_name": " Dave D. ", "password": PASSWORD }),
    )
    .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    let pending_login = login_as(&app, "dave", PASSWORD, Some("same-origin")).await;
    assert_eq!(
        pending_login.status,
        StatusCode::UNAUTHORIZED,
        "a pending request cannot sign in"
    );

    for taken in ["dave", "root"] {
        let reply = register(&app, json!({ "username": taken, "password": PASSWORD })).await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "{taken}");
    }
    let invalid = register(&app, json!({ "username": "x", "password": "short" })).await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        invalid.body["errors"]["username"].is_array(),
        "{}",
        invalid.body
    );
    assert!(
        invalid.body["errors"]["password"].is_array(),
        "{}",
        invalid.body
    );

    let forbidden = call(
        &app,
        Method::GET,
        "/v1/registrations",
        Cred::Cookie(&analyst),
        None,
    )
    .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN, "needs user:manage");
    let items = pending_registrations(&app, &admin).await;
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["username"], "dave");
    assert_eq!(items[0]["display_name"], "Dave D.");
    assert!(
        items[0].get("password_hash").is_none(),
        "the hash is never returned"
    );
    let dave_id = items[0]["id"].as_str().unwrap().to_string();

    let bad_roles = call(
        &app,
        Method::POST,
        &format!("/v1/registrations/{dave_id}/approve"),
        Cred::Cookie(&admin),
        Some(json!({ "roles": ["wizard"] })),
    )
    .await;
    assert_eq!(bad_roles.status, StatusCode::UNPROCESSABLE_ENTITY);
    let approved = call(
        &app,
        Method::POST,
        &format!("/v1/registrations/{dave_id}/approve"),
        Cred::Cookie(&admin),
        Some(json!({ "roles": ["submitter"] })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::CREATED, "{}", approved.body);
    assert_eq!(approved.body["username"], "dave");
    assert_eq!(approved.body["roles"], json!(["submitter"]));
    assert_eq!(approved.body["password_change_required"], false);
    let signed_in = login_as(&app, "dave", PASSWORD, Some("same-origin")).await;
    assert_eq!(
        signed_in.status,
        StatusCode::OK,
        "the chosen password works"
    );
    assert_eq!(signed_in.body["password_change_required"], false);
    let again = call(
        &app,
        Method::POST,
        &format!("/v1/registrations/{dave_id}/approve"),
        Cred::Cookie(&admin),
        Some(json!({ "roles": [] })),
    )
    .await;
    assert_eq!(
        again.status,
        StatusCode::NOT_FOUND,
        "approval consumes the request"
    );

    db.drop().await;
}

#[tokio::test]
async fn a_rejected_registration_is_gone_and_audited() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let app = registering_app(&db.pool);
    seed_user(&db.pool, "root", &["admin"]).await;
    let admin = login(&app, "root").await;

    let body = json!({ "username": "eve", "password": PASSWORD });
    let reply = register(&app, body.clone()).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED);
    let eve_id = pending_registrations(&app, &admin).await[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let path = format!("/v1/registrations/{eve_id}");
    let rejected = call(&app, Method::DELETE, &path, Cred::Cookie(&admin), None).await;
    assert_eq!(rejected.status, StatusCode::NO_CONTENT);
    let gone = call(&app, Method::DELETE, &path, Cred::Cookie(&admin), None).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    let eve_login = login_as(&app, "eve", PASSWORD, Some("same-origin")).await;
    assert_eq!(eve_login.status, StatusCode::UNAUTHORIZED);
    let again = register(&app, body).await;
    assert_eq!(
        again.status,
        StatusCode::ACCEPTED,
        "rejection frees the username"
    );

    let log = call(
        &app,
        Method::GET,
        "/v1/audit?action=registration.",
        Cred::Cookie(&admin),
        None,
    )
    .await;
    let actions: Vec<&str> = log.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        [
            "registration.requested",
            "registration.rejected",
            "registration.requested"
        ]
    );

    db.drop().await;
}

#[tokio::test]
async fn users_are_fetched_by_id_and_listed_by_username() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "root", &["admin"]).await;
    let carol = seed_user(&db.pool, "carol", &["analyst"]).await;
    let admin = login(&app, "root").await;

    let fetched = call(
        &app,
        Method::GET,
        &format!("/v1/users/{carol}"),
        Cred::Cookie(&admin),
        None,
    )
    .await;
    assert_eq!(fetched.status, StatusCode::OK);
    assert_eq!(fetched.body["username"], "carol");
    assert_eq!(fetched.body["roles"], json!(["analyst"]));
    let missing = call(
        &app,
        Method::GET,
        &format!("/v1/users/{}", Uuid::new_v4()),
        Cred::Cookie(&admin),
        None,
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let listed = call(&app, Method::GET, "/v1/users", Cred::Cookie(&admin), None).await;
    let names: Vec<&str> = listed
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["username"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["carol", "root"]);
    assert!(
        !listed.body.to_string().contains("argon2"),
        "password hashes are never listed"
    );

    db.drop().await;
}

#[tokio::test]
async fn the_last_enabled_admin_cannot_be_demoted_or_disabled() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    let root = seed_user(&db.pool, "root", &["admin"]).await;
    let second = seed_user(&db.pool, "second", &["viewer"]).await;
    let admin = login(&app, "root").await;
    let patch = async |id: Uuid, body: Value| {
        call(
            &app,
            Method::PATCH,
            &format!("/v1/users/{id}"),
            Cred::Cookie(&admin),
            Some(body),
        )
        .await
    };

    for body in [
        json!({ "roles": ["operator"] }),
        json!({ "disabled": true }),
    ] {
        let reply = patch(root, body.clone()).await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "{body}");
    }
    let who = me(&app, Cred::Cookie(&admin)).await;
    assert_eq!(
        who.status,
        StatusCode::OK,
        "the refused change left no trace"
    );
    assert_eq!(who.body["roles"], json!(["admin"]));

    let unknown_role = patch(second, json!({ "roles": ["wizard"] })).await;
    assert_eq!(unknown_role.status, StatusCode::UNPROCESSABLE_ENTITY);
    let missing = patch(Uuid::new_v4(), json!({ "disabled": true })).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // With a second admin, the first may step down.
    let promoted = patch(
        second,
        json!({ "roles": ["admin"], "display_name": "Second" }),
    )
    .await;
    assert_eq!(promoted.status, StatusCode::OK, "{}", promoted.body);
    assert_eq!(promoted.body["roles"], json!(["admin"]));
    assert_eq!(promoted.body["display_name"], "Second");
    let demoted = patch(root, json!({ "roles": ["viewer"] })).await;
    assert_eq!(demoted.status, StatusCode::OK);
    assert_eq!(
        call(&app, Method::GET, "/v1/users", Cred::Cookie(&admin), None)
            .await
            .status,
        StatusCode::FORBIDDEN,
        "the demotion applies to the open session at once"
    );

    // Disabling ends sessions; enabling restores the login.
    let second_cookie = login(&app, "second").await;
    let victim = login(&app, "root").await;
    let disabled = call(
        &app,
        Method::PATCH,
        &format!("/v1/users/{root}"),
        Cred::Cookie(&second_cookie),
        Some(json!({ "disabled": true })),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK);
    assert_eq!(disabled.body["disabled"], true);
    assert_eq!(
        me(&app, Cred::Cookie(&victim)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let enabled = call(
        &app,
        Method::PATCH,
        &format!("/v1/users/{root}"),
        Cred::Cookie(&second_cookie),
        Some(json!({ "disabled": false, "display_name": "" })),
    )
    .await;
    assert_eq!(enabled.body["disabled"], false);
    assert_eq!(enabled.body["display_name"], Value::Null);
    login(&app, "root").await;

    db.drop().await;
}

#[tokio::test]
async fn admin_reset_and_revocation_end_the_users_credentials() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "root", &["admin"]).await;
    let alice = seed_user(&db.pool, "alice", &["analyst"]).await;
    let admin = login(&app, "root").await;
    let cookie = login(&app, "alice").await;
    let token = create_key(&app, &cookie, json!({ "name": "k" })).await;

    let weak = call(
        &app,
        Method::POST,
        &format!("/v1/users/{alice}/password"),
        Cred::Cookie(&admin),
        Some(json!({ "password": "short" })),
    )
    .await;
    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(me(&app, Cred::Cookie(&cookie)).await.status, StatusCode::OK);

    let reset = call(
        &app,
        Method::POST,
        &format!("/v1/users/{alice}/password"),
        Cred::Cookie(&admin),
        Some(json!({ "password": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(reset.status, StatusCode::NO_CONTENT);
    assert_eq!(
        me(&app, Cred::Cookie(&cookie)).await.status,
        StatusCode::UNAUTHORIZED,
        "a reset ends the user's sessions"
    );
    assert_eq!(
        me(&app, Cred::Bearer(&token)).await.status,
        StatusCode::UNAUTHORIZED,
        "a reset ends the user's API keys"
    );
    let keys = call(
        &app,
        Method::GET,
        &format!("/v1/users/{alice}/api-keys"),
        Cred::Cookie(&admin),
        None,
    )
    .await;
    assert_eq!(keys.status, StatusCode::OK);
    assert_eq!(keys.body, json!([]));
    assert_eq!(
        login_as(&app, "alice", PASSWORD, Some("same-origin"))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let relogin = login_as(&app, "alice", NEW_PASSWORD, Some("same-origin")).await;
    assert_eq!(relogin.status, StatusCode::OK);
    assert_eq!(
        relogin.body["password_change_required"], true,
        "the admin's choice of password must be replaced"
    );
    let cookie = relogin.cookie();

    let revoked = call(
        &app,
        Method::DELETE,
        &format!("/v1/users/{alice}/sessions"),
        Cred::Cookie(&admin),
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(
        me(&app, Cred::Cookie(&cookie)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        me(&app, Cred::Cookie(&admin)).await.status,
        StatusCode::OK,
        "only that user's sessions"
    );

    db.drop().await;
}

#[tokio::test]
async fn admin_revokes_a_users_api_key() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "root", &["admin"]).await;
    let alice = seed_user(&db.pool, "alice", &["analyst"]).await;
    let admin = login(&app, "root").await;
    let cookie = login(&app, "alice").await;
    let token = create_key(&app, &cookie, json!({ "name": "k" })).await;

    let keys = call(
        &app,
        Method::GET,
        &format!("/v1/users/{alice}/api-keys"),
        Cred::Cookie(&admin),
        None,
    )
    .await;
    assert_eq!(keys.status, StatusCode::OK);
    let key_id = keys.body[0]["id"].as_str().unwrap().to_string();
    assert_eq!(me(&app, Cred::Bearer(&token)).await.status, StatusCode::OK);
    let wrong_owner = call(
        &app,
        Method::DELETE,
        &format!("/v1/users/{}/api-keys/{key_id}", Uuid::new_v4()),
        Cred::Cookie(&admin),
        None,
    )
    .await;
    assert_eq!(wrong_owner.status, StatusCode::NOT_FOUND);
    let revoke = call(
        &app,
        Method::DELETE,
        &format!("/v1/users/{alice}/api-keys/{key_id}"),
        Cred::Cookie(&admin),
        None,
    )
    .await;
    assert_eq!(revoke.status, StatusCode::NO_CONTENT);
    assert_eq!(
        me(&app, Cred::Bearer(&token)).await.status,
        StatusCode::UNAUTHORIZED
    );

    db.drop().await;
}

#[tokio::test]
async fn audit_log_pages_newest_first() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let auth = auth_state(&db.pool);
    let app = app(&auth);
    seed_user(&db.pool, "root", &["admin"]).await;
    let admin = login(&app, "root").await;
    for name in ["k1", "k2", "k3"] {
        create_key(&app, &admin, json!({ "name": name })).await;
    }
    let get = |query: &'static str| call(&app, Method::GET, query, Cred::Cookie(&admin), None);

    let first = get("/v1/audit?limit=2").await;
    let items = first.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["detail"]["name"], "k3", "newest first");
    assert!(items[0]["occurred_on"].as_str().unwrap().contains('T'));
    let cursor = first.body["next_before"].as_i64().expect("more pages");
    let rest = call(
        &app,
        Method::GET,
        &format!("/v1/audit?limit=2&before={cursor}"),
        Cred::Cookie(&admin),
        None,
    )
    .await;
    let rest_items = rest.body["items"].as_array().unwrap();
    assert_eq!(rest_items.len(), 2, "k1 and the login");
    assert_eq!(rest_items[1]["action"], "auth.login");
    assert_eq!(rest.body["next_before"], Value::Null, "the last page");

    let by_actor = get("/v1/audit?actor=nobody").await;
    assert_eq!(by_actor.body["items"], json!([]));
    for query in ["/v1/audit?limit=0", "/v1/audit?limit=201"] {
        assert_eq!(get(query).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    db.drop().await;
}
