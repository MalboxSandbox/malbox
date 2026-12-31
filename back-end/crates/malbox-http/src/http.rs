use axum::{
    http::{HeaderValue, Method},
    middleware,
    routing::any,
};
use axum_server::tls_rustls::RustlsConfig;
use malbox_config::{Config as MalboxConfig, DefaultVisibility, core::HttpConfig};
use malbox_database::PgPool;
use malbox_database::repositories::tasks::TaskVisibility;
use malbox_file_identification::Identifier;
use malbox_hunt::HuntHandle;
use malbox_plugin_manager::discovery::PluginRegistry;
use malbox_resources::MachinePool;
use malbox_scheduler::OrchestratorHandle;
use malbox_search::SearchService;
use malbox_utils::BlobStore;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
use tracing::{Level, info, warn};

use self::auth::authenticate::authenticate;
use self::auth::routes::{Access, Routes};
use self::auth::{AuthSettings, AuthState};

mod alerts;
mod audit;
mod auth;
mod dto;
mod error;
mod events;
mod gaps;
mod hunts;
mod identify;
mod images;
mod indicators;
mod machines;
mod marketplace;
mod openapi;
mod plugins;
mod recipes;
mod registrations;
mod rejection;
pub(crate) mod report_service;
mod samples;
mod search;
mod tasks;
mod transforms;
mod users;

pub use error::Error;
pub use openapi::{docs_openapi, openapi};
/// Result alias for HTTP handlers, defaulting to the API [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Clone)]
struct AppState {
    config: MalboxConfig,
    pool: PgPool,
    orchestrator: OrchestratorHandle,
    blobs: Arc<BlobStore>,
    machine_pool: Arc<MachinePool>,
    plugin_registry: Arc<PluginRegistry>,
    search: Arc<SearchService>,
    /// Fires on daemon shutdown; ends long-lived event streams.
    shutdown: CancellationToken,
    /// File identification: uploads, promotion and `/v1/identify`.
    identifier: Arc<Identifier>,
    /// Sessions, API keys and login throttling.
    auth: AuthState,
    /// Install, update and remove operations of the plugin marketplace.
    ops: Arc<marketplace::ops::Ops>,
    /// Per-user limit of indicator lookups and refreshes.
    lookups: Arc<indicators::LookupThrottle>,
    /// Hunt runs, livehunts and rule checks.
    hunts: HuntHandle,
}

/// Run the HTTP API server until `shutdown_token` is cancelled.
///
/// Also serves the front-end SPA when `http.web_dir` is configured.
///
/// # Errors
///
/// Fails if the CORS origins are invalid, if TLS is enabled but the
/// certificate or key is missing or unreadable, if the listener cannot bind
/// to the configured host and port, or if the server itself errors while
/// running.
#[expect(
    clippy::too_many_arguments,
    reason = "one handle per daemon service; bundled into AppState right away"
)]
pub async fn serve(
    conf: MalboxConfig,
    db: PgPool,
    orchestrator: OrchestratorHandle,
    blobs: Arc<BlobStore>,
    machine_pool: Arc<MachinePool>,
    plugin_registry: Arc<PluginRegistry>,
    search: Arc<SearchService>,
    shutdown_token: CancellationToken,
    identifier: Arc<Identifier>,
    hunts: HuntHandle,
) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Ahead of the first login of an unknown user, which would otherwise pay
    // for it and stand out by its latency.
    tokio::task::spawn_blocking(malbox_auth::prepare_dummy_hash).await?;
    let auth = AuthState::new(db.clone(), auth_settings(&conf));
    let shared_state = AppState {
        auth,
        config: conf,
        pool: db,
        orchestrator,
        blobs,
        machine_pool,
        plugin_registry,
        search,
        shutdown: shutdown_token.clone(),
        identifier,
        ops: Arc::default(),
        lookups: Arc::default(),
        hunts,
    };

    let http_conf = &shared_state.config.http;
    // Validate CORS and TLS settings before binding so misconfiguration fails
    // startup instead of surfacing on the first request.
    let cors = cors_layer(&http_conf.cors_origins)?;
    let tls = tls_config(http_conf).await?;

    // Authentication wraps the API routes only: it is attached before the SPA
    // fallback, so static files never touch the database. Unknown `/v1` paths
    // answer a JSON 404 without authentication, and every API error, axum's
    // own rejections included, gets a JSON body; the SPA fallback attached
    // below is outside that layer.
    let app = api_router(http_conf.max_upload_size)
        .into_router()
        .route_layer(middleware::from_fn_with_state(
            shared_state.auth.clone(),
            authenticate,
        ))
        .route("/v1", any(rejection::not_found))
        .route("/v1/{*rest}", any(rejection::not_found))
        .layer(middleware::from_fn(rejection::json_error_bodies));

    // Serve the front-end SPA from the same origin as the API when configured.
    // The `/v1` API routes are matched first; any other path falls back to the
    // static bundle, and unknown paths return index.html so the SPA's
    // client-side router can resolve deep links.
    let app = match shared_state.config.http.web_dir.as_deref() {
        Some(dir) if Path::new(dir).is_dir() => {
            let dir = PathBuf::from(dir);
            let index = dir.join("index.html");
            info!(web_dir = %dir.display(), "serving front-end SPA");
            app.fallback_service(ServeDir::new(dir).not_found_service(ServeFile::new(index)))
        }
        Some(dir) => {
            warn!(
                web_dir = %dir,
                "configured http.web_dir does not exist; serving API only"
            );
            app.fallback(rejection::not_found)
        }
        None => app.fallback(rejection::not_found),
    };

    let app = match cors {
        Some(cors) => app.layer(cors),
        None => app,
    };
    let app = app
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(
                    DefaultMakeSpan::new()
                        .level(Level::INFO)
                        .include_headers(false),
                )
                .on_response(DefaultOnResponse::new().level(Level::INFO)),
        )
        .with_state(shared_state.clone());

    let host = &shared_state.config.http.host;
    let port = shared_state.config.http.port;

    let address = format!("{host}:{port}");
    let listener = TcpListener::bind(&address)
        .await
        .map_err(|e| format!("error binding TcpListener: {e}"))?;

    let Some(tls) = tls else {
        info!(address = %address, "HTTP server listening");
        // The peer address keys the login throttle.
        return axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { shutdown_token.cancelled().await })
        .await
        .map_err(Into::into);
    };

    info!(address = %address, "HTTPS server listening");
    let handle = axum_server::Handle::new();
    let shutdown = {
        let handle = handle.clone();
        tokio::spawn(async move {
            shutdown_token.cancelled().await;
            handle.graceful_shutdown(None);
        })
    };
    let served = axum_server::from_tcp_rustls(listener.into_std()?, tls)?
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await;
    shutdown.abort();
    served.map_err(Into::into)
}

/// CORS layer allowing `origins`, or `None` (same-origin only) when empty.
fn cors_layer(origins: &[String]) -> std::result::Result<Option<CorsLayer>, String> {
    if origins.is_empty() {
        return Ok(None);
    }
    let allow_origin = if origins.iter().any(|o| o == "*") {
        AllowOrigin::any()
    } else {
        let values = origins
            .iter()
            .map(|o| {
                HeaderValue::from_str(o)
                    .map_err(|e| format!("invalid http.cors_origins entry {o:?}: {e}"))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        AllowOrigin::list(values)
    };
    Ok(Some(
        CorsLayer::new()
            .allow_origin(allow_origin)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
            ])
            .allow_headers(Any),
    ))
}

/// TLS settings when `http.tls_enabled` is set, loaded from the configured
/// PEM certificate and key files.
async fn tls_config(
    conf: &HttpConfig,
) -> std::result::Result<Option<RustlsConfig>, Box<dyn std::error::Error + Send + Sync>> {
    if !conf.tls_enabled {
        return Ok(None);
    }
    let (Some(cert), Some(key)) = (conf.cert_path.as_deref(), conf.key_path.as_deref()) else {
        return Err(
            "http.tls_enabled is set but http.cert_path or http.key_path is missing".into(),
        );
    };
    let config = RustlsConfig::from_pem_file(cert, key)
        .await
        .map_err(|e| format!("failed to load TLS certificate {cert:?} and key {key:?}: {e}"))?;
    Ok(Some(config))
}

/// Session and cookie settings from the configuration.
fn auth_settings(conf: &MalboxConfig) -> AuthSettings {
    let cookie_secure = conf.auth.cookie_secure.unwrap_or(conf.http.tls_enabled);
    let host = conf.http.host.as_str();
    let loopback = host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if !cookie_secure && !loopback {
        warn!(
            host,
            "session cookies travel in clear text: enable http.tls_enabled, or set \
             auth.cookie_secure behind a TLS-terminating proxy"
        );
    }
    AuthSettings {
        // `__Host-` makes browsers refuse the cookie unless it is Secure,
        // host-only and path `/`.
        cookie_name: if cookie_secure {
            "__Host-malbox_session"
        } else {
            "malbox_session"
        },
        cookie_secure,
        session_idle: Duration::from_secs(conf.auth.session_idle_secs),
        session_absolute: Duration::from_secs(conf.auth.session_absolute_secs),
        default_visibility: match conf.auth.default_task_visibility {
            DefaultVisibility::Instance => TaskVisibility::Instance,
            // `Private`, and the closed choice for any value added later.
            _ => TaskVisibility::Private,
        },
        allow_registration: conf.auth.allow_registration,
    }
}

fn api_router(max_upload_size: usize) -> Routes {
    Routes::new()
        .get("/healthz", Access::Public, health)
        .merge(openapi::routes())
        .merge(auth::routes())
        .merge(users::routes())
        .merge(registrations::routes())
        .merge(audit::routes())
        .merge(tasks::cancel::routes())
        .merge(tasks::create::routes(max_upload_size))
        .merge(tasks::get::routes())
        .merge(tasks::report::routes())
        .merge(tasks::artifacts::routes())
        .merge(tasks::logs::routes())
        .merge(samples::routes())
        .merge(images::routes())
        .merge(machines::routes())
        .merge(plugins::routes())
        .merge(marketplace::routes())
        .merge(recipes::create::routes())
        .merge(recipes::get::routes())
        .merge(recipes::update::routes())
        .merge(recipes::delete::routes())
        .merge(transforms::create::routes())
        .merge(transforms::get::routes())
        .merge(transforms::update::routes())
        .merge(transforms::delete::routes())
        .merge(search::routes())
        .merge(indicators::routes())
        .merge(hunts::routes())
        .merge(alerts::routes())
        .merge(events::routes())
        .merge(identify::routes(max_upload_size))
}

/// Health check
///
/// Answers `ok` while the daemon serves requests. Needs no credentials.
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "system",
    operation_id = "health",
    responses((status = 200, description = "The daemon is serving requests.", body = String, content_type = "text/plain", example = "ok"))
)]
async fn health() -> &'static str {
    "ok"
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn only_health_openapi_login_and_registration_are_public() {
        let routes = api_router(usize::MAX);
        let public: Vec<(&Method, &str)> = routes
            .table()
            .iter()
            .filter(|r| r.access == Access::Public)
            .map(|r| (&r.method, r.path))
            .collect();
        assert_eq!(
            public,
            [
                (&Method::GET, "/healthz"),
                (&Method::GET, "/openapi.json"),
                (&Method::POST, "/v1/auth/login"),
                (&Method::POST, "/v1/auth/register")
            ]
        );
    }

    #[test]
    fn every_write_names_a_permission_or_a_credential_kind() {
        let routes = api_router(usize::MAX);
        let unguarded: Vec<_> = routes
            .table()
            .iter()
            .filter(|r| r.method != Method::GET && r.access == Access::Authenticated)
            .collect();
        assert!(unguarded.is_empty(), "{unguarded:?}");
    }

    #[test]
    fn no_route_is_registered_twice() {
        let routes = api_router(usize::MAX);
        let mut seen = HashSet::new();
        for r in routes.table() {
            assert!(
                seen.insert((r.method.clone(), r.path)),
                "{} {} is registered twice",
                r.method,
                r.path
            );
        }
    }
}
