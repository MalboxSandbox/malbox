use axum::{
    Router,
    http::{HeaderValue, Method, StatusCode},
    response::IntoResponse,
    routing::get,
};
use axum_server::tls_rustls::RustlsConfig;
use malbox_config::{Config as MalboxConfig, core::HttpConfig};
use malbox_database::PgPool;
use malbox_identify::Identifier;
use malbox_plugin_internal::registry::PluginRegistry;
use malbox_resources::MachinePool;
use malbox_scheduler::OrchestratorHandle;
use malbox_search::SearchService;
use malbox_utils::BlobStore;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
use tracing::{Level, info, warn};

mod dto;
mod error;
mod events;
mod identify;
mod images;
mod machines;
mod plugins;
mod recipes;
pub(crate) mod report_service;
mod samples;
mod search;
mod tasks;
mod transforms;

pub use error::Error;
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
) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let shared_state = AppState {
        config: conf,
        pool: db,
        orchestrator,
        blobs,
        machine_pool,
        plugin_registry,
        search,
        shutdown: shutdown_token.clone(),
        identifier,
    };

    let http_conf = &shared_state.config.http;
    // Validate CORS and TLS settings before binding so misconfiguration fails
    // startup instead of surfacing on the first request.
    let cors = cors_layer(&http_conf.cors_origins)?;
    let tls = tls_config(http_conf).await?;

    let app = api_router(http_conf.max_upload_size);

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
            app.fallback(handler_404)
        }
        None => app.fallback(handler_404),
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
        return axum::serve(listener, app)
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
        .serve(app.into_make_service())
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

fn api_router(max_upload_size: usize) -> Router<AppState> {
    Router::new()
        .route("/healthz", get(health))
        .merge(tasks::cancel::router())
        .merge(tasks::create::router(max_upload_size))
        .merge(tasks::get::router())
        .merge(tasks::report::router())
        .merge(tasks::artifacts::router())
        .merge(samples::router())
        .merge(images::router())
        .merge(machines::router())
        .merge(plugins::router())
        .merge(recipes::create::router())
        .merge(recipes::get::router())
        .merge(recipes::update::router())
        .merge(recipes::delete::router())
        .merge(transforms::create::router())
        .merge(transforms::get::router())
        .merge(transforms::update::router())
        .merge(transforms::delete::router())
        .merge(search::router())
        .merge(events::router())
        .merge(identify::router(max_upload_size))
}

async fn health() -> &'static str {
    "ok"
}

async fn handler_404() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        "The requested resource was not found",
    )
}
