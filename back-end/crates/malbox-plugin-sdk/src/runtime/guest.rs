//! Guest plugin runtime - exposes a [`GuestPlugin`] as a gRPC server.
//!
//! Guest plugins run inside a VM. The daemon is the gRPC client; this
//! runtime spins up the matching server using the [`GuestPlugin`] trait
//! implementation. The server only speaks mutual TLS, with the listen
//! address, directories and credentials provisioning embedded into the
//! binary's embedded configuration block (see [`embedded_config()`]).
//!
//! Module layout:
//! - [`mod@self`] - `GuestRuntime`, `GuestRuntimeConfig` (public API)
//! - [`embedded_config`](mod@embedded_config) - the embedded configuration block
//! - [`files`] - file push/pull and path-traversal protection
//! - [`stream`] - result streaming + log entry conversion
//! - [`collector`] - auto-collection logic
//! - [`tls`] - mutual-TLS server configuration

pub(crate) mod collector;
mod embedded_config;
pub(crate) mod files;
mod stream;
mod tls;

use collector::{AutoCollectRule, AutoCollectSection};
pub use embedded_config::embedded_config;
pub use malbox_plugin_transport::embedded_config::{EmbeddedConfig, EmbeddedConfigError};

use crate::context::Context;
use crate::error::{Result, SdkError};
use crate::event::{Event, SampleProcess};
use crate::health::HealthStatus;
use crate::log::LogBus;
use crate::plugin::guest::{GuestPlugin, LaunchOutcome, LaunchSpec};
use crate::stash::StashConfig;

use super::rpc::{self, GuestAgentImpl, PluginServiceImpl, TaskDriver, TaskRun};

use malbox_plugin_transport::messages::events::Event as SystemEvent;
use malbox_plugin_transport::plugin::GuestAgentServiceServer;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_stream::StreamExt as _;
use tracing::{debug, info, warn};

/// An auto-collect rule baked into the plugin binary: files matching
/// `include` (and not `exclude`) are pushed as artifacts with `relation`
/// (an [`ArtifactRelation`](crate::artifact::ArtifactRelation) discriminant).
#[derive(Debug, Clone, Copy)]
pub struct AutoCollectRuleRuntime {
    /// Glob patterns (relative to the artifact dir) of files this rule collects.
    pub include: &'static [&'static str],
    /// Glob patterns excluded even when they match `include`.
    pub exclude: &'static [&'static str],
    /// Wire value of the [`ArtifactRelation`](crate::artifact::ArtifactRelation) to push with.
    pub relation: u8,
    /// Whether the daemon should analyse the collected artifacts.
    pub analyze: bool,
}

/// Auto-collection settings for a single directory (artifacts or external logs).
///
/// These values are baked into the plugin binary at compile time by the
/// `#[malbox::handlers]` macro, which reads them from `plugin.toml`.
#[derive(Debug, Clone, Copy)]
pub struct AutoCollectRuntimeConfig {
    /// Whether auto-collection is enabled for this directory.
    pub enabled: bool,
    /// Glob patterns for files to include (e.g. `["**/*.log"]`).
    pub include: &'static [&'static str],
    /// Glob patterns for files to exclude.
    pub exclude: &'static [&'static str],
    /// Skip files larger than this (bytes). Prevents collecting huge dumps.
    pub max_file_size: u64,
    /// Artifact rules (only used for `auto_collect_artifacts`).
    pub rules: &'static [AutoCollectRuleRuntime],
}

/// Configuration for the guest plugin runtime.
///
/// All values are baked into the plugin binary at compile time by the
/// `#[malbox::handlers]` macro (sourced from `plugin.toml`), so the config can be
/// a `const`. Identity (listen address, directories, TLS) is not part of it:
/// it comes from the [`EmbeddedConfig`] embedded into the binary at provisioning.
#[derive(Debug, Clone, Copy)]
pub struct GuestRuntimeConfig {
    /// Results larger than this (bytes) are stashed to disk instead of sent inline.
    pub stash_threshold_bytes: usize,
    /// How long (seconds) a stashed result can remain un-pulled before cleanup.
    pub stash_ttl_secs: u64,
    /// `tracing` filter directive (e.g. `"info"` or `"my_plugin=debug"`).
    pub log_filter: &'static str,
    /// Default analysis timeout in seconds if the daemon does not specify one.
    pub analysis_timeout: u64,
    /// Auto-collection settings for the artifact directory.
    pub auto_collect_artifacts: AutoCollectRuntimeConfig,
    /// Auto-collection settings for the external log directory.
    pub auto_collect_external_logs: AutoCollectRuntimeConfig,
}

/// Sweep log overflow files older than 10 minutes. Called once on runtime
/// startup to clean up orphans from prior crashed runs.
pub fn sweep_log_overflow_orphans(log_dir: &std::path::Path) {
    use std::time::{Duration, SystemTime};

    const ORPHAN_SWEEP_GRACE_SECS: u64 = 10 * 60;
    let grace = Duration::from_secs(ORPHAN_SWEEP_GRACE_SECS);
    let now = SystemTime::now();

    let Ok(read_dir) = std::fs::read_dir(log_dir) else {
        return;
    };

    for entry in read_dir.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".overflow.jsonl") {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
        if age > grace {
            let _ = std::fs::remove_file(&path);
        }
    }
}

// ---------------------------------------------------------------------------
// GuestDriver - runs guest tasks for the shared PluginService
// ---------------------------------------------------------------------------

/// [`TaskDriver`] running a [`GuestPlugin`]'s linear task lifecycle.
struct GuestDriver<P> {
    plugin: Arc<P>,
    sample_dir: PathBuf,
    artifact_dir: PathBuf,
    external_log_dir: PathBuf,
    auto_collect_artifacts: AutoCollectSection,
    auto_collect_external_logs: AutoCollectSection,
    default_timeout: u64,
    /// Contexts of the running detonation tasks, by task id.
    contexts: Mutex<HashMap<i32, Context>>,
    /// Context passed to `on_event` for system events.
    plugin_ctx: Context,
}

impl<P: GuestPlugin> GuestDriver<P> {
    /// The context of running task `task_id`.
    fn context(&self, task_id: i32) -> std::result::Result<Context, String> {
        self.contexts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&task_id)
            .cloned()
            .ok_or_else(|| format!("no running detonation for task {task_id}"))
    }
}

/// Error of a launch or resume request to a plugin that does not create
/// processes.
const NOT_A_CREATOR: &str = "this plugin does not create processes";

impl<P: GuestPlugin> TaskDriver for GuestDriver<P> {
    fn health(&self) -> HealthStatus {
        self.plugin.health_check()
    }

    fn resolve_sample(&self, path: &str) -> PathBuf {
        if Path::new(path).is_relative() && !path.is_empty() {
            self.sample_dir.join(path)
        } else {
            PathBuf::from(path)
        }
    }

    fn run_task(&self, run: TaskRun) {
        stream::guest_linear_task(
            self.plugin.as_ref(),
            stream::TaskExecution {
                task_id: run.task_id,
                sample_path: run.sample_path,
                config: run.config,
                result_tx: run.result_tx,
                proto_tx: run.proto_tx,
                stop_rx: run.stop_rx,
                stash: run.stash,
                artifact_dir: self.artifact_dir.clone(),
                external_log_dir: self.external_log_dir.clone(),
                auto_collect_artifacts: self.auto_collect_artifacts.clone(),
                auto_collect_external_logs: self.auto_collect_external_logs.clone(),
                default_timeout: self.default_timeout,
            },
            &self.contexts,
        );
    }

    fn deliver_event(&self, event: SystemEvent) {
        let Some(event) = Event::from_system(&event) else {
            return;
        };
        if let Err(e) = self.plugin.on_event(&self.plugin_ctx, &event) {
            warn!(error = %e, event = event.name(), "on_event error");
        }
    }

    fn sample_created(
        &self,
        task_id: i32,
        sample: SampleProcess,
    ) -> std::result::Result<(), String> {
        let ctx = self.context(task_id)?;
        self.plugin
            .on_event(&ctx, &Event::SampleCreated(sample))
            .map_err(|e| e.to_string())
    }

    /// The spec is interpreted here (see [`resolve_launch_cwd`]), so the
    /// plugin only creates the process.
    fn launch(
        &self,
        task_id: i32,
        mut spec: LaunchSpec,
    ) -> std::result::Result<LaunchOutcome, String> {
        let ctx = self.context(task_id)?;
        let Some((create, _)) = self.plugin.jobs().creator() else {
            return Err(NOT_A_CREATOR.into());
        };
        resolve_launch_cwd(&self.sample_dir, &mut spec)?;
        let launch = malbox_guest::launch::platform::prepare(&spec).map_err(|e| e.to_string())?;
        create(self.plugin.as_ref(), &ctx, &launch).map_err(|e| e.to_string())
    }

    fn resume(&self, task_id: i32, pid: u32) -> std::result::Result<(), String> {
        let ctx = self.context(task_id)?;
        let Some((_, resume)) = self.plugin.jobs().creator() else {
            return Err(NOT_A_CREATOR.into());
        };
        resume(self.plugin.as_ref(), &ctx, pid).map_err(|e| e.to_string())
    }
}

/// Like guest commands, a sample runs in the sample dir unless its spec
/// names another directory; relative ones resolve inside the sample dir.
pub(crate) fn resolve_launch_cwd(
    sample_dir: &Path,
    spec: &mut LaunchSpec,
) -> std::result::Result<(), String> {
    let cwd = match spec.cwd.as_deref() {
        None => sample_dir.to_path_buf(),
        Some(cwd) if Path::new(cwd).is_absolute() => PathBuf::from(cwd),
        Some(cwd) => files::resolve_path(sample_dir, cwd)?,
    };
    spec.cwd = Some(cwd.to_string_lossy().into_owned());
    Ok(())
}

// ---------------------------------------------------------------------------
// GuestRuntime - public API
// ---------------------------------------------------------------------------

/// Runtime for [`GuestPlugin`] implementations.
///
/// Runs a linear lifecycle per detonation task: `DetonationStarted` ->
/// READY -> wait -> `DetonationStopped`, with auto-collection of artifacts
/// and external logs.
pub struct GuestRuntime<P: Send + Sync + 'static> {
    plugin: Arc<P>,
    config: GuestRuntimeConfig,
    embedded: EmbeddedConfig,
    log_bus: Option<Arc<LogBus>>,
}

impl<P: Send + Sync + 'static> std::fmt::Debug for GuestRuntime<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestRuntime")
            .field("config", &self.config)
            .field("listen", &self.embedded.listen)
            .field("log_bus", &self.log_bus)
            .finish_non_exhaustive()
    }
}

impl<P: GuestPlugin> GuestRuntime<P> {
    /// Create a guest runtime from the compiled-in `config` and the
    /// provisioned `embedded`.
    pub fn new(plugin: P, config: GuestRuntimeConfig, embedded: EmbeddedConfig) -> Self {
        Self {
            plugin: Arc::new(plugin),
            config,
            embedded,
            log_bus: None,
        }
    }

    /// Attach an externally-created [`LogBus`] so the gRPC log stream uses
    /// the same bus that the tracing layer / C++ FFI already writes to.
    #[must_use]
    pub fn with_log_bus(mut self, bus: Arc<LogBus>) -> Self {
        self.log_bus = Some(bus);
        self
    }

    /// Start the gRPC server and block until shutdown.
    ///
    /// The server listens on the embedded configuration's address and requires mutual
    /// TLS with the embedded configuration's credentials: it accepts only clients whose
    /// certificate was issued by the bound CA. With
    /// [`EmbeddedConfig::reject_local_peers`], connections from loopback or from
    /// the guest's own address are dropped before the TLS handshake.
    ///
    /// The plugin's `on_start` runs once logging is set up; its `on_stop`
    /// runs after the server stops, when `on_start` succeeded.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Init`] if the TLS credentials are invalid, a
    /// runtime directory or the result stash cannot be created, or the gRPC
    /// server fails to bind or serve, plus the plugin's own `on_start` error.
    pub async fn run(self) -> Result<()> {
        let embedded = self.embedded;
        let mut server = tls::server(
            &embedded.tls_ca_pem,
            &embedded.tls_cert_pem,
            &embedded.tls_key_pem,
        )?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let sample_dir = PathBuf::from(&embedded.sample_dir);
        let artifact_dir = PathBuf::from(&embedded.artifact_dir);
        let stash_dir = PathBuf::from(&embedded.stash_dir);
        let log_dir = PathBuf::from(&embedded.log_dir);
        let external_log_dir = PathBuf::from(&embedded.external_log_dir);

        // Ensure all runtime directories exist.
        for (label, dir) in [
            ("sample_dir", &sample_dir),
            ("artifact_dir", &artifact_dir),
            ("stash_dir", &stash_dir),
            ("log_dir", &log_dir),
            ("external_log_dir", &external_log_dir),
        ] {
            tokio::fs::create_dir_all(dir)
                .await
                .map_err(|e| SdkError::Init(format!("failed to create {label}: {e}")))?;
        }

        let stash = rpc::start_stash(
            &stash_dir,
            StashConfig {
                threshold_bytes: self.config.stash_threshold_bytes,
                ttl: std::time::Duration::from_secs(self.config.stash_ttl_secs),
            },
        )?;

        // Use the externally-provided LogBus (C++ FFI path where tracing
        // was already initialised with this bus), or create a fresh one and
        // install the tracing layer ourselves (Rust SDK path).
        let log_bus = self.log_bus.unwrap_or_else(|| {
            const LOG_BUS_CAPACITY: usize = 1024;
            sweep_log_overflow_orphans(&log_dir);
            let overflow_path = log_dir.join(format!("run-{}.overflow.jsonl", std::process::id()));
            let bus = Arc::new(LogBus::with_overflow(LOG_BUS_CAPACITY, overflow_path));
            crate::internal::init_tracing(self.config.log_filter, Some(Arc::clone(&bus)));
            bus
        });

        // After tracing is up, so the plugin's start-up logs and failure are
        // recorded.
        if let Err(e) = self.plugin.on_start(&HashMap::new()) {
            tracing::error!(error = %e, "on_start failed");
            return Err(e);
        }
        let plugin = Arc::clone(&self.plugin);

        let to_section = |cfg: &AutoCollectRuntimeConfig| AutoCollectSection {
            enabled: cfg.enabled,
            include: cfg.include.iter().map(|s| (*s).to_string()).collect(),
            exclude: cfg.exclude.iter().map(|s| (*s).to_string()).collect(),
            max_file_size: cfg.max_file_size,
            rules: cfg
                .rules
                .iter()
                .filter_map(AutoCollectRule::compile)
                .collect(),
        };
        let mut external_logs = to_section(&self.config.auto_collect_external_logs);
        if !external_logs.rules.is_empty() {
            warn!(
                "auto-collect rules are only supported for artifacts; ignoring external_logs rules"
            );
            external_logs.rules.clear();
        }

        let driver = Arc::new(GuestDriver {
            plugin: self.plugin,
            sample_dir: sample_dir.clone(),
            artifact_dir: artifact_dir.clone(),
            external_log_dir,
            auto_collect_artifacts: to_section(&self.config.auto_collect_artifacts),
            auto_collect_external_logs: external_logs,
            default_timeout: self.config.analysis_timeout,
            contexts: Mutex::new(HashMap::new()),
            plugin_ctx: Context::plugin_level(Arc::new(())),
        });
        let plugin_service = PluginServiceImpl::new(driver, log_bus, stash, shutdown_tx);
        let agent = GuestAgentImpl {
            sample_dir,
            artifact_dir,
        };

        let router = server
            .add_service(plugin_service.into_server())
            .add_service(GuestAgentServiceServer::new(agent));
        let outcome = serve_router(router, &embedded, shutdown_rx).await;
        if let Err(e) = plugin.on_stop() {
            tracing::error!(error = %e, "on_stop error");
        }
        outcome
    }

    /// Start the gRPC server, creating a tokio runtime if needed.
    ///
    /// This is the entry point for `fn main()` style plugins that don't
    /// already have an async runtime.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Init`] if the tokio runtime cannot be created,
    /// plus every error [`run`](Self::run) can return.
    pub fn run_blocking(self) -> Result<()> {
        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| SdkError::Init(format!("failed to create tokio runtime: {e}")))?;
        rt.block_on(self.run())
    }
}

/// Serve `router` on the embedded configuration's address until `shutdown`
/// fires.
async fn serve_router(
    router: tonic::transport::server::Router,
    embedded: &EmbeddedConfig,
    shutdown: oneshot::Receiver<()>,
) -> Result<()> {
    let addr = embedded.listen;
    let incoming = listen(embedded).await?;

    info!(address = %addr, "Guest plugin gRPC server starting (mutual TLS)");

    router
        .serve_with_incoming_shutdown(incoming, async {
            let _ = shutdown.await;
        })
        .await
        .map_err(|e| {
            let mut msg = format!("gRPC server error on {addr}: {e}");
            let mut source = std::error::Error::source(&e);
            while let Some(cause) = source {
                let _ = write!(msg, "\n  caused by: {cause}");
                source = std::error::Error::source(cause);
            }
            SdkError::Init(msg)
        })?;

    info!("Guest plugin gRPC server stopped");
    Ok(())
}

/// Accepted connections on the embedded configuration's address, with `TCP_NODELAY` set
/// (tonic ignores `Server::tcp_nodelay` for a custom incoming stream); with
/// [`EmbeddedConfig::reject_local_peers`], those from local
/// peers ([`is_local_peer`]) are dropped before the TLS handshake.
async fn listen(
    embedded: &EmbeddedConfig,
) -> Result<impl tokio_stream::Stream<Item = std::io::Result<TcpStream>>> {
    let addr = embedded.listen;
    let reject_local = embedded.reject_local_peers;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| SdkError::Init(format!("failed to listen on {addr}: {e}")))?;
    Ok(tonic::transport::server::TcpIncoming::from(listener)
        .with_nodelay(Some(true))
        .filter(move |accepted| match accepted {
            Ok(stream) if reject_local && is_local_peer(stream) => {
                debug!(peer = ?stream.peer_addr().ok(), "dropping connection from a local peer");
                false
            }
            _ => true,
        }))
}

/// Whether `stream` comes from loopback or from this host's own address.
/// A stream whose addresses cannot be read counts as local.
fn is_local_peer(stream: &TcpStream) -> bool {
    match (stream.peer_addr(), stream.local_addr()) {
        (Ok(peer), Ok(local)) => peer.ip().is_loopback() || peer.ip() == local.ip(),
        _ => true,
    }
}

/// Entry point of a guest plugin binary: run `plugin` with the configuration
/// embedded into this binary.
///
/// Exits with status 2 when the binary is unconfigured or its embedded
/// configuration block is corrupt
/// (silently: nothing identifying is printed), 1 when the runtime fails and
/// 0 after a clean shutdown.
pub fn run_main<P: GuestPlugin>(plugin: P, config: GuestRuntimeConfig) -> ! {
    let Ok(Some(embedded)) = embedded_config() else {
        std::process::exit(2);
    };
    match GuestRuntime::new(plugin, config, embedded).run_blocking() {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            tracing::error!(error = %e);
            std::process::exit(1)
        }
    }
}

#[cfg(test)]
mod guest_runtime_config_tests {
    use super::*;

    const STATIC_SANITY: GuestRuntimeConfig = GuestRuntimeConfig {
        stash_threshold_bytes: 1_048_576,
        stash_ttl_secs: 120,
        log_filter: "info",
        analysis_timeout: 120,
        auto_collect_artifacts: AutoCollectRuntimeConfig {
            enabled: true,
            include: &["**/*"],
            exclude: &[],
            max_file_size: 50 * 1024 * 1024,
            rules: &[AutoCollectRuleRuntime {
                include: &["drops/**"],
                exclude: &[],
                relation: 2,
                analyze: true,
            }],
        },
        auto_collect_external_logs: AutoCollectRuntimeConfig {
            enabled: true,
            include: &["**/*"],
            exclude: &[],
            max_file_size: 50 * 1024 * 1024,
            rules: &[],
        },
    };

    #[test]
    fn guest_runtime_config_is_const_constructible() {
        // Compilation of STATIC_SANITY above is the actual check.
        assert_eq!(STATIC_SANITY.stash_ttl_secs, 120);
    }

    #[tokio::test]
    async fn loopback_peers_are_local() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        assert!(is_local_peer(&accepted.unwrap().0));
    }
}
