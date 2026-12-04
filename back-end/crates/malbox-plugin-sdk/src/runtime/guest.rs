//! Guest plugin runtime - exposes a [`GuestPlugin`] as a gRPC server.
//!
//! Guest plugins run inside a VM. The daemon is the gRPC client; this
//! runtime spins up the matching server using the [`GuestPlugin`] trait
//! implementation. The server only speaks mutual TLS, with credentials
//! installed by provisioning (see [`GUEST_TLS_DIR_ENV`]).
//!
//! Module layout:
//! - [`mod@self`] - `GuestRuntime`, `GuestRuntimeConfig` (public API)
//! - [`files`] - file push/pull and path-traversal protection
//! - [`stream`] - result streaming + log entry conversion
//! - [`collector`] - auto-collection logic
//! - [`tls`] - mutual-TLS credential loading

pub(crate) mod collector;
pub(crate) mod files;
mod stream;
mod tls;

use collector::{AutoCollectRule, AutoCollectSection};
pub use tls::GUEST_TLS_DIR_ENV;

use crate::error::{Result, SdkError};
use crate::health::HealthStatus;
use crate::log::LogBus;
use crate::plugin::guest::GuestPlugin;
use crate::stash::StashConfig;

use super::rpc::{self, GuestAgentImpl, PluginServiceImpl, TaskDriver, TaskRun};

use malbox_plugin_transport::messages::events::Event;
use malbox_plugin_transport::plugin::GuestAgentServiceServer;

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::oneshot;
use tracing::{info, warn};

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
/// `#[guest_plugin]` macro, which reads them from `plugin.toml`.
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
/// `#[guest_plugin]` macro (sourced from `plugin.toml`). Paths use
/// `&'static str` so the config can be a `const`.
#[derive(Debug, Clone, Copy)]
pub struct GuestRuntimeConfig {
    /// Address the gRPC server binds to (e.g. `0.0.0.0:50100`).
    pub listen_addr: SocketAddr,
    /// Directory where the daemon pushes sample files.
    pub sample_dir: &'static str,
    /// Directory where plugins write artifact files for collection.
    pub artifact_dir: &'static str,
    /// Directory used for the disk-backed result stash.
    pub stash_dir: &'static str,
    /// Directory for log overflow files when the ring buffer is full.
    pub log_dir: &'static str,
    /// Directory for external log files collected after analysis.
    pub external_log_dir: &'static str,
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
}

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
        );
    }

    fn deliver_event(&self, _event: Event) {}
}

// ---------------------------------------------------------------------------
// GuestRuntime - public API
// ---------------------------------------------------------------------------

/// Runtime for [`GuestPlugin`] implementations.
///
/// Runs a linear lifecycle per task: `on_start` -> `execute_sample` -> wait
/// -> `on_stop`, with auto-collection of artifacts and external logs.
pub struct GuestRuntime<P: Send + Sync + 'static> {
    plugin: Arc<P>,
    config: GuestRuntimeConfig,
    log_bus: Option<Arc<LogBus>>,
}

impl<P: Send + Sync + 'static> std::fmt::Debug for GuestRuntime<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestRuntime")
            .field("config", &self.config)
            .field("log_bus", &self.log_bus)
            .finish_non_exhaustive()
    }
}

impl<P: GuestPlugin> GuestRuntime<P> {
    /// Create a guest runtime with custom configuration.
    pub fn with_config(plugin: P, config: GuestRuntimeConfig) -> Self {
        Self {
            plugin: Arc::new(plugin),
            config,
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
    /// The server requires mutual TLS: it loads `ca.pem`, `server.pem` and
    /// `server.key` from `tls/` next to the executable (or from
    /// [`GUEST_TLS_DIR_ENV`]) and accepts only clients whose certificate was
    /// issued by that CA.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Init`] if the TLS credentials are missing or
    /// invalid, a runtime directory or the result stash cannot be created,
    /// or the gRPC server fails to bind or serve.
    pub async fn run(self) -> Result<()> {
        let tls_dir = tls::tls_dir()?;
        let mut server = tls::server(&tls_dir)?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let sample_dir: PathBuf = PathBuf::from(self.config.sample_dir);
        let artifact_dir: PathBuf = PathBuf::from(self.config.artifact_dir);
        let stash_dir: PathBuf = PathBuf::from(self.config.stash_dir);
        let log_dir: PathBuf = PathBuf::from(self.config.log_dir);
        let external_log_dir: PathBuf = PathBuf::from(self.config.external_log_dir);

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
                own_files: false,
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
        });
        let plugin_service = PluginServiceImpl::new(driver, log_bus, stash, shutdown_tx);
        let agent = GuestAgentImpl {
            sample_dir,
            artifact_dir,
        };

        let addr = self.config.listen_addr;

        info!(address = %addr, tls_dir = %tls_dir.display(), "Guest plugin gRPC server starting (mutual TLS)");

        server
            .add_service(plugin_service.into_server())
            .add_service(GuestAgentServiceServer::new(agent))
            .serve_with_shutdown(addr, async {
                let _ = shutdown_rx.await;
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

#[cfg(test)]
mod guest_runtime_config_tests {
    use super::*;

    const STATIC_SANITY: GuestRuntimeConfig = GuestRuntimeConfig {
        listen_addr: std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::UNSPECIFIED,
            50100,
        )),
        sample_dir: "/opt/malbox/samples",
        artifact_dir: "/opt/malbox/artifacts",
        stash_dir: "/opt/malbox/stash",
        log_dir: "/opt/malbox/logs",
        external_log_dir: "/opt/malbox/ext-logs",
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
        assert_eq!(STATIC_SANITY.listen_addr.port(), 50100);
    }
}
