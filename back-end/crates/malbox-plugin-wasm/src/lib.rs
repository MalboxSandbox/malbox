//! WebAssembly component plugins, run by wasmtime inside the daemon.
//!
//! A WASM plugin is a component implementing the `plugin` world of the
//! `malbox:plugin` package (`crates/malbox-wasm-sdk/wit/plugin.wit`), or its
//! `connector` world when the manifest has a `[connector]` table. It runs
//! sandboxed: no filesystem, sockets or environment; everything it may do
//! beyond computing goes through the host imports and is checked against its
//! [`Grants`], which come from its manifest's `[capabilities]`.
//!
//! [`Runtime`] owns the engine and compiles components into [`Component`]s;
//! [`Component::run`] runs one job in a fresh instance.

mod bindings;
mod component;
mod host;
mod http;
mod runtime;
mod store;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub use component::Component;
use malbox_plugin_core::artifact::ArtifactMeta;
use malbox_plugin_core::data::parse_egress;
use malbox_plugin_core::failure::FailureCode;
use malbox_plugin_core::manifest::{
    ConnectorConfig, DEFAULT_WASM_MEMORY_MB, PluginManifest, RateLimit, parse_rate,
};
use malbox_plugin_core::report::ReportReader;
pub use runtime::Runtime;
pub use store::{HostStore, MemoryStore, StoreError};

/// Daemon-wide settings of the WASM runtime.
pub struct WasmSettings {
    /// Directory of wasmtime's compiled-code cache.
    pub cache_dir: PathBuf,
    /// Secret files, read as `<secrets_dir>/<plugin>/<name>`.
    pub secrets_dir: PathBuf,
    /// Key/value store and rate-limit windows.
    pub store: Arc<dyn HostStore>,
}

impl std::fmt::Debug for WasmSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmSettings")
            .field("cache_dir", &self.cache_dir)
            .field("secrets_dir", &self.secrets_dir)
            .finish_non_exhaustive()
    }
}

/// What one WASM plugin may do, resolved from its manifest and the operator
/// configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grants {
    /// The component file.
    pub component: PathBuf,
    /// Whether the plugin may read the sample bytes.
    pub sample: bool,
    /// `(lowercase host, port)` destinations the plugin may reach over HTTPS.
    pub egress: BTreeSet<(String, u16)>,
    /// Names of the secrets the plugin may use.
    pub secrets: Vec<String>,
    /// Request rate limits shared by every instance of the plugin.
    pub rate: Vec<RateLimit>,
    /// Linear-memory limit in MiB.
    pub memory_mb: u32,
    /// The connector trigger the component serves through the `connector`
    /// world; `None` for a plugin (`plugin` world).
    pub connector: Option<ConnectorConfig>,
}

impl Grants {
    /// What `manifest` asks for, for the component at `component`:
    /// `[capabilities]` (egress and rate parsed, `memory_mb` defaulted to
    /// [`DEFAULT_WASM_MEMORY_MB`]) and `[connector]`.
    ///
    /// # Errors
    ///
    /// The reason an egress or rate entry does not parse.
    pub fn from_manifest(manifest: &PluginManifest, component: PathBuf) -> Result<Self, String> {
        let caps = &manifest.capabilities;
        let egress = caps
            .egress
            .iter()
            .map(|e| {
                parse_egress(e).map_err(|reason| format!("invalid egress entry '{e}': {reason}"))
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        let rate = caps
            .rate
            .iter()
            .map(|r| parse_rate(r).map_err(|reason| format!("invalid rate entry '{r}': {reason}")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            component,
            sample: caps.sample,
            egress,
            secrets: caps.secrets.clone(),
            rate,
            memory_mb: caps.memory_mb.unwrap_or(DEFAULT_WASM_MEMORY_MB),
            connector: manifest.connector.clone(),
        })
    }
}

/// One job for a WASM plugin.
pub struct RunRequest {
    /// Task the job belongs to.
    pub task_id: i32,
    /// The sample (artifact) file.
    pub sample_path: PathBuf,
    /// The job config map (`malbox_plugin_core::job_config` keys).
    pub config: HashMap<String, String>,
    /// Time the job may run, host calls included.
    pub timeout: Duration,
    /// Receives the plugin's progress reports.
    pub progress: Option<Arc<dyn Fn(f64, String) + Send + Sync>>,
    /// Reads the task's reports; `None` outside final-stage jobs.
    pub reports: Option<Arc<dyn ReportReader>>,
    /// Output limits.
    pub limits: OutputLimits,
}

impl std::fmt::Debug for RunRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunRequest")
            .field("task_id", &self.task_id)
            .field("sample_path", &self.sample_path)
            .field("timeout", &self.timeout)
            .field("limits", &self.limits)
            .field("reports", &self.reports.is_some())
            .finish_non_exhaustive()
    }
}

/// Bounds on what one job may output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputLimits {
    /// Largest single output, in bytes.
    pub max_output_bytes: u64,
    /// Largest total of every output of the job, in bytes.
    pub max_task_bytes: u64,
    /// Most outputs of the job.
    pub max_outputs: usize,
}

impl OutputLimits {
    /// The daemon's limits for every plugin: 256 MiB per output, 1 GiB per
    /// job, 4096 outputs.
    pub const DAEMON: Self = Self {
        max_output_bytes: malbox_plugin_core::output_limits::MAX_OUTPUT_BYTES,
        max_task_bytes: malbox_plugin_core::output_limits::MAX_TASK_BYTES,
        max_outputs: malbox_plugin_core::output_limits::MAX_OUTPUTS,
    };
}

impl Default for OutputLimits {
    /// [`OutputLimits::DAEMON`].
    fn default() -> Self {
        Self::DAEMON
    }
}

/// One result of a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// Result name: `report`, a reserved `malbox.*` name, or an artifact name.
    pub name: String,
    /// Payload.
    pub data: Vec<u8>,
    /// Whether `data` is JSON (else opaque bytes).
    pub json: bool,
    /// Set for an emitted artifact.
    pub artifact: Option<ArtifactMeta>,
}

/// A component could not be prepared.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WasmError {
    /// The engine, its code cache, linker or HTTP client could not be set up.
    #[error("wasm engine: {reason}")]
    Engine {
        /// What failed, with its causes.
        reason: String,
    },
    /// The file is not a component implementing the world its manifest
    /// selects: `plugin`, or `connector` when it has a `[connector]` table.
    #[error("invalid component {}: {reason}", path.display())]
    InvalidComponent {
        /// The component file.
        path: PathBuf,
        /// Why it was rejected, with its causes.
        reason: String,
    },
}

/// A job did not produce outputs.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RunError {
    /// The job ran out of time.
    #[error("timed out")]
    Timeout,
    /// The plugin asked to be retried after `after`.
    #[error("plugin asked to be retried in {after:?}: {reason}")]
    Transient {
        /// How long to wait; zero leaves it to the scheduler.
        after: Duration,
        /// Why, as the plugin reported it (secrets redacted).
        reason: String,
    },
    /// The plugin failed or trapped: which kind of failure it is, and what
    /// went wrong (secrets redacted).
    #[error("{1}")]
    Failed(FailureCode, String),
    /// The plugin broke a host rule, e.g. an output limit.
    #[error("{0}")]
    Violation(String),
}
