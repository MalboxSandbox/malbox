//! Malbox analysis orchestrator.
//!
//! A task owns a DAG of artifacts: the submitted sample plus every file a
//! plugin extracts, drops or outputs. Each analysed artifact gets one host
//! job per routed host plugin and at most one detonation job. Jobs live in
//! Postgres and are released stage by stage; one actor per active task owns
//! every artifact and task state change, while executors claim and run jobs.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use malbox_config::{NetworkConfig, OrchestrationConfig};
use malbox_database::PgPool;
use malbox_file_identification::Identify;
use malbox_guest::pki::NetworkCa;
use malbox_plugin_manager::discovery::snapshot::PluginSnapshot;
use malbox_plugin_manager::manager::PluginManager;
use malbox_plugin_transport::TransportEmitter;
use malbox_resources::{MachinePool, ResolvedTransport};
use malbox_utils::BlobStore;
use serde::Deserialize;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod actor;
mod admission;
/// Cross-plugin rollup of plugin reports.
pub mod aggregate;
mod cache;
mod capabilities;
mod companions;
mod config;
mod coordinator;
mod enrichment;
mod error;
mod executor;
/// Fetching samples by hash from the fetch connectors.
pub mod fetch;
/// What a task's results are missing.
pub mod gaps;
mod ingest;
mod interest;
mod jobctx;
mod live;
mod network;
pub mod package;
mod params;
mod plan;
mod policy;
mod recursion;
mod reports;
mod rescan;
pub mod routing;
mod runner;
mod running;
mod session;
mod submission;
#[cfg(test)]
mod testdb;
mod verdict;

pub use error::{Result, SchedulerError};
pub use live::{
    ArtifactChanged, IndicatorChanged, JobChanged, JobProgress, LiveEvent, ProgressReporter,
    TaskChanged,
};
pub use malbox_database::repositories::indicators::LookupMode;
pub use params::*;
pub use plan::DetonationRequest;
pub use routing::{AnalyzerSpec, DetonationProfile, RoutingTable};
pub use runner::{
    AcquireResult, Companion, DetonationJobRequest, DetonationRun, DetonationRunner,
    GuestLogCapture, HostJobRequest, HostJobRunner, JobRunError, Lease, PluginOutputs,
};
pub use submission::{NewSubmission, TaskOwner, create_task, ensure_sample_for_artifact};

use actor::ControlCmd;
use coordinator::Command;
use executor::Executors;
use live::LiveEvents;
use runner::{MachineDetonationRunner, PluginManagerHostRunner};
use running::RunningJobs;

/// Everything the orchestrator needs besides the plugin manager and the
/// machine pool.
#[derive(Clone)]
pub struct OrchestratorCore {
    /// Postgres pool holding tasks, artifacts and jobs.
    pub db: PgPool,
    /// Blob store for samples, extracted artifacts and plugin reports.
    pub blobs: Arc<BlobStore>,
    /// Orchestration limits, timeouts and detonation profiles.
    pub settings: Arc<OrchestrationConfig>,
    /// `[network]`: the routes detonations can take.
    pub network: Arc<NetworkConfig>,
    /// CA of network simulators; `None` when no route is one.
    pub network_ca: Option<Arc<NetworkCa>>,
    /// Identifies stored files: `malbox_file_identification::Identifier` in production.
    pub identifier: Arc<dyn Identify>,
    /// `PluginManager::emitter()` in production, `()` in tests.
    pub events: Arc<dyn TransportEmitter + Send + Sync>,
    /// `[guest]`: where built guest variants live.
    pub guest: Arc<malbox_config::GuestConfig>,
}

impl std::fmt::Debug for OrchestratorCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrchestratorCore")
            .field("blobs", &self.blobs)
            .finish_non_exhaustive()
    }
}

/// What happens to an artifact's descendants when it is canceled: `cancel`
/// (the default) also cancels each child whose parents are all canceled,
/// recursively; `keep` lets the children continue.
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DescendantPolicy {
    /// Cancel children whose every parent is cancelled.
    #[default]
    Cancel,
    /// Let children continue.
    Keep,
}

/// How a rescan treats results already in the result cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CacheUse {
    /// Replay cached results when a usable entry exists.
    Reuse,
    /// Run the jobs again even when a cached result exists.
    Bypass,
}

/// Which artifacts a priority change applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PriorityScope {
    /// Only the named artifact.
    Artifact,
    /// The named artifact and every descendant.
    Subtree,
}

/// Why a task control request (cancel, rescan, reprioritise) was refused.
#[derive(Debug, thiserror::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by malbox-http to pick HTTP status codes"
)]
pub enum ControlError {
    /// No active task has the given id.
    #[error("task not found")]
    TaskNotFound,
    /// The task has no artifact with the given id.
    #[error("artifact not found")]
    ArtifactNotFound,
    /// The task has no job with the given id.
    #[error("job not found")]
    JobNotFound,
    /// The request is incompatible with the current task or artifact state.
    #[error("{0}")]
    Conflict(String),
    /// A database or bookkeeping failure while applying the request.
    #[error("internal error: {0}")]
    Internal(#[source] SchedulerError),
    /// The orchestrator stopped, or dropped the request while shutting down.
    #[error("orchestrator unavailable: {0}")]
    Unavailable(&'static str),
}

/// State shared by the coordinator, the task actors and the executors.
pub(crate) struct Shared {
    pub core: Arc<OrchestratorCore>,
    /// Current routing table; replaced when the plugin set reloads.
    pub routing: Arc<ArcSwap<RoutingTable>>,
    pub running: RunningJobs,
    /// Live events for UI subscribers.
    pub live: Arc<LiveEvents>,
    pub executors: Executors,
    pub commands: mpsc::UnboundedSender<Command>,
    pub token: CancellationToken,
}

/// Cloneable handle to a running orchestrator.
#[derive(Clone)]
pub struct OrchestratorHandle {
    commands: mpsc::UnboundedSender<Command>,
    routing: Arc<ArcSwap<RoutingTable>>,
    core: Arc<OrchestratorCore>,
    live: Arc<LiveEvents>,
    /// Runs fetch connectors.
    host: Arc<dyn HostJobRunner>,
    /// Wakes the indicator lookup worker.
    enrichment: Arc<tokio::sync::Notify>,
}

/// Why indicator lookups could not be queued.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EnrichmentError {
    /// No indicator connector looks up the kind.
    #[error("no indicator connector looks up {0}")]
    NoConnector(String),
    /// A requested connector does not look up the kind.
    #[error("{connector} does not look up {kind}")]
    UnsupportedConnector {
        /// The requested connector.
        connector: String,
        /// The indicator kind.
        kind: String,
    },
    /// Queueing failed.
    #[error("{0}")]
    Database(String),
}

impl std::fmt::Debug for OrchestratorHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrchestratorHandle")
            .field("core", &self.core)
            .finish_non_exhaustive()
    }
}

impl OrchestratorHandle {
    /// Current plugin routing table. Replaced by
    /// [`reload_routing`](Self::reload_routing); work already planned keeps
    /// the table it was planned with.
    pub fn routing(&self) -> Arc<RoutingTable> {
        self.routing.load_full()
    }

    /// Rebuild the routing table from a new plugin registry snapshot so newly
    /// added, changed or removed plugins are routed from now on.
    ///
    /// # Errors
    ///
    /// Fails, keeping the current table, when a plugin's `accepts`/`rejects`
    /// or a profile's `accepts` is an invalid regular expression, a launch
    /// package file is invalid, or a package's own plugin list is invalid or
    /// its process creator lacks a capability the package needs.
    pub fn reload_routing(&self, snapshot: &PluginSnapshot) -> Result<()> {
        let table = build_routing(snapshot, &self.core.settings, &self.core.network)?;
        self.routing.store(Arc::new(table));
        Ok(())
    }

    /// Shared stores, database and settings used by the orchestrator.
    pub fn core(&self) -> &OrchestratorCore {
        &self.core
    }

    /// The indicator connectors that look up `kind`, by name; only those in
    /// `only` when given.
    ///
    /// # Errors
    ///
    /// [`EnrichmentError::NoConnector`] when none looks `kind` up;
    /// [`EnrichmentError::UnsupportedConnector`] for a name in `only` that
    /// does not.
    pub fn indicator_connectors(
        &self,
        kind: &str,
        only: Option<&[String]>,
    ) -> Result<Vec<String>, EnrichmentError> {
        let routing = self.routing.load();
        let all: Vec<String> = routing
            .indicator_connectors(kind)
            .into_iter()
            .map(|s| s.name.clone())
            .collect();
        if all.is_empty() {
            return Err(EnrichmentError::NoConnector(kind.to_owned()));
        }
        let Some(only) = only else {
            return Ok(all);
        };
        if let Some(missing) = only.iter().find(|name| !all.contains(name)) {
            return Err(EnrichmentError::UnsupportedConnector {
                connector: missing.clone(),
                kind: kind.to_owned(),
            });
        }
        Ok(all.into_iter().filter(|name| only.contains(name)).collect())
    }

    /// Queue lookups of indicator `indicator_id` by `connectors`;
    /// [`LookupMode::Force`] asks even when the stored answer is fresh.
    ///
    /// # Errors
    ///
    /// [`EnrichmentError::Database`] when queueing fails.
    pub async fn enqueue_enrichment(
        &self,
        indicator_id: i64,
        connectors: &[String],
        mode: LookupMode,
        requested_by: Option<uuid::Uuid>,
    ) -> Result<(), EnrichmentError> {
        malbox_database::repositories::indicators::enqueue_enrichment(
            &self.core.db,
            indicator_id,
            connectors,
            mode,
            requested_by,
        )
        .await
        .map_err(|e| EnrichmentError::Database(e.to_string()))?;
        self.enrichment.notify_one();
        Ok(())
    }

    /// Subscribe to live task, artifact, job and progress events. Events are
    /// published after the change is persisted. A receiver that falls more
    /// than the channel capacity behind gets
    /// [`RecvError::Lagged`](broadcast::error::RecvError::Lagged) and should
    /// refetch the state it shows.
    pub fn subscribe(&self) -> broadcast::Receiver<LiveEvent> {
        self.live.subscribe()
    }

    /// Latest progress of each running job of a task, by job id, one entry
    /// per reporting plugin sorted by plugin name. Jobs that reported no
    /// progress yet are absent.
    pub fn job_progress(&self, task_id: i32) -> HashMap<i64, Vec<JobProgress>> {
        self.live.task_progress(task_id)
    }

    /// Start driving a task created with [`create_task`].
    pub fn submit(&self, task_id: i32) {
        // A closed channel means the orchestrator is shutting down; the task
        // stays pending and is picked up on the next start.
        let _ = self.commands.send(Command::Submit(task_id));
    }

    async fn control(&self, task_id: i32, cmd: ControlCmd) -> Result<(), ControlError> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Control(task_id, cmd, tx))
            .map_err(|_| ControlError::Unavailable("orchestrator stopped"))?;
        rx.await
            .map_err(|_| ControlError::Unavailable("orchestrator dropped the request"))?
    }

    /// Cancel every open artifact and job of a task.
    ///
    /// # Errors
    ///
    /// Fails when the task is unknown, the cancel conflicts with its state, a
    /// database update fails, or the orchestrator is shutting down.
    pub async fn cancel_task(&self, task_id: i32) -> Result<(), ControlError> {
        self.control(task_id, ControlCmd::CancelTask).await
    }

    /// Cancel one artifact's jobs, handling its descendants per `descendants`.
    ///
    /// # Errors
    ///
    /// Fails when the task or artifact is unknown, a database update fails, or
    /// the orchestrator is shutting down.
    pub async fn cancel_artifact(
        &self,
        task_id: i32,
        artifact_id: i64,
        descendants: DescendantPolicy,
    ) -> Result<(), ControlError> {
        self.control(
            task_id,
            ControlCmd::CancelArtifact {
                artifact_id,
                descendants,
            },
        )
        .await
    }

    /// Cancel a single job of a task.
    ///
    /// # Errors
    ///
    /// Fails when the task or job is unknown, the job is already finished, a
    /// database update fails, or the orchestrator is shutting down.
    pub async fn cancel_job(&self, task_id: i32, job_id: i64) -> Result<(), ControlError> {
        self.control(task_id, ControlCmd::CancelJob { job_id })
            .await
    }

    /// Re-run the given plugins (all routed ones when empty) on an artifact.
    ///
    /// # Errors
    ///
    /// Fails when the task or artifact is unknown, the rescan conflicts with the
    /// artifact's state, a database update fails, or the orchestrator is shutting down.
    pub async fn rescan_artifact(
        &self,
        task_id: i32,
        artifact_id: i64,
        plugins: Vec<String>,
        cache: CacheUse,
    ) -> Result<(), ControlError> {
        self.control(
            task_id,
            ControlCmd::Rescan {
                artifact_id,
                plugins,
                cache,
            },
        )
        .await
    }

    /// Change the scheduling priority of an artifact, optionally its whole subtree.
    ///
    /// # Errors
    ///
    /// Fails when the task or artifact is unknown, a database update fails, or
    /// the orchestrator is shutting down.
    pub async fn set_artifact_priority(
        &self,
        task_id: i32,
        artifact_id: i64,
        priority: i64,
        scope: PriorityScope,
    ) -> Result<(), ControlError> {
        self.control(
            task_id,
            ControlCmd::SetPriority {
                artifact_id,
                priority,
                scope,
            },
        )
        .await
    }
}

/// The routing table for `snapshot`'s plugins and the configured profiles,
/// with the stock detonation packages overlaid by the operator's directory,
/// checked against the detonators that would start them.
fn build_routing(
    snapshot: &PluginSnapshot,
    settings: &OrchestrationConfig,
    network: &Arc<NetworkConfig>,
) -> Result<RoutingTable> {
    let packages = package::PackageSet::load(&settings.packages_dir)
        .map_err(|e| SchedulerError::Internal(format!("invalid detonation package: {e}")))?;
    let table = RoutingTable::from_registry(snapshot, &settings.detonation_profiles)?
        .with_packages(Arc::new(packages))
        .with_network(Arc::clone(network));
    let audit = capabilities::audit(&table, &settings.create_process);
    for warning in &audit.warnings {
        tracing::warn!("{warning}");
    }
    if let Some(error) = audit.errors.first() {
        return Err(SchedulerError::Internal(format!(
            "invalid detonation package: {error}"
        )));
    }
    Ok(table)
}

/// Start the orchestrator with the production runners.
///
/// # Errors
///
/// Fails when the routing table cannot be built from the plugin registry and
/// detonation profiles, when a detonation package file is invalid or its own
/// detonator lacks a capability it needs, or when recovering persisted state
/// from the database fails.
pub async fn start(
    core: OrchestratorCore,
    plugin_manager: Arc<PluginManager>,
    machine_pool: Arc<MachinePool>,
    transport: Option<Arc<ResolvedTransport>>,
    captures_dir: std::path::PathBuf,
    token: CancellationToken,
) -> Result<(OrchestratorHandle, JoinHandle<()>)> {
    let routing = Arc::new(build_routing(
        &plugin_manager.registry().snapshot(),
        &core.settings,
        &core.network,
    )?);
    let host = Arc::new(PluginManagerHostRunner {
        manager: Arc::clone(&plugin_manager),
    });
    runner::sweep_stale_captures(captures_dir.clone()).await;
    network::check_routes(
        &core.network,
        core.settings
            .detonation_profiles
            .iter()
            .filter_map(|p| p.route.as_deref()),
        &machine_pool,
    )
    .await;
    let detonation = MachineDetonationRunner::new(
        &core,
        Arc::clone(&machine_pool),
        plugin_manager,
        transport,
        captures_dir,
    );
    detonation.network.reset().await;
    coordinator::launch(
        core,
        routing,
        host,
        Arc::new(detonation),
        Some(Arc::clone(&machine_pool.machine_available)),
        token,
    )
    .await
}

/// Start the orchestrator with caller-supplied runners (tests).
///
/// # Errors
///
/// Fails when recovering persisted state from the database fails.
pub async fn start_with_runners(
    core: OrchestratorCore,
    routing: Arc<RoutingTable>,
    host: Arc<dyn HostJobRunner>,
    detonation: Arc<dyn DetonationRunner>,
    token: CancellationToken,
) -> Result<(OrchestratorHandle, JoinHandle<()>)> {
    coordinator::launch(core, routing, host, detonation, None, token).await
}
