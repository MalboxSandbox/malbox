//! Job runners: the boundary between the orchestrator and the plugin
//! manager / machine pool. Tests substitute their own implementations.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use malbox_database::PgPool;
use malbox_database::repositories::artifacts::TaskArtifact;
use malbox_database::repositories::jobs::{self, Job};
use malbox_database::repositories::machinery::{Machine as DbMachine, MachinePlatform};
use malbox_database::repositories::snapshots::{self, MachineSnapshot};
use malbox_database::repositories::tasks::Task;
use malbox_file_identification::Identify;
use malbox_guest::build::VariantStore;
use malbox_guest::launch::{LaunchOutcome, LaunchSpec};
use malbox_machinery::{
    Machine as RuntimeMachine, MachineEndpoint, MachineId, MachineState, Platform,
};
use malbox_plugin_internal::manager::PluginManager;
use malbox_plugin_internal::manager::error::ManagerError;
use malbox_plugin_internal::manager::handle::{
    OutputFormat, PluginHandle, PluginOutput, SessionHandler, TaskObservers,
};
use malbox_plugin_internal::registry::types::PluginId;
use malbox_plugin_internal::transport::daemon::GuestEndpoint;
use malbox_plugin_transport::jobs::PluginJob;
use malbox_plugin_transport::{REPORT_RESULT_NAME, SAMPLE_RESULT_NAME, job_config};
use malbox_resources::{AcquireOutcome, MachinePool, MachineRequest, ResolvedTransport};
use thiserror::Error;
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use crate::live::ProgressReporter;
use crate::package::{self, LaunchPlan};
use crate::params::resolve_params;
use crate::plan::DetonationRequest;
use crate::routing::{AnalyzerSpec, ParticipantSpec, RoutingTable};
use crate::session::host::{Handler, Participant};
use crate::session::io::{
    FileMode, GrpcChannel, GuestAgent, GuestChannel, NativeChannel, PushError,
};
use crate::session::{
    self, EventSender, GuestControl, GuestStarter, Inbox, Incoming, RunningGuest, SampleProcess,
    SessionInputs, detonator,
};
use crate::submission::task_params;
use malbox_guest::profile::{DetonationNames, ProfileInstance};

/// How long a host runner retries a busy plugin before giving up.
const PLUGIN_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(30);
const PLUGIN_ACQUIRE_RETRY: Duration = Duration::from_millis(500);
/// How much longer than the session's window a guest plugin observes on its
/// own before giving up on the daemon's stop request.
const GUEST_BACKSTOP_SECS: u64 = 60;
/// Stream time beyond the guest's own timer, for collecting its results.
const GUEST_COLLECT_SECS: u64 = 120;
/// Task time a host plugin gets beyond the guests' stream time: two reboots
/// of up to six minutes each.
const HOST_PARTICIPANT_SLACK_SECS: u64 = 720;
/// How long the guest agent may take to list the guest folders.
const GUEST_FOLDERS_TIMEOUT: Duration = Duration::from_secs(30);

/// Pseudo plugin name of the entries a detonation runner appends for the
/// session itself: always one with the detonation lifecycle report, and a second one
/// carrying the error when the sample could not be launched. The error
/// fails the job as non-recoverable while the real plugins' outputs are
/// still ingested.
pub(crate) const DETONATION_REPORT_PLUGIN: &str = "malbox.detonation";

/// Everything a host runner needs to run one host job.
#[derive(Debug)]
pub struct HostJobRequest {
    /// Task the job belongs to.
    pub task_id: i32,
    /// Claimed job row.
    pub job: Job,
    /// Host plugin that runs the job.
    pub spec: AnalyzerSpec,
    /// Path of the artifact blob to analyse.
    pub sample_path: PathBuf,
    /// Job configuration passed to the plugin.
    pub config: HashMap<String, String>,
    /// Forwards the plugin's progress to live subscribers.
    pub progress: ProgressReporter,
}

/// Why a job run failed; the variant decides retry behaviour.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum JobRunError {
    /// The run exceeded its time limit; retried.
    #[error("{0}")]
    Timeout(String),
    /// A transient failure; retried.
    #[error("{0}")]
    Recoverable(String),
    /// A permanent failure; the job fails without retry.
    #[error("{0}")]
    Nonrecoverable(String),
    /// The analysis machine became unusable; retried on another machine.
    #[error("{0}")]
    MachineLost(String),
    /// The run was canceled by the user or shutdown.
    #[error("canceled")]
    Canceled,
    /// The plugin asked to be run again after `after`; retried without
    /// consuming an attempt.
    #[error("{message}")]
    RetryAfter {
        /// How long the plugin asked to wait.
        after: Duration,
        /// Why the plugin asked to wait.
        message: String,
    },
}

/// Runs host jobs; the production runner drives plugins via the plugin manager.
#[async_trait]
pub trait HostJobRunner: Send + Sync {
    /// Run one host job until it finishes or `cancel` fires.
    async fn run(
        &self,
        req: HostJobRequest,
        cancel: CancellationToken,
    ) -> Result<Vec<PluginOutput>, JobRunError>;

    /// How many jobs of `analyzer` may run at once. Defaults to one.
    fn capacity(&self, _analyzer: &str) -> usize {
        1
    }

    /// Ask fetch connector `spec` for a sample; `config` carries
    /// `FETCH_HASH` and `PARAMS`. `Ok(None)`: it does not have the sample.
    async fn fetch(
        &self,
        _spec: &AnalyzerSpec,
        _config: HashMap<String, String>,
    ) -> Result<Option<Vec<u8>>, JobRunError> {
        Ok(None)
    }
}

/// Everything a detonation runner needs to run one detonation job.
#[derive(Debug)]
pub struct DetonationJobRequest {
    /// Task the job belongs to.
    pub task: Task,
    /// Claimed job row.
    pub job: Job,
    /// Artifact being detonated.
    pub artifact: TaskArtifact,
    /// Resolved detonation parameters.
    pub request: DetonationRequest,
    /// Path of the artifact blob on the host.
    pub sample_path: PathBuf,
    /// Job configuration shared by every guest plugin.
    pub base_config: HashMap<String, String>,
    /// Archive siblings staged next to the sample, pushed before it.
    pub companions: Vec<Companion>,
    /// Routing table current when the job started; holds the detonation packages.
    pub routing: Arc<RoutingTable>,
    /// Forwards the guest plugins' progress to live subscribers.
    pub progress: ProgressReporter,
}

/// A file staged in the guest sample dir next to the detonated sample.
#[derive(Debug, Clone)]
pub struct Companion {
    /// `/`-separated path relative to the guest sample dir.
    pub guest_path: String,
    /// Path of the blob on the host.
    pub sample_path: PathBuf,
}

/// One guest plugin's result from a detonation.
#[derive(Debug)]
pub struct PluginOutputs {
    /// Guest plugin name, or [`DETONATION_REPORT_PLUGIN`].
    pub plugin: String,
    /// Outputs the plugin produced, or why it failed.
    pub result: Result<Vec<PluginOutput>, JobRunError>,
}

/// A machine reserved for one detonation.
#[derive(Debug, Clone)]
pub struct Lease {
    /// Database id of the reserved machine.
    pub machine_id: i32,
    /// Snapshot the machine is restored to.
    pub snapshot_id: Uuid,
}

/// Outcome of trying to reserve a machine for a detonation.
#[derive(Debug)]
#[non_exhaustive]
pub enum AcquireResult {
    /// A machine was reserved.
    Acquired(Lease),
    /// No matching machine is free right now; try again later.
    Busy,
    /// No configured machine can ever serve the request; the message says why.
    Unserviceable(String),
}

/// Reserves machines and runs detonations; production uses the machine pool.
#[async_trait]
pub trait DetonationRunner: Send + Sync {
    /// Try to reserve a machine matching `request` for `task_id`.
    async fn acquire(&self, request: &DetonationRequest, task_id: i32) -> AcquireResult;
    /// Release a lease whose job could not be claimed.
    async fn abandon(&self, lease: Lease);
    /// Run one detonation session. The session's report, and a launch
    /// failure if there was one, are [`DETONATION_REPORT_PLUGIN`] entries next to the
    /// plugins' outputs.
    async fn run(
        &self,
        lease: Lease,
        req: DetonationJobRequest,
        cancel: CancellationToken,
    ) -> Result<Vec<PluginOutputs>, JobRunError>;
}

/// Runs host jobs on plugins owned by the [`PluginManager`].
pub(crate) struct PluginManagerHostRunner {
    pub(crate) manager: Arc<PluginManager>,
}

/// An instance of plugin `id` for `task_id`, retrying while it is busy.
async fn acquire_plugin(
    manager: &PluginManager,
    id: &PluginId,
    task_id: i32,
    cancel: &CancellationToken,
) -> Result<PluginHandle, JobRunError> {
    let give_up = Instant::now() + PLUGIN_ACQUIRE_TIMEOUT;
    loop {
        match manager.acquire(id, task_id).await {
            Ok(h) => return Ok(h),
            Err(ManagerError::PluginBusy(_)) => {
                if Instant::now() >= give_up {
                    return Err(JobRunError::Recoverable("plugin not ready".into()));
                }
                tokio::select! {
                    () = tokio::time::sleep(PLUGIN_ACQUIRE_RETRY) => {}
                    () = cancel.cancelled() => return Err(JobRunError::Canceled),
                }
            }
            Err(
                e @ (ManagerError::PluginNotFound(_)
                | ManagerError::IncompatibleApi(..)
                | ManagerError::InvalidComponent(..)),
            ) => {
                return Err(JobRunError::Nonrecoverable(e.to_string()));
            }
            Err(e) => return Err(JobRunError::Recoverable(e.to_string())),
        }
    }
}

/// Run one task on `handle` and give the instance back (or kill it, when
/// its state is unknown).
#[expect(
    clippy::too_many_arguments,
    reason = "the arguments of `PluginHandle::execute_task`, plus the handle and the cancel token"
)]
async fn execute_plugin(
    manager: &PluginManager,
    handle: PluginHandle,
    task_id: i32,
    sample_path: &str,
    config: HashMap<String, String>,
    timeout: Duration,
    observers: TaskObservers,
    cancel: &CancellationToken,
) -> Result<Vec<PluginOutput>, JobRunError> {
    let outcome = tokio::select! {
        r = handle.execute_task(task_id, sample_path, config, timeout, observers) => Some(r),
        () = cancel.cancelled() => None,
    };
    match outcome {
        None => {
            manager.kill_handle(handle).await;
            Err(JobRunError::Canceled)
        }
        Some(Ok(outputs)) => {
            handle.release().await;
            Ok(outputs)
        }
        Some(Err(e @ ManagerError::Timeout(_))) => {
            manager.kill_handle(handle).await;
            Err(JobRunError::Timeout(e.to_string()))
        }
        Some(Err(e @ ManagerError::Crashed(_))) => {
            manager.kill_handle(handle).await;
            Err(JobRunError::Recoverable(e.to_string()))
        }
        Some(Err(e @ ManagerError::Transient(_, after, _))) => {
            handle.release().await;
            Err(JobRunError::RetryAfter {
                after,
                message: e.to_string(),
            })
        }
        Some(Err(e @ ManagerError::ProtocolViolation(..))) => {
            manager.kill_handle(handle).await;
            Err(JobRunError::Nonrecoverable(e.to_string()))
        }
        Some(Err(
            e @ (ManagerError::Reported(..)
            | ManagerError::PluginNotFound(_)
            | ManagerError::IncompatibleApi(..)),
        )) => {
            handle.release().await;
            Err(JobRunError::Nonrecoverable(e.to_string()))
        }
        Some(Err(e)) => {
            handle.release().await;
            Err(JobRunError::Recoverable(e.to_string()))
        }
    }
}

#[async_trait]
impl HostJobRunner for PluginManagerHostRunner {
    async fn run(
        &self,
        req: HostJobRequest,
        cancel: CancellationToken,
    ) -> Result<Vec<PluginOutput>, JobRunError> {
        let handle = acquire_plugin(
            &self.manager,
            &PluginId::new(&req.spec.name),
            req.task_id,
            &cancel,
        )
        .await?;
        let sample_path = req.sample_path.to_string_lossy().into_owned();
        let observers = TaskObservers {
            progress: Some(req.progress.sink(&req.spec.name)),
            ..TaskObservers::default()
        };
        execute_plugin(
            &self.manager,
            handle,
            req.task_id,
            &sample_path,
            req.config,
            req.spec.timeout,
            observers,
            &cancel,
        )
        .await
    }

    fn capacity(&self, analyzer: &str) -> usize {
        self.manager.capacity(&PluginId::new(analyzer))
    }

    async fn fetch(
        &self,
        spec: &AnalyzerSpec,
        config: HashMap<String, String>,
    ) -> Result<Option<Vec<u8>>, JobRunError> {
        // A fetch belongs to no task yet and has no sample.
        let cancel = CancellationToken::new();
        let handle = acquire_plugin(&self.manager, &PluginId::new(&spec.name), 0, &cancel).await?;
        let outputs = execute_plugin(
            &self.manager,
            handle,
            0,
            "",
            config,
            spec.timeout,
            TaskObservers::default(),
            &cancel,
        )
        .await?;
        Ok(outputs
            .into_iter()
            .find(|o| o.result_name == SAMPLE_RESULT_NAME && o.artifact.is_none())
            .map(|o| o.data))
    }
}

/// Runs detonations on machines from the [`MachinePool`].
pub(crate) struct MachineDetonationRunner {
    pub(crate) db: PgPool,
    pub(crate) pool: Arc<MachinePool>,
    pub(crate) manager: Arc<PluginManager>,
    pub(crate) transport: Option<Arc<ResolvedTransport>>,
    pub(crate) boot: Arc<Semaphore>,
    /// Names samples in the guest with their type's canonical extension.
    pub(crate) identifier: Arc<dyn Identify>,
    /// `orchestration.create_process`.
    pub(crate) default_creator: String,
    /// Built guest variants; helper plugins of guest profiles with a build preset
    /// are staged from here.
    pub(crate) variants: Arc<VariantStore>,
}

impl MachineDetonationRunner {
    /// Runner over `pool`, with the database, identifier, settings and
    /// variant store of `core`.
    pub(crate) fn new(
        core: &crate::OrchestratorCore,
        pool: Arc<MachinePool>,
        manager: Arc<PluginManager>,
        transport: Option<Arc<ResolvedTransport>>,
    ) -> Self {
        Self {
            db: core.db.clone(),
            pool,
            manager,
            transport,
            boot: Arc::new(Semaphore::new(
                usize::try_from(core.settings.max_concurrent_vm_boots.max(1)).unwrap_or(usize::MAX),
            )),
            identifier: Arc::clone(&core.identifier),
            default_creator: core.settings.create_process.clone(),
            variants: Arc::new(VariantStore::new(&core.guest.variants_dir)),
        }
    }
}

/// Where a machine's guest plugins listen, the certificate name they must
/// present and the guest sample dir, all from the snapshot guest profile.
struct GuestHost {
    ip: std::net::IpAddr,
    server_name: String,
    sample_dir: String,
}

impl GuestHost {
    fn of(machine: &DbMachine, profile: &ProfileInstance) -> Result<Self, JobRunError> {
        let ip = machine
            .ip
            .as_deref()
            .ok_or_else(|| JobRunError::MachineLost("machine has no IP".into()))?;
        let ip = ip
            .parse()
            .map_err(|e| JobRunError::MachineLost(format!("machine has invalid IP '{ip}': {e}")))?;
        Ok(Self {
            ip,
            server_name: profile.server_name.clone(),
            sample_dir: profile.dirs.sample.clone(),
        })
    }

    fn endpoint(&self, port: u16) -> GuestEndpoint {
        GuestEndpoint {
            addr: std::net::SocketAddr::new(self.ip, port),
            server_name: self.server_name.clone(),
        }
    }
}

/// Releases the machine on every exit path unless disarmed (after
/// `mark_failed` took it out of rotation).
struct ReleaseGuard {
    pool: Arc<MachinePool>,
    machine_id: i32,
    armed: bool,
}

impl ReleaseGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReleaseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let pool = Arc::clone(&self.pool);
        let machine_id = self.machine_id;
        tokio::spawn(async move {
            if let Err(e) = pool.release(machine_id).await {
                warn!(machine_id, error = %e, "failed to release machine");
            }
        });
    }
}

fn machine_lost(what: &str, e: impl std::fmt::Display) -> JobRunError {
    JobRunError::MachineLost(format!("{what}: {e}"))
}

/// Retry class of a failed guest plugin registration: problems with the plugin
/// itself never go away by retrying on a fresh VM; anything else loses the machine.
fn register_guest_error(name: &str, e: ManagerError) -> JobRunError {
    match e {
        ManagerError::IncompatibleApi(..) | ManagerError::PluginNotFound(_) => {
            JobRunError::Nonrecoverable(e.to_string())
        }
        _ => machine_lost(&format!("failed to register guest plugin {name}"), e),
    }
}

fn runtime_machine(machine: &DbMachine) -> RuntimeMachine {
    let platform = match machine.platform {
        MachinePlatform::Windows => Platform::Windows,
        MachinePlatform::Linux => Platform::Linux,
    };
    let provider_id = machine.provider_id.clone().unwrap_or_default();
    let mut m = RuntimeMachine::new(MachineId(provider_id.clone()));
    m.set_state(MachineState::Running);
    if let Some(addr) = machine
        .ip
        .as_deref()
        .and_then(|ip| ip.parse::<IpAddr>().ok())
    {
        m.set_endpoint(Some(MachineEndpoint {
            address: addr,
            id: provider_id,
            platform,
        }));
    }
    m
}

fn snapshot_guest_plugins(snapshot: &MachineSnapshot) -> Vec<String> {
    snapshot
        .guest_plugins
        .clone()
        .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
        .unwrap_or_default()
}

/// Whether a detonation requesting `requested` runs guest plugin `name`;
/// empty `requested` runs all.
fn is_requested(requested: &[String], name: &str) -> bool {
    requested.is_empty() || requested.iter().any(|r| r == name)
}

/// Names of the guest plugins of `snapshot` a detonation requesting
/// `requested` runs, in port order.
pub(crate) fn selected_snapshot_plugins(
    snapshot: &MachineSnapshot,
    requested: &[String],
) -> Vec<String> {
    snapshot_guest_plugins(snapshot)
        .into_iter()
        .filter(|p| is_requested(requested, p))
        .collect()
}

/// Port of guest plugin `name` in `snapshot`, from its guest profile.
fn plugin_port(
    snapshot: &MachineSnapshot,
    profile: &ProfileInstance,
    name: &str,
) -> Result<u16, JobRunError> {
    profile.plugin(name).map(|slots| slots.port).ok_or_else(|| {
        JobRunError::Nonrecoverable(format!(
            "snapshot {} has no port for guest plugin {name}",
            snapshot.name
        ))
    })
}

/// Guest plugins of `snapshot` to run, each with its guest profile port, plus the
/// first port; empty `requested` keeps all.
fn select_guest_plugins(
    snapshot: &MachineSnapshot,
    profile: &ProfileInstance,
    requested: &[String],
) -> Result<(Vec<(String, u16)>, u16), JobRunError> {
    let plugins = snapshot_guest_plugins(snapshot)
        .into_iter()
        .filter(|p| is_requested(requested, p))
        .map(|p| plugin_port(snapshot, profile, &p).map(|port| (p, port)))
        .collect::<Result<Vec<_>, _>>()?;
    let Some(&(_, first_port)) = plugins.first() else {
        return Err(JobRunError::Nonrecoverable(format!(
            "no guest plugins available in snapshot {}",
            snapshot.name
        )));
    };
    Ok((plugins, first_port))
}

/// Retry class of a guest plugin's failed task.
fn guest_error(e: &ManagerError, cancel: &CancellationToken) -> JobRunError {
    match e {
        _ if cancel.is_cancelled() => JobRunError::Canceled,
        ManagerError::Timeout(_) => JobRunError::Timeout(e.to_string()),
        ManagerError::Reported(..)
        | ManagerError::PluginNotFound(_)
        | ManagerError::IncompatibleApi(..)
        | ManagerError::ProtocolViolation(..) => JobRunError::Nonrecoverable(e.to_string()),
        ManagerError::Transport(_) | ManagerError::Crashed(_) => {
            JobRunError::MachineLost(e.to_string())
        }
        _ => JobRunError::Recoverable(e.to_string()),
    }
}

/// The guest channel and agent of one detonation, by transport.
enum Staged {
    /// The provider's session carries files and commands; the guest agent
    /// controls processes.
    Native {
        channel: Arc<NativeChannel>,
        agent: Arc<GrpcChannel>,
    },
    /// The guest agent carries everything.
    Grpc(Arc<GrpcChannel>),
}

impl Staged {
    fn channel(&self) -> Arc<dyn GuestChannel> {
        match self {
            Self::Native { channel, .. } => {
                let channel: Arc<dyn GuestChannel> = Arc::<NativeChannel>::clone(channel);
                channel
            }
            Self::Grpc(channel) => {
                let channel: Arc<dyn GuestChannel> = Arc::<GrpcChannel>::clone(channel);
                channel
            }
        }
    }

    fn agent(&self) -> Arc<dyn GuestAgent> {
        let (Self::Native { agent, .. } | Self::Grpc(agent)) = self;
        let agent: Arc<dyn GuestAgent> = Arc::<GrpcChannel>::clone(agent);
        agent
    }

    /// The guest agent's channel, whatever carries the sample: a helper
    /// detonator runs as the guest user that resumes and removes it.
    fn helper_channel(&self) -> Arc<dyn GuestChannel> {
        let (Self::Native { agent, .. } | Self::Grpc(agent)) = self;
        let channel: Arc<dyn GuestChannel> = Arc::<GrpcChannel>::clone(agent);
        channel
    }

    /// Close a native guest session; every other user of the channel must
    /// be gone.
    async fn close(self) {
        let Self::Native { channel, .. } = self else {
            return;
        };
        if let Some(channel) = Arc::into_inner(channel) {
            channel.close().await;
        } else {
            warn!("guest session still in use, not closed");
        }
    }
}

/// One registered guest plugin, as the session controls it.
struct ManagedGuest {
    task_id: i32,
    handle: Arc<PluginHandle>,
}

#[async_trait]
impl GuestControl for ManagedGuest {
    async fn stop(&self) -> Result<(), String> {
        self.handle
            .stop_task(self.task_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn sample_created(&self, sample: &SampleProcess) -> Result<(), String> {
        self.handle
            .sample_created(self.task_id, sample.pid, &sample.image, sample.suspended)
            .await
            .map_err(|e| e.to_string())
    }

    async fn launch(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, String> {
        let spec_json = serde_json::to_string(spec).map_err(|e| e.to_string())?;
        let launched = self
            .handle
            .launch(self.task_id, spec_json)
            .await
            .map_err(|e| e.to_string())?;
        Ok(LaunchOutcome::new(launched.pid, launched.suspended))
    }

    async fn resume(&self, pid: u32) -> Result<(), String> {
        self.handle
            .resume_sample(self.task_id, pid)
            .await
            .map_err(|e| e.to_string())
    }

    async fn release(self: Box<Self>) {
        if let Some(handle) = Arc::into_inner(self.handle) {
            handle.release().await;
        } else {
            warn!(
                task_id = self.task_id,
                "guest plugin still in use, not released"
            );
        }
    }
}

/// A host plugin acquired for one detonation.
struct HostSeat {
    participant: Participant,
    spec: ParticipantSpec,
    handle: PluginHandle,
}

/// A host plugin's running detonation task, by plugin name.
type HostTask = (String, JoinHandle<Result<Vec<PluginOutput>, JobRunError>>);

/// Wait for the host plugins' tasks, which were told to wind up, and label
/// their results.
async fn join_participants(tasks: Vec<HostTask>, cancel: &CancellationToken) -> Vec<PluginOutputs> {
    let mut results = Vec::with_capacity(tasks.len());
    for (name, task) in tasks {
        let result = match task.await {
            // Dismissed, not canceled with the job.
            Ok(Err(JobRunError::Canceled)) if !cancel.is_cancelled() => Err(JobRunError::Timeout(
                format!("'{name}' did not return after the detonation ended"),
            )),
            Ok(result) => result,
            Err(e) => Err(JobRunError::Recoverable(format!(
                "host plugin task ended abnormally: {e}"
            ))),
        };
        results.push(PluginOutputs {
            plugin: name,
            result,
        });
    }
    results
}

/// Registers and starts the guest plugins of one detonation.
struct GuestTasks<'a> {
    runner: &'a MachineDetonationRunner,
    plugins: &'a [(String, u16)],
    guest: &'a GuestHost,
    req: &'a DetonationJobRequest,
    target: &'a str,
    cancel: &'a CancellationToken,
}

#[async_trait]
impl GuestStarter for GuestTasks<'_> {
    async fn start(
        &self,
        boot: u32,
        window: Duration,
        events: &EventSender,
    ) -> Result<Vec<RunningGuest>, JobRunError> {
        let task_id = self.req.task.id;
        let handles = self
            .runner
            .register_guests(self.plugins, self.guest)
            .await?;
        // The guest's own timer is a backstop; the session's stop request
        // ends the observation.
        let analysis_secs = window.as_secs().saturating_add(GUEST_BACKSTOP_SECS);
        let stream_timeout = Duration::from_secs(analysis_secs.saturating_add(GUEST_COLLECT_SECS));
        let guests = handles
            .into_iter()
            .map(|(name, handle)| {
                let wrap = handle.entry().manifest.detonation.wrap.clone();
                let handle = Arc::new(handle);
                let (ready_tx, ready) = oneshot::channel();
                let mut config = self.req.base_config.clone();
                config.insert(job_config::LAUNCH_OWNER.into(), "daemon".into());
                config.insert(
                    job_config::ANALYSIS_TIMEOUT.into(),
                    analysis_secs.to_string(),
                );
                config.insert(job_config::BOOT.into(), boot.to_string());
                let observers = TaskObservers {
                    ready: Some(ready_tx),
                    progress: Some(self.req.progress.sink(&name)),
                    events: Some(session::event_sink(events, &name)),
                    ..TaskObservers::default()
                };
                let task = tokio::spawn({
                    let handle = Arc::clone(&handle);
                    let target = self.target.to_string();
                    let cancel = self.cancel.clone();
                    async move {
                        handle
                            .execute_task(task_id, &target, config, stream_timeout, observers)
                            .await
                            .map_err(|e| guest_error(&e, &cancel))
                    }
                });
                RunningGuest {
                    name,
                    wrap,
                    control: Box::new(ManagedGuest { task_id, handle }),
                    ready,
                    task,
                }
            })
            .collect();
        Ok(guests)
    }
}

/// Guest paths staged for one detonation, compared ASCII-case-insensitively
/// (Windows guests fold case), so no two files land on the same path and no
/// file sits where another needs a directory.
#[derive(Default)]
struct GuestPathClaims {
    files: HashSet<String>,
    dirs: HashSet<String>,
}

impl GuestPathClaims {
    /// Claim `path`; `false` (nothing claimed) when it equals a claimed file
    /// or directory, or one of its parent directories is a claimed file.
    fn claim(&mut self, path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        if self.files.contains(&lower) || self.dirs.contains(&lower) {
            return false;
        }
        let parents: Vec<&str> = lower.match_indices('/').map(|(i, _)| &lower[..i]).collect();
        if parents.iter().any(|p| self.files.contains(*p)) {
            return false;
        }
        for p in parents {
            self.dirs.insert(p.to_owned());
        }
        self.files.insert(lower);
        true
    }
}

impl MachineDetonationRunner {
    /// Acquire the host plugins the detonation's plugin list names, each
    /// with the jobs it does in it, and name the process creator it lists.
    async fn participants(
        &self,
        req: &DetonationJobRequest,
        plan: Option<&LaunchPlan>,
        cancel: &CancellationToken,
    ) -> Result<(Vec<HostSeat>, Option<String>), JobRunError> {
        let routing = &req.routing;
        let names = plan.map_or(&req.request.plugins, |plan| &plan.plugins);
        let choice = routing
            .check_plugins(names)
            .map_err(|e| JobRunError::Nonrecoverable(e.to_string()))?;
        let mut seats: Vec<HostSeat> = Vec::with_capacity(choice.host.len());
        for name in &choice.host {
            let Some(spec) = routing.participant(name) else {
                continue;
            };
            let id = PluginId::new(name);
            match acquire_plugin(&self.manager, &id, req.task.id, cancel).await {
                Ok(handle) => seats.push(HostSeat {
                    participant: Participant {
                        name: name.clone(),
                        runs_detonation: choice.runner.as_ref() == Some(name),
                        creates_process: choice.creator.as_ref() == Some(name),
                    },
                    spec: spec.clone(),
                    handle,
                }),
                Err(e) => {
                    for seat in seats {
                        seat.handle.release().await;
                    }
                    return Err(e);
                }
            }
        }
        Ok((seats, choice.creator))
    }

    /// Start the detonation task of every host participant. Each task
    /// talks to the session through `inbox`, reports its end there, and is
    /// killed when `dismiss` fires.
    fn start_participants(
        &self,
        req: &DetonationJobRequest,
        seats: Vec<HostSeat>,
        plan: Option<&LaunchPlan>,
        inbox: &Inbox,
        dismiss: &CancellationToken,
    ) -> Vec<HostTask> {
        if seats.is_empty() {
            return Vec::new();
        }
        let participants: Vec<Participant> = seats.iter().map(|s| s.participant.clone()).collect();
        let handler: Arc<dyn SessionHandler> =
            Arc::new(Handler::new(inbox.tx.clone(), &participants));
        let params = task_params(&req.task);
        let timeout = Duration::from_secs(
            req.request
                .timeout_secs
                .saturating_add(session::prepare_budget(plan))
                .saturating_add(
                    GUEST_BACKSTOP_SECS + GUEST_COLLECT_SECS + HOST_PARTICIPANT_SLACK_SECS,
                ),
        );
        let task_id = req.task.id;
        seats
            .into_iter()
            .enumerate()
            .map(|(index, seat)| {
                let name = seat.participant.name;
                let mut config = req.base_config.clone();
                let jobs: Vec<&str> = [
                    (seat.participant.runs_detonation, PluginJob::RunDetonation),
                    (seat.participant.creates_process, PluginJob::CreateProcess),
                ]
                .into_iter()
                .filter_map(|(granted, job)| granted.then_some(job.as_str()))
                .collect();
                config.insert(job_config::DETONATION_JOBS.into(), jobs.join(","));
                config.insert(
                    job_config::PARAMS.into(),
                    serde_json::Value::Object(resolve_params(
                        &name,
                        &seat.spec.parameters,
                        &params,
                    ))
                    .to_string(),
                );
                let observers = TaskObservers {
                    progress: Some(req.progress.sink(&name)),
                    session: Some(Arc::clone(&handler)),
                    ..TaskObservers::default()
                };
                let manager = Arc::clone(&self.manager);
                let events: EventSender = inbox.tx.clone();
                let dismiss = dismiss.clone();
                let sample_path = req.sample_path.to_string_lossy().into_owned();
                let handle = seat.handle;
                let task = tokio::spawn(async move {
                    let result = execute_plugin(
                        &manager,
                        handle,
                        task_id,
                        &sample_path,
                        config,
                        timeout,
                        observers,
                        &dismiss,
                    )
                    .await;
                    // The session may already be over.
                    let _ = events.send(Incoming::ParticipantDone(index));
                    result
                });
                (name, task)
            })
            .collect()
    }

    async fn mark_failed(&self, guard: &mut ReleaseGuard, reason: &str) {
        guard.disarm();
        if let Err(e) = self.pool.mark_failed(guard.machine_id, reason).await {
            warn!(machine_id = guard.machine_id, error = %e, "failed to mark machine failed");
        }
    }

    /// Load the leased machine, snapshot and its guest profile, restore the
    /// snapshot and boot the machine.
    async fn boot_machine(
        &self,
        lease: &Lease,
        guard: &mut ReleaseGuard,
    ) -> Result<(DbMachine, MachineSnapshot, ProfileInstance), JobRunError> {
        let machine = self
            .pool
            .get(lease.machine_id)
            .await
            .map_err(|e| machine_lost("failed to load machine", e))?
            .ok_or_else(|| JobRunError::MachineLost("machine disappeared".into()))?;
        let snapshot = snapshots::fetch_snapshot_by_id(&self.db, lease.snapshot_id)
            .await
            .map_err(|e| machine_lost("failed to load snapshot", e))?
            .ok_or_else(|| JobRunError::MachineLost("snapshot disappeared".into()))?;
        let profile = match snapshot.guest_profile.clone() {
            None => {
                return Err(JobRunError::Nonrecoverable(format!(
                    "snapshot {} has no guest profile; re-provision it with this malbox version",
                    snapshot.name
                )));
            }
            Some(value) => serde_json::from_value::<ProfileInstance>(value).map_err(|e| {
                JobRunError::Nonrecoverable(format!(
                    "snapshot {} has an unreadable guest profile: {e}; re-provision it with \
                     this malbox version",
                    snapshot.name
                ))
            })?,
        };
        let first = snapshot_guest_plugins(&snapshot)
            .into_iter()
            .next()
            .ok_or_else(|| {
                JobRunError::Nonrecoverable(format!(
                    "no guest plugins available in snapshot {}",
                    snapshot.name
                ))
            })?;
        let port = plugin_port(&snapshot, &profile, &first)?;

        if let Err(e) = self.pool.prepare_snapshot(&machine, &snapshot).await {
            let reason = format!("snapshot preparation failed: {e}");
            self.mark_failed(guard, &reason).await;
            return Err(JobRunError::MachineLost(reason));
        }
        let _permit = self
            .boot
            .acquire()
            .await
            .map_err(|e| JobRunError::Recoverable(e.to_string()))?;
        if let Err(e) = self.pool.start_and_wait(&machine, port).await {
            let reason = format!("machine failed to start: {e}");
            self.mark_failed(guard, &reason).await;
            return Err(JobRunError::MachineLost(reason));
        }
        Ok((machine, snapshot, profile))
    }

    /// Register every selected guest plugin; on failure, release the ones already registered.
    async fn register_guests(
        &self,
        plugins: &[(String, u16)],
        guest: &GuestHost,
    ) -> Result<Vec<(String, PluginHandle)>, JobRunError> {
        let mut handles: Vec<(String, PluginHandle)> = Vec::with_capacity(plugins.len());
        for (name, port) in plugins {
            match self
                .manager
                .register_guest(&PluginId::new(name), &guest.endpoint(*port))
                .await
            {
                Ok(h) => handles.push((name.clone(), h)),
                Err(e) => {
                    for (_, h) in handles {
                        h.release().await;
                    }
                    return Err(register_guest_error(name, e));
                }
            }
        }
        Ok(handles)
    }

    /// Open the guest channel of the machine's transport and the guest agent
    /// (the snapshot's first guest plugin).
    async fn open_channel(
        &self,
        machine: &DbMachine,
        guest: &GuestHost,
        first_port: u16,
    ) -> Result<Staged, JobRunError> {
        let agent =
            GrpcChannel::connect(guest.endpoint(first_port), self.manager.guest_tls().clone())
                .await
                .map(Arc::new)
                .map_err(|e| machine_lost("failed to connect to guest", e))?;
        let Some(ResolvedTransport::Native {
            guest_access,
            transport_name,
            config,
        }) = self.transport.as_deref()
        else {
            return Ok(Staged::Grpc(agent));
        };
        // Samples go to the guest profile's sample dir, not a configured one.
        let mut config = config.clone();
        if let toml::Value::Table(table) = &mut config {
            table.insert(
                "sample_dir".to_string(),
                toml::Value::String(guest.sample_dir.clone()),
            );
        }
        let session = guest_access
            .open_session(transport_name, &runtime_machine(machine), &config)
            .await
            .map_err(|e| machine_lost("failed to open guest session", e))?;
        Ok(Staged::Native {
            channel: Arc::new(NativeChannel {
                session,
                sample_dir: Some(guest.sample_dir.clone()),
            }),
            agent,
        })
    }

    /// Resolve this detonation's guest profile names, then push the archive
    /// siblings and the sample under their guest paths. Returns the
    /// sample's guest path, the detonation names and the open channel.
    async fn stage_sample(
        &self,
        machine: &DbMachine,
        guest: &GuestHost,
        first_port: u16,
        machine_id: i32,
        profile: &ProfileInstance,
        req: &DetonationJobRequest,
    ) -> Result<(String, DetonationNames, Staged), JobRunError> {
        let staged = self.open_channel(machine, guest, first_port).await?;
        match self
            .place_sample(&staged, machine, machine_id, profile, req)
            .await
        {
            Ok((target, stage)) => Ok((target, stage, staged)),
            Err(e) => {
                staged.close().await;
                Err(e)
            }
        }
    }

    async fn place_sample(
        &self,
        staged: &Staged,
        machine: &DbMachine,
        machine_id: i32,
        profile: &ProfileInstance,
        req: &DetonationJobRequest,
    ) -> Result<(String, DetonationNames), JobRunError> {
        let folders = tokio::time::timeout(GUEST_FOLDERS_TIMEOUT, staged.agent().folders())
            .await
            .map_err(|_| {
                JobRunError::MachineLost(format!(
                    "the guest agent did not list the guest folders within {} s",
                    GUEST_FOLDERS_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| machine_lost("failed to read the guest folders", e))?;
        let extension = self
            .identifier
            .canonical_extension(&req.artifact.artifact_type, &req.artifact.mime);
        let original = package::guest_relative_path(
            req.base_config
                .get(job_config::ARTIFACT_NAME)
                .map(String::as_str),
            &req.artifact.sha256,
            extension.as_deref(),
        );
        let mut seed = [0u8; 8];
        getrandom::fill(&mut seed)
            .map_err(|e| JobRunError::Recoverable(format!("no system randomness: {e}")))?;
        let stage = profile
            .task(u64::from_le_bytes(seed), &original, &folders)
            .map_err(|e| JobRunError::Nonrecoverable(e.to_string()))?;
        let stage_json = serde_json::to_value(&stage).map_err(|e| {
            JobRunError::Recoverable(format!("cannot encode detonation guest profile: {e}"))
        })?;
        jobs::set_job_guest_profile(&self.db, req.job.id, &stage_json)
            .await
            .map_err(|e| {
                JobRunError::Recoverable(format!("failed to record detonation guest profile: {e}"))
            })?;

        let platform = &machine.platform;
        let place = |relative: &str| match &stage.sample_root {
            Some(root) => package::guest_join(platform, root, relative),
            None => relative.to_string(),
        };
        let target = place(&stage.sample_name);
        let mut claims = GuestPathClaims::default();
        claims.claim(&stage.sample_name);
        let mut files: Vec<(&std::path::Path, String)> = req
            .companions
            .iter()
            .filter(|c| claims.claim(&c.guest_path))
            .map(|c| (c.sample_path.as_path(), place(&c.guest_path)))
            .collect();
        let companions = files.len();
        files.push((req.sample_path.as_path(), target.clone()));

        let channel = staged.channel();
        for (path, guest_path) in files {
            channel
                .push(path, &guest_path, FileMode::Regular)
                .await
                .map_err(|e| match e {
                    PushError::Host(e) => {
                        JobRunError::Recoverable(format!("failed to read sample: {e}"))
                    }
                    PushError::Guest(e) => machine_lost("failed to push sample", e),
                })?;
        }
        info!(
            task_id = req.task.id,
            machine_id,
            target = %target,
            companions,
            "sample pushed to guest"
        );
        Ok((target, stage))
    }

    /// The variant store and `profile`'s build preset, when it has one.
    fn preset_variants(&self, profile: &ProfileInstance) -> Option<(Arc<VariantStore>, String)> {
        let preset = profile.build_preset.clone()?;
        Some((Arc::clone(&self.variants), preset))
    }
}

#[async_trait]
impl DetonationRunner for MachineDetonationRunner {
    async fn acquire(&self, request: &DetonationRequest, task_id: i32) -> AcquireResult {
        let req = MachineRequest {
            platform: request.platform.clone(),
            arch: request.arch.clone(),
            machine_id: request.machine_id,
            snapshot_id: request.snapshot_id,
            snapshot_name: request.snapshot_name.clone(),
            tags: request.tags.clone(),
            required_guest_plugins: request.guest_plugins.clone(),
        };
        match self.pool.acquire_for(&req, task_id).await {
            Ok(AcquireOutcome::Acquired { machine, snapshot }) => {
                if let Some(machine_id) = machine.id {
                    AcquireResult::Acquired(Lease {
                        machine_id,
                        snapshot_id: snapshot.id,
                    })
                } else {
                    warn!(task_id, "acquired machine has no id");
                    AcquireResult::Busy
                }
            }
            Ok(AcquireOutcome::Busy) => AcquireResult::Busy,
            Ok(AcquireOutcome::Unserviceable(m)) => AcquireResult::Unserviceable(m),
            Err(e) => {
                warn!(task_id, error = %e, "machine acquisition failed, will retry");
                AcquireResult::Busy
            }
        }
    }

    async fn abandon(&self, lease: Lease) {
        if let Err(e) = self.pool.release(lease.machine_id).await {
            warn!(machine_id = lease.machine_id, error = %e, "failed to release machine");
        }
    }

    async fn run(
        &self,
        lease: Lease,
        req: DetonationJobRequest,
        cancel: CancellationToken,
    ) -> Result<Vec<PluginOutputs>, JobRunError> {
        let mut guard = ReleaseGuard {
            pool: Arc::clone(&self.pool),
            machine_id: lease.machine_id,
            armed: true,
        };

        let (machine, snapshot, profile) = self.boot_machine(&lease, &mut guard).await?;
        let (plugins, first_port) =
            select_guest_plugins(&snapshot, &profile, &req.request.guest_plugins)?;
        let creator_plugins = detonator::creator_plugins(&self.manager.registry().snapshot());
        let guest = GuestHost::of(&machine, &profile)?;

        let (target, stage, staged) = self
            .stage_sample(
                &machine,
                &guest,
                first_port,
                lease.machine_id,
                &profile,
                &req,
            )
            .await?;

        let plan = package::resolve(
            req.routing.packages(),
            &package::LaunchInputs {
                platform: &machine.platform,
                artifact_type: &req.artifact.artifact_type,
                target: &target,
                sample_root: stage.sample_root.as_deref(),
                request: &req.request,
            },
        );
        let guests = GuestTasks {
            runner: self,
            plugins: &plugins,
            guest: &guest,
            req: &req,
            target: &target,
            cancel: &cancel,
        };
        let (seats, static_creator) =
            match self.participants(&req, plan.as_ref().ok(), &cancel).await {
                Ok(chosen) => chosen,
                Err(e) => {
                    staged.close().await;
                    return Err(e);
                }
            };
        let participants: Vec<Participant> = seats.iter().map(|s| s.participant.clone()).collect();
        let inbox = session::Inbox::new();
        // Fires with the job's cancel, and for host plugins that overstay.
        let dismiss = cancel.child_token();
        let host_tasks = self.start_participants(&req, seats, plan.as_ref().ok(), &inbox, &dismiss);

        let result = session::run(SessionInputs {
            task_id: req.task.id,
            channel: staged.channel(),
            agent: staged.agent(),
            helper_channel: staged.helper_channel(),
            stage,
            variants: self.preset_variants(&profile),
            platform: &machine.platform,
            snapshot: &snapshot.name,
            target: &target,
            plan,
            static_creator,
            default_creator: &self.default_creator,
            creator_plugins: &creator_plugins,
            guests: &guests,
            participants,
            inbox,
            timeout_secs: req.request.timeout_secs,
            cancel: &cancel,
        })
        .await;
        staged.close().await;
        // The session gave the host plugins their time to return.
        dismiss.cancel();
        let host_results = join_participants(host_tasks, &cancel).await;
        if let Some(fatal) = result.fatal {
            return Err(fatal);
        }

        let mut out: Vec<PluginOutputs> = result
            .guests
            .into_iter()
            .map(|(plugin, result)| PluginOutputs { plugin, result })
            .collect();
        out.extend(host_results);
        out.push(PluginOutputs {
            plugin: DETONATION_REPORT_PLUGIN.to_string(),
            result: Ok(vec![PluginOutput {
                result_name: REPORT_RESULT_NAME.to_string(),
                data: result.timeline.report(&result.summary),
                format: OutputFormat::Json,
                artifact: None,
            }]),
        });
        if let Some(e) = result.launch_error {
            out.push(PluginOutputs {
                plugin: DETONATION_REPORT_PLUGIN.to_string(),
                result: Err(JobRunError::Nonrecoverable(e)),
            });
        }
        drop(guard);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> PluginId {
        PluginId::new("p")
    }

    #[test]
    fn guest_path_claims_reject_case_and_prefix_conflicts() {
        let mut c = GuestPathClaims::default();
        assert!(c.claim("bin/a.exe"));
        assert!(!c.claim("bin"), "directory of a claimed file");
        assert!(!c.claim("Bin/A.EXE"), "case-insensitive duplicate");
        assert!(c.claim("x"));
        assert!(!c.claim("x/y.dll"), "file used as a directory");
        assert!(c.claim("bin/b.dll"));
        assert!(c.claim("lib/c.dll"));
        assert!(c.claim("bin.txt"));
    }

    #[test]
    fn plugin_problems_at_registration_are_nonrecoverable() {
        for e in [
            ManagerError::PluginNotFound(id()),
            ManagerError::IncompatibleApi(
                id(),
                malbox_plugin_transport::api::IncompatibleApi {
                    plugin: malbox_plugin_transport::api::ApiVersion::new(3, 0),
                },
            ),
        ] {
            assert!(matches!(
                register_guest_error("p", e),
                JobRunError::Nonrecoverable(_)
            ));
        }
    }

    #[test]
    fn transport_failure_at_registration_loses_the_machine() {
        let e = ManagerError::Reactor("down".into());
        assert!(matches!(
            register_guest_error("p", e),
            JobRunError::MachineLost(_)
        ));
    }
}
