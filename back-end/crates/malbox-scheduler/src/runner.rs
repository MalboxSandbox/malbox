//! Job runners: the boundary between the orchestrator and the plugin
//! manager / machine pool. Tests substitute their own implementations.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use malbox_database::PgPool;
use malbox_database::outcome::{DetonationEnd, ErrorCode, JobGap};
use malbox_database::repositories::artifacts::TaskArtifact;
use malbox_database::repositories::jobs::{self, Job};
use malbox_database::repositories::machinery::{Machine as DbMachine, MachinePlatform};
use malbox_database::repositories::snapshots::{self, MachineSnapshot};
use malbox_database::repositories::tasks::Task;
use malbox_file_identification::Identify;
use malbox_guest::build::VariantStore;
use malbox_guest::launch::{LaunchOutcome, LaunchSpec};
use malbox_machinery::{
    CaptureError, CaptureSession, CaptureStats, ControlChannel, Machine as RuntimeMachine,
    MachineEndpoint, MachineId, MachineState, Platform,
};
use malbox_plugin_core::artifact::{ArtifactMeta, ArtifactRelation};
use malbox_plugin_core::jobs::PluginJob;
use malbox_plugin_core::report::{Gap, GapCode, ReportReader};
use malbox_plugin_core::{REPORT_RESULT_NAME, SAMPLE_RESULT_NAME, job_config};
use malbox_plugin_manager::discovery::types::PluginId;
use malbox_plugin_manager::manager::error::ManagerError;
use malbox_plugin_manager::manager::handle::{
    OutputFormat, PluginHandle, PluginOutput, SessionHandler, TaskObservers,
};
use malbox_plugin_manager::manager::{GuestLog, PluginManager};
use malbox_plugin_transport::daemon::GuestEndpoint;
use malbox_resources::{AcquireOutcome, MachinePool, MachineRequest, ResolvedTransport};
use thiserror::Error;
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::live::ProgressReporter;
use crate::network::{self, Boot, BootError, Connection, Network, NetworkReport};
use crate::package::{self, LaunchPlan};
use crate::params::{SubmissionParams, resolve_params};
use crate::plan::DetonationRequest;
use crate::routing::{AnalyzerSpec, Declarations, ParticipantSpec, RoutingTable};
use crate::session::host::{Handler, Participant};
use crate::session::io::{
    FileMode, GrpcChannel, GuestAgent, GuestChannel, NativeChannel, PushError,
};
use crate::session::{
    self, EventSender, GuestControl, GuestStarter, Inbox, Incoming, RunningGuest, SampleProcess,
    SessionInputs, SessionResult, detonator,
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
/// fails the job without a retry while the real plugins' outputs are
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
    /// Reads the task's reports; set for final-stage jobs only.
    pub reports: Option<Arc<dyn ReportReader>>,
}

/// Why a job run produced no result.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum JobRunError {
    /// The run failed; [`ErrorCode::is_retryable`] decides whether it is
    /// retried.
    #[error("{message}")]
    Failed {
        /// What kind of failure it is.
        code: ErrorCode,
        /// What went wrong, for the user.
        message: String,
    },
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

impl JobRunError {
    /// A failure of kind `code`, described by `message`.
    pub fn failed(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Failed {
            code,
            message: message.into(),
        }
    }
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

    /// Run indicator connector `spec` outside a task; `config` carries
    /// `INDICATORS` and `PARAMS`.
    async fn enrich(
        &self,
        _spec: &AnalyzerSpec,
        _config: HashMap<String, String>,
        _cancel: CancellationToken,
    ) -> Result<Vec<PluginOutput>, JobRunError> {
        Err(JobRunError::failed(
            ErrorCode::PluginMissing,
            "this runner does not run indicator lookups",
        ))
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

/// What one guest plugin logged during one boot of a detonation.
#[derive(Debug, Clone)]
pub struct GuestLogCapture {
    /// Guest plugin name.
    pub plugin: String,
    /// Boot of the detonation, from 1.
    pub boot: u32,
    /// Formatted log lines.
    pub text: Vec<u8>,
    /// Whether lines were left out because the capture was full.
    pub truncated: bool,
}

/// A finished detonation run: its result, and what is kept even when it
/// failed.
#[derive(Debug)]
pub struct DetonationRun {
    /// The plugins' outputs, or why the run failed.
    pub result: Result<Vec<PluginOutputs>, JobRunError>,
    /// The guests' log captures, per plugin and boot.
    pub guest_logs: Vec<GuestLogCapture>,
    /// What the run is missing beyond what the plugins' reports declare and
    /// the plugins that failed.
    pub gaps: Vec<JobGap>,
    /// How the observation ended; `None` when the run failed before it
    /// could begin.
    pub end: Option<DetonationEnd>,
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
    /// Every machine that can serve the request is out of service; the
    /// message says why.
    OutOfService(String),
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
    /// plugins' outputs. The guests' logs are returned even when the run
    /// failed.
    async fn run(
        &self,
        lease: Lease,
        req: DetonationJobRequest,
        cancel: CancellationToken,
    ) -> DetonationRun;
}

/// `base` with [`job_config::PARAMS`] set to plugin `name`'s resolved
/// parameters.
fn plugin_config(
    base: &HashMap<String, String>,
    name: &str,
    declarations: &Declarations,
    params: &SubmissionParams,
) -> HashMap<String, String> {
    let mut config = base.clone();
    config.insert(
        job_config::PARAMS.into(),
        serde_json::Value::Object(resolve_params(name, declarations, params)).to_string(),
    );
    config
}

/// Job config of guest plugin `name` for boot `boot` of a detonation.
fn guest_config(
    base: &HashMap<String, String>,
    name: &str,
    declarations: &Declarations,
    params: &SubmissionParams,
    boot: u32,
    analysis_secs: u64,
) -> HashMap<String, String> {
    let mut config = plugin_config(base, name, declarations, params);
    config.insert(job_config::LAUNCH_OWNER.into(), "daemon".into());
    config.insert(
        job_config::ANALYSIS_TIMEOUT.into(),
        analysis_secs.to_string(),
    );
    config.insert(job_config::BOOT.into(), boot.to_string());
    config
}

/// Fails unless plugin `name`'s acquired instance declares the parameters
/// (with the effective operator defaults) the task was routed and resolved
/// with; a reload in between could otherwise deliver other values.
fn check_declarations(
    name: &str,
    routed: Option<&Declarations>,
    registered: &Declarations,
) -> Result<(), JobRunError> {
    if routed == Some(registered) {
        Ok(())
    } else {
        Err(JobRunError::failed(
            ErrorCode::ParamsChanged,
            format!("plugin '{name}' parameters changed; resubmit the task"),
        ))
    }
}

/// `handle` when `check` passed; otherwise `release`s it and fails with
/// `check`'s error.
async fn release_unless<H, F: Future<Output = ()>>(
    handle: H,
    check: Result<(), JobRunError>,
    release: impl FnOnce(H) -> F,
) -> Result<H, JobRunError> {
    match check {
        Ok(()) => Ok(handle),
        Err(e) => {
            release(handle).await;
            Err(e)
        }
    }
}

/// `handles` when each passes `check`; otherwise `release`s all of them and
/// fails with the first error.
async fn release_all_unless<H, F: Future<Output = ()>>(
    handles: Vec<H>,
    check: impl Fn(&H) -> Result<(), JobRunError>,
    release: impl Fn(H) -> F,
) -> Result<Vec<H>, JobRunError> {
    let Some(e) = handles.iter().find_map(|h| check(h).err()) else {
        return Ok(handles);
    };
    for handle in handles {
        release(handle).await;
    }
    Err(e)
}

/// Runs host jobs on plugins owned by the [`PluginManager`].
pub(crate) struct PluginManagerHostRunner {
    pub(crate) manager: Arc<PluginManager>,
}

/// The failure a plugin manager error stands for, in the plugin's own words
/// when it reported one. `lost` is what losing the plugin's process or
/// connection means where the plugin runs.
fn manager_failure(e: &ManagerError, lost: ErrorCode) -> JobRunError {
    let code = match e {
        ManagerError::Transient(_, after, _) => {
            return JobRunError::RetryAfter {
                after: *after,
                message: e.to_string(),
            };
        }
        ManagerError::Reported(_, code, message) => {
            return JobRunError::failed(ErrorCode::from(*code), message);
        }
        ManagerError::Timeout(_) => ErrorCode::Timeout,
        ManagerError::Crashed(_) | ManagerError::Transport(_) => lost,
        ManagerError::PluginBusy(_)
        | ManagerError::InvalidState(..)
        | ManagerError::SpawnFailed(..)
        | ManagerError::HealthCheckFailed(..) => ErrorCode::PluginNotReady,
        ManagerError::PluginNotFound(_) | ManagerError::InvalidComponent(..) => {
            ErrorCode::PluginMissing
        }
        ManagerError::IncompatibleApi(..) | ManagerError::ScopedNotImplemented => {
            ErrorCode::PluginIncompatible
        }
        ManagerError::ProtocolViolation(..) => ErrorCode::ProtocolViolation,
        // The daemon's own dispatch, IO and reactor failures.
        _ => ErrorCode::Internal,
    };
    JobRunError::failed(code, e.to_string())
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
                    return Err(JobRunError::failed(
                        ErrorCode::PluginNotReady,
                        "plugin not ready",
                    ));
                }
                tokio::select! {
                    () = tokio::time::sleep(PLUGIN_ACQUIRE_RETRY) => {}
                    () = cancel.cancelled() => return Err(JobRunError::Canceled),
                }
            }
            Err(e) => return Err(manager_failure(&e, ErrorCode::PluginNotReady)),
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
        Some(Err(e)) => {
            if matches!(
                e,
                ManagerError::Timeout(_)
                    | ManagerError::Crashed(_)
                    | ManagerError::ProtocolViolation(..)
            ) {
                manager.kill_handle(handle).await;
            } else {
                handle.release().await;
            }
            Err(manager_failure(&e, ErrorCode::PluginCrashed))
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
        let check = check_declarations(
            &req.spec.name,
            Some(&req.spec.parameters),
            &handle.entry().manifest.parameters,
        );
        let handle = release_unless(handle, check, PluginHandle::release).await?;
        let sample_path = req.sample_path.to_string_lossy().into_owned();
        let observers = TaskObservers {
            progress: Some(req.progress.sink(&req.spec.name)),
            reports: req.reports,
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
        let check = check_declarations(
            &spec.name,
            Some(&spec.parameters),
            &handle.entry().manifest.parameters,
        );
        let handle = release_unless(handle, check, PluginHandle::release).await?;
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
            .find(|o| !o.log && o.result_name == SAMPLE_RESULT_NAME && o.artifact.is_none())
            .map(|o| o.data))
    }

    async fn enrich(
        &self,
        spec: &AnalyzerSpec,
        config: HashMap<String, String>,
        cancel: CancellationToken,
    ) -> Result<Vec<PluginOutput>, JobRunError> {
        // A lookup outside a task has no task and no sample.
        let handle = acquire_plugin(&self.manager, &PluginId::new(&spec.name), 0, &cancel).await?;
        let check = check_declarations(
            &spec.name,
            Some(&spec.parameters),
            &handle.entry().manifest.parameters,
        );
        let handle = release_unless(handle, check, PluginHandle::release).await?;
        execute_plugin(
            &self.manager,
            handle,
            0,
            "",
            config,
            spec.timeout,
            TaskObservers::default(),
            &cancel,
        )
        .await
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
    /// The routes detonations name.
    pub(crate) network: Network,
    /// `orchestration.create_process`.
    pub(crate) default_creator: String,
    /// `orchestration.sample_exit_grace_secs`; `None` when it is 0.
    pub(crate) exit_grace: Option<Duration>,
    /// Built guest variants; helper plugins of guest profiles with a build preset
    /// are staged from here.
    pub(crate) variants: Arc<VariantStore>,
    /// Where running packet captures are written: `<data_dir>/captures`.
    pub(crate) captures_dir: PathBuf,
}

impl MachineDetonationRunner {
    /// Runner over `pool`, with the database, identifier, settings and
    /// variant store of `core`; captures go to `captures_dir`.
    pub(crate) fn new(
        core: &crate::OrchestratorCore,
        pool: Arc<MachinePool>,
        manager: Arc<PluginManager>,
        transport: Option<Arc<ResolvedTransport>>,
        captures_dir: PathBuf,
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
            network: Network::new(&core.network, core.network_ca.clone()),
            default_creator: core.settings.create_process.clone(),
            exit_grace: Some(core.settings.sample_exit_grace_secs)
                .filter(|secs| *secs > 0)
                .map(Duration::from_secs),
            variants: Arc::new(VariantStore::new(&core.guest.variants_dir)),
            captures_dir,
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
            .ok_or_else(|| JobRunError::failed(ErrorCode::MachineLost, "machine has no IP"))?;
        let ip = ip
            .parse()
            .map_err(|e| machine_lost(&format!("machine has invalid IP '{ip}'"), e))?;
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
    JobRunError::failed(ErrorCode::MachineLost, format!("{what}: {e}"))
}

fn internal(what: &str, e: impl std::fmt::Display) -> JobRunError {
    JobRunError::failed(ErrorCode::Internal, format!("{what}: {e}"))
}

fn snapshot_invalid(message: impl Into<String>) -> JobRunError {
    JobRunError::failed(ErrorCode::SnapshotInvalid, message)
}

/// The failure of a guest plugin registration: problems with the plugin
/// itself never go away by retrying on a fresh VM; anything else loses the machine.
fn register_guest_error(name: &str, e: &ManagerError) -> JobRunError {
    match e {
        ManagerError::IncompatibleApi(..) | ManagerError::PluginNotFound(_) => {
            manager_failure(e, ErrorCode::MachineLost)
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
        snapshot_invalid(format!(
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
        return Err(snapshot_invalid(format!(
            "no guest plugins available in snapshot {}",
            snapshot.name
        )));
    };
    Ok((plugins, first_port))
}

/// The failure of a guest plugin's task.
fn guest_error(e: &ManagerError, cancel: &CancellationToken) -> JobRunError {
    if cancel.is_cancelled() {
        JobRunError::Canceled
    } else {
        manager_failure(e, ErrorCode::MachineLost)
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
            Ok(Err(JobRunError::Canceled)) if !cancel.is_cancelled() => Err(JobRunError::failed(
                ErrorCode::Timeout,
                format!("'{name}' did not return after the detonation ended"),
            )),
            Ok(result) => result,
            Err(e) => Err(internal("host plugin task ended abnormally", e)),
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
    params: &'a SubmissionParams,
    target: &'a str,
    cancel: &'a CancellationToken,
    logs: &'a GuestLogSink,
}

/// The guest log captures of one detonation, per plugin and boot.
///
/// A poisoned lock is recovered: the only work done under it is a
/// `Vec::push`, which leaves the list whole even if it panics.
#[derive(Default)]
struct GuestLogSink(std::sync::Mutex<Vec<(String, u32, GuestLog)>>);

impl GuestLogSink {
    fn push(&self, plugin: &str, boot: u32, log: GuestLog) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((plugin.to_owned(), boot, log));
    }

    /// Stop every capture at once and return what each kept, in
    /// registration order.
    async fn finish(self) -> Vec<GuestLogCapture> {
        let logs = self
            .0
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        futures::future::join_all(logs.into_iter().map(|(plugin, boot, log)| async move {
            let captured = log.finish().await;
            GuestLogCapture {
                plugin,
                boot,
                text: captured.text,
                truncated: captured.truncated,
            }
        }))
        .await
    }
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
            .register_guests(self.plugins, self.guest, boot, self.logs)
            .await?;
        let handles = release_all_unless(
            handles,
            |(name, handle)| {
                check_declarations(
                    name,
                    self.req.routing.plugin_parameters(name),
                    &handle.entry().manifest.parameters,
                )
            },
            |(_, handle)| handle.release(),
        )
        .await?;
        // The guest's own timer is a backstop; the session's stop request
        // ends the observation.
        let analysis_secs = window.as_secs().saturating_add(GUEST_BACKSTOP_SECS);
        let stream_timeout = Duration::from_secs(analysis_secs.saturating_add(GUEST_COLLECT_SECS));
        let guests = handles
            .into_iter()
            .map(|(name, handle)| {
                let wrap = handle.entry().manifest.detonation.wrap.clone();
                let attach_required = handle.entry().manifest.detonation.attach
                    == malbox_plugin_core::manifest::AttachPolicy::Required;
                let config = guest_config(
                    &self.req.base_config,
                    &name,
                    &handle.entry().manifest.parameters,
                    self.params,
                    boot,
                    analysis_secs,
                );
                let handle = Arc::new(handle);
                let (ready_tx, ready) = oneshot::channel();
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
                    attach_required,
                    control: Box::new(ManagedGuest { task_id, handle }),
                    ready,
                    failed: None,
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
        let choice = routing.check_plugins(names).map_err(|e| {
            let code = if e.contradicts_itself() {
                ErrorCode::Configuration
            } else {
                ErrorCode::PluginMissing
            };
            JobRunError::failed(code, e.to_string())
        })?;
        let mut seats: Vec<HostSeat> = Vec::with_capacity(choice.host.len());
        for name in &choice.host {
            let Some(spec) = routing.participant(name) else {
                continue;
            };
            let id = PluginId::new(name);
            let acquired = match acquire_plugin(&self.manager, &id, req.task.id, cancel).await {
                Ok(handle) => {
                    let check = check_declarations(
                        name,
                        Some(&spec.parameters),
                        &handle.entry().manifest.parameters,
                    );
                    release_unless(handle, check, PluginHandle::release).await
                }
                Err(e) => Err(e),
            };
            match acquired {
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
        params: &SubmissionParams,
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
                let mut config =
                    plugin_config(&req.base_config, &name, &seat.spec.parameters, params);
                let jobs: Vec<&str> = [
                    (seat.participant.runs_detonation, PluginJob::RunDetonation),
                    (seat.participant.creates_process, PluginJob::CreateProcess),
                ]
                .into_iter()
                .filter_map(|(granted, job)| granted.then_some(job.as_str()))
                .collect();
                config.insert(job_config::DETONATION_JOBS.into(), jobs.join(","));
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
    /// snapshot and boot the machine on the network route of `request`.
    async fn boot_machine(
        &self,
        lease: &Lease,
        guard: &mut ReleaseGuard,
        request: &DetonationRequest,
    ) -> Result<Booted, JobRunError> {
        let machine = self
            .pool
            .get(lease.machine_id)
            .await
            .map_err(|e| internal("failed to load machine", e))?
            .ok_or_else(|| JobRunError::failed(ErrorCode::MachineLost, "machine disappeared"))?;
        let snapshot = snapshots::fetch_snapshot_by_id(&self.db, lease.snapshot_id)
            .await
            .map_err(|e| internal("failed to load snapshot", e))?
            .ok_or_else(|| JobRunError::failed(ErrorCode::MachineLost, "snapshot disappeared"))?;
        let profile = match snapshot.guest_profile.clone() {
            None => {
                return Err(snapshot_invalid(format!(
                    "snapshot {} has no guest profile; re-provision it with this malbox version",
                    snapshot.name
                )));
            }
            Some(value) => serde_json::from_value::<ProfileInstance>(value).map_err(|e| {
                snapshot_invalid(format!(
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
                snapshot_invalid(format!(
                    "no guest plugins available in snapshot {}",
                    snapshot.name
                ))
            })?;
        let port = plugin_port(&snapshot, &profile, &first)?;

        if let Err(e) = self.pool.prepare_snapshot(&machine, &snapshot).await {
            let reason = format!("snapshot preparation failed: {e}");
            self.mark_failed(guard, &reason).await;
            return Err(JobRunError::failed(ErrorCode::MachineLost, reason));
        }
        let booted = self
            .network
            .boot(
                &self.pool,
                &self.boot,
                Boot {
                    route: &request.route,
                    machine: &machine,
                    snapshot: &snapshot,
                    bind: profile.bind,
                    port,
                    timeout_secs: request.timeout_secs,
                },
            )
            .await;
        let (machine, connection) = match booted {
            Ok(booted) => booted,
            Err(BootError::Failed(e)) => return Err(e),
            Err(BootError::MachineLost(reason)) => {
                self.mark_failed(guard, &reason).await;
                return Err(JobRunError::failed(ErrorCode::MachineLost, reason));
            }
        };
        Ok(Booted {
            machine,
            snapshot,
            profile,
            connection,
        })
    }

    /// Register every selected guest plugin for `boot`, capturing its log
    /// stream into `logs`; on failure, release the ones already registered.
    async fn register_guests(
        &self,
        plugins: &[(String, u16)],
        guest: &GuestHost,
        boot: u32,
        logs: &GuestLogSink,
    ) -> Result<Vec<(String, PluginHandle)>, JobRunError> {
        let mut handles: Vec<(String, PluginHandle)> = Vec::with_capacity(plugins.len());
        for (name, port) in plugins {
            match self
                .manager
                .register_guest(&PluginId::new(name), &guest.endpoint(*port))
                .await
            {
                Ok((h, log)) => {
                    if let Some(log) = log {
                        logs.push(name, boot, log);
                    }
                    handles.push((name.clone(), h));
                }
                Err(e) => {
                    for (_, h) in handles {
                        h.release().await;
                    }
                    return Err(register_guest_error(name, &e));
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
                JobRunError::failed(
                    ErrorCode::MachineLost,
                    format!(
                        "the guest agent did not list the guest folders within {} s",
                        GUEST_FOLDERS_TIMEOUT.as_secs()
                    ),
                )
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
        getrandom::fill(&mut seed).map_err(|e| internal("no system randomness", e))?;
        let stage = profile
            .task(u64::from_le_bytes(seed), &original, &folders)
            .map_err(|e| snapshot_invalid(e.to_string()))?;
        let stage_json = serde_json::to_value(&stage)
            .map_err(|e| internal("cannot encode detonation guest profile", e))?;
        jobs::set_job_guest_profile(&self.db, req.job.id, &stage_json)
            .await
            .map_err(|e| internal("failed to record detonation guest profile", e))?;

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
                    PushError::Host(e) => internal("failed to read sample", e),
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
            Ok(AcquireOutcome::OutOfService(m)) => AcquireResult::OutOfService(m),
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
    ) -> DetonationRun {
        let logs = GuestLogSink::default();
        let detonated = self.detonate(lease, req, cancel, &logs).await;
        // The machine is released already, so it reverts while logs drain.
        let guest_logs = logs.finish().await;
        match detonated {
            Ok(Detonated { result, gaps, end }) => DetonationRun {
                result,
                guest_logs,
                gaps,
                end: Some(end),
            },
            Err(e) => DetonationRun {
                result: Err(e),
                guest_logs,
                gaps: Vec::new(),
                end: None,
            },
        }
    }
}

/// A machine running its snapshot, ready for a session.
struct Booted {
    machine: DbMachine,
    snapshot: MachineSnapshot,
    profile: ProfileInstance,
    connection: Connection,
}

/// What came out of a session, whether or not it succeeded.
struct Detonated {
    result: Result<Vec<PluginOutputs>, JobRunError>,
    gaps: Vec<JobGap>,
    end: DetonationEnd,
}

impl MachineDetonationRunner {
    /// Run one detonation session, collecting the guests' log captures in
    /// `logs`. `Err` when the run failed before the session.
    async fn detonate(
        &self,
        lease: Lease,
        req: DetonationJobRequest,
        cancel: CancellationToken,
        logs: &GuestLogSink,
    ) -> Result<Detonated, JobRunError> {
        let mut guard = ReleaseGuard {
            pool: Arc::clone(&self.pool),
            machine_id: lease.machine_id,
            armed: true,
        };

        let Booted {
            machine,
            snapshot,
            profile,
            connection,
        } = self.boot_machine(&lease, &mut guard, &req.request).await?;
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
        let params = task_params(&req.task);
        let guests = GuestTasks {
            runner: self,
            plugins: &plugins,
            guest: &guest,
            req: &req,
            params: &params,
            target: &target,
            cancel: &cancel,
            logs,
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
        let host_tasks =
            self.start_participants(&req, &params, seats, plan.as_ref().ok(), &inbox, &dismiss);

        let ports = plugins.iter().map(|(_, port)| *port).collect();
        let control = network::control_channel(guest.ip, ports);
        let (capture, not_captured) = self.start_capture(&machine, &control).await;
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
            exit_grace: self.exit_grace.filter(|_| !params.full_window),
            cancel: &cancel,
        })
        .await;
        let captured = match capture {
            Some(capture) => capture.finish().await,
            None => not_captured,
        };
        staged.close().await;
        let network = connection.finish().await;
        // The session gave the host plugins their time to return.
        dismiss.cancel();
        let host_results = join_participants(host_tasks, &cancel).await;
        let detonated = detonation_outputs(result, host_results, captured, network);
        drop(guard);
        Ok(detonated)
    }
}

impl MachineDetonationRunner {
    /// Start capturing the machine's traffic, except the daemon's own, if the
    /// provider can; otherwise what there is to say about the capture.
    async fn start_capture(
        &self,
        machine: &DbMachine,
        control: &ControlChannel,
    ) -> (Option<RunningCapture>, Captured) {
        let Some(cap) = self.pool.packet_capture() else {
            return (None, Captured::default());
        };
        let file = match CaptureFile::new(self.captures_dir.clone()).await {
            Ok(file) => file,
            Err(e) => return (None, Captured::failed(&e.to_string())),
        };
        match cap
            .start_capture(&runtime_machine(machine), &file.path, control)
            .await
        {
            Ok(session) => (Some(RunningCapture { file, session }), Captured::default()),
            Err(CaptureError::Disabled) => {
                debug!(machine_id = machine.id, "packet capture is disabled");
                (None, Captured::default())
            }
            Err(e) => (None, Captured::failed(&capture_failure(&e))),
        }
    }
}

/// What a detonation's packet capture came to; empty when none was made.
#[derive(Default)]
struct Captured {
    /// The captured traffic, when there was any.
    pcap: Option<PluginOutput>,
    /// The timeline's `capture` entry.
    note: Option<String>,
    /// Set when traffic is missing.
    gap: Option<Gap>,
}

impl Captured {
    /// A capture that failed because of `cause`.
    fn failed(cause: &str) -> Self {
        Self {
            pcap: None,
            note: Some(format!("failed: {cause}")),
            gap: Some(Gap::new(
                GapCode::CaptureFailed,
                format!("The network capture failed: {cause}"),
            )),
        }
    }
}

/// Why a capture failed: the provider's actual cause, including underlying
/// OS errors, rather than its general message.
fn capture_failure(error: &CaptureError) -> String {
    use std::fmt::Write;

    let CaptureError::Provider(cause) = error else {
        return error.to_string();
    };
    let mut note = cause.to_string();
    let mut next = cause.source();
    while let Some(source) = next {
        write!(note, ": {source}").expect("writing to a String");
        next = source.source();
    }
    note
}

/// A packet capture running alongside a detonation session.
struct RunningCapture {
    file: CaptureFile,
    session: Box<dyn CaptureSession>,
}

impl RunningCapture {
    async fn finish(self) -> Captured {
        match self.session.stop().await {
            Ok(stats) => self.file.finish(stats).await,
            Err(e) => Captured::failed(&capture_failure(&e)),
        }
    }
}

/// Keep the private directory alive through the read. Even on cancellation,
/// removing a large capture must not tie up an async worker.
struct CaptureFile {
    dir: Option<tempfile::TempDir>,
    path: PathBuf,
}

impl Drop for CaptureFile {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn_blocking(move || drop(dir));
        }
    }
}

/// A pcap file header without packets.
pub(crate) const PCAP_HEADER_BYTES: u64 = 24;

/// Name prefix of each capture's private directory under the captures dir.
const CAPTURE_DIR_PREFIX: &str = "malbox-capture-";

/// Delete capture directories a previous daemon run left behind in `dir`
/// (it stopped before cleaning up). Best effort: failures are logged.
pub(crate) async fn sweep_stale_captures(dir: PathBuf) {
    let swept = tokio::task::spawn_blocking(move || -> std::io::Result<usize> {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        let mut removed = 0;
        for entry in entries {
            let entry = entry?;
            let stale = entry
                .file_name()
                .to_string_lossy()
                .starts_with(CAPTURE_DIR_PREFIX)
                && entry.file_type()?.is_dir();
            if stale {
                std::fs::remove_dir_all(entry.path())?;
                removed += 1;
            }
        }
        Ok(removed)
    })
    .await;
    match swept {
        Ok(Ok(0)) => {}
        Ok(Ok(n)) => info!(
            removed = n,
            "removed packet captures left by a previous run"
        ),
        Ok(Err(e)) => warn!(error = %e, "cannot remove leftover packet captures"),
        Err(e) => warn!(error = %e, "leftover capture cleanup task failed"),
    }
}

impl CaptureFile {
    async fn new(captures_dir: PathBuf) -> std::io::Result<Self> {
        let dir = tokio::task::spawn_blocking(move || {
            std::fs::create_dir_all(&captures_dir)?;
            tempfile::Builder::new()
                .prefix(CAPTURE_DIR_PREFIX)
                .tempdir_in(&captures_dir)
        })
        .await??;
        Ok(Self {
            path: dir.path().join("capture.pcap"),
            dir: Some(dir),
        })
    }

    async fn read(mut self, bytes: u64) -> std::io::Result<Vec<u8>> {
        use std::io::{Error, ErrorKind, Read};

        tokio::task::spawn_blocking(move || {
            let _dir = self.dir.take();
            let file = std::fs::File::open(&self.path)?;
            if file.metadata()?.len() != bytes {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "pcap size does not match capture statistics",
                ));
            }
            // Never ingest more than the provider committed, even if the
            // file grows between the metadata check and the read.
            let len = usize::try_from(bytes).map_err(Error::other)?;
            let mut data = Vec::new();
            data.try_reserve_exact(len).map_err(Error::other)?;
            file.take(bytes).read_to_end(&mut data)?;
            if data.len() != len {
                return Err(Error::new(ErrorKind::UnexpectedEof, "short pcap file"));
            }
            Ok(data)
        })
        .await?
    }

    async fn finish(self, stats: CaptureStats) -> Captured {
        let suffix = if stats.truncated {
            " (truncated at the size limit)"
        } else {
            ""
        };
        let gap = stats.truncated.then(|| {
            Gap::new(
                GapCode::CaptureFailed,
                "The network capture stopped at its size limit; later traffic is missing",
            )
        });
        if stats.bytes <= PCAP_HEADER_BYTES {
            return Captured {
                pcap: None,
                note: Some(format!("no packets{suffix}")),
                gap,
            };
        }
        match self.read(stats.bytes).await {
            Ok(data) => Captured {
                pcap: Some(pcap_output(data)),
                note: Some(format!(
                    "{} bytes from {}{suffix}",
                    stats.bytes, stats.interface
                )),
                gap,
            },
            Err(e) => Captured::failed(&e.to_string()),
        }
    }
}

/// The detonation's captured traffic, ingested as a `pcap` child artifact.
pub(crate) fn pcap_output(data: Vec<u8>) -> PluginOutput {
    PluginOutput {
        result_name: "network.pcap".into(),
        data,
        format: OutputFormat::Bytes,
        artifact: Some(ArtifactMeta {
            relation: ArtifactRelation::Pcap,
            analyze: true,
            allow_dynamic_recursion: false,
        }),
        log: false,
    }
}

/// The guests' and host plugins' outputs of a finished session, then its
/// lifecycle report (with the network route and capture note), the captured
/// traffic and the launch error; the fatal error instead, if any.
fn detonation_outputs(
    mut result: SessionResult,
    host_results: Vec<PluginOutputs>,
    captured: Captured,
    network: NetworkReport,
) -> Detonated {
    network.describe(&mut result.summary, &mut result.timeline);
    let mut gaps = result.gaps;
    gaps.extend(
        captured
            .gap
            .into_iter()
            .chain(network.gaps)
            .map(|gap| JobGap {
                plugin: DETONATION_REPORT_PLUGIN.to_string(),
                gap,
            }),
    );
    let end = result.end;
    if let Some(fatal) = result.fatal {
        return Detonated {
            result: Err(fatal),
            gaps,
            end,
        };
    }
    if let Some(note) = captured.note {
        result.timeline.push("capture", note);
    }
    let mut out: Vec<PluginOutputs> = result
        .guests
        .into_iter()
        .map(|(plugin, result)| PluginOutputs { plugin, result })
        .collect();
    out.extend(host_results);
    let mut report = vec![PluginOutput {
        result_name: REPORT_RESULT_NAME.to_string(),
        data: result.timeline.report(&result.summary, &end),
        format: OutputFormat::Json,
        artifact: None,
        log: false,
    }];
    report.extend(captured.pcap);
    report.extend(network.outputs);
    out.push(PluginOutputs {
        plugin: DETONATION_REPORT_PLUGIN.to_string(),
        result: Ok(report),
    });
    if let Some(e) = result.launch_error {
        out.push(PluginOutputs {
            plugin: DETONATION_REPORT_PLUGIN.to_string(),
            result: Err(JobRunError::failed(ErrorCode::LaunchFailed, e)),
        });
    }
    Detonated {
        result: Ok(out),
        gaps,
        end,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_database::outcome::StopReason;
    use malbox_plugin_core::failure::FailureCode;
    use malbox_plugin_core::manifest::{ParameterConfig, ParameterKind, ParameterScope};
    use std::collections::BTreeMap;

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

    fn code_of(e: &JobRunError) -> ErrorCode {
        match e {
            JobRunError::Failed { code, .. } => *code,
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    #[test]
    fn plugin_problems_at_registration_do_not_lose_the_machine() {
        for (e, code) in [
            (ManagerError::PluginNotFound(id()), ErrorCode::PluginMissing),
            (
                ManagerError::IncompatibleApi(
                    id(),
                    malbox_plugin_core::api::IncompatibleApi {
                        plugin: malbox_plugin_core::api::ApiVersion::new(3, 0),
                    },
                ),
                ErrorCode::PluginIncompatible,
            ),
        ] {
            assert_eq!(code_of(&register_guest_error("p", &e)), code);
        }
    }

    #[test]
    fn manager_errors_keep_the_plugins_code_and_tell_host_from_guest() {
        let reported = ManagerError::Reported(id(), FailureCode::InvalidInput, "not a zip".into());
        for lost in [ErrorCode::PluginCrashed, ErrorCode::MachineLost] {
            let failure = manager_failure(&reported, lost);
            assert_eq!(code_of(&failure), ErrorCode::InvalidInput);
            assert_eq!(failure.to_string(), "not a zip");
            assert_eq!(
                code_of(&manager_failure(&ManagerError::Crashed(id()), lost)),
                lost
            );
        }
        let after = Duration::from_secs(7);
        assert!(matches!(
            manager_failure(
                &ManagerError::Transient(id(), after, "quota".into()),
                ErrorCode::PluginCrashed
            ),
            JobRunError::RetryAfter { after: a, .. } if a == after
        ));
    }

    fn decl(kind: ParameterKind, default: toml::Value, scope: ParameterScope) -> ParameterConfig {
        ParameterConfig {
            kind,
            default,
            description: None,
            scope,
        }
    }

    /// Declarations of guests `alpha` and `beta`, which declare `enabled`
    /// with opposite defaults; `alpha` also has every other kind and an
    /// operator-set admin value.
    fn guests() -> BTreeMap<&'static str, Declarations> {
        let task = ParameterScope::Task;
        BTreeMap::from([
            (
                "alpha",
                BTreeMap::from([
                    (
                        "enabled".into(),
                        decl(ParameterKind::Bool, true.into(), task),
                    ),
                    ("limit".into(), decl(ParameterKind::Int, 10.into(), task)),
                    (
                        "label".into(),
                        decl(ParameterKind::String, "x".into(), task),
                    ),
                    (
                        "items".into(),
                        decl(ParameterKind::List, vec!["a"].into(), task),
                    ),
                    (
                        "target".into(),
                        decl(
                            ParameterKind::String,
                            "op@host".into(),
                            ParameterScope::Admin,
                        ),
                    ),
                ]),
            ),
            (
                "beta",
                BTreeMap::from([(
                    "enabled".into(),
                    decl(ParameterKind::Bool, false.into(), task),
                )]),
            ),
        ])
    }

    fn base() -> HashMap<String, String> {
        HashMap::from([
            (job_config::JOB_ID.to_string(), "9".to_string()),
            (job_config::PARAMS.to_string(), "{\"stale\":1}".to_string()),
        ])
    }

    fn params_of(config: &HashMap<String, String>) -> serde_json::Value {
        serde_json::from_str(&config[job_config::PARAMS]).expect("params JSON")
    }

    #[test]
    fn guest_config_delivers_each_guest_its_own_params_on_every_boot() {
        let guests = guests();
        let params: SubmissionParams = serde_json::from_value(serde_json::json!({
            "plugin_params": {
                "alpha": {"enabled": false, "limit": -7, "label": "true", "items": []},
                "host": {"clicks": 5},
            }
        }))
        .unwrap();
        let base = base();
        for boot in [1, 2] {
            let alpha = guest_config(&base, "alpha", &guests["alpha"], &params, boot, 360);
            assert_eq!(
                params_of(&alpha),
                serde_json::json!({
                    "enabled": false, "items": [], "label": "true", "limit": -7, "target": "op@host"
                })
            );
            let beta = guest_config(&base, "beta", &guests["beta"], &params, boot, 360);
            assert_eq!(params_of(&beta), serde_json::json!({"enabled": false}));
            for config in [&alpha, &beta] {
                assert_eq!(config[job_config::BOOT], boot.to_string());
                assert_eq!(config[job_config::ANALYSIS_TIMEOUT], "360");
                assert_eq!(config[job_config::LAUNCH_OWNER], "daemon");
                assert_eq!(config[job_config::JOB_ID], "9");
            }
        }
        let fresh = guest_config(
            &base,
            "alpha",
            &guests["alpha"],
            &SubmissionParams::default(),
            1,
            360,
        );
        assert_eq!(
            params_of(&fresh),
            serde_json::json!({
                "enabled": true, "items": ["a"], "label": "x", "limit": 10, "target": "op@host"
            })
        );
        assert_eq!(base, self::base(), "the shared config is untouched");
    }

    #[test]
    fn host_plugin_config_replaces_only_the_params() {
        let host = BTreeMap::from([(
            "clicks".to_string(),
            decl(ParameterKind::Int, 3.into(), ParameterScope::Task),
        )]);
        let params: SubmissionParams = serde_json::from_value(serde_json::json!({
            "plugin_params": {"host": {"clicks": 5}, "alpha": {"enabled": false}}
        }))
        .unwrap();
        let config = plugin_config(&base(), "host", &host, &params);
        assert_eq!(params_of(&config), serde_json::json!({"clicks": 5}));
        assert_eq!(config.len(), base().len());
        assert_eq!(config[job_config::JOB_ID], "9");
    }

    #[test]
    fn changed_declarations_fail_before_dispatch() {
        let guests = guests();
        let alpha = &guests["alpha"];
        assert!(check_declarations("alpha", Some(alpha), alpha).is_ok());
        let mut reconfigured = alpha.clone();
        reconfigured.get_mut("target").unwrap().default = "other@host".into();
        for routed in [Some(&reconfigured), Some(&guests["beta"]), None] {
            let e = check_declarations("alpha", routed, alpha).expect_err("changed");
            assert_eq!(code_of(&e), ErrorCode::ParamsChanged);
            assert_eq!(
                e.to_string(),
                "plugin 'alpha' parameters changed; resubmit the task"
            );
        }
    }

    #[tokio::test]
    async fn changed_declarations_release_every_acquired_handle() {
        let released = std::sync::Mutex::new(Vec::new());
        let release = |handle: u32| {
            released.lock().expect("lock").push(handle);
            std::future::ready(())
        };
        let changed = |handle: &u32| {
            if *handle == 2 {
                Err(JobRunError::failed(ErrorCode::ParamsChanged, "changed"))
            } else {
                Ok(())
            }
        };

        let kept = release_all_unless(vec![1, 3], changed, release).await;
        assert_eq!(kept.expect("unchanged"), [1, 3]);
        assert_eq!(release_unless(7, Ok(()), release).await.expect("ok"), 7);
        assert!(released.lock().expect("lock").is_empty());

        let all = release_all_unless(vec![1, 2, 3], changed, release).await;
        assert_eq!(all.expect_err("one changed").to_string(), "changed");
        assert!(release_unless(8, changed(&2), release).await.is_err());
        assert_eq!(*released.lock().expect("lock"), [1, 2, 3, 8]);
    }

    #[test]
    fn transport_failure_at_registration_loses_the_machine() {
        let e = ManagerError::Reactor("down".into());
        assert_eq!(
            code_of(&register_guest_error("p", &e)),
            ErrorCode::MachineLost
        );
    }

    fn session_result(launch_error: Option<&str>) -> SessionResult {
        SessionResult {
            timeline: crate::session::timeline::Timeline::default(),
            summary: crate::session::timeline::LifecycleSummary::default(),
            launch_error: launch_error.map(str::to_string),
            guests: Vec::new(),
            gaps: Vec::new(),
            end: DetonationEnd {
                reason: StopReason::Timeout,
                observed_secs: 60,
                window_secs: 60,
                sample_running: None,
            },
            fatal: None,
        }
    }

    fn closed() -> NetworkReport {
        NetworkReport::new("drop", malbox_config::Route::Drop)
    }

    fn report_labels(output: &PluginOutput) -> String {
        String::from_utf8(output.data.clone()).expect("utf-8 report")
    }

    #[test]
    fn captured_traffic_follows_the_report_as_a_pcap_artifact() {
        let out = detonation_outputs(
            session_result(Some("boom")),
            Vec::new(),
            Captured {
                pcap: Some(pcap_output(vec![0; 100])),
                note: Some("100 bytes from vnet7".to_string()),
                gap: None,
            },
            closed(),
        );
        assert_eq!(out.gaps, []);
        let out = out.result.expect("outputs");
        let [report, launch] = out.as_slice() else {
            panic!("report and launch error expected");
        };
        assert_eq!(report.plugin, DETONATION_REPORT_PLUGIN);
        let outputs = report.result.as_ref().expect("report outputs");
        let [lifecycle, pcap] = outputs.as_slice() else {
            panic!("report then pcap expected");
        };
        assert_eq!(lifecycle.result_name, REPORT_RESULT_NAME);
        assert!(report_labels(lifecycle).contains("capture: 100 bytes from vnet7"));
        assert_eq!(pcap.result_name, "network.pcap");
        assert!(matches!(pcap.format, OutputFormat::Bytes));
        assert_eq!(
            pcap.artifact,
            Some(ArtifactMeta {
                relation: ArtifactRelation::Pcap,
                analyze: true,
                allow_dynamic_recursion: false,
            })
        );
        let e = launch.result.as_ref().expect_err("launch error");
        assert_eq!(code_of(e), ErrorCode::LaunchFailed);
        assert_eq!(e.to_string(), "boom");
    }

    #[tokio::test]
    async fn capture_file_skips_header_only_and_marks_truncation() {
        let captures = tempfile::tempdir().unwrap();
        let mut stats = CaptureStats {
            interface: "vnet7".into(),
            bytes: 24,
            truncated: false,
        };
        let file = CaptureFile::new(captures.path().into()).await.unwrap();
        assert!(file.path.starts_with(captures.path()));
        tokio::fs::write(&file.path, [0; 24]).await.unwrap();
        let empty = file.finish(stats.clone()).await;
        assert!(empty.pcap.is_none());
        assert_eq!(empty.note.as_deref(), Some("no packets"));
        assert_eq!(empty.gap, None, "no traffic is not a gap");

        stats.bytes = 100;
        stats.truncated = true;
        let file = CaptureFile::new(captures.path().into()).await.unwrap();
        tokio::fs::write(&file.path, [7; 100]).await.unwrap();
        let cut = file.finish(stats).await;
        assert_eq!(cut.pcap.unwrap().data, [7; 100]);
        assert_eq!(
            cut.note.as_deref(),
            Some("100 bytes from vnet7 (truncated at the size limit)")
        );
        assert_eq!(cut.gap.map(|g| g.code), Some(GapCode::CaptureFailed));
    }

    #[tokio::test]
    async fn capture_file_rejects_missing_or_oversized_output() {
        let stats = CaptureStats {
            interface: "vnet7".into(),
            bytes: 100,
            truncated: true,
        };
        let captures = tempfile::tempdir().unwrap();
        for exists in [false, true] {
            let file = CaptureFile::new(captures.path().into()).await.unwrap();
            if exists {
                tokio::fs::write(&file.path, [7; 101]).await.unwrap();
            }
            let failed = file.finish(stats.clone()).await;
            assert!(failed.pcap.is_none());
            assert!(failed.note.unwrap().starts_with("failed: "));
            assert!(failed.gap.is_some());
        }
    }

    #[tokio::test]
    async fn stale_captures_are_swept_but_other_entries_kept() {
        let captures = tempfile::tempdir().unwrap();
        let stale = captures.path().join(format!("{CAPTURE_DIR_PREFIX}old"));
        std::fs::create_dir(&stale).unwrap();
        std::fs::write(stale.join("capture.pcap"), [0; 24]).unwrap();
        let unrelated = captures.path().join("operator-notes");
        std::fs::create_dir(&unrelated).unwrap();

        sweep_stale_captures(captures.path().into()).await;

        assert!(!stale.exists());
        assert!(unrelated.exists());
        // A missing directory is not an error.
        sweep_stale_captures(captures.path().join("absent")).await;
    }

    #[test]
    fn failed_capture_is_a_timeline_note_and_a_gap() {
        let cause = CaptureError::Provider(Box::new(std::io::Error::other("no tap")));
        let out = detonation_outputs(
            session_result(None),
            Vec::new(),
            Captured::failed(&capture_failure(&cause)),
            closed(),
        );
        let [gap] = out.gaps.as_slice() else {
            panic!("one gap expected");
        };
        assert_eq!(gap.plugin, DETONATION_REPORT_PLUGIN);
        assert_eq!(gap.gap.code, GapCode::CaptureFailed);
        assert_eq!(gap.gap.message, "The network capture failed: no tap");
        let out = out.result.expect("outputs");
        let [report] = out.as_slice() else {
            panic!("only the report expected");
        };
        let outputs = report.result.as_ref().expect("report outputs");
        let [lifecycle] = outputs.as_slice() else {
            panic!("no pcap expected");
        };
        assert!(report_labels(lifecycle).contains("capture: failed: no tap"));
    }
}
