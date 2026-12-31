//! A detonation session: one task that owns everything happening between
//! "the guest plugins are registered" and "their results are in".
//!
//! The session waits for the guest plugins and the host plugins taking
//! part, then either runs the built-in sequence (the package's prepare
//! steps, the launch, the package's event rules) or lets the plugin running
//! the detonation issue those operations. The sample is created through a
//! process creator, suspended where the creator can, so every plugin learns
//! the PID before the first instruction runs. When the observation window ends the
//! plugins are stopped. Everything the session does is recorded on a
//! [`Timeline`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use malbox_database::outcome::{DetonationEnd, ErrorCode, JobGap, StopReason};
use malbox_database::repositories::machinery::MachinePlatform;
use malbox_guest::build::VariantStore;
use malbox_guest::launch::{LaunchOutcome, LaunchSpec, ProcessEntry, WaitOutcome};
use malbox_guest::profile::DetonationNames;
use malbox_plugin_core::jobs::PluginJob;
use malbox_plugin_core::manifest::DetonatorCapability;
use malbox_plugin_manager::manager::handle::{EventSink, PluginEvent, PluginOutput, ReadyAnswer};
use malbox_plugin_transport::session::{SessionEvent, SessionRequest};
use serde_json::json;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::package::{self, Action, LaunchPlan, Vars};
use crate::runner::JobRunError;

pub(crate) mod bus;
pub(crate) mod detonator;
pub(crate) mod host;
pub(crate) mod io;
pub(crate) mod processes;
pub(crate) mod reboot;
pub(crate) mod rules;
pub(crate) mod timeline;

use bus::Bus;
use detonator::{CreatorKind, CreatorPlugin, Detonator, WAIT_SLACK};
use host::{Participant, Reply, Seat};
use io::{ExecOut, FileMode, GuestAgent, GuestChannel, Run};
use processes::{LostTrack, Tracker};
use reboot::RebootError;
use rules::{RootExit, Rules};
use timeline::{LifecycleSummary, Timeline};

use crate::capabilities::{self, Controlled};

/// How long a detonation waits for every plugin's READY.
pub(crate) const GUEST_READY_TIMEOUT: Duration = Duration::from_mins(1);
/// Most messages taken in at once before the window ends early, so that a
/// flood of them cannot hide its deadline or a cancel.
const MAX_WAITING_BATCH: usize = 1024;
/// How long one plugin may take to acknowledge a created sample.
const SAMPLE_CREATED_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes of a guest plugin's start failure kept for the timeline and
/// the launch error; the plugin's own error and log keep all of it.
const MAX_FAILURE_BYTES: usize = 300;

/// The sample's root process as its creator reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SampleProcess {
    /// Process id in the guest; 0 when the creator cannot report one.
    pub(crate) pid: u32,
    /// The program that was started (`argv[0]`).
    pub(crate) image: String,
    /// Whether the process is still waiting for its resume.
    pub(crate) suspended: bool,
}

/// What a guest plugin's task ended with.
pub(crate) type GuestResult = Result<Vec<PluginOutput>, JobRunError>;

/// Control calls on one running guest plugin.
#[async_trait]
pub(crate) trait GuestControl: Send + Sync {
    /// Ask the plugin to end its observation.
    async fn stop(&self) -> Result<(), String>;
    /// Tell the plugin the sample process exists.
    async fn sample_created(&self, sample: &SampleProcess) -> Result<(), String>;
    /// Have the plugin create the sample process.
    async fn launch(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, String>;
    /// Have the plugin resume a process it created suspended.
    async fn resume(&self, pid: u32) -> Result<(), String>;
    /// Give the plugin instance back once its task has ended.
    async fn release(self: Box<Self>);
}

/// A guest plugin whose task is running.
pub(crate) struct RunningGuest {
    pub(crate) name: String,
    /// Arguments the plugin's manifest puts in front of the sample's argv.
    pub(crate) wrap: Vec<String>,
    /// `[detonation] attach = "required"`: a failed or late `SampleCreated`
    /// answer fails the launch.
    pub(crate) attach_required: bool,
    pub(crate) control: Box<dyn GuestControl>,
    /// Fires on the plugin's READY with the jobs it reports, or with why
    /// the plugin cannot observe.
    pub(crate) ready: oneshot::Receiver<ReadyAnswer>,
    /// Why the plugin does not observe: its READY reported a failure, or it
    /// requires attach and was not ready in time. It is then left out of the
    /// detonation.
    pub(crate) failed: Option<String>,
    /// The plugin's task; ends after `stop` or its own timeout.
    pub(crate) task: JoinHandle<GuestResult>,
}

/// Registers the snapshot's guest plugins and starts their tasks.
#[async_trait]
pub(crate) trait GuestStarter: Send + Sync {
    /// Start every guest plugin, in the snapshot's plugin order, for boot
    /// number `boot` (1 on first boot). The tasks observe for up to
    /// `window`; `events` receives what the plugins publish.
    async fn start(
        &self,
        boot: u32,
        window: Duration,
        events: &EventSender,
    ) -> Result<Vec<RunningGuest>, JobRunError>;
}

/// What reaches the session loop from outside it.
#[derive(Debug)]
pub(crate) enum Incoming {
    /// A guest plugin published a session event.
    PluginEvent {
        /// Name of the publishing plugin.
        source: String,
        event: PluginEvent,
    },
    /// The exit watcher of the root process finished.
    RootExited {
        pid: u32,
        outcome: Result<WaitOutcome, String>,
    },
    /// The guest agent answered with its process table, or did not.
    Processes {
        /// When it was asked.
        at: Instant,
        table: Result<Vec<ProcessEntry>, String>,
    },
    /// A host plugin sent a session request.
    Request {
        /// Index of the plugin among the session's participants.
        participant: usize,
        request: SessionRequest,
        reply: Reply,
    },
    /// A host plugin's task ended.
    ParticipantDone(usize),
}

/// Sender half of the session's inbox.
pub(crate) type EventSender = mpsc::UnboundedSender<Incoming>;

/// The session's inbox, created before the session so that the plugins'
/// tasks can be given its sender.
pub(crate) struct Inbox {
    pub(crate) tx: EventSender,
    rx: mpsc::UnboundedReceiver<Incoming>,
}

impl Inbox {
    pub(crate) fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self { tx, rx }
    }
}

/// The sink a guest plugin's task reports its session events to.
pub(crate) fn event_sink(events: &EventSender, source: &str) -> EventSink {
    let events = events.clone();
    let source = source.to_string();
    Arc::new(move |event| {
        // The session ended: late events have no reader.
        let _ = events.send(Incoming::PluginEvent {
            source: source.clone(),
            event,
        });
    })
}

/// Everything one session needs.
pub(crate) struct SessionInputs<'a> {
    pub(crate) task_id: i32,
    /// Carries the sample's files and commands.
    pub(crate) channel: Arc<dyn GuestChannel>,
    /// The guest agent: process control and file removal.
    pub(crate) agent: Arc<dyn GuestAgent>,
    /// The guest agent's own channel: a helper plugin is staged and run
    /// through it, as the same guest user that resumes and removes it.
    pub(crate) helper_channel: Arc<dyn GuestChannel>,
    /// This detonation's guest profile names (helper staging names).
    pub(crate) stage: DetonationNames,
    /// The variant store and the snapshot guest profile's build preset, when it has
    /// one: helper plugins are staged from its helper variants.
    pub(crate) variants: Option<(Arc<VariantStore>, String)>,
    pub(crate) platform: &'a MachinePlatform,
    /// Name of the leased snapshot, for messages.
    pub(crate) snapshot: &'a str,
    /// Guest path of the sample: `/`-separated relative to the guest sample
    /// dir, or absolute when the guest profile places samples elsewhere.
    pub(crate) target: &'a str,
    /// The resolved launch, or why it could not be resolved.
    pub(crate) plan: Result<LaunchPlan, String>,
    /// The process creator the plugin list names, if any.
    pub(crate) static_creator: Option<String>,
    /// `orchestration.create_process`, used when no plugin creates the
    /// process.
    pub(crate) default_creator: &'a str,
    /// Registered process creator plugins, by name.
    pub(crate) creator_plugins: &'a BTreeMap<String, CreatorPlugin>,
    pub(crate) guests: &'a dyn GuestStarter,
    /// Host plugins taking part; `Incoming::Request::participant` and
    /// `Incoming::ParticipantDone` index into this list.
    pub(crate) participants: Vec<Participant>,
    pub(crate) inbox: Inbox,
    /// Length of the observation window.
    pub(crate) timeout_secs: u64,
    /// How long every process of the sample must have been gone before the
    /// window ends early; `None` never ends it early.
    pub(crate) exit_grace: Option<Duration>,
    pub(crate) cancel: &'a CancellationToken,
}

/// How a session ended.
pub(crate) struct SessionResult {
    pub(crate) timeline: Timeline,
    pub(crate) summary: LifecycleSummary,
    /// Why the sample was not started; the plugins' results are still valid.
    pub(crate) launch_error: Option<String>,
    /// Each guest plugin's result, in start order.
    pub(crate) guests: Vec<(String, GuestResult)>,
    /// What the guest plugins' results are missing from before a reboot.
    pub(crate) gaps: Vec<JobGap>,
    /// How the observation ended.
    pub(crate) end: DetonationEnd,
    /// A failure that invalidates the whole run.
    pub(crate) fatal: Option<JobRunError>,
}

/// Seconds the plan's prepare steps may take at most.
pub(crate) fn prepare_budget(plan: Option<&LaunchPlan>) -> u64 {
    plan.map_or(0, |plan| {
        plan.prepare
            .iter()
            .map(|action| match action {
                Action::Exec { timeout_secs, .. } => *timeout_secs,
                Action::SleepSecs(secs) => *secs,
                _ => 0,
            })
            .fold(0, u64::saturating_add)
    })
}

/// Why a foreground guest command did not succeed, or `None` if it did.
fn exec_failure(out: &ExecOut) -> Option<String> {
    match out.exit_code {
        Some(0) => None,
        Some(code) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stderr = stderr.trim();
            Some(if stderr.is_empty() {
                format!("exit code {code}")
            } else {
                format!("exit code {code}: {stderr}")
            })
        }
        None => Some("timed out".to_string()),
    }
}

/// Why a helper call did not succeed, or `None` if it did: what the helper
/// wrote to stderr, else its exit code.
fn helper_failure(out: &ExecOut) -> Option<String> {
    match out.exit_code {
        Some(0) => None,
        Some(code) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stderr = stderr.trim();
            Some(if stderr.is_empty() {
                format!("exit code {code}")
            } else {
                stderr.to_string()
            })
        }
        None => Some("timed out".to_string()),
    }
}

/// Decode the JSON line a helper printed last.
fn helper_output<T: serde::de::DeserializeOwned>(out: &ExecOut) -> Result<T, String> {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or("the helper printed no result")?;
    serde_json::from_str(line.trim()).map_err(|e| format!("unreadable helper result {line:?}: {e}"))
}

/// `text` cut to at most [`MAX_FAILURE_BYTES`] bytes on a char boundary,
/// marked with `…` when cut.
fn clip(mut text: String) -> String {
    if text.len() > MAX_FAILURE_BYTES {
        text.truncate(text.floor_char_boundary(MAX_FAILURE_BYTES));
        text.push('…');
    }
    text
}

/// Sleep until `at`; forever when there is nothing to wait for.
async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The guest's processes from `agent`.
async fn read_processes(agent: &dyn GuestAgent) -> Result<Vec<ProcessEntry>, String> {
    match tokio::time::timeout(processes::POLL_TIMEOUT, agent.processes()).await {
        Ok(Ok(Some(table))) if table.is_empty() => {
            Err("the guest agent reported no process".to_string())
        }
        Ok(Ok(Some(table))) if table.len() > processes::MAX_PROCESSES => Err(format!(
            "the guest agent reported {} processes, more than {}",
            table.len(),
            processes::MAX_PROCESSES
        )),
        Ok(Ok(Some(table))) => Ok(table),
        Ok(Ok(None)) => Err("the guest agent cannot list processes".to_string()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("the guest agent did not answer in time".to_string()),
    }
}

/// Whether the session can tell which processes are the sample's.
enum Tracking {
    /// No launch was tried yet. Holds the pids plugins named.
    Waiting(BTreeSet<u32>),
    /// Every process of the sample is known.
    Following(Tracker),
    /// Not for the rest of the detonation: the guest agent could not list
    /// the processes before the first launch, that launch failed, the guest
    /// rebooted, or the tracker lost track. Nothing ends the window early.
    Over,
}

/// What a process creator reported about the process it created.
#[derive(Debug)]
struct Launched {
    pid: Option<u32>,
    suspended: bool,
}

/// Whether the observation goes on after a reaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Continue,
    /// End the window; the reason goes on the timeline.
    Stop(StopReason),
}

/// Where the session is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The plugins are getting ready; most requests are held back.
    Gathering,
    /// Every plugin had its chance to get ready; the detonation is under way.
    Running,
    /// The observation ended; host plugins are only told that it is over.
    Stopped,
}

struct Session<'a> {
    task_id: i32,
    channel: Arc<dyn GuestChannel>,
    agent: Arc<dyn GuestAgent>,
    helper_channel: Arc<dyn GuestChannel>,
    stage: DetonationNames,
    /// The helper variant the session's process creator stages, when the
    /// guest profile has a build preset and the creator is a helper plugin;
    /// `Err` when the store has none.
    helper_variant: Option<Result<PathBuf, String>>,
    platform: &'a MachinePlatform,
    snapshot: &'a str,
    target: &'a str,
    plan: Option<LaunchPlan>,
    /// Why there is no plan.
    plan_error: Option<String>,
    static_creator: Option<String>,
    default_creator: &'a str,
    creator_plugins: &'a BTreeMap<String, CreatorPlugin>,
    /// Guest plugins (by index) that reported `create_process` at their
    /// last READY.
    guest_creators: Vec<usize>,
    starter: &'a dyn GuestStarter,
    timeout_secs: u64,
    exit_grace: Option<Duration>,
    cancel: &'a CancellationToken,

    timeline: Timeline,
    summary: LifecycleSummary,
    guests: Vec<RunningGuest>,
    tx: EventSender,
    rx: mpsc::UnboundedReceiver<Incoming>,
    bus: Bus,
    rules: Rules,
    /// The process creator, resolved at the first launch.
    creator: Option<Detonator>,
    /// Waits for the root process to exit.
    watcher: Option<JoinHandle<()>>,
    /// PID of the root process while the watcher has not lost it or seen it
    /// exit.
    running_root: Option<u32>,
    root_exit: RootExit,
    /// Which processes are the sample's.
    tracking: Tracking,
    /// Reads the process tables for the tracker.
    poller: Option<JoinHandle<()>>,
    /// The timeline says that the rules keep the window open.
    rules_wait_noted: bool,
    /// End of the observation window, once it started.
    deadline: Option<Instant>,

    /// The host plugins taking part.
    seats: Vec<Seat>,
    phase: Phase,
    /// Requests held back: all but the early ones before the gate opens,
    /// then the runner's operations awaiting their turn.
    deferred: VecDeque<(usize, SessionRequest, Reply)>,
    /// `(participant, event seq)` acknowledgements received.
    acks: BTreeSet<(usize, u64)>,
    /// Host process creator answers by the `seq` of their `launch.request`.
    launch_answers: BTreeMap<u64, Result<Launched, String>>,
    /// The plan's prepare steps ran.
    prepared: bool,
    /// When the first launch succeeded, the sample running (resumed where it
    /// was created suspended); moved on by the time reboots take.
    launched_at: Option<Instant>,
    /// Why the runner's last launch failed.
    launch_failure: Option<String>,
    /// The runner ran the package: its rules apply.
    rules_active: bool,
    /// Reboots done so far.
    reboots: u32,
    /// The guest plugins' results of each boot before the current one.
    segments: Vec<Vec<(String, GuestResult)>>,
    /// A failure that invalidates the run, met while the window was open.
    fatal: Option<JobRunError>,
    /// How the observation ended, once it has.
    end: Option<DetonationEnd>,
}

/// Run one detonation session to its end.
pub(crate) async fn run(inputs: SessionInputs<'_>) -> SessionResult {
    let (plan, plan_error) = match inputs.plan {
        Ok(plan) => (Some(plan), None),
        Err(e) => (None, Some(e)),
    };
    let summary = plan
        .as_ref()
        .map_or_else(LifecycleSummary::default, |plan| LifecycleSummary {
            package: Some(plan.package.clone()),
            argv: plan.spec.argv.clone(),
            cwd: plan.spec.cwd.clone(),
            ..LifecycleSummary::default()
        });
    let rules = plan
        .as_ref()
        .map_or_else(Rules::default, |plan| Rules::new(&plan.rules));
    // Picked before the session starts: listing the store is file IO.
    let helper_variant = match inputs.variants {
        Some((store, preset)) => {
            detonator::helper_variant(
                store,
                preset,
                inputs
                    .static_creator
                    .as_deref()
                    .unwrap_or(inputs.default_creator),
                inputs.creator_plugins,
                inputs.platform,
                inputs.stage.seed,
            )
            .await
        }
        None => None,
    };
    let mut session = Session {
        task_id: inputs.task_id,
        channel: inputs.channel,
        agent: inputs.agent,
        helper_channel: inputs.helper_channel,
        stage: inputs.stage,
        helper_variant,
        platform: inputs.platform,
        snapshot: inputs.snapshot,
        target: inputs.target,
        plan,
        plan_error,
        static_creator: inputs.static_creator,
        default_creator: inputs.default_creator,
        creator_plugins: inputs.creator_plugins,
        guest_creators: Vec::new(),
        starter: inputs.guests,
        timeout_secs: inputs.timeout_secs,
        exit_grace: inputs.exit_grace,
        cancel: inputs.cancel,
        timeline: Timeline::default(),
        summary,
        guests: Vec::new(),
        tx: inputs.inbox.tx,
        rx: inputs.inbox.rx,
        bus: Bus::default(),
        rules,
        creator: None,
        watcher: None,
        running_root: None,
        root_exit: RootExit::Pending,
        tracking: Tracking::Waiting(BTreeSet::new()),
        poller: None,
        rules_wait_noted: false,
        deadline: None,
        seats: inputs.participants.into_iter().map(Seat::new).collect(),
        phase: Phase::Gathering,
        deferred: VecDeque::new(),
        acks: BTreeSet::new(),
        launch_answers: BTreeMap::new(),
        prepared: false,
        launched_at: None,
        launch_failure: None,
        rules_active: false,
        reboots: 0,
        segments: Vec::new(),
        fatal: None,
        end: None,
    };
    let outcome = session.drive().await;
    session.finish(outcome).await
}

impl Session<'_> {
    /// Get everyone ready, then run the runner's operations or the built-in
    /// sequence (prepare, launch, observe). `Ok(Some)` is a launch error;
    /// `Err` invalidates the run.
    async fn drive(&mut self) -> Result<Option<String>, JobRunError> {
        let window = Duration::from_secs(
            self.timeout_secs
                .saturating_add(prepare_budget(self.plan.as_ref())),
        );
        self.guests = self.starter.start(1, window, &self.tx).await?;
        self.wait_ready().await;
        if self.cancel.is_cancelled() {
            return Ok(None);
        }

        if let Some(runner) = self.seats.iter().position(|seat| seat.runs_detonation) {
            self.summary.runner = Some(self.seats[runner].name.clone());
            // The runner's clock starts when it may act.
            self.deadline = Some(Instant::now() + Duration::from_secs(self.timeout_secs));
            self.observe(Some(runner)).await;
            if self.launched_at.is_some() {
                return Ok(None);
            }
            return Ok(Some(
                self.launch_failure
                    .take()
                    .or_else(|| self.plan_error.clone())
                    .unwrap_or_else(|| {
                        "run_detonation ended without launching the sample".to_string()
                    }),
            ));
        }

        if let Some(e) = self.plan_error.clone() {
            return Ok(Some(e));
        }
        // Refuse before the prepare steps change the guest: a plugin whose
        // attach the sample requires is not observing, or the creator lacks
        // a capability the package needs.
        if let Some(refused) = self.unstarted_attach() {
            return Ok(Some(refused));
        }
        if let Err(e) = self.creator() {
            return Ok(Some(e));
        }
        match self.prepare().await {
            Ok(true) => {}
            Ok(false) => return Ok(None),
            Err(e) => return Ok(Some(e)),
        }
        let Some(spec) = self.plan.as_ref().map(|p| p.spec.clone()) else {
            return Ok(None);
        };
        if let Err(e) = self.launch(spec).await {
            return Ok(Some(e));
        }
        self.observe(None).await;
        Ok(None)
    }

    /// Wait for every guest plugin's READY and every host plugin's `Ready`,
    /// up to [`GUEST_READY_TIMEOUT`] in total; the detonation goes ahead
    /// without the ones that are late or failed.
    async fn wait_ready(&mut self) {
        let deadline = self.wait_guests_ready().await;
        self.open_gate(deadline).await;
    }

    /// Wait for the guest plugins' READY; returns when the wait would have
    /// run out.
    async fn wait_guests_ready(&mut self) -> Instant {
        let deadline = Instant::now() + GUEST_READY_TIMEOUT;
        // Each READY fires once: take the receivers so the inbox can be
        // served while waiting for them.
        let mut pending: Vec<oneshot::Receiver<ReadyAnswer>> = self
            .guests
            .iter_mut()
            .map(|guest| std::mem::replace(&mut guest.ready, oneshot::channel().1))
            .collect();
        let ready = self
            .serve_while(async {
                let mut ready = Vec::with_capacity(pending.len());
                for receiver in &mut pending {
                    ready.push(match tokio::time::timeout_at(deadline, receiver).await {
                        Ok(Ok(answer)) => Some(answer),
                        _ => None,
                    });
                }
                ready
            })
            .await;
        self.guest_creators = ready
            .iter()
            .enumerate()
            .filter(|(_, answer)| {
                matches!(answer, Some(Ok(jobs)) if jobs.jobs.contains(&PluginJob::CreateProcess))
            })
            .map(|(index, _)| index)
            .collect();
        for (guest, ready) in self.guests.iter_mut().zip(ready) {
            match ready {
                Some(Ok(_)) => self.timeline.push("ready", guest.name.clone()),
                Some(Err(e)) => {
                    warn!(
                        task_id = self.task_id,
                        plugin = %guest.name,
                        error = %e,
                        "guest plugin failed to start"
                    );
                    let e = clip(e);
                    self.timeline
                        .error("ready", format!("{} failed to start: {e}", guest.name));
                    guest.failed = Some(e);
                }
                None => {
                    warn!(
                        task_id = self.task_id,
                        plugin = %guest.name,
                        "guest plugin not ready, launching without it"
                    );
                    self.timeline
                        .error("ready", format!("{} not ready", guest.name));
                    // Still busy setting up, it could not attach either.
                    if guest.attach_required {
                        guest.failed = Some(format!(
                            "not ready within {} s",
                            GUEST_READY_TIMEOUT.as_secs()
                        ));
                    }
                }
            }
        }
        deadline
    }

    /// Run the plan's prepare steps in order. `Ok(false)` when canceled.
    async fn prepare(&mut self) -> Result<bool, String> {
        let steps = self
            .plan
            .as_ref()
            .map_or_else(Vec::new, |p| p.prepare.clone());
        for (i, action) in steps.iter().enumerate() {
            if self.cancel.is_cancelled() {
                return Ok(false);
            }
            match action {
                Action::Exec { argv, timeout_secs } => {
                    let run = Run::Wait(Duration::from_secs(*timeout_secs));
                    let failure = match self.guest_exec(argv, None, &BTreeMap::new(), run).await {
                        Ok(out) => exec_failure(&out),
                        Err(e) => Some(e),
                    };
                    if let Some(detail) = failure {
                        return Err(format!("prepare step {i} failed: {detail}"));
                    }
                    self.timeline
                        .push("prepare", format!("step {i}: {} exited 0", argv.join(" ")));
                }
                Action::SleepSecs(secs) => {
                    self.pause(Duration::from_secs(*secs)).await;
                    self.timeline
                        .push("prepare", format!("step {i}: waited {secs} s"));
                }
                Action::Note(text) => self.timeline.push("note", text.clone()),
                // Rejected in `prepare` when the package is loaded.
                Action::Stop | Action::Reboot => {}
            }
        }
        Ok(true)
    }

    /// Resolve a process creator plugin by name.
    fn plugin_creator(&self, name: &str) -> Result<Detonator, String> {
        match self.creator_plugins.get(name).map(|plugin| &plugin.kind) {
            Some(CreatorKind::Helper(files)) => {
                let host_file = if let Some(variant) = &self.helper_variant {
                    variant.clone()?
                } else {
                    let key = detonator::helper_key(self.platform);
                    files.get(&key).cloned().ok_or_else(|| {
                        format!("process creator '{name}' has no helper for {key}")
                    })?
                };
                Ok(Detonator::Helper { host_file })
            }
            Some(CreatorKind::Guest) => self
                .guests
                .iter()
                .position(|guest| guest.name == name)
                .filter(|index| self.guest_creators.contains(index))
                .map(Detonator::Guest)
                .ok_or_else(|| {
                    format!(
                        "process creator '{name}' is not running in snapshot {}",
                        self.snapshot
                    )
                }),
            Some(CreatorKind::Host) => self
                .seats
                .iter()
                .position(|seat| seat.name == name && seat.creates_process)
                .map(Detonator::Host)
                .ok_or_else(|| format!("process creator '{name}' is not part of this detonation")),
            None => Err(format!(
                "process creator '{name}' is not a registered process creator plugin"
            )),
        }
    }

    /// The process creator of this session: the one the plugin list names,
    /// else the single guest plugin reporting the job, else the configured
    /// default. It must provide every capability the plan's package needs.
    fn creator(&mut self) -> Result<Detonator, String> {
        if let Some(creator) = &self.creator {
            return Ok(creator.clone());
        }
        let guest_names: Vec<&str> = self
            .guest_creators
            .iter()
            .filter_map(|index| self.guests.get(*index).map(|guest| guest.name.as_str()))
            .collect();
        let name = match (self.static_creator.as_deref(), guest_names.as_slice()) {
            (Some(name), []) => name.to_string(),
            (None, [guest]) => (*guest).to_string(),
            (None, []) => self.default_creator.to_string(),
            (listed, guests) => {
                let names: Vec<&str> = listed.into_iter().chain(guests.iter().copied()).collect();
                return Err(format!(
                    "several plugins create the sample process: {}",
                    names.join(", ")
                ));
            }
        };
        let creator = match detonator::builtin(&name) {
            Some((creator, _)) => creator,
            None => self.plugin_creator(&name)?,
        };
        let runner = self
            .seats
            .iter()
            .find(|seat| seat.runs_detonation)
            .map(|seat| seat.name.clone());
        self.timeline.push(
            "resolve",
            format!(
                "package {}, process created by {name}, detonation run by {}",
                self.summary.package.as_deref().unwrap_or("-"),
                runner.as_deref().unwrap_or("the package"),
            ),
        );
        self.summary.process_creator = Some(name.clone());
        let controlled = if runner.is_some() {
            Controlled::Yes
        } else {
            Controlled::No
        };
        if let Some(refused) = self.unmet_need(&name, controlled) {
            return Err(refused);
        }
        self.creator = Some(creator.clone());
        Ok(creator)
    }

    /// Required observers need a PID even for a runner-supplied launch
    /// without a package. Reject incompatible creators before they run.
    pub(super) fn unmet_need(&self, name: &str, controlled: Controlled) -> Option<String> {
        let have = match capabilities::builtin(name) {
            Some((have, _)) => have,
            None => self
                .creator_plugins
                .get(name)
                .map(|plugin| plugin.capabilities.clone())
                .unwrap_or_default(),
        };
        if !have.contains(&DetonatorCapability::Pid)
            && let Some(guest) = self.guests.iter().find(|guest| guest.attach_required)
        {
            return Some(format!(
                "process creator {name} does not guarantee a PID for required attach by {}",
                guest.name
            ));
        }
        let plan = self.plan.as_ref()?;
        capabilities::unmet(&plan.needs, &have, controlled)
            .map(|need| capabilities::refusal(name, &plan.package, need))
    }

    /// Why the sample must not run: a plugin whose attach it requires failed
    /// to start, so the sample would run unobserved by it.
    fn unstarted_attach(&self) -> Option<String> {
        self.guests.iter().find_map(|guest| {
            let why = guest.failed.as_deref().filter(|_| guest.attach_required)?;
            Some(format!("{} failed to start: {why}", guest.name))
        })
    }

    /// Handle everything already in the inbox, so what arrived earlier is
    /// numbered before what the session publishes next.
    fn drain_inbox(&mut self) {
        while let Ok(incoming) = self.rx.try_recv() {
            self.handle(incoming);
        }
    }

    /// Number an event, queue it for the rules and hand it to the host
    /// plugins.
    fn publish(&mut self, source: &str, kind: &str, data: serde_json::Value) -> SessionEvent {
        if kind == bus::SAMPLE_PROCESS {
            self.name_process(&data);
        }
        let event = self.bus.publish(source, kind, data);
        self.deliver(&event);
        event
    }

    /// Publish an event of the session itself.
    fn emit(&mut self, kind: &str, data: serde_json::Value) -> SessionEvent {
        self.drain_inbox();
        self.publish(bus::SESSION_SOURCE, kind, data)
    }

    /// A plugin named a process as the sample's.
    fn name_process(&mut self, data: &serde_json::Value) {
        let Some(pid) = data
            .get("pid")
            .and_then(serde_json::Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
        else {
            warn!(
                task_id = self.task_id,
                "{} event without a pid",
                bus::SAMPLE_PROCESS
            );
            return;
        };
        self.count_as_sample(pid);
    }

    /// Count process `pid` and what it starts as the sample's.
    fn count_as_sample(&mut self, pid: u32) {
        let counted = match &mut self.tracking {
            Tracking::Following(tracker) => tracker.name(pid),
            Tracking::Waiting(named) => {
                named.insert(pid);
                if named.len() > processes::MAX_NAMED {
                    Err(LostTrack::Named)
                } else {
                    Ok(())
                }
            }
            Tracking::Over => Ok(()),
        };
        if let Err(lost) = counted {
            self.lose_track(lost);
        }
    }

    /// Take in the process table the guest agent was asked for at `at`, or
    /// why there is none.
    fn take_table(&mut self, at: Instant, table: Result<Vec<ProcessEntry>, String>) {
        // Read before a reboot otherwise.
        let Tracking::Following(tracker) = &mut self.tracking else {
            return;
        };
        match table {
            Ok(table) => {
                if let Err(lost) = tracker.update(table, at) {
                    self.lose_track(lost);
                }
            }
            Err(e) => {
                debug!(task_id = self.task_id, error = %e, "no process table");
                if tracker.reports_silence(Instant::now()) {
                    self.timeline.push(
                        "processes",
                        format!(
                            "no process table for more than {} s, what still runs is unknown: {}",
                            processes::MAX_GAP.as_secs(),
                            clip(e)
                        ),
                    );
                }
            }
        }
    }

    /// Stop following the sample's processes: the window no longer ends
    /// early.
    fn lose_track(&mut self, lost: LostTrack) {
        warn!(task_id = self.task_id, error = %lost, "lost track of the sample's processes");
        self.tracking = Tracking::Over;
        // Left in place for whoever has to wait for its end.
        if let Some(poller) = &self.poller {
            poller.abort();
        }
        self.timeline.push(
            "processes",
            format!("cannot follow the sample's processes anymore: {lost}"),
        );
    }

    /// A tracker over the processes running now, before the sample does;
    /// `Err` says why there cannot be one.
    async fn baseline(&mut self) -> Result<Tracker, String> {
        let at = Instant::now();
        let agent = Arc::clone(&self.agent);
        let table = self.serve_while(read_processes(&*agent)).await?;
        Ok(Tracker::new(table, at))
    }

    /// Follow the processes of the sample, whose root is `pid`, from
    /// `baseline`. A later launch adds its root to the first one's.
    fn track(&mut self, baseline: Option<Tracker>, pid: u32) {
        let Tracking::Waiting(named) = &mut self.tracking else {
            self.count_as_sample(pid);
            return;
        };
        let Some(tracker) = baseline else {
            return;
        };
        let named = std::mem::take(named);
        self.tracking = Tracking::Following(tracker);
        let agent = Arc::clone(&self.agent);
        let events = self.tx.clone();
        self.poller = Some(tokio::spawn(async move {
            loop {
                let at = Instant::now();
                let table = read_processes(&*agent).await;
                if events.send(Incoming::Processes { at, table }).is_err() {
                    break;
                }
                tokio::time::sleep(processes::POLL_INTERVAL).await;
            }
        }));
        for pid in std::iter::once(pid).chain(named) {
            self.count_as_sample(pid);
        }
    }

    /// Forget which processes are the sample's, for good.
    async fn stop_tracking(&mut self) {
        self.tracking = Tracking::Over;
        if let Some(poller) = self.poller.take() {
            poller.abort();
            // Wait for the task to let go of the agent.
            let _ = poller.await;
        }
    }

    /// Whether the window can end because the sample is gone: none of its
    /// processes has run for the grace period, and nothing else is waited
    /// for.
    fn sample_gone(&mut self, runner: Option<usize>) -> bool {
        let gone = match (self.exit_grace, &self.tracking) {
            (Some(grace), Tracking::Following(tracker)) => {
                tracker.idle_for().is_some_and(|idle| idle >= grace)
            }
            _ => false,
        };
        // A plugin running the detonation decides itself when it is over.
        if !gone || runner.is_some() {
            return false;
        }
        if self.rules.waiting(self.root_exit) {
            if !self.rules_wait_noted {
                self.rules_wait_noted = true;
                self.timeline.push(
                    "exit",
                    "still observing: rules of the package wait for events".to_string(),
                );
            }
            return false;
        }
        true
    }

    /// Create the sample process: launch (suspended where the creator
    /// can), tell every plugin the PID, then resume.
    async fn launch(&mut self, mut spec: LaunchSpec) -> Result<SampleProcess, String> {
        // Also reached from a runner's launch request.
        if let Some(refused) = self.unstarted_attach() {
            return Err(refused);
        }
        let detonator = self.creator()?;
        spec.suspended = !matches!(detonator, Detonator::Exec);
        // Wrapping plugins run the sample under their own program.
        let wrap: Vec<String> = self
            .guests
            .iter()
            .flat_map(|guest| guest.wrap.iter().cloned())
            .collect();
        let wrapped = !wrap.is_empty();
        if wrapped {
            spec.argv.splice(0..0, wrap);
        }
        self.summary.argv.clone_from(&spec.argv);
        self.summary.cwd.clone_from(&spec.cwd);
        self.timeline.push("launch", spec.argv.join(" "));

        if wrapped && matches!(detonator, Detonator::Exec) {
            self.make_sample_executable().await?;
        }
        // Taken once: a second launch adds to the first one's processes, and
        // after a reboot the sample may already run.
        let baseline = if matches!(self.tracking, Tracking::Waiting(_)) {
            Some(self.baseline().await)
        } else {
            None
        };
        let started = self.start_sample(&detonator, &spec, baseline).await;
        // Even a failed launch may have left processes behind, which a later
        // baseline would take for the system's own.
        if matches!(self.tracking, Tracking::Waiting(_)) {
            self.tracking = Tracking::Over;
        }
        started
    }

    /// Have `detonator` create the process of `spec`, tell every plugin,
    /// resume it and follow its processes from `baseline`.
    #[expect(
        clippy::too_many_lines,
        reason = "the launch steps read best top to bottom in one place"
    )]
    async fn start_sample(
        &mut self,
        detonator: &Detonator,
        spec: &LaunchSpec,
        mut baseline: Option<Result<Tracker, String>>,
    ) -> Result<SampleProcess, String> {
        let created = match detonator {
            Detonator::Exec => self.launch_exec(spec).await?,
            Detonator::Agent => self.launch_agent(spec).await?,
            Detonator::Helper { host_file } => self.launch_helper(host_file, spec).await?,
            Detonator::Guest(index) => {
                // Out of the session while it serves the inbox meanwhile.
                let guests = std::mem::take(&mut self.guests);
                let answer = match guests.get(*index) {
                    Some(guest) => {
                        self.creator_answer(&guest.name, guest.control.launch(spec))
                            .await
                    }
                    None => Err("the process creator is no longer running".to_string()),
                };
                self.guests = guests;
                let outcome = answer?;
                Launched {
                    pid: Some(outcome.pid),
                    suspended: outcome.suspended,
                }
            }
            Detonator::Host(index) => self.host_launch(*index, spec).await?,
        };
        let image = spec.argv.first().cloned().unwrap_or_default();
        let Some(pid) = created.pid.filter(|&pid| pid != 0) else {
            if let Some(guest) = self.guests.iter().find(|guest| guest.attach_required) {
                return Err(format!(
                    "{} requires attach, but the process creator reported no PID",
                    guest.name
                ));
            }
            self.launched_at.get_or_insert_with(Instant::now);
            self.timeline
                .push("launch", "started (the channel reports no PID)".to_string());
            return Ok(SampleProcess {
                pid: 0,
                image,
                suspended: false,
            });
        };
        self.summary.pid = Some(pid);
        let mut sample = SampleProcess {
            pid,
            image,
            suspended: created.suspended,
        };
        self.timeline.push(
            "launch",
            if sample.suspended {
                format!("pid {pid}, suspended")
            } else {
                format!("pid {pid}")
            },
        );
        let event = self.emit(
            bus::SAMPLE_CREATED,
            json!({"pid": pid, "image": sample.image, "suspended": sample.suspended}),
        );
        if let Err(e) = self.announce(&sample, event.seq).await {
            let agent = Arc::clone(&self.agent);
            if let Err(k) = self.agent_answer(agent.kill_process(pid)).await {
                self.timeline.error("kill", format!("pid {pid}: {k}"));
            } else {
                self.timeline
                    .push("kill", format!("pid {pid}: required attach failed"));
            }
            return Err(e);
        }
        if sample.suspended {
            // Leaves out what the plugins started while they attached.
            if let Some(Ok(_)) = &baseline
                && let Ok(refreshed) = self.baseline().await
            {
                baseline = Some(if refreshed.shows(pid) {
                    Ok(refreshed)
                } else {
                    Err(format!("the process table does not show pid {pid}"))
                });
            }
            self.resume(detonator, pid)
                .await
                .map_err(|e| format!("failed to resume the sample: {e}"))?;
            sample.suspended = false;
            self.timeline.push("resume", format!("pid {pid}"));
        }
        let baseline = baseline.and_then(|baseline| {
            baseline
                .inspect_err(|e| {
                    self.timeline.push(
                        "processes",
                        format!("cannot follow the sample's processes: {e}"),
                    );
                })
                .ok()
        });
        self.track(baseline, pid);
        if matches!(detonator, Detonator::Agent | Detonator::Helper { .. }) {
            self.watch_exit(pid);
        }
        self.launched_at.get_or_insert_with(Instant::now);
        Ok(sample)
    }

    /// On Linux, set the sample's execute bit: a wrapping program gets the
    /// sample as an argument and may execute it.
    async fn make_sample_executable(&mut self) -> Result<(), String> {
        if *self.platform != MachinePlatform::Linux {
            return Ok(());
        }
        let target = if self.target.starts_with('/') {
            self.target.to_string()
        } else {
            format!("./{}", self.target)
        };
        let chmod = ["chmod".to_string(), "+x".to_string(), target];
        let run = Run::Wait(detonator::HELPER_EXEC_TIMEOUT);
        let failure = match self.guest_exec(&chmod, None, &BTreeMap::new(), run).await {
            Ok(out) => exec_failure(&out),
            Err(e) => Some(e),
        };
        failure.map_or(Ok(()), |e| {
            Err(format!("failed to make the sample executable: {e}"))
        })
    }

    async fn launch_exec(&mut self, spec: &LaunchSpec) -> Result<Launched, String> {
        let sample = spec.sample.as_deref().unwrap_or(self.target);
        let command = package::exec_argv(self.platform, sample, &spec.argv);
        let out = self
            .guest_exec(&command, spec.cwd.as_deref(), &spec.env, Run::Background)
            .await
            .map_err(|e| format!("failed to launch sample: {e}"))?;
        Ok(Launched {
            pid: out.pid,
            suspended: false,
        })
    }

    /// Create the process through the guest agent.
    async fn launch_agent(&mut self, spec: &LaunchSpec) -> Result<Launched, String> {
        let agent = Arc::clone(&self.agent);
        let outcome = self
            .agent_answer(agent.create_process(spec))
            .await
            .map_err(|e| format!("the guest agent failed to launch the sample: {e}"))?;
        Ok(Launched {
            pid: Some(outcome.pid),
            suspended: outcome.suspended,
        })
    }

    /// Stage helper plugin `host_file` and the spec under the detonation's guest profile
    /// names, run its `launch` call, then remove both again.
    async fn launch_helper(
        &mut self,
        host_file: &Path,
        spec: &LaunchSpec,
    ) -> Result<Launched, String> {
        let dir = self.stage.stage_dir.clone();
        let stem = match self.platform {
            MachinePlatform::Windows => format!("{}.exe", self.stage.helper_stem),
            MachinePlatform::Linux => self.stage.helper_stem.clone(),
        };
        let helper = package::guest_join(self.platform, &dir, &stem);
        let spec_file = package::guest_join(self.platform, &dir, &self.stage.spec_name);
        let result = self.run_helper(host_file, &helper, &spec_file, spec).await;
        let agent = Arc::clone(&self.agent);
        for (path, prune) in [(&spec_file, false), (&helper, true)] {
            if let Err(e) = self.agent_answer(agent.remove(path, prune)).await {
                self.timeline
                    .error("stage", format!("failed to remove {path}: {e}"));
            }
        }
        result
    }

    /// Push helper `host_file` and the spec, then run its `launch` call,
    /// all through the agent's channel.
    async fn run_helper(
        &mut self,
        host_file: &Path,
        helper: &str,
        spec_file: &str,
        spec: &LaunchSpec,
    ) -> Result<Launched, String> {
        let channel = Arc::clone(&self.helper_channel);
        self.serve_while(channel.push(host_file, helper, FileMode::Executable))
            .await
            .map_err(|e| format!("failed to push the launch helper: {e}"))?;
        let data = serde_json::to_vec(spec)
            .map_err(|e| format!("failed to encode the launch spec: {e}"))?;
        self.serve_while(channel.push_bytes(data, spec_file, FileMode::Regular))
            .await
            .map_err(|e| format!("failed to push the launch spec: {e}"))?;
        let command = [
            helper.to_string(),
            "launch".to_string(),
            "--spec".to_string(),
            spec_file.to_string(),
        ];
        let run = Run::Wait(detonator::HELPER_EXEC_TIMEOUT);
        let out = self
            .serve_while(channel.exec(&command, None, &BTreeMap::new(), run))
            .await
            .map_err(|e| format!("launch helper failed: {e}"))?;
        if let Some(failure) = helper_failure(&out) {
            return Err(format!("launch helper failed: {failure}"));
        }
        let outcome: LaunchOutcome =
            helper_output(&out).map_err(|e| format!("launch helper failed: {e}"))?;
        Ok(Launched {
            pid: Some(outcome.pid),
            suspended: outcome.suspended,
        })
    }

    /// Tell every plugin about the created sample (event `seq`): the guest
    /// plugins by RPC, concurrently, and the host plugins through their
    /// event queues. A plugin that fails or does not answer within
    /// [`SAMPLE_CREATED_TIMEOUT`] is noted, not waited for.
    ///
    /// # Errors
    ///
    /// Every guest plugin with a required attach that failed or did not
    /// answer in time, joined; the sample must then not run.
    async fn announce(&mut self, sample: &SampleProcess, seq: u64) -> Result<(), String> {
        let deadline = Instant::now() + SAMPLE_CREATED_TIMEOUT;
        // A plugin that failed to start does not observe.
        let observers = self.guests.iter().filter(|guest| guest.failed.is_none());
        let answers = futures::future::join_all(observers.map(|guest| async move {
            let answer =
                tokio::time::timeout_at(deadline, guest.control.sample_created(sample)).await;
            (guest.name.as_str(), guest.attach_required, answer)
        }))
        .await;
        self.timeline.push(
            bus::SAMPLE_CREATED,
            format!("pid {} announced to {} plugins", sample.pid, answers.len()),
        );
        let mut failures = Vec::new();
        for (name, required, answer) in answers {
            match answer {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if required {
                        failures.push(format!("{name} did not attach: {e}"));
                    }
                    self.timeline
                        .error(bus::SAMPLE_CREATED, format!("{name}: {e}"));
                }
                Err(_) => {
                    if required {
                        failures.push(format!(
                            "{name} did not attach within {} s",
                            SAMPLE_CREATED_TIMEOUT.as_secs()
                        ));
                    }
                    self.timeline.error(
                        bus::SAMPLE_CREATED,
                        format!(
                            "{name} did not answer within {} s",
                            SAMPLE_CREATED_TIMEOUT.as_secs()
                        ),
                    );
                }
            }
        }
        self.await_acks(seq, deadline).await;
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }

    async fn resume(&mut self, detonator: &Detonator, pid: u32) -> Result<(), String> {
        match detonator {
            // Plain exec never creates suspended.
            Detonator::Exec => Ok(()),
            Detonator::Agent | Detonator::Helper { .. } => {
                let agent = Arc::clone(&self.agent);
                self.agent_answer(agent.resume_process(pid)).await
            }
            Detonator::Guest(index) => {
                let guests = std::mem::take(&mut self.guests);
                let answer = match guests.get(*index) {
                    Some(guest) => {
                        self.creator_answer(&guest.name, guest.control.resume(pid))
                            .await
                    }
                    None => Err("the process creator is no longer running".to_string()),
                };
                self.guests = guests;
                answer
            }
            Detonator::Host(index) => self.host_resume(*index, pid).await,
        }
    }

    /// Time left in the observation window (all of it before it started).
    fn remaining(&self) -> Duration {
        self.deadline
            .map_or(Duration::from_secs(self.timeout_secs), |deadline| {
                deadline.saturating_duration_since(Instant::now())
            })
    }

    /// Have the guest agent wait for `pid` in the background; its answer
    /// arrives as [`Incoming::RootExited`].
    fn watch_exit(&mut self, pid: u32) {
        let window = self.remaining();
        let agent = Arc::clone(&self.agent);
        let events = self.tx.clone();
        if let Some(previous) = self.watcher.take() {
            previous.abort();
        }
        self.running_root = Some(pid);
        self.watcher = Some(tokio::spawn(async move {
            let outcome =
                match tokio::time::timeout(window + WAIT_SLACK, agent.wait_process(pid, window))
                    .await
                {
                    Ok(outcome) => outcome,
                    Err(_) => Err("the guest agent did not answer the wait".to_string()),
                };
            let _ = events.send(Incoming::RootExited { pid, outcome });
        }));
    }

    /// The observation window. Without a runner the package's rules react
    /// to events; with one, its operations are carried out in turn, and the
    /// rules react once it ran the package. Ends when a rule or the runner
    /// stops it, the runner's task ends, every process of the sample is
    /// gone, the window runs out or the job is canceled.
    async fn observe(&mut self, runner: Option<usize>) {
        if self.deadline.is_none() {
            self.deadline = Some(Instant::now() + Duration::from_secs(self.timeout_secs));
        }
        let cancel = self.cancel;
        let reason = 'window: loop {
            while let Some(event) = self.bus.next() {
                if (runner.is_none() || self.rules_active)
                    && let Flow::Stop(reason) = self.react(&event).await
                {
                    break 'window reason;
                }
            }
            if let Some((who, request, reply)) = self.deferred.pop_front() {
                let (response, flow) = self.execute(who, request).await;
                // The plugin gave up on the request: nobody to tell.
                let _ = reply.send(response);
                if let Flow::Stop(reason) = flow {
                    break 'window reason;
                }
                continue;
            }
            // Before what the cancel itself brings about, such as the plugin
            // running the detonation ending.
            if cancel.is_cancelled() {
                break StopReason::Canceled;
            }
            if runner.is_some_and(|d| self.seats.get(d).is_none_or(|seat| seat.done)) {
                break StopReason::RunnerEnded;
            }
            let now = Instant::now();
            let deadline = self.deadline.unwrap_or(now);
            if now >= deadline {
                break StopReason::Timeout;
            }
            if self.sample_gone(runner) {
                // What still waits may name another process of the sample,
                // show one, or have the rules or the runner do something.
                if self.take_waiting() {
                    continue;
                }
                break StopReason::SampleExited;
            }
            self.expire_waits(now);
            let wake = self.next_expiry().map_or(deadline, |at| at.min(deadline));
            tokio::select! {
                () = tokio::time::sleep_until(wake) => {}
                () = cancel.cancelled() => break StopReason::Canceled,
                Some(incoming) = self.rx.recv() => self.handle(incoming),
            }
        };
        self.stop(reason);
    }

    /// Handle up to [`MAX_WAITING_BATCH`] messages already in the inbox;
    /// whether there were any.
    fn take_waiting(&mut self) -> bool {
        let waiting = self.rx.len().min(MAX_WAITING_BATCH);
        for _ in 0..waiting {
            let Ok(incoming) = self.rx.try_recv() else {
                break;
            };
            self.handle(incoming);
        }
        waiting > 0
    }

    /// End the observation, unless it already ended, and return how it
    /// ended. From here on host plugins are only told that it is over.
    /// Requests still held back are answered now: waits get the stop event,
    /// everything else `stopped`.
    fn stop(&mut self, reason: StopReason) -> DetonationEnd {
        if let Some(end) = self.end {
            return end;
        }
        self.phase = Phase::Stopped;
        let event_reason = self.stop_event_reason(reason);
        // The root's exit may be waiting in the inbox.
        self.drain_inbox();
        let now = Instant::now();
        let tracker = match &self.tracking {
            Tracking::Following(tracker) => Some(tracker),
            Tracking::Waiting(_) | Tracking::Over => None,
        };
        let end = DetonationEnd {
            reason,
            observed_secs: self.launched_at.map_or(0, |at| at.elapsed().as_secs()),
            window_secs: self.timeout_secs,
            // Without a tracker, processes the root started may outlive it
            // unseen, so its exit proves nothing.
            sample_running: match tracker {
                Some(tracker) => tracker.sample_running(now),
                None => self.running_root.map(|_| true),
            },
        };
        if let Some(exit) = tracker.and_then(Tracker::last_exit) {
            let detail = match &exit.process {
                Some((name, pid)) => format!("last sample process exited ({name}, pid {pid})"),
                None => "every sample process has exited".to_string(),
            };
            self.timeline.push_at(exit.at, "exit", detail);
        }
        if end.sample_running.is_none()
            && let Some(tracker) = tracker.filter(|tracker| !tracker.is_stale(now))
        {
            let found = tracker.possible();
            let mut listed: Vec<String> = found
                .iter()
                .take(5)
                .map(|(name, pid)| format!("{name} (pid {pid})"))
                .collect();
            if found.len() > listed.len() {
                listed.push(format!("{} more", found.len() - listed.len()));
            }
            self.timeline.push(
                "exit",
                format!(
                    "the sample has exited; still running and possibly started by it: {}",
                    listed.join(", ")
                ),
            );
        }
        self.end = Some(end);
        self.timeline.push(bus::STOP, event_reason.to_string());
        self.emit(bus::STOP, json!({"reason": event_reason}));
        for (who, request, reply) in std::mem::take(&mut self.deferred) {
            self.request(who, request, reply);
        }
        end
    }

    /// The `reason` plugins get in the `stop` event: part of the plugin API,
    /// so unlike [`StopReason`]'s wire names it also tells whether the
    /// plugin running the detonation asked for the stop or just returned.
    fn stop_event_reason(&self, reason: StopReason) -> &'static str {
        match reason {
            StopReason::RunnerEnded => {
                let returned = self
                    .seats
                    .iter()
                    .any(|seat| seat.runs_detonation && seat.done);
                if returned {
                    "run_detonation ended"
                } else {
                    "run_detonation"
                }
            }
            StopReason::LaunchFailed => "launch failed",
            StopReason::RebootFailed => "reboot failed",
            StopReason::Timeout
            | StopReason::SampleExited
            | StopReason::Rule
            | StopReason::Canceled
            | StopReason::Failed => reason.as_str(),
        }
    }

    /// Take in one message: note it and publish the event it stands for,
    /// or answer the request it carries.
    fn handle(&mut self, incoming: Incoming) {
        match incoming {
            Incoming::PluginEvent { source, event } => {
                self.timeline.plugin_event(&source, &event.kind);
                self.publish(&source, &event.kind, event.data);
            }
            Incoming::RootExited { pid, outcome } => match outcome {
                Ok(WaitOutcome {
                    exited: true,
                    exit_code,
                }) => {
                    self.running_root.take_if(|root| *root == pid);
                    self.root_exit = RootExit::Published;
                    self.timeline.push(
                        "exit",
                        match exit_code {
                            Some(code) => {
                                format!("root process exited (pid {pid}, exit code {code})")
                            }
                            None => format!("root process exited (pid {pid})"),
                        },
                    );
                    self.publish(
                        bus::SESSION_SOURCE,
                        bus::PROCESS_EXIT,
                        json!({"pid": pid, "exit_code": exit_code}),
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    self.running_root.take_if(|root| *root == pid);
                    self.timeline
                        .error("exit", format!("lost track of pid {pid}: {e}"));
                }
            },
            Incoming::Processes { at, table } => self.take_table(at, table),
            Incoming::Request {
                participant,
                request,
                reply,
            } => self.request(participant, request, reply),
            Incoming::ParticipantDone(index) => {
                if let Some(seat) = self.seats.get_mut(index) {
                    seat.finish();
                }
            }
        }
    }

    /// Run the actions of every package rule `event` triggers.
    async fn react(&mut self, event: &SessionEvent) -> Flow {
        for actions in self.rules.triggered(event) {
            self.timeline.push(
                "rule",
                format!("matched {} from {}", event.kind, event.source),
            );
            if let Flow::Stop(reason) = self.run_actions(&actions, event).await {
                return Flow::Stop(reason);
            }
            // The actions may have set something off in the guest.
            if let Tracking::Following(tracker) = &mut self.tracking {
                tracker.restart_grace(Instant::now());
            }
        }
        Flow::Continue
    }

    /// Run a rule's actions in order. A failing action is noted and the
    /// rest still run.
    async fn run_actions(&mut self, actions: &[Action], event: &SessionEvent) -> Flow {
        let vars = self
            .plan
            .as_ref()
            .map_or_else(Vars::default, |plan| plan.vars.with_event(&event.data));
        for action in actions {
            match action {
                Action::Exec { argv, timeout_secs } => {
                    let command = match package::render_argv(argv, &vars) {
                        Ok(command) => command,
                        Err(e) => {
                            self.timeline.error("rule", e);
                            continue;
                        }
                    };
                    let run = Run::Wait(Duration::from_secs(*timeout_secs));
                    let failure = match self.guest_exec(&command, None, &BTreeMap::new(), run).await
                    {
                        Ok(out) => {
                            // What the command started belongs to the
                            // package, like the sample itself.
                            if let Some(pid) = out.pid {
                                self.count_as_sample(pid);
                            }
                            exec_failure(&out)
                        }
                        Err(e) => Some(e),
                    };
                    let line = command.join(" ");
                    match failure {
                        None => self.timeline.push("rule", format!("{line} exited 0")),
                        Some(e) => self.timeline.error("rule", format!("{line}: {e}")),
                    }
                }
                Action::SleepSecs(secs) => self.pause(Duration::from_secs(*secs)).await,
                Action::Note(text) => self.timeline.push("note", text.clone()),
                Action::Stop => return Flow::Stop(StopReason::Rule),
                Action::Reboot => match self.reboot().await {
                    Ok(()) => {}
                    Err(RebootError::Refused(why)) => self.timeline.error("rule", why),
                    Err(RebootError::Failed(e)) => {
                        self.fatal = Some(e);
                        return Flow::Stop(StopReason::RebootFailed);
                    }
                },
            }
        }
        Flow::Continue
    }

    /// Ask every guest plugin to stop, wait for their tasks (answering the
    /// host plugins meanwhile) and give the instances back.
    async fn stop_guests(&mut self) -> Vec<(String, GuestResult)> {
        let mut running = std::mem::take(&mut self.guests);
        for guest in &running {
            if let Err(e) = guest.control.stop().await {
                warn!(
                    task_id = self.task_id,
                    plugin = %guest.name,
                    error = %e,
                    "failed to stop guest plugin"
                );
            }
        }
        let joined = self
            .serve_while(futures::future::join_all(
                running.iter_mut().map(|guest| &mut guest.task),
            ))
            .await;
        let mut results = Vec::with_capacity(running.len());
        for (guest, result) in running.into_iter().zip(joined) {
            let result = match result {
                Ok(result) => result,
                Err(e) => Err(JobRunError::failed(
                    ErrorCode::Internal,
                    format!("guest plugin task ended abnormally: {e}"),
                )),
            };
            guest.control.release().await;
            results.push((guest.name, result));
        }
        results
    }

    /// Stop the plugins, collect the guests' results and close the books.
    async fn finish(mut self, outcome: Result<Option<String>, JobRunError>) -> SessionResult {
        if let Some(watcher) = self.watcher.take() {
            watcher.abort();
            // Wait for the task to let go of the channel.
            let _ = watcher.await;
        }
        if let Some(poller) = self.poller.take() {
            poller.abort();
            let _ = poller.await;
        }
        // Whatever went wrong with a launch while the job was being
        // canceled is the cancel's doing.
        let canceled = self.cancel.is_cancelled();
        let (launch_error, fatal) = match outcome {
            Ok(launch_error) => (launch_error.filter(|_| !canceled), self.fatal.take()),
            Err(fatal) => (None, Some(fatal)),
        };
        if let Some(e) = &launch_error {
            self.timeline.error("launch", e.clone());
        }
        if let Some(e) = &fatal {
            self.timeline.error("session", e.to_string());
        }
        // No window was observed: tell the host plugins it is over anyway.
        let end = self.stop(if canceled {
            StopReason::Canceled
        } else if fatal.is_some() {
            StopReason::Failed
        } else {
            // Without a cancel or a failure, only a launch that did not
            // happen keeps the window from opening.
            StopReason::LaunchFailed
        });

        // A plugin that ran once per boot gets one result.
        let last = self.stop_guests().await;
        let mut earlier: BTreeMap<String, Vec<GuestResult>> = BTreeMap::new();
        for (name, result) in std::mem::take(&mut self.segments).into_iter().flatten() {
            earlier.entry(name).or_default().push(result);
        }
        let mut gaps = Vec::new();
        let guests = last
            .into_iter()
            .map(|(name, result)| {
                let mut runs = earlier.remove(&name).unwrap_or_default();
                runs.push(result);
                let (result, gap) = reboot::merge_segments(runs);
                gaps.extend(gap.map(|gap| JobGap {
                    plugin: name.clone(),
                    gap,
                }));
                (name, result)
            })
            .collect();

        // Give the host plugins time to see the stop and return.
        self.pump_until(Instant::now() + host::PARTICIPANT_GRACE, |s| {
            s.seats.iter().all(|seat| seat.done)
        })
        .await;
        self.drain_inbox();
        SessionResult {
            timeline: std::mem::take(&mut self.timeline),
            summary: std::mem::take(&mut self.summary),
            launch_error,
            guests,
            gaps,
            end,
            fatal,
        }
    }
}

impl Drop for Session<'_> {
    /// A session dropped mid-flight (its job future was dropped) leaves no
    /// tasks behind.
    fn drop(&mut self) {
        for task in [&self.watcher, &self.poller].into_iter().flatten() {
            task.abort();
        }
        for guest in &self.guests {
            guest.task.abort();
        }
    }
}

#[cfg(test)]
mod tests;
