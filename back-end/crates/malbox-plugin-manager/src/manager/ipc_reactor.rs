//! Daemon-side IPC reactor.
//!
//! A dedicated OS thread owns every daemon-side iceoryx2 port (single-threaded
//! `ipc::Service` variant, `!Send`) and bridges them to the async world
//! through a command mpsc plus a threadsafe wakeup notifier. Nothing `!Send`
//! ever crosses a thread boundary.
//!
//! The reactor blocks in `WaitSet::wait_and_process` with three attachments:
//! a command wakeup listener, the shared plugin -> daemon notify listener, and
//! a 100 ms interval for deadline sweeps and crashed-plugin disconnect
//! detection. On any wakeup it drains commands, pumps all active tasks, and
//! checks deadlines.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, info, warn};

use malbox_plugin_core::api::{ApiVersion, PLUGIN_API, PLUGIN_API_MIN_SUPPORTED, check_compatible};
use malbox_plugin_core::artifact::ArtifactMeta;
use malbox_plugin_core::failure::FailureCode;
use malbox_plugin_transport::error::TransportError;
use malbox_plugin_transport::ipc::headers::{
    EventKind, FLAG_HAS_MORE_CHUNKS, FLAG_IS_FINAL, FLAG_LOG, ResponseKind, ResultFormat,
    TaskRequestHeader, TaskResponseHeader,
};
use malbox_plugin_transport::ipc::notify::NotifyKind;
use malbox_plugin_transport::ipc::{
    ActiveSessionRequest, CallbackProgression, DaemonEventPublisher, DaemonNotifyListener,
    IpcService, Node, NodeBuilder, PluginEventSubscriber, PluginNotifier, ReactorWaker,
    ReactorWakeupListener, SessionServer, SignalHandlingMode, TaskClient, TaskPendingResponse,
    TaskRequestPayload, TaskResponse, WaitSetBuilder, cleanup_stale_resources,
    decode_artifact_meta, encode_task_request,
};
use malbox_plugin_transport::messages::events::Event;
use malbox_plugin_transport::session::SessionResponse;
use malbox_plugin_transport::traits::TransportEmitter;

use crate::discovery::types::PluginId;
use crate::manager::error::{ManagerError, Result};
use crate::manager::handle::{
    OutputFormat, PluginOutput, ProgressSink, SessionHandler, forward_progress,
};

/// Tick driving deadline sweeps and disconnect detection. Data-path latency
/// does not depend on this: every send is followed by a notify wake.
const TICK: Duration = Duration::from_millis(100);

/// Where the session requests of a task's instance go while the task runs.
struct SessionDispatch {
    handler: Arc<dyn SessionHandler>,
    /// Runtime the handler's futures run on (the one that dispatched the task).
    runtime: tokio::runtime::Handle,
    /// Carries each answer back to the reactor thread.
    reactor: IpcReactorHandle,
}

/// A task dispatch queued for the reactor thread.
pub(crate) struct ExecuteRequest {
    plugin_id: PluginId,
    /// Channel key of the instance that serves the task.
    key: String,
    task_id: i32,
    sample_path: String,
    config: HashMap<String, String>,
    timeout: Duration,
    progress: Option<ProgressSink>,
    session: Option<SessionDispatch>,
    reply: oneshot::Sender<Result<Vec<PluginOutput>>>,
}

/// Commands accepted by the reactor thread.
///
/// Channels are keyed per plugin instance (the key the instance's process
/// gets as [`env::PLUGIN_ID`](malbox_plugin_transport::env::PLUGIN_ID)), so
/// instances of one plugin never share iceoryx2 services.
pub(crate) enum IpcCommand {
    ExecuteTask(ExecuteRequest),
    EmitEvent(Event),
    /// Open an instance's channels before its process is spawned, so the
    /// daemon is subscribed when the plugin announces its API in
    /// `PluginStarted`.
    OpenChannels {
        key: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Clean up iceoryx2 resources left by dead plugin processes. Awaited by
    /// the caller so the cleanup is ordered before an ephemeral respawn.
    CleanupDeadNodes {
        reply: oneshot::Sender<()>,
    },
    /// Drop an instance's channels (instance stopped or the manager is
    /// shutting down). Fails any in-flight task on that instance.
    RemoveChannels(String),
    /// A session handler's answer to the pending session request `id` of the
    /// instance keyed `key`.
    SessionReply {
        key: String,
        id: u64,
        payload: Vec<u8>,
    },
    Shutdown,
}

/// Cloneable, `Send + Sync` handle used by the async world.
#[derive(Clone, Debug)]
pub struct IpcReactorHandle {
    tx: mpsc::UnboundedSender<IpcCommand>,
    waker: Arc<ReactorWaker>,
}

impl IpcReactorHandle {
    /// Queue a command and wake the reactor thread.
    fn send(&self, cmd: IpcCommand) -> std::result::Result<(), ()> {
        if self.tx.send(cmd).is_err() {
            return Err(());
        }
        // A failed wake is non-fatal: the reactor's interval tick also
        // drains the command queue.
        if let Err(e) = self.waker.wake() {
            warn!(error = %e, "reactor wake failed, command picked up on next tick");
        }
        Ok(())
    }

    /// Dispatch a task to the host plugin instance whose channels are keyed
    /// `key` and await its streamed outputs. `progress` receives the
    /// plugin's progress updates on the reactor thread; `session` answers its
    /// session requests on the calling runtime.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::ExecutionFailed`] if the reactor is gone or the
    /// plugin's channels cannot be used, [`ManagerError::Timeout`] if the
    /// deadline passes, [`ManagerError::Crashed`] if the plugin disconnects,
    /// [`ManagerError::IncompatibleApi`] if the plugin's `PluginStarted`
    /// handshake announces an unsupported plugin API, or
    /// [`ManagerError::Reported`] if the plugin reports a task error.
    #[expect(
        clippy::too_many_arguments,
        reason = "the full task dispatch context, forwarded to the reactor thread"
    )]
    pub(crate) async fn execute_task(
        &self,
        plugin_id: &PluginId,
        key: &str,
        task_id: i32,
        sample_path: String,
        config: HashMap<String, String>,
        timeout: Duration,
        progress: Option<ProgressSink>,
        session: Option<Arc<dyn SessionHandler>>,
    ) -> Result<Vec<PluginOutput>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send(IpcCommand::ExecuteTask(ExecuteRequest {
            plugin_id: plugin_id.clone(),
            key: key.to_owned(),
            task_id,
            sample_path,
            config,
            timeout,
            progress,
            session: session.map(|handler| SessionDispatch {
                handler,
                runtime: tokio::runtime::Handle::current(),
                reactor: self.clone(),
            }),
            reply: reply_tx,
        }))
        .map_err(|()| reactor_gone(plugin_id))?;

        reply_rx.await.map_err(|_| reactor_gone(plugin_id))?
    }

    /// Clean up stale iceoryx2 resources from dead plugin processes.
    /// Completes once the reactor has performed the cleanup.
    pub async fn cleanup_dead_nodes(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .send(IpcCommand::CleanupDeadNodes { reply: reply_tx })
            .is_ok()
        {
            let _ = reply_rx.await;
        }
    }

    /// Open the channels keyed `key` for an instance of `plugin_id`; call
    /// before spawning its process so its `PluginStarted` handshake cannot be
    /// missed.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::ExecutionFailed`] if the reactor is gone, or
    /// [`ManagerError::Transport`] if the channels cannot be opened.
    pub(crate) async fn open_channels(&self, plugin_id: &PluginId, key: &str) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send(IpcCommand::OpenChannels {
            key: key.to_owned(),
            reply: reply_tx,
        })
        .map_err(|()| reactor_gone(plugin_id))?;
        reply_rx.await.map_err(|_| reactor_gone(plugin_id))?
    }

    /// Drop the channels keyed `key` of an instance that went away.
    pub(crate) fn remove_channels(&self, key: String) {
        let _ = self.send(IpcCommand::RemoveChannels(key));
    }

    /// Ask the reactor thread to exit. Join the handle returned by
    /// [`IpcReactor::spawn`] afterwards.
    pub fn shutdown(&self) {
        let _ = self.send(IpcCommand::Shutdown);
    }
}

impl TransportEmitter for IpcReactorHandle {
    fn emit(&self, event: Event) -> malbox_plugin_transport::error::Result<()> {
        self.send(IpcCommand::EmitEvent(event))
            .map_err(|()| TransportError::NotConnected("IPC reactor unavailable".into()))
    }
}

fn reactor_gone(plugin_id: &PluginId) -> ManagerError {
    ManagerError::ExecutionFailed(plugin_id.clone(), "IPC reactor unavailable".into())
}

/// Validate the plugin API announced in a `PluginStarted` handshake.
fn check_announced_api(plugin_id: &PluginId, announced: ApiVersion) -> Result<()> {
    check_compatible(announced).map_err(|err| {
        error!(
            plugin = %plugin_id,
            %announced,
            supported = %format_args!("{PLUGIN_API_MIN_SUPPORTED}..={PLUGIN_API}"),
            "plugin announced an incompatible plugin API, rejecting it"
        );
        ManagerError::IncompatibleApi(plugin_id.clone(), err)
    })
}

/// Drain a plugin's event channel, validating every `PluginStarted`
/// handshake on the way. Returns whether a compatible `PluginStarted` was
/// seen; stops at the first incompatible one.
fn drain_plugin_events(plugin_id: &PluginId, events: &PluginEventSubscriber) -> Result<bool> {
    let mut started = false;
    // Recv errors are non-fatal here; a dead subscriber surfaces as a task timeout.
    while let Ok(Some(event)) = events.try_recv() {
        if EventKind::try_from(event.header.event_type) == Ok(EventKind::PluginStarted) {
            check_announced_api(plugin_id, event.header.api())?;
            started = true;
        }
    }
    Ok(started)
}

/// Map a wire `ResultFormat` discriminant to an output format; unknown values are bytes.
fn output_format(format: u8) -> OutputFormat {
    match ResultFormat::try_from(format) {
        Ok(ResultFormat::Json) => OutputFormat::Json,
        _ => OutputFormat::Bytes,
    }
}

/// Spawns and owns the reactor thread.
#[derive(Debug)]
pub struct IpcReactor;

impl IpcReactor {
    /// Spawn the reactor thread. Returns once the thread has created its
    /// node, services, and `WaitSet` (or propagates the startup error).
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError::Io`] if the thread cannot be spawned,
    /// [`ManagerError::Reactor`] if the reactor fails to initialize its IPC
    /// ports, or [`ManagerError::Transport`] if the wakeup notifier cannot be opened.
    pub fn spawn() -> Result<(IpcReactorHandle, std::thread::JoinHandle<()>)> {
        let (tx, rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) =
            std::sync::mpsc::sync_channel::<std::result::Result<(), String>>(1);

        let join = std::thread::Builder::new()
            .name("malbox-ipc-reactor".into())
            .spawn(move || reactor_thread(rx, &ready_tx))
            .map_err(ManagerError::Io)?;

        ready_rx
            .recv()
            .map_err(|_| ManagerError::Reactor("reactor thread died during startup".into()))?
            .map_err(ManagerError::Reactor)?;

        // Opens the wakeup service the reactor just created.
        let waker = Arc::new(ReactorWaker::new().map_err(ManagerError::Transport)?);

        Ok((IpcReactorHandle { tx, waker }, join))
    }
}

/// Thread body: build all `!Send` state, signal readiness, run the loop.
fn reactor_thread(
    command_rx: mpsc::UnboundedReceiver<IpcCommand>,
    ready_tx: &std::sync::mpsc::SyncSender<std::result::Result<(), String>>,
) {
    macro_rules! try_init {
        ($expr:expr, $what:literal) => {
            match $expr {
                Ok(v) => v,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!(concat!($what, ": {}"), e)));
                    return;
                }
            }
        };
    }

    // Reclaim iceoryx2 services/nodes orphaned by a previous run that did not
    // shut down cleanly. Stale resources make a plugin's open_or_create fail
    // with ServiceInCorruptedState; this runs before any node or service of
    // ours exists, so only provably-dead nodes are touched.
    match cleanup_stale_resources() {
        Ok(report) if !report.is_empty() => info!(
            reclaimed = report.reclaimed,
            failed = report.failed,
            "reclaimed stale iceoryx2 resources from a previous run"
        ),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "stale iceoryx2 resource cleanup failed; continuing"),
    }

    let node = try_init!(
        NodeBuilder::new()
            .signal_handling_mode(SignalHandlingMode::Disabled)
            .create::<IpcService>(),
        "failed to create IPC node"
    );

    let emitter = try_init!(
        DaemonEventPublisher::new(&node),
        "failed to create event publisher"
    );
    let wakeup_listener = try_init!(
        ReactorWakeupListener::new(&node),
        "failed to create wakeup listener"
    );
    let notify_listener = try_init!(
        DaemonNotifyListener::new(&node),
        "failed to create daemon notify listener"
    );
    let waitset = try_init!(
        WaitSetBuilder::new().create::<IpcService>(),
        "failed to create WaitSet"
    );
    let wakeup_guard = try_init!(
        waitset.attach_notification(wakeup_listener.listener()),
        "failed to attach wakeup listener"
    );
    let notify_guard = try_init!(
        waitset.attach_notification(notify_listener.listener()),
        "failed to attach notify listener"
    );
    let _tick_guard = try_init!(waitset.attach_interval(TICK), "failed to attach interval");

    let _ = ready_tx.send(Ok(()));

    let mut reactor = Reactor::new(node, emitter, command_rx);

    info!("IPC reactor running");

    let result = waitset.wait_and_process(|id| {
        if id.has_event_from(&wakeup_guard) {
            let _ = wakeup_listener.drain();
        } else if id.has_event_from(&notify_guard) {
            let _ = notify_listener.drain();
        }

        // Uniform handling regardless of wake source: drain commands, pump
        // every active task, sweep deadlines.
        reactor.drain_commands();
        reactor.pump_tasks();
        reactor.pump_sessions();

        if reactor.shutdown {
            CallbackProgression::Stop
        } else {
            CallbackProgression::Continue
        }
    });

    if let Err(e) = result {
        error!(error = ?e, "reactor WaitSet error");
    }

    reactor.fail_all_inflight();
    info!("IPC reactor exited");
}

/// Daemon-side ports for one plugin. All single-threaded; reactor-confined.
struct PluginChannels {
    task_client: TaskClient,
    plugin_notifier: PluginNotifier,
    event_sub: PluginEventSubscriber,
    session_server: SessionServer,
}

impl PluginChannels {
    fn new(node: &Node<IpcService>, plugin_id: &str) -> Result<Self> {
        Ok(Self {
            task_client: TaskClient::new(node, plugin_id).map_err(ManagerError::Transport)?,
            plugin_notifier: PluginNotifier::new(node, plugin_id)
                .map_err(ManagerError::Transport)?,
            event_sub: PluginEventSubscriber::new(node, plugin_id)
                .map_err(ManagerError::Transport)?,
            session_server: SessionServer::new(node, plugin_id).map_err(ManagerError::Transport)?,
        })
    }
}

/// Accumulator for streamed responses, ported from the old `collect_responses`.
struct ChunkAccum {
    outputs: Vec<PluginOutput>,
    chunked_name: Option<String>,
    chunked_data: Vec<u8>,
    chunked_format: OutputFormat,
    /// Artifact metadata attached to the in-progress chunked transfer.
    chunked_meta: Option<ArtifactMeta>,
    /// Whether the in-progress chunked transfer is a job log.
    chunked_log: bool,
    /// Metadata frame received ahead of the next completed output.
    pending_meta: Option<ArtifactMeta>,
}

impl ChunkAccum {
    fn new() -> Self {
        Self {
            outputs: Vec::new(),
            chunked_name: None,
            chunked_data: Vec::new(),
            chunked_format: OutputFormat::Bytes,
            chunked_meta: None,
            chunked_log: false,
            pending_meta: None,
        }
    }

    /// Finish any in-progress chunked transfer and move it into `outputs`.
    fn flush_chunked(&mut self) {
        if let Some(name) = self.chunked_name.take() {
            self.outputs.push(PluginOutput {
                result_name: name,
                data: std::mem::take(&mut self.chunked_data),
                format: self.chunked_format,
                artifact: self.chunked_meta.take(),
                log: std::mem::take(&mut self.chunked_log),
            });
        }
    }
}

enum TaskState {
    /// Request not yet delivered: the (ephemeral) plugin's task server was
    /// not connected at send time. Resent when `PluginStarted` arrives.
    WaitingReady {
        header: TaskRequestHeader,
        payload: Vec<u8>,
    },
    /// Request delivered; pumping streamed responses.
    Collecting {
        pending: TaskPendingResponse,
        accum: ChunkAccum,
        server_connected: bool,
    },
}

struct ActiveTask {
    plugin_id: PluginId,
    /// Channel key of the instance serving the task.
    key: String,
    task_id: i32,
    deadline: Instant,
    reply: oneshot::Sender<Result<Vec<PluginOutput>>>,
    progress: Option<ProgressSink>,
    session: Option<SessionDispatch>,
    state: TaskState,
}

enum TaskOutcome {
    Pending,
    Finished(Result<Vec<PluginOutput>>),
}

/// Answer `request`, logging a failure: the plugin's call then times out.
fn respond_session(key: &str, request: ActiveSessionRequest, payload: &[u8]) {
    if let Err(e) = request.respond(payload) {
        warn!(key = %key, error = %e, "failed to send session response");
    }
}

/// Response to a session request that arrives while its instance runs no
/// detonation task.
fn no_detonation_response() -> Vec<u8> {
    serde_json::to_vec(&SessionResponse::Err {
        code: "stopped".into(),
        message: "no detonation is running".into(),
    })
    .expect("a session response always serializes")
}

/// Reactor state. Lives entirely on the reactor thread.
struct Reactor {
    node: Node<IpcService>,
    emitter: DaemonEventPublisher,
    command_rx: mpsc::UnboundedReceiver<IpcCommand>,
    /// Unanswered session requests by instance key, then by request id. A
    /// plugin may have several requests in flight (a parked wait next to a
    /// launch, say).
    pending_sessions: HashMap<String, HashMap<u64, ActiveSessionRequest>>,
    next_session: u64,
    /// Open channels by instance key.
    channels: HashMap<String, PluginChannels>,
    active: Vec<ActiveTask>,
    shutdown: bool,
}

impl Reactor {
    fn new(
        node: Node<IpcService>,
        emitter: DaemonEventPublisher,
        command_rx: mpsc::UnboundedReceiver<IpcCommand>,
    ) -> Self {
        Self {
            node,
            emitter,
            command_rx,
            pending_sessions: HashMap::new(),
            next_session: 0,
            channels: HashMap::new(),
            active: Vec::new(),
            shutdown: false,
        }
    }

    fn drain_commands(&mut self) {
        loop {
            match self.command_rx.try_recv() {
                Ok(cmd) => self.handle_command(cmd),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    // Every handle is gone: nothing can reach us anymore.
                    self.shutdown = true;
                    break;
                }
            }
        }
    }

    fn handle_command(&mut self, cmd: IpcCommand) {
        match cmd {
            IpcCommand::ExecuteTask(req) => self.handle_execute(req),
            IpcCommand::EmitEvent(event) => {
                if let Err(e) = self.emitter.emit(event) {
                    error!(error = %e, "failed to emit daemon event");
                }
            }
            IpcCommand::OpenChannels { key, reply } => {
                let _ = reply.send(self.ensure_channels(&key).map(|_| ()));
            }
            IpcCommand::CleanupDeadNodes { reply } => {
                Node::<IpcService>::try_cleanup_dead_nodes(self.node.config());
                let _ = reply.send(());
            }
            IpcCommand::RemoveChannels(key) => {
                // Fail any in-flight task on this instance before dropping ports.
                let mut i = 0;
                while i < self.active.len() {
                    if self.active[i].key == key {
                        let task = self.active.swap_remove(i);
                        let _ = task.reply.send(Err(ManagerError::ExecutionFailed(
                            task.plugin_id,
                            "plugin stopped while task in flight".into(),
                        )));
                    } else {
                        i += 1;
                    }
                }
                self.pending_sessions.remove(&key);
                self.channels.remove(&key);
            }
            IpcCommand::SessionReply { key, id, payload } => {
                if let Entry::Occupied(mut pending) = self.pending_sessions.entry(key)
                    && let Some(request) = pending.get_mut().remove(&id)
                {
                    respond_session(pending.key(), request, &payload);
                    if pending.get().is_empty() {
                        pending.remove();
                    }
                }
            }
            IpcCommand::Shutdown => self.shutdown = true,
        }
    }

    /// Channels keyed `key`, opened on first use.
    fn ensure_channels(&mut self, key: &str) -> Result<&PluginChannels> {
        if !self.channels.contains_key(key) {
            let channels = PluginChannels::new(&self.node, key)?;
            self.channels.insert(key.to_owned(), channels);
        }
        Ok(&self.channels[key])
    }

    fn handle_execute(&mut self, req: ExecuteRequest) {
        let ExecuteRequest {
            plugin_id,
            key,
            task_id,
            sample_path,
            config,
            timeout,
            progress,
            session,
            reply,
        } = req;
        let channels = match self.ensure_channels(&key) {
            Ok(channels) => channels,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };

        // Consume events that arrived since the last task so WaitingReady
        // only reacts to fresh announcements, but still honor a
        // `PluginStarted` handshake among them: the instance may have
        // started (and announced an incompatible API) before this dispatch.
        if let Err(e) = drain_plugin_events(&plugin_id, &channels.event_sub) {
            let _ = reply.send(Err(e));
            return;
        }

        let payload = match encode_task_request(&TaskRequestPayload {
            sample_path,
            config,
        }) {
            Ok(p) => p,
            Err(e) => {
                let _ = reply.send(Err(ManagerError::ExecutionFailed(
                    plugin_id,
                    format!("failed to serialize task request: {e}"),
                )));
                return;
            }
        };

        let header = TaskRequestHeader {
            task_id,
            request_type: 0,
            reserved: [0; 3],
        };
        let deadline = Instant::now() + timeout;

        // In iceoryx2 request-response, a request sent while no server is
        // connected is delivered to zero servers and silently lost. Detect
        // that (ephemeral plugin still booting) and park until PluginStarted.
        let state = match channels.task_client.send(&header, &payload) {
            Ok(pending) if pending.is_connected() => {
                let _ = channels.plugin_notifier.wake(NotifyKind::TaskAvailable);
                TaskState::Collecting {
                    pending,
                    accum: ChunkAccum::new(),
                    // Only flipped once a real response arrives; a connected
                    // send alone must not arm the crashed-mid-stream flush.
                    server_connected: false,
                }
            }
            Ok(_) => {
                debug!(
                    plugin = %plugin_id,
                    task_id,
                    "task server not connected, waiting for plugin to start"
                );
                TaskState::WaitingReady { header, payload }
            }
            Err(e) => {
                let _ = reply.send(Err(ManagerError::ExecutionFailed(
                    plugin_id,
                    format!("failed to send task request: {e}"),
                )));
                return;
            }
        };

        self.active.push(ActiveTask {
            plugin_id,
            key,
            task_id,
            deadline,
            reply,
            progress,
            session,
            state,
        });
    }

    fn pump_tasks(&mut self) {
        let mut i = 0;
        while i < self.active.len() {
            match self.pump_one(i) {
                TaskOutcome::Pending => i += 1,
                TaskOutcome::Finished(result) => {
                    let task = self.active.swap_remove(i);
                    if task.session.is_some() {
                        // The detonation is over: an unanswered request
                        // disconnects instead of reaching a later task.
                        self.pending_sessions.remove(&task.key);
                    }
                    let _ = task.reply.send(result);
                }
            }
        }
    }

    /// Receive the session requests of every instance and hand each to the
    /// handler of the task running on that instance. Requests whose caller
    /// has already given up are dropped unhandled.
    fn pump_sessions(&mut self) {
        for (key, channels) in &self.channels {
            loop {
                let request = match channels.session_server.receive() {
                    Ok(Some(request)) if request.is_connected() => request,
                    Ok(Some(_abandoned)) => {
                        debug!(key = %key, "dropping session request abandoned by its caller");
                        continue;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        warn!(key = %key, error = %e, "session request receive failed");
                        break;
                    }
                };
                Self::dispatch_session(
                    &self.active,
                    &mut self.pending_sessions,
                    &mut self.next_session,
                    key,
                    request,
                );
            }
        }
    }

    /// Hand one session request of instance `key` to the handler of the
    /// task running on it, or refuse it when none runs.
    fn dispatch_session(
        active: &[ActiveTask],
        pending_sessions: &mut HashMap<String, HashMap<u64, ActiveSessionRequest>>,
        next_session: &mut u64,
        key: &str,
        request: ActiveSessionRequest,
    ) {
        let dispatch = active
            .iter()
            .filter(|task| task.key == *key)
            .find_map(|task| Some((&task.plugin_id, task.session.as_ref()?)));
        let Some((plugin_id, session)) = dispatch else {
            respond_session(key, request, &no_detonation_response());
            return;
        };

        let id = *next_session;
        *next_session = next_session.wrapping_add(1);
        let answer = session
            .handler
            .handle(plugin_id.clone(), request.payload().to_vec());
        let reactor = session.reactor.clone();
        let reply_key = key.to_owned();
        session.runtime.spawn(async move {
            let payload = answer.await;
            let _ = reactor.send(IpcCommand::SessionReply {
                key: reply_key,
                id,
                payload,
            });
        });
        pending_sessions
            .entry(key.to_owned())
            .or_default()
            .insert(id, request);
    }

    fn pump_one(&mut self, idx: usize) -> TaskOutcome {
        let task = &mut self.active[idx];

        if Instant::now() > task.deadline {
            match task.state {
                TaskState::WaitingReady { .. } => warn!(
                    plugin = %task.plugin_id,
                    task_id = task.task_id,
                    "plugin task server did not become ready within timeout"
                ),
                TaskState::Collecting { .. } => warn!(
                    plugin = %task.plugin_id,
                    task_id = task.task_id,
                    "task timed out"
                ),
            }
            return TaskOutcome::Finished(Err(ManagerError::Timeout(task.plugin_id.clone())));
        }

        let Some(channels) = self.channels.get(&task.key) else {
            return TaskOutcome::Finished(Err(ManagerError::ExecutionFailed(
                task.plugin_id.clone(),
                "plugin channels removed while task in flight".into(),
            )));
        };

        // Checked in every state: a plugin whose task server connected before
        // it finished starting gets its request ahead of its handshake.
        let started = match drain_plugin_events(&task.plugin_id, &channels.event_sub) {
            Ok(started) => started,
            Err(e) => return TaskOutcome::Finished(Err(e)),
        };

        match &mut task.state {
            TaskState::WaitingReady { header, payload } => {
                if !started {
                    return TaskOutcome::Pending;
                }

                debug!(
                    plugin = %task.plugin_id,
                    task_id = task.task_id,
                    "plugin ready, sending task request"
                );
                match channels.task_client.send(header, payload) {
                    Ok(pending) if pending.is_connected() => {
                        let _ = channels.plugin_notifier.wake(NotifyKind::TaskAvailable);
                        task.state = TaskState::Collecting {
                            pending,
                            accum: ChunkAccum::new(),
                            // Only flipped once a real response arrives; see
                            // handle_execute.
                            server_connected: false,
                        };
                        // Responses cannot exist yet; the plugin's sends will
                        // notify us.
                        TaskOutcome::Pending
                    }
                    // Stale or premature PluginStarted: server still absent.
                    // The undelivered pending is dropped; stay parked.
                    Ok(_) => TaskOutcome::Pending,
                    Err(e) => TaskOutcome::Finished(Err(ManagerError::ExecutionFailed(
                        task.plugin_id.clone(),
                        format!("failed to send task request after readiness wait: {e}"),
                    ))),
                }
            }
            TaskState::Collecting {
                pending,
                accum,
                server_connected,
            } => match Self::pump_collecting(
                &task.plugin_id,
                task.task_id,
                pending,
                accum,
                server_connected,
                task.progress.as_ref(),
            ) {
                // A just-spawned plugin can announce itself, run the task and
                // send its final frame after the drain above; recheck so an
                // incompatible plugin's outputs never pass.
                TaskOutcome::Finished(Ok(outputs)) => {
                    match drain_plugin_events(&task.plugin_id, &channels.event_sub) {
                        Ok(_) => TaskOutcome::Finished(Ok(outputs)),
                        Err(e) => TaskOutcome::Finished(Err(e)),
                    }
                }
                other => other,
            },
        }
    }

    /// Drain all currently available responses for one task. Ported from the
    /// old `collect_responses` loop body (minus the sleep-polling).
    fn pump_collecting(
        plugin_id: &PluginId,
        task_id: i32,
        pending: &TaskPendingResponse,
        accum: &mut ChunkAccum,
        server_connected: &mut bool,
        progress: Option<&ProgressSink>,
    ) -> TaskOutcome {
        loop {
            match pending.try_recv() {
                Ok(Some(response)) => {
                    *server_connected = true;
                    if let Some(outcome) =
                        Self::handle_response(plugin_id, task_id, response, accum, progress)
                    {
                        return outcome;
                    }
                }
                Ok(None) => {
                    if pending.is_connected() {
                        *server_connected = true;
                        return TaskOutcome::Pending;
                    }
                    if *server_connected {
                        // Server went away without a final marker.
                        warn!(plugin = %plugin_id, task_id, "plugin disconnected mid-task");
                        return TaskOutcome::Finished(Err(ManagerError::Crashed(
                            plugin_id.clone(),
                        )));
                    }
                    return TaskOutcome::Pending;
                }
                Err(e) => {
                    return TaskOutcome::Finished(Err(ManagerError::ExecutionFailed(
                        plugin_id.clone(),
                        format!("response receive error: {e}"),
                    )));
                }
            }
        }
    }

    /// Apply one response frame to `accum`. Returns the task outcome when the
    /// frame ends the task (error or final marker), `None` to keep pumping.
    fn handle_response(
        plugin_id: &PluginId,
        task_id: i32,
        response: TaskResponse,
        accum: &mut ChunkAccum,
        progress: Option<&ProgressSink>,
    ) -> Option<TaskOutcome> {
        let TaskResponse { header: h, payload } = response;
        let kind = ResponseKind::try_from(h.kind).unwrap_or(ResponseKind::Result);

        // The SDK marks error frames final, so check the kind
        // before treating a final frame as success.
        match kind {
            ResponseKind::Error => {
                let (code, message) = split_name(&h, payload);
                return Some(TaskOutcome::Finished(Err(ManagerError::Reported(
                    plugin_id.clone(),
                    FailureCode::from_wire(&code),
                    String::from_utf8_lossy(&message).into_owned(),
                ))));
            }
            _ if h.flags & FLAG_IS_FINAL != 0 => {
                accum.flush_chunked();
                return Some(TaskOutcome::Finished(Ok(std::mem::take(
                    &mut accum.outputs,
                ))));
            }
            ResponseKind::Result => {
                Self::handle_result_frame(plugin_id, task_id, &h, payload, accum);
            }
            ResponseKind::FileRef => Self::handle_file_ref(plugin_id, task_id, &h, &payload, accum),
            ResponseKind::ArtifactMeta => match decode_artifact_meta(&payload) {
                Ok(meta) => accum.pending_meta = Some(meta),
                Err(e) => warn!(
                    plugin = %plugin_id,
                    task_id,
                    error = %e,
                    "ignoring undecodable artifact metadata frame"
                ),
            },
            ResponseKind::Progress => forward_progress(progress, plugin_id, task_id, &payload),
            ResponseKind::Ready => {
                debug!(plugin = %plugin_id, task_id, "plugin ready");
            }
        }
        None
    }

    /// Handle a (possibly chunked) inline result frame.
    fn handle_result_frame(
        plugin_id: &PluginId,
        task_id: i32,
        h: &TaskResponseHeader,
        payload: Vec<u8>,
        accum: &mut ChunkAccum,
    ) {
        let format = output_format(h.format);
        let has_more = h.flags & FLAG_HAS_MORE_CHUNKS != 0;
        let log = h.flags & FLAG_LOG != 0;

        let (result_name, data) = split_name(h, payload);

        if has_more {
            if h.chunk_index == 0 {
                accum.flush_chunked();
                accum.chunked_name = Some(result_name);
                accum.chunked_data = data;
                accum.chunked_format = format;
                accum.chunked_meta = accum.pending_meta.take();
                accum.chunked_log = log;
                // The total is only a preallocation hint; skip it if it does not fit.
                if let Ok(total) = usize::try_from(h.total_size)
                    && total > 0
                {
                    accum.chunked_data.reserve(total);
                }
            } else {
                accum.chunked_data.extend_from_slice(&data);
            }
        } else if accum.chunked_name.is_some() {
            // Final chunk of an in-progress transfer.
            accum.chunked_data.extend_from_slice(&data);
            accum.flush_chunked();
        } else {
            debug!(
                plugin = %plugin_id,
                task_id,
                %result_name,
                data_len = data.len(),
                "received result"
            );
            accum.outputs.push(PluginOutput {
                result_name,
                data,
                format,
                artifact: accum.pending_meta.take(),
                log,
            });
        }
    }

    /// Handle a frame whose payload names a file holding the result.
    fn handle_file_ref(
        plugin_id: &PluginId,
        task_id: i32,
        h: &TaskResponseHeader,
        payload: &[u8],
        accum: &mut ChunkAccum,
    ) {
        let path = String::from_utf8_lossy(payload).to_string();
        match std::fs::read(&path) {
            Ok(data) => {
                accum.outputs.push(PluginOutput {
                    result_name: path.rsplit('/').next().unwrap_or(&path).to_string(),
                    data,
                    format: output_format(h.format),
                    artifact: accum.pending_meta.take(),
                    log: h.flags & FLAG_LOG != 0,
                });
            }
            Err(e) => {
                warn!(
                    plugin = %plugin_id,
                    task_id,
                    path = %path,
                    error = %e,
                    "failed to read file ref"
                );
            }
        }
    }

    /// Fail every in-flight task (used on reactor exit).
    fn fail_all_inflight(&mut self) {
        self.pending_sessions.clear();
        for task in self.active.drain(..) {
            let _ = task.reply.send(Err(ManagerError::ExecutionFailed(
                task.plugin_id,
                "daemon shutting down".into(),
            )));
        }
    }
}

/// The result name and the data of a frame. The name is empty when the frame
/// has none, or is shorter than the name it announces.
fn split_name(h: &TaskResponseHeader, mut payload: Vec<u8>) -> (String, Vec<u8>) {
    let name_len = usize::from(h.name_len);
    if name_len == 0 || payload.len() < name_len {
        return (String::new(), payload);
    }
    let data = payload.split_off(name_len);
    (String::from_utf8_lossy(&payload).into_owned(), data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_plugin_transport::ipc::{EventHeader, PluginEventPublisher, SessionClient};

    /// A result frame named `name` with `flags`, as chunk `chunk_index`.
    fn result_frame(
        name: &str,
        data: &[u8],
        flags: u8,
        chunk_index: u32,
    ) -> (TaskResponseHeader, Vec<u8>) {
        let header = TaskResponseHeader {
            task_id: 1,
            kind: u8::from(ResponseKind::Result),
            format: u8::from(ResultFormat::Bytes),
            flags,
            name_len: u8::try_from(name.len()).expect("short name"),
            chunk_index,
            ..Default::default()
        };
        let mut payload = name.as_bytes().to_vec();
        payload.extend_from_slice(data);
        (header, payload)
    }

    #[test]
    fn log_flag_marks_single_and_chunked_results() {
        let id = PluginId::new("p");
        let mut accum = ChunkAccum::new();
        let mut feed = |(h, payload): (TaskResponseHeader, Vec<u8>)| {
            Reactor::handle_result_frame(&id, 1, &h, payload, &mut accum);
        };
        feed(result_frame("status", b"{}", FLAG_LOG, 0));
        feed(result_frame("plain", b"x", 0, 0));
        feed(result_frame(
            "big.log",
            b"ab",
            FLAG_LOG | FLAG_HAS_MORE_CHUNKS,
            0,
        ));
        feed(result_frame("big.log", b"cd", 0, 1));

        let seen: Vec<(&str, &[u8], bool)> = accum
            .outputs
            .iter()
            .map(|o| (o.result_name.as_str(), o.data.as_slice(), o.log))
            .collect();
        assert_eq!(
            seen,
            [
                ("status", &b"{}"[..], true),
                ("plain", &b"x"[..], false),
                ("big.log", &b"abcd"[..], true),
            ]
        );
    }

    /// What the daemon makes of an error frame named `name`.
    fn reported(name: &str, message: &str) -> (FailureCode, String) {
        let (mut header, payload) = result_frame(name, message.as_bytes(), FLAG_IS_FINAL, 0);
        header.kind = u8::from(ResponseKind::Error);
        let outcome = Reactor::handle_response(
            &PluginId::new("p"),
            1,
            TaskResponse { header, payload },
            &mut ChunkAccum::new(),
            None,
        );
        match outcome {
            Some(TaskOutcome::Finished(Err(ManagerError::Reported(_, code, message)))) => {
                (code, message)
            }
            _ => panic!("the error frame did not end the task with Reported"),
        }
    }

    #[test]
    fn error_frames_carry_their_code_in_the_name() {
        assert_eq!(
            reported("tool_timeout", "capa timed out"),
            (FailureCode::ToolTimeout, "capa timed out".to_owned())
        );
    }

    #[test]
    fn error_frames_without_a_known_code_are_plugin_errors() {
        for name in ["", "report"] {
            assert_eq!(
                reported(name, "boom"),
                (FailureCode::PluginError, "boom".to_owned())
            );
        }
    }

    /// A node in a namespace of its own, so the test neither sees nor
    /// disturbs a daemon or another test run on the same machine.
    fn isolated_node(tag: &str) -> Node<IpcService> {
        let default = NodeBuilder::new().create::<IpcService>().expect("node");
        let mut config = default.config().clone();
        config.global.prefix = format!("mbxt{}{tag}_", std::process::id())
            .as_str()
            .try_into()
            .expect("valid prefix");
        NodeBuilder::new()
            .config(&config)
            .create::<IpcService>()
            .expect("isolated node")
    }

    /// Reactor with an instance of `plugin_id` dispatched a task that is
    /// parked in `WaitingReady` (no task server is connected), plus a
    /// publisher on the instance's event channel and the task's reply
    /// receiver.
    fn parked_task(
        tag: &str,
        plugin_id: &PluginId,
    ) -> (
        Reactor,
        PluginEventPublisher,
        oneshot::Receiver<Result<Vec<PluginOutput>>>,
    ) {
        let key = format!("{plugin_id}.0");
        let node = isolated_node(tag);
        let publisher = PluginEventPublisher::new(&node, &key).expect("publisher");
        let emitter = DaemonEventPublisher::new(&node).expect("emitter");
        let (_tx, command_rx) = mpsc::unbounded_channel();
        let mut reactor = Reactor::new(node, emitter, command_rx);

        let (reply, reply_rx) = oneshot::channel();
        reactor.handle_execute(ExecuteRequest {
            plugin_id: plugin_id.clone(),
            key,
            task_id: 1,
            sample_path: "/samples/s".into(),
            config: HashMap::new(),
            timeout: Duration::from_mins(1),
            progress: None,
            session: None,
            reply,
        });
        assert!(matches!(
            reactor.active.as_slice(),
            [ActiveTask {
                state: TaskState::WaitingReady { .. },
                ..
            }]
        ));
        (reactor, publisher, reply_rx)
    }

    #[test]
    fn incompatible_handshake_fails_task() {
        let plugin_id = PluginId::new("handshake-incompatible");
        let (mut reactor, publisher, mut reply_rx) = parked_task("i", &plugin_id);

        let announced = ApiVersion::new(PLUGIN_API.major + 1, 0);
        publisher
            .emit_signal(&EventHeader::plugin_started(announced))
            .expect("emit");
        reactor.pump_tasks();

        assert!(reactor.active.is_empty());
        match reply_rx.try_recv() {
            Ok(Err(ManagerError::IncompatibleApi(id, err))) => {
                assert_eq!(id, plugin_id);
                assert_eq!(err.plugin, announced);
            }
            other => panic!("expected IncompatibleApi, got {other:?}"),
        }
    }

    #[test]
    fn compatible_handshake_keeps_task() {
        let plugin_id = PluginId::new("handshake-compatible");
        let (mut reactor, publisher, mut reply_rx) = parked_task("c", &plugin_id);

        publisher
            .emit_signal(&EventHeader::plugin_started(PLUGIN_API))
            .expect("emit");
        reactor.pump_tasks();

        // Accepted; the resend still finds no task server, so it stays parked.
        assert_eq!(reactor.active.len(), 1);
        assert!(reply_rx.try_recv().is_err());
    }

    #[test]
    fn session_request_without_detonation_is_refused() {
        let key = "session-idle.0";
        let node = isolated_node("s");
        let emitter = DaemonEventPublisher::new(&node).expect("emitter");
        let (_tx, command_rx) = mpsc::unbounded_channel();
        let mut reactor = Reactor::new(node, emitter, command_rx);
        reactor.ensure_channels(key).expect("channels");
        let reactor = std::cell::RefCell::new(reactor);

        let plugin_node = isolated_node("s");
        let client = SessionClient::new(&plugin_node, key).expect("client");
        let response = client
            .call(
                br#"{"op":"ready"}"#,
                &|| reactor.borrow_mut().pump_sessions(),
                Duration::from_secs(5),
            )
            .expect("call");

        assert_eq!(
            serde_json::from_slice::<SessionResponse>(&response).expect("decode"),
            SessionResponse::Err {
                code: "stopped".into(),
                message: "no detonation is running".into(),
            }
        );
        assert!(reactor.borrow().pending_sessions.is_empty());
    }
}
