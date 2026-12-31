//! Host plugin runtime - `WaitSet`-based event loop over iceoryx2 IPC.
//!
//! The runtime multiplexes several IPC channels into a single event loop:
//!
//! - **Task dispatch** - request/response channel from the daemon.
//! - **Daemon events** - pub/sub for lifecycle and system signals.
//! - **`WaitSet` wakeup** - efficient notification-driven wakeup (no polling).
//!
//! Gated behind the `host` feature flag.

pub(crate) mod detonation;
pub(crate) mod link;

use crate::context::Context;
use crate::error::{FailureCode, Result, SdkError};
use crate::event::Event;
use crate::meta::PluginMeta;
use crate::plugin::HostPlugin;
use crate::plugin_info::embedded_api;
use detonation::Granted;
use malbox_plugin_core::job_config;
use malbox_plugin_core::jobs::PluginJob;
use malbox_plugin_transport::ipc::headers::{
    EventKind, FLAG_IS_FINAL, ResponseKind, TaskResponseHeader,
};
use malbox_plugin_transport::ipc::{
    ActiveTaskRequest, DaemonEventSubscriber, DaemonNotifyKind, EventHeader, PluginEventPublisher,
    PluginWakeupListener, SessionClient, TaskServer, decode_task_request, encode_artifact_meta,
};
use malbox_plugin_transport::ipc::{
    CallbackProgression, IpcService, Node, NodeBuilder, WaitSetBuilder,
};
use malbox_plugin_transport::traits::TransportEmitter;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::{debug, error, info, instrument};

const POLL_INTERVAL_MS: u64 = 500;

/// Host plugin runtime with WaitSet-driven event loop.
pub struct HostRuntime<P> {
    plugin: P,
    meta: PluginMeta,

    // iceoryx2 node - must outlive all ports created from it
    _node: Node<IpcService>,

    // Task dispatch (request/response)
    task_server: TaskServer,

    // Detonation session (request/response, plugin -> daemon)
    session_client: SessionClient,

    // Events
    daemon_event_sub: DaemonEventSubscriber,
    plugin_event_pub: PluginEventPublisher,

    // WaitSet wakeup
    wakeup_listener: PluginWakeupListener,

    // Context passed to `on_event` for system events
    plugin_ctx: Context,

    // Lifecycle
    shutdown: AtomicBool,
}

impl<P> std::fmt::Debug for HostRuntime<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostRuntime")
            .field("meta", &self.meta)
            .field("shutdown", &self.shutdown)
            .finish_non_exhaustive()
    }
}

impl<P: HostPlugin> HostRuntime<P> {
    /// Create a new host plugin runtime.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Init`] if `MALBOX_PLUGIN_ID` is unset or any
    /// iceoryx2 node, port, or listener cannot be created.
    pub fn new(plugin: P, meta: PluginMeta) -> Result<Self> {
        // Honor IOX2_LOG_LEVEL (default Info) before any iceoryx2 port exists;
        // iceoryx2 pre-filters at this level before its logs reach `tracing`.
        malbox_plugin_transport::ipc::set_log_level_from_env_or_default();

        info!(plugin = %meta.name(), "Initializing host runtime");

        let node = NodeBuilder::new()
            .create::<IpcService>()
            .map_err(|e| SdkError::Init(format!("Failed to create IPC node: {e}")))?;

        let plugin_id = std::env::var(malbox_plugin_transport::env::PLUGIN_ID).map_err(|_| {
            SdkError::Init(format!(
                "{} environment variable not set",
                malbox_plugin_transport::env::PLUGIN_ID
            ))
        })?;

        let task_server = TaskServer::new(&node, &plugin_id)
            .map_err(|e| SdkError::Init(format!("Failed to create task server: {e}")))?;

        let daemon_event_sub = DaemonEventSubscriber::new(&node).map_err(|e| {
            SdkError::Init(format!("Failed to create daemon event subscriber: {e}"))
        })?;

        let session_client = SessionClient::new(&node, &plugin_id)
            .map_err(|e| SdkError::Init(format!("Failed to create session client: {e}")))?;

        let plugin_event_pub = PluginEventPublisher::new(&node, &plugin_id)
            .map_err(|e| SdkError::Init(format!("Failed to create plugin event publisher: {e}")))?;

        let wakeup_listener = PluginWakeupListener::new(&node, &plugin_id)
            .map_err(|e| SdkError::Init(format!("Failed to create wakeup listener: {e}")))?;

        info!(plugin = %meta.name(), "Host runtime initialized");

        Ok(Self {
            plugin,
            meta,
            _node: node,
            task_server,
            session_client,
            daemon_event_sub,
            plugin_event_pub,
            wakeup_listener,
            plugin_ctx: Context::plugin_level(Arc::new(())),
            shutdown: AtomicBool::new(false),
        })
    }

    /// Run the plugin event loop. Blocks until shutdown.
    ///
    /// # Errors
    ///
    /// Returns the plugin's `on_start` error, or [`SdkError::Init`] if the
    /// `WaitSet` cannot be created or attached. Errors after startup are
    /// logged, not returned.
    #[instrument(skip_all, fields(plugin = %self.meta.name()), err)]
    pub fn run(&self) -> Result<()> {
        self.plugin.on_start(&HashMap::new())?;

        // Emit PluginStarted: the handshake announcing the plugin API this
        // binary embeds; the daemon rejects the plugin if it is unsupported.
        let header = EventHeader::plugin_started(embedded_api());
        if let Err(e) = self.plugin_event_pub.emit_signal(&header) {
            error!(plugin = %self.meta.name(), error = %e, "Failed to emit PluginStarted event");
        }
        info!(plugin = %self.meta.name(), "Plugin started, entering WaitSet event loop");

        // Build WaitSet
        let waitset = WaitSetBuilder::new()
            .create::<IpcService>()
            .map_err(|e| SdkError::Init(format!("Failed to create WaitSet: {e}")))?;

        let guard = waitset
            .attach_notification(self.wakeup_listener.listener())
            .map_err(|e| SdkError::Init(format!("Failed to attach to WaitSet: {e}")))?;

        // Also attach an interval for periodic checks (shutdown, etc.)
        let _interval_guard = waitset
            .attach_interval(core::time::Duration::from_millis(POLL_INTERVAL_MS))
            .map_err(|e| SdkError::Init(format!("Failed to attach interval: {e}")))?;

        let result = waitset.wait_and_process(|attachment_id| {
            if self.shutdown.load(Ordering::Relaxed) {
                return CallbackProgression::Stop;
            }

            if attachment_id.has_event_from(&guard) {
                // Drain notification kinds (we don't strictly need to distinguish,
                // since we check all channels anyway)
                let _ = self.wakeup_listener.drain();
            }

            // Always check all channels on any wakeup
            self.drain_tasks();
            self.drain_daemon_events();

            if self.shutdown.load(Ordering::Relaxed) {
                return CallbackProgression::Stop;
            }

            CallbackProgression::Continue
        });

        if let Err(e) = result {
            error!(plugin = %self.meta.name(), error = ?e, "WaitSet error");
        }

        // Shutdown
        if let Err(e) = self.plugin.on_stop() {
            error!(plugin = %self.meta.name(), error = %e, "on_stop error");
        }

        let header = EventHeader {
            event_type: u16::from(EventKind::PluginStopped),
            ..EventHeader::default()
        };
        if let Err(e) = self.plugin_event_pub.emit_signal(&header) {
            error!(plugin = %self.meta.name(), error = %e, "Failed to emit PluginStopped event");
        }

        info!(plugin = %self.meta.name(), "Plugin runtime exited");
        Ok(())
    }

    fn drain_tasks(&self) {
        while let Ok(Some(active_request)) = self.task_server.receive() {
            self.handle_task(&active_request);
        }
    }

    fn drain_daemon_events(&self) {
        while let Ok(Some(event)) = self.daemon_event_sub.try_recv() {
            let kind = EventKind::try_from(event.header.event_type);
            debug!(?kind, "Daemon event received");

            if matches!(kind, Ok(EventKind::DaemonShutdown)) {
                self.shutdown.store(true, Ordering::Relaxed);
                return;
            }

            if let Some(event) = event.to_event().ok().as_ref().and_then(Event::from_system)
                && let Err(e) = self.plugin.on_event(&self.plugin_ctx, &event)
            {
                error!(plugin = %self.meta.name(), error = %e, "on_event error");
            }
        }
    }

    /// Run the job the task asks for: analyzing its artifact, or with
    /// `detonation_jobs` (the `malbox.detonation_jobs` value) taking part in
    /// a detonation.
    fn run_job(&self, detonation_jobs: Option<&str>, task_ctx: &Context) -> Result<()> {
        let jobs = self.plugin.jobs();
        let notify = || {
            self.task_server
                .notify_daemon(DaemonNotifyKind::SessionRequest);
        };
        match detonation_jobs {
            None => match jobs.analyzer() {
                // A final-stage job reads the task's reports over the session
                // link while it analyzes; the link needs this thread's pump.
                Some(analyze) if task_ctx.task().reads_reports() => {
                    let plugin = &self.plugin;
                    link::serve(&self.session_client, &notify, |link| {
                        let _lent = task_ctx.lend_reports_link(link);
                        analyze(plugin, task_ctx)
                    })
                }
                Some(analyze) => analyze(&self.plugin, task_ctx),
                None => Err(SdkError::InvalidContext(
                    "this plugin does not analyze artifacts",
                )),
            },
            Some(value) => parse_granted(value).and_then(|granted| {
                let granted = Granted {
                    run: granted.contains(&PluginJob::RunDetonation),
                    create: granted.contains(&PluginJob::CreateProcess),
                };
                if granted.run && jobs.runner().is_none() {
                    return Err(SdkError::InvalidContext(
                        "this plugin does not run detonations",
                    ));
                }
                if granted.create && jobs.creator().is_none() {
                    return Err(SdkError::InvalidContext(
                        "this plugin does not create processes",
                    ));
                }
                detonation::run(
                    &self.plugin,
                    &jobs,
                    task_ctx,
                    granted,
                    &self.session_client,
                    &notify,
                )
            }),
        }
    }

    fn handle_task(&self, active_request: &ActiveTaskRequest) {
        let header = active_request.header();
        let task_id = header.task_id;

        let request = match decode_task_request(active_request.payload()) {
            Ok(r) => r,
            Err(e) => {
                error!(task_id, error = %e, "Failed to decode task request");
                let message = format!("invalid task request: {e}");
                send_error(active_request, FailureCode::PluginError, &message);
                return;
            }
        };

        // Present on detonation tasks only; decides which job runs.
        let detonation_jobs = request.config.get(job_config::DETONATION_JOBS).cloned();
        let (result_tx, mut result_rx) = tokio::sync::mpsc::unbounded_channel();

        let emitter: Arc<dyn TransportEmitter + Send + Sync> = Arc::new(());
        let task_ctx = Context::new(
            task_id,
            PathBuf::from(request.sample_path),
            request.config,
            emitter,
            Some(result_tx),
            #[cfg(feature = "rpc")]
            None,
        );

        let result = self.run_job(detonation_jobs.as_deref(), &task_ctx);
        task_ctx.close_result_channel();

        while let Ok(msg) = result_rx.try_recv() {
            forward_result_to_ipc(active_request, &msg);
        }

        match result {
            Ok(()) => {
                let resp = TaskResponseHeader {
                    task_id,
                    flags: FLAG_IS_FINAL,
                    ..Default::default()
                };
                if let Err(e) = active_request.send_response(&resp, &[]) {
                    error!(task_id, error = %e, "Failed to send task completion to daemon");
                }

                let ev = EventHeader {
                    event_type: u16::from(EventKind::TaskCompleted),
                    associated_id: task_id,
                    ..EventHeader::default()
                };
                if let Err(e) = self.plugin_event_pub.emit_signal(&ev) {
                    error!(task_id, error = %e, "Failed to emit TaskCompleted event");
                }
                info!(plugin = %self.meta.name(), task_id, "Task completed");
            }
            Err(e) => {
                send_error(active_request, e.failure_code(), &e.to_string());

                let ev = EventHeader {
                    event_type: u16::from(EventKind::TaskFailed),
                    associated_id: task_id,
                    ..EventHeader::default()
                };
                if let Err(emit_err) = self.plugin_event_pub.emit_signal(&ev) {
                    error!(task_id, error = %emit_err, "Failed to emit TaskFailed event");
                }
                error!(plugin = %self.meta.name(), task_id, error = %e, "Task failed");
            }
        }
    }
}

/// Report the task's failure, ending its response. The code travels as the
/// result name in front of the message.
fn send_error(active_request: &ActiveTaskRequest, code: FailureCode, message: &str) {
    let task_id = active_request.header().task_id;
    let (name_len, payload) = named_payload(code.as_str(), message.as_bytes());
    let header = TaskResponseHeader {
        task_id,
        kind: u8::from(ResponseKind::Error),
        flags: FLAG_IS_FINAL,
        name_len,
        ..Default::default()
    };
    if let Err(e) = active_request.send_response(&header, &payload) {
        error!(task_id, error = %e, "Failed to send task error to daemon");
    }
}

/// `data` behind its result name, and the length of that name for
/// [`TaskResponseHeader::name_len`]. A name over 255 bytes is cut.
fn named_payload(name: &str, data: &[u8]) -> (u8, Vec<u8>) {
    let name = name.as_bytes();
    let name_len = u8::try_from(name.len()).unwrap_or(u8::MAX);
    let mut payload = Vec::with_capacity(usize::from(name_len) + data.len());
    payload.extend_from_slice(&name[..usize::from(name_len)]);
    payload.extend_from_slice(data);
    (name_len, payload)
}

/// The jobs listed in a `malbox.detonation_jobs` value.
fn parse_granted(value: &str) -> Result<BTreeSet<PluginJob>> {
    value
        .split(',')
        .filter(|name| !name.is_empty())
        .map(str::parse::<PluginJob>)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| SdkError::UnknownDetonationJobs(value.to_owned()))
}

use crate::context::message::{ResultKind as MsgResultKind, TaskResultMessage};
use malbox_plugin_transport::ipc::headers::ResultFormat as IpcResultFormat;

fn forward_result_to_ipc(active_request: &ActiveTaskRequest, msg: &TaskResultMessage) {
    let (kind, ipc_format) = match msg.kind {
        MsgResultKind::Progress => (ResponseKind::Progress, IpcResultFormat::Json),
        MsgResultKind::Result => (
            ResponseKind::Result,
            match msg.format {
                crate::context::message::ResultFormat::Json => IpcResultFormat::Json,
                _ => IpcResultFormat::Bytes,
            },
        ),
        MsgResultKind::SessionEvent => {
            debug!(
                task_id = msg.task_id,
                "session events are only sent by guest plugins, skipping"
            );
            return;
        }
        MsgResultKind::Error => {
            debug!(
                task_id = msg.task_id,
                "task errors are reported through ResponseKind::Error on the ipc channel, skipping"
            );
            return;
        }
        MsgResultKind::ResultRef => {
            debug!(
                task_id = msg.task_id,
                "ResultRef not supported for host plugins, skipping"
            );
            return;
        }
    };

    if let Some(meta) = msg.artifact {
        let meta_payload = match encode_artifact_meta(&meta) {
            Ok(p) => p,
            Err(e) => {
                error!(task_id = msg.task_id, error = %e, "failed to encode artifact metadata");
                return;
            }
        };
        let meta_header = TaskResponseHeader {
            task_id: msg.task_id,
            kind: u8::from(ResponseKind::ArtifactMeta),
            format: u8::from(IpcResultFormat::Bytes),
            flags: 0,
            name_len: 0,
            ..Default::default()
        };
        if let Err(e) = active_request.send_response(&meta_header, &meta_payload) {
            debug!(task_id = msg.task_id, error = %e, "failed to forward artifact metadata via IPC");
            return;
        }
    }

    let (name_len, payload) = named_payload(&msg.result_name, &msg.data);
    let header = TaskResponseHeader {
        task_id: msg.task_id,
        kind: u8::from(kind),
        format: u8::from(ipc_format),
        flags: if msg.log {
            malbox_plugin_transport::ipc::headers::FLAG_LOG
        } else {
            0
        },
        name_len,
        ..Default::default()
    };

    if let Err(e) = active_request.send_response(&header, &payload) {
        debug!(task_id = msg.task_id, error = %e, "failed to forward result via IPC");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn granted_jobs_parse_and_unknown_names_are_refused() {
        assert_eq!(parse_granted("").expect("empty"), BTreeSet::new());
        assert_eq!(
            parse_granted("run_detonation,create_process").expect("both"),
            BTreeSet::from([PluginJob::RunDetonation, PluginJob::CreateProcess])
        );
        assert!(matches!(
            parse_granted("run_detonation,monitor"),
            Err(SdkError::UnknownDetonationJobs(value)) if value == "run_detonation,monitor"
        ));
    }
}
