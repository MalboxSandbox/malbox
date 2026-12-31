//! Shared gRPC server core of the plugin runtimes.
//!
//! [`PluginServiceImpl`] implements the `PluginService` RPCs (lifecycle, task
//! execution, logs, stashed results, events) once for every runtime that
//! speaks gRPC (guest plugins in a VM). How a task runs and how a sample
//! path is resolved sits behind [`TaskDriver`]. [`GuestAgentImpl`] serves
//! the guest-only file and command RPCs.

use crate::context::ResultSender;
use crate::context::message::{ResultFormat, ResultKind, TaskResultMessage};
use crate::error::{Result, SdkError};
use crate::event::SampleProcess;
use crate::health::HealthStatus;
use crate::log::{LogBus, LogEntry};
use crate::plugin::guest::{LaunchOutcome, LaunchSpec};
use crate::plugin_info::embedded_api;
use crate::stash::{ResultStash, StashConfig};

use malbox_plugin_core::api::ApiVersion;
use malbox_plugin_transport::grpc::conversions::event_from_proto;
use malbox_plugin_transport::grpc::{MAX_MESSAGE_BYTES, proto};
use malbox_plugin_transport::messages::events::Event;
use malbox_plugin_transport::plugin::{
    LogEntryStream, PluginService, PluginServiceServer, ResultChunkStream, TaskResultStream,
};

use prost::Message;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::{error, info, warn};

/// Stop signals for running tasks, keyed by task id.
pub(crate) type StopRegistry = Mutex<HashMap<i32, std::sync::mpsc::Sender<()>>>;

/// Proto sender of a task's result stream.
pub(crate) type ProtoSender = mpsc::Sender<std::result::Result<proto::TaskResult, Status>>;

/// Everything a [`TaskDriver`] needs to run one task.
pub(crate) struct TaskRun {
    pub task_id: i32,
    pub sample_path: PathBuf,
    pub config: HashMap<String, String>,
    /// Ordered result channel; the relay forwards it onto the proto stream.
    pub result_tx: ResultSender,
    /// Direct access to the proto stream (READY signals, transport events).
    pub proto_tx: ProtoSender,
    /// Fires when the daemon calls `StopTask` for this task.
    pub stop_rx: std::sync::mpsc::Receiver<()>,
    pub stash: Arc<ResultStash>,
}

/// The runtime-specific half of a gRPC plugin server.
pub(crate) trait TaskDriver: Send + Sync + 'static {
    /// Current plugin health.
    fn health(&self) -> HealthStatus;
    /// Map the sample path the daemon sent to a path on this side.
    fn resolve_sample(&self, path: &str) -> PathBuf;
    /// Run one task to completion, ending its result stream with a final
    /// message. Blocking.
    fn run_task(&self, run: TaskRun);
    /// Hand a daemon event to the plugin. Blocking.
    fn deliver_event(&self, event: Event);
    /// Tell the plugin running task `task_id` the sample's root process
    /// exists. Blocking.
    fn sample_created(
        &self,
        task_id: i32,
        sample: SampleProcess,
    ) -> std::result::Result<(), String>;
    /// Create the sample process through the plugin running task
    /// `task_id`. Blocking.
    fn launch(&self, task_id: i32, spec: LaunchSpec) -> std::result::Result<LaunchOutcome, String>;
    /// Resume a sample the plugin running task `task_id` launched
    /// suspended. Blocking.
    fn resume(&self, task_id: i32, pid: u32) -> std::result::Result<(), String>;
}

/// Create the result stash, clearing orphans from a prior crashed run, and
/// spawn the background TTL sweeper for entries the daemon never pulled.
///
/// Must be called inside a tokio runtime.
pub(crate) fn start_stash(dir: &Path, config: StashConfig) -> Result<Arc<ResultStash>> {
    if let Err(e) = ResultStash::sweep_orphans_on_startup(dir) {
        warn!(error = %e, "failed to sweep result stash orphans on startup");
    }
    let stash_config = StashConfig {
        threshold_bytes: inline_threshold(config.threshold_bytes),
        ..config
    };
    let stash = Arc::new(
        ResultStash::new(dir.to_path_buf(), stash_config)
            .map_err(|e| SdkError::Init(format!("failed to create stash: {e}")))?,
    );

    let sweep_stash = Arc::clone(&stash);
    let sweep_interval = sweep_stash.config().ttl / 2;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(sweep_interval);
        // Skip the immediate first tick.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let n = sweep_stash.sweep_expired();
            if n > 0 {
                warn!(
                    reclaimed = n,
                    "TTL sweep reclaimed stale result stash entries"
                );
            }
        }
    });
    Ok(stash)
}

/// Cap the configured stash threshold so an inline result always fits one
/// gRPC message: the daemon rejects messages above [`MAX_MESSAGE_BYTES`], and
/// half of it leaves ample room for the result name, artifact metadata and
/// protobuf framing.
fn inline_threshold(configured: usize) -> usize {
    configured.min(MAX_MESSAGE_BYTES / 2)
}

/// Convert a [`TaskResultMessage`] to the protobuf `TaskResult` representation.
pub(crate) fn message_to_proto(msg: TaskResultMessage) -> proto::TaskResult {
    let artifact = msg.artifact.map(proto::ArtifactMeta::from);
    match msg.kind {
        ResultKind::ResultRef => {
            let ref_msg = proto::ResultRef {
                handle: msg.stash_handle,
                result_name: msg.result_name,
                format: result_format_to_proto(msg.stash_format).into(),
                size_bytes: msg.stash_size,
                artifact,
                log: msg.log,
            };
            proto::TaskResult {
                task_id: msg.task_id,
                result_name: String::new(),
                data: ref_msg.encode_to_vec(),
                format: proto::ResultFormat::Unspecified.into(),
                is_final: msg.is_final,
                kind: proto::ResultKind::ResultRef.into(),
                artifact: None,
                log: false,
            }
        }
        ResultKind::Progress => proto::TaskResult {
            task_id: msg.task_id,
            result_name: msg.result_name,
            data: msg.data,
            format: result_format_to_proto(msg.format).into(),
            is_final: msg.is_final,
            kind: proto::ResultKind::Progress.into(),
            artifact: None,
            log: false,
        },
        ResultKind::Result => proto::TaskResult {
            task_id: msg.task_id,
            result_name: msg.result_name,
            data: msg.data,
            format: result_format_to_proto(msg.format).into(),
            is_final: msg.is_final,
            kind: proto::ResultKind::Result.into(),
            artifact,
            log: msg.log,
        },
        ResultKind::SessionEvent => proto::TaskResult {
            task_id: msg.task_id,
            result_name: msg.result_name,
            data: msg.data,
            format: proto::ResultFormat::Json.into(),
            is_final: msg.is_final,
            kind: proto::ResultKind::SessionEvent.into(),
            artifact: None,
            log: false,
        },
        ResultKind::Error => proto::TaskResult {
            task_id: msg.task_id,
            result_name: msg.result_name,
            data: msg.data,
            format: proto::ResultFormat::Unspecified.into(),
            is_final: true,
            kind: proto::ResultKind::Error.into(),
            artifact: None,
            log: false,
        },
    }
}

fn result_format_to_proto(format: ResultFormat) -> proto::ResultFormat {
    match format {
        ResultFormat::Json => proto::ResultFormat::Json,
        ResultFormat::Bytes => proto::ResultFormat::Bytes,
        ResultFormat::Unspecified => proto::ResultFormat::Unspecified,
    }
}

/// Queue the end-of-stream marker behind every result already pushed.
///
/// It goes through the result channel (not straight onto the proto stream)
/// so the relay forwards it only after all earlier results.
pub(crate) fn send_final_marker(task_id: i32, result_tx: &ResultSender) {
    let final_marker = TaskResultMessage {
        task_id,
        result_name: String::new(),
        data: Vec::new(),
        format: ResultFormat::Unspecified,
        is_final: true,
        kind: ResultKind::Result,
        stash_handle: String::new(),
        stash_format: ResultFormat::Unspecified,
        stash_size: 0,
        artifact: None,
        log: false,
    };
    if result_tx.send(final_marker).is_err() {
        error!(task_id, "Failed to queue final marker");
    }
}

/// Queue the task's failure: `error` ends the task's stream, in place of
/// the final marker. Its failure code travels as the result name.
pub(crate) fn send_error(task_id: i32, error: &SdkError, result_tx: &ResultSender) {
    let error = TaskResultMessage {
        task_id,
        result_name: error.failure_code().as_str().to_owned(),
        data: error.to_string().into_bytes(),
        format: ResultFormat::Unspecified,
        is_final: true,
        kind: ResultKind::Error,
        stash_handle: String::new(),
        stash_format: ResultFormat::Unspecified,
        stash_size: 0,
        artifact: None,
        log: false,
    };
    if result_tx.send(error).is_err() {
        error!(task_id, "Failed to queue the task error");
    }
}

/// Convert a SDK [`LogEntry`] to the protobuf [`LogEntry`](proto::LogEntry) representation.
fn log_entry_to_proto(entry: LogEntry) -> proto::LogEntry {
    proto::LogEntry {
        timestamp_ns: entry.timestamp_ns,
        level: i32::from(entry.level),
        target: entry.target,
        message: entry.message,
        fields: entry.fields,
    }
}

/// Check that the host's announced plugin API can serve this plugin: same
/// major, and at least the plugin's minor.
///
/// # Errors
///
/// Returns a message naming both versions when the host cannot serve the plugin.
fn check_host_api(host: ApiVersion, plugin: ApiVersion) -> std::result::Result<(), String> {
    if host.major == plugin.major && host.minor >= plugin.minor {
        Ok(())
    } else {
        Err(format!(
            "plugin targets plugin API {plugin}, but the host announced plugin API {host}"
        ))
    }
}

/// `PluginService` implementation shared by every gRPC runtime.
pub(crate) struct PluginServiceImpl<D: TaskDriver> {
    driver: Arc<D>,
    log_bus: Arc<LogBus>,
    stash: Arc<ResultStash>,
    stops: Arc<StopRegistry>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl<D: TaskDriver> PluginServiceImpl<D> {
    /// Create the service; `shutdown_tx` fires on a `Shutdown` RPC or a
    /// `DaemonShutdown` event.
    pub(crate) fn new(
        driver: Arc<D>,
        log_bus: Arc<LogBus>,
        stash: Arc<ResultStash>,
        shutdown_tx: oneshot::Sender<()>,
    ) -> Self {
        Self {
            driver,
            log_bus,
            stash,
            stops: Arc::new(Mutex::new(HashMap::new())),
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
        }
    }

    /// Wrap the service in its tonic server with the shared message limit.
    pub(crate) fn into_server(self) -> PluginServiceServer<Self> {
        PluginServiceServer::new(self).max_decoding_message_size(MAX_MESSAGE_BYTES)
    }

    fn fire_shutdown(&self) {
        if let Some(tx) = self
            .shutdown_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = tx.send(());
        }
    }
}

#[tonic::async_trait]
impl<D: TaskDriver> PluginService for PluginServiceImpl<D> {
    type ExecuteTaskStream = TaskResultStream;
    type StreamLogsStream = LogEntryStream;
    type PullResultStream = ResultChunkStream;

    // -- Lifecycle --------------------------------------------------------

    async fn initialize(
        &self,
        request: Request<proto::InitializeRequest>,
    ) -> std::result::Result<Response<proto::InitializeResponse>, Status> {
        let plugin_api = embedded_api();
        let error_message = check_host_api(request.get_ref().host_api(), plugin_api)
            .err()
            .unwrap_or_default();
        Ok(Response::new(proto::InitializeResponse {
            success: error_message.is_empty(),
            error_message,
            plugin_api_major: u32::from(plugin_api.major),
            plugin_api_minor: u32::from(plugin_api.minor),
        }))
    }

    async fn health_check(
        &self,
        _request: Request<proto::HealthCheckRequest>,
    ) -> std::result::Result<Response<proto::HealthCheckResponse>, Status> {
        let driver = Arc::clone(&self.driver);
        let (ready, reason) = tokio::task::spawn_blocking(move || {
            let status = driver.health();
            (status.is_ready(), status.reason().to_owned())
        })
        .await
        .unwrap_or((false, "health check panicked".to_string()));
        Ok(Response::new(proto::HealthCheckResponse { ready, reason }))
    }

    async fn shutdown(
        &self,
        _request: Request<proto::ShutdownRequest>,
    ) -> std::result::Result<Response<proto::ShutdownResponse>, Status> {
        self.fire_shutdown();
        Ok(Response::new(proto::ShutdownResponse {
            acknowledged: true,
        }))
    }

    // -- Task execution ---------------------------------------------------

    async fn execute_task(
        &self,
        request: Request<proto::TaskRequest>,
    ) -> std::result::Result<Response<Self::ExecuteTaskStream>, Status> {
        const TASK_CHANNEL_CAPACITY: usize = 32;
        let req = request.into_inner();
        let (proto_tx, proto_rx) = mpsc::channel(TASK_CHANNEL_CAPACITY);
        let (result_tx, mut result_rx) = mpsc::unbounded_channel::<TaskResultMessage>();
        let task_id = req.task_id;

        // Relay: convert internal messages to proto and forward to tonic stream
        let relay_tx: ProtoSender = proto_tx.clone();
        tokio::spawn(async move {
            while let Some(msg) = result_rx.recv().await {
                let is_final = msg.is_final;
                if relay_tx.send(Ok(message_to_proto(msg))).await.is_err() || is_final {
                    break;
                }
            }
        });

        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        self.stops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(task_id, stop_tx);

        let run = TaskRun {
            task_id,
            sample_path: self.driver.resolve_sample(&req.sample_path),
            config: req.config,
            result_tx,
            proto_tx,
            stop_rx,
            stash: Arc::clone(&self.stash),
        };
        let driver = Arc::clone(&self.driver);
        let stops = Arc::clone(&self.stops);
        tokio::task::spawn_blocking(move || {
            driver.run_task(run);
            stops
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&task_id);
        });

        let stream: TaskResultStream = Box::pin(ReceiverStream::new(proto_rx));
        Ok(Response::new(stream))
    }

    async fn stop_task(
        &self,
        request: Request<proto::StopTaskRequest>,
    ) -> std::result::Result<Response<proto::StopTaskResponse>, Status> {
        let task_id = request.into_inner().task_id;
        // Acknowledged only when a running task still listens for the signal;
        // drivers that cannot stop a task drop the receiver up front.
        let acknowledged = self
            .stops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&task_id)
            .is_some_and(|tx| tx.send(()).is_ok());
        info!(task_id, acknowledged, "StopTask received");
        Ok(Response::new(proto::StopTaskResponse { acknowledged }))
    }

    // -- Log streaming ----------------------------------------------------

    async fn stream_logs(
        &self,
        request: Request<proto::LogStreamRequest>,
    ) -> std::result::Result<Response<Self::StreamLogsStream>, Status> {
        let req = request.into_inner();
        let log_bus = Arc::clone(&self.log_bus);
        let s = async_stream::stream! {
            if req.include_buffered {
                for entry in log_bus.drain_atomic() {
                    yield Ok(log_entry_to_proto(entry));
                }
            }
            loop {
                let entries = log_bus.recv_atomic().await;
                if entries.is_empty() { break; }
                for entry in entries {
                    yield Ok(log_entry_to_proto(entry));
                }
            }
        };
        Ok(Response::new(Box::pin(s)))
    }

    // -- Large result pull ------------------------------------------------

    async fn pull_result(
        &self,
        request: Request<proto::PullResultRequest>,
    ) -> std::result::Result<Response<Self::PullResultStream>, Status> {
        let req = request.into_inner();
        let entry = self
            .stash
            .take(&req.handle)
            .ok_or_else(|| Status::not_found(format!("stash handle not found: {}", req.handle)))?;
        let s = async_stream::stream! {
            use tokio::io::AsyncReadExt;
            const READ_BUF_SIZE: usize = 64 * 1024;
            let handle = match entry.file.try_clone() {
                Ok(handle) => handle,
                Err(e) => {
                    yield Err(tonic::Status::internal(format!("failed to open stashed result: {e}")));
                    entry.discard();
                    return;
                }
            };
            // Never past the size announced when the result was stashed.
            let mut file = tokio::fs::File::from_std(handle).take(entry.size_bytes);
            let mut buf = vec![0u8; READ_BUF_SIZE];
            let mut index: u32 = 0;
            loop {
                let n = match file.read(&mut buf).await {
                    Ok(n) => n,
                    Err(e) => {
                        yield Err(tonic::Status::internal(format!("read error: {e}")));
                        drop(file);
                        entry.discard();
                        return;
                    }
                };
                if n == 0 {
                    yield Ok(proto::ResultChunk { data: vec![], index, is_last: true });
                    break;
                }
                yield Ok(proto::ResultChunk { data: buf[..n].to_vec(), index, is_last: false });
                index += 1;
            }
            drop(file);
            entry.discard();
        };
        Ok(Response::new(Box::pin(s)))
    }

    // -- Events -----------------------------------------------------------

    async fn deliver_event(
        &self,
        request: Request<proto::PluginEvent>,
    ) -> std::result::Result<Response<proto::DeliverEventResponse>, Status> {
        let event = event_from_proto(request.get_ref())
            .ok_or_else(|| Status::invalid_argument("unknown event kind"))?;
        if event == Event::DaemonShutdown {
            self.fire_shutdown();
        } else {
            let driver = Arc::clone(&self.driver);
            tokio::task::spawn_blocking(move || driver.deliver_event(event))
                .await
                .map_err(|e| Status::internal(format!("event handler failed: {e}")))?;
        }
        Ok(Response::new(proto::DeliverEventResponse {}))
    }

    // -- Sample launch ----------------------------------------------------

    async fn sample_created(
        &self,
        request: Request<proto::SampleCreatedRequest>,
    ) -> std::result::Result<Response<proto::SampleCreatedResponse>, Status> {
        let req = request.into_inner();
        let sample = SampleProcess::new(req.pid, req.image, req.suspended);
        let task_id = req.task_id;
        let driver = Arc::clone(&self.driver);
        tokio::task::spawn_blocking(move || driver.sample_created(task_id, sample))
            .await
            .map_err(|e| Status::internal(format!("SampleCreated handler panicked: {e}")))?
            .map_err(Status::internal)?;
        Ok(Response::new(proto::SampleCreatedResponse {}))
    }

    async fn launch(
        &self,
        request: Request<proto::LaunchRequest>,
    ) -> std::result::Result<Response<proto::LaunchResponse>, Status> {
        let spec: LaunchSpec = serde_json::from_str(&request.get_ref().spec_json)
            .map_err(|e| Status::invalid_argument(format!("invalid launch spec: {e}")))?;
        let task_id = request.get_ref().task_id;
        let driver = Arc::clone(&self.driver);
        let outcome = tokio::task::spawn_blocking(move || driver.launch(task_id, spec))
            .await
            .map_err(|e| Status::internal(format!("launch panicked: {e}")))?
            .map_err(Status::internal)?;
        Ok(Response::new(proto::LaunchResponse {
            pid: outcome.pid,
            suspended: outcome.suspended,
        }))
    }

    async fn resume_sample(
        &self,
        request: Request<proto::ResumeSampleRequest>,
    ) -> std::result::Result<Response<proto::ResumeSampleResponse>, Status> {
        let proto::ResumeSampleRequest { task_id, pid } = request.into_inner();
        let driver = Arc::clone(&self.driver);
        tokio::task::spawn_blocking(move || driver.resume(task_id, pid))
            .await
            .map_err(|e| Status::internal(format!("resume panicked: {e}")))?
            .map_err(Status::internal)?;
        Ok(Response::new(proto::ResumeSampleResponse {}))
    }
}

#[cfg(feature = "guest")]
pub(crate) use agent::GuestAgentImpl;

/// Guest-only file transfer and command execution.
#[cfg(feature = "guest")]
mod agent {
    use super::super::guest::{files, resolve_launch_cwd};
    use malbox_guest::launch::{LaunchError, LaunchSpec, platform};
    use malbox_plugin_transport::grpc::proto;
    use malbox_plugin_transport::plugin::{FileChunkStream, GuestAgentService};
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use tonic::{Request, Response, Status};
    use tracing::{info, warn};

    /// Default foreground `ExecuteCommand` timeout.
    const DEFAULT_EXEC_TIMEOUT_MS: u64 = 60_000;

    /// `GuestAgentService` implementation: pushes samples into `sample_dir`,
    /// pulls files from `artifact_dir`, runs commands.
    pub(crate) struct GuestAgentImpl {
        pub(crate) sample_dir: PathBuf,
        pub(crate) artifact_dir: PathBuf,
    }

    /// Run a foreground command, killing it after `timeout`.
    fn run_foreground(
        mut cmd: std::process::Command,
        timeout: Duration,
    ) -> std::io::Result<proto::ExecResponse> {
        use std::io::Read;
        use std::process::Stdio;

        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let pid = child.id();
        let read_all = |pipe: Option<Box<dyn Read + Send>>| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(mut p) = pipe {
                    let _ = p.read_to_end(&mut buf);
                }
                buf
            })
        };
        let stdout = read_all(
            child
                .stdout
                .take()
                .map(|p| -> Box<dyn Read + Send> { Box::new(p) }),
        );
        let stderr = read_all(
            child
                .stderr
                .take()
                .map(|p| -> Box<dyn Read + Send> { Box::new(p) }),
        );

        let deadline = std::time::Instant::now() + timeout;
        let exit_code = loop {
            if let Some(status) = child.try_wait()? {
                break status.code();
            }
            if std::time::Instant::now() >= deadline {
                warn!(pid, "command timed out, killing");
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };

        Ok(proto::ExecResponse {
            exit_code,
            stdout: stdout.join().unwrap_or_default(),
            stderr: stderr.join().unwrap_or_default(),
            pid: Some(pid),
        })
    }

    #[tonic::async_trait]
    impl GuestAgentService for GuestAgentImpl {
        type PullFileStream = FileChunkStream;

        // -- File transfer ------------------------------------------------

        async fn push_file(
            &self,
            request: Request<tonic::Streaming<proto::FileChunk>>,
        ) -> std::result::Result<Response<proto::FileTransferResponse>, Status> {
            let mut streaming = request.into_inner();
            let mut dest = String::new();
            let mut data = Vec::new();
            let mut executable = false;
            while let Some(chunk) = streaming
                .message()
                .await
                .map_err(|e| Status::internal(format!("stream error: {e}")))?
            {
                if dest.is_empty() {
                    dest.clone_from(&chunk.path);
                }
                executable |= chunk.executable;
                data.extend_from_slice(&chunk.data);
            }
            match files::push_file(&self.sample_dir, &dest, data, executable).await {
                Ok(()) => Ok(Response::new(proto::FileTransferResponse {
                    success: true,
                    error_message: String::new(),
                })),
                Err(error_message) => Ok(Response::new(proto::FileTransferResponse {
                    success: false,
                    error_message,
                })),
            }
        }

        async fn pull_file(
            &self,
            request: Request<proto::PullFileRequest>,
        ) -> std::result::Result<Response<Self::PullFileStream>, Status> {
            let req = request.into_inner();
            match files::pull_file(&self.artifact_dir, &req.path).await {
                Ok(data) => {
                    const FILE_CHUNK_SIZE: usize = 64 * 1024;
                    let path = req.path;
                    let chunks: Vec<std::result::Result<proto::FileChunk, Status>> = data
                        .chunks(FILE_CHUNK_SIZE)
                        .enumerate()
                        .map(|(i, chunk)| {
                            let remaining = data.len() - (i * FILE_CHUNK_SIZE) - chunk.len();
                            Ok(proto::FileChunk {
                                path: path.clone(),
                                data: chunk.to_vec(),
                                is_last: remaining == 0,
                                executable: false,
                            })
                        })
                        .collect();
                    let stream: Self::PullFileStream = Box::pin(tokio_stream::iter(chunks));
                    Ok(Response::new(stream))
                }
                Err(e) => Err(Status::internal(e)),
            }
        }

        // -- Command execution --------------------------------------------

        async fn execute_command(
            &self,
            request: Request<proto::ExecRequest>,
        ) -> std::result::Result<Response<proto::ExecResponse>, Status> {
            let req = request.into_inner();
            let cwd = match req.cwd.as_deref() {
                None => self.sample_dir.clone(),
                Some(c) if Path::new(c).is_absolute() => PathBuf::from(c),
                Some(c) => {
                    files::resolve_path(&self.sample_dir, c).map_err(Status::invalid_argument)?
                }
            };

            let mut cmd = std::process::Command::new(&req.command);
            cmd.args(&req.args).current_dir(&cwd).envs(&req.env);

            if req.background {
                let mut child = cmd.spawn().map_err(|e| {
                    Status::internal(format!("failed to spawn {}: {e}", req.command))
                })?;
                let pid = child.id();
                info!(command = %req.command, pid, "Spawned background command");
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return Ok(Response::new(proto::ExecResponse {
                    exit_code: None,
                    stdout: vec![],
                    stderr: vec![],
                    pid: Some(pid),
                }));
            }

            let timeout = Duration::from_millis(req.timeout_ms.unwrap_or(DEFAULT_EXEC_TIMEOUT_MS));
            let command = req.command.clone();
            let resp = tokio::task::spawn_blocking(move || run_foreground(cmd, timeout))
                .await
                .map_err(|e| Status::internal(format!("command task failed: {e}")))?
                .map_err(|e| Status::internal(format!("failed to run {command}: {e}")))?;
            Ok(Response::new(resp))
        }

        // -- Process control ----------------------------------------------

        async fn create_process(
            &self,
            request: Request<proto::CreateProcessRequest>,
        ) -> std::result::Result<Response<proto::LaunchResponse>, Status> {
            let mut spec: LaunchSpec = serde_json::from_str(&request.into_inner().spec_json)
                .map_err(|e| Status::invalid_argument(format!("bad launch spec: {e}")))?;
            resolve_launch_cwd(&self.sample_dir, &mut spec).map_err(Status::failed_precondition)?;
            let outcome = blocking(move || {
                let launch = platform::prepare(&spec)?;
                platform::create(&launch)
            })
            .await?;
            info!(
                pid = outcome.pid,
                suspended = outcome.suspended,
                "Created process"
            );
            Ok(Response::new(proto::LaunchResponse {
                pid: outcome.pid,
                suspended: outcome.suspended,
            }))
        }

        async fn resume_process(
            &self,
            request: Request<proto::ProcessRequest>,
        ) -> std::result::Result<Response<proto::ProcessResponse>, Status> {
            let pid = request.into_inner().pid;
            blocking(move || platform::resume(pid)).await?;
            Ok(Response::new(proto::ProcessResponse {}))
        }

        async fn wait_process(
            &self,
            request: Request<proto::WaitProcessRequest>,
        ) -> std::result::Result<Response<proto::WaitProcessResponse>, Status> {
            let req = request.into_inner();
            let timeout = Duration::from_millis(req.timeout_ms);
            let outcome = blocking(move || platform::wait(req.pid, timeout)).await?;
            Ok(Response::new(proto::WaitProcessResponse {
                exited: outcome.exited,
                exit_code: outcome.exit_code,
            }))
        }

        async fn kill_process(
            &self,
            request: Request<proto::ProcessRequest>,
        ) -> std::result::Result<Response<proto::ProcessResponse>, Status> {
            let pid = request.into_inner().pid;
            blocking(move || platform::kill(pid)).await?;
            Ok(Response::new(proto::ProcessResponse {}))
        }

        async fn list_processes(
            &self,
            _request: Request<proto::ListProcessesRequest>,
        ) -> std::result::Result<Response<proto::ListProcessesResponse>, Status> {
            let processes = blocking(platform::processes)
                .await?
                .into_iter()
                .map(|p| proto::ProcessEntry {
                    pid: p.pid,
                    ppid: p.ppid,
                    start_time: p.start_time,
                    name: p.name,
                    path: p.path,
                })
                .collect();
            Ok(Response::new(proto::ListProcessesResponse { processes }))
        }

        // -- Files and folders --------------------------------------------

        async fn remove_file(
            &self,
            request: Request<proto::RemoveFileRequest>,
        ) -> std::result::Result<Response<proto::FileTransferResponse>, Status> {
            let req = request.into_inner();
            // Pruning never removes one of the agent's own reported folders.
            let keep: Vec<PathBuf> = if req.prune_parent {
                guest_folder_paths(&self.sample_dir)
                    .into_iter()
                    .map(|(_, path)| path)
                    .collect()
            } else {
                Vec::new()
            };
            let response = match files::remove_file(
                &self.sample_dir,
                &req.path,
                req.prune_parent,
                &keep,
            )
            .await
            {
                Ok(()) => proto::FileTransferResponse {
                    success: true,
                    error_message: String::new(),
                },
                Err(error_message) => proto::FileTransferResponse {
                    success: false,
                    error_message,
                },
            };
            Ok(Response::new(response))
        }

        async fn get_folders(
            &self,
            _request: Request<proto::GetFoldersRequest>,
        ) -> std::result::Result<Response<proto::GetFoldersResponse>, Status> {
            Ok(Response::new(proto::GetFoldersResponse {
                folders: guest_folders(&self.sample_dir),
            }))
        }
    }

    /// Run a blocking process-control call off the async runtime.
    async fn blocking<T: Send + 'static>(
        call: impl FnOnce() -> std::result::Result<T, LaunchError> + Send + 'static,
    ) -> std::result::Result<T, Status> {
        tokio::task::spawn_blocking(call)
            .await
            .map_err(|e| Status::internal(format!("process task failed: {e}")))?
            .map_err(|e| Status::failed_precondition(e.to_string()))
    }

    /// Well-known folders of the agent's account, as reported by
    /// `GetFolders`.
    fn guest_folders(sample_dir: &Path) -> HashMap<String, String> {
        guest_folder_paths(sample_dir)
            .into_iter()
            .map(|(key, path)| (key.to_string(), path.to_string_lossy().into_owned()))
            .collect()
    }

    /// Well-known folders of the agent's account by key; a folder whose
    /// source is unset is left out.
    fn guest_folder_paths(sample_dir: &Path) -> Vec<(&'static str, PathBuf)> {
        let env = |name: &str| {
            std::env::var_os(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        #[cfg(windows)]
        let (home, appdata, localappdata, programdata) = (
            env("USERPROFILE"),
            env("APPDATA"),
            env("LOCALAPPDATA"),
            env("PROGRAMDATA"),
        );
        #[cfg(not(windows))]
        let (home, appdata, localappdata, programdata) = {
            let home = env("HOME");
            (
                home.clone(),
                home.as_ref().map(|h| h.join(".config")),
                home.as_ref().map(|h| h.join(".local").join("share")),
                Some(PathBuf::from("/var/lib")),
            )
        };
        let folders = [
            ("temp", Some(std::env::temp_dir())),
            ("downloads", home.as_ref().map(|h| h.join("Downloads"))),
            ("desktop", home.as_ref().map(|h| h.join("Desktop"))),
            ("home", home),
            ("appdata", appdata),
            ("localappdata", localappdata),
            ("programdata", programdata),
            ("sample_dir", Some(sample_dir.to_path_buf())),
        ];
        folders
            .into_iter()
            .filter_map(|(key, path)| Some((key, path?)))
            .collect()
    }

    #[cfg(all(test, unix))]
    mod tests {
        use super::*;

        fn agent(dir: &Path) -> GuestAgentImpl {
            GuestAgentImpl {
                sample_dir: dir.to_path_buf(),
                artifact_dir: dir.to_path_buf(),
            }
        }

        async fn wait(agent: &GuestAgentImpl, pid: u32, timeout_ms: u64) -> bool {
            agent
                .wait_process(Request::new(proto::WaitProcessRequest { pid, timeout_ms }))
                .await
                .expect("wait succeeds")
                .into_inner()
                .exited
        }

        #[tokio::test]
        async fn create_wait_kill_round_trip() {
            let dir = tempfile::tempdir().unwrap();
            let agent = agent(dir.path());
            let spec = LaunchSpec::new(vec!["sh".into(), "-c".into(), "sleep 30".into()]);
            let created = agent
                .create_process(Request::new(proto::CreateProcessRequest {
                    spec_json: serde_json::to_string(&spec).unwrap(),
                }))
                .await
                .unwrap()
                .into_inner();
            assert!(!created.suspended);
            assert!(
                !wait(&agent, created.pid, 100).await,
                "sleep is still running"
            );
            agent
                .kill_process(Request::new(proto::ProcessRequest { pid: created.pid }))
                .await
                .unwrap();
            assert!(
                wait(&agent, created.pid, 5_000).await,
                "killed process is gone"
            );
        }

        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn process_table_follows_a_real_process_tree() {
            async fn table(agent: &GuestAgentImpl) -> Vec<proto::ProcessEntry> {
                agent
                    .list_processes(Request::new(proto::ListProcessesRequest {}))
                    .await
                    .expect("the table is readable")
                    .into_inner()
                    .processes
            }

            let dir = tempfile::tempdir().unwrap();
            let agent = agent(dir.path());
            // The shell waits for its child, so both run.
            let mut spec = LaunchSpec::new(vec!["sh".into(), "-c".into(), "sleep 30; :".into()]);
            spec.suspended = true;
            let root = agent
                .create_process(Request::new(proto::CreateProcessRequest {
                    spec_json: serde_json::to_string(&spec).unwrap(),
                }))
                .await
                .unwrap()
                .into_inner()
                .pid;
            let before = table(&agent).await;
            let created = before
                .iter()
                .find(|p| p.pid == root)
                .expect("a stopped process is listed");
            assert_eq!(created.ppid, std::process::id());

            agent
                .resume_process(Request::new(proto::ProcessRequest { pid: root }))
                .await
                .unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let child = loop {
                let child = table(&agent)
                    .await
                    .into_iter()
                    .find(|p| p.ppid == root && p.name == "sleep");
                if let Some(child) = child {
                    break child;
                }
                assert!(tokio::time::Instant::now() < deadline, "no child appeared");
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            assert!(child.start_time >= created.start_time);
            assert!(child.path.starts_with('/'), "{child:?}");

            agent
                .kill_process(Request::new(proto::ProcessRequest { pid: root }))
                .await
                .unwrap();
            assert!(wait(&agent, root, 5_000).await);
            assert!(wait(&agent, child.pid, 5_000).await);
            assert!(
                table(&agent)
                    .await
                    .iter()
                    .all(|p| p.pid != root && p.pid != child.pid),
                "exited processes are not listed"
            );
        }

        #[tokio::test]
        async fn folders_include_temp_and_sample_dir() {
            let dir = tempfile::tempdir().unwrap();
            let folders = agent(dir.path())
                .get_folders(Request::new(proto::GetFoldersRequest {}))
                .await
                .unwrap()
                .into_inner()
                .folders;
            assert_eq!(folders["sample_dir"], dir.path().to_string_lossy());
            assert!(folders.contains_key("temp") && folders.contains_key("programdata"));
        }

        #[tokio::test]
        async fn pruning_keeps_reported_folders() {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("sample.bin");
            std::fs::write(&file, b"x").unwrap();
            let response = agent(dir.path())
                .remove_file(Request::new(proto::RemoveFileRequest {
                    path: file.to_string_lossy().into_owned(),
                    prune_parent: true,
                }))
                .await
                .unwrap()
                .into_inner();
            assert!(response.success, "{}", response.error_message);
            assert!(!file.exists());
            assert!(dir.path().is_dir(), "the sample_dir folder is kept");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_MESSAGE_BYTES, check_host_api, inline_threshold, message_to_proto, send_error,
    };
    use crate::context::message::{ResultFormat, ResultKind, TaskResultMessage};
    use crate::error::{FailureCode, SdkError};
    use malbox_plugin_core::api::ApiVersion;
    use malbox_plugin_transport::grpc::proto;
    use prost::Message;

    fn message(kind: ResultKind) -> TaskResultMessage {
        TaskResultMessage {
            task_id: 1,
            result_name: "status".into(),
            data: b"{}".to_vec(),
            format: ResultFormat::Json,
            is_final: false,
            kind,
            stash_handle: "h".into(),
            stash_format: ResultFormat::Bytes,
            stash_size: 64,
            artifact: None,
            log: true,
        }
    }

    #[test]
    fn log_flag_reaches_inline_results_and_refs() {
        let inline = message_to_proto(message(ResultKind::Result));
        assert!(inline.log);

        let outer = message_to_proto(message(ResultKind::ResultRef));
        assert!(!outer.log);
        let inner = proto::ResultRef::decode(outer.data.as_slice()).unwrap();
        assert!(inner.log);
        assert_eq!(inner.result_name, "status");
    }

    #[test]
    fn a_task_error_carries_its_code_as_the_result_name() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let err = SdkError::failed(FailureCode::ToolFailed, "capa crashed");
        send_error(1, &err, &tx);
        let sent = message_to_proto(rx.try_recv().expect("the error is queued"));
        assert_eq!(sent.kind, i32::from(proto::ResultKind::Error));
        assert_eq!(sent.result_name, "tool_failed");
        assert_eq!(sent.data, b"capa crashed");
        assert!(sent.is_final);
    }

    #[test]
    fn inline_threshold_stays_below_message_limit() {
        assert_eq!(inline_threshold(1024), 1024);
        assert!(inline_threshold(usize::MAX) < MAX_MESSAGE_BYTES);
        assert!(inline_threshold(MAX_MESSAGE_BYTES) < MAX_MESSAGE_BYTES);
    }

    #[test]
    fn host_api_must_share_major_and_not_be_older() {
        let plugin = ApiVersion::new(1, 2);
        assert!(check_host_api(ApiVersion::new(1, 2), plugin).is_ok());
        assert!(check_host_api(ApiVersion::new(1, 3), plugin).is_ok());
        let err = check_host_api(ApiVersion::new(1, 1), plugin).unwrap_err();
        assert!(err.contains("1.2") && err.contains("1.1"), "{err}");
        assert!(check_host_api(ApiVersion::new(2, 9), plugin).is_err());
        assert!(check_host_api(ApiVersion::new(0, 0), plugin).is_err());
    }
}
