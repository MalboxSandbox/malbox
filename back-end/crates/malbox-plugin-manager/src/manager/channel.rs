//! Task dispatch and responsiveness probes over a plugin's [`Channel`].

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use malbox_plugin_core::MAX_SESSION_EVENT_BYTES;
use malbox_plugin_core::failure::FailureCode;
use malbox_plugin_core::jobs::PluginJobs;
use malbox_plugin_wasm::{OutputLimits, RunError, RunRequest};

use prost::Message as _;
use tokio_stream::{Stream, StreamExt as _};
use tonic::Status;
use tracing::{debug, info, warn};

use crate::discovery::types::PluginId;
use crate::manager::error::{ManagerError, Result};
use crate::manager::handle::SessionHandler;
use crate::manager::handle::{
    EventSink, OutputFormat, PluginEvent, PluginOutput, TaskObservers, TaskProgress,
    forward_progress,
};
use crate::manager::limits::{OutputBudget, RpcLimits, sanitize_name};
use crate::manager::report_session::ReportSession;
use crate::manager::workload::Channel;
use malbox_plugin_transport::daemon::GrpcClient;
use malbox_plugin_transport::grpc::conversions::artifact_meta_from_proto;
use malbox_plugin_transport::grpc::proto::{self, ResultKind};

/// How long an rpc health check may take before the plugin counts as unresponsive.
const RPC_HEALTH_TIMEOUT: Duration = Duration::from_secs(5);

impl Channel {
    /// Run one task to completion and return every output the plugin
    /// produced. `timeout` bounds the task; rpc and wasm outputs are held to
    /// `limits`.
    ///
    /// # Errors
    ///
    /// [`ManagerError::Timeout`], [`ManagerError::Crashed`],
    /// [`ManagerError::Reported`], [`ManagerError::IncompatibleApi`] (ipc
    /// handshake), [`ManagerError::ProtocolViolation`] (output limits),
    /// [`ManagerError::Transient`] (a WASM plugin asking to be retried) and
    /// [`ManagerError::ExecutionFailed`] for dispatch or transport failures.
    #[expect(
        clippy::too_many_arguments,
        reason = "the full task dispatch context; both channels need each piece"
    )]
    pub(crate) async fn execute_task(
        &mut self,
        plugin_id: &PluginId,
        task_id: i32,
        sample_path: &str,
        config: HashMap<String, String>,
        timeout: Duration,
        observers: TaskObservers,
        limits: &RpcLimits,
    ) -> Result<Vec<PluginOutput>> {
        match self {
            Self::Ipc { reactor, key } => {
                debug!(plugin = %plugin_id, task_id, key = %key, "executing task via IPC reactor");
                reactor
                    .execute_task(
                        plugin_id,
                        key,
                        task_id,
                        sample_path.to_owned(),
                        config,
                        timeout,
                        observers.progress,
                        observers.session.or_else(|| {
                            observers.reports.map(|reader| -> Arc<dyn SessionHandler> {
                                Arc::new(ReportSession(reader))
                            })
                        }),
                    )
                    .await
            }
            Self::Rpc(client) => {
                debug!(plugin = %plugin_id, task_id, "executing task via gRPC");
                let mut budget = OutputBudget::new(plugin_id, limits);
                tokio::time::timeout(timeout, async {
                    let mut stream = client
                        .execute_task(task_id, sample_path.to_owned(), config)
                        .await
                        .map_err(|e| {
                            ManagerError::ExecutionFailed(plugin_id.clone(), e.to_string())
                        })?;
                    let (mut outputs, pending_refs) =
                        collect_stream(plugin_id, &mut stream, observers, &mut budget).await?;
                    for pull in pending_refs {
                        let output = &mut outputs[pull.index];
                        output.data = pull_result_chunks(
                            client,
                            plugin_id,
                            pull,
                            &output.result_name,
                            &mut budget,
                        )
                        .await?;
                    }
                    Ok(outputs)
                })
                .await
                .map_err(|_| ManagerError::Timeout(plugin_id.clone()))?
            }
            Self::Wasm(component) => {
                debug!(plugin = %plugin_id, task_id, "executing task in wasm component");
                let progress = observers.progress.map(|sink| {
                    let forward: Arc<dyn Fn(f64, String) + Send + Sync> =
                        Arc::new(move |progress, message| sink(TaskProgress { progress, message }));
                    forward
                });
                let req = RunRequest {
                    task_id,
                    sample_path: PathBuf::from(sample_path),
                    config,
                    timeout,
                    progress,
                    reports: observers.reports,
                    limits: OutputLimits {
                        max_output_bytes: limits.max_output_bytes,
                        max_task_bytes: limits.max_task_bytes,
                        max_outputs: limits.max_outputs,
                    },
                };
                let outputs = component.run(req).await.map_err(|e| match e {
                    RunError::Timeout => ManagerError::Timeout(plugin_id.clone()),
                    RunError::Transient { after, reason } => {
                        ManagerError::Transient(plugin_id.clone(), after, reason)
                    }
                    RunError::Failed(message) => {
                        ManagerError::Reported(plugin_id.clone(), FailureCode::PluginError, message)
                    }
                    RunError::Violation(message) => {
                        ManagerError::ProtocolViolation(plugin_id.clone(), message)
                    }
                    other => ManagerError::ExecutionFailed(plugin_id.clone(), other.to_string()),
                })?;
                Ok(outputs.into_iter().map(wasm_output).collect())
            }
        }
    }

    /// Whether the plugin answers on its channel. Always `true` for ipc,
    /// whose liveness is the workload's concern, and for wasm, which runs
    /// only during a task; a health check bounded by five seconds for rpc.
    pub(crate) async fn check_responsive(&mut self) -> bool {
        match self {
            Self::Ipc { .. } | Self::Wasm(_) => true,
            Self::Rpc(client) => matches!(
                tokio::time::timeout(RPC_HEALTH_TIMEOUT, client.health_check()).await,
                Ok(Ok(_))
            ),
        }
    }
}

fn output_format(format: i32) -> OutputFormat {
    match proto::ResultFormat::try_from(format) {
        Ok(proto::ResultFormat::Json) => OutputFormat::Json,
        _ => OutputFormat::Bytes,
    }
}

/// Hand a `SESSION_EVENT` frame to `sink`. An event whose payload plus kind
/// exceeds [`MAX_SESSION_EVENT_BYTES`] is logged and dropped; one that is not
/// JSON is delivered with `Null` data.
fn forward_session_event(
    sink: Option<&EventSink>,
    plugin_id: &PluginId,
    result: proto::TaskResult,
) {
    let bytes = result.data.len().saturating_add(result.result_name.len());
    if bytes > MAX_SESSION_EVENT_BYTES {
        warn!(
            plugin = %plugin_id,
            task_id = result.task_id,
            kind = %result.result_name,
            bytes,
            "dropping oversized session event"
        );
    } else if let Some(sink) = sink {
        sink(PluginEvent {
            data: serde_json::from_slice(&result.data).unwrap_or(serde_json::Value::Null),
            kind: result.result_name,
        });
    }
}

/// Reserve the original stream position: per-job artifact limits are applied
/// in emission order, even when a stashed bundle precedes an inline result.
#[derive(Debug)]
struct PendingPull {
    index: usize,
    handle: String,
    size_bytes: u64,
}

/// Consume an rpc task stream until the final marker, then pull files by index.
async fn collect_stream<S>(
    plugin_id: &PluginId,
    stream: &mut S,
    observers: TaskObservers,
    budget: &mut OutputBudget<'_>,
) -> Result<(Vec<PluginOutput>, Vec<PendingPull>)>
where
    S: Stream<Item = std::result::Result<proto::TaskResult, Status>> + Unpin,
{
    let TaskObservers {
        mut ready,
        progress,
        events,
        session: _,
        reports: _,
    } = observers;
    let mut outputs = Vec::new();
    let mut pending_refs = Vec::new();

    loop {
        let result = match stream.next().await {
            Some(Ok(result)) => result,
            Some(Err(status)) => {
                return Err(ManagerError::ExecutionFailed(
                    plugin_id.clone(),
                    format!("gRPC stream error: {status}"),
                ));
            }
            None => {
                debug!(plugin = %plugin_id, "task stream ended without final marker");
                return Err(ManagerError::Crashed(plugin_id.clone()));
            }
        };
        let kind = ResultKind::try_from(result.kind).unwrap_or(ResultKind::Result);
        let is_final = result.is_final;

        match kind {
            ResultKind::Progress => {
                budget.check_progress(result.data.len())?;
                forward_progress(progress.as_ref(), plugin_id, result.task_id, &result.data);
            }
            ResultKind::Ready => {
                debug!(plugin = %plugin_id, task_id = result.task_id, "plugin signaled ready");
                if let Some(tx) = ready.take() {
                    let _ = tx.send(Ok(ready_jobs(plugin_id, &result.data)));
                }
            }
            ResultKind::Event => {
                debug!(plugin = %plugin_id, task_id = result.task_id, "dropping event message from task stream");
            }
            ResultKind::SessionEvent => {
                forward_session_event(events.as_ref(), plugin_id, result);
            }
            ResultKind::Result => {
                info!(
                    plugin = %plugin_id,
                    task_id = result.task_id,
                    result_name = %result.result_name,
                    data_len = result.data.len(),
                    is_final,
                    "received inline task result"
                );
                if !result.result_name.is_empty() {
                    let name = sanitize_name(&result.result_name);
                    budget.count_output()?;
                    budget.charge(&name, 0, result.data.len())?;
                    outputs.push(PluginOutput {
                        format: output_format(result.format),
                        artifact: result.artifact.as_ref().and_then(artifact_meta_from_proto),
                        log: result.log,
                        result_name: name,
                        data: result.data,
                    });
                }
            }
            ResultKind::ResultRef => {
                let (output, pull) = pending_result(plugin_id, &result, outputs.len(), budget)?;
                pending_refs.push(pull);
                outputs.push(output);
            }
            ResultKind::Error => {
                let message = String::from_utf8_lossy(&result.data).into_owned();
                // A guest plugin that fails before READY sends this instead.
                if let Some(tx) = ready.take() {
                    let _ = tx.send(Err(message.clone()));
                }
                let code = FailureCode::from_wire(&result.result_name);
                return Err(ManagerError::Reported(plugin_id.clone(), code, message));
            }
        }

        if is_final {
            return Ok((outputs, pending_refs));
        }
    }
}

/// A WASM plugin's output. WASM plugins push no logs.
fn wasm_output(o: malbox_plugin_wasm::Output) -> PluginOutput {
    PluginOutput {
        result_name: if o.artifact.is_some() {
            sanitize_name(&o.name)
        } else {
            o.name
        },
        data: o.data,
        format: if o.json {
            OutputFormat::Json
        } else {
            OutputFormat::Bytes
        },
        artifact: o.artifact,
        log: false,
    }
}

/// The jobs a READY message reports; none when it carries no payload or an
/// undecodable one.
fn ready_jobs(plugin_id: &PluginId, data: &[u8]) -> PluginJobs {
    if data.is_empty() {
        return PluginJobs::default();
    }
    serde_json::from_slice(data).unwrap_or_else(|e| {
        warn!(plugin = %plugin_id, error = %e, "invalid READY payload");
        PluginJobs::default()
    })
}

fn pending_result(
    plugin_id: &PluginId,
    result: &proto::TaskResult,
    index: usize,
    budget: &mut OutputBudget<'_>,
) -> Result<(PluginOutput, PendingPull)> {
    let reference = proto::ResultRef::decode(result.data.as_slice()).map_err(|e| {
        ManagerError::ExecutionFailed(
            plugin_id.clone(),
            format!("failed to decode ResultRef: {e}"),
        )
    })?;
    let result_name = sanitize_name(&reference.result_name);
    budget.count_output()?;
    budget.check_announced(&result_name, reference.size_bytes)?;
    info!(
        plugin = %plugin_id,
        task_id = result.task_id,
        handle = %reference.handle,
        result_name = %result_name,
        size_bytes = reference.size_bytes,
        "received result ref (will pull after stream completes)"
    );
    let output = PluginOutput {
        result_name,
        data: Vec::new(),
        format: output_format(reference.format),
        artifact: reference
            .artifact
            .as_ref()
            .and_then(artifact_meta_from_proto),
        log: reference.log,
    };
    let pull = PendingPull {
        index,
        handle: reference.handle,
        size_bytes: reference.size_bytes,
    };
    Ok((output, pull))
}

/// Pull one stashed result, charging every chunk to `budget`.
async fn pull_result_chunks(
    client: &mut GrpcClient,
    plugin_id: &PluginId,
    pull: PendingPull,
    name: &str,
    budget: &mut OutputBudget<'_>,
) -> Result<Vec<u8>> {
    let mut stream = client.pull_result(pull.handle).await.map_err(|e| {
        ManagerError::ExecutionFailed(
            plugin_id.clone(),
            format!("pull_result RPC for '{name}' failed: {e}"),
        )
    })?;

    // The announced size is a peer-chosen hint: never preallocate past the cap.
    let capacity = pull.size_bytes.min(budget.max_output_bytes());
    let mut buf: Vec<u8> = Vec::with_capacity(usize::try_from(capacity).unwrap_or(0));
    loop {
        match stream.message().await {
            Ok(Some(chunk)) => {
                budget.charge(name, buf.len(), chunk.data.len())?;
                buf.extend_from_slice(&chunk.data);
                if chunk.is_last {
                    break;
                }
            }
            Ok(None) => break,
            Err(status) => {
                return Err(ManagerError::ExecutionFailed(
                    plugin_id.clone(),
                    format!("pull_result stream error for '{name}': {status}"),
                ));
            }
        }
    }

    info!(
        plugin = %plugin_id,
        result_name = %name,
        bytes = buf.len(),
        "pulled stashed result"
    );

    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_plugin_transport::daemon::{GuestClientTls, GuestEndpoint};
    use malbox_plugin_transport::plugin::{
        LogEntryStream, PluginService, PluginServiceServer, ResultChunkStream, TaskResultStream,
        guest_server_tls,
    };
    use tokio::sync::oneshot;
    use tonic::{Request, Response};

    const LIMITS: RpcLimits = RpcLimits {
        max_output_bytes: 8,
        max_task_bytes: 12,
        max_outputs: 4,
        max_progress_bytes: 16,
    };

    #[test]
    fn ready_jobs_decodes_the_payload_and_falls_back_to_none() {
        let id = PluginId::new("mon");
        assert!(ready_jobs(&id, b"").jobs.is_empty(), "no payload, no jobs");
        assert_eq!(
            ready_jobs(&id, br#"{"jobs":["create_process"]}"#).jobs,
            std::collections::BTreeSet::from([malbox_plugin_core::jobs::PluginJob::CreateProcess])
        );
        assert!(
            ready_jobs(&id, b"\xffnot json").jobs.is_empty(),
            "an undecodable payload reports no jobs"
        );
    }

    /// A non-final inline result.
    fn result(name: &str, data: &[u8]) -> proto::TaskResult {
        proto::TaskResult {
            task_id: 1,
            result_name: name.into(),
            data: data.to_vec(),
            kind: ResultKind::Result.into(),
            ..Default::default()
        }
    }

    /// The final message of a task that failed with `code`.
    fn task_error(code: &str, message: &str) -> proto::TaskResult {
        proto::TaskResult {
            task_id: 1,
            result_name: code.into(),
            data: message.as_bytes().to_vec(),
            kind: ResultKind::Error.into(),
            is_final: true,
            ..Default::default()
        }
    }

    async fn collect(
        messages: Vec<proto::TaskResult>,
    ) -> Result<(Vec<PluginOutput>, Vec<PendingPull>)> {
        let id = PluginId::new("p");
        let mut budget = OutputBudget::new(&id, &LIMITS);
        let mut stream = tokio_stream::iter(messages.into_iter().map(Ok));
        collect_stream(&id, &mut stream, TaskObservers::default(), &mut budget).await
    }

    #[tokio::test]
    async fn session_event_frames_reach_the_sink() {
        let event = |name: &str, data: Vec<u8>| proto::TaskResult {
            task_id: 1,
            result_name: name.into(),
            data,
            kind: ResultKind::SessionEvent.into(),
            ..Default::default()
        };
        let last = proto::TaskResult {
            is_final: true,
            ..Default::default()
        };
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let observers = TaskObservers {
            events: Some(Arc::new(move |e| {
                sink.lock().expect("sink poisoned").push(e);
            })),
            ..TaskObservers::default()
        };
        let id = PluginId::new("p");
        let mut budget = OutputBudget::new(&id, &LIMITS);
        let mut stream = tokio_stream::iter(
            [
                event("window.opened", br#"{"title":"Setup"}"#.to_vec()),
                event("garbled", b"not json".to_vec()),
                // The payload alone fits; payload plus kind does not.
                event("huge", vec![b' '; MAX_SESSION_EVENT_BYTES - 1]),
                last,
            ]
            .map(Ok),
        );
        let (outputs, refs) = collect_stream(&id, &mut stream, observers, &mut budget)
            .await
            .unwrap();
        assert!(outputs.is_empty() && refs.is_empty());
        assert_eq!(
            *seen.lock().expect("sink poisoned"),
            vec![
                PluginEvent {
                    kind: "window.opened".into(),
                    data: serde_json::json!({"title": "Setup"}),
                },
                PluginEvent {
                    kind: "garbled".into(),
                    data: serde_json::Value::Null,
                },
            ]
        );
    }

    #[tokio::test]
    async fn an_error_in_place_of_ready_answers_the_ready_observer() {
        let (tx, rx) = oneshot::channel();
        let observers = TaskObservers {
            ready: Some(tx),
            ..TaskObservers::default()
        };
        let error = task_error("configuration", "analyzer did not arm");
        let id = PluginId::new("cape");
        let mut budget = OutputBudget::new(&id, &LIMITS);
        let mut stream = tokio_stream::iter([Ok(error)]);
        let err = collect_stream(&id, &mut stream, observers, &mut budget)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                ManagerError::Reported(_, FailureCode::Configuration, m)
                    if m == "analyzer did not arm"
            ),
            "{err:?}"
        );
        assert_eq!(
            rx.await.expect("ready answered"),
            Err("analyzer did not arm".to_string())
        );
    }

    #[tokio::test]
    async fn an_error_without_a_known_code_is_a_plugin_error() {
        for name in ["", "report"] {
            let err = collect(vec![task_error(name, "boom")]).await.unwrap_err();
            assert!(
                matches!(
                    &err,
                    ManagerError::Reported(_, FailureCode::PluginError, m) if m == "boom"
                ),
                "{name:?}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn oversized_output_is_a_protocol_violation() {
        let err = collect(vec![result("big", &[0; 9])]).await.unwrap_err();
        assert!(
            matches!(&err, ManagerError::ProtocolViolation(_, m) if m == "output 'big' exceeds 8 bytes"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn outputs_over_the_task_cap_are_a_protocol_violation() {
        let err = collect(vec![result("a", &[0; 8]), result("b", &[0; 8])])
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ManagerError::ProtocolViolation(_, m) if m == "task output exceeds 12 bytes"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn oversized_announced_ref_is_a_protocol_violation() {
        let reference = proto::ResultRef {
            handle: "h".into(),
            result_name: "dump".into(),
            size_bytes: 9,
            ..Default::default()
        };
        let msg = proto::TaskResult {
            kind: ResultKind::ResultRef.into(),
            data: reference.encode_to_vec(),
            is_final: true,
            ..Default::default()
        };
        let err = collect(vec![msg]).await.unwrap_err();
        assert!(matches!(err, ManagerError::ProtocolViolation(..)), "{err}");
    }

    #[tokio::test]
    async fn inline_names_are_sanitised() {
        let last = proto::TaskResult {
            is_final: true,
            ..result("../x\n", b"ok")
        };
        let (outputs, refs) = collect(vec![last]).await.unwrap();
        assert!(refs.is_empty());
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].result_name, "..x");
        assert_eq!(outputs[0].data, b"ok");
        assert!(!outputs[0].log);
    }

    #[tokio::test]
    async fn log_flag_survives_inline_results_and_refs() {
        let reference = proto::ResultRef {
            handle: "h".into(),
            result_name: "analysis.log".into(),
            size_bytes: 4,
            log: true,
            ..Default::default()
        };
        let (outputs, pulls) = collect(vec![
            proto::TaskResult {
                log: true,
                ..result("status", b"{}")
            },
            proto::TaskResult {
                kind: ResultKind::ResultRef.into(),
                data: reference.encode_to_vec(),
                is_final: true,
                ..Default::default()
            },
        ])
        .await
        .unwrap();
        assert_eq!(pulls.len(), 1);
        assert_eq!(outputs[0].result_name, "status");
        assert!(outputs[0].log);
        assert_eq!(outputs[1].result_name, "analysis.log");
        assert!(outputs[1].log);
    }

    #[tokio::test]
    async fn stashed_bundle_keeps_priority_over_later_inline_results() {
        let bundle = proto::ResultRef {
            handle: "bundle".into(),
            result_name: "logs.mbxcape".into(),
            size_bytes: 5,
            ..Default::default()
        };
        let (outputs, pulls) = collect(vec![
            proto::TaskResult {
                kind: ResultKind::ResultRef.into(),
                data: bundle.encode_to_vec(),
                ..Default::default()
            },
            proto::TaskResult {
                is_final: true,
                ..result("status", b"ok")
            },
        ])
        .await
        .unwrap();
        assert_eq!(outputs[0].result_name, "logs.mbxcape");
        assert_eq!(pulls[0].index, 0);
        assert_eq!(outputs[1].data, b"ok");
    }

    /// Announces one stashed result, then never sends a chunk of it.
    struct StalledPull;

    #[tonic::async_trait]
    impl PluginService for StalledPull {
        type ExecuteTaskStream = TaskResultStream;
        type StreamLogsStream = LogEntryStream;
        type PullResultStream = ResultChunkStream;

        async fn initialize(
            &self,
            _: Request<proto::InitializeRequest>,
        ) -> std::result::Result<Response<proto::InitializeResponse>, Status> {
            Err(Status::unimplemented("initialize"))
        }
        async fn health_check(
            &self,
            _: Request<proto::HealthCheckRequest>,
        ) -> std::result::Result<Response<proto::HealthCheckResponse>, Status> {
            Err(Status::unimplemented("health_check"))
        }
        async fn shutdown(
            &self,
            _: Request<proto::ShutdownRequest>,
        ) -> std::result::Result<Response<proto::ShutdownResponse>, Status> {
            Err(Status::unimplemented("shutdown"))
        }
        async fn execute_task(
            &self,
            _: Request<proto::TaskRequest>,
        ) -> std::result::Result<Response<Self::ExecuteTaskStream>, Status> {
            let reference = proto::ResultRef {
                handle: "h".into(),
                result_name: "dump".into(),
                ..Default::default()
            };
            let msg = proto::TaskResult {
                kind: ResultKind::ResultRef.into(),
                data: reference.encode_to_vec(),
                is_final: true,
                ..Default::default()
            };
            Ok(Response::new(Box::pin(tokio_stream::once(Ok(msg)))))
        }
        async fn stop_task(
            &self,
            _: Request<proto::StopTaskRequest>,
        ) -> std::result::Result<Response<proto::StopTaskResponse>, Status> {
            Err(Status::unimplemented("stop_task"))
        }
        async fn stream_logs(
            &self,
            _: Request<proto::LogStreamRequest>,
        ) -> std::result::Result<Response<Self::StreamLogsStream>, Status> {
            Err(Status::unimplemented("stream_logs"))
        }
        async fn pull_result(
            &self,
            _: Request<proto::PullResultRequest>,
        ) -> std::result::Result<Response<Self::PullResultStream>, Status> {
            Ok(Response::new(Box::pin(tokio_stream::pending())))
        }
        async fn deliver_event(
            &self,
            _: Request<proto::PluginEvent>,
        ) -> std::result::Result<Response<proto::DeliverEventResponse>, Status> {
            Ok(Response::new(proto::DeliverEventResponse {}))
        }
        async fn sample_created(
            &self,
            _: Request<proto::SampleCreatedRequest>,
        ) -> std::result::Result<Response<proto::SampleCreatedResponse>, Status> {
            Err(Status::unimplemented("sample_created"))
        }
        async fn launch(
            &self,
            _: Request<proto::LaunchRequest>,
        ) -> std::result::Result<Response<proto::LaunchResponse>, Status> {
            Err(Status::unimplemented("launch"))
        }
        async fn resume_sample(
            &self,
            _: Request<proto::ResumeSampleRequest>,
        ) -> std::result::Result<Response<proto::ResumeSampleResponse>, Status> {
            Err(Status::unimplemented("resume_sample"))
        }
    }

    #[tokio::test]
    async fn stalled_result_pull_times_out() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pki = malbox_guest::pki::GuestPki::load_or_create(dir.path()).expect("guest CA");
        let cert = pki.issue_guest_server("guest.test").expect("server cert");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("listener address");
        let router = tonic::transport::Server::builder()
            .tls_config(guest_server_tls(
                pki.ca_pem(),
                &cert.cert_pem,
                &cert.key_pem,
            ))
            .expect("server TLS")
            .add_service(PluginServiceServer::new(StalledPull));
        let server = tokio::spawn(
            router.serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
        );
        let daemon = pki.daemon_cert();
        let client = GrpcClient::connect(
            &GuestEndpoint {
                addr,
                server_name: "guest.test".to_string(),
            },
            &GuestClientTls::from_pem(pki.ca_pem(), &daemon.cert_pem, &daemon.key_pem),
        )
        .await
        .expect("client over mTLS");
        let mut channel = Channel::Rpc(client);

        let id = PluginId::new("p");
        let task = channel.execute_task(
            &id,
            1,
            "/sample",
            HashMap::new(),
            Duration::from_millis(200),
            TaskObservers::default(),
            &LIMITS,
        );
        let err = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the task timeout bounds the result pull")
            .unwrap_err();
        assert!(matches!(err, ManagerError::Timeout(_)), "{err}");
        server.abort();
    }
}
