//! Integration tests for the daemon gRPC client against an in-process guest
//! plugin server, including the mutual-TLS handshake in both directions.

use malbox_guest::pki::GuestPki;
use malbox_plugin_core::api::{ApiVersion, PLUGIN_API, check_compatible};
use malbox_plugin_transport::daemon::{GrpcClient, GuestClientTls, GuestEndpoint, LogReplay};
use malbox_plugin_transport::grpc::proto;
use malbox_plugin_transport::grpc::proto::plugin_service_client::PluginServiceClient;
use malbox_plugin_transport::plugin::{
    FileChunkStream, GuestAgentService, GuestAgentServiceServer, LogEntryStream, PluginService,
    PluginServiceServer, ResultChunkStream, TaskResultStream, guest_server_tls,
};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tonic::{Request, Response, Status};

struct TestHandler {
    /// Simple in-memory stash for `pull_result` integration tests.
    stash: Mutex<HashMap<String, Vec<u8>>>,
    /// Every `SampleCreated` request received.
    created: Mutex<Vec<proto::SampleCreatedRequest>>,
}

impl TestHandler {
    fn new() -> Self {
        Self {
            stash: Mutex::new(HashMap::new()),
            created: Mutex::new(Vec::new()),
        }
    }
}

#[tonic::async_trait]
impl PluginService for TestHandler {
    type ExecuteTaskStream = TaskResultStream;
    type StreamLogsStream = LogEntryStream;
    type PullResultStream = ResultChunkStream;

    async fn initialize(
        &self,
        request: Request<proto::InitializeRequest>,
    ) -> Result<Response<proto::InitializeResponse>, Status> {
        let req = request.into_inner();
        if req.plugin_id > 0 {
            Ok(Response::new(proto::InitializeResponse {
                success: true,
                error_message: String::new(),
                // Echo the host's API back, as a matching guest would.
                plugin_api_major: req.host_api_major,
                plugin_api_minor: req.host_api_minor,
            }))
        } else {
            Ok(Response::new(proto::InitializeResponse {
                success: false,
                error_message: "invalid plugin ID".to_string(),
                // A guest that never fills in its API announces 0.0.
                plugin_api_major: 0,
                plugin_api_minor: 0,
            }))
        }
    }

    async fn health_check(
        &self,
        _request: Request<proto::HealthCheckRequest>,
    ) -> Result<Response<proto::HealthCheckResponse>, Status> {
        Ok(Response::new(proto::HealthCheckResponse {
            ready: true,
            reason: String::new(),
        }))
    }

    async fn shutdown(
        &self,
        _request: Request<proto::ShutdownRequest>,
    ) -> Result<Response<proto::ShutdownResponse>, Status> {
        Ok(Response::new(proto::ShutdownResponse {
            acknowledged: true,
        }))
    }

    async fn stop_task(
        &self,
        _request: Request<proto::StopTaskRequest>,
    ) -> Result<Response<proto::StopTaskResponse>, Status> {
        Ok(Response::new(proto::StopTaskResponse {
            acknowledged: false,
        }))
    }

    async fn execute_task(
        &self,
        request: Request<proto::TaskRequest>,
    ) -> Result<Response<Self::ExecuteTaskStream>, Status> {
        let req = request.into_inner();
        let task_id = req.task_id;
        let sample_path = req.sample_path;

        let (tx, rx) = mpsc::channel(16);

        if sample_path == "/large" {
            use prost::Message;

            // Stash a 5 MB payload keyed by a known handle.
            let handle = format!("handle-{task_id}");
            let big_payload = vec![0xAAu8; 5 * 1024 * 1024];
            self.stash
                .lock()
                .expect("stash mutex poisoned")
                .insert(handle.clone(), big_payload);

            let ref_msg = proto::ResultRef {
                handle,
                result_name: "big".to_string(),
                format: proto::ResultFormat::Bytes.into(),
                size_bytes: 5 * 1024 * 1024,
                artifact: None,
                log: false,
            };

            tokio::spawn(async move {
                let _ = tx
                    .send(Ok(proto::TaskResult {
                        task_id,
                        result_name: String::new(),
                        data: ref_msg.encode_to_vec(),
                        format: proto::ResultFormat::Unspecified.into(),
                        is_final: false,
                        kind: proto::ResultKind::ResultRef.into(),
                        artifact: None,
                        log: false,
                    }))
                    .await;

                let _ = tx
                    .send(Ok(proto::TaskResult {
                        task_id,
                        result_name: String::new(),
                        data: vec![],
                        format: proto::ResultFormat::Unspecified.into(),
                        is_final: true,
                        kind: proto::ResultKind::Result.into(),
                        artifact: None,
                        log: false,
                    }))
                    .await;
            });
        } else {
            tokio::spawn(async move {
                let _ = tx
                    .send(Ok(proto::TaskResult {
                        task_id,
                        result_name: "partial".to_string(),
                        data: b"partial data".to_vec(),
                        format: proto::ResultFormat::Json.into(),
                        is_final: false,
                        kind: proto::ResultKind::Result.into(),
                        artifact: None,
                        log: false,
                    }))
                    .await;

                let _ = tx
                    .send(Ok(proto::TaskResult {
                        task_id,
                        result_name: "final".to_string(),
                        data: b"final data".to_vec(),
                        format: proto::ResultFormat::Bytes.into(),
                        is_final: true,
                        kind: proto::ResultKind::Result.into(),
                        artifact: None,
                        log: false,
                    }))
                    .await;
                // tx is dropped here, closing the stream
            });
        }

        let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
        Ok(Response::new(Box::pin(stream)))
    }

    async fn stream_logs(
        &self,
        _request: Request<proto::LogStreamRequest>,
    ) -> Result<Response<Self::StreamLogsStream>, Status> {
        let stream = async_stream::stream! {
            for i in 0..10_000u64 {
                yield Ok(proto::LogEntry {
                    timestamp_ns: i,
                    level: i32::from(proto::LogLevel::Info),
                    target: "test".to_string(),
                    message: format!("msg-{i}"),
                    fields: HashMap::new(),
                });
            }
        };
        Ok(Response::new(Box::pin(stream)))
    }

    async fn pull_result(
        &self,
        request: Request<proto::PullResultRequest>,
    ) -> Result<Response<Self::PullResultStream>, Status> {
        let handle = request.into_inner().handle;
        let data = self
            .stash
            .lock()
            .expect("stash mutex poisoned")
            .remove(&handle);

        match data {
            None => Err(Status::not_found(format!("unknown handle: {handle}"))),
            Some(bytes) => {
                let stream = async_stream::stream! {
                    let chunk_size = 64 * 1024;
                    let mut index = 0u32;
                    let mut offset = 0usize;
                    while offset < bytes.len() {
                        let end = (offset + chunk_size).min(bytes.len());
                        let is_last = end == bytes.len();
                        yield Ok(proto::ResultChunk {
                            data: bytes[offset..end].to_vec(),
                            index,
                            is_last,
                        });
                        index += 1;
                        offset = end;
                    }
                };
                Ok(Response::new(Box::pin(stream)))
            }
        }
    }

    async fn deliver_event(
        &self,
        _request: Request<proto::PluginEvent>,
    ) -> Result<Response<proto::DeliverEventResponse>, Status> {
        Ok(Response::new(proto::DeliverEventResponse {}))
    }

    async fn sample_created(
        &self,
        request: Request<proto::SampleCreatedRequest>,
    ) -> Result<Response<proto::SampleCreatedResponse>, Status> {
        self.created
            .lock()
            .expect("created mutex poisoned")
            .push(request.into_inner());
        Ok(Response::new(proto::SampleCreatedResponse {}))
    }

    async fn launch(
        &self,
        request: Request<proto::LaunchRequest>,
    ) -> Result<Response<proto::LaunchResponse>, Status> {
        let spec: serde_json::Value = serde_json::from_str(&request.get_ref().spec_json)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        Ok(Response::new(proto::LaunchResponse {
            pid: 4242,
            suspended: spec["suspended"] == true,
        }))
    }

    async fn resume_sample(
        &self,
        _request: Request<proto::ResumeSampleRequest>,
    ) -> Result<Response<proto::ResumeSampleResponse>, Status> {
        Ok(Response::new(proto::ResumeSampleResponse {}))
    }
}

#[tonic::async_trait]
impl GuestAgentService for TestHandler {
    type PullFileStream = FileChunkStream;

    async fn push_file(
        &self,
        _request: Request<tonic::Streaming<proto::FileChunk>>,
    ) -> Result<Response<proto::FileTransferResponse>, Status> {
        Ok(Response::new(proto::FileTransferResponse {
            success: true,
            error_message: String::new(),
        }))
    }

    async fn pull_file(
        &self,
        _request: Request<proto::PullFileRequest>,
    ) -> Result<Response<Self::PullFileStream>, Status> {
        let stream = async_stream::stream! {
            yield Ok(proto::FileChunk {
                path: String::new(),
                data: b"test file contents".to_vec(),
                is_last: true,
                executable: false,
            });
        };
        Ok(Response::new(Box::pin(stream)))
    }

    async fn execute_command(
        &self,
        request: Request<proto::ExecRequest>,
    ) -> Result<Response<proto::ExecResponse>, Status> {
        let req = request.into_inner();
        Ok(Response::new(proto::ExecResponse {
            exit_code: Some(0),
            stdout: format!("ran: {}", req.command).into_bytes(),
            stderr: vec![],
            pid: None,
        }))
    }

    async fn create_process(
        &self,
        _request: Request<proto::CreateProcessRequest>,
    ) -> Result<Response<proto::LaunchResponse>, Status> {
        Ok(Response::new(proto::LaunchResponse {
            pid: 42,
            suspended: true,
        }))
    }

    async fn resume_process(
        &self,
        _request: Request<proto::ProcessRequest>,
    ) -> Result<Response<proto::ProcessResponse>, Status> {
        Ok(Response::new(proto::ProcessResponse {}))
    }

    async fn wait_process(
        &self,
        _request: Request<proto::WaitProcessRequest>,
    ) -> Result<Response<proto::WaitProcessResponse>, Status> {
        Ok(Response::new(proto::WaitProcessResponse {
            exited: true,
            exit_code: Some(0),
        }))
    }

    async fn kill_process(
        &self,
        _request: Request<proto::ProcessRequest>,
    ) -> Result<Response<proto::ProcessResponse>, Status> {
        Ok(Response::new(proto::ProcessResponse {}))
    }

    async fn remove_file(
        &self,
        _request: Request<proto::RemoveFileRequest>,
    ) -> Result<Response<proto::FileTransferResponse>, Status> {
        Ok(Response::new(proto::FileTransferResponse {
            success: true,
            error_message: String::new(),
        }))
    }

    async fn get_folders(
        &self,
        _request: Request<proto::GetFoldersRequest>,
    ) -> Result<Response<proto::GetFoldersResponse>, Status> {
        Ok(Response::new(proto::GetFoldersResponse::default()))
    }

    async fn list_processes(
        &self,
        _request: Request<proto::ListProcessesRequest>,
    ) -> Result<Response<proto::ListProcessesResponse>, Status> {
        Ok(Response::new(proto::ListProcessesResponse::default()))
    }
}

/// A guest CA in a temporary directory.
struct TestPki {
    pki: GuestPki,
    _dir: tempfile::TempDir,
}

impl TestPki {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("create temp dir");
        let pki = GuestPki::load_or_create(dir.path()).expect("create guest CA");
        Self { pki, _dir: dir }
    }

    /// The daemon's client credentials from this CA.
    fn client_tls(&self) -> GuestClientTls {
        let daemon = self.pki.daemon_cert();
        GuestClientTls::from_pem(self.pki.ca_pem(), &daemon.cert_pem, &daemon.key_pem)
    }

    /// Server TLS for `machine`, trusting clients from `client_ca`.
    fn server_tls(&self, machine: &str, client_ca: &str) -> tonic::transport::ServerTlsConfig {
        let cert = self
            .pki
            .issue_guest_server(machine)
            .expect("issue server cert");
        guest_server_tls(client_ca, &cert.cert_pem, &cert.key_pem)
    }
}

const MACHINE: &str = "win10.guest.test";

/// Serve a fresh [`TestHandler`] over `tls` on an ephemeral localhost port.
async fn spawn_server(tls: tonic::transport::ServerTlsConfig) -> SocketAddr {
    spawn_handler(Arc::new(TestHandler::new()), tls).await
}

/// Serve `handler` over `tls` on an ephemeral localhost port.
async fn spawn_handler(
    handler: Arc<TestHandler>,
    tls: tonic::transport::ServerTlsConfig,
) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("listener has a local address");
    let router = tonic::transport::Server::builder()
        .tls_config(tls)
        .expect("valid server TLS config")
        .add_service(PluginServiceServer::from_arc(Arc::clone(&handler)))
        .add_service(GuestAgentServiceServer::from_arc(handler));
    tokio::spawn(async move {
        router
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .expect("test gRPC server failed");
    });
    addr
}

fn endpoint(addr: SocketAddr, machine: &str) -> GuestEndpoint {
    GuestEndpoint {
        addr,
        server_name: machine.to_string(),
    }
}

/// Connect and run one health check, so handshake failures surface either
/// at connect or at the first RPC (TLS 1.3 reports client-auth failures late).
async fn health(endpoint: &GuestEndpoint, tls: &GuestClientTls) -> Result<(), String> {
    let mut client = GrpcClient::connect(endpoint, tls)
        .await
        .map_err(|e| e.to_string())?;
    client
        .health_check()
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

async fn setup() -> GrpcClient {
    let pki = TestPki::new();
    let addr = spawn_server(pki.server_tls(MACHINE, pki.pki.ca_pem())).await;
    GrpcClient::connect(&endpoint(addr, MACHINE), &pki.client_tls())
        .await
        .expect("client should connect")
}

#[tokio::test]
async fn mtls_accepts_daemon_client() {
    let pki = TestPki::new();
    let addr = spawn_server(pki.server_tls(MACHINE, pki.pki.ca_pem())).await;
    health(&endpoint(addr, MACHINE), &pki.client_tls())
        .await
        .expect("daemon client with a CA-issued cert should be accepted");
}

#[tokio::test]
async fn mtls_rejects_client_without_certificate() {
    let pki = TestPki::new();
    let addr = spawn_server(pki.server_tls(MACHINE, pki.pki.ca_pem())).await;
    let tls = tonic::transport::ClientTlsConfig::new()
        .ca_certificate(tonic::transport::Certificate::from_pem(pki.pki.ca_pem()))
        .domain_name(MACHINE);
    let result = async {
        let channel = tonic::transport::Endpoint::from_shared(format!("https://{addr}"))?
            .tls_config(tls)?
            .connect()
            .await?;
        PluginServiceClient::new(channel)
            .health_check(proto::HealthCheckRequest {})
            .await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    }
    .await;
    assert!(result.is_err(), "client without a certificate was accepted");
}

#[tokio::test]
async fn mtls_rejects_client_from_other_ca() {
    let pki = TestPki::new();
    let other = TestPki::new();
    let addr = spawn_server(pki.server_tls(MACHINE, pki.pki.ca_pem())).await;
    let daemon = other.pki.daemon_cert();
    let tls = GuestClientTls::from_pem(pki.pki.ca_pem(), &daemon.cert_pem, &daemon.key_pem);
    let result = health(&endpoint(addr, MACHINE), &tls).await;
    assert!(result.is_err(), "client cert from another CA was accepted");
}

#[tokio::test]
async fn mtls_rejects_server_cert_as_client() {
    let pki = TestPki::new();
    let addr = spawn_server(pki.server_tls(MACHINE, pki.pki.ca_pem())).await;
    let server = pki
        .pki
        .issue_guest_server(MACHINE)
        .expect("issue server cert");
    let tls = GuestClientTls::from_pem(pki.pki.ca_pem(), &server.cert_pem, &server.key_pem);
    let result = health(&endpoint(addr, MACHINE), &tls).await;
    assert!(
        result.is_err(),
        "server-auth-only certificate was accepted as a client certificate"
    );
}

#[tokio::test]
async fn client_rejects_server_issued_for_other_machine() {
    let pki = TestPki::new();
    let addr = spawn_server(pki.server_tls("other.guest.test", pki.pki.ca_pem())).await;
    let err = health(&endpoint(addr, MACHINE), &pki.client_tls())
        .await
        .expect_err("server cert for another machine was accepted");
    assert_ne!(err, "");
}

#[tokio::test]
async fn client_rejects_server_from_other_ca() {
    let pki = TestPki::new();
    let other = TestPki::new();
    let addr = spawn_server(other.server_tls(MACHINE, pki.pki.ca_pem())).await;
    let result = health(&endpoint(addr, MACHINE), &pki.client_tls()).await;
    assert!(result.is_err(), "server cert from another CA was accepted");
}

#[tokio::test]
async fn test_initialize_success() {
    let mut client = setup().await;

    let resp = client
        .initialize(1, HashMap::new())
        .await
        .expect("initialize RPC should succeed");

    assert!(resp.success, "expected success=true");
    assert!(
        resp.error_message.is_empty(),
        "expected empty error_message"
    );
    assert_eq!(
        resp.plugin_api(),
        PLUGIN_API,
        "host must announce PLUGIN_API"
    );
    assert!(check_compatible(resp.plugin_api()).is_ok());
}

#[tokio::test]
async fn test_initialize_failure() {
    let mut client = setup().await;

    let resp = client
        .initialize(0, HashMap::new())
        .await
        .expect("initialize RPC should succeed (even on logical failure)");

    assert!(!resp.success, "expected success=false");
    assert_eq!(
        resp.error_message, "invalid plugin ID",
        "expected error_message='invalid plugin ID'"
    );
    let err = check_compatible(resp.plugin_api()).expect_err("0.0 guest must be incompatible");
    assert_eq!(err.plugin, ApiVersion::new(0, 0));
}

#[tokio::test]
async fn test_execute_task_streaming() {
    let mut client = setup().await;

    let mut stream = client
        .execute_task(42, "/samples/malware.exe".to_string(), HashMap::new())
        .await
        .expect("execute_task RPC should succeed");

    // First result: partial
    let first = stream
        .message()
        .await
        .expect("reading first message should not fail")
        .expect("first message should be Some");
    assert_eq!(first.task_id, 42);
    assert_eq!(first.result_name, "partial");
    assert_eq!(first.data, b"partial data");
    assert_eq!(first.format, i32::from(proto::ResultFormat::Json));
    assert!(!first.is_final, "first result should not be final");

    // Second result: final
    let second = stream
        .message()
        .await
        .expect("reading second message should not fail")
        .expect("second message should be Some");
    assert_eq!(second.task_id, 42);
    assert_eq!(second.result_name, "final");
    assert_eq!(second.data, b"final data");
    assert_eq!(second.format, i32::from(proto::ResultFormat::Bytes));
    assert!(second.is_final, "second result should be final");

    // Stream should end
    let end = stream
        .message()
        .await
        .expect("reading end-of-stream should not fail");
    assert!(
        end.is_none(),
        "stream should be exhausted after two results"
    );
}

#[tokio::test]
async fn test_health_check() {
    let mut client = setup().await;

    let resp = client
        .health_check()
        .await
        .expect("health_check RPC should succeed");

    assert!(resp.ready, "expected ready=true");
}

#[tokio::test]
async fn sample_created_reaches_handler() {
    let pki = TestPki::new();
    let handler = Arc::new(TestHandler::new());
    let addr = spawn_handler(
        Arc::clone(&handler),
        pki.server_tls(MACHINE, pki.pki.ca_pem()),
    )
    .await;
    let mut client = GrpcClient::connect(&endpoint(addr, MACHINE), &pki.client_tls())
        .await
        .expect("client should connect");

    client
        .sample_created(7, 1234, "sample.exe", true)
        .await
        .expect("sample_created RPC should succeed");

    assert_eq!(
        *handler.created.lock().expect("created mutex poisoned"),
        vec![proto::SampleCreatedRequest {
            task_id: 7,
            pid: 1234,
            image: "sample.exe".to_string(),
            suspended: true,
        }]
    );
}

#[tokio::test]
async fn launch_returns_pid() {
    let mut client = setup().await;
    let spec = serde_json::json!({"argv": ["sample.exe"], "suspended": true});

    let resp = client
        .launch(7, spec.to_string())
        .await
        .expect("launch RPC should succeed");
    assert_eq!((resp.pid, resp.suspended), (4242, true));

    client
        .resume_sample(7, resp.pid)
        .await
        .expect("resume_sample RPC should succeed");

    let err = client
        .launch(7, "not a spec".to_string())
        .await
        .expect_err("a malformed spec is rejected");
    assert!(err.to_string().contains("expected"), "{err}");
}

#[tokio::test]
async fn test_pull_result_streams_large_payload() {
    let mut client = setup().await;

    // Trigger the large-result path.
    let mut stream = client
        .execute_task(99, "/large".to_string(), HashMap::new())
        .await
        .expect("execute_task RPC should succeed");

    // Read the RESULT_REF.
    let ref_result = stream
        .message()
        .await
        .expect("reading first message should succeed")
        .expect("first message should be Some");
    assert_eq!(ref_result.kind, i32::from(proto::ResultKind::ResultRef));

    let ref_msg = <proto::ResultRef as prost::Message>::decode(ref_result.data.as_slice())
        .expect("decode ResultRef");
    assert_eq!(ref_msg.result_name, "big");
    assert_eq!(ref_msg.size_bytes, 5 * 1024 * 1024);

    // Read the final marker.
    let final_marker = stream
        .message()
        .await
        .expect("reading second message")
        .expect("second message should be Some");
    assert!(final_marker.is_final, "expected is_final=true");

    // Pull the big payload via the separate RPC.
    let mut chunk_stream = client
        .pull_result(ref_msg.handle.clone())
        .await
        .expect("pull_result RPC should succeed");

    let mut collected = Vec::new();
    let mut seen_last = false;
    while let Some(chunk) = chunk_stream.message().await.expect("chunk read") {
        collected.extend_from_slice(&chunk.data);
        if chunk.is_last {
            seen_last = true;
            break;
        }
    }
    assert!(seen_last);
    assert_eq!(collected.len(), 5 * 1024 * 1024);
    assert!(collected.iter().all(|&b| b == 0xAA));
}

#[tokio::test]
async fn test_stream_logs_receives_all_entries_in_order() {
    let mut client = setup().await;

    let mut stream = client
        .stream_logs(LogReplay::IncludeBuffered)
        .await
        .expect("stream_logs RPC should succeed");

    let mut received: Vec<u64> = Vec::with_capacity(10_000);
    while let Some(entry) = stream.message().await.expect("stream read") {
        received.push(entry.timestamp_ns);
        if received.len() >= 10_000 {
            break;
        }
    }

    assert_eq!(received.len(), 10_000);
    for (ts, expected) in received.iter().zip(0u64..) {
        assert_eq!(*ts, expected, "entries must arrive in order with no gaps");
    }
}
