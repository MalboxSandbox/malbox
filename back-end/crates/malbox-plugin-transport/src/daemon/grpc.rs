//! gRPC client for the plugin service.
//!
//! The daemon uses `GrpcClient` to call RPC methods on a plugin's gRPC server:
//! guest plugins inside VMs over mutual TLS (the daemon presents its client
//! certificate and accepts only a server certificate issued by the guest CA
//! for the machine it is connecting to), and restricted host plugins over the
//! one unix-socket connection they dialled. All methods are async.

use crate::api::PLUGIN_API;
use crate::error::{Result, TransportError};
use crate::grpc::proto::guest_agent_service_client::GuestAgentServiceClient;
use crate::grpc::proto::plugin_service_client::PluginServiceClient;
use crate::grpc::{MAX_MESSAGE_BYTES, conversions, proto};
use crate::messages::events::Event;
use std::collections::HashMap;
#[cfg(feature = "grpc-tls")]
use std::net::SocketAddr;
#[cfg(unix)]
use std::sync::{Arc, Mutex, PoisonError};
#[cfg(feature = "grpc-tls")]
use tonic::transport::{Certificate, ClientTlsConfig, Identity};
use tonic::transport::{Channel, Endpoint};

/// Whether a guest plugin should finish in-flight work before shutting down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShutdownMode {
    /// Let in-flight tasks finish before exiting.
    Graceful,
    /// Exit immediately, abandoning in-flight tasks.
    Immediate,
}

/// Whether a log stream first replays the guest's buffered history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogReplay {
    /// Send already-buffered log entries before live ones.
    IncludeBuffered,
    /// Send only entries produced after the stream opens.
    LiveOnly,
}

/// Whether a guest command runs to completion or is detached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecMode {
    /// Wait for the command to exit and report its output.
    Wait,
    /// Spawn the command detached and return immediately.
    Background,
}

/// The daemon's mutual-TLS credentials for guest plugin connections: the
/// guest CA it verifies servers against and the client identity it presents.
#[cfg(feature = "grpc-tls")]
#[derive(Clone)]
pub struct GuestClientTls {
    ca: Certificate,
    identity: Identity,
}

#[cfg(feature = "grpc-tls")]
impl GuestClientTls {
    /// Build from PEM: the guest CA certificate, the daemon client
    /// certificate, and its private key. Parsed when a connection is made.
    pub fn from_pem(
        ca_pem: impl AsRef<[u8]>,
        cert_pem: impl AsRef<[u8]>,
        key_pem: impl AsRef<[u8]>,
    ) -> Self {
        Self {
            ca: Certificate::from_pem(ca_pem),
            identity: Identity::from_pem(cert_pem, key_pem),
        }
    }
}

#[cfg(feature = "grpc-tls")]
impl std::fmt::Debug for GuestClientTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestClientTls").finish_non_exhaustive()
    }
}

/// Where a guest plugin listens, and the DNS name its server certificate
/// must carry.
#[cfg(feature = "grpc-tls")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestEndpoint {
    /// Guest IP and plugin port.
    pub addr: SocketAddr,
    /// Expected server certificate name (the machine's guest server name).
    pub server_name: String,
}

/// Daemon-side gRPC client wrapping the generated tonic stubs.
///
/// Cloning is cheap and shares the underlying connection.
#[derive(Debug, Clone)]
pub struct GrpcClient {
    plugin: PluginServiceClient<Channel>,
    agent: GuestAgentServiceClient<Channel>,
}

impl GrpcClient {
    fn from_channel(ch: Channel) -> Self {
        Self {
            plugin: PluginServiceClient::new(ch.clone())
                .max_decoding_message_size(MAX_MESSAGE_BYTES),
            agent: GuestAgentServiceClient::new(ch).max_decoding_message_size(MAX_MESSAGE_BYTES),
        }
    }

    /// Connect to a guest plugin over mutual TLS.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcTransport`] if the credentials do not
    /// parse, the connection cannot be established, or the TLS handshake
    /// fails (e.g. the server certificate is not from the guest CA or not
    /// issued for `endpoint.server_name`).
    #[cfg(feature = "grpc-tls")]
    pub async fn connect(endpoint: &GuestEndpoint, tls: &GuestClientTls) -> Result<Self> {
        let config = ClientTlsConfig::new()
            .ca_certificate(tls.ca.clone())
            .identity(tls.identity.clone())
            .domain_name(endpoint.server_name.clone());
        let channel = Endpoint::from_shared(format!("https://{}", endpoint.addr))
            .and_then(|e| e.tls_config(config))
            .map_err(TransportError::GrpcTransport)?
            .connect()
            .await
            .map_err(TransportError::GrpcTransport)?;
        Ok(Self::from_channel(channel))
    }

    /// Build a client over an already-connected unix stream (the connection a
    /// restricted plugin dialled).
    ///
    /// The stream is used exactly once: if the connection drops, tonic cannot
    /// reconnect anywhere else and every later call fails.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcTransport`] if the HTTP/2 handshake fails.
    #[cfg(unix)]
    pub async fn from_unix_stream(stream: tokio::net::UnixStream) -> Result<Self> {
        let slot = Arc::new(Mutex::new(Some(stream)));
        let channel = Endpoint::from_static("http://malbox-plugin.invalid")
            .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
                let taken = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
                async move {
                    taken.map(hyper_util::rt::TokioIo::new).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::NotConnected,
                            "plugin connection already used",
                        )
                    })
                }
            }))
            .await
            .map_err(TransportError::GrpcTransport)?;
        Ok(Self::from_channel(channel))
    }

    /// Deliver a system-wide event to the plugin's `on_event` hook.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC fails.
    pub async fn deliver_event(&mut self, event: &Event) -> Result<()> {
        self.plugin
            .deliver_event(conversions::event_to_proto(event))
            .await
            .map_err(TransportError::GrpcStatus)?;
        Ok(())
    }

    /// Send an `InitializeRequest` announcing [`PLUGIN_API`] and return the response.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC fails.
    pub async fn initialize(
        &mut self,
        plugin_id: i32,
        config: HashMap<String, String>,
    ) -> Result<proto::InitializeResponse> {
        let request = proto::InitializeRequest {
            plugin_id,
            config,
            host_api_major: u32::from(PLUGIN_API.major),
            host_api_minor: u32::from(PLUGIN_API.minor),
        };
        let response = self
            .plugin
            .initialize(request)
            .await
            .map_err(TransportError::GrpcStatus)?;
        Ok(response.into_inner())
    }

    /// Send a `TaskRequest` and return the server-streaming response.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC fails.
    pub async fn execute_task(
        &mut self,
        task_id: i32,
        sample_path: String,
        config: HashMap<String, String>,
    ) -> Result<tonic::Streaming<proto::TaskResult>> {
        let request = proto::TaskRequest {
            task_id,
            sample_path,
            config,
        };
        let response = self
            .plugin
            .execute_task(request)
            .await
            .map_err(TransportError::GrpcStatus)?;
        Ok(response.into_inner())
    }

    /// Ask the guest plugin to stop observing the given task early.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC fails.
    pub async fn stop_task(&mut self, task_id: i32) -> Result<proto::StopTaskResponse> {
        let response = self
            .plugin
            .stop_task(proto::StopTaskRequest { task_id })
            .await
            .map_err(TransportError::GrpcStatus)?;
        Ok(response.into_inner())
    }

    /// Perform a health check against the guest plugin.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC fails.
    pub async fn health_check(&mut self) -> Result<proto::HealthCheckResponse> {
        let response = self
            .plugin
            .health_check(proto::HealthCheckRequest {})
            .await
            .map_err(TransportError::GrpcStatus)?;
        Ok(response.into_inner())
    }

    /// Request the guest plugin to shut down.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC fails.
    pub async fn shutdown(&mut self, mode: ShutdownMode) -> Result<proto::ShutdownResponse> {
        let request = proto::ShutdownRequest {
            graceful: matches!(mode, ShutdownMode::Graceful),
        };
        let response = self
            .plugin
            .shutdown(request)
            .await
            .map_err(TransportError::GrpcStatus)?;
        Ok(response.into_inner())
    }

    /// Push a file to the guest via streaming chunks.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC fails.
    pub async fn push_file(
        &mut self,
        dest: &str,
        data: Vec<u8>,
    ) -> Result<proto::FileTransferResponse> {
        let dest = dest.to_string();
        let chunks = data
            .chunks(64 * 1024)
            .enumerate()
            .map(|(i, chunk)| {
                let remaining = data.len() - (i * 64 * 1024) - chunk.len();
                proto::FileChunk {
                    path: dest.clone(),
                    data: chunk.to_vec(),
                    is_last: remaining == 0,
                }
            })
            .collect::<Vec<_>>();

        let response = self
            .agent
            .push_file(tokio_stream::iter(chunks))
            .await
            .map_err(TransportError::GrpcStatus)?;
        Ok(response.into_inner())
    }

    /// Pull a file from the guest, collecting streamed chunks.
    ///
    /// Rejects files larger than 256 MB to prevent unbounded memory growth.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC or stream fails, or
    /// [`TransportError::Grpc`] if the file exceeds the size limit.
    pub async fn pull_file(&mut self, source: &str) -> Result<Vec<u8>> {
        const MAX_FILE_SIZE: usize = 256 * 1024 * 1024;

        let request = proto::PullFileRequest {
            path: source.to_string(),
        };
        let mut stream = self
            .agent
            .pull_file(request)
            .await
            .map_err(TransportError::GrpcStatus)?
            .into_inner();

        let mut buf = Vec::new();
        while let Some(chunk) = stream.message().await.map_err(TransportError::GrpcStatus)? {
            if buf.len() + chunk.data.len() > MAX_FILE_SIZE {
                return Err(TransportError::Grpc(format!(
                    "pull_file exceeded {MAX_FILE_SIZE} byte limit for '{source}'"
                )));
            }
            buf.extend_from_slice(&chunk.data);
        }
        Ok(buf)
    }

    /// Start streaming logs from the guest plugin.
    ///
    /// Returns a streaming response of `LogEntry` messages. The stream stays
    /// open for the plugin's lifetime.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC fails.
    pub async fn stream_logs(
        &mut self,
        replay: LogReplay,
    ) -> Result<tonic::Streaming<proto::LogEntry>> {
        let request = proto::LogStreamRequest {
            include_buffered: matches!(replay, LogReplay::IncludeBuffered),
        };
        let response = self
            .plugin
            .stream_logs(request)
            .await
            .map_err(TransportError::GrpcStatus)?;
        Ok(response.into_inner())
    }

    /// Pull a stashed large result from the guest plugin by handle.
    ///
    /// Returns a streaming response of `ResultChunk` messages. The caller
    /// concatenates `chunk.data` in `index` order until a chunk with
    /// `is_last == true` is received.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC fails.
    pub async fn pull_result(
        &mut self,
        handle: String,
    ) -> Result<tonic::Streaming<proto::ResultChunk>> {
        let request = proto::PullResultRequest { handle };
        let response = self
            .plugin
            .pull_result(request)
            .await
            .map_err(TransportError::GrpcStatus)?;
        Ok(response.into_inner())
    }

    /// Execute a command on the guest.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::GrpcStatus`] if the RPC fails.
    pub async fn execute_command(
        &mut self,
        command: &str,
        args: &[String],
        cwd: Option<&str>,
        env: &[(String, String)],
        timeout_ms: Option<u64>,
        mode: ExecMode,
    ) -> Result<proto::ExecResponse> {
        let request = proto::ExecRequest {
            command: command.to_string(),
            args: args.to_vec(),
            cwd: cwd.map(ToString::to_string),
            env: env.iter().cloned().collect(),
            timeout_ms,
            background: matches!(mode, ExecMode::Background),
        };
        let response = self
            .agent
            .execute_command(request)
            .await
            .map_err(TransportError::GrpcStatus)?;
        Ok(response.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::{
        LogEntryStream, PluginService, PluginServiceServer, ResultChunkStream, TaskResultStream,
    };
    use tokio_stream::StreamExt as _;
    use tonic::{Request, Response, Status};

    /// Answers health checks; every other RPC is unimplemented.
    struct HealthOnly;

    #[tonic::async_trait]
    impl PluginService for HealthOnly {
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
            Ok(Response::new(proto::HealthCheckResponse {
                ready: true,
                reason: String::new(),
            }))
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
            Err(Status::unimplemented("execute_task"))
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
            Err(Status::unimplemented("pull_result"))
        }
        async fn deliver_event(
            &self,
            _: Request<proto::PluginEvent>,
        ) -> std::result::Result<Response<proto::DeliverEventResponse>, Status> {
            Ok(Response::new(proto::DeliverEventResponse {}))
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_stream_client_never_reconnects() {
        let (client_end, server_end) = tokio::net::UnixStream::pair().expect("socket pair");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let incoming = tokio_stream::once(Ok::<_, std::io::Error>(server_end))
                .chain(tokio_stream::pending());
            tonic::transport::Server::builder()
                .add_service(PluginServiceServer::new(HealthOnly))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = stop_rx.await;
                })
                .await
        });

        let mut client = GrpcClient::from_unix_stream(client_end)
            .await
            .expect("client over the socket pair");
        let health = client.health_check().await.expect("health check over unix");
        assert!(health.ready);
        client
            .deliver_event(&Event::TaskCreated { task_id: 7 })
            .await
            .expect("deliver_event over unix");

        stop_tx.send(()).expect("server still running");
        server
            .await
            .expect("server task")
            .expect("server shut down cleanly");

        // The connection is gone: the first call fails on the dead
        // connection, and the reconnect it triggers finds the stream taken.
        client
            .health_check()
            .await
            .expect_err("call after the plugin hung up must fail");
        let err = client
            .health_check()
            .await
            .expect_err("a reconnect must fail too");
        let text = format!("{err:?}");
        assert!(
            text.contains("plugin connection already used"),
            "unexpected error: {text}"
        );
    }

    // Compile-time check: pull_result exists with the expected signature.
    fn _pull_result_signature_compiles(client: &mut GrpcClient) {
        let _fut: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<tonic::Streaming<proto::ResultChunk>>>>,
        > = Box::pin(client.pull_result("handle".to_string()));
    }
}
