//! Stream type aliases and re-exports for the plugin gRPC services.

use crate::grpc::proto;
use std::pin::Pin;
use tonic::Status;
#[cfg(feature = "grpc-tls")]
use tonic::transport::{Certificate, Identity, ServerTlsConfig};

pub use crate::grpc::proto::guest_agent_service_server::{
    GuestAgentService, GuestAgentServiceServer,
};
pub use crate::grpc::proto::plugin_service_server::{PluginService, PluginServiceServer};

/// The stream type returned from the `execute_task` RPC method.
pub type TaskResultStream =
    Pin<Box<dyn tokio_stream::Stream<Item = Result<proto::TaskResult, Status>> + Send>>;

/// The stream type returned from the `pull_file` RPC method.
pub type FileChunkStream =
    Pin<Box<dyn tokio_stream::Stream<Item = Result<proto::FileChunk, Status>> + Send>>;

/// The stream type returned from the `stream_logs` RPC method.
pub type LogEntryStream =
    Pin<Box<dyn tokio_stream::Stream<Item = Result<proto::LogEntry, Status>> + Send>>;

/// The stream type returned from the `pull_result` RPC method.
pub type ResultChunkStream =
    Pin<Box<dyn tokio_stream::Stream<Item = Result<proto::ResultChunk, Status>> + Send>>;

/// Mutual-TLS settings for a guest plugin server: serve `cert_pem`/`key_pem`
/// and require every client to present a certificate issued by `ca_pem`.
///
/// The PEM is parsed when the config is applied to a server
/// (`Server::builder().tls_config(..)`), which fails on invalid input.
#[cfg(feature = "grpc-tls")]
pub fn guest_server_tls(
    ca_pem: impl AsRef<[u8]>,
    cert_pem: impl AsRef<[u8]>,
    key_pem: impl AsRef<[u8]>,
) -> ServerTlsConfig {
    ServerTlsConfig::new()
        .identity(Identity::from_pem(cert_pem, key_pem))
        .client_ca_root(Certificate::from_pem(ca_pem))
}
