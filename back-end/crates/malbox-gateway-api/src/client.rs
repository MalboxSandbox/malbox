//! Client for the gateway's Unix socket.

use std::path::PathBuf;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tonic::Code;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use crate::proto::gateway_client::GatewayClient as Rpc;
use crate::proto::{
    AttachRequest, CloseRequest, GuardRequest, OpenRequest, OpenResponse, ResetRequest,
    close_event::Event,
};

/// Starting a simulator or a Tor circuit takes this long at worst.
const OPEN_TIMEOUT: Duration = Duration::from_secs(150);
/// Stopping a simulator and sending its files.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(60);
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Failure of a gateway call.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GatewayError {
    /// Nothing answers on the socket.
    #[error("cannot reach the network gateway at {}: {source}", socket.display())]
    Unreachable {
        /// The gateway's socket.
        socket: PathBuf,
        /// Why connecting failed.
        #[source]
        source: std::io::Error,
    },
    /// The gateway did not finish in time.
    #[error("the network gateway did not answer {call} within {} s", after.as_secs())]
    Timeout {
        /// The RPC.
        call: &'static str,
        /// Its deadline.
        after: Duration,
    },
    /// The gateway refused or failed the call.
    #[error("{}", .0.message())]
    Failed(#[from] tonic::Status),
}

impl GatewayError {
    /// Whether the operator must change something before a retry can work.
    #[must_use]
    pub fn is_misconfiguration(&self) -> bool {
        matches!(self, Self::Failed(status) if status.code() == Code::InvalidArgument)
    }
}

/// What a finished session recorded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClosedSession {
    /// Why the simulator or live exit stopped working before the session ended.
    pub backend_error: Option<String>,
    /// Remarks for the report.
    pub notes: Vec<String>,
    /// Logs, reports and captures.
    pub files: Vec<SessionFile>,
}

/// A file a session recorded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionFile {
    /// File name.
    pub name: String,
    /// Content, up to the gateway's size limits.
    pub data: Vec<u8>,
    /// Whether the gateway cut the file at a size limit.
    pub truncated: bool,
    /// Whether it is a packet capture.
    pub pcap: bool,
}

/// Client of `malbox-gateway`. Connects anew for every call, so the gateway
/// may start or restart at any time.
#[derive(Debug, Clone)]
pub struct GatewayClient {
    socket: PathBuf,
}

impl GatewayClient {
    /// A client for the gateway listening on `socket`; connects on use.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    async fn rpc(&self) -> Result<Rpc<Channel>, GatewayError> {
        let unreachable = |source| GatewayError::Unreachable {
            socket: self.socket.clone(),
            source,
        };
        // Connected here rather than in the connector, whose errors tonic
        // hides behind "transport error".
        let stream = UnixStream::connect(&self.socket)
            .await
            .map_err(unreachable)?;
        let mut stream = Some(TokioIo::new(stream));
        // The authority is required but means nothing on a Unix socket.
        let channel = Endpoint::from_static("http://gateway")
            .connect_with_connector(service_fn(move |_: Uri| {
                let stream = stream.take();
                async move { stream.ok_or_else(|| std::io::Error::other("connection closed")) }
            }))
            .await
            .map_err(|e| unreachable(std::io::Error::other(e)))?;
        Ok(Rpc::new(channel))
    }

    async fn call<T>(
        &self,
        call: &'static str,
        after: Duration,
        rpc: impl AsyncFnOnce(Rpc<Channel>) -> Result<T, tonic::Status>,
    ) -> Result<T, GatewayError> {
        tokio::time::timeout(after, async { Ok(rpc(self.rpc().await?).await?) })
            .await
            .map_err(|_| GatewayError::Timeout { call, after })?
    }

    /// Drop every session a previous daemon left.
    ///
    /// # Errors
    ///
    /// Fails when the gateway cannot be reached or does not answer.
    pub async fn reset(&self) -> Result<(), GatewayError> {
        self.call("Reset", CALL_TIMEOUT, async |mut rpc| {
            rpc.reset(ResetRequest {}).await.map(drop)
        })
        .await
    }

    /// Block guest traffic arriving on `interfaces`; the rules are active
    /// when this returns.
    ///
    /// # Errors
    ///
    /// Fails when the gateway cannot be reached or cannot install the rules.
    pub async fn guard(&self, interfaces: Vec<String>) -> Result<(), GatewayError> {
        self.call("Guard", CALL_TIMEOUT, async |mut rpc| {
            rpc.guard(GuardRequest { interfaces }).await.map(drop)
        })
        .await
    }

    /// Open a session; its target is ready when this returns.
    ///
    /// # Errors
    ///
    /// Fails when the gateway cannot be reached, the request is wrong
    /// ([`GatewayError::is_misconfiguration`]), or the target is not ready.
    pub async fn open(&self, request: OpenRequest) -> Result<OpenResponse, GatewayError> {
        self.call("Open", OPEN_TIMEOUT, async |mut rpc| {
            rpc.open(request).await.map(tonic::Response::into_inner)
        })
        .await
    }

    /// Route the guest at `address` on `interface` into `session`.
    ///
    /// # Errors
    ///
    /// Fails when the gateway cannot be reached, does not know the session or
    /// does not guard the interface.
    pub async fn attach(
        &self,
        session: String,
        address: String,
        interface: String,
    ) -> Result<(), GatewayError> {
        self.call("Attach", CALL_TIMEOUT, async |mut rpc| {
            rpc.attach(AttachRequest {
                session,
                address,
                interface,
            })
            .await
            .map(drop)
        })
        .await
    }

    /// End `session` and collect what it recorded.
    ///
    /// # Errors
    ///
    /// Fails when the gateway cannot be reached, does not know the session or
    /// breaks off sending.
    pub async fn close(&self, session: String) -> Result<ClosedSession, GatewayError> {
        self.call("Close", CLOSE_TIMEOUT, async |mut rpc| {
            let mut events = rpc.close(CloseRequest { session }).await?.into_inner();
            let mut closed = ClosedSession::default();
            let mut open: Option<SessionFile> = None;
            while let Some(event) = events.message().await? {
                match event.event {
                    Some(Event::Summary(summary)) => {
                        closed.backend_error =
                            Some(summary.backend_error).filter(|e| !e.is_empty());
                        closed.notes = summary.notes;
                    }
                    Some(Event::Chunk(chunk)) => {
                        // Files arrive one after the other.
                        let mut file = open.take().unwrap_or_else(|| SessionFile {
                            name: chunk.name,
                            ..SessionFile::default()
                        });
                        file.data.extend_from_slice(&chunk.data);
                        file.truncated |= chunk.truncated;
                        file.pcap |= chunk.pcap;
                        if chunk.last {
                            closed.files.push(file);
                        } else {
                            open = Some(file);
                        }
                    }
                    None => {}
                }
            }
            if let Some(file) = open {
                return Err(tonic::Status::data_loss(format!(
                    "the network gateway broke off sending {}",
                    file.name
                )));
            }
            Ok(closed)
        })
        .await
    }
}
