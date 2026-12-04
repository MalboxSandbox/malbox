//! Restricted host plugin runtime: the gRPC `PluginService` over one unix
//! socket connection.
//!
//! The daemon runs restricted plugins in a container with the socket
//! directory bind-mounted. The plugin dials `MALBOX_PLUGIN_SOCKET` and serves
//! `PluginService` on that single connection; the daemon is the gRPC client.
//! The server stops when the daemon asks it to (`Shutdown`, `DaemonShutdown`)
//! or drops the connection.

use super::rpc::{self, PluginServiceImpl, TaskDriver, TaskRun, send_final_marker};
use crate::context::message::{ResultFormat, ResultKind, TaskResultMessage};
use crate::context::{Context, ResultSender};
use crate::error::{Result, SdkError};
use crate::health::HealthStatus;
use crate::log::LogBus;
use crate::meta::PluginMeta;
use crate::plugin::HostPlugin;
use crate::stash::{ResultStash, StashConfig};

use malbox_plugin_transport::env;
use malbox_plugin_transport::messages::events::Event;
use malbox_plugin_transport::plugin::GrpcEmitter;
use malbox_plugin_transport::traits::TransportEmitter;

use std::collections::HashMap;
use std::fmt::Display;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::oneshot;
use tokio_stream::StreamExt as _;
use tonic::transport::Server;
use tonic::transport::server::Connected;
use tracing::{debug, error, info, warn};

const DEFAULT_STASH_DIR: &str = "/tmp/malbox/stash";
const DEFAULT_STASH_THRESHOLD_BYTES: usize = 1_048_576;
const DEFAULT_STASH_TTL_SECS: u64 = 120;
const LOG_BUS_CAPACITY: usize = 1024;

/// Serve `plugin` on the rpc channel until the daemon shuts it down or
/// disconnects.
pub(crate) fn run<P: HostPlugin>(plugin: P, meta: &PluginMeta) -> Result<()> {
    let socket = std::env::var(env::PLUGIN_SOCKET).map_err(|_| {
        SdkError::Init(format!(
            "{} is required for the rpc channel",
            env::PLUGIN_SOCKET
        ))
    })?;
    let stash_dir = std::env::var_os(env::STASH_DIR)
        .map_or_else(|| PathBuf::from(DEFAULT_STASH_DIR), PathBuf::from);
    let threshold = env_number(env::STASH_THRESHOLD_BYTES, DEFAULT_STASH_THRESHOLD_BYTES)?;
    let ttl_secs = env_number(env::STASH_TTL_SECS, DEFAULT_STASH_TTL_SECS)?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| SdkError::Init(format!("failed to create tokio runtime: {e}")))?;
    let enter = rt.enter();

    let bus = Arc::new(LogBus::new(LOG_BUS_CAPACITY));
    crate::internal::init_tracing(&super::log_filter(), Some(Arc::clone(&bus)));

    std::fs::create_dir_all(&stash_dir).map_err(|e| {
        SdkError::Init(format!(
            "failed to create stash dir {}: {e}",
            stash_dir.display()
        ))
    })?;
    let stash = rpc::start_stash(
        &stash_dir,
        StashConfig {
            threshold_bytes: threshold,
            ttl: Duration::from_secs(ttl_secs),
            // The daemon pulls stashed results after `on_task` returns, by
            // which time the plugin may have deleted its files.
            own_files: true,
        },
    )?;

    // Bind the forwarder first so `on_start` can already use the network.
    if let Some(egress) = std::env::var_os(env::EGRESS_SOCKET) {
        let addr = rt.block_on(start_egress_forwarder(
            env::EGRESS_FORWARDER_PORT,
            PathBuf::from(egress),
        ))?;
        info!(%addr, "egress forwarder listening");
    }

    let plugin = Arc::new(plugin);
    plugin.on_start(HashMap::new())?;

    info!(plugin = %meta.name(), %socket, "serving the rpc channel");
    let served = rt.block_on(serve(Arc::clone(&plugin), &socket, stash, bus));

    if let Err(e) = plugin.on_stop() {
        error!(plugin = %meta.name(), error = %e, "on_stop error");
    }
    info!(plugin = %meta.name(), "Plugin runtime exited");

    drop(enter);
    // Leftover tasks (the stash sweeper) die with the process.
    rt.shutdown_background();
    served
}

/// Dial the daemon and serve `PluginService` on that one connection.
async fn serve<P: HostPlugin>(
    plugin: Arc<P>,
    socket: &str,
    stash: Arc<ResultStash>,
    bus: Arc<LogBus>,
) -> Result<()> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|e| SdkError::Init(format!("connect {socket}: {e}")))?;
    let (closed_tx, closed_rx) = oneshot::channel();
    let tracked = TrackedStream {
        stream,
        closed: Some(closed_tx),
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let service = PluginServiceImpl::new(
        Arc::new(HostDriver { plugin }),
        Arc::clone(&bus),
        stash,
        shutdown_tx,
    );

    // `pending()` keeps the incoming stream open: tonic shuts the server down
    // as soon as the incoming stream ends.
    let incoming = tokio_stream::once(Ok::<_, io::Error>(tracked)).chain(tokio_stream::pending());
    Server::builder()
        .add_service(service.into_server())
        .serve_with_incoming_shutdown(incoming, async move {
            tokio::select! {
                _ = shutdown_rx => info!("shutdown requested by the daemon"),
                _ = closed_rx => info!("daemon connection closed"),
            }
            // End open log streams so the graceful shutdown can finish.
            bus.close();
        })
        .await
        .map_err(|e| SdkError::Init(format!("rpc server error: {e}")))
}

/// Relay loopback TCP connections on `port` to the daemon's egress proxy at
/// `socket`, one unix connection per TCP connection. Returns the bound address.
async fn start_egress_forwarder(port: u16, socket: PathBuf) -> Result<SocketAddr> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|e| SdkError::Init(format!("egress forwarder bind 127.0.0.1:{port}: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| SdkError::Init(format!("egress forwarder address: {e}")))?;
    tokio::spawn(async move {
        loop {
            let mut tcp = match listener.accept().await {
                Ok((tcp, _)) => tcp,
                Err(e) => {
                    warn!(error = %e, "egress forwarder accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let socket = socket.clone();
            tokio::spawn(async move {
                let mut proxy = match UnixStream::connect(&socket).await {
                    Ok(proxy) => proxy,
                    Err(e) => {
                        warn!(socket = %socket.display(), error = %e, "egress proxy unreachable");
                        return;
                    }
                };
                if let Err(e) = tokio::io::copy_bidirectional(&mut tcp, &mut proxy).await {
                    debug!(error = %e, "egress forward ended");
                }
            });
        }
    });
    Ok(addr)
}

/// Parse a numeric environment variable, or `default` when it is unset.
fn env_number<T>(name: &str, default: T) -> Result<T>
where
    T: FromStr,
    T::Err: Display,
{
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(SdkError::Init(format!("{name} is not valid UTF-8")))
        }
        Ok(value) => value
            .parse()
            .map_err(|e| SdkError::Init(format!("invalid {name} value {value:?}: {e}"))),
    }
}

/// The daemon connection; fires `closed` once the server drops it.
struct TrackedStream {
    stream: UnixStream,
    closed: Option<oneshot::Sender<()>>,
}

impl Drop for TrackedStream {
    fn drop(&mut self) {
        if let Some(tx) = self.closed.take() {
            let _ = tx.send(());
        }
    }
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

impl Connected for TrackedStream {
    type ConnectInfo = ();

    fn connect_info(&self) -> Self::ConnectInfo {}
}

/// [`TaskDriver`] running a [`HostPlugin`]'s `on_task`.
struct HostDriver<P> {
    plugin: Arc<P>,
}

impl<P: HostPlugin> TaskDriver for HostDriver<P> {
    fn health(&self) -> HealthStatus {
        self.plugin.health_check()
    }

    fn resolve_sample(&self, path: &str) -> PathBuf {
        PathBuf::from(path)
    }

    fn run_task(&self, run: TaskRun) {
        let TaskRun {
            task_id,
            sample_path,
            config,
            result_tx,
            proto_tx,
            stop_rx,
            stash,
        } = run;
        // Host tasks cannot be stopped early: without a receiver, StopTask
        // reports the request as not acknowledged.
        drop(stop_rx);

        let emitter: Arc<dyn TransportEmitter + Send + Sync> =
            Arc::new(GrpcEmitter::with_task(task_id, proto_tx));
        let ctx = Context::new(
            task_id,
            sample_path,
            config,
            emitter,
            Some(result_tx.clone()),
            Some(stash),
        );
        let result = self.plugin.on_task(&ctx);
        ctx.close_result_channel();

        match result {
            Ok(()) => {
                info!(task_id, "Task completed");
                send_final_marker(task_id, &result_tx);
            }
            Err(e) => {
                error!(task_id, error = %e, "Task failed");
                // The daemon names the plugin itself; report the plugin's own
                // message without the SDK's "plugin error:" prefix.
                let message = match e {
                    SdkError::Plugin(inner) => inner.to_string(),
                    other => other.to_string(),
                };
                send_error(task_id, message, &result_tx);
            }
        }
    }

    fn deliver_event(&self, event: Event) {
        if let Err(e) = self.plugin.on_event(event) {
            error!(error = %e, "on_event error");
        }
    }
}

/// Queue the task's error as its final message, behind every earlier result.
fn send_error(task_id: i32, message: String, result_tx: &ResultSender) {
    let msg = TaskResultMessage {
        task_id,
        result_name: String::new(),
        data: message.into_bytes(),
        format: ResultFormat::Unspecified,
        is_final: true,
        kind: ResultKind::Error,
        stash_handle: String::new(),
        stash_format: ResultFormat::Unspecified,
        stash_size: 0,
        artifact: None,
    };
    if result_tx.send(msg).is_err() {
        error!(task_id, "Failed to queue task error");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixListener};

    #[tokio::test]
    async fn egress_forwarder_relays_tcp_to_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("egress.sock");
        let proxy = UnixListener::bind(&sock).unwrap();
        let addr = start_egress_forwarder(0, sock).await.unwrap();
        assert!(addr.ip().is_loopback());

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"hello").await.unwrap();

        let (mut unix, _) = proxy.accept().await.unwrap();
        let mut hello = [0u8; 5];
        unix.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"hello");
        unix.write_all(b"world").await.unwrap();
        drop(unix);

        let mut reply = Vec::new();
        tcp.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"world");
    }
}
