//! Daemon side of restricted-plugin egress: an HTTP `CONNECT` proxy on a unix
//! socket bind-mounted into the container.
//!
//! Restricted containers have no network. A plugin granted egress reaches the
//! outside through this socket (via the SDK's loopback forwarder); only
//! `CONNECT host:port` tunnels to the operator-approved destinations pass.

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info, warn};

use crate::registry::types::PluginId;

/// Concurrent tunnels per plugin instance.
const MAX_CONNECTIONS: usize = 32;
/// Largest accepted request head, terminator included.
const MAX_HEAD_BYTES: usize = 8 * 1024;
/// Deadline for the request head and for the upstream connect.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);

const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\n\r\n";
const FORBIDDEN: &[u8] = b"HTTP/1.1 403 Forbidden\r\n\r\n";
const METHOD_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\n\r\n";
const BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\n\r\n";
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// Running egress proxy; dropping it stops the listener and every tunnel.
pub(crate) struct EgressHandle {
    task: JoinHandle<()>,
}

impl Drop for EgressHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Bind the proxy at `sock` and serve tunnels to `allow` for `plugin`.
///
/// Must be called inside a tokio runtime. `world_accessible` makes the socket
/// mode 0666, for containers whose user is not mapped to the daemon's uid.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "signature agreed with the restricted runtime; one mode flag"
)]
pub(crate) fn start(
    sock: &Path,
    allow: Vec<(String, u16)>,
    plugin: PluginId,
    world_accessible: bool,
) -> std::io::Result<EgressHandle> {
    let listener = UnixListener::bind(sock)?;
    if world_accessible {
        std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o666))?;
    }
    let allow: Arc<HashSet<(String, u16)>> = Arc::new(allow.into_iter().collect());
    let task = tokio::spawn(accept_loop(listener, allow, Arc::new(plugin)));
    Ok(EgressHandle { task })
}

/// Accept connections; tunnels live in a `JoinSet` so aborting this task ends
/// them too.
async fn accept_loop(
    listener: UnixListener,
    allow: Arc<HashSet<(String, u16)>>,
    plugin: Arc<PluginId>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tunnels = JoinSet::new();
    loop {
        let permit = tokio::select! {
            permit = Arc::clone(&permits).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => return,
            },
            Some(_) = tunnels.join_next() => continue,
        };
        let stream = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(e) => {
                    warn!(plugin = %plugin, error = %e, "egress accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            Some(_) = tunnels.join_next() => continue,
        };
        let allow = Arc::clone(&allow);
        let plugin = Arc::clone(&plugin);
        tunnels.spawn(async move {
            if let Err(e) = handle(stream, &allow, &plugin).await {
                debug!(plugin = %plugin, error = %e, "egress connection ended");
            }
            drop(permit);
        });
    }
}

/// Serve one proxy connection.
async fn handle(
    mut client: UnixStream,
    allow: &HashSet<(String, u16)>,
    plugin: &PluginId,
) -> std::io::Result<()> {
    let mut buf = [0u8; MAX_HEAD_BYTES];
    let Ok(head) = tokio::time::timeout(STEP_TIMEOUT, read_head(&mut client, &mut buf)).await
    else {
        debug!(plugin = %plugin, "egress request head timed out");
        return Ok(());
    };
    let Some((head_len, read)) = head? else {
        return client.write_all(BAD_REQUEST).await;
    };

    let (host, port) = match parse_connect(&buf[..head_len]) {
        Ok(target) => target,
        Err(response) => return client.write_all(response).await,
    };
    if !allow.contains(&(host.clone(), port)) {
        info!(plugin = %plugin, %host, port, "egress denied");
        return client.write_all(FORBIDDEN).await;
    }

    let mut upstream =
        match tokio::time::timeout(STEP_TIMEOUT, TcpStream::connect((host.as_str(), port))).await {
            Ok(Ok(upstream)) => upstream,
            Ok(Err(e)) => {
                debug!(plugin = %plugin, %host, port, error = %e, "egress connect failed");
                return client.write_all(BAD_GATEWAY).await;
            }
            Err(_) => {
                debug!(plugin = %plugin, %host, port, "egress connect timed out");
                return client.write_all(BAD_GATEWAY).await;
            }
        };

    client.write_all(ESTABLISHED).await?;
    info!(plugin = %plugin, %host, port, "egress allowed");
    // Bytes the client sent behind the head belong to the tunnel.
    upstream.write_all(&buf[head_len..read]).await?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// Read until the head terminator. Returns `(head_len, bytes_read)`, or `None`
/// when the head exceeds the buffer or the client closes first.
async fn read_head(
    client: &mut UnixStream,
    buf: &mut [u8; MAX_HEAD_BYTES],
) -> std::io::Result<Option<(usize, usize)>> {
    let mut read = 0;
    while read < buf.len() {
        let n = client.read(&mut buf[read..]).await?;
        if n == 0 {
            return Ok(None);
        }
        let scan_from = read.saturating_sub(3);
        read += n;
        if let Some(pos) = buf[scan_from..read]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            return Ok(Some((scan_from + pos + 4, read)));
        }
    }
    Ok(None)
}

/// Parse `CONNECT host:port HTTP/1.x` from a request head, returning the
/// lowercased host, or the error response to send. The host is limited to
/// `[A-Za-z0-9.-]`, so what the plugin sent is safe to log.
fn parse_connect(head: &[u8]) -> Result<(String, u16), &'static [u8]> {
    let line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or(BAD_REQUEST)?;
    let line = std::str::from_utf8(&head[..line_end]).map_err(|_| BAD_REQUEST)?;
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(BAD_REQUEST);
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(BAD_REQUEST);
    }
    if method != "CONNECT" {
        return Err(METHOD_NOT_ALLOWED);
    }
    let (host, port) = target.rsplit_once(':').ok_or(BAD_REQUEST)?;
    let port: u16 = port.parse().map_err(|_| BAD_REQUEST)?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || port == 0
    {
        return Err(BAD_REQUEST);
    }
    Ok((host.to_lowercase(), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    struct Proxy {
        _dir: tempfile::TempDir,
        sock: std::path::PathBuf,
        _handle: EgressHandle,
    }

    fn proxy(allow: Vec<(String, u16)>) -> Proxy {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("egress.sock");
        let handle = start(&sock, allow, PluginId::new("egress-test"), true).unwrap();
        Proxy {
            _dir: dir,
            sock,
            _handle: handle,
        }
    }

    /// Send `request` and return everything the proxy answers before closing.
    async fn exchange(proxy: &Proxy, request: &[u8]) -> Vec<u8> {
        let mut client = UnixStream::connect(&proxy.sock).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn egress_allowed_tunnels_both_ways() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut conn, _) = upstream.accept().await.unwrap();
            let mut ping = [0u8; 4];
            conn.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            conn.write_all(b"pong").await.unwrap();
        });

        let proxy = proxy(vec![("127.0.0.1".into(), port)]);
        let mut client = UnixStream::connect(&proxy.sock).await.unwrap();
        // The payload follows the head in the same write.
        let request = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: x\r\n\r\nping");
        client.write_all(request.as_bytes()).await.unwrap();

        let mut status = vec![0u8; ESTABLISHED.len()];
        client.read_exact(&mut status).await.unwrap();
        assert_eq!(status, ESTABLISHED);
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn egress_denied_host_is_forbidden() {
        let proxy = proxy(vec![("example.com".into(), 443)]);
        let response = exchange(&proxy, b"CONNECT github.com:443 HTTP/1.1\r\n\r\n").await;
        assert_eq!(response, FORBIDDEN);
        // Same host, other port.
        let response = exchange(&proxy, b"CONNECT example.com:80 HTTP/1.0\r\n\r\n").await;
        assert_eq!(response, FORBIDDEN);
    }

    #[tokio::test]
    async fn egress_other_method_is_not_allowed() {
        let proxy = proxy(vec![("example.com".into(), 443)]);
        let response = exchange(&proxy, b"GET http://example.com/ HTTP/1.1\r\n\r\n").await;
        assert_eq!(response, METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn egress_garbage_is_bad_request() {
        let proxy = proxy(vec![("example.com".into(), 443)]);
        for request in [
            &b"garbage\r\n\r\n"[..],
            b"CONNECT example.com HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:443 HTTP/2\r\n\r\n",
            b"CONNECT example.com:0 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1 extra\r\n\r\n",
            b"CONNECT evil.com\nfake-log-line:443 HTTP/1.1\r\n\r\n",
            b"CONNECT a\x1b[2Jb.com:443 HTTP/1.1\r\n\r\n",
            b"CONNECT a_b.com:443 HTTP/1.1\r\n\r\n",
        ] {
            assert_eq!(exchange(&proxy, request).await, BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn egress_unreachable_upstream_is_bad_gateway() {
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);

        let proxy = proxy(vec![("127.0.0.1".into(), port)]);
        let request = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
        assert_eq!(exchange(&proxy, request.as_bytes()).await, BAD_GATEWAY);
    }

    #[tokio::test]
    async fn egress_oversized_head_is_bad_request() {
        let proxy = proxy(vec![("example.com".into(), 443)]);
        // A full buffer without the terminator; exactly the limit, so the
        // proxy consumes every byte and closes without a reset.
        let mut request = b"CONNECT example.com:443 HTTP/1.1\r\nX-Pad: ".to_vec();
        request.resize(MAX_HEAD_BYTES, b'a');
        assert_eq!(exchange(&proxy, &request).await, BAD_REQUEST);
    }

    #[tokio::test]
    async fn egress_socket_mode_follows_world_accessible() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("egress.sock");
        let _handle = start(&sock, Vec::new(), PluginId::new("egress-test"), true).unwrap();
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);
    }
}
