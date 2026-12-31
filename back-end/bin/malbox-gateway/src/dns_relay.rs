//! Forwards DNS queries received over UDP to a server over TCP. SOCKS5
//! proxies often refuse UDP.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tracing::debug;

const TIMEOUT: Duration = Duration::from_secs(10);
/// Queries answered at the same time; more are dropped.
const MAX_QUERIES: usize = 256;
const HEADER: usize = 12;
/// Largest answer of a client without and with EDNS.
const PLAIN_UDP: usize = 512;
const EDNS_UDP: usize = 1232;
/// The truncation bit in the third header byte.
const TC: u8 = 0x02;

/// Answer queries on `listen` with what `upstream` says, until an error.
///
/// # Errors
///
/// Fails when `listen` cannot be bound or read from.
pub async fn run(listen: SocketAddr, upstream: SocketAddr) -> std::io::Result<()> {
    serve(UdpSocket::bind(listen).await?, upstream).await
}

async fn serve(socket: UdpSocket, upstream: SocketAddr) -> std::io::Result<()> {
    let socket = Arc::new(socket);
    let slots = Arc::new(Semaphore::new(MAX_QUERIES));
    let mut buffer = [0; 4096];
    loop {
        let (len, client) = socket.recv_from(&mut buffer).await?;
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        if len < HEADER {
            continue;
        }
        let query = buffer[..len].to_vec();
        let socket = Arc::clone(&socket);
        tokio::spawn(async move {
            let _slot = slot;
            match tokio::time::timeout(TIMEOUT, ask(&query, upstream)).await {
                Ok(Ok(answer)) => {
                    let _ = socket.send_to(&fit(&query, answer), client).await;
                }
                Ok(Err(e)) => debug!(error = %e, "DNS query failed"),
                Err(_) => debug!("DNS query timed out"),
            }
        });
    }
}

async fn ask(query: &[u8], upstream: SocketAddr) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(upstream).await?;
    let len = u16::try_from(query.len()).map_err(std::io::Error::other)?;
    let mut message = len.to_be_bytes().to_vec();
    message.extend_from_slice(query);
    stream.write_all(&message).await?;
    let mut answer = vec![0; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut answer).await?;
    Ok(answer)
}

/// `answer`, or when it is too large for the client's UDP buffer, only its
/// question marked as truncated, which makes the client ask over TCP.
fn fit(query: &[u8], mut answer: Vec<u8>) -> Vec<u8> {
    let additional = u16::from_be_bytes([query[10], query[11]]);
    let limit = if additional == 0 { PLAIN_UDP } else { EDNS_UDP };
    if answer.len() <= limit {
        return answer;
    }
    answer.truncate(question_end(&answer).unwrap_or(HEADER));
    answer[2] |= TC;
    if answer.len() == HEADER {
        answer[4..6].fill(0);
    }
    answer[6..HEADER].fill(0);
    answer
}

/// Offset after the first question; its name is never compressed.
fn question_end(message: &[u8]) -> Option<usize> {
    let mut at = HEADER;
    loop {
        let len = usize::from(*message.get(at)?);
        at += len + 1;
        if len == 0 {
            return (at + 4 <= message.len()).then_some(at + 4);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A query for `a.` with `additional` records counted.
    fn query(additional: u8) -> Vec<u8> {
        let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, additional];
        q.extend([1, b'a', 0, 0, 1, 0, 1]);
        q
    }

    /// Answers one query over TCP with itself padded to `size`.
    async fn upstream(size: usize) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut query = vec![0; usize::from(stream.read_u16().await.expect("length"))];
            stream.read_exact(&mut query).await.expect("query");
            query[7] = 1;
            query.resize(size, 0);
            let len = u16::try_from(size).expect("fits");
            stream.write_u16(len).await.expect("length");
            stream.write_all(&query).await.expect("answer");
        });
        address
    }

    async fn resolve(query: &[u8], size: usize) -> Vec<u8> {
        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let address = relay.local_addr().expect("address");
        let serving = tokio::spawn(serve(relay, upstream(size).await));
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        client.send_to(query, address).await.expect("send");
        let mut buffer = [0; 4096];
        let len = tokio::time::timeout(TIMEOUT, client.recv(&mut buffer))
            .await
            .expect("answered")
            .expect("received");
        serving.abort();
        buffer[..len].to_vec()
    }

    #[tokio::test]
    async fn answers_come_back_from_the_tcp_server() {
        let answer = resolve(&query(0), 100).await;
        assert_eq!(answer.len(), 100);
        assert_eq!(answer[..2], [0xab, 0xcd]);
        assert_eq!(answer[2] & 2, 0, "not truncated");
        // EDNS clients take larger answers.
        assert_eq!(resolve(&query(1), 1000).await.len(), 1000);
    }

    #[tokio::test]
    async fn large_answers_send_the_client_to_tcp() {
        let answer = resolve(&query(0), 1000).await;
        assert_eq!(answer.len(), query(0).len());
        assert_eq!(answer[2] & 2, 2, "truncated");
        assert_eq!(answer[4..12], [0, 1, 0, 0, 0, 0, 0, 0]);
    }
}
