//! Bounded loopback transport shared by the two CAPE protocols.

use std::io::{self, Read};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use malbox::prelude::{debug, warn};

const ACCEPT_POLL: Duration = Duration::from_millis(5);
const REQUEST_IDLE: Duration = Duration::from_secs(5);

pub(crate) struct Server {
    pub(crate) addr: SocketAddr,
    rejected: Arc<AtomicU64>,
    stop: mpsc::Sender<Duration>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

struct Worker {
    stream: TcpStream,
    thread: JoinHandle<()>,
}

impl Server {
    pub(crate) fn start(
        addr: &str,
        limit: usize,
        handle: impl Fn(&TcpStream, Instant) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        let addr = listener.local_addr()?;
        if !addr.ip().is_loopback() {
            return Err(io::Error::other("CAPE requires a loopback address"));
        }
        // Never rely on a wake-up connection getting through a full backlog.
        listener.set_nonblocking(true)?;
        let (stop, rx) = mpsc::channel();
        let rejected = Arc::new(AtomicU64::new(0));
        let count = Arc::clone(&rejected);
        let handle = Arc::new(handle);
        let thread = thread::Builder::new()
            .name("cape-listener".into())
            .spawn(move || {
                let mut workers: Vec<Worker> = Vec::new();
                let drain = loop {
                    match rx.try_recv() {
                        Ok(drain) => break drain,
                        Err(mpsc::TryRecvError::Disconnected) => break Duration::ZERO,
                        Err(mpsc::TryRecvError::Empty) => {}
                    }
                    let (stream, peer) = match listener.accept() {
                        Ok(pair) => pair,
                        Err(e) => {
                            if e.kind() != io::ErrorKind::WouldBlock {
                                debug!(error = %e, "CAPE accept failed");
                            }
                            match rx.recv_timeout(ACCEPT_POLL) {
                                Ok(drain) => break drain,
                                Err(mpsc::RecvTimeoutError::Disconnected) => break Duration::ZERO,
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            }
                        }
                    };
                    let accepted = Instant::now();
                    workers.retain(|w| !w.thread.is_finished());
                    if !peer.ip().is_loopback() || workers.len() >= limit {
                        count.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // On Windows an accepted socket inherits nonblocking mode.
                    let Ok(client) = stream
                        .set_nonblocking(false)
                        .and_then(|()| stream.try_clone())
                    else {
                        continue;
                    };
                    let handle = Arc::clone(&handle);
                    match thread::Builder::new()
                        .name("cape-connection".into())
                        .spawn(move || {
                            handle(&client, accepted);
                            // The listener's shutdown handle outlives this thread.
                            let _ = client.shutdown(Shutdown::Both);
                        }) {
                        Ok(thread) => workers.push(Worker { stream, thread }),
                        Err(e) => warn!(error = %e, "could not start CAPE worker"),
                    }
                };
                drop(listener);
                let start = Instant::now();
                while start.elapsed() < drain && workers.iter().any(|w| !w.thread.is_finished()) {
                    thread::sleep(ACCEPT_POLL.min(drain.saturating_sub(start.elapsed())));
                }
                for worker in &workers {
                    let _ = worker.stream.shutdown(Shutdown::Both);
                }
                for worker in workers {
                    if worker.thread.join().is_err() {
                        warn!("CAPE connection worker panicked");
                    }
                }
            })?;
        Ok(Self {
            addr,
            rejected,
            stop,
            thread: Mutex::new(Some(thread)),
        })
    }

    pub(crate) fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    pub(crate) fn stop(&self, drain: Duration) {
        let mut thread = self.thread.lock().expect("CAPE listener lock poisoned");
        if let Some(thread) = thread.take() {
            let _ = self.stop.send(drain);
            if thread.join().is_err() {
                warn!("CAPE listener panicked");
            }
        }
    }
}

/// The deadline starts at accept, not at each individual read. Only a parsed
/// result stream may switch to a longer idle timeout with no absolute deadline.
pub(crate) struct Reader<'a> {
    stream: &'a TcpStream,
    deadline: Option<Instant>,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(stream: &'a TcpStream, deadline: Instant) -> Self {
        Self {
            stream,
            deadline: Some(deadline),
        }
    }

    pub(super) fn begin_stream(&mut self, idle: Duration) -> io::Result<()> {
        self.deadline = None;
        self.stream.set_read_timeout(Some(idle))
    }
}

impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(deadline) = self.deadline else {
            return self.stream.read(buf);
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream
            .set_read_timeout(Some(remaining.min(REQUEST_IDLE)))?;
        let n = self.stream.read(buf)?;
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let client = TcpStream::connect(listener.local_addr().expect("address")).expect("client");
        (client, listener.accept().expect("accept").0)
    }

    #[test]
    fn expired_headers_cannot_continue_even_with_bytes_ready() {
        let (mut client, server) = pair();
        client
            .write_all(b"GET /status HTTP/1.0\r\n\r\n")
            .expect("request");
        let mut reader = Reader::new(&server, Instant::now());
        let err = reader.read(&mut [0]).expect_err("past deadline");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn parsed_stream_still_has_an_idle_timeout() {
        let (_client, server) = pair();
        let mut reader = Reader::new(&server, Instant::now() + REQUEST_IDLE);
        reader
            .begin_stream(Duration::from_millis(20))
            .expect("set timeout");
        let err = reader.read(&mut [0]).expect_err("idle stream");
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{err}"
        );
    }
}
