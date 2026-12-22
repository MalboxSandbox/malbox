//! In-guest replacement for CAPE's agent status endpoint, plus the side
//! channel of the `malbox_attach` package.
//!
//! CAPE's analyzer posts its end state to `http://127.0.0.1:8000/status`
//! (form fields `status`, `description`). `malbox_attach`
//! (`cape/malbox_attach.py`) talks to `/malbox/*`, sending the
//! `X-Malbox-Token` header on every request:
//!
//! | Request                | Meaning                                            |
//! |------------------------|----------------------------------------------------|
//! | `POST /malbox/armed`   | the analyzer's auxiliary modules are running       |
//! | `GET /malbox/next`     | long poll: `200 {"pid": N}`, `204` after the poll timeout, `410` once the detonation stops |
//! | `POST /malbox/injected`| `{"pid": N, "ok": bool, "detail": str}`            |

use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::resultserver::tcp;

/// Header carrying the side-channel token.
const TOKEN_HEADER: &str = "X-Malbox-Token";
/// Total for the request line, all fields and their delimiters.
const MAX_HEADER: usize = 8 * 1024;
const MAX_BODY: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Pending attach requests and replies, including those never retrieved.
const MAX_PENDING: usize = 256;
/// Most requests handled at once.
const MAX_HANDLERS: usize = 32;
/// Statuses after which the analyzer is done.
const TERMINAL: [&str; 3] = ["complete", "exception", "failed"];

/// The analyzer's final status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FinalStatus {
    pub status: String,
    pub description: String,
}

/// `malbox_attach`'s report of one injection.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Injection {
    pub pid: u32,
    pub ok: bool,
    #[serde(default)]
    pub detail: String,
}

/// The running server. Stops when dropped.
pub struct StatusServer {
    shared: Arc<Shared>,
    server: tcp::Server,
}

struct Shared {
    token: String,
    long_poll: Duration,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    armed: bool,
    status: Option<FinalStatus>,
    queue: VecDeque<u32>,
    /// No more pids will be queued.
    closed: bool,
    stopping: bool,
    /// Only pids handed out by /next may submit a reply.
    injected: HashMap<u32, Option<Injection>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl StatusServer {
    /// Serve on `addr`. `/malbox/next` answers `204` after `long_poll`
    /// without a pid.
    pub fn start(addr: &str, token: String, long_poll: Duration) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            token,
            long_poll,
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
        });
        let worker = Arc::clone(&shared);
        let server = tcp::Server::start(addr, MAX_HANDLERS, move |stream, accepted| {
            worker.handle(stream, accepted);
        })?;
        Ok(Self { shared, server })
    }

    #[cfg(test)]
    fn port(&self) -> u16 {
        self.server.addr.port()
    }

    /// Wait for `POST /malbox/armed`.
    pub fn wait_armed(&self, timeout: Duration) -> bool {
        self.wait(timeout, |s| s.armed.then_some(())).is_some()
    }

    /// Hand `pid` to the next `GET /malbox/next`.
    pub fn queue_pid(&self, pid: u32) {
        let mut state = lock(&self.shared.state);
        state.injected.remove(&pid);
        if state.closed
            || state.stopping
            || state.queue.contains(&pid)
            || state.queue.len() + state.injected.len() >= MAX_PENDING
        {
            return;
        }
        state.queue.push_back(pid);
        drop(state);
        self.shared.changed.notify_all();
    }

    /// No more pids will be queued: `GET /malbox/next` answers `410`, so
    /// `malbox_attach` stops polling and the analyzer can finish.
    pub fn close_queue(&self) {
        lock(&self.shared.state).closed = true;
        self.shared.changed.notify_all();
    }

    /// Wait for `malbox_attach`'s report on `pid`.
    pub fn wait_injected(&self, pid: u32, timeout: Duration) -> Option<Injection> {
        self.wait(timeout, |s| {
            if s.injected.get(&pid)?.is_some() {
                s.injected.remove(&pid).flatten()
            } else {
                None
            }
        })
    }

    /// Wait for the analyzer's final status.
    pub fn wait_status(&self, timeout: Duration) -> Option<FinalStatus> {
        self.wait(timeout, |s| s.status.clone())
    }

    fn wait<T>(
        &self,
        timeout: Duration,
        mut get: impl FnMut(&mut State) -> Option<T>,
    ) -> Option<T> {
        let start = Instant::now();
        let mut state = lock(&self.shared.state);
        loop {
            let value = get(&mut state);
            let remaining = timeout.saturating_sub(start.elapsed());
            if value.is_some() || remaining.is_zero() || state.stopping {
                return value;
            }
            (state, _) = self
                .shared
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Stop serving; pending long polls end. Idempotent.
    pub fn stop(&self) {
        lock(&self.shared.state).stopping = true;
        self.shared.changed.notify_all();
        self.server.stop(Duration::ZERO);
    }
}

impl Drop for StatusServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Single request, no persistence, transfer codings or pipelining. CAPE and
/// urllib send Content-Length whenever they have a body.
struct Head<'a> {
    method: &'a str,
    path: &'a str,
    token: Option<&'a str>,
    length: usize,
}

fn read_head(reader: &mut impl BufRead, bytes: &mut Vec<u8>) -> Result<(), u16> {
    let mut bounded = reader.take(MAX_HEADER as u64);
    loop {
        let start = bytes.len();
        let n = bounded
            .read_until(b'\n', bytes)
            .map_err(|e| request_error(&e))?;
        if bytes[start..] == *b"\r\n" {
            return Ok(());
        }
        if bounded.limit() == 0 {
            return Err(431);
        }
        if n == 0 || !bytes.ends_with(b"\r\n") {
            return Err(400);
        }
    }
}

fn request_error(error: &io::Error) -> u16 {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => 408,
        _ => 400,
    }
}

fn parse_head(bytes: &[u8]) -> Result<Head<'_>, u16> {
    let Ok(header) = str::from_utf8(bytes) else {
        return Err(400);
    };
    let mut lines = header.split("\r\n");
    let mut request = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some("HTTP/1.0" | "HTTP/1.1"), None) = (
        request.next(),
        request.next(),
        request.next(),
        request.next(),
    ) else {
        return Err(400);
    };
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let mut token = None;
    let mut length = None;
    for line in lines.take_while(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return Err(400);
        };
        if name.is_empty()
            || name.bytes().any(|b| !b.is_ascii_graphic())
            || name.eq_ignore_ascii_case("Transfer-Encoding")
        {
            return Err(400);
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("Content-Length") {
            let Ok(size) = value.parse::<usize>() else {
                return Err(400);
            };
            if length.replace(size).is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(400);
            }
            if size > MAX_BODY {
                return Err(413);
            }
        } else if name.eq_ignore_ascii_case(TOKEN_HEADER) && token.replace(value).is_some() {
            return Err(400);
        }
    }
    Ok(Head {
        method,
        path,
        token,
        length: length.unwrap_or_default(),
    })
}

struct Reply {
    code: u16,
    body: String,
}

fn json(code: u16, body: &serde_json::Value) -> Reply {
    Reply {
        code,
        body: body.to_string(),
    }
}

fn empty(code: u16) -> Reply {
    Reply {
        code,
        body: String::new(),
    }
}

impl Shared {
    fn handle(&self, mut stream: &TcpStream, accepted: Instant) {
        let deadline = accepted + REQUEST_TIMEOUT;
        let mut reader = BufReader::new(tcp::Reader::new(stream, deadline));
        let reply = self.request(&mut reader).unwrap_or_else(empty);
        let reason = match reply.code {
            200 => "OK",
            204 => "No Content",
            403 => "Forbidden",
            404 => "Not Found",
            408 => "Request Timeout",
            410 => "Gone",
            413 => "Content Too Large",
            431 => "Request Header Fields Too Large",
            _ => "Bad Request",
        };
        if stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .is_ok()
        {
            let _ = write!(
                stream,
                "HTTP/1.0 {} {reason}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                reply.code,
                reply.body.len(),
                reply.body
            );
        }
    }

    fn request(&self, reader: &mut impl BufRead) -> Result<Reply, u16> {
        let mut bytes = Vec::new();
        read_head(reader, &mut bytes)?;
        let head = parse_head(&bytes)?;
        if head.path.starts_with("/malbox/") && head.token != Some(&self.token) {
            return Err(403);
        }
        let mut body = vec![0; head.length];
        reader
            .read_exact(&mut body)
            .map_err(|e| request_error(&e))?;
        Ok(self.route(head.method, head.path, &body))
    }

    fn route(&self, method: &str, path: &str, body: &[u8]) -> Reply {
        match (method, path) {
            ("POST", "/status") => {
                let form = parse_form(body);
                if let Some(status) = form.get("status") {
                    self.set_status(status, form.get("description").map_or("", String::as_str));
                }
                json(
                    200,
                    &serde_json::json!({"message": "Analysis status updated"}),
                )
            }
            ("GET", "/status") => {
                let state = lock(&self.state);
                let (status, description) = state.status.as_ref().map_or(("running", ""), |s| {
                    (s.status.as_str(), s.description.as_str())
                });
                json(
                    200,
                    &serde_json::json!({
                        "message": "Analysis status",
                        "status": status,
                        "description": description,
                    }),
                )
            }
            ("POST", "/malbox/armed") => {
                lock(&self.state).armed = true;
                self.changed.notify_all();
                json(200, &serde_json::json!({}))
            }
            ("GET", "/malbox/next") => match self.next_pid() {
                Next::Pid(pid) => json(200, &serde_json::json!({ "pid": pid })),
                Next::Timeout => empty(204),
                Next::Closed => empty(410),
            },
            ("POST", "/malbox/injected") => {
                let Ok(injection) = serde_json::from_slice::<Injection>(body) else {
                    return empty(400);
                };
                let mut state = lock(&self.state);
                let Some(slot @ None) = state.injected.get_mut(&injection.pid) else {
                    return empty(400);
                };
                *slot = Some(injection);
                drop(state);
                self.changed.notify_all();
                json(200, &serde_json::json!({}))
            }
            _ => empty(404),
        }
    }

    /// CAPE may report again after its final cleanup.
    fn set_status(&self, status: &str, description: &str) {
        if !TERMINAL.contains(&status) {
            return;
        }
        lock(&self.state).status = Some(FinalStatus {
            status: status.to_string(),
            description: description.to_string(),
        });
        self.changed.notify_all();
    }

    fn next_pid(&self) -> Next {
        let state = lock(&self.state);
        let (mut state, _) = self
            .changed
            .wait_timeout_while(state, self.long_poll, |s| {
                s.queue.is_empty() && !s.closed && !s.stopping
            })
            .unwrap_or_else(PoisonError::into_inner);
        match state.queue.pop_front() {
            Some(pid) => {
                state.injected.insert(pid, None);
                Next::Pid(pid)
            }
            None if state.closed || state.stopping => Next::Closed,
            None => Next::Timeout,
        }
    }
}

/// Answer to `GET /malbox/next`.
enum Next {
    Pid(u32),
    Timeout,
    Closed,
}

/// Decode an `application/x-www-form-urlencoded` body.
fn parse_form(body: &[u8]) -> HashMap<String, String> {
    body.split(|&b| b == b'&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = match pair.iter().position(|&b| b == b'=') {
                Some(i) => (&pair[..i], &pair[i + 1..]),
                None => (pair, &b""[..]),
            };
            (url_decode(key), url_decode(value))
        })
        .collect()
}

fn url_decode(s: &[u8]) -> String {
    let hex = |b: u8| char::from(b).to_digit(16);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let decoded = s
                    .get(i + 1..i + 3)
                    .and_then(|h| Some(hex(h[0])? * 16 + hex(h[1])?));
                match decoded.and_then(|v| u8::try_from(v).ok()) {
                    Some(byte) => {
                        out.push(byte);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn start() -> StatusServer {
        StatusServer::start("127.0.0.1:0", TOKEN.into(), Duration::from_millis(200)).expect("start")
    }

    /// Send one request; return the status code and body.
    fn request(
        port: u16,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let token = token.map_or(String::new(), |t| format!("{TOKEN_HEADER}: {t}\r\n"));
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n{token}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read");
        let code = response
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .expect("status line");
        let body = response
            .split_once("\r\n\r\n")
            .map_or("", |(_, b)| b)
            .to_string();
        (code, body)
    }

    #[test]
    fn side_channel_needs_the_token() {
        let server = start();
        let port = server.port();
        assert_eq!(request(port, "POST", "/malbox/armed", None, "").0, 403);
        assert_eq!(
            request(port, "POST", "/malbox/armed", Some("wrong"), "").0,
            403
        );
        assert!(!server.wait_armed(Duration::from_millis(10)));
        assert_eq!(
            request(port, "POST", "/malbox/armed", Some(TOKEN), "").0,
            200
        );
        assert!(server.wait_armed(Duration::from_secs(1)));
    }

    #[test]
    fn attach_handshake() {
        let server = start();
        let port = server.port();
        assert_eq!(request(port, "GET", "/malbox/next", Some(TOKEN), "").0, 204);
        server.queue_pid(4242);
        let (code, body) = request(port, "GET", "/malbox/next", Some(TOKEN), "");
        assert_eq!(code, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).expect("json")["pid"],
            4242
        );

        assert_eq!(server.wait_injected(4242, Duration::from_millis(10)), None);
        let report = r#"{"pid": 4242, "ok": false, "detail": "boom"}"#;
        assert_eq!(
            request(port, "POST", "/malbox/injected", Some(TOKEN), report).0,
            200
        );
        let injection = server
            .wait_injected(4242, Duration::from_secs(1))
            .expect("reported");
        assert!(!injection.ok);
        assert_eq!(injection.detail, "boom");
        assert_eq!(
            request(port, "POST", "/malbox/injected", Some(TOKEN), "{").0,
            400
        );

        server.close_queue();
        assert_eq!(request(port, "GET", "/malbox/next", Some(TOKEN), "").0, 410);
    }

    #[test]
    fn final_status_includes_cleanup_errors() {
        let server = start();
        let port = server.port();
        let (_, body) = request(port, "GET", "/status", None, "");
        assert!(body.contains(r#""status":"running""#), "{body}");
        request(port, "POST", "/status", None, "status=running");
        assert_eq!(server.wait_status(Duration::from_millis(10)), None);
        request(
            port,
            "POST",
            "/status",
            None,
            "status=complete&description=done+%28ok%29",
        );
        assert_eq!(
            server
                .wait_status(Duration::ZERO)
                .expect("posted")
                .description,
            "done (ok)"
        );
        request(
            port,
            "POST",
            "/status",
            None,
            "status=exception&description=late",
        );
        assert_eq!(
            server.wait_status(Duration::ZERO),
            Some(FinalStatus {
                status: "exception".into(),
                description: "late".into(),
            })
        );
    }

    #[test]
    fn bounded_http_rejects_ambiguous_or_excessive_framing() {
        let server = start();
        let request = |bytes: &[u8]| server.shared.request(&mut &bytes[..]).err();
        for field in [
            "Content-Length: 1\r\nContent-Length: 2",
            "Transfer-Encoding: chunked",
            "Content-Length: 10",
            "Content-Length: -1",
            "X-Malbox-Token: a\r\nX-Malbox-Token: b",
        ] {
            let raw = format!("POST /status HTTP/1.0\r\n{field}\r\n\r\n");
            assert_eq!(request(raw.as_bytes()), Some(400), "{field}");
        }
        assert_eq!(
            request(b"POST /status HTTP/1.1\r\nContent-Length: 65537\r\n\r\n"),
            Some(413)
        );
        let huge = format!(
            "GET /status HTTP/1.1\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_HEADER)
        );
        assert_eq!(request(huge.as_bytes()), Some(431));
    }

    #[test]
    fn unexpected_injection_is_not_retained() {
        let server = start();
        let report = r#"{"pid": 42, "ok": true}"#;
        assert_eq!(
            request(
                server.port(),
                "POST",
                "/malbox/injected",
                Some(TOKEN),
                report
            )
            .0,
            400
        );
        assert!(server.wait_injected(42, Duration::ZERO).is_none());
    }

    #[test]
    fn unparsed_connections_are_limited_and_stop_interrupts_them() {
        let server = start();
        let clients = (0..=MAX_HANDLERS)
            .map(|_| TcpStream::connect(server.server.addr).expect("connect"))
            .collect::<Vec<_>>();
        let mut last = clients.last().expect("overflow client");
        last.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        assert_eq!(last.read(&mut [0]).expect("rejected"), 0);
        assert_eq!(server.server.rejected(), 1);
        server.stop();
        assert_eq!((&clients[0]).read(&mut [0]).expect("shutdown"), 0);
        assert!(!server.wait_armed(Duration::from_secs(30)));
    }

    #[test]
    fn form_decoding() {
        let form = parse_form(b"status=exception&description=a%0Ab+c%zz%4");
        assert_eq!(form["status"], "exception");
        assert_eq!(form["description"], "a\nb c%zz%4");
    }
}
