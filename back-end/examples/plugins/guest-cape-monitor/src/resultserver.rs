//! In-guest replacement for CAPE's resultserver.
//!
//! The analyzer and capemon send everything they collect over plain TCP to
//! `analysis.conf`'s `ip:port`. Each connection starts with one header line,
//! `<COMMAND>[ <version>]`, followed by a body that runs until EOF
//! (`lib/cuckoo/core/resultserver.py` at the pinned commit):
//!
//! | Command      | Body                                        | Stored as             |
//! |--------------|---------------------------------------------|-----------------------|
//! | `BSON <pid>` | capemon's API log                           | `logs/<pid>.bson`     |
//! | `PROTO <pid>`| capemon's protobuf log                      | `logs/<pid>.protobuf` |
//! | `FILE`       | destination line, then the file             | `<destination>`       |
//! | `FILE 2`     | destination, guest path, pids, ppids, metadata, category and duplicated lines, then the file | `<destination>` + a `files.json` line |
//! | `LOG`        | the analyzer's log, once                    | `analysis.log`        |
//!
//! Limits are stricter than CAPE's: only loopback peers, a bounded number of
//! connections, a per-upload cap and a total budget across everything stored.

pub(crate) mod store;
pub(crate) mod tcp;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use malbox::prelude::debug;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Longest header or metadata line, as in CAPE.
const MAX_LINE: usize = 4 * 1024;
/// Read size for bodies.
const CHUNK: usize = 64 * 1024;
/// How long a client may take to send its header lines.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Long-lived API logs may go quiet while the monitored program is idle.
const BODY_IDLE: Duration = Duration::from_secs(60);
/// Includes empty files, log reconnects and metadata-only duplicates.
pub(crate) const MAX_STREAMS: usize = 4096;
/// Includes wire headers and emitted files.json records, even for empty bodies.
const MAX_METADATA: u64 = 8 * 1024 * 1024;
/// Hard ceiling even when configured above the normal 64 workers.
const MAX_WORKERS: usize = 256;
/// Name prefix of uploads still being received.
pub const TEMP_PREFIX: &str = ".mbx-upload-";

/// Directories an upload may go to (CAPE's `RESULT_UPLOADABLE`).
pub const UPLOAD_DIRS: [&str; 17] = [
    "CAPE",
    "aux",
    "aux/amsi_etw",
    "aux/js_console",
    "aux/sslkeylogfile",
    "browser",
    "curtain",
    "debugger",
    "evtx",
    "files",
    "htmldump",
    "memory",
    "procdump",
    "shots",
    "sysmon",
    "tlsdump",
    "tracee",
];

/// Uploads that replace the earlier content of the same path instead of
/// being versioned (CAPE's `REPLACEABLE_RESULT_UPLOADS`, plus `*_script.log`).
const REPLACEABLE: [&str; 6] = [
    "tlsdump/",
    "aux/dns_etw.json",
    "aux/js_console/",
    "aux/network_etw.json",
    "aux/wmi_etw.json",
    "aux/sslkeylogfile/sslkeys.log",
];

/// Uploads CAPE leaves out of `files.json`.
const UNLOGGED: [&str; 8] = [
    "shots/",
    "curtain/",
    "aux/",
    "sysmon/",
    "debugger/",
    "tlsdump/",
    "evtx",
    "htmldump/",
];

/// Categories kept in `files.json`; others are written as `""`.
const LOGGED_CATEGORIES: [&str; 4] = ["CAPE", "files", "memory", "procdump"];

/// Caps applied by the server.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Largest single `FILE` upload kept; the rest is cut off.
    pub upload_max: u64,
    /// Most bytes across all connections, including headers. Uploads past it are
    /// discarded, log streams are cut off.
    pub total_max: u64,
    /// Most connections served at once; further ones are closed.
    pub max_connections: usize,
}

/// What the server stored and dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Counters {
    /// Bytes stored under the results directory.
    pub stored_bytes: u64,
    /// Uploads dropped because the total budget was spent.
    pub discarded_uploads: u64,
    /// Uploads and log streams cut off at a cap.
    pub truncated_uploads: u64,
    /// Connections closed for exceeding `max_connections`.
    pub rejected_connections: u64,
}

/// Why a connection was closed without storing its body.
#[derive(Debug)]
pub enum Rejected {
    LineTooLong,
    UnknownCommand(String),
    BadHeader(String),
    BannedPath(String),
    LogReopened,
    Io(io::Error),
}

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LineTooLong => write!(f, "line longer than {MAX_LINE} bytes"),
            Self::UnknownCommand(c) => write!(f, "unknown command {c:?}"),
            Self::BadHeader(h) => write!(f, "malformed header {h:?}"),
            Self::BannedPath(p) => write!(f, "destination {p:?} is not allowed"),
            Self::LogReopened => f.write_str("analysis.log was already opened"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl From<io::Error> for Rejected {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The running server. Stops when dropped.
pub struct ResultServer {
    shared: Arc<Shared>,
    server: tcp::Server,
    // Pin the work and result directories until artifact collection ends.
    _directories: Vec<File>,
}

struct Shared {
    root: PathBuf,
    limits: Limits,
    log_opened: AtomicBool,
    next_id: AtomicU64,
    state: Mutex<State>,
    monitored_changed: Condvar,
}

#[derive(Default)]
struct State {
    stopping: bool,
    /// Pids whose BSON / PROTO logs opened successfully, in order.
    monitored: Vec<u32>,
    bson_generation: HashMap<u32, u64>,
    streams: usize,
    header_bytes: u64,
    filelog_bytes: u64,
    counters: Counters,
    /// Directory, then digest: identical content can have different relations.
    sha_to_path: HashMap<String, HashMap<String, String>>,
    path_to_sha: BTreeMap<String, String>,
    replaceable_sizes: HashMap<String, u64>,
    filelog_seen: HashSet<[u8; 32]>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ResultServer {
    /// Bind `127.0.0.1:0` and serve into `root`.
    pub fn start(root: &Path, limits: Limits) -> io::Result<Self> {
        let directories = store::prepare(root)?;
        let shared = Arc::new(Shared {
            root: root.to_path_buf(),
            limits,
            log_opened: AtomicBool::new(false),
            next_id: AtomicU64::new(0),
            state: Mutex::new(State::default()),
            monitored_changed: Condvar::new(),
        });
        let worker = Arc::clone(&shared);
        let server = tcp::Server::start(
            "127.0.0.1:0",
            limits.max_connections.min(MAX_WORKERS),
            move |stream, accepted| {
                let reader = tcp::Reader::new(stream, accepted + HEADER_TIMEOUT);
                if let Err(e) =
                    worker.handle(Conn::new(reader), |reader| reader.begin_stream(BODY_IDLE))
                {
                    debug!(error = %e, "resultserver connection rejected");
                }
            },
        )?;
        Ok(Self {
            shared,
            server,
            _directories: directories,
        })
    }

    pub fn port(&self) -> u16 {
        self.server.addr.port()
    }

    /// Snapshot before queuing an attach, including when a pid is reused.
    pub fn bson_generation(&self, pid: u32) -> u64 {
        lock(&self.shared.state).generation(pid)
    }

    /// Only a new, successfully opened BSON log confirms this attach.
    pub fn wait_bson(&self, pid: u32, baseline: u64, timeout: Duration) -> bool {
        let state = lock(&self.shared.state);
        let (state, _) = self
            .shared
            .monitored_changed
            .wait_timeout_while(state, timeout, |s| {
                !s.stopping && s.generation(pid) <= baseline
            })
            .unwrap_or_else(PoisonError::into_inner);
        state.generation(pid) > baseline
    }

    pub fn monitored_pids(&self) -> Vec<u32> {
        lock(&self.shared.state).monitored.clone()
    }

    pub fn counters(&self) -> Counters {
        Counters {
            rejected_connections: self.server.rejected(),
            ..lock(&self.shared.state).counters
        }
    }

    /// SHA-256 of every versioned upload, by path relative to the root.
    pub fn uploads(&self) -> BTreeMap<String, String> {
        lock(&self.shared.state).path_to_sha.clone()
    }

    /// Stop accepting, give open connections `drain` to finish, then cut
    /// the rest off. Idempotent.
    pub fn stop(&self, drain: Duration) {
        lock(&self.shared.state).stopping = true;
        self.shared.monitored_changed.notify_all();
        self.server.stop(drain);
    }
}

impl Drop for ResultServer {
    fn drop(&mut self) {
        self.stop(Duration::ZERO);
    }
}

struct Conn<R> {
    reader: BufReader<R>,
    header_bytes: u64,
}

impl<R: Read> Conn<R> {
    fn new(inner: R) -> Self {
        Self {
            reader: BufReader::new(inner),
            header_bytes: 0,
        }
    }

    fn read_line(&mut self) -> Result<Vec<u8>, Rejected> {
        let mut line = Vec::new();
        let n = self
            .reader
            .by_ref()
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if line.pop() != Some(b'\n') {
            if n > MAX_LINE {
                return Err(Rejected::LineTooLong);
            }
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        self.header_bytes += n as u64;
        Ok(line)
    }
}

/// How a body copy ended.
#[derive(Debug, Default)]
struct Copied {
    /// Bytes written and charged against the budget.
    written: u64,
    /// The per-upload cap cut the body off.
    truncated: bool,
    /// The total budget ran out.
    over_budget: bool,
}

/// `FILE 2` metadata.
#[derive(Debug, Default)]
struct FileMeta {
    filepath: String,
    pids: Vec<u32>,
    ppids: Vec<u32>,
    metadata: String,
    category: String,
    duplicated: bool,
}

impl Shared {
    fn handle<R: Read>(
        &self,
        mut conn: Conn<R>,
        begin_body: impl FnOnce(&mut R) -> io::Result<()>,
    ) -> Result<(), Rejected> {
        let header = conn.read_line()?;
        let header = String::from_utf8_lossy(&header);
        let mut parts = header.split_whitespace();
        let command = parts.next().unwrap_or_default();
        let version = parts
            .next()
            .map(str::parse::<u32>)
            .transpose()
            .map_err(|e| Rejected::BadHeader(format!("{header}: {e}")))?;
        if parts.next().is_some() {
            return Err(Rejected::BadHeader(header.to_string()));
        }
        let upload = if command == "FILE" {
            let dest = sanitize_dest(&conn.read_line()?)?;
            let meta = if version.unwrap_or(1) >= 2 {
                read_meta(&mut conn)?
            } else {
                FileMeta::default()
            };
            Some((dest, meta))
        } else {
            None
        };
        {
            let mut state = lock(&self.state);
            if state.streams >= MAX_STREAMS
                || !state.can_add_metadata(conn.header_bytes, self.limits.total_max)
            {
                state.counters.discarded_uploads += 1;
                return Ok(());
            }
            state.streams += 1;
            state.header_bytes += conn.header_bytes;
        }
        begin_body(conn.reader.get_mut())?;
        store::check_dir(&self.root)?;
        if let Some((dest, meta)) = upload {
            return self.upload(&mut conn.reader, &dest, &meta);
        }
        let mut file = match command {
            "BSON" | "PROTO" => {
                let pid = version.ok_or_else(|| Rejected::BadHeader(header.to_string()))?;
                let logs = self.root.join("logs");
                store::check_dir(&logs)?;
                let ext = if command == "BSON" {
                    "bson"
                } else {
                    "protobuf"
                };
                // A reconnect continues the same file but is a new generation.
                let file = store::append(&logs.join(format!("{pid}.{ext}")))?;
                let mut state = lock(&self.state);
                if !state.monitored.contains(&pid) {
                    state.monitored.push(pid);
                }
                if command == "BSON" {
                    *state.bson_generation.entry(pid).or_default() += 1;
                    self.monitored_changed.notify_all();
                }
                file
            }
            "LOG" => {
                if self.log_opened.swap(true, Ordering::SeqCst) {
                    return Err(Rejected::LogReopened);
                }
                store::append(&self.root.join("analysis.log"))?
            }
            other => return Err(Rejected::UnknownCommand(other.to_string())),
        };
        let mut copied = Copied::default();
        self.copy_body(&mut conn.reader, &mut file, None, None, &mut copied)?;
        self.count_caps(&copied);
        Ok(())
    }

    fn upload(&self, reader: &mut impl Read, dest: &str, meta: &FileMeta) -> Result<(), Rejected> {
        if meta.duplicated {
            return self.write_filelog(dest, meta);
        }
        let path = self.root.join(dest);
        let parent = path
            .parent()
            .expect("allowed destinations have a directory");
        if dest.starts_with("aux/") {
            store::check_dir(&self.root.join("aux"))?;
        }
        store::check_dir(parent)?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!("{TEMP_PREFIX}{id}"));
        let mut hasher = Sha256::new();
        let mut copied = Copied::default();
        // Never truncate an existing path; replaceable uploads also go through
        // a new file, then an atomic rename.
        let mut file = File::create_new(&temp)?;
        let result = self.copy_body(
            reader,
            &mut file,
            Some(self.limits.upload_max),
            Some(&mut hasher),
            &mut copied,
        );
        drop(file);
        if let Err(e) = result {
            let _ = fs::remove_file(&temp);
            self.refund(copied.written);
            return Err(e);
        }
        if copied.over_budget {
            let _ = fs::remove_file(&temp);
            self.refund(copied.written);
            lock(&self.state).counters.discarded_uploads += 1;
            return Ok(());
        }
        self.count_caps(&copied);
        let sha = format!("{:x}", hasher.finalize());
        let stored = match self.finalize(dest, &temp, sha, copied.written) {
            Ok(stored) => stored,
            Err(e) => {
                let _ = fs::remove_file(&temp);
                self.refund(copied.written);
                return Err(e.into());
            }
        };
        self.write_filelog(&stored, meta)
    }

    fn count_caps(&self, copied: &Copied) {
        if copied.truncated || copied.over_budget {
            lock(&self.state).counters.truncated_uploads += 1;
        }
    }

    /// Copy the rest of the body into `out`, at most `limit` bytes, charging
    /// every chunk against the total budget. Close instead of draining an
    /// unbounded peer after either cap is exceeded.
    fn copy_body(
        &self,
        reader: &mut impl Read,
        out: &mut impl Write,
        limit: Option<u64>,
        mut hasher: Option<&mut Sha256>,
        copied: &mut Copied,
    ) -> Result<(), Rejected> {
        let mut scratch = [0u8; CHUNK];
        while !copied.truncated {
            let n = match reader.read(&mut scratch) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            if n == 0 {
                break;
            }
            let room = limit.map_or(u64::MAX, |l| l - copied.written);
            let take = usize::try_from(room).map_or(n, |room| room.min(n));
            if take < n {
                copied.truncated = true;
            }
            if take == 0 {
                break;
            }
            if !self.reserve(take as u64) {
                copied.over_budget = true;
                break;
            }
            let chunk = &scratch[..take];
            copied.written += take as u64;
            out.write_all(chunk)?;
            if let Some(h) = hasher.as_mut() {
                h.update(chunk);
            }
        }
        out.flush()?;
        Ok(())
    }

    fn reserve(&self, n: u64) -> bool {
        let mut state = lock(&self.state);
        if n > state.remaining(self.limits.total_max) {
            return false;
        }
        state.counters.stored_bytes += n;
        true
    }

    fn refund(&self, n: u64) {
        let mut state = lock(&self.state);
        state.counters.stored_bytes = state.counters.stored_bytes.saturating_sub(n);
    }

    /// Move a received upload into place with CAPE's dedup and versioning
    /// rules; returns the path it is stored under.
    fn finalize(&self, rel: &str, temp: &Path, sha: String, size: u64) -> io::Result<String> {
        let mut state = lock(&self.state);
        let full = self.root.join(rel);
        let discard = |state: &mut State| {
            let _ = fs::remove_file(temp);
            state.counters.stored_bytes = state.counters.stored_bytes.saturating_sub(size);
        };

        let (dir, name) = rel.rsplit_once('/').expect("allowed upload path");
        let existing_size = store::file_size(&full)?;
        // Process memory dumps are keyed by pid: keep the largest.
        if dir == "memory" || is_replaceable(rel) {
            if dir == "memory" && existing_size.is_some_and(|e| size < e) {
                discard(&mut state);
            } else {
                fs::rename(temp, &full)?;
                if let Some(old) = state.replaceable_sizes.insert(rel.to_string(), size) {
                    state.counters.stored_bytes -= old;
                }
                state.path_to_sha.insert(rel.to_string(), sha);
            }
            return Ok(rel.to_string());
        }

        if let Some(existing) = state.sha_to_path.get(dir).and_then(|index| index.get(&sha))
            && store::file_size(&self.root.join(existing))?.is_some()
        {
            let existing = existing.clone();
            discard(&mut state);
            return Ok(existing);
        }
        if existing_size.is_none() || (existing_size == Some(0) && size > 0) {
            fs::rename(temp, &full)?;
            state.record(dir, rel, sha);
            return Ok(rel.to_string());
        }
        if size == 0 {
            discard(&mut state);
            return Ok(rel.to_string());
        }
        let (stem, ext) = match name.rfind('.') {
            Some(i) if i > 0 => name.split_at(i),
            _ => (name, ""),
        };
        let mut version = 1;
        let candidate = loop {
            let candidate = format!("{dir}/{stem}_{version}{ext}");
            if store::file_size(&self.root.join(&candidate))?.is_none() {
                break candidate;
            }
            if version >= MAX_STREAMS {
                return Err(io::Error::other("too many upload versions"));
            }
            version += 1;
        };
        fs::rename(temp, self.root.join(&candidate))?;
        state.record(dir, &candidate, sha);
        Ok(candidate)
    }

    fn write_filelog(&self, rel: &str, meta: &FileMeta) -> Result<(), Rejected> {
        if UNLOGGED.iter().any(|p| rel.starts_with(p)) {
            return Ok(());
        }
        let category = if LOGGED_CATEGORIES.contains(&meta.category.as_str()) {
            meta.category.as_str()
        } else {
            ""
        };
        let line = serde_json::json!({
            "path": rel,
            "filepath": meta.filepath,
            "pids": meta.pids,
            "ppids": meta.ppids,
            "metadata": meta.metadata,
            "category": category,
        })
        .to_string();
        let digest: [u8; 32] = Sha256::digest(line.as_bytes()).into();
        let mut state = lock(&self.state);
        if state.filelog_seen.contains(&digest) {
            return Ok(());
        }
        let bytes = line.len() as u64 + 1;
        if !state.can_add_metadata(bytes, self.limits.total_max) {
            state.counters.discarded_uploads += 1;
            return Ok(());
        }
        let mut file = store::append(&self.root.join("files.json"))?;
        state.counters.stored_bytes += bytes;
        state.filelog_bytes += bytes;
        writeln!(file, "{line}")?;
        state.filelog_seen.insert(digest);
        Ok(())
    }
}

impl State {
    fn generation(&self, pid: u32) -> u64 {
        self.bson_generation.get(&pid).copied().unwrap_or_default()
    }

    fn remaining(&self, total: u64) -> u64 {
        total - self.header_bytes - self.counters.stored_bytes
    }

    fn can_add_metadata(&self, n: u64, total: u64) -> bool {
        n <= self.remaining(total) && n <= MAX_METADATA - self.header_bytes - self.filelog_bytes
    }

    fn record(&mut self, dir: &str, rel: &str, sha: String) {
        let index = self.sha_to_path.entry(dir.to_owned()).or_default();
        if let Some(old) = self.path_to_sha.insert(rel.to_string(), sha.clone())
            && index.get(&old).is_some_and(|p| p == rel)
        {
            index.remove(&old);
        }
        index.insert(sha, rel.to_string());
    }
}

fn read_meta<R: Read>(conn: &mut Conn<R>) -> Result<FileMeta, Rejected> {
    let text = |line: Vec<u8>| String::from_utf8_lossy(&line).into_owned();
    let pids = |line: Vec<u8>| -> Result<Vec<u32>, Rejected> {
        let line = text(line);
        line.split_whitespace()
            .map(|p| {
                p.parse()
                    .map_err(|e| Rejected::BadHeader(format!("{p}: {e}")))
            })
            .collect()
    };
    let filepath = text(conn.read_line()?);
    let pid_list = pids(conn.read_line()?)?;
    let ppid_list = pids(conn.read_line()?)?;
    let metadata = text(conn.read_line()?);
    let category = text(conn.read_line()?);
    let duplicated = text(conn.read_line()?);
    let duplicated = duplicated
        .trim()
        .parse::<i64>()
        .map_err(|e| Rejected::BadHeader(format!("{duplicated}: {e}")))?
        != 0;
    Ok(FileMeta {
        filepath,
        pids: pid_list,
        ppids: ppid_list,
        metadata,
        category,
        duplicated,
    })
}

/// Validate an upload destination: its directory must be one of
/// [`UPLOAD_DIRS`] and its name a plain file name. `\` becomes `/`, `NUL`
/// and `:` in the name become `X`.
pub fn sanitize_dest(line: &[u8]) -> Result<String, Rejected> {
    let path = String::from_utf8_lossy(line).replace('\\', "/");
    let banned = || Rejected::BannedPath(path.clone());
    let (dir, name) = path.rsplit_once('/').ok_or_else(banned)?;
    let name = name.replace(['\0', ':'], "X");
    if !UPLOAD_DIRS.contains(&dir) || !plain_name(&name) {
        return Err(banned());
    }
    Ok(format!("{dir}/{name}"))
}

/// Windows device names and trailing periods/spaces are aliases even when
/// embedded in a longer destination. Keep the staging namespace private.
pub(crate) fn plain_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 255
        || name.ends_with(['.', ' '])
        || name.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
        || name.chars().any(char::is_control)
        || name
            .get(..TEMP_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(TEMP_PREFIX))
    {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "AUX" | "CON" | "PRN" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|n| {
            matches!(
                n,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

fn is_replaceable(rel: &str) -> bool {
    rel.ends_with("_script.log") || REPLACEABLE.iter().any(|p| rel.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Shutdown, TcpStream};

    fn server(root: &Path, total_max: u64) -> ResultServer {
        ResultServer::start(
            root,
            Limits {
                upload_max: 1024,
                total_max,
                max_connections: 8,
            },
        )
        .expect("start")
    }

    fn handle(server: &ResultServer, bytes: &[u8]) -> Result<(), Rejected> {
        server.shared.handle(Conn::new(bytes), |_| Ok(()))
    }

    #[test]
    fn destinations_are_checked() {
        assert!(matches!(
            sanitize_dest(b"../x"),
            Err(Rejected::BannedPath(_))
        ));
        assert!(matches!(
            sanitize_dest(b"files/../x"),
            Err(Rejected::BannedPath(_))
        ));
        assert!(matches!(
            sanitize_dest(b"C:\\x"),
            Err(Rejected::BannedPath(_))
        ));
        assert!(matches!(
            sanitize_dest(b"/files/x"),
            Err(Rejected::BannedPath(_))
        ));
        assert!(matches!(
            sanitize_dest(b"logs/1.bson"),
            Err(Rejected::BannedPath(_))
        ));
        assert!(matches!(
            sanitize_dest(b"files/.."),
            Err(Rejected::BannedPath(_))
        ));
        assert_eq!(
            sanitize_dest(b"aux/js_console/a").expect("allowed"),
            "aux/js_console/a"
        );
        assert_eq!(
            sanitize_dest(b"shots\\0001.jpg").expect("allowed"),
            "shots/0001.jpg"
        );
        assert_eq!(
            sanitize_dest(b"files/a:b\0c").expect("allowed"),
            "files/aXbXc"
        );
    }

    #[test]
    fn file_upload_outside_the_allowlist_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        let err = handle(&rs, b"FILE\n../x\nbody").expect_err("rejected");
        assert!(matches!(err, Rejected::BannedPath(_)), "{err}");
        assert!(!dir.path().join("x").exists());
        assert!(!dir.path().parent().expect("parent").join("x").exists());

        handle(&rs, b"FILE\naux/js_console/a\nconsole").expect("accepted");
        assert_eq!(
            fs::read(dir.path().join("aux/js_console/a")).expect("stored"),
            b"console"
        );
    }

    #[test]
    fn overlong_lines_are_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        let mut long = b"FILE\nfiles/".to_vec();
        long.extend(std::iter::repeat_n(b'a', 5 * 1024));
        long.extend_from_slice(b"\nbody");
        assert!(matches!(handle(&rs, &long), Err(Rejected::LineTooLong)));
        // Without a newline at all.
        let mut header = b"BSON ".to_vec();
        header.extend(std::iter::repeat_n(b'1', 5 * 1024));
        assert!(matches!(handle(&rs, &header), Err(Rejected::LineTooLong)));
        assert!(matches!(
            handle(&rs, b"HELLO\n"),
            Err(Rejected::UnknownCommand(_))
        ));
        assert!(matches!(
            handle(&rs, b"BSON\n"),
            Err(Rejected::BadHeader(_))
        ));
    }

    #[test]
    fn bson_stream_is_stored_unchanged_and_marks_the_pid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        let body: Vec<u8> = (0..=255u8).cycle().take(200_000).collect();

        let mut client = TcpStream::connect(("127.0.0.1", rs.port())).expect("connect");
        client.write_all(b"BSON 4242\n").expect("header");
        client.write_all(&body).expect("body");
        client.shutdown(Shutdown::Write).expect("shutdown");
        assert!(rs.wait_bson(4242, 0, Duration::from_secs(5)));
        assert!(!rs.wait_bson(7, 0, Duration::from_millis(10)));
        rs.stop(Duration::from_secs(5));

        assert_eq!(
            fs::read(dir.path().join("logs/4242.bson")).expect("log"),
            body
        );
        assert_eq!(rs.monitored_pids(), [4242]);
        assert_eq!(rs.counters().stored_bytes, body.len() as u64);
    }

    #[test]
    fn file_v2_writes_files_json_and_dedupes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        let upload = |dest: &str, body: &str| {
            let msg = format!(
                "FILE 2\n{dest}\nC:\\Users\\a\\drop.exe\n100 101\n4\nmeta\nfiles\n0\n{body}"
            );
            handle(&rs, msg.as_bytes()).expect("upload");
        };
        upload("files/drop.exe", "MZ1");
        upload("files/copy.exe", "MZ1");
        upload("files/drop.exe", "MZ2");

        assert_eq!(
            fs::read(dir.path().join("files/drop.exe")).expect("first"),
            b"MZ1"
        );
        assert!(
            !dir.path().join("files/copy.exe").exists(),
            "same content is deduplicated"
        );
        assert_eq!(
            fs::read(dir.path().join("files/drop_1.exe")).expect("version"),
            b"MZ2"
        );
        let log = fs::read_to_string(dir.path().join("files.json")).expect("files.json");
        let lines: Vec<serde_json::Value> = log
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();
        assert_eq!(lines.len(), 2, "{log}");
        assert_eq!(lines[0]["path"], "files/drop.exe");
        assert_eq!(lines[0]["pids"], serde_json::json!([100, 101]));
        assert_eq!(lines[0]["category"], "files");
        assert_eq!(lines[1]["path"], "files/drop_1.exe");
        assert_eq!(rs.uploads().len(), 2);
    }

    #[test]
    fn caps_truncate_and_discard() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1500);
        let big = vec![b'x'; 2000];
        let mut msg = b"FILE\nCAPE/payload\n".to_vec();
        msg.extend_from_slice(&big);
        handle(&rs, &msg).expect("truncated upload");
        assert_eq!(
            fs::metadata(dir.path().join("CAPE/payload"))
                .expect("kept")
                .len(),
            1024
        );

        let mut msg = b"FILE\nCAPE/second\n".to_vec();
        msg.extend_from_slice(&big[..600]);
        handle(&rs, &msg).expect("discarded upload");
        assert!(!dir.path().join("CAPE/second").exists());
        let counters = rs.counters();
        let metadata_len = fs::metadata(dir.path().join("files.json"))
            .expect("filelog")
            .len();
        assert_eq!(counters.stored_bytes, 1024 + metadata_len);
        assert_eq!(counters.truncated_uploads, 1);
        assert_eq!(counters.discarded_uploads, 1);
    }

    #[test]
    fn stop_interrupts_an_open_result_stream_and_waiters() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        let mut client = TcpStream::connect(rs.server.addr).expect("connect");
        client.write_all(b"BSON 11\n").expect("header");
        assert!(rs.wait_bson(11, 0, Duration::from_secs(2)));
        rs.stop(Duration::ZERO);
        assert_eq!(client.read(&mut [0]).expect("closed"), 0);
        assert!(!rs.wait_bson(11, 1, Duration::from_secs(30)));
    }

    #[test]
    fn attach_requires_fresh_bson_and_successful_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        handle(&rs, b"PROTO 7\n").expect("protobuf");
        assert!(!rs.wait_bson(7, 0, Duration::ZERO));
        handle(&rs, b"BSON 7\nfirst").expect("initial");
        let baseline = rs.bson_generation(7);
        assert!(!rs.wait_bson(7, baseline, Duration::ZERO));
        handle(&rs, b"BSON 7\nsecond").expect("reconnect");
        assert!(rs.wait_bson(7, baseline, Duration::ZERO));
        assert_eq!(
            fs::read(dir.path().join("logs/7.bson")).expect("log"),
            b"firstsecond"
        );

        fs::create_dir(dir.path().join("logs/8.bson")).expect("block file open");
        assert!(handle(&rs, b"BSON 8\n").is_err());
        assert!(!rs.wait_bson(8, 0, Duration::ZERO));
        assert_eq!(rs.monitored_pids(), [7]);
    }

    #[test]
    fn empty_streams_and_metadata_consume_budget() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 160);
        handle(&rs, b"FILE 2\nfiles/a\nsource\n1\n0\nmeta\nfiles\n1\n").expect("metadata");
        let path = dir.path().join("files.json");
        let first = fs::read(&path).expect("record");
        assert_eq!(first.len() as u64, rs.counters().stored_bytes);
        handle(&rs, b"FILE 2\nfiles/b\nsource\n1\n0\nmeta\nfiles\n1\n").expect("over cap");
        assert_eq!(fs::read(path).expect("bounded log"), first);
        for pid in 1..=32 {
            handle(&rs, format!("BSON {pid}\n").as_bytes()).expect("empty");
        }
        assert!(rs.monitored_pids().len() < 32);
        assert!(!dir.path().join("logs/32.bson").exists());
    }

    #[test]
    fn reconnects_count_toward_stream_ceiling() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        lock(&rs.shared.state).streams = MAX_STREAMS - 1;
        handle(&rs, b"BSON 42\none").expect("last allowed");
        let baseline = rs.bson_generation(42);
        handle(&rs, b"BSON 42\ntwo").expect("over cap");
        assert!(!rs.wait_bson(42, baseline, Duration::ZERO));
        assert_eq!(
            fs::read(dir.path().join("logs/42.bson")).expect("log"),
            b"one"
        );
    }

    #[test]
    fn truncation_does_not_drain_the_rest_of_a_stream() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        let mut reader = io::repeat(b'x').take(2 * CHUNK as u64);
        rs.shared
            .upload(&mut reader, "aux/test", &FileMeta::default())
            .expect("upload");
        assert!(reader.limit() > 0);
        assert_eq!(
            fs::metadata(dir.path().join("aux/test"))
                .expect("file")
                .len(),
            1024
        );
    }

    #[test]
    fn duplicate_content_retains_each_destination_category() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        for category in ["aux", "files", "CAPE", "procdump", "memory"] {
            handle(&rs, format!("FILE\n{category}/item\nsame").as_bytes()).expect("upload");
            assert_eq!(
                fs::read(dir.path().join(category).join("item")).expect("kept"),
                b"same"
            );
        }
        let outputs = crate::bundle::outputs(dir.path(), false).expect("outputs");
        assert_eq!(outputs.len(), 4);
        assert_eq!(outputs[0].relation, malbox::ArtifactRelation::Dropped);
        assert_eq!(outputs[1].relation, malbox::ArtifactRelation::Unpacked);
        assert!(outputs[1].analyze);
        assert!(!outputs[2].analyze);
        assert_eq!(outputs[3].relation, malbox::ArtifactRelation::Memdump);
    }

    #[test]
    fn rejects_windows_aliases_and_temporary_names() {
        for name in ["NUL.txt", "com1", "LPT².log", ".. ", "a.", ".MBX-upload-1"] {
            assert!(
                sanitize_dest(format!("files/{name}").as_bytes()).is_err(),
                "{name}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn redirected_store_cannot_modify_or_publish_external_files() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        let external = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        let target = external.path().join("outside");
        fs::write(&target, b"unchanged").expect("fixture");
        fs::hard_link(&target, dir.path().join("analysis.log")).expect("link");
        assert!(handle(&rs, b"LOG\nattempt").is_err());
        symlink(&target, dir.path().join("logs/5.bson")).expect("link");
        assert!(handle(&rs, b"BSON 5\nattempt").is_err());
        assert_eq!(fs::read(&target).expect("unchanged"), b"unchanged");
        fs::remove_dir(dir.path().join("files")).expect("remove");
        symlink(external.path(), dir.path().join("files")).expect("redirect");
        assert!(handle(&rs, b"FILE\nfiles/new\nbody").is_err());
        assert!(!external.path().join("new").exists());
        assert!(crate::bundle::outputs(dir.path(), false).is_err());
    }

    #[test]
    fn analysis_log_opens_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = server(dir.path(), 1 << 20);
        handle(&rs, b"LOG\nline one\n").expect("log");
        assert!(matches!(
            handle(&rs, b"LOG\nagain\n"),
            Err(Rejected::LogReopened)
        ));
        assert_eq!(
            fs::read_to_string(dir.path().join("analysis.log")).expect("log"),
            "line one\n"
        );
    }
}
