//! The daemon's side of a scan worker: starting it, talking to it, and
//! killing it when it takes too long or too much memory.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use malbox_config::HuntsConfig;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::protocol::{LoadedSet, Outcome, Reply, Request, RuleSet};
use crate::worker::WORKER_ARG;

/// Longest a worker may take to start and compile its rules.
const LOAD_DEADLINE: Duration = Duration::from_secs(60);
/// Added to the scan timeout, which the scanner itself enforces but only
/// checks now and then, before the worker is killed.
const SCAN_GRACE: Duration = Duration::from_secs(30);
/// How long a worker that closed its output may take to exit.
const EXIT_DEADLINE: Duration = Duration::from_secs(5);
/// Longest reply line.
const MAX_REPLY_BYTES: u64 = 16 << 20;
/// How often the memory use of a busy worker is read.
#[cfg(target_os = "linux")]
const MEMORY_CHECK: Duration = Duration::from_millis(250);
/// Environment a worker inherits. Not the rest: the daemon's environment can
/// hold storage credentials.
const INHERITED_ENV: [&str; 2] = ["LD_LIBRARY_PATH", "RUST_BACKTRACE"];

/// The program that runs [`worker_main`](crate::worker_main).
#[derive(Debug, Clone)]
pub struct WorkerCommand {
    /// Executable.
    pub program: PathBuf,
    /// Its arguments.
    pub args: Vec<OsString>,
}

impl WorkerCommand {
    /// The running program with [`WORKER_ARG`].
    ///
    /// # Errors
    ///
    /// Fails when the path of the running program is unknown.
    pub fn this_program() -> io::Result<Self> {
        // The link leads to the running executable even after an upgrade
        // replaced the file, so both sides speak the same protocol.
        let program = if cfg!(target_os = "linux") {
            PathBuf::from("/proc/self/exe")
        } else {
            std::env::current_exe()?
        };
        Ok(Self {
            program,
            args: vec![WORKER_ARG.into()],
        })
    }
}

/// Why a worker cannot be used anymore.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WorkerFailure {
    /// It could not be started.
    #[error("the scan process could not be started: {0}")]
    Spawn(#[source] io::Error),
    /// It ended by itself; holds its exit status.
    #[error("the scan process ended unexpectedly ({0})")]
    Exited(String),
    /// It did not answer in time and was killed.
    #[error("the scan process took too long")]
    Deadline,
    /// It used too much memory and was killed.
    #[error("the scan process used too much memory")]
    Memory,
    /// It answered something unexpected and was killed.
    #[error("the scan process gave an unexpected answer: {0}")]
    Protocol(String),
}

/// What a worker made of one file.
#[derive(Debug)]
pub(crate) enum ScanReply {
    /// The file could not be read.
    Unreadable(String),
    /// The outcomes of the first sets, in order. With a `failure` the worker
    /// broke while scanning with the first set that has no outcome.
    Scanned {
        outcomes: Vec<Outcome>,
        failure: Option<WorkerFailure>,
    },
}

/// A running worker with loaded rules, killed when dropped.
#[derive(Debug)]
pub(crate) struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    scan_deadline: Duration,
    memory_limit: u64,
}

impl Worker {
    /// Starts a worker and has it compile `sets`; returns how each compiled,
    /// in order.
    pub(crate) async fn start(
        command: &WorkerCommand,
        settings: &HuntsConfig,
        sets: Vec<RuleSet>,
    ) -> Result<(Self, Vec<LoadedSet>), WorkerFailure> {
        let mut cmd = Command::new(&command.program);
        cmd.args(&command.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .current_dir("/")
            .env_clear()
            .envs(
                INHERITED_ENV
                    .into_iter()
                    .filter_map(|name| Some((name, std::env::var_os(name)?))),
            )
            .kill_on_drop(true);
        // Ctrl-C in a terminal must reach only the daemon, which then stops
        // its workers in order.
        #[cfg(unix)]
        cmd.process_group(0);
        let mut child = cmd.spawn().map_err(WorkerFailure::Spawn)?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(WorkerFailure::Protocol("no pipes".to_owned()));
        };
        let mut worker = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            scan_deadline: Duration::from_secs(settings.scan_timeout_secs) + SCAN_GRACE,
            memory_limit: settings.worker_memory_bytes,
        };

        let ids: Vec<i64> = sets.iter().map(|s| s.id).collect();
        let request = Request::Load {
            sets,
            scan_timeout_secs: settings.scan_timeout_secs,
        };
        match worker.exchange(Some(&request), LOAD_DEADLINE).await? {
            Reply::Loaded { sets } if sets.iter().map(|s| s.id).eq(ids) => Ok((worker, sets)),
            _ => Err(WorkerFailure::Protocol(
                "it did not load the rules".to_owned(),
            )),
        }
    }

    /// Scans the file at `path` with the loaded `sets`. After a failure the
    /// worker is dead; start another one.
    pub(crate) async fn scan(&mut self, path: &Path, sets: &[i64]) -> ScanReply {
        let mut outcomes = Vec::with_capacity(sets.len());
        let request = Request::Scan {
            path: path.to_owned(),
            sets: sets.to_vec(),
        };
        let mut request = Some(&request);
        for expected in sets {
            let failure = match self.exchange(request.take(), self.scan_deadline).await {
                Ok(Reply::Scanned { set, outcome }) if set == *expected => {
                    outcomes.push(outcome);
                    continue;
                }
                Ok(Reply::Unreadable { error }) if outcomes.is_empty() => {
                    return ScanReply::Unreadable(error);
                }
                Ok(_) => WorkerFailure::Protocol("a reply to another request".to_owned()),
                Err(failure) => failure,
            };
            // Nobody waits for the rest of its answers.
            let _ = self.child.start_kill();
            return ScanReply::Scanned {
                outcomes,
                failure: Some(failure),
            };
        }
        ScanReply::Scanned {
            outcomes,
            failure: None,
        }
    }

    /// Sends `request`, if any, and reads one reply.
    async fn exchange(
        &mut self,
        request: Option<&Request>,
        deadline: Duration,
    ) -> Result<Reply, WorkerFailure> {
        let over_memory = memory_exceeded(self.child.id(), self.memory_limit);
        let transfer = async {
            if let Some(request) = request {
                let mut line = serde_json::to_vec(request)
                    .map_err(|e| WorkerFailure::Protocol(e.to_string()))?;
                line.push(b'\n');
                // A failed write means it exited, which the read reports.
                let _ = self.stdin.write_all(&line).await;
            }
            let mut line = Vec::new();
            let read = (&mut self.stdout)
                .take(MAX_REPLY_BYTES)
                .read_until(b'\n', &mut line)
                .await;
            read.map_err(|e| WorkerFailure::Protocol(e.to_string()))?;
            Ok(line)
        };
        let line = tokio::select! {
            line = transfer => line?,
            () = over_memory => return Err(WorkerFailure::Memory),
            () = tokio::time::sleep(deadline) => return Err(WorkerFailure::Deadline),
        };
        if line.ends_with(b"\n") {
            return serde_json::from_slice(&line)
                .map_err(|e| WorkerFailure::Protocol(e.to_string()));
        }
        if u64::try_from(line.len()).is_ok_and(|n| n >= MAX_REPLY_BYTES) {
            return Err(WorkerFailure::Protocol("it is too long".to_owned()));
        }
        let status = match tokio::time::timeout(EXIT_DEADLINE, self.child.wait()).await {
            Ok(Ok(status)) => status.to_string(),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "it closed its output".to_owned(),
        };
        Err(WorkerFailure::Exited(status))
    }
}

/// Completes once the process uses more than `limit` bytes of private memory.
///
/// Not `RLIMIT_AS`: the YARA runtime reserves far more address space than it
/// uses.
#[cfg(target_os = "linux")]
async fn memory_exceeded(pid: Option<u32>, limit: u64) {
    let Some(pid) = pid else {
        return std::future::pending().await;
    };
    let mut interval = tokio::time::interval(MEMORY_CHECK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // The first tick is immediate, so a worker that grows from one short
        // scan to the next is noticed too.
        interval.tick().await;
        if private_memory(pid).is_some_and(|used| used > limit) {
            return;
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn memory_exceeded(_pid: Option<u32>, _limit: u64) {
    std::future::pending().await
}

/// `RssAnon` of a process in bytes; `None` once it exited.
#[cfg(target_os = "linux")]
fn private_memory(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("RssAnon:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kib * 1024)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A worker that is a shell script.
    fn script(script: &str) -> WorkerCommand {
        WorkerCommand {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
        }
    }

    const LOADED: &str = r#"read -r _; echo '{"Loaded":{"sets":[{"id":1,"check":{"rules":[],"errors":[],"warnings":[]}},{"id":2,"check":{"rules":[],"errors":[],"warnings":[]}}]}}'"#;

    fn sets() -> Vec<RuleSet> {
        [1, 2]
            .map(|id| RuleSet {
                id,
                source: String::new(),
            })
            .to_vec()
    }

    async fn start(rest: &str) -> Result<Worker, WorkerFailure> {
        let command = script(&format!("{LOADED}; {rest}"));
        Worker::start(&command, &HuntsConfig::default(), sets())
            .await
            .map(|(worker, _)| worker)
    }

    #[tokio::test]
    async fn a_crash_keeps_the_outcomes_received_before_it() {
        let mut worker =
            start(r#"read -r _; echo '{"Scanned":{"set":1,"outcome":"Timeout"}}'; exit 3"#)
                .await
                .unwrap();
        let ScanReply::Scanned { outcomes, failure } = worker.scan(Path::new("/x"), &[1, 2]).await
        else {
            panic!("the file is not at fault");
        };
        assert_eq!(outcomes, [Outcome::Timeout]);
        let failure = failure.expect("the worker exited").to_string();
        assert!(failure.contains("exit status: 3"), "{failure}");
    }

    #[tokio::test]
    async fn replies_about_other_sets_are_refused() {
        let mut worker =
            start(r#"read -r _; echo '{"Scanned":{"set":2,"outcome":"Timeout"}}'; read -r _"#)
                .await
                .unwrap();
        let reply = worker.scan(Path::new("/x"), &[1, 2]).await;
        assert!(
            matches!(
                &reply,
                ScanReply::Scanned { outcomes, failure: Some(WorkerFailure::Protocol(_)) }
                    if outcomes.is_empty()
            ),
            "{reply:?}"
        );
    }

    #[tokio::test]
    async fn workers_do_not_see_the_daemons_environment() {
        assert!(std::env::var_os("PATH").is_some());
        let command = script(r#"test -z "$HOME$CARGO_PKG_NAME" && exit 7; exit 8"#);
        let failure = Worker::start(&command, &HuntsConfig::default(), sets())
            .await
            .unwrap_err()
            .to_string();
        assert!(failure.contains("exit status: 7"), "{failure}");
    }

    #[tokio::test]
    async fn a_missing_program_is_a_spawn_failure() {
        let command = WorkerCommand {
            program: "/nonexistent/worker".into(),
            args: vec![],
        };
        let failure = Worker::start(&command, &HuntsConfig::default(), sets())
            .await
            .unwrap_err();
        assert!(matches!(failure, WorkerFailure::Spawn(_)), "{failure:?}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_worker_over_its_memory_limit_is_killed() {
        let settings = HuntsConfig {
            worker_memory_bytes: 1,
            ..HuntsConfig::default()
        };
        let failure = Worker::start(&script("sleep 60"), &settings, sets())
            .await
            .unwrap_err();
        assert!(matches!(failure, WorkerFailure::Memory), "{failure:?}");
    }
}
