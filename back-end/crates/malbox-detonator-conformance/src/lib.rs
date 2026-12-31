//! Detonator conformance: start every detonation package's command line through
//! a detonator under test and through the stock detonator, with a probe
//! program standing in for the sample and for every tool a package runs,
//! and compare what the probe saw.
//!
//! The probe records its arguments (and on Windows its raw command line),
//! working directory, environment and process id. The harness also checks
//! that a process reported as suspended is stopped until its resume, that
//! the reported process id is the probe's, that `wait` sees the exit and
//! that `kill` ends a running process. The parent process is recorded but
//! not compared: choosing it is what custom detonators are for.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use malbox_database::repositories::machinery::MachinePlatform;
use malbox_guest::launch::{LaunchOutcome, LaunchSpec, WaitOutcome, platform};
use malbox_scheduler::DetonationRequest;
use malbox_scheduler::package::{LaunchInputs, PackageSet, resolve};
use serde::Deserialize;

mod record;

pub use record::{PROBE_EXIT_CODE, RECORD_ENV, Record, SLEEP_ENV};

/// How long a process reported as suspended is watched for running early,
/// where the operating system cannot tell whether it is stopped.
const HOLD_CHECK: Duration = Duration::from_millis(200);
/// How long the probe gets to write its record, and to exit.
const RUN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the probe of the kill check would sleep if not killed.
const KILL_SLEEP_MS: u64 = 30_000;
/// Name of the tool the harness's own cases run.
const TOOL: &str = "probe-tool";
/// A program no case installs.
const MISSING: &str = "malbox-no-such-program";

/// A [`Detonator`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DetonatorCall {
    /// [`Detonator::launch`].
    Launch,
    /// [`Detonator::resume`].
    Resume,
    /// [`Detonator::wait`].
    Wait,
    /// [`Detonator::kill`].
    Kill,
}

impl DetonatorCall {
    /// The call's name, which is also the helper subcommand for it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Launch => "launch",
            Self::Resume => "resume",
            Self::Wait => "wait",
            Self::Kill => "kill",
        }
    }
}

impl fmt::Display for DetonatorCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why the harness could not run, or a detonator call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConformanceError {
    /// A scratch directory or probe copy could not be set up.
    #[error("cannot {context} {}: {source}", path.display())]
    Scratch {
        /// What the harness was doing, completed by `path`.
        context: &'static str,
        /// The path it was working on.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// A detonation package does not resolve.
    #[error("package {package}: {message}")]
    Package {
        /// The package's name.
        package: String,
        /// Why it does not resolve.
        message: String,
    },
    /// A detonator call failed.
    #[error("{call} failed: {message}")]
    Detonator {
        /// The call that failed.
        call: DetonatorCall,
        /// Why it failed.
        message: String,
    },
}

impl ConformanceError {
    /// `call` failed because of `error`.
    fn call(call: DetonatorCall, error: impl fmt::Display) -> Self {
        Self::Detonator {
            call,
            message: error.to_string(),
        }
    }
}

/// A detonator, driven the way the daemon drives one.
pub trait Detonator {
    /// Create the process `spec` describes.
    ///
    /// # Errors
    ///
    /// Why the process was not created.
    fn launch(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, ConformanceError>;
    /// Let a process created suspended run.
    ///
    /// # Errors
    ///
    /// Why it could not be resumed.
    fn resume(&self, pid: u32) -> Result<(), ConformanceError>;
    /// Wait up to `timeout` for process `pid` to exit.
    ///
    /// # Errors
    ///
    /// Why the process state could not be read.
    fn wait(&self, pid: u32, timeout: Duration) -> Result<WaitOutcome, ConformanceError>;
    /// Kill process `pid` and its children.
    ///
    /// # Errors
    ///
    /// Why it could not be killed.
    fn kill(&self, pid: u32) -> Result<(), ConformanceError>;
}

/// The stock detonator, in process: [`platform::prepare`] and
/// [`platform::create`].
#[derive(Debug, Default, Clone, Copy)]
pub struct Stock;

impl Detonator for Stock {
    fn launch(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, ConformanceError> {
        let failed = |e| ConformanceError::call(DetonatorCall::Launch, e);
        platform::create(&platform::prepare(spec).map_err(failed)?).map_err(failed)
    }

    fn resume(&self, pid: u32) -> Result<(), ConformanceError> {
        platform::resume(pid).map_err(|e| ConformanceError::call(DetonatorCall::Resume, e))
    }

    fn wait(&self, pid: u32, timeout: Duration) -> Result<WaitOutcome, ConformanceError> {
        platform::wait(pid, timeout).map_err(|e| ConformanceError::call(DetonatorCall::Wait, e))
    }

    fn kill(&self, pid: u32) -> Result<(), ConformanceError> {
        platform::kill(pid).map_err(|e| ConformanceError::call(DetonatorCall::Kill, e))
    }
}

/// A helper executable speaking the `malbox_guest::launch::cli` protocol, as a
/// helper detonator plugin ships it.
#[derive(Debug)]
pub struct Helper {
    program: PathBuf,
    /// Arguments placed before every subcommand.
    prefix: Vec<String>,
    /// Where spec files are written.
    specs: tempfile::TempDir,
}

impl Helper {
    /// The helper at `program`; `prefix` goes before every subcommand.
    ///
    /// # Errors
    ///
    /// When the directory for spec files cannot be created.
    pub fn new(program: PathBuf, prefix: Vec<String>) -> Result<Self, ConformanceError> {
        Ok(Self {
            program,
            prefix,
            specs: scratch_dir()?,
        })
    }

    /// Run the subcommand for `call` with `args`; its standard output on
    /// success.
    fn call(&self, call: DetonatorCall, args: &[&str]) -> Result<Vec<u8>, ConformanceError> {
        let output = Command::new(&self.program)
            .args(&self.prefix)
            .arg(call.as_str())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                ConformanceError::call(
                    call,
                    format_args!("cannot run {}: {e}", self.program.display()),
                )
            })?;
        if output.status.success() {
            return Ok(output.stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(ConformanceError::Detonator {
            call,
            message: if stderr.is_empty() {
                format!("{} {call}: {}", self.program.display(), output.status)
            } else {
                stderr
            },
        })
    }

    /// The JSON answer of the subcommand for `call`.
    fn json<T: for<'de> Deserialize<'de>>(
        call: DetonatorCall,
        stdout: &[u8],
    ) -> Result<T, ConformanceError> {
        serde_json::from_slice(stdout).map_err(|e| {
            ConformanceError::call(
                call,
                format_args!(
                    "unexpected output {:?}: {e}",
                    String::from_utf8_lossy(stdout).trim()
                ),
            )
        })
    }
}

impl Detonator for Helper {
    fn launch(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, ConformanceError> {
        let call = DetonatorCall::Launch;
        let file = self.specs.path().join("spec.json");
        let data = serde_json::to_vec(spec).map_err(|e| ConformanceError::call(call, e))?;
        std::fs::write(&file, data).map_err(|e| {
            ConformanceError::call(call, format_args!("cannot write the spec: {e}"))
        })?;
        let file = file.to_string_lossy().into_owned();
        Self::json(call, &self.call(call, &["--spec", &file])?)
    }

    fn resume(&self, pid: u32) -> Result<(), ConformanceError> {
        self.call(DetonatorCall::Resume, &["--pid", &pid.to_string()])
            .map(drop)
    }

    fn wait(&self, pid: u32, timeout: Duration) -> Result<WaitOutcome, ConformanceError> {
        let call = DetonatorCall::Wait;
        let millis = timeout.as_millis().to_string();
        let stdout = self.call(call, &["--pid", &pid.to_string(), "--timeout-ms", &millis])?;
        Self::json(call, &stdout)
    }

    fn kill(&self, pid: u32) -> Result<(), ConformanceError> {
        self.call(DetonatorCall::Kill, &["--pid", &pid.to_string()])
            .map(drop)
    }
}

/// One launch to try.
#[derive(Debug, Clone)]
pub struct Case {
    /// What the case is, for the report.
    pub name: String,
    /// The launch, as the daemon resolves it (paths relative to the guest
    /// sample directory).
    pub spec: LaunchSpec,
}

/// The guest platform this harness runs on.
pub fn host_platform() -> MachinePlatform {
    if cfg!(windows) {
        MachinePlatform::Windows
    } else {
        MachinePlatform::Linux
    }
}

/// The sample's path in the sample directory.
fn sample_name(platform: &MachinePlatform) -> &'static str {
    match platform {
        MachinePlatform::Windows => "sample.exe",
        MachinePlatform::Linux => "sample.bin",
    }
}

/// A detonation request naming package `name` and nothing else.
fn request_for(name: &str, platform: &MachinePlatform) -> DetonationRequest {
    DetonationRequest {
        profile: "conformance".into(),
        platform: Some(platform.clone()),
        arch: None,
        machine_id: None,
        snapshot_id: None,
        snapshot_name: None,
        tags: Vec::new(),
        guest_plugins: Vec::new(),
        timeout_secs: 0,
        package: Some(name.into()),
        package_params: BTreeMap::new(),
        args: Vec::new(),
        cwd: None,
        env: BTreeMap::new(),
        plugins: Vec::new(),
        route: "drop".into(),
    }
}

/// A launch of the harness's own tool with `args`, beside the sample.
fn tool_spec(platform: &MachinePlatform, args: &[&str]) -> LaunchSpec {
    let mut spec = LaunchSpec::new(
        std::iter::once(TOOL)
            .chain(args.iter().copied())
            .map(str::to_string)
            .collect(),
    );
    spec.sample = Some(sample_name(platform).into());
    spec
}

/// Every package of `packages` for `platform`, resolved with its parameter
/// defaults, then the harness's own cases: unusual arguments, extra
/// environment, a working directory below the sample directory, the sample
/// by relative path, and a program that does not exist.
///
/// # Errors
///
/// [`ConformanceError::Package`] when a package does not resolve.
pub fn cases(
    platform: &MachinePlatform,
    packages: &PackageSet,
) -> Result<Vec<Case>, ConformanceError> {
    let sample = sample_name(platform);
    let mut cases = Vec::new();
    for package in packages.all().filter(|p| p.platform == *platform) {
        let request = request_for(&package.name, platform);
        let plan = resolve(
            packages,
            &LaunchInputs {
                platform,
                artifact_type: "conformance/sample",
                target: sample,
                sample_root: None,
                request: &request,
            },
        )
        .map_err(|e| ConformanceError::Package {
            package: package.name.clone(),
            message: e,
        })?;
        cases.push(Case {
            name: format!("package {}/{}", platform.as_str(), package.name),
            spec: plan.spec,
        });
    }

    let tool = |args: &[&str]| tool_spec(platform, args);
    let mut env = tool(&[]);
    env.env = BTreeMap::from([
        ("MALBOX_CONFORMANCE_ADDED".to_string(), "1".to_string()),
        ("LANG".to_string(), "C".to_string()),
    ]);
    let mut subdir = tool(&[match platform {
        MachinePlatform::Windows => "..\\sample.exe",
        MachinePlatform::Linux => "../sample.bin",
    }]);
    subdir.cwd = Some("work".into());
    subdir.sample = Some(format!("../{sample}"));
    let by_path = match platform {
        MachinePlatform::Windows => ".\\sample.exe",
        MachinePlatform::Linux => "./sample.bin",
    };
    cases.extend([
        Case {
            name: "unusual arguments".into(),
            spec: tool(&[
                "",
                "two words",
                "tab\there",
                "say \"hi\"",
                "C:\\dir\\",
                "C:\\dir with space\\",
                "trailing\\\\",
                "ünïcödé ∑",
                "%PATH%",
                "$HOME",
                "a&b|c^d",
            ]),
        },
        Case {
            name: "added environment".into(),
            spec: env,
        },
        Case {
            name: "working directory below the sample directory".into(),
            spec: subdir,
        },
        Case {
            name: "sample by relative path".into(),
            spec: LaunchSpec::new(vec![by_path.to_string()]),
        },
        Case {
            name: "missing program".into(),
            spec: LaunchSpec::new(vec![MISSING.into()]),
        },
    ]);
    Ok(cases)
}

/// The kill check: the harness's tool, asked to sleep far longer than the
/// check waits.
fn kill_case(platform: &MachinePlatform) -> Case {
    let mut spec = tool_spec(platform, &[]);
    spec.env.insert(SLEEP_ENV.into(), KILL_SLEEP_MS.to_string());
    Case {
        name: "kill a running process".into(),
        spec,
    }
}

/// What happened when a detonator started a case.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Observation {
    /// The detonator refused or failed to create the process.
    Refused(String),
    /// The detonator reported a process, which never ran the probe.
    Vanished {
        /// The reported process id.
        pid: u32,
        /// What went wrong after the launch, if anything did.
        error: Option<String>,
    },
    /// The probe ran.
    Ran(Box<Seen>),
}

/// A probe run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The process id the detonator reported.
    pub reported_pid: u32,
    /// What the probe recorded.
    pub record: Record,
    /// How the detonator handled suspension.
    pub suspension: Suspension,
    /// What `wait` reported, or why it failed.
    pub exit: Result<WaitOutcome, String>,
}

/// How a detonator handled the request to create the process suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Suspension {
    /// It reported the process as running.
    NotSuspended,
    /// It reported the process as suspended, and it was stopped until
    /// resumed.
    Held,
    /// It reported the process as suspended, but it was running before the
    /// resume.
    RanEarly,
}

/// Kills a launched process when dropped, unless defused, so that no early
/// return leaves a probe running.
struct KillOnDrop<'a> {
    detonator: &'a dyn Detonator,
    /// The process to kill; `None` once defused.
    pid: Option<u32>,
}

impl<'a> KillOnDrop<'a> {
    fn new(detonator: &'a dyn Detonator, pid: u32) -> Self {
        Self {
            detonator,
            pid: Some(pid),
        }
    }

    /// The process is known to have exited: leave it alone.
    fn defuse(&mut self) {
        self.pid = None;
    }
}

impl Drop for KillOnDrop<'_> {
    fn drop(&mut self) {
        if let Some(pid) = self.pid {
            // Best effort: the process may already be gone.
            let _ = self.detonator.kill(pid);
        }
    }
}

/// Whether the operating system reports process `pid` as stopped (by a
/// signal or a tracer); `None` when it cannot tell.
#[cfg(target_os = "linux")]
fn is_stopped(pid: u32) -> Option<bool> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The state follows the command name, which may itself hold `)`.
    let (_, rest) = stat.rsplit_once(')')?;
    Some(matches!(rest.trim_start().chars().next()?, 'T' | 't'))
}

/// Whether every thread of process `pid` is suspended; `None` when that
/// cannot be told (the process is gone or its threads cannot be opened).
///
/// Each thread is suspended once more to read its previous suspend count,
/// then resumed again.
#[cfg(windows)]
fn is_stopped(pid: u32) -> Option<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{
        OpenThread, ResumeThread, SuspendThread, THREAD_SUSPEND_RESUME,
    };

    /// `SuspendThread`'s and `ResumeThread`'s failure value.
    const FAILED: u32 = u32::MAX;

    /// Closes the handle when dropped.
    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle was returned open by the API that created it
            // and is closed exactly once, here.
            unsafe { CloseHandle(self.0) };
        }
    }

    // SAFETY: plain FFI call without pointer arguments.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return None;
    }
    let snapshot = Handle(snapshot);
    let mut entry = THREADENTRY32 {
        dwSize: u32::try_from(size_of::<THREADENTRY32>())
            .expect("THREADENTRY32 is 28 bytes, which fits u32"),
        ..THREADENTRY32::default()
    };
    let mut threads = 0u32;
    let mut all_suspended = true;
    // SAFETY: `snapshot` is an open thread snapshot and `entry` a valid,
    // correctly sized out structure.
    let mut more = unsafe { Thread32First(snapshot.0, &raw mut entry) };
    while more != 0 {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: plain FFI call without pointer arguments.
            let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if thread.is_null() {
                return None;
            }
            let thread = Handle(thread);
            // SAFETY: `thread` is open with THREAD_SUSPEND_RESUME access.
            let previous = unsafe { SuspendThread(thread.0) };
            if previous == FAILED {
                return None;
            }
            // SAFETY: as for `SuspendThread`; this undoes that suspension.
            if unsafe { ResumeThread(thread.0) } == FAILED {
                return None;
            }
            all_suspended &= previous > 0;
            threads += 1;
        }
        // SAFETY: as for `Thread32First`.
        more = unsafe { Thread32Next(snapshot.0, &raw mut entry) };
    }
    (threads > 0).then_some(all_suspended)
}

/// The operating system cannot be asked here.
#[cfg(not(any(target_os = "linux", windows)))]
fn is_stopped(_pid: u32) -> Option<bool> {
    None
}

/// How process `pid`, reported as suspended, was held: stopped by the
/// operating system's account, or where it cannot tell, not running the
/// probe for a while. A probe record already written means it ran.
fn held(pid: u32, record: &Path) -> Suspension {
    let stopped = is_stopped(pid).unwrap_or_else(|| {
        std::thread::sleep(HOLD_CHECK);
        true
    });
    if stopped && !record.exists() {
        Suspension::Held
    } else {
        Suspension::RanEarly
    }
}

/// Wait for the probe's record at `path`.
fn read_record(path: &Path, timeout: Duration) -> Option<Record> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(data) = std::fs::read(path) {
            return serde_json::from_slice(&data).ok();
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Start `spec` with `detonator` and watch the probe write `record`.
fn observe(detonator: &dyn Detonator, spec: &LaunchSpec, record: &Path) -> Observation {
    let _ = std::fs::remove_file(record);
    let outcome = match detonator.launch(spec) {
        Ok(outcome) => outcome,
        Err(e) => return Observation::Refused(e.to_string()),
    };
    let mut guard = KillOnDrop::new(detonator, outcome.pid);
    let suspension = if outcome.suspended {
        let suspension = held(outcome.pid, record);
        if let Err(e) = detonator.resume(outcome.pid) {
            return Observation::Vanished {
                pid: outcome.pid,
                error: Some(e.to_string()),
            };
        }
        suspension
    } else {
        Suspension::NotSuspended
    };
    let Some(seen) = read_record(record, RUN_TIMEOUT) else {
        return Observation::Vanished {
            pid: outcome.pid,
            error: None,
        };
    };
    let exit = detonator.wait(outcome.pid, RUN_TIMEOUT);
    if exit.as_ref().is_ok_and(|waited| waited.exited) {
        guard.defuse();
    }
    Observation::Ran(Box::new(Seen {
        reported_pid: outcome.pid,
        record: seen,
        suspension,
        exit: exit.map_err(|e| e.to_string()),
    }))
}

/// Start a probe that sleeps, then kill it; `Ok` when the kill ended it.
fn check_kill(detonator: &dyn Detonator, spec: &LaunchSpec, record: &Path) -> Result<(), String> {
    let _ = std::fs::remove_file(record);
    let outcome = detonator.launch(spec).map_err(|e| e.to_string())?;
    let mut guard = KillOnDrop::new(detonator, outcome.pid);
    if outcome.suspended {
        detonator.resume(outcome.pid).map_err(|e| e.to_string())?;
    }
    read_record(record, RUN_TIMEOUT).ok_or("the probe never ran")?;
    detonator.kill(outcome.pid).map_err(|e| e.to_string())?;
    let waited = detonator
        .wait(outcome.pid, RUN_TIMEOUT)
        .map_err(|e| e.to_string())?;
    if waited.exited {
        guard.defuse();
        Ok(())
    } else {
        Err("the process was still running after kill".into())
    }
}

/// Where `a` and `b` disagree, by key.
fn env_differences(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Vec<String> {
    let keys: std::collections::BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    keys.into_iter()
        .filter(|k| a.get(*k) != b.get(*k))
        .map(|k| match (a.get(k), b.get(k)) {
            (Some(x), Some(y)) => format!("{k}: {x:?} instead of {y:?}"),
            (Some(_), None) => format!("{k} missing"),
            _ => format!("{k} added"),
        })
        .collect()
}

/// How the run of the detonator under test (`custom`) differs from the
/// stock detonator's run of the same case.
pub fn differences(stock: &Observation, custom: &Observation) -> Vec<String> {
    match (stock, custom) {
        (Observation::Refused(_), Observation::Refused(_)) => Vec::new(),
        (Observation::Refused(e), _) => {
            vec![format!(
                "starts a process the stock detonator refuses ({e})"
            )]
        }
        (_, Observation::Refused(e)) => vec![format!("refused: {e}")],
        (_, Observation::Vanished { pid, error }) => vec![format!(
            "reported process {pid}, which never ran the program{}",
            error
                .as_ref()
                .map_or_else(String::new, |e| format!(" ({e})"))
        )],
        (Observation::Vanished { .. }, Observation::Ran(_)) => {
            vec!["ran a process the stock detonator could not run".into()]
        }
        (Observation::Ran(s), Observation::Ran(c)) => ran_differences(s, c),
    }
}

fn ran_differences(stock: &Seen, custom: &Seen) -> Vec<String> {
    let mut found = Vec::new();
    let (s, c) = (&stock.record, &custom.record);
    if c.argv != s.argv {
        found.push(format!("arguments {:?} instead of {:?}", c.argv, s.argv));
    }
    if c.command_line != s.command_line {
        found.push(format!(
            "command line {:?} instead of {:?}",
            c.command_line, s.command_line
        ));
    }
    if c.cwd != s.cwd {
        found.push(format!(
            "working directory {:?} instead of {:?}",
            c.cwd, s.cwd
        ));
    }
    let env = env_differences(&c.env, &s.env);
    if !env.is_empty() {
        found.push(format!("environment: {}", env.join(", ")));
    }
    if custom.reported_pid != c.pid {
        found.push(format!(
            "reported process {}, but the program runs as {}",
            custom.reported_pid, c.pid
        ));
    }
    match (stock.suspension, custom.suspension) {
        (_, Suspension::RanEarly) => {
            found.push("reported the process as suspended, but it ran before the resume".into());
        }
        (Suspension::Held, Suspension::NotSuspended) => {
            found.push("did not create the process suspended (it does not provide suspend)".into());
        }
        _ => {}
    }
    match (&stock.exit, &custom.exit) {
        (Ok(s), Ok(c)) if s.exited && !c.exited => {
            found.push("wait did not see the process exit".into());
        }
        (Ok(s), Ok(c)) if s.exit_code != c.exit_code => found.push(format!(
            "wait reported exit code {:?} instead of {:?}",
            c.exit_code, s.exit_code
        )),
        (Ok(_), Err(e)) => found.push(e.clone()),
        _ => {}
    }
    found
}

/// The result of one case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseReport {
    /// The case's name.
    pub name: String,
    /// How the detonator under test differed from the stock detonator; empty
    /// when it behaved the same.
    pub differences: Vec<String>,
}

/// A fresh temporary directory.
fn scratch_dir() -> Result<tempfile::TempDir, ConformanceError> {
    tempfile::tempdir().map_err(|source| ConformanceError::Scratch {
        context: "create a scratch dir in",
        path: std::env::temp_dir(),
        source,
    })
}

/// Create directory `path` and its parents.
fn create_dir(path: &Path) -> Result<(), ConformanceError> {
    std::fs::create_dir_all(path).map_err(|source| ConformanceError::Scratch {
        context: "create",
        path: path.to_path_buf(),
        source,
    })
}

/// Copy `from` to `to`, keeping it executable.
fn install(from: &Path, to: &Path) -> Result<(), ConformanceError> {
    if to.exists() {
        return Ok(());
    }
    std::fs::copy(from, to)
        .map(drop)
        .map_err(|source| ConformanceError::Scratch {
            context: "copy the probe to",
            path: to.to_path_buf(),
            source,
        })
}

/// The probe copy a bare `argv[0]` finds on `PATH`.
fn tool_file(platform: &MachinePlatform, name: &str) -> String {
    let has_extension = Path::new(name).extension().is_some();
    match platform {
        MachinePlatform::Windows if !has_extension => format!("{name}.exe"),
        _ => name.to_string(),
    }
}

/// The scratch tree of a run: probe copies on `PATH` in `bin`, and a
/// directory per case.
struct Scratch<'a> {
    root: tempfile::TempDir,
    /// The only directory on every case's `PATH`.
    bin: PathBuf,
    /// The probe executable the copies are made of.
    probe: &'a Path,
    /// The sample's name in a case's sample directory.
    sample: &'static str,
}

impl Scratch<'_> {
    /// `spec`, ready to run in its own directory `name`: a probe copy as
    /// the sample, the working directory made and absolute, `PATH` on the
    /// probe copies, the probe told where to record, and a suspended
    /// process asked for (every detonator but plain exec provides one). Also
    /// the path of the probe's record.
    fn case(
        &self,
        name: &str,
        spec: &LaunchSpec,
    ) -> Result<(LaunchSpec, PathBuf), ConformanceError> {
        let dir = self.root.path().join(name);
        let work = dir.join("sample");
        create_dir(&work)?;
        install(self.probe, &work.join(self.sample))?;
        let record = dir.join("record.json");
        let mut spec = spec.clone();
        let cwd = work.join(spec.cwd.as_deref().unwrap_or(""));
        create_dir(&cwd)?;
        spec.cwd = Some(cwd.to_string_lossy().into_owned());
        spec.env
            .insert("PATH".into(), self.bin.to_string_lossy().into_owned());
        spec.env
            .insert(RECORD_ENV.into(), record.to_string_lossy().into_owned());
        spec.suspended = true;
        Ok((spec, record))
    }
}

/// Run every case with the stock detonator and with `custom`, in the same
/// directories, and report how `custom` differed. `probe` is the
/// `malbox-detonator-probe` executable; copies of it stand in for the sample
/// and for every program a case runs by name, on a `PATH` holding only
/// those copies. A last case checks that `custom` can kill a running
/// process.
///
/// # Errors
///
/// [`ConformanceError::Scratch`] when the scratch directories or probe
/// copies cannot be set up.
pub fn run(
    probe: &Path,
    cases: &[Case],
    custom: &dyn Detonator,
) -> Result<Vec<CaseReport>, ConformanceError> {
    let platform = host_platform();
    let root = scratch_dir()?;
    let scratch = Scratch {
        bin: root.path().join("bin"),
        root,
        probe,
        sample: sample_name(&platform),
    };
    create_dir(&scratch.bin)?;
    let mut tools = vec![TOOL.to_string()];
    for case in cases {
        if let Some(first) = case.spec.argv.first()
            && first != scratch.sample
            && first != MISSING
            && !first.contains(['/', '\\'])
        {
            tools.push(first.clone());
        }
    }
    for name in &tools {
        install(probe, &scratch.bin.join(tool_file(&platform, name)))?;
    }

    let mut reports = Vec::with_capacity(cases.len() + 1);
    for (index, case) in cases.iter().enumerate() {
        let (spec, record) = scratch.case(&format!("case-{index}"), &case.spec)?;
        let stock = observe(&Stock, &spec, &record);
        let theirs = observe(custom, &spec, &record);
        reports.push(CaseReport {
            name: case.name.clone(),
            differences: differences(&stock, &theirs),
        });
    }
    let kill = kill_case(&platform);
    let (spec, record) = scratch.case("kill", &kill.spec)?;
    let differences = match (
        check_kill(&Stock, &spec, &record),
        check_kill(custom, &spec, &record),
    ) {
        (Ok(()), Err(e)) => vec![format!("kill check: {e}")],
        _ => Vec::new(),
    };
    reports.push(CaseReport {
        name: kill.name,
        differences,
    });
    Ok(reports)
}
