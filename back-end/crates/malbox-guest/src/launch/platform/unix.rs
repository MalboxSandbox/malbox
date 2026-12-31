//! Unix process control: sessions and stop signals.

use std::ffi::{CStr, CString, OsStr, OsString, c_char};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{LaunchError, LaunchOutcome, PreparedLaunch, ProcessEntry, WaitOutcome};

/// Environment variable names are case-sensitive.
pub(super) const ENV_NAMES: super::NameCase = super::NameCase::Sensitive;
/// How often [`wait`] looks whether the process is gone.
const WAIT_POLL: Duration = Duration::from_millis(100);
/// Exit code of a child that could not enter its working directory.
const EXIT_CHDIR_FAILED: i32 = 126;
/// Exit code of a child whose `execve` failed.
const EXIT_EXEC_FAILED: i32 = 127;

/// Add the owner execute bit to `path` when it is a file.
pub(super) fn make_executable(path: &Path) -> Result<(), LaunchError> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(());
    };
    if !meta.is_file() {
        return Ok(());
    }
    let mut perms = meta.permissions();
    let mode = perms.mode();
    if mode & 0o100 == 0 {
        perms.set_mode(mode | 0o100);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

/// Nothing to add on Unix.
#[expect(
    clippy::unnecessary_wraps,
    reason = "mirrors the Windows version, which can refuse a launch"
)]
pub(super) fn prepared(launch: PreparedLaunch) -> Result<PreparedLaunch, LaunchError> {
    Ok(launch)
}

pub(super) fn create(launch: &PreparedLaunch) -> Result<LaunchOutcome, LaunchError> {
    let pid = if launch.suspended {
        create_stopped(launch)?
    } else {
        create_running(launch)?
    };
    Ok(LaunchOutcome {
        pid,
        suspended: launch.suspended,
    })
}

fn new_session() -> io::Result<()> {
    // SAFETY: `setsid` takes no arguments and is async-signal-safe.
    if unsafe { libc::setsid() } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn create_running(launch: &PreparedLaunch) -> Result<u32, LaunchError> {
    let mut cmd = Command::new(&launch.program);
    let (argv0, args) = launch
        .argv
        .split_first()
        .expect("prepare never leaves argv empty");
    cmd.arg0(argv0)
        .args(args)
        .env_clear()
        .envs(
            launch
                .env
                .iter()
                .map(|(k, v)| (k.as_os_str(), v.as_os_str())),
        )
        .current_dir(&launch.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: `new_session` only calls `setsid`, which is async-signal-safe.
    unsafe { cmd.pre_exec(new_session) };
    let mut child = cmd.spawn()?;
    let pid = child.id();
    // Reap the child so it does not linger as a zombie in a long-lived caller.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

fn c_string(value: &OsStr) -> Result<CString, LaunchError> {
    CString::new(value.as_bytes())
        .map_err(|_| LaunchError::Invalid(format!("{} contains a NUL byte", value.display())))
}

/// NULL-terminated pointer array over `strings`, valid while they live.
fn pointers(strings: &[CString]) -> Vec<*const c_char> {
    strings
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect()
}

fn is_executable(path: &CStr) -> bool {
    // SAFETY: `path` is a valid NUL-terminated string for the call.
    unsafe { libc::access(path.as_ptr(), libc::X_OK) == 0 }
}

/// Absolute path of the executable `program` names: relative to `base` when
/// it contains a `/`, else the first executable file on the `PATH` of `env`.
pub(super) fn find_executable(
    program: &Path,
    base: &Path,
    env: &[(OsString, OsString)],
) -> Result<PathBuf, LaunchError> {
    let executable = |path: &Path| -> Result<bool, LaunchError> {
        Ok(path.is_file() && is_executable(&c_string(path.as_os_str())?))
    };
    if program.as_os_str().as_bytes().contains(&b'/') {
        let path = base.join(program);
        if executable(&path)? {
            return Ok(path);
        }
        return Err(LaunchError::Os(format!(
            "{} is not an executable file",
            path.display()
        )));
    }
    let search = env
        .iter()
        .find(|(key, _)| key == "PATH")
        .map_or(OsStr::new(""), |(_, value)| value.as_os_str());
    for dir in std::env::split_paths(search) {
        let path = base.join(dir).join(program);
        if executable(&path)? {
            return Ok(path);
        }
    }
    Err(LaunchError::Os(format!(
        "{} not found on PATH",
        program.display()
    )))
}

/// `KEY=VALUE` strings of `env`.
fn environment(env: &[(OsString, OsString)]) -> Result<Vec<CString>, LaunchError> {
    env.iter()
        .map(|(key, value)| {
            let mut entry = key.clone().into_vec();
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            CString::new(entry).map_err(|_| {
                LaunchError::Invalid("an environment variable contains a NUL byte".into())
            })
        })
        .collect()
}

/// Everything the forked child needs, allocated before the fork.
struct ChildImage {
    program: CString,
    argv: Vec<*const c_char>,
    envp: Vec<*const c_char>,
    cwd: CString,
    null: RawFd,
}

/// Runs in the forked child: new session, working directory, null standard
/// streams, stop, then exec. Only async-signal-safe calls; never returns.
fn exec_stopped(image: &ChildImage) -> ! {
    // SAFETY: `setsid` takes no arguments and is async-signal-safe.
    unsafe { libc::setsid() };
    // SAFETY: `cwd` is a valid NUL-terminated string.
    let entered = unsafe { libc::chdir(image.cwd.as_ptr()) };
    if entered != 0 {
        // SAFETY: `_exit` is async-signal-safe and does not return.
        unsafe { libc::_exit(EXIT_CHDIR_FAILED) };
    }
    for fd in 0..=2 {
        // SAFETY: `null` is an open descriptor; `dup2` is async-signal-safe.
        unsafe { libc::dup2(image.null, fd) };
    }
    // Undo what the helper's runtime changed, as `std::process::Command`
    // does: Rust ignores SIGPIPE, and the caller may have blocked signals.
    // SAFETY: `signal` is async-signal-safe and takes plain values.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    // SAFETY: an all-zero `sigset_t` is a valid value to initialise.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is a valid signal set on this stack.
    unsafe { libc::sigemptyset(&raw mut set) };
    // SAFETY: `set` is initialised; `sigprocmask` is async-signal-safe.
    unsafe { libc::sigprocmask(libc::SIG_SETMASK, &raw const set, std::ptr::null_mut()) };
    // SAFETY: `raise` is async-signal-safe; SIGSTOP stops this process until SIGCONT.
    unsafe { libc::raise(libc::SIGSTOP) };
    // SAFETY: `program` is NUL-terminated; `argv` and `envp` are NULL-terminated
    // arrays of NUL-terminated strings the parent built before the fork.
    unsafe {
        libc::execve(
            image.program.as_ptr(),
            image.argv.as_ptr(),
            image.envp.as_ptr(),
        )
    };
    // SAFETY: `_exit` is async-signal-safe and does not return.
    unsafe { libc::_exit(EXIT_EXEC_FAILED) }
}

/// Fork a child that stops itself right before `execve`, and return once it
/// is stopped. `std::process::Command` cannot do this: its `spawn` blocks
/// until the exec happened.
fn create_stopped(launch: &PreparedLaunch) -> Result<u32, LaunchError> {
    let argv = launch
        .argv
        .iter()
        .map(|arg| c_string(arg))
        .collect::<Result<Vec<_>, _>>()?;
    let env = environment(&launch.env)?;
    let null: File = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    let image = ChildImage {
        program: c_string(launch.program.as_os_str())?,
        argv: pointers(&argv),
        envp: pointers(&env),
        cwd: c_string(launch.cwd.as_os_str())?,
        null: null.as_raw_fd(),
    };

    // SAFETY: the child only runs `exec_stopped`, which makes async-signal-safe
    // calls on memory allocated before the fork.
    let pid = unsafe { libc::fork() };
    if pid == -1 {
        return Err(os_error("fork"));
    }
    if pid == 0 {
        exec_stopped(&image);
    }

    loop {
        let mut status = 0;
        // SAFETY: `status` is a valid out pointer; `pid` is our child.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, libc::WUNTRACED) };
        if waited == -1 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(os_error("waitpid"));
        }
        if libc::WIFSTOPPED(status) {
            break;
        }
        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == EXIT_CHDIR_FAILED {
            return Err(LaunchError::Os(format!(
                "cannot enter working directory {}",
                launch.cwd.display()
            )));
        }
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            return Err(LaunchError::Os(
                "the process ended before it could be suspended".into(),
            ));
        }
    }
    // Reap the child so it does not linger as a zombie in a long-lived caller.
    std::thread::spawn(move || {
        loop {
            let mut status = 0;
            // SAFETY: `status` is a valid out pointer; `pid` is our child.
            let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            let interrupted =
                waited == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted;
            if !interrupted {
                break;
            }
        }
    });
    u32::try_from(pid).map_err(|_| LaunchError::Os(format!("fork returned pid {pid}")))
}

fn os_error(call: &str) -> LaunchError {
    LaunchError::Os(format!("{call} failed: {}", io::Error::last_os_error()))
}

/// `pid` as a `pid_t` naming one process (never 0, which means "my group").
fn native_pid(pid: u32) -> Result<libc::pid_t, LaunchError> {
    match libc::pid_t::try_from(pid) {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(LaunchError::Invalid(format!("invalid pid {pid}"))),
    }
}

/// Send `signal` to `target`; the error is captured right after the call.
fn send(target: libc::pid_t, signal: i32) -> io::Result<()> {
    // SAFETY: `kill` takes plain integers.
    if unsafe { libc::kill(target, signal) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn signal_error(what: &str, pid: libc::pid_t, e: &io::Error) -> LaunchError {
    LaunchError::Os(format!("failed to {what} process {pid}: {e}"))
}

pub(super) fn resume(pid: u32) -> Result<(), LaunchError> {
    let pid = native_pid(pid)?;
    send(pid, libc::SIGCONT).map_err(|e| signal_error("resume", pid, &e))
}

/// Whether `pid` names a process that has not ended.
fn is_running(pid: libc::pid_t) -> bool {
    // SAFETY: `kill` takes plain integers; signal 0 only checks existence.
    let exists = unsafe { libc::kill(pid, 0) } == 0
        || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
    exists && !awaits_reaping(pid)
}

/// Whether process `pid` has ended and only waits for its parent to collect
/// it.
#[cfg(target_os = "linux")]
fn awaits_reaping(pid: libc::pid_t) -> bool {
    std::fs::read(format!("/proc/{pid}/stat"))
        .is_ok_and(|stat| Stat::parse(&String::from_utf8_lossy(&stat)).is_some_and(|s| s.ended()))
}

#[cfg(not(target_os = "linux"))]
fn awaits_reaping(_pid: libc::pid_t) -> bool {
    false
}

pub(super) fn wait(pid: u32, timeout: Duration) -> Result<WaitOutcome, LaunchError> {
    let pid = native_pid(pid)?;
    let deadline = Instant::now() + timeout;
    loop {
        if !is_running(pid) {
            return Ok(WaitOutcome {
                exited: true,
                exit_code: None,
            });
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(WaitOutcome {
                exited: false,
                exit_code: None,
            });
        }
        std::thread::sleep(left.min(WAIT_POLL));
    }
}

pub(super) fn kill(pid: u32) -> Result<(), LaunchError> {
    let pid = native_pid(pid)?;
    // A process we launched leads its own session, so its pid is also its
    // group id; any other process is killed on its own.
    match send(-pid, libc::SIGKILL) {
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => send(pid, libc::SIGKILL),
        other => other,
    }
    .map_err(|e| signal_error("kill", pid, &e))
}

#[cfg(target_os = "linux")]
pub(super) fn processes() -> Result<Vec<ProcessEntry>, LaunchError> {
    let table = std::fs::read_dir("/proc")
        .map_err(|e| LaunchError::Os(format!("cannot read /proc: {e}")))?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        // A process that exits meanwhile is simply not in the table.
        .filter_map(|pid| {
            let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
            let stat = String::from_utf8_lossy(&stat);
            let stat = Stat::parse(&stat).filter(|stat| !stat.ended())?;
            Some(ProcessEntry {
                pid: stat.pid,
                ppid: stat.ppid,
                start_time: stat.start_time,
                name: stat.name.to_owned(),
                path: std::fs::read_link(format!("/proc/{pid}/exe")).map_or_else(
                    |_| String::new(),
                    |path| path.to_string_lossy().into_owned(),
                ),
            })
        })
        .collect();
    Ok(table)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn processes() -> Result<Vec<ProcessEntry>, LaunchError> {
    Err(LaunchError::Os(
        "the process table cannot be read on this platform".into(),
    ))
}

/// The used fields of a `/proc/<pid>/stat` line.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
struct Stat<'line> {
    pid: u32,
    name: &'line str,
    /// State of the main thread.
    state: &'line str,
    ppid: u32,
    threads: u32,
    start_time: u64,
}

#[cfg(target_os = "linux")]
impl<'line> Stat<'line> {
    /// The command name is parenthesised and may itself contain spaces and
    /// `)`.
    fn parse(line: &'line str) -> Option<Self> {
        /// Fields between the parent pid (4) and the thread count (20).
        const PPID_TO_THREADS: usize = 15;

        let (head, rest) = line.rsplit_once(')')?;
        let (pid, name) = head.split_once('(')?;
        let mut fields = rest.split_ascii_whitespace();
        Some(Self {
            pid: pid.trim().parse().ok()?,
            name,
            state: fields.next()?,
            ppid: fields.next()?.parse().ok()?,
            threads: fields.nth(PPID_TO_THREADS)?.parse().ok()?,
            // Field 22, after one that is always 0.
            start_time: fields.nth(1)?.parse().ok()?,
        })
    }

    /// Whether the whole process has ended. A main thread that exited alone
    /// (`pthread_exit`) is a zombie too, while the other threads run on.
    fn ended(&self) -> bool {
        match self.state {
            "Z" => self.threads <= 1,
            "X" | "x" => true,
            _ => false,
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn stat_lines_with_odd_names_parse() {
        let line = "77 (a) R (b) S 12 77 77 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 98765 1 2";
        assert_eq!(
            Stat::parse(line),
            Some(Stat {
                pid: 77,
                name: "a) R (b",
                state: "S",
                ppid: 12,
                threads: 1,
                start_time: 98765,
            })
        );
        assert_eq!(Stat::parse("77 (sh"), None);
    }

    /// A forked child starts a second thread and ends its main one, as
    /// `pthread_exit` in `main` does.
    #[test]
    fn a_process_whose_main_thread_left_is_still_running() {
        extern "C" fn linger(_: *mut libc::c_void) -> *mut libc::c_void {
            // SAFETY: `pause` only waits for a signal.
            unsafe { libc::pause() };
            std::ptr::null_mut()
        }

        // SAFETY: the child only calls the C library and never returns.
        let pid = unsafe { libc::fork() };
        assert_ne!(pid, -1, "fork failed");
        if pid == 0 {
            let mut thread = 0;
            // SAFETY: `thread` is a valid out pointer; no attributes, no argument.
            unsafe {
                libc::pthread_create(
                    &raw mut thread,
                    std::ptr::null(),
                    linger,
                    std::ptr::null_mut(),
                )
            };
            // SAFETY: exits only the calling thread, the only one after `fork`.
            unsafe { libc::syscall(libc::SYS_exit, 0) };
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        let state = loop {
            let line = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("stat");
            let state = Stat::parse(&line).expect("a stat line").state.to_owned();
            if state == "Z" || Instant::now() >= deadline {
                break state;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let running = is_running(pid);
        let listed =
            processes().map(|table| table.iter().any(|p| i64::from(p.pid) == i64::from(pid)));
        send(pid, libc::SIGKILL).expect("kill the child");
        let mut status = 0;
        // SAFETY: `status` is a valid out pointer; `pid` is our child.
        unsafe { libc::waitpid(pid, &raw mut status, 0) };

        assert_eq!(state, "Z", "the main thread exited");
        assert!(running, "the other thread still runs");
        assert!(listed.expect("process table"), "it is in the table");
        assert!(!is_running(pid), "killed and reaped");
    }

    #[test]
    fn a_process_ends_with_its_last_thread() {
        let ended = |state: &str, threads: u32| {
            let line = format!("7 (a) {state} 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 {threads} 0 9");
            Stat::parse(&line).expect("a stat line").ended()
        };
        assert!(!ended("S", 1));
        assert!(ended("Z", 1));
        assert!(!ended("Z", 2), "only the main thread exited");
        assert!(ended("X", 1));
    }
}
