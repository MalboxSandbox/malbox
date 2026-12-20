//! Linux process creation with `std::process::Command`.
//!
//! The child gets its own session (the daemon kills the sample's process
//! group), standard output and error redirected to files, and no core dumps.
//! A suspended launch stops the child right before `exec`: it reports its pid
//! over a socket and raises `SIGSTOP`; `SIGCONT` from the resume lets it
//! continue into `exec`. `Command::spawn` only returns once the child has
//! exec'd, so the spawn runs on a background thread while this side learns
//! the pid from the socket.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use malbox::prelude::*;

use crate::{Capture, Created, ExitInfo};

/// How long a suspended child may take to report and stop itself.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// How often [`wait_stopped`] looks at the child's state.
const STOP_POLL: Duration = Duration::from_millis(2);

/// Create the process `launch` describes, writing its output to
/// `stdout.log` and `stderr.log` in `output_dir`.
pub(crate) fn create(launch: &PreparedLaunch, output_dir: &Path) -> io::Result<Created> {
    std::fs::create_dir_all(output_dir)?;
    let stdout = output_dir.join("stdout.log");
    let stderr = output_dir.join("stderr.log");
    let cmd = command(launch, File::create(&stdout)?, File::create(&stderr)?)?;
    let exit = Arc::new(Mutex::new(None));
    let pid = if launch.suspended() {
        spawn_stopped(cmd, Arc::clone(&exit))?
    } else {
        spawn_running(cmd, Arc::clone(&exit))?
    };
    Ok(Created {
        outcome: LaunchOutcome::new(pid, launch.suspended()),
        capture: Some(Capture {
            stdout,
            stderr,
            exit,
        }),
    })
}

/// The command for `launch`: exactly its program, `argv` (`argv[0]`
/// included), environment and working directory.
fn command(launch: &PreparedLaunch, stdout: File, stderr: File) -> io::Result<Command> {
    let (argv0, args) = launch
        .argv()
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty argv"))?;
    let mut cmd = Command::new(launch.program());
    cmd.arg0(argv0)
        .args(args)
        .env_clear()
        .envs(launch.env().iter().map(|(k, v)| (k, v)))
        .current_dir(launch.cwd())
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    Ok(cmd)
}

fn spawn_running(mut cmd: Command, exit: Arc<Mutex<Option<ExitInfo>>>) -> io::Result<u32> {
    // SAFETY: `prepare_child` only makes async-signal-safe calls.
    unsafe { cmd.pre_exec(|| prepare_child(None)) };
    let child = cmd.spawn()?;
    let pid = child.id();
    std::thread::spawn(move || reap(child, &exit));
    Ok(pid)
}

fn spawn_stopped(mut cmd: Command, exit: Arc<Mutex<Option<ExitInfo>>>) -> io::Result<u32> {
    let (mut reader, writer) = UnixStream::pair()?;
    let notify = writer.as_raw_fd();
    // SAFETY: `prepare_child` only makes async-signal-safe calls; `notify`
    // stays open until the spawn returns, as `writer` lives that long.
    unsafe { cmd.pre_exec(move || prepare_child(Some(notify))) };
    let (failed, spawn_error) = mpsc::channel();
    std::thread::spawn(move || {
        // Returns once the child exec'd, i.e. after the resume.
        let spawned = cmd.spawn();
        drop(writer);
        match spawned {
            Ok(child) => reap(child, &exit),
            Err(e) => {
                warn!(error = %e, "sample process failed to start");
                let _ = failed.send(e);
            }
        }
    });

    reader.set_read_timeout(Some(STOP_TIMEOUT))?;
    let mut pid = [0; size_of::<libc::pid_t>()];
    if let Err(e) = reader.read_exact(&mut pid) {
        // End of stream: the child is gone before stopping. The spawn error
        // says why, when it failed in `pre_exec`.
        return Err(if e.kind() == io::ErrorKind::UnexpectedEof {
            spawn_error.recv_timeout(STOP_TIMEOUT).unwrap_or_else(|_| {
                io::Error::other("the process ended before it could be suspended")
            })
        } else {
            e
        });
    }
    let pid = u32::try_from(libc::pid_t::from_ne_bytes(pid))
        .map_err(|_| io::Error::other("the child reported an invalid pid"))?;
    // The child raises SIGSTOP right after writing its pid; a resume that
    // arrived before the stop would be lost, so return only once stopped.
    wait_stopped(pid)?;
    Ok(pid)
}

/// Runs in the forked child before `exec`: only async-signal-safe calls.
fn prepare_child(notify: Option<RawFd>) -> io::Result<()> {
    // SAFETY: `setsid` takes no arguments.
    if unsafe { libc::setsid() } == -1 {
        return Err(io::Error::last_os_error());
    }
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `no_core` is a valid `rlimit` for the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } == -1 {
        return Err(io::Error::last_os_error());
    }
    if let Some(fd) = notify {
        // SAFETY: `getpid` takes no arguments.
        let pid = unsafe { libc::getpid() }.to_ne_bytes();
        // SAFETY: `pid` is a valid buffer of `pid.len()` bytes; `fd` is open.
        let written = unsafe { libc::write(fd, pid.as_ptr().cast(), pid.len()) };
        if usize::try_from(written).ok() != Some(pid.len()) {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: stops this process until SIGCONT.
        unsafe { libc::raise(libc::SIGSTOP) };
    }
    Ok(())
}

/// Wait for `child` and record how it ended.
fn reap(mut child: Child, exit: &Mutex<Option<ExitInfo>>) {
    if let Ok(status) = child.wait() {
        *exit.lock().unwrap_or_else(PoisonError::into_inner) = Some(ExitInfo {
            code: status.code(),
            signal: status.signal(),
        });
    }
}

/// Wait until `pid` is stopped.
fn wait_stopped(pid: u32) -> io::Result<()> {
    let deadline = Instant::now() + STOP_TIMEOUT;
    loop {
        match process_state(pid) {
            Some('T' | 't') => return Ok(()),
            None | Some('Z' | 'X') => {
                return Err(io::Error::other(
                    "the process ended before it could be suspended",
                ));
            }
            Some(_) if Instant::now() >= deadline => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the process did not stop in time",
                ));
            }
            Some(_) => std::thread::sleep(STOP_POLL),
        }
    }
}

/// The state letter of `pid` from `/proc/<pid>/stat`; `None` when gone.
pub(crate) fn process_state(pid: u32) -> Option<char> {
    stat_state(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// The state in `pid (comm) state ...`. The command name may contain spaces
/// and `)`, so the state follows the last `)`.
fn stat_state(stat: &str) -> Option<char> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.trim_start().chars().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_follows_the_last_parenthesis() {
        assert_eq!(stat_state("42 (a) b) T 1 42"), Some('T'));
        assert_eq!(stat_state("42 (sh) S 1 42"), Some('S'));
        assert_eq!(stat_state("42 (cut"), None);
    }

    #[test]
    fn unsuspended_launch_runs_and_reports_its_exit() {
        let mut spec = LaunchSpec::new(vec!["sh".into(), "-c".into(), "exit 3".into()]);
        spec.suspended = false;
        let launch = malbox_guest::launch::platform::prepare(&spec).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "malbox-guest-process-creator-test-{}",
            std::process::id()
        ));
        let created = create(&launch, &dir).unwrap();
        assert!(!created.outcome.suspended);

        let exit = created.capture.unwrap().exit;
        let deadline = Instant::now() + Duration::from_secs(10);
        let info = loop {
            if let Some(info) = *exit.lock().unwrap() {
                break info;
            }
            assert!(Instant::now() < deadline, "process did not exit");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(info.code, Some(3));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn launch_that_cannot_enter_its_directory_fails() {
        let mut spec = LaunchSpec::new(vec!["sh".into(), "-c".into(), "true".into()]);
        spec.suspended = true;
        let dir = std::env::temp_dir().join(format!(
            "malbox-guest-process-creator-cwd-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        spec.cwd = Some(dir.to_string_lossy().into_owned());
        let launch = malbox_guest::launch::platform::prepare(&spec).unwrap();
        // The directory vanishes between prepare and create.
        std::fs::remove_dir(&dir).unwrap();
        let out = dir.with_extension("out");
        assert!(create(&launch, &out).is_err());
        std::fs::remove_dir_all(out).ok();
    }
}
