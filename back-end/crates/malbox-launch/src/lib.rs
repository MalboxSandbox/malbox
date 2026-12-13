//! How a sample is started inside a guest: the launch specification the
//! daemon resolves, the platform code that interprets it
//! ([`platform::prepare`]) and creates (optionally suspended), resumes,
//! waits for and kills the process, and the command-line protocol of the
//! `malbox-launch` helper binary.
//!
//! Launching is split in two. [`platform::prepare`] turns a [`LaunchSpec`]
//! into a [`PreparedLaunch`]: the executable, the arguments, the complete
//! environment and the working directory, exactly as every detonator must
//! use them. Only `prepare` can build a `PreparedLaunch`, so a custom
//! detonator replaces nothing but process creation ([`platform::create`])
//! and cannot interpret a detonation package differently from the stock one.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub mod cli;
pub mod platform;
#[cfg(any(windows, test))]
mod windows_args;

/// One process to start in the guest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LaunchSpec {
    /// Program and arguments; `argv[0]` is the program and must exist.
    pub argv: Vec<String>,
    /// Working directory; `None` is the launching process's own.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Variables added to the inherited environment.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Create the process stopped; it runs once resumed.
    #[serde(default)]
    pub suspended: bool,
    /// Guest path of the sample, relative to the working directory. On Unix
    /// the file is made executable before the launch.
    #[serde(default)]
    pub sample: Option<String>,
}

impl LaunchSpec {
    /// A spec running `argv` in the launching process's working directory
    /// with its environment, not suspended and without a sample path.
    pub fn new(argv: Vec<String>) -> Self {
        Self {
            argv,
            ..Self::default()
        }
    }
}

/// A [`LaunchSpec`] interpreted for this guest by [`platform::prepare`]:
/// what to run, with which arguments, environment and working directory.
/// How the process is created (flags, parent, token, standard streams,
/// the suspension mechanism) is left to the creator.
///
/// There is no public constructor, so every detonator works from what
/// `prepare` decided. `Debug` shows how many environment variables there
/// are, not their values, so logging a launch does not leak them.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedLaunch {
    program: PathBuf,
    argv: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
    cwd: PathBuf,
    suspended: bool,
    /// The arguments quoted into one command line (Windows), without the
    /// terminating NUL.
    #[cfg(windows)]
    command_line: Vec<u16>,
}

impl std::fmt::Debug for PreparedLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedLaunch")
            .field("program", &self.program)
            .field("argv", &self.argv)
            .field("env_vars", &self.env.len())
            .field("cwd", &self.cwd)
            .field("suspended", &self.suspended)
            .finish_non_exhaustive()
    }
}

impl PreparedLaunch {
    /// Absolute path of the executable file to run.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// The arguments the process receives; `argv[0]` is the program as the
    /// detonation package named it (an absolute path when it was found in the
    /// working directory).
    pub fn argv(&self) -> &[OsString] {
        &self.argv
    }

    /// The complete environment of the process: the launching process's own
    /// overlaid with the spec's variables, sorted by name.
    pub fn env(&self) -> &[(OsString, OsString)] {
        &self.env
    }

    /// Absolute working directory; it exists.
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// Whether the process should be created stopped, to run once resumed.
    pub fn suspended(&self) -> bool {
        self.suspended
    }
}

/// A started process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LaunchOutcome {
    /// Process id in the guest.
    pub pid: u32,
    /// Whether the process is still stopped and needs a resume.
    pub suspended: bool,
}

impl LaunchOutcome {
    /// The outcome of starting process `pid`, stopped when `suspended`.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the suspended field"
    )]
    pub fn new(pid: u32, suspended: bool) -> Self {
        Self { pid, suspended }
    }
}

/// Result of waiting for a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitOutcome {
    /// Whether the process was gone when the wait ended.
    pub exited: bool,
    /// Exit code, where the platform can still read it.
    pub exit_code: Option<i32>,
}

/// Why a launch, resume, wait or kill failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LaunchError {
    /// The request itself is unusable (empty argv, bad PID, bad spec file).
    #[error("{0}")]
    Invalid(String),
    /// Reading the spec or spawning the process failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// An operating system call failed.
    #[error("{0}")]
    Os(String),
}
