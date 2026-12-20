//! Serializable process requests and outcomes shared with the host.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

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
