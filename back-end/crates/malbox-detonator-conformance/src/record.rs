//! What the probe records, shared by the harness and the probe binary
//! (which includes this file directly, so it stays small).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Environment variable naming the file the probe writes its record to.
pub const RECORD_ENV: &str = "MALBOX_PROBE_RECORD";
/// Environment variable asking the probe to sleep this many milliseconds
/// before it exits.
pub const SLEEP_ENV: &str = "MALBOX_PROBE_SLEEP_MS";
/// Exit code of the probe.
pub const PROBE_EXIT_CODE: i32 = 7;

/// How the probe was started, as it saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Its process id.
    pub pid: u32,
    /// Its parent's process id, where the platform reports it.
    pub ppid: Option<u32>,
    /// Its arguments, `argv[0]` first.
    pub argv: Vec<String>,
    /// Its raw command line (Windows only).
    pub command_line: Option<String>,
    /// Its working directory.
    pub cwd: String,
    /// Its environment.
    pub env: BTreeMap<String, String>,
}
