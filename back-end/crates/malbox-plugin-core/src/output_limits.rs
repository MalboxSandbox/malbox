//! Transport limits shared by the daemon and plugins planning their outputs.
//! These apply even to artifacts that are only stored, not analysed.

/// Maximum size in bytes of a single output, inline or stashed.
pub const MAX_OUTPUT_BYTES: u64 = 256 << 20;
/// Maximum total output bytes of one plugin task.
pub const MAX_TASK_BYTES: u64 = 1 << 30;
/// Maximum number of outputs of one plugin task, including its report.
pub const MAX_OUTPUTS: usize = 4096;
