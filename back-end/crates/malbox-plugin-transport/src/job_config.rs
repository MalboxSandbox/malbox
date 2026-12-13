//! Keys of the per-job config map the daemon sends to plugins on both
//! transports.

/// Analysis timeout in seconds.
pub const ANALYSIS_TIMEOUT: &str = "analysis_timeout";
/// Job id (decimal i64).
pub const JOB_ID: &str = "malbox.job_id";
/// Artifact id (decimal i64).
pub const ARTIFACT_ID: &str = "malbox.artifact_id";
/// Artifact SHA-256 (hex).
pub const ARTIFACT_SHA256: &str = "malbox.artifact_sha256";
/// Artifact file-type taxonomy string.
pub const ARTIFACT_TYPE: &str = "malbox.artifact_type";
/// Artifact display name.
pub const ARTIFACT_NAME: &str = "malbox.artifact_name";
/// Artifact depth in the task tree (decimal).
pub const ARTIFACT_DEPTH: &str = "malbox.artifact_depth";
/// How many analysed artifacts this job may still emit (decimal).
pub const MAX_ARTIFACTS: &str = "malbox.max_artifacts";
/// Largest artifact (bytes, decimal) the daemon analyses;
/// `18446744073709551615` when the submission set `ignore_size`.
pub const MAX_FILE_SIZE: &str = "malbox.max_file_size";
/// Bytes still storable in this task (decimal).
pub const REMAINING_BYTES: &str = "malbox.remaining_bytes";
/// `true` / `false`.
pub const DEEP_SCAN: &str = "malbox.deep_scan";
/// Always `daemon`. Guest plugins built against plugin API below 2.3 launch
/// the sample themselves when it is absent.
pub const LAUNCH_OWNER: &str = "malbox.launch_owner";
/// JSON object of task-wide shared data.
pub const SHARED: &str = "malbox.shared";
/// JSON array of `{sha256, artifact_type, relation}`, root first.
pub const ANCESTRY: &str = "malbox.ancestry";
/// JSON array of SDK indicators.
pub const INDICATORS: &str = "malbox.indicators";
/// JSON object of resolved plugin parameters.
pub const PARAMS: &str = "malbox.params";
/// State the job returned in its previous deferral; absent on a first run.
pub const CONTINUATION: &str = "malbox.continuation";
/// JSON task summary (`malbox_report::TaskSummary`); task connectors only.
pub const TASK_SUMMARY: &str = "malbox.task_summary";
/// Lowercase hex MD5, SHA-1 or SHA-256 to fetch; fetch connectors only.
pub const FETCH_HASH: &str = "malbox.fetch_hash";
/// Boot number of the guest within this detonation (decimal, 1 on first boot).
pub const BOOT: &str = "malbox.boot";
/// Present on detonation tasks of host plugins: comma-separated jobs this plugin does in
/// the detonation (`run_detonation`, `create_process`); empty when it only receives events.
pub const DETONATION_JOBS: &str = "malbox.detonation_jobs";
