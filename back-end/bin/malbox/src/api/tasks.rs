//! What the CLI reads of tasks, their artifacts and jobs.

use super::{ApiClient, Paging};
use crate::error::Result;
use crate::output::text::view;
use serde::Deserialize;
use serde_json::Value;

/// Pages of `GET /v1/tasks`.
pub(crate) const TASK_PAGES: Paging = Paging {
    cursor: "cursor",
    next: "next_cursor",
    max: 200,
};

/// Summary of an analysis task as listed by the daemon.
#[derive(Deserialize, Debug)]
pub(crate) struct TaskInfo {
    /// Task identifier.
    pub id: i32,
    /// Lifecycle status of the task.
    pub status: String,
    /// Submitted sample name or target.
    pub target: String,
    /// Guest platform the task runs on.
    pub platform: String,
    /// Analysis timeout in seconds.
    pub timeout: i64,
    /// Scheduling priority; higher runs first.
    pub priority: i64,
    /// Free-form tags attached at submission.
    pub tags: Option<Vec<String>>,
    /// Submitting user, if recorded.
    pub owner: Option<String>,
    /// Who may see the task: `private` or `instance`.
    pub visibility: String,
    /// Machine the task ran on, once assigned.
    pub machine_id: Option<i32>,
    /// Creation timestamp.
    pub created_on: String,
    /// When the task started running.
    pub started_on: Option<String>,
    /// Completion timestamp, once finished.
    pub completed_on: Option<String>,
    /// Number of artifacts in the task tree.
    pub artifact_count: i32,
    /// Number of failed jobs.
    pub error_count: i32,
    /// Whether the results are incomplete.
    pub partial: bool,
    /// What the results are missing; empty in task lists.
    #[serde(default)]
    pub gaps: Vec<GapInfo>,
    /// Worst verdict of the task's reports, once there is one.
    pub verdict: Option<VerdictInfo>,
    /// The submitted sample.
    pub sample: Option<SampleInfo>,
}

impl TaskInfo {
    /// Whether the task will not change anymore, short of a rescan.
    pub(crate) fn finished(&self) -> bool {
        matches!(self.status.as_str(), "completed" | "failed" | "canceled")
    }
}

/// One thing missing from a task's or a job's results.
///
/// Codes are kept as text: a newer daemon may send one this CLI does not know.
#[derive(Deserialize, Debug, Clone)]
pub(crate) struct GapInfo {
    /// What `code` is about: `gap`, `job_failed`, `job_skipped`,
    /// `artifact_dropped` or `canceled`; empty for a job's own gaps.
    #[serde(default)]
    pub kind: String,
    /// Why it is missing.
    pub code: String,
    /// What is missing, in words.
    pub message: String,
    /// How many items are affected.
    pub count: Option<u64>,
    /// The setting that raises the limit.
    pub setting: Option<String>,
    /// Plugin whose results are missing.
    pub plugin: Option<String>,
    /// Tool inside a plugin that bundles several.
    pub source: Option<String>,
}

/// How a detonation's observation of the sample ended.
#[derive(Deserialize, Debug, Clone)]
pub(crate) struct DetonationEndInfo {
    /// Why it ended, such as `timeout` or `sample_exited`.
    pub reason: String,
    /// Seconds the sample was observed.
    pub observed_secs: u64,
    /// Length of the observation window in seconds.
    pub window_secs: u64,
    /// Whether the sample was still running at the end, if known.
    pub sample_running: Option<bool>,
}

/// A stored sample's digests and size.
#[derive(Deserialize, Debug, Clone)]
pub(crate) struct SampleInfo {
    /// Size in bytes.
    pub file_size: i64,
    /// Description of the file type.
    pub file_type: String,
    /// MD5 digest, hex encoded.
    pub md5: String,
    /// SHA-1 digest, hex encoded.
    pub sha1: String,
    /// SHA-256 digest, hex encoded.
    pub sha256: String,
    /// Fuzzy hash.
    pub ssdeep: String,
}

/// Classification of a task or an artifact.
#[derive(Deserialize, Debug, Clone)]
pub(crate) struct VerdictInfo {
    /// `clean`, `unknown`, `suspicious` or `malicious`.
    pub classification: String,
    /// Severity from 0 to 100.
    pub score: Option<i64>,
}

/// One artifact of a task's tree (`GET /v1/tasks/{id}/tree`).
#[derive(Deserialize, Debug, Clone)]
pub(crate) struct ArtifactInfo {
    /// Artifact identifier.
    pub id: i64,
    /// Content size in bytes.
    pub size_bytes: i64,
    /// Artifact kind (sample, dropped file, ...).
    pub artifact_type: String,
    /// Detected MIME type.
    pub mime: String,
    /// Processing state.
    pub state: String,
    /// Why the artifact was not analyzed, if dropped.
    pub drop_reason: Option<String>,
    /// What canceled the artifact, if canceled.
    pub canceled_by: Option<String>,
    /// Index of the task's artifact rule that decided the artifact, if any.
    #[serde(default)]
    pub artifact_rule: Option<i16>,
    /// Display name of the artifact.
    pub name: String,
    /// Relation to its parent artifact.
    pub relation: String,
    /// Analysis verdict, once available.
    pub verdict: Option<VerdictInfo>,
}

/// Parent/child relation between two artifacts of a task tree.
#[derive(Deserialize, Debug, Clone)]
pub(crate) struct EdgeInfo {
    /// Artifact that produced the child.
    pub parent_artifact_id: i64,
    /// Artifact that was produced.
    pub child_artifact_id: i64,
}

/// One analyzer job run against an artifact.
#[derive(Deserialize, Debug, Clone)]
pub(crate) struct JobInfo {
    /// Job ID.
    pub id: i64,
    /// Artifact the job analyzes.
    pub artifact_id: i64,
    /// Where the job runs: `host` or `detonation`.
    pub kind: String,
    /// Analyzer plugin that runs the job.
    pub analyzer: String,
    /// Execution state.
    pub state: String,
    /// Why the last attempt failed.
    pub error_code: Option<String>,
    /// Why the job was closed without running, if skipped.
    pub skip_reason: Option<String>,
    /// What canceled the job, if canceled.
    pub canceled_by: Option<String>,
    /// Failure message, or why the job was skipped or canceled.
    pub error_message: Option<String>,
    /// What the completed job's results are missing.
    #[serde(default)]
    pub gaps: Vec<GapInfo>,
    /// How a detonation's observation ended.
    pub detonation_end: Option<DetonationEndInfo>,
    /// Number of stored logs of the job.
    pub log_count: i64,
}

impl JobInfo {
    /// Whether the job will not run, or not run on.
    pub(crate) fn finished(&self) -> bool {
        !matches!(self.state.as_str(), "blocked" | "ready" | "running")
    }
}

/// A diagnostic log stored for a job.
#[derive(Deserialize, Debug, Clone)]
pub(crate) struct JobLogInfo {
    /// Log ID.
    pub id: i64,
    /// Plugin that produced the log.
    pub plugin: String,
    /// Log name.
    pub name: String,
    /// `json`, `text` or `bytes`.
    pub format: String,
    /// Stored size in bytes.
    pub size_bytes: i64,
    /// Whether the log was cut to fit the job's log budget.
    pub truncated: bool,
    /// The job's attempt that produced the log.
    pub attempt: i16,
}

/// Full artifact tree of a task with its edges and jobs.
#[derive(Deserialize, Debug, Clone)]
pub(crate) struct TaskTree {
    /// Artifact of the submitted sample.
    pub root_artifact_id: Option<i64>,
    /// All artifacts of the task.
    pub artifacts: Vec<ArtifactInfo>,
    /// Relations between artifacts.
    pub edges: Vec<EdgeInfo>,
    /// Jobs run against the artifacts.
    pub jobs: Vec<JobInfo>,
}

impl ApiClient {
    /// One task as the daemon returns it; [`TaskInfo`] reads the fields the
    /// CLI shows.
    pub(crate) async fn task(&self, id: i32) -> Result<Value> {
        self.get(&["tasks", &id.to_string()]).await
    }

    /// The artifacts and jobs of a task.
    pub(crate) async fn task_tree(&self, id: i32) -> Result<TaskTree> {
        view(&self.get(&["tasks", &id.to_string(), "tree"]).await?)
    }
}
