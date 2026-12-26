//! Contracts shared by malbox, its plugin SDKs, generators and plugin tooling.
//!
//! The base crate holds the plugin API version, artifact metadata, job
//! declarations, job-config keys, dataset declarations and well-known result
//! names. Feature `report` adds the report envelope, `manifest` the
//! `plugin.toml` parser and `binary` reading the API record from compiled
//! plugins.

pub mod api;
pub mod artifact;
pub mod data;
pub mod event;
pub mod job_config;
pub mod jobs;
#[cfg(feature = "manifest")]
pub mod manifest;
pub mod output_limits;
#[cfg(feature = "report")]
pub mod report;

/// Well-known `result_name` for a plugin's structured report envelope.
///
/// Shared constant so the SDK (producer) and scheduler (consumer) agree
/// without either needing to depend on the other. The scheduler uses this
/// to tag matching `task_results` rows with `role = 'report'`.
pub const REPORT_RESULT_NAME: &str = "report";

/// Reserved `result_name` for a JSON object of task-wide shared-data updates.
pub const SHARED_RESULT_NAME: &str = "malbox.shared";

/// Reserved `result_name` (JSON `{}`) asking the daemon to skip this
/// artifact's later stages.
pub const DROP_RESULT_NAME: &str = "malbox.drop";

/// Reserved `result_name` (JSON `{"state": <string>, "after_secs": <n>}`)
/// asking the daemon to run this job again after `after_secs`, passing
/// `state` back as [`job_config::CONTINUATION`].
pub const DEFER_RESULT_NAME: &str = "malbox.defer";

/// Reserved `result_name` of the sample bytes a fetch connector returns.
pub const SAMPLE_RESULT_NAME: &str = "malbox.sample";

/// The answers of an indicator connector (JSON `report::Answers`).
pub const ANSWERS_RESULT_NAME: &str = "malbox.answers";

/// Largest session event a plugin may publish, counting the JSON-encoded
/// payload bytes plus the event kind bytes. The daemon drops larger events.
pub const MAX_SESSION_EVENT_BYTES: usize = 65_536;
