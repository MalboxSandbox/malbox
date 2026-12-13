//! Transport layer between the malbox daemon and its plugins.
//!
//! Provides the IPC (iceoryx2) backend for host plugins, the gRPC backend for
//! guest plugins running in VMs, and the shared event, artifact, and job-config
//! types both sides agree on.

pub mod api;
pub mod artifact;
#[cfg(feature = "grpc")]
pub mod daemon;
pub mod embedded_config;
pub mod env;
pub mod error;
#[cfg(feature = "grpc")]
pub mod grpc;
#[cfg(feature = "ipc")]
pub mod ipc;
pub mod job_config;
pub mod jobs;
pub mod messages;
#[cfg(feature = "grpc")]
pub mod plugin;
pub mod rng;
pub mod session;
pub mod traits;

pub use traits::{TransportEmitter, TransportReceiver};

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

/// Largest session event a plugin may publish, counting the JSON-encoded
/// payload bytes plus the event kind bytes. The daemon drops larger events.
pub const MAX_SESSION_EVENT_BYTES: usize = 65_536;
