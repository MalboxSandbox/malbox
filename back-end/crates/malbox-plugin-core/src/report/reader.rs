//! Read access to the current task's reports, for final-stage jobs.

use async_trait::async_trait;

use super::ReportEntry;

/// The reports one final-stage job may read, bound by the daemon to the
/// job's task.
#[async_trait]
pub trait ReportReader: std::fmt::Debug + Send + Sync {
    /// Every visible report of the task, without content, ordered by
    /// artifact then plugin.
    async fn index(&self) -> Result<Vec<ReportEntry>, ReportError>;

    /// The stored JSON text of visible report `id`.
    async fn report(&self, id: i32) -> Result<String, ReportError>;
}

/// A [`ReportReader`] could not answer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReportError {
    /// The id names no report this job may read.
    #[error("report {0} is not visible to this job")]
    NotFound(i32),
    /// The backend failed.
    #[error("{0}")]
    Failed(String),
}
