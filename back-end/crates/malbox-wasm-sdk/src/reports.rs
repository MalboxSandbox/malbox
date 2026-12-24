//! Reports of the current task, for task connectors.
//!
//! A task connector sees every report of its task except those of other
//! final-stage jobs.

use malbox_plugin_core::report::{Report, ReportEntry};

use crate::Failure;
use crate::bindings::malbox::plugin::host;

/// Every visible report of the task, without content, ordered by artifact
/// then plugin.
///
/// # Errors
///
/// [`Failure::Failed`] outside a task connector, or when the host cannot
/// list the reports.
pub fn index() -> Result<Vec<ReportEntry>, Failure> {
    let json = host::report_index().map_err(Failure::Failed)?;
    serde_json::from_str(&json).map_err(|e| Failure::Failed(format!("invalid report index: {e}")))
}

/// The full report `id` from [`index`].
///
/// # Errors
///
/// [`Failure::Failed`] outside a task connector, when `id` is not in the
/// index, or when the host cannot read the report.
pub fn get(id: i32) -> Result<Report, Failure> {
    let json = host::report_get(id).map_err(Failure::Failed)?;
    serde_json::from_str(&json).map_err(|e| Failure::Failed(format!("invalid report {id}: {e}")))
}
