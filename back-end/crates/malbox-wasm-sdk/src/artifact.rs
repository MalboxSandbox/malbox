//! Artifacts the plugin hands back to the scheduler.

use crate::Failure;
use crate::bindings::malbox::plugin::host;

pub use crate::bindings::malbox::plugin::host::Relation;

/// What the scheduler does with an emitted artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "mirrors the boolean `analyze` of the host interface"
)]
pub enum Disposition {
    /// Store it and schedule its analysis.
    Analyze,
    /// Store it only.
    Store,
}

/// Emit `data` as an artifact named `name`.
///
/// # Errors
///
/// [`Failure::Failed`] when an output or artifact limit is reached.
pub fn emit(
    name: &str,
    data: &[u8],
    relation: Relation,
    disposition: Disposition,
) -> Result<(), Failure> {
    let analyze = disposition == Disposition::Analyze;
    host::emit_artifact(name, data, relation, analyze).map_err(Failure::Failed)
}

/// Ask the scheduler to drop the current artifact from further analysis.
pub fn drop_current() {
    host::drop_artifact();
}
