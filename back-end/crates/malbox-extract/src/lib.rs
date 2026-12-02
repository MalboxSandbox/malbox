//! Shared building blocks for malbox extraction plugins.
//!
//! - [`passwords`]: candidate passwords and harvesting from message text.
//! - [`heuristics`]: the extraction heuristic catalog and report rendering.
//! - [`names`]: safe artifact names and file-name checks.
//! - [`debloat`]: trimming artificially inflated files.
//! - [`sink`]: [`sink::EntrySink`], which applies limits, naming, debloating,
//!   listing and indicators to every extracted entry.

pub mod debloat;
pub mod heuristics;
pub mod names;
pub mod passwords;
pub mod sink;
