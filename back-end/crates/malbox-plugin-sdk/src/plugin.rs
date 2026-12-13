//! Core plugin traits.
//!
//! The two deployment models each have their own base trait and job traits:
//!
//! - [`host`] - [`HostPlugin`] runs on the daemon host and receives tasks
//!   and events over IPC; jobs: [`AnalyzeArtifact`], [`RunDetonation`],
//!   [`host::CreateProcess`].
//! - [`guest`] - [`GuestPlugin`] runs inside an analysis VM and takes part
//!   in detonations over gRPC; job: [`guest::CreateProcess`].

pub mod guest;
pub mod host;

pub use guest::{GuestJobs, GuestPlugin, PreparedLaunch, default_create, default_resume};
pub use host::{AnalyzeArtifact, HostJobs, HostPlugin, LaunchOutcome, LaunchSpec, RunDetonation};
