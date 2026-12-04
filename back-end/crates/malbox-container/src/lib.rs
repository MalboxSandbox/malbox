//! Shared container engine client for malbox.
//!
//! Wraps bollard (Docker Engine API; Podman's compat API works too) with the
//! pieces both the container machinery provider and the restricted plugin
//! runtime need: connecting, image pinning and archive import, label sweeps,
//! one-shot runs, hardened container specs and the plugin seccomp profile.

pub mod engine;
pub mod error;
pub mod hardened;
pub mod image;
pub mod seccomp;

pub use engine::{Engine, EngineInfo, RunOutput, RunSpec};
pub use error::{EngineError, status, tolerate};
pub use hardened::{HardenedSpec, SpecUser};
