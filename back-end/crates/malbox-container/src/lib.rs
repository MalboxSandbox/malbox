//! Shared container engine client for malbox.
//!
//! Wraps bollard (Docker Engine API; Podman's compat API works too) with the
//! pieces the container machinery provider needs: engine facts, image
//! pinning and archive import, hardened container specs and the seccomp
//! profile.

pub mod engine;
pub mod error;
pub mod hardened;
pub mod image;
pub mod seccomp;

pub use engine::{Engine, EngineInfo};
pub use error::{EngineError, status, tolerate};
pub use hardened::{HardenedSpec, SpecUser};
