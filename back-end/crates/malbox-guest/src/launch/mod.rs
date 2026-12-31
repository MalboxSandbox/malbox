//! Guest process specifications and outcomes shared with the daemon.
//!
//! The `process` feature also provides the guest helper protocol and native
//! process control. Every process creator uses `platform::prepare` to resolve
//! the program, arguments, working directory and environment the same way.
//! Custom creators replace only `platform::create`.

#[cfg(feature = "process")]
pub mod cli;
#[cfg(feature = "process")]
pub mod platform;
mod spec;
#[cfg(all(feature = "process", any(windows, test)))]
mod windows_args;

#[cfg(feature = "process")]
pub use platform::{LaunchError, PreparedLaunch};
pub use spec::{LaunchOutcome, LaunchSpec, ProcessEntry, WaitOutcome};
