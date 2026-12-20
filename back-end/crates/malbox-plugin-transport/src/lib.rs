//! Transport layer between the malbox daemon and its plugins.
//!
//! Provides the IPC (iceoryx2) backend for host plugins, the gRPC backend for
//! guest plugins running in VMs, and the session and event types both sides
//! exchange. Contracts shared beyond the transport live in `malbox-plugin-core`.

#[cfg(feature = "grpc")]
pub mod daemon;
pub mod embedded_config;
pub mod env;
pub mod error;
#[cfg(feature = "grpc")]
pub mod grpc;
#[cfg(feature = "ipc")]
pub mod ipc;
pub mod messages;
#[cfg(feature = "grpc")]
pub mod plugin;
pub mod session;
pub mod traits;

pub use traits::{TransportEmitter, TransportReceiver};
