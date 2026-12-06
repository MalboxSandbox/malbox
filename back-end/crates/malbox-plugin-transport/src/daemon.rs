//! Daemon-side transport types.
//!
//! Contains the gRPC client the daemon uses to talk to guest plugins inside
//! virtual machines.

mod grpc;

pub use grpc::{ExecMode, GrpcClient, LogReplay, ShutdownMode};
#[cfg(feature = "grpc-tls")]
pub use grpc::{GuestClientTls, GuestEndpoint};
