//! Runtime implementations that run a plugin against a transport.
//!
//! - [`run_host`] - the single entry point for host plugins. It serves the
//!   iceoryx2 IPC channel (privileged) or the gRPC `PluginService` over a unix
//!   socket (restricted), as the daemon selects with `MALBOX_PLUGIN_CHANNEL`.
//!   Gated behind the `host-rpc` feature (`host` adds the IPC channel).
//! - [`guest`] - gRPC server runtime for plugins running inside a VM.
//!   Gated behind the `guest` feature.
//! - [`host`] - iceoryx2 IPC runtime for plugins running on the daemon host.
//!   Gated behind the `host` feature.
//!
//! Plugin authors don't usually need to import from this module - the
//! `#[malbox::host_plugin]` and `#[malbox::guest_plugin]` macros generate
//! a `fn main()` that constructs the appropriate runtime.

#[cfg(feature = "guest")]
pub mod guest;

#[cfg(feature = "host")]
pub mod host;

#[cfg(feature = "host-rpc")]
mod host_rpc;

#[cfg(feature = "rpc")]
pub(crate) mod rpc;

#[cfg(feature = "guest")]
pub use guest::{GuestRuntime, GuestRuntimeConfig};

#[cfg(feature = "host")]
pub use host::HostRuntime;

#[cfg(feature = "host-rpc")]
use crate::{error::Result, meta::PluginMeta, plugin::HostPlugin};

/// Run a host plugin on the channel the daemon selected. Blocks until the
/// daemon shuts the plugin down or drops its connection.
///
/// `MALBOX_PLUGIN_CHANNEL` unset or `ipc` serves the iceoryx2 channel (needs
/// the `host` feature); `rpc` dials `MALBOX_PLUGIN_SOCKET` and serves the
/// gRPC `PluginService` on that single connection. Tracing is initialised
/// here with `MALBOX_LOG_FILTER` (default `info`); `RUST_LOG` overrides it.
///
/// # Errors
///
/// Returns [`SdkError::Init`](crate::SdkError::Init) for an unknown channel,
/// an `ipc` channel this build lacks, or a runtime that cannot start, plus
/// the plugin's own `on_start` error.
#[cfg(feature = "host-rpc")]
pub fn run_host<P: HostPlugin>(plugin: P, meta: PluginMeta) -> Result<()> {
    use malbox_plugin_transport::env;

    let channel = std::env::var(env::PLUGIN_CHANNEL).ok();
    match channel.as_deref() {
        None | Some("ipc") => run_ipc(plugin, meta),
        Some("rpc") => host_rpc::run(plugin, &meta),
        Some(other) => Err(crate::SdkError::Init(format!(
            "unknown {} value {other:?}",
            env::PLUGIN_CHANNEL
        ))),
    }
}

#[cfg(feature = "host")]
fn run_ipc<P: HostPlugin>(plugin: P, meta: PluginMeta) -> Result<()> {
    crate::internal::init_tracing(&log_filter(), None);
    host::HostRuntime::new(plugin, meta)?.run()
}

#[cfg(all(feature = "host-rpc", not(feature = "host")))]
fn run_ipc<P: HostPlugin>(_plugin: P, _meta: PluginMeta) -> Result<()> {
    Err(crate::SdkError::Init(
        "this plugin build has no ipc channel; it can only run restricted".into(),
    ))
}

/// Tracing filter the daemon asked for, else `info`.
#[cfg(feature = "host-rpc")]
fn log_filter() -> String {
    std::env::var(malbox_plugin_transport::env::LOG_FILTER).unwrap_or_else(|_| "info".to_owned())
}
