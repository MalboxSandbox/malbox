//! Runtime implementations that run a plugin against a transport.
//!
//! - [`run_host`] - the single entry point for host plugins: serves the
//!   iceoryx2 IPC channel. Gated behind the `host` feature.
//! - [`guest`] - gRPC server runtime for plugins running inside a VM.
//!   Gated behind the `guest` feature.
//! - [`host`] - iceoryx2 IPC runtime for plugins running on the daemon host.
//!   Gated behind the `host` feature.
//!
//! Plugin authors don't usually need to import from this module - the
//! `#[malbox::handlers]` macro generates a `fn main()` that constructs the
//! appropriate runtime.

#[cfg(feature = "guest")]
pub mod guest;

#[cfg(feature = "host")]
pub mod host;

#[cfg(feature = "rpc")]
pub(crate) mod rpc;

#[cfg(feature = "guest")]
pub use guest::{GuestRuntime, GuestRuntimeConfig};

#[cfg(feature = "host")]
pub use host::HostRuntime;

#[cfg(feature = "host")]
use crate::{error::Result, meta::PluginMeta, plugin::HostPlugin};

/// Run a host plugin on the daemon's iceoryx2 channel. Blocks until the
/// daemon shuts the plugin down or drops its connection.
///
/// Run with [`DESCRIBE_FLAG`](malbox_plugin_transport::jobs::DESCRIBE_FLAG)
/// among its arguments, the plugin prints its jobs as one JSON line and
/// returns instead.
///
/// Tracing is initialised here with `MALBOX_LOG_FILTER` (default `info`);
/// `RUST_LOG` overrides it.
///
/// # Errors
///
/// Returns [`SdkError::Init`](crate::SdkError::Init) for a runtime that
/// cannot start, plus the plugin's own `on_start` error.
#[cfg(feature = "host")]
pub fn run_host<P: HostPlugin>(plugin: P, meta: PluginMeta) -> Result<()> {
    use malbox_plugin_transport::jobs::{DESCRIBE_FLAG, PluginJobs};
    if std::env::args_os().skip(1).any(|arg| arg == DESCRIBE_FLAG) {
        let jobs = serde_json::to_string(&PluginJobs::new(plugin.jobs().list()))?;
        #[expect(
            clippy::print_stdout,
            reason = "--describe answers the daemon's registry scan on stdout"
        )]
        {
            println!("{jobs}");
        }
        return Ok(());
    }
    crate::internal::init_tracing(&log_filter(), None);
    host::HostRuntime::new(plugin, meta)?.run()
}

/// Tracing filter the daemon asked for, else `info`.
#[cfg(feature = "host")]
fn log_filter() -> String {
    std::env::var(malbox_plugin_transport::env::LOG_FILTER).unwrap_or_else(|_| "info".to_owned())
}
