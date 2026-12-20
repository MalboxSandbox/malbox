//! What runs a plugin instance (its [`Workload`]) and how the daemon talks to
//! it (its [`Channel`]).
//!
//! The valid combinations are `(Process, Ipc)` for native host plugins,
//! `(Wasm, Wasm)` for WASM plugins and `(Guest, Rpc)` for guest plugins; the
//! manager never builds any other.

use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};
use nix::unistd::Pid;

use crate::manager::ipc_reactor::IpcReactorHandle;
use malbox_plugin_transport::daemon::GrpcClient;

/// What runs the plugin process.
pub(crate) enum Workload {
    /// Native child process on the daemon host, leader of its own session
    /// and process group so stopping it also stops everything it spawned,
    /// even descendants that moved to process groups of their own.
    Process(tokio::process::Child),
    /// WebAssembly component run in the daemon; each task gets a fresh
    /// instance, so there is no process to watch.
    Wasm,
    /// Plugin inside an analysis VM; its process belongs to the VM.
    Guest,
}

impl Workload {
    /// Runtime label used in logs and health-check failure reasons.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Process(_) => "native",
            Self::Wasm => "wasm",
            Self::Guest => "guest",
        }
    }

    /// Whether the workload is still running. Never reaps an exited process:
    /// its pid stays reserved, so stopping it still kills its session.
    pub(crate) fn is_alive(&mut self) -> bool {
        match self {
            Self::Process(child) => child
                .id()
                .and_then(|id| i32::try_from(id).ok())
                .is_some_and(|pid| {
                    matches!(
                        waitid(
                            Id::Pid(Pid::from_raw(pid)),
                            WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT,
                        ),
                        Ok(WaitStatus::StillAlive)
                    )
                }),
            Self::Wasm | Self::Guest => true,
        }
    }
}

/// How the daemon talks to the plugin.
#[expect(
    clippy::large_enum_variant,
    reason = "one per instance, which already lives behind an Arc<Mutex>"
)]
pub(crate) enum Channel {
    /// iceoryx2, through the daemon's IPC reactor, on the channels keyed
    /// `key`: one set per instance.
    Ipc {
        /// The daemon's IPC reactor.
        reactor: IpcReactorHandle,
        /// The instance's channel key, passed to its process as
        /// [`env::PLUGIN_ID`](malbox_plugin_transport::env::PLUGIN_ID).
        key: String,
    },
    /// The gRPC `PluginService`.
    Rpc(GrpcClient),
    /// Calls into the compiled component.
    Wasm(malbox_plugin_wasm::Component),
}
