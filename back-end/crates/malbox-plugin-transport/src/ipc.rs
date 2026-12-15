//! IPC transport layer using iceoryx2 for host plugins communication.
//!
//! `IpcService` (single-threaded, Rc-based ports) is the default for every
//! port; ports are confined to one thread on each side. `IpcServiceThreadsafe`
//! exists solely for the reactor waker, whose notifier is shared by many
//! async tasks. The two variants interoperate on the same services.

pub mod artifact_meta;
pub mod cleanup;
pub mod daemon_notify;
pub mod events;
pub mod headers;
pub mod notify;
pub mod reactor_wakeup;
pub mod session;
pub mod task_payload;
pub mod tasks;

pub use iceoryx2::node::Node;
pub use iceoryx2::prelude::NodeBuilder;
pub use iceoryx2::prelude::SignalHandlingMode;
pub use iceoryx2::prelude::{CallbackProgression, WaitSetBuilder};
pub use iceoryx2::service::ipc::Service as IpcService;
pub use iceoryx2::service::ipc_threadsafe::Service as IpcServiceThreadsafe;

/// Set iceoryx2's internal log level from the `IOX2_LOG_LEVEL` env var,
/// defaulting to iceoryx2's built-in `Info`. iceoryx2 pre-filters against this
/// level before its logs reach the `tracing` logger, so call this once at host
/// startup (before creating any port) for `RUST_LOG` to be able to surface
/// iceoryx2's debug/trace lines.
pub use iceoryx2::prelude::set_log_level_from_env_or_default;

pub use artifact_meta::{decode_artifact_meta, encode_artifact_meta};
pub use cleanup::{CleanupReport, cleanup_stale_resources};
pub use daemon_notify::{DaemonNotifier, DaemonNotifyKind, DaemonNotifyListener};
pub use events::{
    DaemonEventPublisher, DaemonEventSubscriber, PluginEventPublisher, PluginEventSubscriber,
    ReceivedEvent,
};
pub use headers::{EventHeader, EventKind, TaskRequestHeader, TaskResponseHeader};
pub use notify::{NotifyKind, PluginNotifier, PluginWakeupListener};
pub use reactor_wakeup::{ReactorWaker, ReactorWakeupListener};
pub use session::{ActiveSessionRequest, PendingSessionCall, SessionClient, SessionServer};
pub use task_payload::{
    TASK_PAYLOAD_FORMAT, TaskPayloadError, TaskRequestPayload, decode_task_request,
    encode_task_request,
};
pub use tasks::{ActiveTaskRequest, TaskClient, TaskPendingResponse, TaskResponse, TaskServer};

/// Serializes the tests of one process that use the shared `malbox/daemon/notify`
/// service. With no long-lived port pinning it in the test binary (production has
/// the reactor's listener), parallel open/teardown can race iceoryx2's unretried
/// windows in `open_or_create`. Declare the guard first so it drops last.
#[cfg(test)]
pub(crate) fn shared_notify_service_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A node in an IPC namespace of this test process. nextest runs each test in its
/// own process, where [`shared_notify_service_lock`] cannot serialize anything:
/// the namespace keeps those processes, other test runs and a local daemon from
/// tearing down each other's services.
#[cfg(test)]
pub(crate) fn isolated_node() -> Node<IpcService> {
    let mut config = iceoryx2::config::Config::global_config().clone();
    config.global.prefix = format!("mbxt{}_", std::process::id())
        .as_str()
        .try_into()
        .expect("valid prefix");
    NodeBuilder::new()
        .config(&config)
        .create::<IpcService>()
        .expect("isolated node")
}
