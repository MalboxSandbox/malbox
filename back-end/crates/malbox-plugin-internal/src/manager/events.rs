//! Daemon event fan-out to every plugin, whatever its channel.

use malbox_plugin_transport::messages::events::Event;
use malbox_plugin_transport::traits::TransportEmitter;
use tokio::sync::broadcast;

use crate::manager::ipc_reactor::IpcReactorHandle;

/// Events buffered per rpc subscriber before the slowest one starts lagging.
const RPC_EVENT_BUFFER: usize = 64;

/// Emits daemon events to ipc plugins through the reactor and to rpc
/// plugins through a broadcast every rpc instance subscribes to.
#[derive(Clone, Debug)]
pub struct EventFanout {
    ipc: IpcReactorHandle,
    rpc: broadcast::Sender<Event>,
}

impl EventFanout {
    pub(crate) fn new(ipc: IpcReactorHandle) -> Self {
        let (rpc, _) = broadcast::channel(RPC_EVENT_BUFFER);
        Self { ipc, rpc }
    }

    /// A receiver of every event emitted from now on.
    pub(crate) fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.rpc.subscribe()
    }
}

impl TransportEmitter for EventFanout {
    fn emit(&self, event: Event) -> malbox_plugin_transport::error::Result<()> {
        // No rpc subscriber is not an error: rpc plugins may not be running.
        let _ = self.rpc.send(event.clone());
        self.ipc.emit(event)
    }
}
