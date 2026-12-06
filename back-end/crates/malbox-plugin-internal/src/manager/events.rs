//! Daemon event fan-out to every plugin.

use malbox_plugin_transport::messages::events::Event;
use malbox_plugin_transport::traits::TransportEmitter;

use crate::manager::ipc_reactor::IpcReactorHandle;

/// Emits daemon events to ipc plugins through the reactor.
#[derive(Clone, Debug)]
pub struct EventFanout {
    ipc: IpcReactorHandle,
}

impl EventFanout {
    pub(crate) fn new(ipc: IpcReactorHandle) -> Self {
        Self { ipc }
    }
}

impl TransportEmitter for EventFanout {
    fn emit(&self, event: Event) -> malbox_plugin_transport::error::Result<()> {
        self.ipc.emit(event)
    }
}
