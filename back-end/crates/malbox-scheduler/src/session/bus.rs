//! Session events: what the session and its plugins publish, numbered in
//! the order the session saw them.

use std::collections::VecDeque;

use malbox_plugin_transport::session::SessionEvent;
use serde_json::Value;

/// `source` of the events the session itself publishes.
pub(crate) const SESSION_SOURCE: &str = "malbox";

/// The sample process exists: `{pid, image, suspended}`.
pub(crate) const SAMPLE_CREATED: &str = "sample.created";
/// The sample's root process ended: `{pid, exit_code}`.
pub(crate) const PROCESS_EXIT: &str = "process.exit";
/// The observation ended: `{reason}`.
pub(crate) const STOP: &str = "stop";
/// The guest is rebooting (`{phase: "begin"}`) or is back (`{phase: "done"}`).
pub(crate) const REBOOT: &str = "reboot";

/// A plugin names a process as the sample's: `{pid}`. For processes the
/// sample reached without starting them, such as injection targets.
pub(crate) const SAMPLE_PROCESS: &str = "sample.process";

/// Numbers events and holds the ones the session has not reacted to yet.
#[derive(Default)]
pub(crate) struct Bus {
    last_seq: u64,
    pending: VecDeque<SessionEvent>,
}

impl Bus {
    /// Number an event and queue it for the session's reaction.
    pub(crate) fn publish(&mut self, source: &str, kind: &str, data: Value) -> SessionEvent {
        self.last_seq += 1;
        let event = SessionEvent::new(self.last_seq, kind, source, data);
        self.pending.push_back(event.clone());
        event
    }

    /// Number an event that goes to one recipient only: it is neither
    /// queued for the rules nor broadcast.
    pub(crate) fn number(&mut self, source: &str, kind: &str, data: Value) -> SessionEvent {
        self.last_seq += 1;
        SessionEvent::new(self.last_seq, kind, source, data)
    }

    /// The oldest event not reacted to yet.
    pub(crate) fn next(&mut self) -> Option<SessionEvent> {
        self.pending.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_numbered_from_one_in_publish_order() {
        let mut bus = Bus::default();
        let first = bus.publish(SESSION_SOURCE, STOP, Value::Null);
        let second = bus.publish("mon", "window.opened", Value::Null);
        assert_eq!((first.seq, second.seq), (1, 2));
        assert_eq!(bus.next().map(|e| e.kind), Some(STOP.to_string()));
        assert_eq!(bus.next().map(|e| e.source), Some("mon".to_string()));
        assert!(bus.next().is_none());
    }
}
