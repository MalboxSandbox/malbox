//! Proto <-> Event conversions.

use super::proto;
use crate::artifact::{ArtifactMeta, ArtifactRelation};
use crate::messages::events::Event;

impl From<ArtifactMeta> for proto::ArtifactMeta {
    fn from(m: ArtifactMeta) -> Self {
        let relation = match m.relation {
            // Plugins never send Root; map it to UNSPECIFIED so the daemon
            // drops the metadata instead of trusting it.
            ArtifactRelation::Root => proto::ArtifactRelation::Unspecified,
            ArtifactRelation::Extracted => proto::ArtifactRelation::Extracted,
            ArtifactRelation::Dropped => proto::ArtifactRelation::Dropped,
            ArtifactRelation::Unpacked => proto::ArtifactRelation::Unpacked,
            ArtifactRelation::Memdump => proto::ArtifactRelation::Memdump,
            ArtifactRelation::Downloaded => proto::ArtifactRelation::Downloaded,
            ArtifactRelation::Pcap => proto::ArtifactRelation::Pcap,
            ArtifactRelation::Output => proto::ArtifactRelation::Output,
        };
        proto::ArtifactMeta {
            relation: relation.into(),
            analyze: m.analyze,
            allow_dynamic_recursion: m.allow_dynamic_recursion,
        }
    }
}

/// Convert proto artifact metadata; `None` for `UNSPECIFIED` or unknown relations.
pub fn artifact_meta_from_proto(m: &proto::ArtifactMeta) -> Option<ArtifactMeta> {
    let relation = u8::try_from(m.relation).ok().filter(|v| *v != 0)?;
    Some(ArtifactMeta {
        relation: ArtifactRelation::try_from(relation).ok()?,
        analyze: m.analyze,
        allow_dynamic_recursion: m.allow_dynamic_recursion,
    })
}

/// Convert an internal `Event` into a `TaskResult` proto message.
///
/// Used by `GrpcEmitter` to send event metadata back through the
/// `ExecuteTask` streaming response.
pub fn event_to_task_result(task_id: i32, event: &Event) -> proto::TaskResult {
    let result_name = format!("{event:?}");

    let data = match event {
        Event::TaskCreated { task_id }
        | Event::TaskStarting { task_id }
        | Event::TaskCompleted { task_id }
        | Event::TaskFailed { task_id }
        | Event::TaskCanceled { task_id } => format!(r#"{{"task_id":{task_id}}}"#).into_bytes(),
        Event::PluginStarted { plugin_id } | Event::PluginStopped { plugin_id } => {
            format!(r#"{{"plugin_id":{plugin_id}}}"#).into_bytes()
        }
        Event::SampleStarted { sample_id }
        | Event::SampleStopped { sample_id }
        | Event::SampleResultProduced { sample_id } => {
            format!(r#"{{"sample_id":{sample_id}}}"#).into_bytes()
        }
        Event::DaemonShutdown | Event::ConfigReloaded => b"{}".to_vec(),
    };

    proto::TaskResult {
        task_id,
        result_name,
        data,
        format: proto::ResultFormat::Json.into(),
        is_final: false,
        kind: proto::ResultKind::Event.into(),
        artifact: None,
    }
}

/// Convert an internal `Event` into the `DeliverEvent` request message.
///
/// The associated id is the variant's `task_id`, `plugin_id` or `sample_id`,
/// and `0` for system events.
#[must_use]
pub fn event_to_proto(event: &Event) -> proto::PluginEvent {
    use proto::EventKind as K;
    let (kind, associated_id) = match *event {
        Event::TaskCreated { task_id } => (K::TaskCreated, task_id),
        Event::TaskStarting { task_id } => (K::TaskStarting, task_id),
        Event::TaskCompleted { task_id } => (K::TaskCompleted, task_id),
        Event::TaskFailed { task_id } => (K::TaskFailed, task_id),
        Event::TaskCanceled { task_id } => (K::TaskCanceled, task_id),
        Event::PluginStarted { plugin_id } => (K::PluginStarted, plugin_id),
        Event::PluginStopped { plugin_id } => (K::PluginStopped, plugin_id),
        Event::SampleStarted { sample_id } => (K::SampleStarted, sample_id),
        Event::SampleStopped { sample_id } => (K::SampleStopped, sample_id),
        Event::SampleResultProduced { sample_id } => (K::SampleResultProduced, sample_id),
        Event::DaemonShutdown => (K::DaemonShutdown, 0),
        Event::ConfigReloaded => (K::ConfigReloaded, 0),
    };
    proto::PluginEvent {
        kind: kind.into(),
        associated_id,
    }
}

/// Convert a `DeliverEvent` request message; `None` for an unknown kind.
#[must_use]
pub fn event_from_proto(event: &proto::PluginEvent) -> Option<Event> {
    use proto::EventKind as K;
    let id = event.associated_id;
    Some(match K::try_from(event.kind).ok()? {
        K::TaskCreated => Event::TaskCreated { task_id: id },
        K::TaskStarting => Event::TaskStarting { task_id: id },
        K::TaskCompleted => Event::TaskCompleted { task_id: id },
        K::TaskFailed => Event::TaskFailed { task_id: id },
        K::TaskCanceled => Event::TaskCanceled { task_id: id },
        K::PluginStarted => Event::PluginStarted { plugin_id: id },
        K::PluginStopped => Event::PluginStopped { plugin_id: id },
        K::SampleStarted => Event::SampleStarted { sample_id: id },
        K::SampleStopped => Event::SampleStopped { sample_id: id },
        K::SampleResultProduced => Event::SampleResultProduced { sample_id: id },
        K::DaemonShutdown => Event::DaemonShutdown,
        K::ConfigReloaded => Event::ConfigReloaded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_proto_roundtrip_every_variant() {
        let events = [
            Event::TaskCreated { task_id: 1 },
            Event::TaskStarting { task_id: 2 },
            Event::TaskCompleted { task_id: 3 },
            Event::TaskFailed { task_id: 4 },
            Event::TaskCanceled { task_id: 5 },
            Event::PluginStarted { plugin_id: 6 },
            Event::PluginStopped { plugin_id: 7 },
            Event::SampleStarted { sample_id: 8 },
            Event::SampleStopped { sample_id: 9 },
            Event::SampleResultProduced { sample_id: 10 },
            Event::DaemonShutdown,
            Event::ConfigReloaded,
        ];
        for event in events {
            let wire = event_to_proto(&event);
            assert_eq!(event_from_proto(&wire), Some(event));
        }
        assert_eq!(
            event_to_proto(&Event::DaemonShutdown).associated_id,
            0,
            "system events carry no id"
        );
        let unknown = proto::PluginEvent {
            kind: 99,
            associated_id: 1,
        };
        assert_eq!(event_from_proto(&unknown), None);
    }

    #[test]
    fn event_to_task_result_task() {
        let event = Event::TaskCreated { task_id: 42 };
        let result = event_to_task_result(100, &event);
        assert_eq!(result.task_id, 100);
        assert!(result.result_name.contains("TaskCreated"));
        assert_eq!(result.data, br#"{"task_id":42}"#);
        assert_eq!(result.format, i32::from(proto::ResultFormat::Json));
        assert!(!result.is_final);
        assert_eq!(result.kind, i32::from(proto::ResultKind::Event));
    }

    #[test]
    fn artifact_meta_roundtrip() {
        let meta = ArtifactMeta {
            relation: ArtifactRelation::Unpacked,
            analyze: true,
            allow_dynamic_recursion: true,
        };
        let p = proto::ArtifactMeta::from(meta);
        assert_eq!(artifact_meta_from_proto(&p), Some(meta));
        assert_eq!(
            artifact_meta_from_proto(&proto::ArtifactMeta::default()),
            None
        );
    }

    #[test]
    fn event_to_task_result_plugin() {
        let event = Event::PluginStarted { plugin_id: 5 };
        let result = event_to_task_result(200, &event);
        assert_eq!(result.task_id, 200);
        assert!(result.result_name.contains("PluginStarted"));
        assert_eq!(result.data, br#"{"plugin_id":5}"#);
    }

    #[test]
    fn event_to_task_result_sample() {
        let event = Event::SampleStopped { sample_id: 11 };
        let result = event_to_task_result(300, &event);
        assert_eq!(result.task_id, 300);
        assert!(result.result_name.contains("SampleStopped"));
        assert_eq!(result.data, br#"{"sample_id":11}"#);
    }

    #[test]
    fn event_to_task_result_daemon() {
        let event = Event::DaemonShutdown;
        let result = event_to_task_result(400, &event);
        assert_eq!(result.task_id, 400);
        assert!(result.result_name.contains("DaemonShutdown"));
        assert_eq!(result.data, b"{}");
    }
}
