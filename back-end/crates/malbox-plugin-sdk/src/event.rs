//! Events delivered to a plugin's `on_event` handler.
//!
//! System events (task and plugin lifecycle, configuration reloads) reach
//! every plugin; detonation events reach the plugins taking part in a
//! detonation.

use malbox_plugin_transport::messages::events::Event as SystemEvent;

/// An event a plugin receives through `on_event`.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// A task was created and queued.
    TaskCreated {
        /// Database id of the task.
        task_id: i32,
    },
    /// A task is about to begin processing.
    TaskStarting {
        /// Database id of the task.
        task_id: i32,
    },
    /// A task finished processing.
    TaskCompleted {
        /// Database id of the task.
        task_id: i32,
    },
    /// A task failed.
    TaskFailed {
        /// Database id of the task.
        task_id: i32,
    },
    /// A task was canceled.
    TaskCanceled {
        /// Database id of the task.
        task_id: i32,
    },
    /// A plugin started.
    PluginStarted {
        /// Database id of the plugin.
        plugin_id: i32,
    },
    /// A plugin stopped.
    PluginStopped {
        /// Database id of the plugin.
        plugin_id: i32,
    },
    /// The daemon configuration was reloaded.
    ConfigReloaded,
    /// A detonation this plugin takes part in begins. The sample is not
    /// launched before every plugin's handler has returned.
    DetonationStarted,
    /// The sample's root process exists. When it is suspended it is resumed
    /// once every plugin's handler has returned.
    SampleCreated(SampleProcess),
    /// A process of the detonation exited.
    ProcessExited(ProcessExit),
    /// The guest reboots (`Begin`) or finished rebooting (`Done`).
    Reboot(RebootPhase),
    /// The detonation ended.
    DetonationStopped(DetonationStop),
    /// An event a plugin published with [`Context::emit`](crate::Context::emit),
    /// or a session event this SDK does not know.
    Custom(CustomEvent),
}

/// The sample's root process, as announced by the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SampleProcess {
    /// Process id in the guest.
    pub pid: u32,
    /// Program the process was started from (`argv[0]` of the launch).
    pub image: String,
    /// Whether the process is still suspended; it is resumed once every
    /// plugin has handled [`Event::SampleCreated`].
    pub suspended: bool,
}

impl SampleProcess {
    /// The process `pid` started from `image`, still stopped when
    /// `suspended`.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the suspended field"
    )]
    pub fn new(pid: u32, image: impl Into<String>, suspended: bool) -> Self {
        Self {
            pid,
            image: image.into(),
            suspended,
        }
    }
}

/// A process that exited during the detonation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessExit {
    /// Process id in the guest.
    pub pid: u32,
    /// Exit code, when the guest reported one.
    pub exit_code: Option<i32>,
}

impl ProcessExit {
    /// Process `pid` exited with `exit_code`.
    pub fn new(pid: u32, exit_code: Option<i32>) -> Self {
        Self { pid, exit_code }
    }
}

/// Where a guest reboot stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RebootPhase {
    /// The guest is about to reboot.
    Begin,
    /// The guest is back and its plugins are ready.
    Done,
}

impl RebootPhase {
    /// The phase as the daemon spells it: `begin` or `done`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Begin => "begin",
            Self::Done => "done",
        }
    }
}

/// Why a detonation ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DetonationStop {
    /// Why the detonation ended, e.g. `timeout`, `rule` or `run_detonation`.
    pub reason: String,
}

impl DetonationStop {
    /// The detonation ended because of `reason`.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

/// An event published by a plugin, or a session event this SDK does not
/// know.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct CustomEvent {
    /// Event kind, e.g. `window.opened`.
    pub kind: String,
    /// Name of the plugin that published it; `malbox` for the daemon.
    pub source: String,
    /// Event payload.
    pub data: serde_json::Value,
}

impl CustomEvent {
    /// An event of `kind` published by `source` carrying `data`.
    pub fn new(
        kind: impl Into<String>,
        source: impl Into<String>,
        data: serde_json::Value,
    ) -> Self {
        Self {
            kind: kind.into(),
            source: source.into(),
            data,
        }
    }
}

impl Event {
    /// Every value [`name`](Self::name) returns, in variant order.
    pub const NAMES: &'static [&'static str] = &[
        "TaskCreated",
        "TaskStarting",
        "TaskCompleted",
        "TaskFailed",
        "TaskCanceled",
        "PluginStarted",
        "PluginStopped",
        "ConfigReloaded",
        "DetonationStarted",
        "SampleCreated",
        "ProcessExited",
        "Reboot",
        "DetonationStopped",
        "Custom",
    ];

    /// The event a system event becomes; `None` for the daemon shutdown,
    /// which the runtime handles itself.
    pub fn from_system(event: &SystemEvent) -> Option<Self> {
        Some(match *event {
            SystemEvent::TaskCreated { task_id } => Self::TaskCreated { task_id },
            SystemEvent::TaskStarting { task_id } => Self::TaskStarting { task_id },
            SystemEvent::TaskCompleted { task_id } => Self::TaskCompleted { task_id },
            SystemEvent::TaskFailed { task_id } => Self::TaskFailed { task_id },
            SystemEvent::TaskCanceled { task_id } => Self::TaskCanceled { task_id },
            SystemEvent::PluginStarted { plugin_id } => Self::PluginStarted { plugin_id },
            SystemEvent::PluginStopped { plugin_id } => Self::PluginStopped { plugin_id },
            SystemEvent::ConfigReloaded => Self::ConfigReloaded,
            SystemEvent::DaemonShutdown => return None,
        })
    }

    /// The variant's name, as `#[malbox::on_event(...)]` spells it.
    pub fn name(&self) -> &'static str {
        match self {
            Self::TaskCreated { .. } => "TaskCreated",
            Self::TaskStarting { .. } => "TaskStarting",
            Self::TaskCompleted { .. } => "TaskCompleted",
            Self::TaskFailed { .. } => "TaskFailed",
            Self::TaskCanceled { .. } => "TaskCanceled",
            Self::PluginStarted { .. } => "PluginStarted",
            Self::PluginStopped { .. } => "PluginStopped",
            Self::ConfigReloaded => "ConfigReloaded",
            Self::DetonationStarted => "DetonationStarted",
            Self::SampleCreated(_) => "SampleCreated",
            Self::ProcessExited(_) => "ProcessExited",
            Self::Reboot(_) => "Reboot",
            Self::DetonationStopped(_) => "DetonationStopped",
            Self::Custom(_) => "Custom",
        }
    }
}

#[cfg(feature = "host")]
pub(crate) use session::{SessionMapped, from_session};

#[cfg(feature = "host")]
mod session {
    use super::{CustomEvent, DetonationStop, Event, ProcessExit, RebootPhase, SampleProcess};
    use malbox_guest::launch::LaunchSpec;
    use malbox_plugin_transport::session::SessionEvent;
    use serde::Deserialize;

    /// Source of the events the daemon's session publishes itself.
    const SESSION_SOURCE: &str = "malbox";

    /// What a session event means to the SDK's detonation dispatcher.
    #[derive(Debug, Clone, PartialEq)]
    pub(crate) enum SessionMapped {
        /// An event for `on_event`.
        Event(Event),
        /// The sample exists; acknowledge `seq` once `on_event` returned.
        SampleCreated {
            /// Sequence number to acknowledge.
            seq: u64,
            /// The sample's root process.
            sample: SampleProcess,
        },
        /// Create the sample process; answer naming `seq`.
        Launch {
            /// Sequence number of the request.
            seq: u64,
            /// What to launch.
            spec: LaunchSpec,
        },
        /// Resume the sample process; acknowledge `seq`.
        Resume {
            /// Sequence number of the request.
            seq: u64,
            /// Process to resume.
            pid: u32,
        },
    }

    #[derive(Deserialize)]
    struct Created {
        pid: u32,
        image: String,
        suspended: bool,
    }

    #[derive(Deserialize)]
    struct Exit {
        pid: u32,
        exit_code: Option<i32>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Phase {
        Begin,
        Done,
    }

    #[derive(Deserialize)]
    struct Reboot {
        phase: Phase,
    }

    #[derive(Deserialize)]
    struct Stop {
        reason: String,
    }

    #[derive(Deserialize)]
    struct LaunchRequest {
        spec: LaunchSpec,
    }

    #[derive(Deserialize)]
    struct ResumeRequest {
        pid: u32,
    }

    fn decode<T: for<'de> Deserialize<'de>>(event: &SessionEvent) -> Option<T> {
        T::deserialize(&event.data).ok()
    }

    /// What `event` means; a kind this SDK does not know, one published by
    /// a plugin, or one whose payload does not decode becomes
    /// [`Event::Custom`].
    pub(crate) fn from_session(event: &SessionEvent) -> SessionMapped {
        let seq = event.seq;
        let known = if event.source == SESSION_SOURCE {
            match event.kind.as_str() {
                "sample.created" => {
                    decode::<Created>(event).map(|c| SessionMapped::SampleCreated {
                        seq,
                        sample: SampleProcess::new(c.pid, c.image, c.suspended),
                    })
                }
                "process.exit" => decode::<Exit>(event).map(|e| {
                    SessionMapped::Event(Event::ProcessExited(ProcessExit::new(e.pid, e.exit_code)))
                }),
                "reboot" => decode::<Reboot>(event).map(|r| {
                    SessionMapped::Event(Event::Reboot(match r.phase {
                        Phase::Begin => RebootPhase::Begin,
                        Phase::Done => RebootPhase::Done,
                    }))
                }),
                "stop" => decode::<Stop>(event).map(|s| {
                    SessionMapped::Event(Event::DetonationStopped(DetonationStop::new(s.reason)))
                }),
                "launch.request" => decode::<LaunchRequest>(event)
                    .map(|l| SessionMapped::Launch { seq, spec: l.spec }),
                "resume.request" => decode::<ResumeRequest>(event)
                    .map(|r| SessionMapped::Resume { seq, pid: r.pid }),
                _ => None,
            }
        } else {
            None
        };
        known.unwrap_or_else(|| {
            SessionMapped::Event(Event::Custom(CustomEvent::new(
                event.kind.clone(),
                event.source.clone(),
                event.data.clone(),
            )))
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use serde_json::json;

        fn map(kind: &str, source: &str, data: serde_json::Value) -> SessionMapped {
            from_session(&SessionEvent::new(9, kind, source, data))
        }

        fn custom(kind: &str, source: &str, data: serde_json::Value) -> SessionMapped {
            SessionMapped::Event(Event::Custom(CustomEvent::new(kind, source, data)))
        }

        #[test]
        fn session_events_map_to_sdk_events() {
            assert_eq!(
                map(
                    "sample.created",
                    "malbox",
                    json!({"pid": 7, "image": "a.exe", "suspended": true})
                ),
                SessionMapped::SampleCreated {
                    seq: 9,
                    sample: SampleProcess::new(7, "a.exe", true)
                }
            );
            assert_eq!(
                map(
                    "process.exit",
                    "malbox",
                    json!({"pid": 7, "exit_code": null})
                ),
                SessionMapped::Event(Event::ProcessExited(ProcessExit::new(7, None)))
            );
            assert_eq!(
                map("process.exit", "malbox", json!({"pid": 7, "exit_code": 3})),
                SessionMapped::Event(Event::ProcessExited(ProcessExit::new(7, Some(3))))
            );
            assert_eq!(
                map("reboot", "malbox", json!({"phase": "begin"})),
                SessionMapped::Event(Event::Reboot(RebootPhase::Begin))
            );
            assert_eq!(
                map("reboot", "malbox", json!({"phase": "done"})),
                SessionMapped::Event(Event::Reboot(RebootPhase::Done))
            );
            assert_eq!(
                map("stop", "malbox", json!({"reason": "timeout"})),
                SessionMapped::Event(Event::DetonationStopped(DetonationStop::new("timeout")))
            );
            assert_eq!(
                map("resume.request", "malbox", json!({"pid": 7})),
                SessionMapped::Resume { seq: 9, pid: 7 }
            );
            let spec = LaunchSpec::new(vec!["a.exe".into()]);
            assert_eq!(
                map("launch.request", "malbox", json!({ "spec": spec })),
                SessionMapped::Launch { seq: 9, spec }
            );
        }

        #[test]
        fn unknown_foreign_or_undecodable_events_are_custom() {
            assert_eq!(
                map("window.opened", "clicker", json!({"title": "x"})),
                custom("window.opened", "clicker", json!({"title": "x"}))
            );
            assert_eq!(
                map("stop", "clicker", json!({"reason": "mine"})),
                custom("stop", "clicker", json!({"reason": "mine"}))
            );
            assert_eq!(
                map("reboot", "malbox", json!({"phase": "sideways"})),
                custom("reboot", "malbox", json!({"phase": "sideways"}))
            );
            assert_eq!(
                map("sample.created", "malbox", json!({"pid": "seven"})),
                custom("sample.created", "malbox", json!({"pid": "seven"}))
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_events_convert_except_shutdown() {
        assert_eq!(
            Event::from_system(&SystemEvent::TaskFailed { task_id: 3 }),
            Some(Event::TaskFailed { task_id: 3 })
        );
        assert_eq!(
            Event::from_system(&SystemEvent::PluginStopped { plugin_id: 4 }),
            Some(Event::PluginStopped { plugin_id: 4 })
        );
        assert_eq!(
            Event::from_system(&SystemEvent::ConfigReloaded),
            Some(Event::ConfigReloaded)
        );
        assert_eq!(Event::from_system(&SystemEvent::DaemonShutdown), None);
    }

    #[test]
    fn names_lists_every_variant_name_once() {
        // Exhaustive: a new variant fails to compile until it is listed here.
        let position = |event: &Event| match event {
            Event::TaskCreated { .. } => 0,
            Event::TaskStarting { .. } => 1,
            Event::TaskCompleted { .. } => 2,
            Event::TaskFailed { .. } => 3,
            Event::TaskCanceled { .. } => 4,
            Event::PluginStarted { .. } => 5,
            Event::PluginStopped { .. } => 6,
            Event::ConfigReloaded => 7,
            Event::DetonationStarted => 8,
            Event::SampleCreated(_) => 9,
            Event::ProcessExited(_) => 10,
            Event::Reboot(_) => 11,
            Event::DetonationStopped(_) => 12,
            Event::Custom(_) => 13,
        };
        let samples = [
            Event::TaskCreated { task_id: 1 },
            Event::TaskStarting { task_id: 1 },
            Event::TaskCompleted { task_id: 1 },
            Event::TaskFailed { task_id: 1 },
            Event::TaskCanceled { task_id: 1 },
            Event::PluginStarted { plugin_id: 1 },
            Event::PluginStopped { plugin_id: 1 },
            Event::ConfigReloaded,
            Event::DetonationStarted,
            Event::SampleCreated(SampleProcess::new(1, "a.exe", false)),
            Event::ProcessExited(ProcessExit::new(1, None)),
            Event::Reboot(RebootPhase::Done),
            Event::DetonationStopped(DetonationStop::new("timeout")),
            Event::Custom(CustomEvent::new("k", "p", serde_json::Value::Null)),
        ];
        assert_eq!(samples.len(), Event::NAMES.len());
        for (i, event) in samples.iter().enumerate() {
            assert_eq!(position(event), i, "{event:?} out of order");
            assert_eq!(event.name(), Event::NAMES[i]);
        }
    }
}
