//! Names of the events a plugin's `on_event` handler receives.
//!
//! The SDK's `Event`, the `#[malbox::on_event(...)]` macro and the generated
//! C++ and Python catalogues spell events by these names. Carries no wire
//! numbers: IPC events and C ABI tags each have their own number space.

/// Declares [`EventKind`] once from the list of event names.
macro_rules! event_kinds {
    ($($name:ident),+ $(,)?) => {
        /// The kind of an event a plugin receives.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[expect(
            clippy::exhaustive_enums,
            reason = "SDK bindings and the handler macro match every event kind"
        )]
        pub enum EventKind {
            $(
                #[doc = concat!("The `", stringify!($name), "` event.")]
                $name,
            )+
        }

        impl EventKind {
            /// Every kind's name, in declaration order.
            pub const NAMES: &'static [&'static str] = &[$(stringify!($name)),+];

            /// The kind's name, as `#[malbox::on_event(...)]` spells it.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$name => stringify!($name),)+
                }
            }
        }

        impl std::str::FromStr for EventKind {
            type Err = UnknownEventKind;

            /// The kind named exactly `name` (case-sensitive).
            fn from_str(name: &str) -> Result<Self, Self::Err> {
                match name {
                    $(stringify!($name) => Ok(Self::$name),)+
                    _ => Err(UnknownEventKind(name.to_owned())),
                }
            }
        }
    };
}

/// A name that is not one of [`EventKind::NAMES`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown event kind {0:?}")]
pub struct UnknownEventKind(String);

event_kinds![
    TaskCreated,
    TaskStarting,
    TaskCompleted,
    TaskFailed,
    TaskCanceled,
    PluginStarted,
    PluginStopped,
    ConfigReloaded,
    DetonationStarted,
    SampleCreated,
    ProcessExited,
    Reboot,
    DetonationStopped,
    Custom,
];

#[cfg(test)]
mod tests {
    use super::EventKind;

    #[test]
    fn names_round_trip_in_order() {
        for name in EventKind::NAMES {
            let kind: EventKind = name.parse().expect("listed name parses");
            assert_eq!(kind.as_str(), *name);
        }
        assert_eq!(EventKind::NAMES.len(), 14);
        let err = "taskcreated".parse::<EventKind>().unwrap_err();
        assert_eq!(err.to_string(), r#"unknown event kind "taskcreated""#);
    }
}
