//! C-ABI event type definitions.
//!
//! All types here are `#[repr(C)]` and mirror the SDK's `Event` enum
//! (`malbox_plugin_sdk::event::Event`) so it can cross the C ABI boundary.

use std::ffi::c_char;

/// Discriminant for `MalboxEvent`, one value per SDK `Event` variant.
///
/// Values 7-11 are retired (the result-chaining, sample lifecycle and daemon
/// shutdown events); the remaining values keep their numbers.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MalboxEventTag {
    /// A task was created; `id` is the task ID.
    TaskCreated = 0,
    /// A task is about to start running; `id` is the task ID.
    TaskStarting = 1,
    /// A task finished successfully; `id` is the task ID.
    TaskCompleted = 2,
    /// A task finished with an error; `id` is the task ID.
    TaskFailed = 3,
    /// A task was canceled before completion; `id` is the task ID.
    TaskCanceled = 4,
    /// A plugin process came up; `id` is the plugin ID.
    PluginStarted = 5,
    /// A plugin process shut down; `id` is the plugin ID.
    PluginStopped = 6,
    /// The daemon reloaded its configuration.
    ConfigReloaded = 12,
    /// A detonation this plugin takes part in begins.
    DetonationStarted = 13,
    /// The sample's root process exists: `pid`, `text` (image) and `suspended`.
    SampleCreated = 14,
    /// A process of the detonation exited: `pid`, and `exit_code` when
    /// `has_exit_code`.
    ProcessExited = 15,
    /// The guest reboots: `text` is `"begin"` or `"done"`.
    Reboot = 16,
    /// The detonation ended: `text` is the reason.
    DetonationStopped = 17,
    /// A plugin-published event: `text` is its kind, `source` the publishing
    /// plugin and `data_json` its payload as JSON text.
    Custom = 18,
}

/// A C-ABI representation of an event delivered to `on_event`.
///
/// Fields a tag does not use are zero, `false` or `NULL`. The string
/// pointers are valid only for the duration of the callback.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MalboxEvent {
    /// Which kind of event this is.
    pub tag: MalboxEventTag,
    /// Task ID for task events, plugin ID for plugin events, else `0`.
    pub id: i32,
    /// Process ID for `SampleCreated` and `ProcessExited`, else `0`.
    pub pid: u32,
    /// Whether the sample process is still suspended (`SampleCreated`).
    pub suspended: bool,
    /// Whether `exit_code` is set (`ProcessExited`).
    pub has_exit_code: bool,
    /// Exit code of the process (`ProcessExited` with `has_exit_code`).
    pub exit_code: i32,
    /// `SampleCreated`: image; `Reboot`: `"begin"` or `"done"`;
    /// `DetonationStopped`: reason; `Custom`: kind; else `NULL`.
    pub text: *const c_char,
    /// `Custom`: the publishing plugin; else `NULL`.
    pub source: *const c_char,
    /// `Custom`: JSON text of the payload; else `NULL`.
    pub data_json: *const c_char,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::as_conversions,
        reason = "reading a #[repr(i32)] discriminant requires `as`"
    )]
    fn event_tag_values() {
        assert_eq!(MalboxEventTag::TaskCreated as i32, 0);
        assert_eq!(MalboxEventTag::TaskStarting as i32, 1);
        assert_eq!(MalboxEventTag::TaskCompleted as i32, 2);
        assert_eq!(MalboxEventTag::TaskFailed as i32, 3);
        assert_eq!(MalboxEventTag::TaskCanceled as i32, 4);
        assert_eq!(MalboxEventTag::PluginStarted as i32, 5);
        assert_eq!(MalboxEventTag::PluginStopped as i32, 6);
        assert_eq!(MalboxEventTag::ConfigReloaded as i32, 12);
        assert_eq!(MalboxEventTag::DetonationStarted as i32, 13);
        assert_eq!(MalboxEventTag::SampleCreated as i32, 14);
        assert_eq!(MalboxEventTag::ProcessExited as i32, 15);
        assert_eq!(MalboxEventTag::Reboot as i32, 16);
        assert_eq!(MalboxEventTag::DetonationStopped as i32, 17);
        assert_eq!(MalboxEventTag::Custom as i32, 18);
    }

    #[test]
    fn event_struct_size() {
        // Destructuring without `..` only compiles while the struct has
        // exactly these nine fields.
        fn nine_fields(event: MalboxEvent) {
            let MalboxEvent {
                tag: _,
                id: _,
                pid: _,
                suspended: _,
                has_exit_code: _,
                exit_code: _,
                text: _,
                source: _,
                data_json: _,
            } = event;
        }
        let _: fn(MalboxEvent) = nine_fields;
        // `data_json` is the last field and the struct has no tail padding.
        assert_eq!(
            std::mem::offset_of!(MalboxEvent, data_json) + std::mem::size_of::<*const c_char>(),
            std::mem::size_of::<MalboxEvent>()
        );
    }
}
