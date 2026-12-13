//! Rust -> C conversion of the SDK event type.

use std::ffi::{CString, c_char};

use malbox_plugin_sdk::event::Event;

use super::types::{MalboxEvent, MalboxEventTag};

/// The strings a [`MalboxEvent`] points into; keep it alive while the C
/// event is in use.
#[derive(Debug, Default)]
pub(crate) struct EventStrings {
    text: Option<CString>,
    source: Option<CString>,
    data_json: Option<CString>,
}

/// `s` as a C string, cut at its first NUL byte.
fn c_string(s: &str) -> CString {
    let bytes = s.as_bytes();
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    CString::new(&bytes[..end]).expect("the bytes stop before the first NUL")
}

/// Pointer to `s`, or `NULL` when absent.
fn ptr(s: Option<&CString>) -> *const c_char {
    s.map_or(std::ptr::null(), |s| s.as_ptr())
}

/// Convert an SDK `Event` to its C-ABI representation.
///
/// The returned [`MalboxEvent`] points into the returned [`EventStrings`]
/// and is valid only while it is alive.
pub(crate) fn rust_event_to_c(event: &Event) -> (MalboxEvent, EventStrings) {
    let mut c = MalboxEvent {
        tag: MalboxEventTag::ConfigReloaded,
        id: 0,
        pid: 0,
        suspended: false,
        has_exit_code: false,
        exit_code: 0,
        text: std::ptr::null(),
        source: std::ptr::null(),
        data_json: std::ptr::null(),
    };
    let mut strings = EventStrings::default();
    match event {
        Event::TaskCreated { task_id } => (c.tag, c.id) = (MalboxEventTag::TaskCreated, *task_id),
        Event::TaskStarting { task_id } => {
            (c.tag, c.id) = (MalboxEventTag::TaskStarting, *task_id);
        }
        Event::TaskCompleted { task_id } => {
            (c.tag, c.id) = (MalboxEventTag::TaskCompleted, *task_id);
        }
        Event::TaskFailed { task_id } => (c.tag, c.id) = (MalboxEventTag::TaskFailed, *task_id),
        Event::TaskCanceled { task_id } => {
            (c.tag, c.id) = (MalboxEventTag::TaskCanceled, *task_id);
        }
        Event::PluginStarted { plugin_id } => {
            (c.tag, c.id) = (MalboxEventTag::PluginStarted, *plugin_id);
        }
        Event::PluginStopped { plugin_id } => {
            (c.tag, c.id) = (MalboxEventTag::PluginStopped, *plugin_id);
        }
        Event::ConfigReloaded => c.tag = MalboxEventTag::ConfigReloaded,
        Event::DetonationStarted => c.tag = MalboxEventTag::DetonationStarted,
        Event::SampleCreated(sample) => {
            c.tag = MalboxEventTag::SampleCreated;
            c.pid = sample.pid;
            c.suspended = sample.suspended;
            strings.text = Some(c_string(&sample.image));
        }
        Event::ProcessExited(exit) => {
            c.tag = MalboxEventTag::ProcessExited;
            c.pid = exit.pid;
            c.has_exit_code = exit.exit_code.is_some();
            c.exit_code = exit.exit_code.unwrap_or(0);
        }
        Event::Reboot(phase) => {
            c.tag = MalboxEventTag::Reboot;
            strings.text = Some(c_string(phase.as_str()));
        }
        Event::DetonationStopped(stop) => {
            c.tag = MalboxEventTag::DetonationStopped;
            strings.text = Some(c_string(&stop.reason));
        }
        Event::Custom(custom) => {
            c.tag = MalboxEventTag::Custom;
            strings.text = Some(c_string(&custom.kind));
            strings.source = Some(c_string(&custom.source));
            strings.data_json = Some(c_string(&custom.data.to_string()));
        }
        // A variant newer than this ABI reaches C++ as a custom event named
        // after it, published by the daemon.
        other => {
            c.tag = MalboxEventTag::Custom;
            strings.text = Some(c_string(other.name()));
            strings.source = Some(c_string("malbox"));
            strings.data_json = Some(c_string("null"));
        }
    }
    c.text = ptr(strings.text.as_ref());
    c.source = ptr(strings.source.as_ref());
    c.data_json = ptr(strings.data_json.as_ref());
    (c, strings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_plugin_sdk::event::{
        CustomEvent, DetonationStop, ProcessExit, RebootPhase, SampleProcess,
    };
    use std::ffi::CStr;

    /// The C string at `p`, or `None` for `NULL`.
    fn text(p: *const c_char) -> Option<String> {
        if p.is_null() {
            return None;
        }
        // SAFETY: non-null pointers in a converted event point into its
        // live `EventStrings`.
        Some(unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned())
    }

    /// Assert `event` converts to `tag` with `id` and no other payload.
    fn assert_id_only(event: &Event, tag: MalboxEventTag, id: i32) {
        let (c, _strings) = rust_event_to_c(event);
        assert_eq!(c.tag, tag);
        assert_eq!(c.id, id);
        assert_eq!(
            (c.pid, c.suspended, c.has_exit_code, c.exit_code),
            (0, false, false, 0)
        );
        assert!(c.text.is_null() && c.source.is_null() && c.data_json.is_null());
    }

    #[test]
    fn to_c_task_events() {
        assert_id_only(
            &Event::TaskCreated { task_id: 7 },
            MalboxEventTag::TaskCreated,
            7,
        );
        assert_id_only(
            &Event::TaskStarting { task_id: 42 },
            MalboxEventTag::TaskStarting,
            42,
        );
        assert_id_only(
            &Event::TaskCompleted { task_id: 1 },
            MalboxEventTag::TaskCompleted,
            1,
        );
        assert_id_only(
            &Event::TaskFailed { task_id: 3 },
            MalboxEventTag::TaskFailed,
            3,
        );
        assert_id_only(
            &Event::TaskCanceled { task_id: 99 },
            MalboxEventTag::TaskCanceled,
            99,
        );
    }

    #[test]
    fn to_c_plugin_events() {
        assert_id_only(
            &Event::PluginStarted { plugin_id: 3 },
            MalboxEventTag::PluginStarted,
            3,
        );
        assert_id_only(
            &Event::PluginStopped { plugin_id: 5 },
            MalboxEventTag::PluginStopped,
            5,
        );
    }

    #[test]
    fn to_c_config_reloaded() {
        assert_id_only(&Event::ConfigReloaded, MalboxEventTag::ConfigReloaded, 0);
    }

    #[test]
    fn to_c_detonation_started() {
        assert_id_only(
            &Event::DetonationStarted,
            MalboxEventTag::DetonationStarted,
            0,
        );
    }

    #[test]
    fn to_c_sample_created() {
        let event = Event::SampleCreated(SampleProcess::new(4242, "C:\\s.exe", true));
        let (c, _strings) = rust_event_to_c(&event);
        assert_eq!(c.tag, MalboxEventTag::SampleCreated);
        assert_eq!((c.pid, c.suspended), (4242, true));
        assert_eq!(text(c.text).as_deref(), Some("C:\\s.exe"));
        assert!(c.source.is_null() && c.data_json.is_null());
    }

    #[test]
    fn to_c_process_exited() {
        let (c, _strings) = rust_event_to_c(&Event::ProcessExited(ProcessExit::new(9, Some(-3))));
        assert_eq!(c.tag, MalboxEventTag::ProcessExited);
        assert_eq!((c.pid, c.has_exit_code, c.exit_code), (9, true, -3));

        let (c, _strings) = rust_event_to_c(&Event::ProcessExited(ProcessExit::new(9, None)));
        assert_eq!((c.has_exit_code, c.exit_code), (false, 0));
    }

    #[test]
    fn to_c_reboot() {
        let (c, _strings) = rust_event_to_c(&Event::Reboot(RebootPhase::Begin));
        assert_eq!(c.tag, MalboxEventTag::Reboot);
        assert_eq!(text(c.text).as_deref(), Some("begin"));
        let (c, _strings) = rust_event_to_c(&Event::Reboot(RebootPhase::Done));
        assert_eq!(text(c.text).as_deref(), Some("done"));
    }

    #[test]
    fn to_c_detonation_stopped() {
        let event = Event::DetonationStopped(DetonationStop::new("timeout"));
        let (c, _strings) = rust_event_to_c(&event);
        assert_eq!(c.tag, MalboxEventTag::DetonationStopped);
        assert_eq!(text(c.text).as_deref(), Some("timeout"));
        assert!(c.source.is_null() && c.data_json.is_null());
    }

    #[test]
    fn to_c_custom() {
        let event = Event::Custom(CustomEvent::new(
            "window.opened",
            "clicker",
            serde_json::json!({"title": "Setup"}),
        ));
        let (c, _strings) = rust_event_to_c(&event);
        assert_eq!(c.tag, MalboxEventTag::Custom);
        assert_eq!(text(c.text).as_deref(), Some("window.opened"));
        assert_eq!(text(c.source).as_deref(), Some("clicker"));
        assert_eq!(text(c.data_json).as_deref(), Some(r#"{"title":"Setup"}"#));
    }

    #[test]
    fn interior_nul_cuts_the_string() {
        let event = Event::DetonationStopped(DetonationStop::new("rule\0tail"));
        let (c, _strings) = rust_event_to_c(&event);
        assert_eq!(text(c.text).as_deref(), Some("rule"));
    }
}
