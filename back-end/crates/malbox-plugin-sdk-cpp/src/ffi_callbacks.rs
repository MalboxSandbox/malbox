//! `VtablePlugin` adapter -- bridges the C vtable to the Rust `HostPlugin` trait.
//!
//! `VtablePlugin` holds a `MalboxPluginVtable` and implements `HostPlugin`
//! and `AnalyzeArtifact`. Each trait method marshals arguments into
//! C-compatible types, invokes the corresponding function pointer, and
//! converts the return code back into a Rust `Result`.
//!
//! The marshalling shared with the guest adapter lives here as `pub(crate)`
//! helpers.

use std::collections::HashMap;
use std::ffi::{CString, c_char, c_void};

use malbox_plugin_sdk::context::Context;
use malbox_plugin_sdk::error::{Result, SdkError};
use malbox_plugin_sdk::event::Event;
use malbox_plugin_sdk::health::HealthStatus;
use malbox_plugin_sdk::plugin::host::{AnalyzeArtifact, HostJobs, HostPlugin};

use crate::error::{last_error_string, last_failure_code};
use crate::ffi_events::{MalboxEvent, rust_event_to_c};
use crate::ffi_result::ResultBuilder;
use crate::ffi_types::{MalboxContext, MalboxHealthStatus, MalboxResultBuilder};

/// `on_start` callback: `plugin_ptr`, keys, values, entry count.
pub(crate) type OnStartFn =
    unsafe extern "C" fn(*mut c_void, *const *const c_char, *const *const c_char, usize) -> i32;
/// `on_event` callback: `plugin_ptr`, context, event.
pub(crate) type OnEventFn =
    unsafe extern "C" fn(*mut c_void, *const MalboxContext, *const MalboxEvent) -> i32;
/// `health_check` callback: `plugin_ptr`, status to fill in.
pub(crate) type HealthCheckFn = unsafe extern "C" fn(*mut c_void, *mut MalboxHealthStatus) -> i32;

/// Rust plugin adapter that wraps a C [`MalboxPluginVtable`](crate::ffi_types::MalboxPluginVtable)
/// and implements the `HostPlugin` and `AnalyzeArtifact` traits.
///
/// A null lifecycle or event function pointer is a successful no-op; the
/// plugin analyzes artifacts iff `analyze_artifact` is non-null.
pub(crate) struct VtablePlugin {
    vtable: crate::ffi_types::MalboxPluginVtable,
}

impl VtablePlugin {
    /// Create a new `VtablePlugin` from a filled-in C vtable.
    pub(crate) fn new(vtable: crate::ffi_types::MalboxPluginVtable) -> Self {
        Self { vtable }
    }
}

// SAFETY: The vtable only holds `plugin_ptr` and C function pointers. The SDK
// contract (see `malbox_run_host_plugin`) requires the C++ plugin object and its
// callbacks to be callable from any thread, so moving the adapter is sound.
unsafe impl Send for VtablePlugin {}
// SAFETY: Same contract as `Send`: the C++ callbacks must tolerate concurrent
// invocation through a shared `&VtablePlugin`; the adapter has no Rust-side state.
unsafe impl Sync for VtablePlugin {}

/// Error carrying the message a C++ callback reported via the last-error slot.
#[derive(Debug)]
struct PluginCallbackError(String);

impl std::fmt::Display for PluginCallbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for PluginCallbackError {}

/// The error a callback that returned `rc` reported through the last-error slot.
pub(crate) fn callback_error(rc: i32) -> SdkError {
    let msg = last_error_string().unwrap_or_else(|| format!("plugin callback failed (rc={rc})"));
    match last_failure_code() {
        Some(code) => SdkError::failed(code, msg),
        None => SdkError::Plugin(Box::new(PluginCallbackError(msg))),
    }
}

/// Convert a non-zero callback return code to the error it reported.
pub(crate) fn check_rc(rc: i32) -> Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(callback_error(rc))
    }
}

/// Convert `s` to a `CString`, substituting `placeholder` if `s` contains a NUL byte.
fn cstring_or(s: &str, placeholder: &'static str) -> CString {
    CString::new(s).unwrap_or_else(|_| {
        CString::new(placeholder).expect("placeholder literal contains no NUL byte")
    })
}

/// `ctx` as the opaque handle callbacks receive.
pub(crate) fn ctx_ptr(ctx: &Context) -> *const MalboxContext {
    std::ptr::from_ref(ctx).cast::<MalboxContext>()
}

/// Call an `on_start` callback with `config` as parallel key/value arrays;
/// a null callback is a no-op.
pub(crate) fn call_on_start(
    f: Option<OnStartFn>,
    plugin_ptr: *mut c_void,
    config: &HashMap<String, String>,
) -> Result<()> {
    let Some(on_start) = f else {
        return Ok(());
    };
    let (keys, values): (Vec<CString>, Vec<CString>) = config
        .iter()
        .map(|(k, v)| {
            (
                cstring_or(k, "(key contained null byte)"),
                cstring_or(v, "(value contained null byte)"),
            )
        })
        .unzip();
    let key_ptrs: Vec<*const c_char> = keys.iter().map(|cs| cs.as_ptr()).collect();
    let val_ptrs: Vec<*const c_char> = values.iter().map(|cs| cs.as_ptr()).collect();

    crate::error::clear_last_error();
    // SAFETY: key_ptrs and val_ptrs point into CStrings that live until the
    // end of this scope and have `config.len()` elements each; plugin_ptr is
    // valid for the vtable's lifetime per the runtime contract.
    let rc = unsafe {
        on_start(
            plugin_ptr,
            key_ptrs.as_ptr(),
            val_ptrs.as_ptr(),
            config.len(),
        )
    };
    check_rc(rc)
}

/// Call an `on_event` callback with `ctx` and `event` converted to C; a
/// null callback is a no-op.
pub(crate) fn call_on_event(
    f: Option<OnEventFn>,
    plugin_ptr: *mut c_void,
    ctx: &Context,
    event: &Event,
) -> Result<()> {
    let Some(on_event) = f else {
        return Ok(());
    };
    let (c_event, _strings) = rust_event_to_c(event);
    crate::error::clear_last_error();
    // SAFETY: `c_event` points into `_strings`, alive until the end of this
    // scope; the context pointer comes from `&Context`, which outlives the
    // call; plugin_ptr is valid for the vtable's lifetime per the runtime
    // contract.
    let rc = unsafe { on_event(plugin_ptr, ctx_ptr(ctx), &raw const c_event) };
    check_rc(rc)
}

/// Call a `health_check` callback; a null callback reports ready.
pub(crate) fn call_health_check(f: Option<HealthCheckFn>, plugin_ptr: *mut c_void) -> HealthStatus {
    let Some(health_check) = f else {
        return HealthStatus::ready();
    };
    let mut status = MalboxHealthStatus {
        ready: true,
        reason: std::ptr::null(),
    };
    crate::error::clear_last_error();
    // SAFETY: plugin_ptr is valid for the vtable's lifetime per the runtime
    // contract; `status` is a live local, writable for the call duration.
    let rc = unsafe { health_check(plugin_ptr, &raw mut status) };
    if rc != 0 {
        return HealthStatus::not_ready(
            last_error_string().unwrap_or_else(|| "health_check callback failed".to_owned()),
        );
    }
    if status.ready {
        return HealthStatus::ready();
    }
    let reason = if status.reason.is_null() {
        String::new()
    } else {
        // SAFETY: a non-null `reason` must point to a NUL-terminated string
        // that stays valid until `health_check` returns to us (vtable contract).
        unsafe { std::ffi::CStr::from_ptr(status.reason) }
            .to_string_lossy()
            .into_owned()
    };
    HealthStatus::not_ready(reason)
}

impl HostPlugin for VtablePlugin {
    fn on_start(&self, config: &HashMap<String, String>) -> Result<()> {
        call_on_start(self.vtable.on_start, self.vtable.plugin_ptr, config)
    }

    fn on_stop(&self) -> Result<()> {
        let Some(on_stop) = self.vtable.on_stop else {
            return Ok(());
        };
        crate::error::clear_last_error();
        // SAFETY: plugin_ptr is valid for the lifetime of the vtable.
        let rc = unsafe { on_stop(self.vtable.plugin_ptr) };
        check_rc(rc)
    }

    fn on_event(&self, ctx: &Context, event: &Event) -> Result<()> {
        call_on_event(self.vtable.on_event, self.vtable.plugin_ptr, ctx, event)
    }

    fn health_check(&self) -> HealthStatus {
        call_health_check(self.vtable.health_check, self.vtable.plugin_ptr)
    }

    fn jobs(&self) -> HostJobs<Self> {
        let jobs = HostJobs::new();
        if self.vtable.analyze_artifact.is_some() {
            jobs.analyze_artifact()
        } else {
            jobs
        }
    }
}

impl AnalyzeArtifact for VtablePlugin {
    fn analyze_artifact(&self, ctx: &Context) -> Result<()> {
        let Some(analyze_artifact) = self.vtable.analyze_artifact else {
            return Ok(());
        };

        let mut builder = ResultBuilder::new();
        let builder_ptr = (&raw mut builder).cast::<MalboxResultBuilder>();

        crate::error::clear_last_error();
        // SAFETY: the context pointer comes from `&Context`, which outlives
        // the call; builder_ptr is valid for the duration of this call.
        let rc = unsafe { analyze_artifact(self.vtable.plugin_ptr, ctx_ptr(ctx), builder_ptr) };

        check_rc(rc)?;

        // Forward the accumulated results to the Rust runtime.
        for result in builder.take() {
            ctx.results().push(result)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi_events::MalboxEventTag;
    use crate::ffi_types::{MalboxContext, MalboxPluginVtable, MalboxResultBuilder};
    use malbox_plugin_sdk::event::SampleProcess;
    use malbox_plugin_sdk::{FailureCode, PluginJob};
    use std::ffi::CString;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn noop_vtable() -> MalboxPluginVtable {
        MalboxPluginVtable::default()
    }

    fn noop_emitter() -> Arc<dyn malbox_plugin_transport::traits::TransportEmitter + Send + Sync> {
        Arc::new(())
    }

    // -- on_event tests --

    #[test]
    fn event_none_is_noop() {
        let plugin = VtablePlugin::new(noop_vtable());
        let ctx = Context::test_new(noop_emitter());
        assert!(plugin.on_event(&ctx, &Event::ConfigReloaded).is_ok());
    }

    static EVENT_SEEN: std::sync::Mutex<Option<(MalboxEventTag, String, bool)>> =
        std::sync::Mutex::new(None);

    unsafe extern "C" fn recording_on_event(
        _plugin: *mut std::ffi::c_void,
        ctx: *const MalboxContext,
        event: *const MalboxEvent,
    ) -> i32 {
        // SAFETY: the adapter passes a live event.
        let event = unsafe { &*event };
        // SAFETY: SampleCreated carries its image as a live C string.
        let image = unsafe { std::ffi::CStr::from_ptr(event.text) }
            .to_str()
            .unwrap()
            .to_owned();
        *EVENT_SEEN.lock().unwrap() = Some((event.tag, image, !ctx.is_null()));
        0
    }

    #[test]
    fn on_event_receives_the_context_and_the_converted_event() {
        let plugin = VtablePlugin::new(MalboxPluginVtable {
            on_event: Some(recording_on_event),
            ..noop_vtable()
        });
        let ctx = Context::test_new(noop_emitter());
        let event = Event::SampleCreated(SampleProcess::new(7, "a.exe", true));
        plugin.on_event(&ctx, &event).expect("on_event succeeds");
        assert_eq!(
            EVENT_SEEN.lock().unwrap().take(),
            Some((MalboxEventTag::SampleCreated, "a.exe".to_owned(), true))
        );
    }

    // -- analyze_artifact tests --

    static ON_TASK_CALLED: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" fn mock_analyze_artifact(
        _plugin: *mut std::ffi::c_void,
        _ctx: *const MalboxContext,
        builder: *mut MalboxResultBuilder,
    ) -> i32 {
        ON_TASK_CALLED.store(true, Ordering::SeqCst);
        let name = CString::new("result").unwrap();
        let data: &[u8] = b"{}";
        // SAFETY: the runtime passes a live `ResultBuilder` pointer; `name` and
        // `data` are locals that outlive the call.
        unsafe {
            crate::ffi_result::malbox_result_builder_push_json(
                builder,
                name.as_ptr(),
                data.as_ptr(),
                data.len(),
            );
        }
        0
    }

    #[test]
    fn analyze_artifact_dispatches_via_push_result() {
        ON_TASK_CALLED.store(false, Ordering::SeqCst);

        let vtable = MalboxPluginVtable {
            analyze_artifact: Some(mock_analyze_artifact),
            ..noop_vtable()
        };
        let plugin = VtablePlugin::new(vtable);

        // Use a real mpsc channel so we can observe what push sends.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let ctx = Context::test_new_full(
            1,
            std::path::PathBuf::new(),
            HashMap::new(),
            noop_emitter(),
            Some(tx),
        );

        plugin
            .analyze_artifact(&ctx)
            .expect("analyze_artifact should succeed");

        assert!(ON_TASK_CALLED.load(Ordering::SeqCst));
        let msg = rx.try_recv().expect("one result expected");
        assert_eq!(msg.result_name, "result");
    }

    #[test]
    fn jobs_follow_the_analyze_artifact_slot() {
        assert!(VtablePlugin::new(noop_vtable()).jobs().list().is_empty());
        let plugin = VtablePlugin::new(MalboxPluginVtable {
            analyze_artifact: Some(mock_analyze_artifact),
            ..noop_vtable()
        });
        assert_eq!(
            plugin.jobs().list(),
            std::collections::BTreeSet::from([PluginJob::AnalyzeArtifact])
        );
    }

    // -- on_start tests --

    static ON_START_CALLED: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" fn mock_on_start(
        _plugin: *mut std::ffi::c_void,
        keys: *const *const std::ffi::c_char,
        vals: *const *const std::ffi::c_char,
        count: usize,
    ) -> i32 {
        ON_START_CALLED.store(true, Ordering::SeqCst);
        assert_eq!(count, 1, "expected 1 config entry");
        // SAFETY: count == 1 (asserted above), so `keys` points to one valid
        // element, which the adapter set to a live NUL-terminated CString.
        let key_ptr = unsafe { *keys };
        // SAFETY: `key_ptr` comes from a CString kept alive by the adapter.
        let key = unsafe { std::ffi::CStr::from_ptr(key_ptr) }
            .to_str()
            .unwrap()
            .to_owned();
        // SAFETY: as for `keys`: one valid element pointing to a live CString.
        let val_ptr = unsafe { *vals };
        // SAFETY: `val_ptr` comes from a CString kept alive by the adapter.
        let val = unsafe { std::ffi::CStr::from_ptr(val_ptr) }
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(key, "timeout");
        assert_eq!(val, "30");
        0
    }

    #[test]
    fn on_start_called_with_correct_key_value() {
        ON_START_CALLED.store(false, Ordering::SeqCst);

        let vtable = MalboxPluginVtable {
            on_start: Some(mock_on_start),
            ..noop_vtable()
        };
        let plugin = VtablePlugin::new(vtable);

        let mut config = HashMap::new();
        config.insert("timeout".to_string(), "30".to_string());
        plugin.on_start(&config).expect("on_start failed");

        assert!(ON_START_CALLED.load(Ordering::SeqCst));
    }

    #[test]
    fn on_start_none_is_noop() {
        let plugin = VtablePlugin::new(noop_vtable());
        let mut config = HashMap::new();
        config.insert("k".to_string(), "v".to_string());
        assert!(plugin.on_start(&config).is_ok());
    }

    // -- on_stop tests --

    static ON_STOP_CALLED: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" fn mock_on_stop(_plugin: *mut std::ffi::c_void) -> i32 {
        ON_STOP_CALLED.store(true, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn mock_on_stop_error(_plugin: *mut std::ffi::c_void) -> i32 {
        crate::error::set_last_error("stop failed intentionally");
        1
    }

    #[test]
    fn on_stop_called() {
        ON_STOP_CALLED.store(false, Ordering::SeqCst);

        let vtable = MalboxPluginVtable {
            on_stop: Some(mock_on_stop),
            ..noop_vtable()
        };
        let plugin = VtablePlugin::new(vtable);
        plugin.on_stop().expect("on_stop failed");
        assert!(ON_STOP_CALLED.load(Ordering::SeqCst));
    }

    #[test]
    fn on_stop_none_is_noop() {
        let plugin = VtablePlugin::new(noop_vtable());
        assert!(plugin.on_stop().is_ok());
    }

    #[test]
    fn on_stop_error_returns_err() {
        let vtable = MalboxPluginVtable {
            on_stop: Some(mock_on_stop_error),
            ..noop_vtable()
        };
        let plugin = VtablePlugin::new(vtable);
        let result = plugin.on_stop();
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("stop failed intentionally"),
            "unexpected error: {msg}"
        );
    }

    unsafe extern "C" fn failing_analyze_artifact(
        _plugin: *mut std::ffi::c_void,
        _ctx: *const MalboxContext,
        _builder: *mut MalboxResultBuilder,
    ) -> i32 {
        // SAFETY: both arguments are NUL-terminated literals.
        unsafe {
            crate::error::malbox_set_last_failure(
                c"configuration".as_ptr(),
                c"rules directory is empty".as_ptr(),
            );
        }
        -1
    }

    #[test]
    fn a_coded_callback_failure_keeps_its_code() {
        let plugin = VtablePlugin::new(MalboxPluginVtable {
            analyze_artifact: Some(failing_analyze_artifact),
            ..noop_vtable()
        });
        let err = plugin
            .analyze_artifact(&Context::test_new(noop_emitter()))
            .expect_err("callback failed");
        assert_eq!(err.failure_code(), FailureCode::Configuration);
        assert_eq!(err.to_string(), "rules directory is empty");
    }

    unsafe extern "C" fn mock_on_stop_error_silent(_plugin: *mut std::ffi::c_void) -> i32 {
        7
    }

    #[test]
    fn stale_last_error_is_not_reported_for_a_later_failure() {
        crate::error::set_last_error("stale message from an earlier call");
        let vtable = MalboxPluginVtable {
            on_stop: Some(mock_on_stop_error_silent),
            ..noop_vtable()
        };
        let msg = VtablePlugin::new(vtable)
            .on_stop()
            .expect_err("callback failed")
            .to_string();
        assert!(!msg.contains("stale"), "stale error reported: {msg}");
        assert!(msg.contains("rc=7"), "unexpected error: {msg}");
    }

    // -- health_check tests --

    #[test]
    fn health_check_none_returns_ready() {
        let plugin = VtablePlugin::new(noop_vtable());
        let status = plugin.health_check();
        assert!(status.is_ready());
    }
}
