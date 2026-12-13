use std::ffi::c_char;

use super::structs::{MalboxHealthStatus, MalboxPreparedLaunch};
use crate::ffi_events::MalboxEvent;

/// Current ABI version of the Malbox plugin SDK.
///
/// The runtime entry points ([`malbox_run_host_plugin`](crate::ffi_runtime::malbox_run_host_plugin),
/// [`malbox_run_guest_plugin`](crate::ffi_runtime::malbox_run_guest_plugin)) reject
/// vtables whose `abi_version` field does not equal this constant.  Increment
/// this value whenever the vtable layout or calling convention changes in a
/// backward-incompatible way.
pub const MALBOX_ABI_VERSION: u32 = 11;

/// Opaque handle representing a [`malbox_plugin_sdk::context::Context`].
///
/// C/C++ code must only access a `MalboxContext` through the
/// `malbox_context_*` functions; it must never dereference the pointer
/// directly.
#[derive(Debug)]
#[non_exhaustive]
pub enum MalboxContext {}

/// Opaque handle representing a `ResultBuilder` (defined in `ffi_result`).
///
/// C/C++ code must only interact with a `MalboxResultBuilder` through the
/// `malbox_result_builder_*` functions; it must never dereference the pointer
/// directly.
#[derive(Debug)]
#[non_exhaustive]
pub enum MalboxResultBuilder {}

/// Function-pointer table filled in by a C++ host plugin and passed to
/// [`malbox_run_host_plugin`](crate::ffi_runtime::malbox_run_host_plugin).
///
/// Each `Option` field may be `None` (null function pointer): a missing
/// lifecycle or event callback is a successful no-op, a missing
/// `analyze_artifact` means the plugin does not analyze artifacts.
///
/// All callbacks receive `plugin_ptr` as their first argument, which is the
/// C++ `this` pointer (or any other user data the plugin author chooses).
/// Every callback returns `0` on success or a non-zero value on failure; on
/// failure the callback should first call
/// [`set_last_error`](crate::error::malbox_last_error) (or the equivalent C
/// macro) so that the error message can be retrieved by the runtime.
#[repr(C)]
#[derive(Debug)]
pub struct MalboxPluginVtable {
    /// Must equal [`MALBOX_ABI_VERSION`]; the runtime rejects mismatches.
    pub abi_version: u32,
    /// Opaque pointer passed as the first argument to every callback (typically
    /// the C++ plugin object pointer).
    pub plugin_ptr: *mut std::ffi::c_void,

    /// Analyzes one artifact; non-null iff the plugin does the
    /// `analyze_artifact` job.
    ///
    /// Arguments: `plugin_ptr`, context handle (contains task info), result builder.
    pub analyze_artifact: Option<
        unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *const MalboxContext,
            *mut MalboxResultBuilder,
        ) -> i32,
    >,
    /// Called once when the plugin is started with its configuration.
    ///
    /// Arguments: `plugin_ptr`, array of key strings, array of value strings,
    /// number of entries.
    pub on_start: Option<
        unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *const *const c_char,
            *const *const c_char,
            usize,
        ) -> i32,
    >,
    /// Called when the plugin is stopped.
    ///
    /// Argument: `plugin_ptr`.
    pub on_stop: Option<unsafe extern "C" fn(*mut std::ffi::c_void) -> i32>,
    /// Called periodically to check whether the plugin is healthy.
    ///
    /// Arguments: `plugin_ptr`, pointer to a [`MalboxHealthStatus`] to fill in.
    pub health_check:
        Option<unsafe extern "C" fn(*mut std::ffi::c_void, *mut MalboxHealthStatus) -> i32>,
    /// Called for every event the plugin receives.
    ///
    /// Arguments: `plugin_ptr`, context handle, the event (valid only for
    /// the call).
    pub on_event: Option<
        unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *const MalboxContext,
            *const MalboxEvent,
        ) -> i32,
    >,
}

impl Default for MalboxPluginVtable {
    fn default() -> Self {
        Self {
            abi_version: 0,
            plugin_ptr: std::ptr::null_mut(),
            analyze_artifact: None,
            on_start: None,
            on_stop: None,
            health_check: None,
            on_event: None,
        }
    }
}

/// Function-pointer table filled in by a C++ guest plugin and passed to
/// [`malbox_run_guest_plugin`](crate::ffi_runtime::malbox_run_guest_plugin).
///
/// A `None` callback opts out: lifecycle and event callbacks become
/// successful no-ops, a missing `create_process` means the plugin does not
/// create processes, a missing `resume_process` uses the stock resume and
/// `health_check` reports ready.
#[repr(C)]
#[derive(Debug)]
pub struct MalboxGuestPluginVtable {
    /// Must equal [`MALBOX_ABI_VERSION`]; the runtime rejects mismatches.
    pub abi_version: u32,
    /// Opaque pointer passed as the first argument to every callback (typically
    /// the C++ plugin object pointer).
    pub plugin_ptr: *mut std::ffi::c_void,
    /// Called once when the guest runtime starts, with its configuration.
    ///
    /// Arguments: `plugin_ptr`, array of key strings, array of value strings,
    /// number of entries.
    pub on_start: Option<
        unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *const *const c_char,
            *const *const c_char,
            usize,
        ) -> i32,
    >,
    /// Called once when the guest runtime shuts down.
    pub on_stop: Option<unsafe extern "C" fn(*mut std::ffi::c_void) -> i32>,
    /// Called for every event the plugin receives.
    ///
    /// Arguments: `plugin_ptr`, context handle, the event (valid only for
    /// the call).
    pub on_event: Option<
        unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *const MalboxContext,
            *const MalboxEvent,
        ) -> i32,
    >,
    /// Creates the sample process from the launch the SDK prepared (valid
    /// only for the call) and sets the out process id and out suspended;
    /// non-null iff the plugin does the `create_process` job. Return `0`
    /// after creating the process and setting both out parameters, `2` to use
    /// the stock creator, anything else on error.
    pub create_process: Option<
        unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *const MalboxContext,
            *const MalboxPreparedLaunch,
            *mut u32,
            *mut bool,
        ) -> i32,
    >,
    /// Resumes a suspended process this plugin created. Return `0` after
    /// resuming it, `2` to use the stock resume, anything else on error.
    pub resume_process:
        Option<unsafe extern "C" fn(*mut std::ffi::c_void, *const MalboxContext, u32) -> i32>,
    /// Called periodically to fill in a [`MalboxHealthStatus`].
    pub health_check:
        Option<unsafe extern "C" fn(*mut std::ffi::c_void, *mut MalboxHealthStatus) -> i32>,
}

impl Default for MalboxGuestPluginVtable {
    fn default() -> Self {
        Self {
            abi_version: 0,
            plugin_ptr: std::ptr::null_mut(),
            on_start: None,
            on_stop: None,
            on_event: None,
            create_process: None,
            resume_process: None,
            health_check: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vtable_default() {
        let vtable = MalboxPluginVtable::default();
        assert_eq!(vtable.abi_version, 0);
        assert!(vtable.plugin_ptr.is_null());
        assert!(vtable.analyze_artifact.is_none());
        assert!(vtable.on_event.is_none());
    }
}
