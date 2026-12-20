//! `GuestVtablePlugin` adapter - bridges the C guest vtable to the Rust
//! `GuestPlugin` and `guest::CreateProcess` traits.

use std::collections::HashMap;
use std::ffi::{CString, OsStr, c_char};

use malbox_plugin_sdk::context::Context;
use malbox_plugin_sdk::error::{Result, SdkError};
use malbox_plugin_sdk::event::Event;
use malbox_plugin_sdk::health::HealthStatus;
use malbox_plugin_sdk::plugin::guest::{
    CreateProcess, GuestJobs, GuestPlugin, LaunchOutcome, PreparedLaunch, default_create,
    default_resume,
};

use crate::ffi_callbacks::{
    call_health_check, call_on_event, call_on_start, callback_error, check_rc, ctx_ptr,
};
use crate::ffi_types::{MalboxGuestPluginVtable, MalboxPreparedLaunch};

/// `create_process` / `resume_process` return code asking for the stock
/// creator or resume.
const USE_STOCK: i32 = 2;

/// Rust guest plugin adapter that dispatches `GuestPlugin` calls to a C vtable.
///
/// A null lifecycle or event function pointer is a successful no-op; the
/// plugin creates processes iff `create_process` is non-null.
pub(crate) struct GuestVtablePlugin {
    vtable: MalboxGuestPluginVtable,
}

impl GuestVtablePlugin {
    /// Wrap a filled-in C guest vtable.
    pub(crate) fn new(vtable: MalboxGuestPluginVtable) -> Self {
        Self { vtable }
    }
}

// SAFETY: The vtable only holds `plugin_ptr` and C function pointers. The SDK
// contract (see `malbox_run_guest_plugin`) requires the C++ plugin object and its
// callbacks to be callable from any thread, so moving the adapter is sound.
unsafe impl Send for GuestVtablePlugin {}
// SAFETY: Same contract as `Send`: the C++ callbacks must tolerate concurrent
// invocation through a shared `&GuestVtablePlugin`; there is no Rust-side state.
unsafe impl Sync for GuestVtablePlugin {}

/// Copy an OS string into a `CString`: its bytes on Unix, UTF-8 (invalid
/// sequences replaced) on Windows. An interior NUL is a plugin error.
fn os_c_string(s: &OsStr) -> Result<CString> {
    #[cfg(unix)]
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(s).to_vec();
    #[cfg(not(unix))]
    let bytes = s.to_string_lossy().into_owned().into_bytes();
    CString::new(bytes).map_err(|e| SdkError::Plugin(Box::new(e)))
}

/// Copy every OS string into a `CString`.
fn os_c_strings<'a>(strings: impl Iterator<Item = &'a OsStr>) -> Result<Vec<CString>> {
    strings.map(os_c_string).collect()
}

/// Pointers to `strings`, valid while it is alive and unmoved.
fn c_pointers(strings: &[CString]) -> Vec<*const c_char> {
    strings.iter().map(|s| s.as_ptr()).collect()
}

impl GuestPlugin for GuestVtablePlugin {
    fn on_start(&self, config: &HashMap<String, String>) -> Result<()> {
        call_on_start(self.vtable.on_start, self.vtable.plugin_ptr, config)
    }

    fn on_stop(&self) -> Result<()> {
        let Some(f) = self.vtable.on_stop else {
            return Ok(());
        };
        crate::error::clear_last_error();
        // SAFETY: plugin_ptr is valid for the vtable's lifetime per the runtime contract.
        let rc = unsafe { f(self.vtable.plugin_ptr) };
        check_rc(rc)
    }

    fn on_event(&self, ctx: &Context, event: &Event) -> Result<()> {
        call_on_event(self.vtable.on_event, self.vtable.plugin_ptr, ctx, event)
    }

    fn health_check(&self) -> HealthStatus {
        call_health_check(self.vtable.health_check, self.vtable.plugin_ptr)
    }

    fn jobs(&self) -> GuestJobs<Self> {
        let jobs = GuestJobs::new();
        if self.vtable.create_process.is_some() {
            jobs.create_process()
        } else {
            jobs
        }
    }
}

impl CreateProcess for GuestVtablePlugin {
    fn create_process(&self, ctx: &Context, launch: &PreparedLaunch) -> Result<LaunchOutcome> {
        let Some(f) = self.vtable.create_process else {
            return default_create(launch);
        };
        let program = os_c_string(launch.program().as_os_str())?;
        let argv = os_c_strings(launch.argv().iter().map(std::ffi::OsString::as_os_str))?;
        let argv_ptrs = c_pointers(&argv);
        let env_keys = os_c_strings(launch.env().iter().map(|(k, _)| k.as_os_str()))?;
        let env_key_ptrs = c_pointers(&env_keys);
        let env_values = os_c_strings(launch.env().iter().map(|(_, v)| v.as_os_str()))?;
        let env_value_ptrs = c_pointers(&env_values);
        let cwd = os_c_string(launch.cwd().as_os_str())?;
        #[cfg(windows)]
        let command_line = os_c_string(&launch.command_line())?;
        #[cfg(not(windows))]
        let command_line = CString::default();
        let prepared = MalboxPreparedLaunch {
            program: program.as_ptr(),
            argv: argv_ptrs.as_ptr(),
            argc: argv_ptrs.len(),
            env_keys: env_key_ptrs.as_ptr(),
            env_values: env_value_ptrs.as_ptr(),
            env_count: env_key_ptrs.len(),
            cwd: cwd.as_ptr(),
            command_line: command_line.as_ptr(),
            suspended: launch.suspended(),
        };
        let mut pid = 0u32;
        let mut suspended = false;
        crate::error::clear_last_error();
        // SAFETY: `prepared` points only at CStrings and pointer vectors that
        // outlive the call, with the counts set alongside; the out pointers
        // are live writable locals; the context pointer comes from `&Context`,
        // which outlives the call; plugin_ptr is valid for the vtable's
        // lifetime per the runtime contract.
        let rc = unsafe {
            f(
                self.vtable.plugin_ptr,
                ctx_ptr(ctx),
                &raw const prepared,
                &raw mut pid,
                &raw mut suspended,
            )
        };
        match rc {
            0 => Ok(LaunchOutcome::new(pid, suspended)),
            USE_STOCK => default_create(launch),
            _ => Err(callback_error(rc)),
        }
    }

    fn resume_process(&self, ctx: &Context, pid: u32) -> Result<()> {
        let Some(f) = self.vtable.resume_process else {
            return default_resume(pid);
        };
        crate::error::clear_last_error();
        // SAFETY: the context pointer comes from `&Context`, which outlives
        // the call; plugin_ptr is valid for the vtable's lifetime per the
        // runtime contract.
        let rc = unsafe { f(self.vtable.plugin_ptr, ctx_ptr(ctx), pid) };
        match rc {
            0 => Ok(()),
            USE_STOCK => default_resume(pid),
            _ => Err(callback_error(rc)),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::CStr;
    use std::sync::Arc;
    use std::sync::Mutex;

    use malbox_plugin_transport::jobs::PluginJob;

    use malbox_plugin_sdk::plugin::guest::LaunchSpec;

    /// What `recording_create` saw: program, argv, environment, cwd,
    /// command line, suspended.
    type Seen = (
        String,
        Vec<String>,
        Vec<(String, String)>,
        String,
        String,
        bool,
    );

    static SEEN: Mutex<Option<Seen>> = Mutex::new(None);

    /// Read a C string.
    ///
    /// # Safety
    ///
    /// `ptr` must be a valid NUL-terminated string.
    unsafe fn string(ptr: *const c_char) -> String {
        // SAFETY: the caller guarantees a valid NUL-terminated string.
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }

    /// Read `count` C strings starting at `ptrs`.
    ///
    /// # Safety
    ///
    /// `ptrs` must point to `count` valid NUL-terminated strings.
    unsafe fn strings(ptrs: *const *const c_char, count: usize) -> Vec<String> {
        (0..count)
            .map(|i| {
                // SAFETY: `i < count`, so the element is in bounds.
                let slot = unsafe { ptrs.add(i) };
                // SAFETY: `slot` points to an initialized element.
                let ptr = unsafe { *slot };
                // SAFETY: the caller guarantees each element is a valid string.
                unsafe { string(ptr) }
            })
            .collect()
    }

    unsafe extern "C" fn recording_create(
        _plugin: *mut std::ffi::c_void,
        _ctx: *const crate::ffi_types::MalboxContext,
        launch: *const MalboxPreparedLaunch,
        out_pid: *mut u32,
        out_suspended: *mut bool,
    ) -> i32 {
        // SAFETY: the adapter passes a live prepared launch.
        let launch = unsafe { &*launch };
        // SAFETY: the adapter fills every string field with a valid string.
        let program = unsafe { string(launch.program) };
        // SAFETY: the adapter passes `argc` valid arguments.
        let argv = unsafe { strings(launch.argv, launch.argc) };
        // SAFETY: the adapter passes `env_count` valid names.
        let keys = unsafe { strings(launch.env_keys, launch.env_count) };
        // SAFETY: the adapter passes `env_count` valid values.
        let values = unsafe { strings(launch.env_values, launch.env_count) };
        // SAFETY: as for `program`.
        let cwd = unsafe { string(launch.cwd) };
        // SAFETY: as for `program`.
        let command_line = unsafe { string(launch.command_line) };
        let env = keys.into_iter().zip(values).collect();
        let seen = (program, argv, env, cwd, command_line, launch.suspended);
        *SEEN.lock().expect("SEEN poisoned") = Some(seen);
        // SAFETY: out_pid is a live local of the adapter.
        unsafe { *out_pid = 4242 };
        // SAFETY: out_suspended is a live local of the adapter.
        unsafe { *out_suspended = launch.suspended };
        0
    }

    unsafe extern "C" fn defer_create(
        _plugin: *mut std::ffi::c_void,
        _ctx: *const crate::ffi_types::MalboxContext,
        _launch: *const MalboxPreparedLaunch,
        _out_pid: *mut u32,
        _out_suspended: *mut bool,
    ) -> i32 {
        2
    }

    unsafe extern "C" fn failing_create(
        _plugin: *mut std::ffi::c_void,
        _ctx: *const crate::ffi_types::MalboxContext,
        _launch: *const MalboxPreparedLaunch,
        _out_pid: *mut u32,
        _out_suspended: *mut bool,
    ) -> i32 {
        crate::error::set_last_error("no debugger");
        -1
    }

    fn ctx() -> Context {
        Context::test_new(Arc::new(()))
    }

    fn prepared(argv: &[&str]) -> PreparedLaunch {
        let spec = LaunchSpec::new(argv.iter().map(ToString::to_string).collect());
        malbox_guest::launch::platform::prepare(&spec).expect("spec prepares")
    }

    /// The default creator starts a real process, whose pid is not the
    /// recording callback's 4242.
    fn assert_default_creator_ran(plugin: &GuestVtablePlugin) {
        let outcome = plugin
            .create_process(&ctx(), &prepared(&["true"]))
            .expect("default creator starts true");
        assert!(outcome.pid != 4242 && !outcome.suspended, "{outcome:?}");
    }

    #[test]
    fn null_create_uses_the_default_creator() {
        let plugin = GuestVtablePlugin::new(MalboxGuestPluginVtable::default());
        assert_default_creator_ran(&plugin);
    }

    #[test]
    fn create_returning_two_uses_the_default_creator() {
        let plugin = GuestVtablePlugin::new(MalboxGuestPluginVtable {
            create_process: Some(defer_create),
            ..MalboxGuestPluginVtable::default()
        });
        assert_default_creator_ran(&plugin);
    }

    #[test]
    fn create_callback_receives_the_prepared_launch_and_sets_the_outcome() {
        let plugin = GuestVtablePlugin::new(MalboxGuestPluginVtable {
            create_process: Some(recording_create),
            ..MalboxGuestPluginVtable::default()
        });
        let dir = tempfile::tempdir().expect("tempdir");
        let mut spec = LaunchSpec::new(vec!["sh".into(), "-c".into(), "exit 0".into()]);
        spec.cwd = Some(dir.path().to_string_lossy().into_owned());
        spec.env = BTreeMap::from([("MALBOX_TEST_A".to_string(), "1".to_string())]);
        spec.suspended = true;
        let launch = malbox_guest::launch::platform::prepare(&spec).expect("spec prepares");
        let outcome = plugin
            .create_process(&ctx(), &launch)
            .expect("callback creates");
        assert_eq!(outcome, LaunchOutcome::new(4242, true));

        let (program, argv, env, cwd, command_line, suspended) = SEEN
            .lock()
            .expect("SEEN poisoned")
            .take()
            .expect("callback ran");
        assert_eq!(program, launch.program().to_string_lossy());
        assert_eq!(argv, ["sh", "-c", "exit 0"]);
        assert_eq!(env.len(), launch.env().len(), "the complete environment");
        assert!(env.contains(&("MALBOX_TEST_A".to_string(), "1".to_string())));
        assert_eq!(cwd, dir.path().to_string_lossy());
        assert_eq!(command_line, "", "only Windows has a command line");
        assert!(suspended);
    }

    #[test]
    fn create_error_code_reports_the_last_error() {
        let plugin = GuestVtablePlugin::new(MalboxGuestPluginVtable {
            create_process: Some(failing_create),
            ..MalboxGuestPluginVtable::default()
        });
        let err = plugin
            .create_process(&ctx(), &prepared(&["true"]))
            .expect_err("error code fails the launch");
        assert_eq!(err.to_string(), "plugin error: no debugger");
    }

    static RESUMED: Mutex<Option<u32>> = Mutex::new(None);

    unsafe extern "C" fn recording_resume(
        _plugin: *mut std::ffi::c_void,
        ctx: *const crate::ffi_types::MalboxContext,
        pid: u32,
    ) -> i32 {
        assert!(!ctx.is_null(), "resume receives the context");
        *RESUMED.lock().expect("RESUMED poisoned") = Some(pid);
        0
    }

    unsafe extern "C" fn failing_resume(
        _plugin: *mut std::ffi::c_void,
        _ctx: *const crate::ffi_types::MalboxContext,
        _pid: u32,
    ) -> i32 {
        crate::error::set_last_error("cannot resume");
        -1
    }

    #[test]
    fn jobs_follow_the_create_process_slot() {
        let plain = GuestVtablePlugin::new(MalboxGuestPluginVtable::default());
        assert!(plain.jobs().list().is_empty());
        let creator = GuestVtablePlugin::new(MalboxGuestPluginVtable {
            create_process: Some(defer_create),
            ..MalboxGuestPluginVtable::default()
        });
        assert_eq!(
            creator.jobs().list(),
            BTreeSet::from([PluginJob::CreateProcess])
        );
    }

    #[test]
    fn resume_callback_receives_the_pid() {
        let plugin = GuestVtablePlugin::new(MalboxGuestPluginVtable {
            resume_process: Some(recording_resume),
            ..MalboxGuestPluginVtable::default()
        });
        plugin
            .resume_process(&ctx(), 4242)
            .expect("callback resumes");
        assert_eq!(*RESUMED.lock().expect("RESUMED poisoned"), Some(4242));
    }

    #[test]
    fn resume_error_code_reports_the_last_error() {
        let plugin = GuestVtablePlugin::new(MalboxGuestPluginVtable {
            resume_process: Some(failing_resume),
            ..MalboxGuestPluginVtable::default()
        });
        let err = plugin
            .resume_process(&ctx(), 1)
            .expect_err("error code fails the resume");
        assert_eq!(err.to_string(), "plugin error: cannot resume");
    }

    static STARTED: Mutex<Option<(String, String)>> = Mutex::new(None);

    unsafe extern "C" fn recording_start(
        _plugin: *mut std::ffi::c_void,
        keys: *const *const c_char,
        values: *const *const c_char,
        count: usize,
    ) -> i32 {
        assert_eq!(count, 1, "one config entry");
        // SAFETY: the adapter passes `count` valid keys.
        let key = unsafe { strings(keys, count) }.remove(0);
        // SAFETY: the adapter passes `count` valid values.
        let value = unsafe { strings(values, count) }.remove(0);
        *STARTED.lock().expect("STARTED poisoned") = Some((key, value));
        0
    }

    #[test]
    fn on_start_receives_the_configuration() {
        let plugin = GuestVtablePlugin::new(MalboxGuestPluginVtable {
            on_start: Some(recording_start),
            ..MalboxGuestPluginVtable::default()
        });
        let config = HashMap::from([("level".to_string(), "deep".to_string())]);
        plugin.on_start(&config).expect("on_start succeeds");
        assert_eq!(
            STARTED.lock().expect("STARTED poisoned").take(),
            Some(("level".to_string(), "deep".to_string()))
        );
    }
}
