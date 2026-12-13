//! Stands in for a sample or a tool a detonation package starts: records how it
//! was started to the file `$MALBOX_PROBE_RECORD` names, optionally sleeps
//! `$MALBOX_PROBE_SLEEP_MS`, and exits with `PROBE_EXIT_CODE`.
//!
//! It includes the record module directly instead of linking the harness,
//! so the copies the harness makes stay small.

use std::time::Duration;

#[path = "../record.rs"]
#[expect(
    unreachable_pub,
    reason = "shared with the library, which exports these items"
)]
mod record;

use record::{PROBE_EXIT_CODE, RECORD_ENV, Record, SLEEP_ENV};

fn main() {
    let record = Record {
        pid: std::process::id(),
        ppid: parent_pid(),
        argv: std::env::args_os()
            .map(|a| a.to_string_lossy().into_owned())
            .collect(),
        command_line: command_line(),
        cwd: std::env::current_dir()
            .map_or_else(|_| String::new(), |d| d.to_string_lossy().into_owned()),
        env: std::env::vars_os()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect(),
    };
    if let Some(path) = std::env::var_os(RECORD_ENV) {
        let json = serde_json::to_vec(&record).expect("a record encodes");
        // Write then rename, so the harness never reads half a record.
        let partial = std::path::PathBuf::from(&path).with_extension("partial");
        if std::fs::write(&partial, json).is_ok() {
            let _ = std::fs::rename(&partial, &path);
        }
    }
    if let Some(millis) = std::env::var(SLEEP_ENV).ok().and_then(|v| v.parse().ok()) {
        std::thread::sleep(Duration::from_millis(millis));
    }
    std::process::exit(PROBE_EXIT_CODE);
}

#[cfg(unix)]
fn parent_pid() -> Option<u32> {
    // SAFETY: `getppid` takes no arguments and cannot fail.
    u32::try_from(unsafe { libc::getppid() }).ok()
}

#[cfg(not(unix))]
fn parent_pid() -> Option<u32> {
    None
}

/// The raw command line the process was given (Windows only: elsewhere
/// the arguments arrive already split).
#[cfg(windows)]
fn command_line() -> Option<String> {
    // SAFETY: `GetCommandLineW` returns a NUL-terminated string owned by the
    // process, valid for its lifetime.
    let line = unsafe { windows_sys::Win32::System::Environment::GetCommandLineW() };
    let mut len = 0;
    // SAFETY: the string is NUL-terminated, so every read up to the NUL is
    // in bounds.
    while unsafe { *line.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` units from `line` are initialised, as counted above.
    let units = unsafe { std::slice::from_raw_parts(line, len) };
    Some(String::from_utf16_lossy(units))
}

#[cfg(not(windows))]
fn command_line() -> Option<String> {
    None
}
