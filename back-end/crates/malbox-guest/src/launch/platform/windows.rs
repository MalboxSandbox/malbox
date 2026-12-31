//! Windows process control: `CreateProcessW` from a prepared launch,
//! Toolhelp thread enumeration, the kernel's process table.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS, SystemProcessInformation,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    STATUS_INFO_LENGTH_MISMATCH, SetHandleInformation, UNICODE_STRING, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    GetExitCodeProcess, INFINITE, OpenProcess, OpenThread, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOW, THREAD_SUSPEND_RESUME, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;

use super::{LaunchError, LaunchOutcome, PreparedLaunch, ProcessEntry, WaitOutcome};
use crate::launch::windows_args;

/// Environment variable names are case-insensitive.
pub(super) const ENV_NAMES: super::NameCase = super::NameCase::Insensitive;
/// `ResumeThread`'s failure value.
const RESUME_FAILED: u32 = u32::MAX;
/// `SystemProcessIdInformation`: the image path of a process by its id,
/// without opening the process.
const SYSTEM_PROCESS_ID_INFORMATION: SYSTEM_INFORMATION_CLASS = 88;
/// Bytes to start with for the process table; it grows as needed.
const TABLE_BYTES: usize = 512 << 10;
/// Tries to read the process table while it outgrows its buffer.
const TABLE_ATTEMPTS: u32 = 8;
/// Longest image path read, in UTF-16 units.
const MAX_PATH_UNITS: u16 = 2048;
/// Offset of `CreateTime` in `SYSTEM_PROCESS_INFORMATION::Reserved1`, after
/// `WorkingSetPrivateSize` (8 bytes), `HardFaultCount` (4),
/// `NumberOfThreadsHighWatermark` (4) and `CycleTime` (8).
const CREATE_TIME: usize = 24;

/// Closes the handle when dropped.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned open by the API that created it and
        // is closed exactly once, here.
        unsafe { CloseHandle(self.0) };
    }
}

fn os_error(call: &str) -> LaunchError {
    LaunchError::Os(format!(
        "{call} failed: {}",
        std::io::Error::last_os_error()
    ))
}

/// `value` as UTF-16 with a terminating NUL.
fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

/// Win32 views of a prepared launch, ready for `CreateProcessW` and its
/// relatives (`CreateProcessAsUserW`, ...).
impl PreparedLaunch {
    /// The command line: the arguments quoted so the process splits them
    /// back into [`argv`](Self::argv).
    pub fn command_line(&self) -> OsString {
        OsString::from_wide(&self.command_line)
    }

    /// `lpApplicationName`: [`program`](Self::program), NUL-terminated.
    pub fn wide_program(&self) -> Vec<u16> {
        wide(self.program.as_os_str())
    }

    /// `lpCommandLine`: [`command_line`](Self::command_line),
    /// NUL-terminated, in a buffer the call may modify.
    pub fn wide_command_line(&self) -> Vec<u16> {
        self.command_line
            .iter()
            .copied()
            .chain(std::iter::once(0))
            .collect()
    }

    /// `lpEnvironment` for `CREATE_UNICODE_ENVIRONMENT`:
    /// [`env`](Self::env) as an environment block.
    pub fn wide_environment(&self) -> Vec<u16> {
        let env: Vec<(Vec<u16>, Vec<u16>)> = self
            .env
            .iter()
            .map(|(k, v)| (k.encode_wide().collect(), v.encode_wide().collect()))
            .collect();
        windows_args::environment_block(&env)
    }

    /// `lpCurrentDirectory`: [`cwd`](Self::cwd), NUL-terminated.
    pub fn wide_cwd(&self) -> Vec<u16> {
        wide(self.cwd.as_os_str())
    }
}

/// The value of the `PATH` variable in `env`, whatever its case.
fn path_var(env: &[(OsString, OsString)]) -> &OsStr {
    env.iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
        .map_or(OsStr::new(""), |(_, value)| value.as_os_str())
}

/// `path`, then `path.exe` when `path` has no extension.
fn candidates(path: PathBuf) -> impl Iterator<Item = PathBuf> {
    let exe = path.extension().is_none().then(|| {
        let mut name = path.clone().into_os_string();
        name.push(".exe");
        PathBuf::from(name)
    });
    std::iter::once(path).chain(exe)
}

/// Absolute path of the executable `program` names: relative to `base` when
/// it holds a separator, else the first file found on the `PATH` of `env`,
/// then in the system and Windows directories.
pub(super) fn find_executable(
    program: &Path,
    base: &Path,
    env: &[(OsString, OsString)],
) -> Result<PathBuf, LaunchError> {
    let has_separator = program.is_absolute()
        || program
            .as_os_str()
            .encode_wide()
            .any(|c| c == u16::from(b'/') || c == u16::from(b'\\'));
    if has_separator {
        return candidates(base.join(program))
            .find(|path| path.is_file())
            .ok_or_else(|| {
                LaunchError::Os(format!("{} is not an executable file", program.display()))
            });
    }
    let root = std::env::var_os("SystemRoot").map(PathBuf::from);
    let system = root
        .iter()
        .flat_map(|root| [root.join("System32"), root.clone()]);
    std::env::split_paths(path_var(env))
        .chain(system)
        .flat_map(|dir| candidates(base.join(dir).join(program)))
        .find(|path| path.is_file())
        .ok_or_else(|| LaunchError::Os(format!("{} not found on PATH", program.display())))
}

/// Refuse batch files and quote the command line.
pub(super) fn prepared(mut launch: PreparedLaunch) -> Result<PreparedLaunch, LaunchError> {
    let batch = launch
        .program
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"));
    if batch {
        return Err(LaunchError::Invalid(format!(
            "{} is a batch file: run it through cmd.exe /c, as the stock batch package does",
            launch.program.display()
        )));
    }
    let argv: Vec<Vec<u16>> = launch
        .argv
        .iter()
        .map(|arg| arg.encode_wide().collect())
        .collect();
    launch.command_line = windows_args::command_line(&argv)?;
    Ok(launch)
}

/// Stop the helper's own standard handles from being inherited. The
/// process is created with `bInheritHandles = TRUE` to pass it the null
/// device, so an inheritable stdout/stderr pipe of the guest agent would
/// stay open in the sample and the agent, which reads those pipes to EOF,
/// would hang (rust-lang/rust#54760).
fn disinherit_std_handles() {
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: plain FFI call without pointer arguments.
        let handle = unsafe { GetStdHandle(which) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            continue;
        }
        // SAFETY: `handle` is a valid standard handle of this process.
        // Failure only leaves the handle inheritable, as before.
        unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
    }
}

/// The null device, opened inheritable for the child's standard streams.
fn open_null() -> Result<Handle, LaunchError> {
    let name = wide(OsStr::new("NUL"));
    let security = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .expect("SECURITY_ATTRIBUTES is small"),
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: `name` is NUL-terminated and `security` a valid structure,
    // both alive for the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &raw const security,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(os_error("CreateFileW"));
    }
    Ok(Handle(handle))
}

pub(super) fn create(launch: &PreparedLaunch) -> Result<LaunchOutcome, LaunchError> {
    let mut flags = CREATE_NEW_CONSOLE | CREATE_UNICODE_ENVIRONMENT;
    if launch.suspended {
        flags |= CREATE_SUSPENDED;
    }
    let program = launch.wide_program();
    let mut command_line = launch.wide_command_line();
    let environment = launch.wide_environment();
    let cwd = launch.wide_cwd();
    let null = open_null()?;
    disinherit_std_handles();
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).expect("STARTUPINFOW is small"),
        dwFlags: STARTF_USESTDHANDLES,
        hStdInput: null.0,
        hStdOutput: null.0,
        hStdError: null.0,
        ..STARTUPINFOW::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every string is NUL-terminated and alive for the call, the
    // environment block is double-NUL-terminated UTF-16 as the flag says,
    // `command_line` is a writable buffer, and `startup` and `info` are
    // valid structures.
    let created = unsafe {
        CreateProcessW(
            program.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            flags,
            environment.as_ptr().cast(),
            cwd.as_ptr(),
            &raw const startup,
            &raw mut info,
        )
    };
    if created == 0 {
        return Err(os_error("CreateProcessW"));
    }
    // The process keeps running (or stays suspended) without our handles.
    drop(Handle(info.hThread));
    drop(Handle(info.hProcess));
    Ok(LaunchOutcome {
        pid: info.dwProcessId,
        suspended: launch.suspended,
    })
}

pub(super) fn resume(pid: u32) -> Result<(), LaunchError> {
    // SAFETY: plain FFI call without pointer arguments.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(os_error("CreateToolhelp32Snapshot"));
    }
    let snapshot = Handle(snapshot);
    let mut entry = THREADENTRY32 {
        dwSize: u32::try_from(size_of::<THREADENTRY32>())
            .expect("THREADENTRY32 is 28 bytes, which fits u32"),
        ..THREADENTRY32::default()
    };
    let mut resumed = 0u32;
    // SAFETY: `snapshot` is an open thread snapshot and `entry` a valid,
    // correctly sized out structure.
    let mut more = unsafe { Thread32First(snapshot.0, &raw mut entry) };
    while more != 0 {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: plain FFI call without pointer arguments.
            let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if thread.is_null() {
                return Err(os_error("OpenThread"));
            }
            let thread = Handle(thread);
            // SAFETY: `thread` is open with THREAD_SUSPEND_RESUME access.
            if unsafe { ResumeThread(thread.0) } == RESUME_FAILED {
                return Err(os_error("ResumeThread"));
            }
            resumed += 1;
        }
        // SAFETY: as for `Thread32First`.
        more = unsafe { Thread32Next(snapshot.0, &raw mut entry) };
    }
    if resumed == 0 {
        return Err(LaunchError::Os(format!("process {pid} has no threads")));
    }
    Ok(())
}

pub(super) fn wait(pid: u32, timeout: Duration) -> Result<WaitOutcome, LaunchError> {
    // SAFETY: plain FFI call without pointer arguments.
    let process = unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if process.is_null() {
        // A process that cannot be opened is gone.
        return Ok(WaitOutcome {
            exited: true,
            exit_code: None,
        });
    }
    let process = Handle(process);
    // INFINITE is u32::MAX; stay below it so a long timeout still ends.
    let millis = u32::try_from(timeout.as_millis())
        .unwrap_or(INFINITE - 1)
        .min(INFINITE - 1);
    // SAFETY: `process` is open with SYNCHRONIZE access.
    let waited = unsafe { WaitForSingleObject(process.0, millis) };
    if waited == WAIT_TIMEOUT {
        return Ok(WaitOutcome {
            exited: false,
            exit_code: None,
        });
    }
    if waited != WAIT_OBJECT_0 {
        return Err(os_error("WaitForSingleObject"));
    }
    let mut code = 0u32;
    // SAFETY: `process` is open with query access; `code` is a valid out pointer.
    let read = unsafe { GetExitCodeProcess(process.0, &raw mut code) };
    Ok(WaitOutcome {
        exited: true,
        // Exit codes are DWORDs; NTSTATUS values read as negative numbers.
        exit_code: (read != 0).then(|| i32::from_ne_bytes(code.to_ne_bytes())),
    })
}

pub(super) fn kill(pid: u32) -> Result<(), LaunchError> {
    let output = Command::new("taskkill.exe")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(LaunchError::Os(format!(
        "taskkill failed for process {pid}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

/// Every process in one consistent table, with creation times. Unlike a
/// Toolhelp snapshot, this needs no handle to any process, so processes the
/// agent may not open are complete too.
pub(super) fn processes() -> Result<Vec<ProcessEntry>, LaunchError> {
    let buffer = process_information()?;
    let bytes = buffer.len() * size_of::<u64>();
    let mut table = Vec::new();
    let mut path = vec![0u16; usize::from(MAX_PATH_UNITS)];
    let mut offset = 0usize;
    while offset + size_of::<SYSTEM_PROCESS_INFORMATION>() <= bytes {
        let record = buffer
            .as_ptr()
            .cast::<u8>()
            .wrapping_add(offset)
            .cast::<SYSTEM_PROCESS_INFORMATION>();
        // SAFETY: the kernel wrote a chain of records linked by
        // `NextEntryOffset` into `buffer`, and the whole record lies inside
        // it. Unaligned, so nothing is assumed about the offsets.
        let record = unsafe { record.read_unaligned() };
        let pid = handle_pid(record.UniqueProcessId);
        // Pid 0 is the idle process, which has no name either.
        if pid != 0 {
            let mut created = [0u8; 8];
            created.copy_from_slice(&record.Reserved1[CREATE_TIME..CREATE_TIME + 8]);
            table.push(ProcessEntry {
                pid,
                ppid: handle_pid(record.Reserved2),
                start_time: u64::from_ne_bytes(created),
                // SAFETY: the name's buffer points into `buffer`, which is
                // still alive.
                name: unsafe { text(&record.ImageName) },
                path: image_path(pid, &mut path),
            });
        }
        if record.NextEntryOffset == 0 {
            break;
        }
        offset += usize::try_from(record.NextEntryOffset).expect("u32 fits usize on Windows");
    }
    Ok(table)
}

/// The records of `SystemProcessInformation`, in a buffer aligned for them.
fn process_information() -> Result<Vec<u64>, LaunchError> {
    let mut size = TABLE_BYTES;
    for _ in 0..TABLE_ATTEMPTS {
        let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>())];
        let mut needed = 0u32;
        // SAFETY: `buffer` is writable for the length passed, `needed` is a
        // valid out pointer.
        let status = unsafe {
            NtQuerySystemInformation(
                SystemProcessInformation,
                buffer.as_mut_ptr().cast(),
                u32::try_from(buffer.len() * size_of::<u64>()).unwrap_or(u32::MAX),
                &raw mut needed,
            )
        };
        if status >= 0 {
            return Ok(buffer);
        }
        if status != STATUS_INFO_LENGTH_MISMATCH {
            return Err(LaunchError::Os(format!(
                "NtQuerySystemInformation failed: {status:#x}"
            )));
        }
        // Room for processes started before the next try.
        size = usize::try_from(needed).unwrap_or(0).max(size) + (64 << 10);
    }
    Err(LaunchError::Os(
        "the process table kept outgrowing its buffer".into(),
    ))
}

/// A pid the kernel reports in a handle-sized field.
fn handle_pid(handle: HANDLE) -> u32 {
    u32::try_from(handle.addr()).unwrap_or(0)
}

/// `value` as text; empty when it has no buffer.
///
/// # Safety
///
/// A non-null `Buffer` is valid for reads of `Length` bytes.
unsafe fn text(value: &UNICODE_STRING) -> String {
    if value.Buffer.is_null() {
        return String::new();
    }
    // SAFETY: guaranteed by the caller; UTF-16 strings are 2-byte aligned.
    let units = unsafe { std::slice::from_raw_parts(value.Buffer, usize::from(value.Length / 2)) };
    String::from_utf16_lossy(units)
}

/// `SYSTEM_PROCESS_ID_INFORMATION`.
#[repr(C)]
struct ProcessIdInformation {
    process_id: HANDLE,
    image_name: UNICODE_STRING,
}

/// The NT path of the program of process `pid`, read into `buffer`; empty
/// when the kernel does not report one.
fn image_path(pid: u32, buffer: &mut [u16]) -> String {
    let mut query = ProcessIdInformation {
        process_id: std::ptr::without_provenance_mut(
            usize::try_from(pid).expect("u32 fits usize on Windows"),
        ),
        image_name: UNICODE_STRING {
            Length: 0,
            MaximumLength: u16::try_from(buffer.len() * 2).unwrap_or(u16::MAX - 1),
            Buffer: buffer.as_mut_ptr(),
        },
    };
    // SAFETY: `query` is a valid structure of the size passed whose string
    // buffer is writable for `MaximumLength` bytes; the length is optional.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESS_ID_INFORMATION,
            (&raw mut query).cast(),
            u32::try_from(size_of::<ProcessIdInformation>()).expect("the structure is small"),
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return String::new();
    }
    // SAFETY: on success the kernel wrote `Length` bytes into `buffer`.
    unsafe { text(&query.image_name) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_lists_this_process() {
        let table = processes().expect("the process table is readable");
        let own = table
            .iter()
            .find(|p| p.pid == std::process::id())
            .expect("this process is listed");
        // 100 ns intervals since 1601.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is set")
            .as_secs()
            + 11_644_473_600;
        let created = own.start_time / 10_000_000;
        assert!(
            (now - 600..=now + 1).contains(&created),
            "created at {created}, now {now}"
        );
        assert!(own.path.ends_with(&own.name), "{own:?}");
    }
}
