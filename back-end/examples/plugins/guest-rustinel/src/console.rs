//! Windows console plumbing: Rustinel's capture stops cleanly on Ctrl+Break,
//! which only reaches processes sharing a console with the sender.

use std::io;
use std::sync::LazyLock;

use windows_sys::Win32::Foundation::{FALSE, TRUE};
use windows_sys::Win32::System::Console::{
    AllocConsole, CTRL_BREAK_EVENT, CTRL_C_EVENT, GenerateConsoleCtrlEvent, GetConsoleWindow,
    SetConsoleCtrlHandler,
};
pub use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, ShowWindow};

/// Ignore the interrupts this plugin sends: if Rustinel's group vanished
/// before delivery, Windows may deliver them to the whole console.
unsafe extern "system" fn ignore_interrupts(event: u32) -> i32 {
    if event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT {
        TRUE
    } else {
        FALSE
    }
}

/// Give this process a hidden console when it has none, so a child spawned
/// without its own console shares it and can receive Ctrl+Break.
///
/// # Errors
/// Returns the OS error when the interrupt handler cannot be installed.
pub fn ensure_console() -> io::Result<()> {
    static INIT: LazyLock<Option<i32>> = LazyLock::new(|| {
        // SAFETY: no pointer arguments.
        if unsafe { GetConsoleWindow() }.is_null()
            // SAFETY: no arguments.
            && unsafe { AllocConsole() } != 0
        {
            // SAFETY: no pointer arguments.
            let window = unsafe { GetConsoleWindow() };
            if !window.is_null() {
                // SAFETY: `window` is the non-null console window of this process.
                unsafe { ShowWindow(window, SW_HIDE) };
            }
        }
        // SAFETY: the handler is a `'static` function that touches no state.
        if unsafe { SetConsoleCtrlHandler(Some(ignore_interrupts), TRUE) } == 0 {
            io::Error::last_os_error().raw_os_error()
        } else {
            None
        }
    });
    INIT.map_or(Ok(()), |code| Err(io::Error::from_raw_os_error(code)))
}

/// Send Ctrl+Break to the process group `pid` leads (spawned with
/// [`CREATE_NEW_PROCESS_GROUP`]).
pub fn ctrl_break(pid: u32) -> io::Result<()> {
    // SAFETY: no pointer arguments.
    if unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
