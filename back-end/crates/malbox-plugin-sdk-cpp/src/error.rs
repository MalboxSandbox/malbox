//! Thread-local error storage and the `malbox_last_error` FFI function.
//!
//! All `extern "C"` functions in this crate report failure by returning `-1`
//! and storing a human-readable message in a thread-local slot.  C/C++ callers
//! can retrieve the message with [`malbox_last_error`].
//!
//! The helpers `set_last_error`, `clear_last_error`, `result_to_rc`, and
//! `last_error_string` are for internal use by the other modules in this
//! crate.

use std::cell::{Cell, RefCell};
use std::ffi::{CStr, CString, c_char};

use malbox_plugin_sdk::FailureCode;

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
    /// The failure code stored along with [`LAST_ERROR`]; `None` for an
    /// error without one.
    static LAST_FAILURE_CODE: Cell<Option<FailureCode>> = const { Cell::new(None) };
}

/// Store `msg` as the current thread-local error message.
///
/// Any previously stored message and failure code are overwritten.  The string is converted to a
/// `CString`; if it contains a null byte the message `"(error contained null
/// byte)"` is stored instead.
pub(crate) fn set_last_error(msg: &str) {
    LAST_FAILURE_CODE.set(None);
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = Some(CString::new(msg).unwrap_or_else(|_| {
            CString::new("(error contained null byte)")
                .expect("fallback message contains no NUL byte")
        }));
    });
}

/// Clear the current thread-local error message.
///
/// After this call [`malbox_last_error`] will return `-1` (no error).
pub(crate) fn clear_last_error() {
    LAST_FAILURE_CODE.set(None);
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = None;
    });
}

/// Converts a `Result<T, E>` to an `int32_t` return code, storing the error message if any.
pub(crate) fn result_to_rc<T, E: std::fmt::Display>(result: Result<T, E>) -> (i32, Option<T>) {
    match result {
        Ok(val) => {
            clear_last_error();
            (0, Some(val))
        }
        Err(e) => {
            set_last_error(&e.to_string());
            (-1, None)
        }
    }
}

/// Retrieve the last error message as a Rust `String`, if one is set.
pub(crate) fn last_error_string() -> Option<String> {
    LAST_ERROR.with(|cell| {
        cell.borrow()
            .as_ref()
            .and_then(|cs| cs.to_str().ok())
            .map(std::borrow::ToOwned::to_owned)
    })
}

/// The failure code stored with the last error, if it has one.
pub(crate) fn last_failure_code() -> Option<FailureCode> {
    LAST_FAILURE_CODE.get()
}

/// Retrieve the last error message set on the current thread.
///
/// If an error is present, `*out_message` is set to a pointer to the
/// null-terminated error string and `0` is returned.  The pointer is valid
/// until the next call that modifies the thread-local error slot.
///
/// If no error is present, `-1` is returned and `*out_message` is not written.
///
/// `out_message` may be null; in that case the function still returns `0` if
/// an error exists without writing any pointer.
///
/// # Safety
///
/// `out_message`, if non-null, must be a valid pointer to a `*const c_char`
/// that the caller may write to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn malbox_last_error(out_message: *mut *const c_char) -> i32 {
    LAST_ERROR.with(|cell| {
        let borrow = cell.borrow();
        match borrow.as_ref() {
            Some(msg) => {
                if !out_message.is_null() {
                    // SAFETY: the caller guarantees a non-null `out_message` is
                    // valid for writes of one `*const c_char`.
                    unsafe {
                        *out_message = msg.as_ptr();
                    }
                }
                0
            }
            None => -1,
        }
    })
}

/// Store `message` as the current thread's last error, so a callback that
/// returns a non-zero code can say why it failed.
///
/// A null `message` stores a generic "unknown error" message. Invalid UTF-8 is
/// replaced lossily.
///
/// # Safety
///
/// `message`, if non-null, must point to a NUL-terminated string valid for
/// reads for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn malbox_set_last_error(message: *const c_char) {
    if message.is_null() {
        set_last_error("unknown error");
        return;
    }
    // SAFETY: the caller guarantees a non-null `message` is a NUL-terminated
    // string readable for the duration of this call.
    let msg = unsafe { CStr::from_ptr(message) };
    set_last_error(&msg.to_string_lossy());
}

/// Store `message` as the current thread's last error together with the
/// failure code `code` (a wire name such as `configuration`), so a callback
/// that returns a non-zero code can say which kind of failure it is.
///
/// A null or unknown `code` stores `plugin_error`; `message` is handled as in
/// [`malbox_set_last_error`].
///
/// # Safety
///
/// `code` and `message`, if non-null, must point to NUL-terminated strings
/// valid for reads for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn malbox_set_last_failure(code: *const c_char, message: *const c_char) {
    let code = if code.is_null() {
        FailureCode::default()
    } else {
        // SAFETY: the caller guarantees a non-null `code` is a NUL-terminated
        // string readable for the duration of this call.
        FailureCode::from_wire(&unsafe { CStr::from_ptr(code) }.to_string_lossy())
    };
    // SAFETY: the caller's guarantee on `message` is the one required here.
    unsafe { malbox_set_last_error(message) };
    LAST_FAILURE_CODE.set(Some(code));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_last_error_ffi_stores_message_and_handles_null() {
        let text = c"boom";
        // SAFETY: `text` is a NUL-terminated literal.
        unsafe { malbox_set_last_error(text.as_ptr()) };
        assert_eq!(last_error_string().as_deref(), Some("boom"));
        // SAFETY: null is explicitly allowed.
        unsafe { malbox_set_last_error(std::ptr::null()) };
        assert_eq!(last_error_string().as_deref(), Some("unknown error"));
    }

    #[test]
    fn a_failure_code_lasts_until_the_next_error() {
        // SAFETY: both arguments are NUL-terminated literals.
        unsafe { malbox_set_last_failure(c"tool_timeout".as_ptr(), c"capa hung".as_ptr()) };
        assert_eq!(last_error_string().as_deref(), Some("capa hung"));
        assert_eq!(last_failure_code(), Some(FailureCode::ToolTimeout));
        // SAFETY: null is explicitly allowed for `code`.
        unsafe { malbox_set_last_failure(std::ptr::null(), c"boom".as_ptr()) };
        assert_eq!(last_failure_code(), Some(FailureCode::PluginError));
        set_last_error("other");
        assert_eq!(last_failure_code(), None);
    }

    #[test]
    fn test_set_and_get_last_error() {
        set_last_error("something went wrong");
        let mut msg: *const c_char = std::ptr::null();
        // SAFETY: `msg` is a live local, valid for writes of one pointer.
        let rc = unsafe { malbox_last_error(&raw mut msg) };
        assert_eq!(rc, 0);
        // SAFETY: rc == 0 means `msg` was set to the NUL-terminated message held
        // in the thread-local slot, which is not modified before this read.
        let s = unsafe { std::ffi::CStr::from_ptr(msg) }.to_str().unwrap();
        assert_eq!(s, "something went wrong");
    }

    #[test]
    fn test_no_error_returns_negative() {
        clear_last_error();
        let mut msg: *const c_char = std::ptr::null();
        // SAFETY: `msg` is a live local, valid for writes of one pointer.
        let rc = unsafe { malbox_last_error(&raw mut msg) };
        assert!(rc < 0);
    }

    #[test]
    fn test_result_to_rc_ok() {
        let (rc, val) = result_to_rc::<i32, String>(Ok(42));
        assert_eq!(rc, 0);
        assert_eq!(val, Some(42));
    }

    #[test]
    fn test_result_to_rc_err() {
        let (rc, val) = result_to_rc::<i32, _>(Err("oops"));
        assert_eq!(rc, -1);
        assert_eq!(val, None);
    }
}
