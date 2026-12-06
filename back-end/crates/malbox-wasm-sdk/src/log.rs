//! Logging through the host, which redacts secrets and tags each line with
//! the plugin and task.

use crate::bindings::malbox::plugin::host::{self, LogLevel};

/// Log `message` at debug level.
pub fn debug(message: &str) {
    host::log(LogLevel::Debug, message);
}

/// Log `message` at info level.
pub fn info(message: &str) {
    host::log(LogLevel::Info, message);
}

/// Log `message` at warn level.
pub fn warn(message: &str) {
    host::log(LogLevel::Warn, message);
}

/// Log `message` at error level.
pub fn error(message: &str) {
    host::log(LogLevel::Error, message);
}

/// Report progress: `fraction` in `[0, 1]` and a short message.
pub fn progress(fraction: f64, message: &str) {
    host::progress(fraction, message);
}
