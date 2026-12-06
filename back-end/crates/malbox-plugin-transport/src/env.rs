//! Environment contract between the daemon and the plugins it launches.
//!
//! The daemon sets these variables when it starts a plugin process; the SDK
//! reads them. Both sides use these constants, never the string literals.

/// Key of the plugin instance: the ipc channels of a process instance are
/// named after it (one set per instance, so instances never share them).
pub const PLUGIN_ID: &str = "MALBOX_PLUGIN_ID";

/// Plugin directory as the plugin process sees it.
pub const PLUGIN_DIR: &str = "MALBOX_PLUGIN_DIR";

/// Tracing filter for the plugin's logs; `RUST_LOG` still overrides it.
pub const LOG_FILTER: &str = "MALBOX_LOG_FILTER";

/// Name of the dataset directory inside the plugin directory.
pub const DATA_DIR_NAME: &str = "malbox-data";
