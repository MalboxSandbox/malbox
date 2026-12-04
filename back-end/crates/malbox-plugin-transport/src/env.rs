//! Environment contract between the daemon and the plugins it launches.
//!
//! The daemon sets these variables when it starts a plugin process or
//! container; the SDK reads them. Both sides use these constants, never the
//! string literals.

/// Key of the plugin instance: the ipc channels of a process instance are
/// named after it (one set per instance, so instances never share them);
/// a container instance gets the plugin id.
pub const PLUGIN_ID: &str = "MALBOX_PLUGIN_ID";

/// Channel the plugin serves: `ipc` (iceoryx2) or `rpc` (gRPC); unset means `ipc`.
pub const PLUGIN_CHANNEL: &str = "MALBOX_PLUGIN_CHANNEL";

/// Unix socket a restricted plugin dials to reach the daemon (`rpc` channel).
pub const PLUGIN_SOCKET: &str = "MALBOX_PLUGIN_SOCKET";

/// Plugin directory as the plugin process sees it.
pub const PLUGIN_DIR: &str = "MALBOX_PLUGIN_DIR";

/// Tracing filter for the plugin's logs; `RUST_LOG` still overrides it.
pub const LOG_FILTER: &str = "MALBOX_LOG_FILTER";

/// Directory where the plugin stashes large results for `PullResult`.
pub const STASH_DIR: &str = "MALBOX_STASH_DIR";

/// Results larger than this many bytes are stashed instead of sent inline.
pub const STASH_THRESHOLD_BYTES: &str = "MALBOX_STASH_THRESHOLD_BYTES";

/// Seconds a stashed result stays pullable before it is deleted.
pub const STASH_TTL_SECS: &str = "MALBOX_STASH_TTL_SECS";

/// Unix socket of the daemon's egress proxy; set only when egress is granted.
pub const EGRESS_SOCKET: &str = "MALBOX_EGRESS_SOCKET";

/// Loopback port of the in-container egress forwarder.
pub const EGRESS_FORWARDER_PORT: u16 = 3128;

/// Name of the dataset directory inside the plugin directory.
pub const DATA_DIR_NAME: &str = "malbox-data";
