//! Directories the daemon hands to a host plugin.
//!
//! The daemon tells every host plugin where its plugin directory is, as the
//! plugin sees it: the install directory for a native process, `/plugin`
//! inside a restricted container. Datasets declared under `[data]` in
//! `plugin.toml` are installed below it.

use malbox_plugin_transport::env;
use std::path::PathBuf;

/// The plugin directory, or `None` when the daemon did not set
/// `MALBOX_PLUGIN_DIR` (e.g. the plugin runs outside malbox).
#[must_use]
pub fn plugin_dir() -> Option<PathBuf> {
    std::env::var_os(env::PLUGIN_DIR).map(PathBuf::from)
}

/// Directory of the installed dataset `name`, or `None` when the plugin
/// directory is unknown or the dataset is not installed.
#[must_use]
pub fn data_dir(name: &str) -> Option<PathBuf> {
    let dir = plugin_dir()?.join(env::DATA_DIR_NAME).join(name);
    dir.is_dir().then_some(dir)
}
