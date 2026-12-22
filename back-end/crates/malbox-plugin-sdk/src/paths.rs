//! Directories the daemon hands to a plugin.
//!
//! The daemon tells every host plugin where its plugin directory is, as the
//! plugin sees it: its install directory. Datasets declared under `[data]` in
//! `plugin.toml` are installed below it. Guest plugins that declare
//! `[build] assets` find those files next to their executable.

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

/// Guest plugins: the `assets/` directory deployed next to the executable,
/// or `None` when it is absent.
#[must_use]
pub fn guest_assets_dir() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.join("assets");
    dir.is_dir().then_some(dir)
}
