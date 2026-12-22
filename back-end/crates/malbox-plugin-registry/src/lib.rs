//! Discovery, packaging, installation, update and removal of malbox plugins
//! from plugin registries, GitHub releases, or local directories.

mod assets_lock;
pub mod build;
pub mod catalog;
/// Datasets of host plugins, downloaded and pinned at install time.
pub mod datasets;
/// Detection of registry dependencies that installed plugins do not satisfy.
pub mod deps;
/// Checksum-pinned downloads of release archives.
pub mod download;
/// Registry error type and plugin name validation.
pub mod error;
/// Download, build and install of resolved plugins.
pub mod install;
/// The lock serialising installs, updates and removals.
pub mod lock;
/// `plugins.lock` model recording installed plugins and their pins.
pub mod lockfile;
pub mod maintain;
/// Deterministic packaging of a plugin into release archives.
pub mod package;
/// Virtual environments for Python plugins declaring `[runtime.python]`.
pub mod python_env;
pub mod registries;
/// Uninstallation of plugins and lockfile cleanup.
pub mod remove;
/// Parsing of install specifiers and resolution to concrete sources.
pub mod resolve;
/// Fetching plugin sources from GitHub releases, archives and git.
pub mod source;
pub mod target;
/// Checks for newer versions of installed plugins.
pub mod update;
/// Build preset builds of guest plugin variants.
pub mod variants;
/// Offline verification of plugin directories and release assets for
/// registry CI.
pub mod verify;

pub use error::{RegistryError, Result};
