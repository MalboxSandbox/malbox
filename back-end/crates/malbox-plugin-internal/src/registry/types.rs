//! Core registry data types: plugin identifiers and registered entries.

use std::fmt;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::SystemTime;

use malbox_plugin_manifest::api::ApiVersion;
use malbox_plugin_manifest::{Pins, ResolvedRuntimeConfig};

/// Unique identifier for a plugin, derived from its manifest name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PluginId(String);

impl PluginId {
    /// Wrap a manifest plugin name as an identifier.
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Borrow the underlying plugin name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PluginId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A registered plugin: its manifest, binary, runtime settings and plugin API
/// all passed validation, so it may be run.
#[derive(Debug, Clone)]
pub struct PluginEntry {
    /// Identifier derived from the manifest's plugin name.
    pub id: PluginId,
    /// Parsed `plugin.toml` contents.
    pub manifest: super::manifest::PluginManifest,
    /// Resolved path of the plugin executable.
    pub binary_path: PathBuf,
    /// Directory containing the plugin's manifest and binary.
    pub plugin_dir: PathBuf,
    /// When this entry was scanned.
    pub registered_at: SystemTime,
    /// Plugin API the plugin targets, from its binary's info record or its
    /// manifest.
    pub api: ApiVersion,
    /// Resolved runtime settings (defaults filled in).
    pub runtime_config: ResolvedRuntimeConfig,
    /// Effective isolation; always [`Isolation::Privileged`] for guests.
    pub isolation: Isolation,
    /// How the plugin is started.
    pub launch: Launch,
    /// How many instances run and how long each one lives.
    pub pool: PoolPolicy,
    /// Hex SHA-256 over the plugin version, pinned image and pinned
    /// datasets; part of the result-cache key.
    pub fingerprint: String,
    /// Install-time pins of the image digest and dataset hashes.
    pub pins: Pins,
}

/// How a host plugin is isolated from the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two operator isolation levels; matched exhaustively"
)]
pub enum Isolation {
    /// A native process with the daemon user's privileges.
    Privileged,
    /// A hardened rootless-Podman container.
    Restricted,
}

impl Isolation {
    /// Lowercase name, as in the operator configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Privileged => "privileged",
            Self::Restricted => "restricted",
        }
    }
}

/// How the daemon starts a plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Launch {
    /// A native process on the daemon host.
    Process {
        /// Executable to run.
        program: PathBuf,
        /// Python interpreter running `program`, if any.
        interpreter: Option<PathBuf>,
    },
    /// A restricted container.
    Container(ContainerLaunch),
    /// Inside an analysis VM, registered per detonation.
    Guest,
}

/// Everything needed to start a restricted container instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerLaunch {
    /// Image the container runs.
    pub image: ImageRef,
    /// Entrypoint overriding the image's own; `None` keeps it.
    pub entrypoint: Option<Vec<String>>,
    /// `(host, port)` destinations the plugin may reach, sorted.
    pub egress: Vec<(String, u16)>,
    /// Memory limit in MiB.
    pub memory_mb: u32,
    /// CPU count limit.
    pub cpus: u32,
    /// Process count limit.
    pub pids: u32,
    /// Size of the `/tmp` tmpfs in MiB.
    pub tmp_mb: u32,
}

/// Which image a restricted container runs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImageRef {
    /// The plugin's own image, pinned at install.
    Pinned(String),
    /// The operator's base image.
    Base,
}

/// How many instances of a plugin run and how long each one lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolPolicy {
    /// Instances kept running even without work.
    pub min: usize,
    /// Most instances running at once; one task each.
    pub max: usize,
    /// Tasks an instance serves before it is replaced; `None` keeps it
    /// until it fails.
    pub recycle_after: Option<NonZeroU32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_id_from_string() {
        let id = PluginId::new("pe-parser");
        assert_eq!(id.as_str(), "pe-parser");
    }

    #[test]
    fn plugin_id_equality() {
        let a = PluginId::new("yara-scanner");
        let b = PluginId::new("yara-scanner");
        assert_eq!(a, b);
    }
}
