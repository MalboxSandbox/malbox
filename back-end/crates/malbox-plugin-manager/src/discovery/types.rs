//! Core registry data types: plugin identifiers and registered entries.

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::SystemTime;

use malbox_plugin_core::api::ApiVersion;
use malbox_plugin_core::jobs::PluginJob;
use malbox_plugin_core::manifest::{Pins, ResolvedRuntimeConfig};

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
    pub manifest: malbox_plugin_core::manifest::PluginManifest,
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
    /// How the plugin is started.
    pub launch: Launch,
    /// How many instances run and how long each one lives.
    pub pool: PoolPolicy,
    /// Hex SHA-256 over the plugin version, pinned datasets and, for WASM
    /// plugins, the `wasm:<sha256>` component hash; part of the result-cache
    /// key.
    pub fingerprint: String,
    /// Install-time pins of the dataset hashes.
    pub pins: Pins,
    /// Jobs the plugin does on top of receiving events: from `--describe`
    /// for host processes, `analyze_artifact` for WASM plugins,
    /// `create_process` for guest helper plugins. Other guest plugins report
    /// theirs when ready, so this is empty for them.
    pub jobs: BTreeSet<PluginJob>,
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
    /// A WebAssembly component run in the daemon with these grants.
    Wasm(malbox_plugin_wasm::Grants),
    /// Inside an analysis VM, registered per detonation.
    Guest,
}

impl Launch {
    /// Runtime label: `native`, `wasm` or `guest`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Process { .. } => "native",
            Self::Wasm(_) => "wasm",
            Self::Guest => "guest",
        }
    }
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
