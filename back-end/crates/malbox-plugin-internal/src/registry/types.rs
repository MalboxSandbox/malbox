//! Core registry data types: plugin identifiers and registered entries.

use std::fmt;
use std::path::PathBuf;
use std::time::SystemTime;

use malbox_plugin_manifest::ResolvedRuntimeConfig;
use malbox_plugin_manifest::api::ApiVersion;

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
