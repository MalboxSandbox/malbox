use crate::error::{RegistryError, Result};
use malbox_installer::Channel;
use malbox_plugin_manifest::api::{
    ApiVersion, PLUGIN_API, PLUGIN_API_MIN_SUPPORTED, check_compatible,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Top-level `index.json` listing every plugin in the registry.
pub struct RegistryIndex {
    /// Index format version.
    pub schema_version: u32,
    /// Generation timestamp as published by the registry.
    pub generated_at: String,
    /// Summary entries for all registered plugins.
    pub plugins: Vec<IndexEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Summary of one plugin as listed in the registry index.
pub struct IndexEntry {
    /// Unique plugin name.
    pub name: String,
    /// Short human-readable description.
    pub description: String,
    /// Plugin type label (`host` or `guest`).
    #[serde(rename = "type")]
    pub plugin_type: String,
    #[serde(default)]
    /// Free-form categories used for search.
    pub categories: Vec<String>,
    /// GitHub `owner/repo` hosting the plugin.
    pub repository: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Full per-plugin metadata from `plugins/<name>.json` in the registry.
pub struct PluginMetadata {
    /// Metadata format version.
    pub schema_version: u32,
    /// Unique plugin name.
    pub name: String,
    /// Short human-readable description.
    pub description: String,
    /// GitHub `owner/repo` hosting the plugin.
    pub repository: String,
    #[serde(default)]
    /// Plugin authors as free-form strings.
    pub authors: Vec<String>,
    #[serde(default)]
    /// SPDX license identifier, if published.
    pub license: Option<String>,
    /// Plugin type label (`host` or `guest`).
    #[serde(rename = "type")]
    pub plugin_type: String,
    #[serde(default)]
    /// Free-form categories used for search.
    pub categories: Vec<String>,
    #[serde(default)]
    /// Search keywords.
    pub keywords: Vec<String>,
    #[serde(default)]
    /// Project homepage URL.
    pub homepage: Option<String>,
    #[serde(default)]
    /// Other registry plugins this plugin needs installed.
    pub requires: Vec<Dependency>,
    /// Published releases with the plugin API each targets, as recorded by
    /// registry CI.
    pub releases: Vec<ReleaseInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// One published release and the plugin API it was built against.
pub struct ReleaseInfo {
    /// Release version (the tag without its `v` prefix).
    pub version: semver::Version,
    /// Plugin API the release's binary or manifest targets.
    pub api: ApiVersion,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// A registry plugin required by another plugin.
pub struct Dependency {
    /// Name of the required plugin.
    pub name: String,
    /// Version requirement the installed plugin must satisfy.
    pub version: semver::VersionReq,
}

/// Just the `schema_version` of a registry file, read before the full parse so a
/// different layout is reported as such rather than as a parse error.
#[derive(Deserialize)]
struct SchemaProbe {
    schema_version: u32,
}

/// Parse a registry JSON document after checking its schema version.
fn parse_versioned<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    what: &str,
    supported: u32,
) -> Result<T> {
    let invalid = |e: serde_json::Error| RegistryError::InvalidMetadata {
        what: what.to_string(),
        reason: e.to_string(),
    };
    let probe: SchemaProbe = serde_json::from_slice(bytes).map_err(invalid)?;
    if probe.schema_version != supported {
        return Err(RegistryError::UnsupportedSchema {
            what: what.to_string(),
            found: probe.schema_version,
            supported,
        });
    }
    serde_json::from_slice(bytes).map_err(invalid)
}

impl RegistryIndex {
    /// The only index schema version this build reads.
    pub const SCHEMA_VERSION: u32 = 1;

    /// Parse `index.json`, rejecting other schema versions.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::UnsupportedSchema`] for another schema version
    /// and [`RegistryError::InvalidMetadata`] for malformed JSON.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        parse_versioned(bytes, "registry index", Self::SCHEMA_VERSION)
    }

    /// Look up an index entry by exact plugin name.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&IndexEntry> {
        self.plugins.iter().find(|e| e.name == name)
    }

    /// Case-insensitive substring search over names, descriptions and categories.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<&IndexEntry> {
        let query_lower = query.to_lowercase();
        self.plugins
            .iter()
            .filter(|entry| {
                entry.name.to_lowercase().contains(&query_lower)
                    || entry.description.to_lowercase().contains(&query_lower)
                    || entry
                        .categories
                        .iter()
                        .any(|c| c.to_lowercase().contains(&query_lower))
            })
            .collect()
    }
}

impl PluginMetadata {
    /// The only metadata schema version this build reads.
    pub const SCHEMA_VERSION: u32 = 2;

    /// Parse `plugins/<name>.json`, rejecting other schema versions.
    /// `name` only labels errors.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::UnsupportedSchema`] for another schema version
    /// and [`RegistryError::InvalidMetadata`] for malformed JSON, including an
    /// invalid dependency version requirement or release version.
    pub fn from_json(bytes: &[u8], name: &str) -> Result<Self> {
        parse_versioned(
            bytes,
            &format!("plugin metadata for '{name}'"),
            Self::SCHEMA_VERSION,
        )
    }

    /// The release listed for `version`, if any.
    #[must_use]
    pub fn release(&self, version: &semver::Version) -> Option<&ReleaseInfo> {
        self.releases.iter().find(|r| &r.version == version)
    }

    /// Reject an explicitly requested release whose listed plugin API this
    /// host does not support. Unlisted or non-semver versions pass; they are
    /// checked once fetched.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::IncompatibleApi`] when `version` is listed with
    /// an incompatible API.
    pub fn check_release_api(&self, version: &str) -> Result<()> {
        let Ok(version) = semver::Version::parse(version) else {
            return Ok(());
        };
        let Some(listed) = self.release(&version) else {
            return Ok(());
        };
        check_compatible(listed.api).map_err(|source| RegistryError::IncompatibleApi {
            plugin: self.name.clone(),
            version: version.to_string(),
            source,
        })
    }

    /// Newest listed release on `channel` whose plugin API this host supports.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::NoReleases`] when the metadata lists no
    /// releases, and [`RegistryError::NoCompatibleRelease`] when none on
    /// `channel` is compatible.
    pub fn compatible_release(&self, channel: Channel) -> Result<&ReleaseInfo> {
        if self.releases.is_empty() {
            return Err(RegistryError::NoReleases(self.name.clone()));
        }
        let eligible = || {
            self.releases
                .iter()
                .filter(move |r| channel == Channel::Nightly || r.version.pre.is_empty())
        };
        if let Some(best) = eligible()
            .filter(|r| check_compatible(r.api).is_ok())
            .max_by(|a, b| a.version.cmp(&b.version))
        {
            return Ok(best);
        }
        Err(RegistryError::NoCompatibleRelease {
            plugin: self.name.clone(),
            supported: PLUGIN_API_MIN_SUPPORTED..=PLUGIN_API,
            newest: eligible().max_by(|a, b| a.version.cmp(&b.version)).cloned(),
        })
    }
}
