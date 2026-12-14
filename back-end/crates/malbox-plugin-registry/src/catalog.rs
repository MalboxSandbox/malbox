//! The on-disk layout of a plugin registry and the catalog loaded from it.
//!
//! ```text
//! registry.json
//! plugins/<name>/plugin.json
//! plugins/<name>/releases/<version>.json
//! ```

use crate::error::{RegistryError, Result, validate_plugin_name};
use crate::target::Target;
use malbox_installer::Channel;
use malbox_plugin_manifest::api::{
    ApiVersion, PLUGIN_API, PLUGIN_API_MIN_SUPPORTED, check_compatible,
};
use malbox_plugin_manifest::{Capabilities, PluginTypeConfig};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// `registry.json`: what a registry is and who runs it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryInfo {
    /// File format version.
    pub schema_version: u32,
    /// The registry's own name.
    pub name: String,
    /// What the registry holds.
    #[serde(default)]
    pub description: Option<String>,
    /// Who runs the registry.
    pub owner: Owner,
}

/// Who runs a registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Owner {
    /// Person or organisation.
    pub name: String,
    /// Where to reach them.
    #[serde(default)]
    pub url: Option<String>,
}

/// `plugins/<name>/plugin.json`: one plugin of a registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRecord {
    /// File format version.
    pub schema_version: u32,
    /// Unique plugin name; equals the directory name.
    pub name: String,
    /// Short human-readable description.
    pub description: String,
    /// GitHub `owner/repo` holding the plugin's sources.
    pub repository: String,
    /// Subdirectory of the repository holding `plugin.toml`; the root when
    /// `None`.
    #[serde(default)]
    pub path: Option<String>,
    /// Whether the plugin runs on the host or in a guest.
    #[serde(rename = "type")]
    pub plugin_type: PluginTypeConfig,
    /// Whether the registry's owner maintains the plugin.
    #[serde(default)]
    pub official: bool,
    /// Plugin authors as free-form strings.
    #[serde(default)]
    pub authors: Vec<String>,
    /// SPDX license identifier, if published.
    #[serde(default)]
    pub license: Option<String>,
    /// Free-form categories used for search.
    #[serde(default)]
    pub categories: Vec<String>,
    /// Search keywords.
    #[serde(default)]
    pub keywords: Vec<String>,
    /// Project homepage URL.
    #[serde(default)]
    pub homepage: Option<String>,
    /// Other plugins of the registry this plugin needs installed.
    #[serde(default)]
    pub requires: Vec<Dependency>,
    /// Published releases, read from `releases/*.json`, newest first.
    #[serde(skip)]
    pub releases: Vec<ReleaseRecord>,
}

/// A registry plugin required by another plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dependency {
    /// Name of the required plugin.
    pub name: String,
    /// Version requirement the installed plugin must satisfy.
    pub version: semver::VersionReq,
}

/// A release's version and the plugin API it was built against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    /// Release version.
    pub version: semver::Version,
    /// Plugin API the release's binary or manifest targets.
    pub api: ApiVersion,
}

/// What executes a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Runtime {
    /// A native executable.
    Native,
    /// A Python entry point in a provisioned environment.
    Python,
    /// A WebAssembly component.
    Wasm,
}

/// How the registry knows where a release's archives were built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Provenance {
    /// Built by the shared malbox release workflow; the registry verified
    /// the build attestation.
    #[serde(rename = "malbox-release-workflow")]
    ReleaseWorkflow,
    /// Nothing ties the archives to a build.
    #[serde(rename = "none")]
    None,
}

/// The `[capabilities]` a WASM release is granted on install.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseCapabilities {
    /// Whether the plugin may read the sample bytes.
    #[serde(default)]
    pub sample: bool,
    /// `host:port` destinations the plugin may reach.
    #[serde(default)]
    pub egress: Vec<String>,
    /// Names of the secrets the plugin may use.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Request rate limits as `N/unit`.
    #[serde(default)]
    pub rate: Vec<String>,
    /// Linear-memory request in MiB.
    #[serde(default)]
    pub memory_mb: Option<u32>,
}

impl From<&Capabilities> for ReleaseCapabilities {
    fn from(caps: &Capabilities) -> Self {
        Self {
            sample: caps.sample,
            egress: caps.egress.clone(),
            secrets: caps.secrets.clone(),
            rate: caps.rate.clone(),
            memory_mb: caps.memory_mb,
        }
    }
}

/// One archive of a release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRecord {
    /// What the archive runs on.
    pub target: Target,
    /// Where the archive is downloaded from.
    pub url: String,
    /// SHA-256 of the archive, 64 lowercase hex digits.
    pub sha256: String,
    /// Archive size in bytes.
    pub size: u64,
}

/// `plugins/<name>/releases/<version>.json`: one immutable release.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseRecord {
    /// File format version.
    pub schema_version: u32,
    /// Release version; equals the file stem.
    pub version: semver::Version,
    /// Plugin API the release targets.
    pub api: ApiVersion,
    /// Source commit the archives were built from, 40 lowercase hex digits.
    pub commit: String,
    /// What executes the release.
    pub runtime: Runtime,
    /// How the registry knows where the archives were built.
    pub provenance: Provenance,
    /// Why the release was withdrawn; a yanked release is never picked.
    #[serde(default)]
    pub yanked: Option<String>,
    /// Capabilities a WASM release is granted.
    #[serde(default)]
    pub capabilities: Option<ReleaseCapabilities>,
    /// The release's archives, one per target.
    pub assets: Vec<AssetRecord>,
}

/// A registry file that was skipped while loading a [`Catalog`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogProblem {
    /// The file or directory, relative to the registry root.
    pub path: PathBuf,
    /// Why it was skipped.
    pub reason: String,
}

/// Everything a registry directory holds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    /// The registry's `registry.json`.
    pub info: RegistryInfo,
    /// Plugins by name.
    pub plugins: BTreeMap<String, PluginRecord>,
    /// Files that were skipped.
    pub problems: Vec<CatalogProblem>,
}

/// Which releases may be picked besides the channel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReleasePolicy {
    /// Only releases built by the shared release workflow.
    pub require_verified: bool,
}

/// Just the `schema_version` of a registry file, read before the full parse so a
/// different layout is reported as such rather than as a parse error.
#[derive(Deserialize)]
struct SchemaProbe {
    schema_version: u32,
}

/// Parse a registry JSON document after checking its schema version.
pub(crate) fn parse_versioned<T: serde::de::DeserializeOwned>(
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

/// Read and parse the registry file `path`, labelled `what` in errors.
fn read_versioned<T: serde::de::DeserializeOwned>(
    path: &Path,
    what: &str,
    supported: u32,
) -> Result<T> {
    let bytes = std::fs::read(path).map_err(|e| RegistryError::InvalidMetadata {
        what: what.to_string(),
        reason: format!("cannot read {}: {e}", path.display()),
    })?;
    parse_versioned(&bytes, what, supported)
}

/// Whether `s` is exactly `len` lowercase hex digits.
pub(crate) fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `path` names a subdirectory: relative, non-empty and made of plain
/// components only.
pub(crate) fn is_plain_subdir(path: &str) -> bool {
    let mut components = Path::new(path).components().peekable();
    components.peek().is_some() && components.all(|c| matches!(c, Component::Normal(_)))
}

/// Whether `repository` is a GitHub `owner/repo`.
pub(crate) fn is_owner_repo(repository: &str) -> bool {
    let part = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    repository
        .split_once('/')
        .is_some_and(|(owner, repo)| part(owner) && part(repo))
}

/// Subdirectories of `dir` (or, with `extension`, its files of that
/// extension), sorted by name. A missing `dir` has none.
fn sorted_entries(dir: &Path, extension: Option<&str>) -> std::io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let wanted = match extension {
            None => entry.file_type()?.is_dir(),
            Some(ext) => path.extension().is_some_and(|e| e == ext),
        };
        if wanted {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

impl RegistryInfo {
    /// The only `registry.json` schema version this build reads.
    pub const SCHEMA_VERSION: u32 = 1;
}

impl ReleaseRecord {
    /// The only release file schema version this build reads.
    pub const SCHEMA_VERSION: u32 = 1;

    /// The release's version and plugin API.
    #[must_use]
    pub fn info(&self) -> ReleaseInfo {
        ReleaseInfo {
            version: self.version.clone(),
            api: self.api,
        }
    }

    /// The asset built for `target`, if any.
    #[must_use]
    pub fn asset(&self, target: Target) -> Option<&AssetRecord> {
        self.assets.iter().find(|a| a.target == target)
    }

    /// The archives a prebuilt install of this release downloads: for a host
    /// plugin the platform-independent one, else the one for `host`; for a
    /// guest plugin one per guest platform. Empty when the release has no
    /// prebuilt archive that fits.
    #[must_use]
    pub fn prebuilt_assets(
        &self,
        plugin_type: PluginTypeConfig,
        host: Option<Target>,
    ) -> Vec<&AssetRecord> {
        match plugin_type {
            PluginTypeConfig::Host => self
                .asset(Target::Any)
                .or_else(|| host.and_then(|host| self.asset(host)))
                .into_iter()
                .collect(),
            PluginTypeConfig::Guest => self
                .assets
                .iter()
                .filter(|a| matches!(a.target, Target::LinuxX64 | Target::WindowsX64))
                .collect(),
        }
    }

    /// Read `path` and check the rules a release file must follow.
    fn load(path: &Path, what: &str) -> std::result::Result<Self, String> {
        let release: Self =
            read_versioned(path, what, Self::SCHEMA_VERSION).map_err(|e| e.to_string())?;
        let stem = path.file_stem().map(|s| s.to_string_lossy());
        if stem.as_deref() != Some(release.version.to_string().as_str()) {
            return Err(format!(
                "file name does not match its version {}",
                release.version
            ));
        }
        if !is_lower_hex(&release.commit, 40) {
            return Err("commit must be 40 lowercase hex digits".to_string());
        }
        if release.assets.is_empty() {
            return Err("a release needs at least one asset".to_string());
        }
        let mut targets = BTreeSet::new();
        for asset in &release.assets {
            if !is_lower_hex(&asset.sha256, 64) {
                return Err(format!(
                    "sha256 of the {} asset must be 64 lowercase hex digits",
                    asset.target
                ));
            }
            if !targets.insert(asset.target) {
                return Err(format!("more than one {} asset", asset.target));
            }
        }
        Ok(release)
    }
}

impl PluginRecord {
    /// The only `plugin.json` schema version this build reads.
    pub const SCHEMA_VERSION: u32 = 3;

    /// Read `dir/plugin.json` and check the rules a plugin record must follow.
    fn load(dir: &Path, dir_name: &str) -> std::result::Result<Self, String> {
        let record: Self = read_versioned(
            &dir.join("plugin.json"),
            &format!("plugin record of '{dir_name}'"),
            Self::SCHEMA_VERSION,
        )
        .map_err(|e| e.to_string())?;
        if record.name != dir_name {
            return Err(format!(
                "name '{}' does not match its directory",
                record.name
            ));
        }
        validate_plugin_name(&record.name).map_err(|e| e.to_string())?;
        if !is_owner_repo(&record.repository) {
            return Err(format!(
                "repository '{}' is not a GitHub owner/repo",
                record.repository
            ));
        }
        if let Some(path) = &record.path
            && !is_plain_subdir(path)
        {
            return Err(format!(
                "path '{path}' must be a relative path inside the repository"
            ));
        }
        Ok(record)
    }

    /// The release of exactly `version`, if any.
    #[must_use]
    pub fn release(&self, version: &semver::Version) -> Option<&ReleaseRecord> {
        self.releases.iter().find(|r| &r.version == version)
    }

    /// Releases that may be picked on `channel` under `policy`, newest first:
    /// not yanked, stable unless the channel allows pre-releases, and built
    /// by the release workflow when the policy requires it.
    fn eligible(
        &self,
        channel: Channel,
        policy: ReleasePolicy,
    ) -> impl Iterator<Item = &ReleaseRecord> {
        self.releases.iter().filter(move |r| {
            r.yanked.is_none()
                && (channel == Channel::Nightly || r.version.pre.is_empty())
                && (!policy.require_verified || r.provenance == Provenance::ReleaseWorkflow)
        })
    }

    /// Newest eligible release whose plugin API this host supports.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::NoReleases`] when the plugin has no releases,
    /// and [`RegistryError::NoCompatibleRelease`] when no eligible one is
    /// compatible.
    pub fn compatible_release(
        &self,
        channel: Channel,
        policy: ReleasePolicy,
    ) -> Result<&ReleaseRecord> {
        if self.releases.is_empty() {
            return Err(RegistryError::NoReleases(self.name.clone()));
        }
        self.eligible(channel, policy)
            .find(|r| check_compatible(r.api).is_ok())
            .ok_or_else(|| RegistryError::NoCompatibleRelease {
                plugin: self.name.clone(),
                supported: PLUGIN_API_MIN_SUPPORTED..=PLUGIN_API,
                newest: self
                    .eligible(channel, policy)
                    .next()
                    .map(ReleaseRecord::info),
            })
    }

    /// Newest eligible release, whatever plugin API it targets.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::NoReleases`] when no release is eligible.
    pub fn newest_release(
        &self,
        channel: Channel,
        policy: ReleasePolicy,
    ) -> Result<&ReleaseRecord> {
        self.eligible(channel, policy)
            .next()
            .ok_or_else(|| RegistryError::NoReleases(self.name.clone()))
    }
}

impl Catalog {
    /// Load the registry in `dir`.
    ///
    /// A plugin or release file that cannot be used is skipped and listed in
    /// [`Catalog::problems`]; only `registry.json` fails the load.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidMetadata`] when `registry.json` is
    /// missing or malformed, [`RegistryError::UnsupportedSchema`] when it has
    /// another schema version, and [`RegistryError::Io`] when a directory
    /// cannot be listed.
    pub fn load(dir: &Path) -> Result<Self> {
        let info: RegistryInfo = read_versioned(
            &dir.join("registry.json"),
            "registry.json",
            RegistryInfo::SCHEMA_VERSION,
        )?;
        let mut catalog = Self {
            info,
            plugins: BTreeMap::new(),
            problems: Vec::new(),
        };
        for plugin_dir in sorted_entries(&dir.join("plugins"), None)? {
            let dir_name = plugin_dir
                .file_name()
                .map_or_default(|n| n.to_string_lossy().into_owned());
            let relative = Path::new("plugins").join(&dir_name);
            let mut record = match PluginRecord::load(&plugin_dir, &dir_name) {
                Ok(record) => record,
                Err(reason) => {
                    catalog.problems.push(CatalogProblem {
                        path: relative.join("plugin.json"),
                        reason,
                    });
                    continue;
                }
            };
            let files = match sorted_entries(&plugin_dir.join("releases"), Some("json")) {
                Ok(files) => files,
                Err(e) => {
                    catalog.problems.push(CatalogProblem {
                        path: relative.join("releases"),
                        reason: format!("cannot list release files: {e}"),
                    });
                    continue;
                }
            };
            for file in files {
                let relative = relative
                    .join("releases")
                    .join(file.file_name().unwrap_or_default());
                let what = format!("release file {}", relative.display());
                match ReleaseRecord::load(&file, &what) {
                    Ok(release) => record.releases.push(release),
                    Err(reason) => catalog.problems.push(CatalogProblem {
                        path: relative,
                        reason,
                    }),
                }
            }
            record.releases.sort_by(|a, b| b.version.cmp(&a.version));
            catalog.plugins.insert(dir_name, record);
        }
        Ok(catalog)
    }

    /// Case-insensitive substring search over names, descriptions, categories
    /// and keywords, in name order.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<&PluginRecord> {
        let query = query.to_lowercase();
        let hit = |text: &str| text.to_lowercase().contains(&query);
        self.plugins
            .values()
            .filter(|p| {
                hit(&p.name)
                    || hit(&p.description)
                    || p.categories.iter().any(|c| hit(c))
                    || p.keywords.iter().any(|k| hit(k))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdirs_and_repositories_are_checked() {
        assert!(is_plain_subdir("plugins/x"));
        assert!(!is_plain_subdir("../x"));
        assert!(!is_plain_subdir("/x"));
        assert!(!is_plain_subdir("a/../b"));
        assert!(!is_plain_subdir(""));
        assert!(is_owner_repo("MalboxSandbox/malbox-official-plugins"));
        assert!(!is_owner_repo("owner"));
        assert!(!is_owner_repo("owner/repo/extra"));
        assert!(!is_owner_repo("/repo"));
        assert!(!is_owner_repo("../repo"));
    }
}
