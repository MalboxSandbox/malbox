use crate::error::{RegistryError, Result};
use crate::target::Target;
use malbox_plugin_manifest::api::ApiVersion;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// Contents of `plugins.lock`: every plugin installed through the registry tooling.
///
/// The on-disk `schema_version` is checked by [`Lockfile::load`] and always
/// written as [`Lockfile::SCHEMA_VERSION`] by [`Lockfile::write`].
#[derive(Debug, Clone, Default)]
pub struct Lockfile {
    /// Installed plugins keyed by plugin name.
    pub plugins: HashMap<String, LockedPlugin>,
}

/// The lockfile's `schema_version` alone, read before the full parse so a
/// lockfile with another layout is reported as such rather than as a parse error.
#[derive(Deserialize)]
struct SchemaProbe {
    schema_version: u32,
}

/// On-disk lockfile layout, as read once the schema version matches.
#[derive(Deserialize)]
struct StoredLockfile {
    plugins: HashMap<String, LockedPlugin>,
}

/// On-disk lockfile layout, as written.
#[derive(Serialize)]
struct StoredLockfileRef<'a> {
    schema_version: u32,
    plugins: &'a HashMap<String, LockedPlugin>,
}

/// Lockfile record describing how and from where one plugin was installed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedPlugin {
    /// Installed version, branch name or commit, depending on `pin`.
    pub version: String,
    /// GitHub `owner/repo`; empty for local installs.
    pub repository: String,
    /// How the plugin was located.
    pub source: InstallSource,
    /// Whether a prebuilt asset or a source build was installed.
    pub install_method: InstallMethod,
    /// Registry the plugin was installed from; updates stay on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<LockedRegistry>,
    /// Subdirectory of the repository holding the plugin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdir: Option<String>,
    /// The downloaded archives of a prebuilt install. Empty for source and
    /// local installs, which `commit` and `path` identify instead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<LockedAsset>,
    /// RFC 3339 timestamp of the installation.
    pub installed_at: String,
    /// Ref the install tracks; drives update behaviour.
    pub pin: PinKind,
    /// Commit SHA that was built for source installs, or that a registry
    /// release was built from.
    pub commit: Option<String>,
    /// Source directory for local installs.
    pub path: Option<String>,
    /// Plugin API the installed plugin targets; `None` only when it was
    /// installed with `--ignore-api` and its API could not be read.
    pub api: Option<ApiVersion>,
    /// SHA-256 of each installed dataset, keyed by dataset name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub datasets: BTreeMap<String, String>,
}

/// The registry a plugin was installed from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedRegistry {
    /// Configured registry name.
    pub name: String,
    /// Registry revision the release was read from; `None` for registries
    /// that are local directories.
    pub rev: Option<String>,
}

/// One downloaded archive of a prebuilt install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedAsset {
    /// What the archive runs on.
    pub target: Target,
    /// SHA-256 of the archive as lowercase hex.
    pub sha256: String,
}

/// Where an installed plugin came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by malbox CLI plugin list/info output"
)]
pub enum InstallSource {
    /// Looked up by name in the plugin registry.
    Registry,
    /// Installed directly from a GitHub `owner/repo`.
    Direct,
    /// Installed from a local directory.
    Local,
}

/// Whether the plugin was installed from a prebuilt asset or built from source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum InstallMethod {
    /// Downloaded a prebuilt release asset.
    Prebuilt,
    /// Built from a source checkout or local directory.
    Source,
}

/// What the install tracks. Orthogonal to `InstallMethod` (prebuilt vs
/// source): a `Release` pin can be either, a `Branch` or `Commit` pin is
/// always source. Drives update behaviour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
#[non_exhaustive]
pub enum PinKind {
    /// Tracks the latest release.
    Release,
    /// Tracks the head of a branch.
    Branch {
        /// Tracked branch name.
        name: String,
    },
    /// Pinned to an exact commit.
    Commit,
    /// Installed from a local directory; never updated.
    Local,
}

impl PinKind {
    /// Human label for a tracked ref given the recorded version string:
    /// Release -> "v1.2.3", Branch -> "branch main", Commit -> "commit 1a2b3c4d5e6f".
    #[must_use]
    pub fn label(&self, version: &str) -> String {
        match self {
            PinKind::Release => format!("v{version}"),
            PinKind::Branch { name } => format!("branch {name}"),
            PinKind::Commit => format!("commit {}", short_commit(version)),
            PinKind::Local => "local".to_string(),
        }
    }
}

/// Display-friendly short commit: first 12 chars of a SHA, or the value as-is
/// if shorter / not a full SHA.
fn short_commit(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

impl Lockfile {
    /// The only lockfile schema version this build reads and writes.
    pub const SCHEMA_VERSION: u32 = 4;

    /// Lockfile with no plugins.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Load the lockfile at `path`, or an empty one if the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Io`] if the file cannot be read,
    /// [`RegistryError::UnsupportedSchema`] if it has another schema version, or
    /// [`RegistryError::Lockfile`] if it is not valid lockfile JSON.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::empty());
        }
        let contents = std::fs::read_to_string(path)?;
        let parse_error = |e: serde_json::Error| {
            RegistryError::Lockfile(format!("failed to parse {}: {e}", path.display()))
        };

        let probe: SchemaProbe = serde_json::from_str(&contents).map_err(parse_error)?;
        if probe.schema_version != Self::SCHEMA_VERSION {
            return Err(RegistryError::UnsupportedSchema {
                what: path.display().to_string(),
                found: probe.schema_version,
                supported: Self::SCHEMA_VERSION,
            });
        }

        let stored: StoredLockfile = serde_json::from_str(&contents).map_err(parse_error)?;
        Ok(Self {
            plugins: stored.plugins,
        })
    }

    /// Atomically write the lockfile to `path` via a temporary file.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Json`] if serialization fails, [`RegistryError::Io`]
    /// if the directory or temp file cannot be written, or [`RegistryError::Lockfile`]
    /// if the temp file cannot be persisted over `path`.
    pub fn write(&self, path: &Path) -> Result<()> {
        let contents = serde_json::to_string_pretty(&StoredLockfileRef {
            schema_version: Self::SCHEMA_VERSION,
            plugins: &self.plugins,
        })?;

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
        std::io::Write::write_all(&mut tmp, contents.as_bytes())?;
        tmp.persist(path)
            .map_err(|e| RegistryError::Lockfile(format!("failed to persist lockfile: {e}")))?;

        Ok(())
    }

    /// Lockfile location for a plugins directory: `plugins.lock` in its parent.
    #[must_use]
    pub fn lockfile_path(plugins_dir: &Path) -> std::path::PathBuf {
        plugins_dir
            .parent()
            .unwrap_or(plugins_dir)
            .join("plugins.lock")
    }

    /// Sorted names of subdirectories of `plugins_dir` with no lockfile entry.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Io`] if the directory cannot be listed.
    pub fn untracked_plugins(&self, plugins_dir: &Path) -> Result<Vec<String>> {
        let mut untracked = Vec::new();

        if !plugins_dir.exists() {
            return Ok(untracked);
        }

        for entry in std::fs::read_dir(plugins_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !self.plugins.contains_key(&name) {
                    untracked.push(name);
                }
            }
        }

        untracked.sort();
        Ok(untracked)
    }
}
