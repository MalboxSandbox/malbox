//! Registry error type and plugin name validation.

use crate::catalog::ReleaseInfo;
use malbox_plugin_core::api::{ApiVersion, IncompatibleApi, PLUGIN_API};
use malbox_plugin_core::manifest::binary::PluginApiError;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use thiserror::Error;

/// Failure while resolving, fetching, installing or managing a plugin.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum RegistryError {
    /// No registry entry exists with the given plugin name.
    #[error("plugin '{0}' not found in registry")]
    PluginNotFound(String),

    /// The release has no prebuilt asset for the current platform.
    #[error("no matching asset for plugin '{plugin}' on platform {platform}")]
    NoPlatformAsset {
        /// Plugin whose release was searched.
        plugin: String,
        /// Platform triple that had no asset.
        platform: String,
    },

    /// The plugin directory already exists and `--force` was not given.
    #[error("plugin '{0}' is already installed (use --force to overwrite)")]
    AlreadyInstalled(String),

    /// The named plugin is not present in the lockfile or plugins directory.
    #[error("plugin '{0}' is not installed")]
    NotInstalled(String),

    /// A fetched or local plugin directory is malformed.
    #[error("invalid plugin at {path}: {reason}")]
    InvalidPlugin {
        /// Directory that failed validation.
        path: PathBuf,
        /// Human-readable cause.
        reason: String,
    },

    /// Moving a new install into place failed, and so did restoring the
    /// previous install.
    #[error(
        "could not install to {dest}: {install}; restoring the previous install also failed: {restore}; the previous install was {kept}"
    )]
    ReplaceFailed {
        /// Plugin directory being replaced.
        dest: PathBuf,
        /// Why the new install could not be moved into place.
        install: std::io::Error,
        /// Why the previous install could not be moved back.
        restore: std::io::Error,
        /// Where the previous install was left.
        kept: String,
    },

    /// The install specifier or plugin name could not be parsed.
    #[error(
        "invalid specifier '{0}' — expected 'name', 'name@version', 'owner/repo', or 'owner/repo@version'"
    )]
    InvalidSpecifier(String),

    /// Mutually exclusive version/branch/commit selectors were combined.
    #[error("conflicting version selectors: {0}")]
    ConflictingSelectors(String),

    /// The lockfile could not be parsed or serialized.
    #[error("lockfile error: {0}")]
    Lockfile(String),

    /// GitHub or the registry returned an error or unexpected data.
    #[error("github error: {0}")]
    GitHub(String),

    /// A release asset's URL answered 404.
    #[error("release asset {0} not found")]
    AssetNotFound(String),

    /// A downloaded asset did not match its published checksum.
    #[error("checksum mismatch for asset '{0}'")]
    ChecksumMismatch(String),

    /// Building the plugin from source failed.
    #[error("build failed for plugin '{plugin}': {reason}")]
    BuildFailed {
        /// Plugin being built.
        plugin: String,
        /// Build tool output or failure description.
        reason: String,
    },

    /// An external tool required for the operation is not on `PATH`.
    #[error("required tool '{0}' not found in PATH")]
    ToolNotFound(String),

    /// HTTP request failed.
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),

    /// Filesystem operation failed.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON (de)serialization failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// The plugin's `plugin.toml` failed to load or validate.
    #[error("manifest error: {0}")]
    Manifest(#[from] malbox_plugin_core::manifest::ManifestError),

    /// Shared installer helpers (download, extract, checksum) failed.
    #[error("installer error: {0}")]
    Installer(#[from] malbox_installer::InstallError),

    /// A registry file or lockfile uses a schema version this build does not read.
    #[error("{what} has schema version {found}, but this malbox reads only version {supported}")]
    UnsupportedSchema {
        /// File that was rejected, e.g. `registry index`.
        what: String,
        /// Schema version found in the file.
        found: u32,
        /// The schema version this build reads.
        supported: u32,
    },

    /// The registry metadata lists no releases for the plugin.
    #[error("the registry lists no releases for plugin '{0}'")]
    NoReleases(String),

    /// A registry index or plugin metadata file is malformed.
    #[error("invalid {what}: {reason}")]
    InvalidMetadata {
        /// File that failed to parse, e.g. `plugin metadata for 'foo'`.
        what: String,
        /// Parser error or violated rule.
        reason: String,
    },

    /// The registry lists releases of the plugin, but none of the eligible
    /// ones targets a plugin API this host supports.
    #[error(
        "no release of plugin '{plugin}' supports this malbox's plugin API {}..={}{}",
        .supported.start(),
        .supported.end(),
        no_compatible_hint(.newest.as_ref())
    )]
    NoCompatibleRelease {
        /// Plugin whose releases were searched.
        plugin: String,
        /// Plugin API range this host accepts.
        supported: RangeInclusive<ApiVersion>,
        /// Newest release eligible on the requested channel, if any.
        newest: Option<ReleaseInfo>,
    },

    /// The plugin (as listed by the registry or as fetched) targets a plugin
    /// API this host does not support.
    #[error(
        "plugin '{plugin}' {version} cannot run on this malbox: {source}; pass --ignore-api to install it anyway"
    )]
    IncompatibleApi {
        /// Incompatible plugin.
        plugin: String,
        /// Plugin version.
        version: String,
        /// The API mismatch.
        #[source]
        source: IncompatibleApi,
    },

    /// The plugin API of a fetched plugin could not be determined.
    #[error("cannot determine the plugin API of '{plugin}': {source}")]
    PluginApi {
        /// Plugin being checked.
        plugin: String,
        /// Why the API could not be read.
        #[source]
        source: PluginApiError,
    },

    /// A release's tag and the version in its `plugin.toml` disagree.
    #[error(
        "release {tag_version} of plugin '{plugin}' contains plugin.toml version {manifest_version}; the release tag and the manifest version must match"
    )]
    VersionMismatch {
        /// Plugin being installed.
        plugin: String,
        /// Version derived from the release tag.
        tag_version: String,
        /// `[plugin] version` from the fetched manifest.
        manifest_version: String,
    },

    /// A downloaded dataset did not match the hash its manifest declares.
    #[error("dataset '{name}' checksum mismatch: expected sha256 {expected}, got {actual}")]
    DatasetChecksum {
        /// Dataset name from `[data.<name>]`.
        name: String,
        /// SHA-256 declared in the manifest.
        expected: String,
        /// SHA-256 of the download.
        actual: String,
    },

    /// An install step failed.
    #[error("{0}")]
    StepFailed(String),

    /// A build preset, hook or the variant store failed.
    #[error(transparent)]
    BuildPreset(#[from] malbox_guest::build::PresetError),

    /// A `git` command on a registry's local copy failed or timed out.
    #[error("{context}: {stderr}")]
    Git {
        /// What was being done.
        context: String,
        /// What git reported.
        stderr: String,
    },

    /// A registry's branch no longer contains the revision fetched before.
    #[error(
        "registry '{registry}' was rolled back: {to} does not contain the previously fetched {from}; run malbox daemon plugin registry update --reset to accept it"
    )]
    RegistryRollback {
        /// Registry that moved backwards.
        registry: String,
        /// Revision fetched before.
        from: String,
        /// Revision the branch points at now.
        to: String,
    },

    /// The named registry is not configured, or it could not be loaded.
    #[error("registry '{0}' is not configured or could not be loaded")]
    UnknownRegistry(String),

    /// Several registries list the plugin and none was named.
    #[error(
        "plugin '{plugin}' exists in several registries ({}); pass --registry <name>",
        .registries.join(", ")
    )]
    AmbiguousPlugin {
        /// Plugin that was looked up.
        plugin: String,
        /// Registries listing it.
        registries: Vec<String>,
    },

    /// The registry lists no such release of the plugin.
    #[error("the registry lists no release {version} of plugin '{plugin}'")]
    ReleaseNotFound {
        /// Plugin whose releases were searched.
        plugin: String,
        /// Version that was asked for.
        version: String,
    },

    /// The requested release was withdrawn.
    #[error("release {version} of plugin '{plugin}' was yanked: {reason}")]
    Yanked {
        /// Plugin the release belongs to.
        plugin: String,
        /// Yanked version.
        version: String,
        /// Why it was withdrawn.
        reason: String,
    },

    /// The requested release was not built by the shared release workflow,
    /// and the configuration only allows such builds.
    #[error(
        "release {version} of plugin '{plugin}' has no verified build, and [plugins] require_verified_build is set"
    )]
    UnverifiedBuild {
        /// Plugin the release belongs to.
        plugin: String,
        /// Unverified version.
        version: String,
    },

    /// Installing straight from a repository is switched off.
    #[error("installing from owner/repo is disabled by [plugins] allow_direct")]
    DirectDisabled,
}

/// Result alias using [`RegistryError`].
pub type Result<T> = std::result::Result<T, RegistryError>;

/// Actionable tail of the [`RegistryError::NoCompatibleRelease`] message.
fn no_compatible_hint(newest: Option<&ReleaseInfo>) -> String {
    match newest {
        Some(release) if release.api > PLUGIN_API => format!(
            "; the newest release, {} (plugin API {}), needs a newer malbox: upgrade malbox, or pass --ignore-api to install it anyway",
            release.version, release.api
        ),
        Some(release) => format!(
            "; the newest release, {} (plugin API {}), was built against an older SDK: ask the plugin maintainer for a rebuild, or pass --ignore-api to install it anyway",
            release.version, release.api
        ),
        None => "; no stable release is eligible: pass --pre to consider pre-releases (yanked releases, and unverified ones under require_verified_build, are never picked)".to_string(),
    }
}

/// Reject plugin names that are empty, contain path components, or use characters
/// outside alphanumerics, `-` and `_`.
///
/// # Errors
///
/// Returns [`RegistryError::InvalidSpecifier`] if `name` is not a safe plugin name.
pub fn validate_plugin_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.starts_with('.')
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    {
        return Err(RegistryError::InvalidSpecifier(format!(
            "invalid plugin name '{name}': must be alphanumeric with '-' or '_'"
        )));
    }
    Ok(())
}
