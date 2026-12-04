//! Registry error type and plugin name validation.

use crate::index::ReleaseInfo;
use malbox_plugin_manifest::api::{ApiVersion, IncompatibleApi, PLUGIN_API};
use malbox_plugin_manifest::binary::PluginApiError;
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
    Manifest(#[from] malbox_plugin_manifest::ManifestError),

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

    /// The container engine (rootless Podman) could not be used.
    #[error("container engine error: {0}")]
    Engine(String),

    /// The image must be signature-verified but cannot be.
    #[error(
        "image {image} must be signature-verified but has no verifiable signature: declare [package] signature on a registry image, or unset [plugins.containers] require_signatures"
    )]
    SignatureRequired {
        /// Image reference from `[package] image`.
        image: String,
    },

    /// cosign rejected the image signature.
    #[error("signature verification failed for image {image}: {stderr}")]
    SignatureInvalid {
        /// Image reference from `[package] image`.
        image: String,
        /// cosign's error output.
        stderr: String,
    },

    /// A container-side install step failed.
    #[error("{0}")]
    StepFailed(String),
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
        None => "; only pre-releases are published: pass --pre to consider them".to_string(),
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
