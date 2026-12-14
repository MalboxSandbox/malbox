use crate::catalog::{PluginRecord, ReleaseRecord};
use crate::download::PinnedAsset;
use crate::error::{RegistryError, Result, validate_plugin_name};
use crate::lockfile::{InstallSource, LockedRegistry};
use crate::registries::RegistrySet;
use crate::target::Target;
use malbox_installer::Channel;
use malbox_installer::github::{Release, ReleaseAsset};
use std::path::{Path, PathBuf};

/// Which ref of a plugin repository the user asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefSelector {
    /// The newest published release.
    #[default]
    LatestRelease,
    /// A specific release version.
    Release(String),
    /// The head of a branch, built from source.
    Branch(String),
    /// An exact commit, built from source.
    Commit(String),
}

/// How the source build checks out the tree. Mechanism, not intent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceRef {
    /// Branch or tag: `git clone --depth 1 --branch <ref>`.
    Named(String),
    /// Commit SHA: shallow fetch-by-sha then checkout `FETCH_HEAD`.
    Commit(String),
}

/// Parsed install request: which plugin, from where, at which ref.
#[derive(Debug, Clone)]
pub struct PluginSpecifier {
    /// Plugin name; for local paths a placeholder until the manifest is read.
    pub name: String,
    /// Requested ref.
    pub selector: RefSelector,
    /// Where to look the plugin up.
    pub source: SpecifierSource,
    /// Registry to look the name up in (`--registry`); every registry when
    /// `None`. Only read for [`SpecifierSource::Registry`].
    pub registry: Option<String>,
}

impl PluginSpecifier {
    /// Name the plugin is installed under. For `owner/repo` with a
    /// subdirectory (a monorepo holds several plugins) it is the
    /// subdirectory's last component, else [`Self::name`].
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidSpecifier`] when that component is not
    /// a valid plugin name.
    pub fn install_name(&self) -> Result<String> {
        let SpecifierSource::Direct {
            subdir: Some(subdir),
            ..
        } = &self.source
        else {
            return Ok(self.name.clone());
        };
        let Some(last) = Path::new(subdir).file_name() else {
            return Ok(self.name.clone());
        };
        let name = last.to_string_lossy().into_owned();
        validate_plugin_name(&name)?;
        Ok(name)
    }
}

/// Where a specifier points.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SpecifierSource {
    /// Look up the name in the configured plugin registries.
    Registry,
    /// A GitHub repository given directly as `owner/repo`.
    Direct {
        /// GitHub repository owner.
        owner: String,
        /// GitHub repository name.
        repo: String,
        /// Subdirectory of the repository holding the plugin (`--path`);
        /// applies to source builds.
        subdir: Option<String>,
    },
    /// A plugin directory on the local filesystem.
    Local {
        /// Path to the plugin directory, with `~` expanded.
        path: PathBuf,
    },
}

/// What a registry lookup is resolved against.
#[derive(Debug, Clone, Copy)]
pub struct ResolveContext<'a> {
    /// The loaded registries.
    pub registries: &'a RegistrySet,
    /// Target host plugins run on; `None` on an unsupported host, which
    /// installs only platform-independent and source builds.
    pub host: Option<Target>,
    /// Whether `owner/repo` specifiers are accepted.
    pub allow_direct: bool,
    /// Only pick registry releases built by the shared release workflow.
    pub require_verified: bool,
}

/// Where a resolved plugin is installed and what its archives are fetched
/// through.
#[derive(Debug, Clone, Copy)]
pub struct InstallContext<'a> {
    /// Directory plugins are installed into.
    pub plugins_dir: &'a Path,
    /// Mirror tried before a registry archive's own URL: a directory or an
    /// `http(s)` base URL holding archives named by their SHA-256.
    pub asset_mirror: Option<&'a str>,
}

/// A specifier resolved to a concrete version, source and install strategy.
#[derive(Debug)]
pub struct ResolvedPlugin {
    /// Canonical plugin name.
    pub name: String,
    /// Version, branch name or commit that will be installed.
    pub version: String,
    /// GitHub `owner/repo`; empty for local installs.
    pub repository: String,
    /// Subdirectory of the repository holding the plugin.
    pub subdir: Option<String>,
    /// How the plugin was located.
    pub source: InstallSource,
    /// Registry the plugin was found in and its revision; registry installs only.
    pub registry: Option<LockedRegistry>,
    /// The plugin's registry record; registry installs only.
    pub record: Option<PluginRecord>,
    /// The registry release that was picked; registry release pins only.
    pub release: Option<ReleaseRecord>,
    /// How the plugin will be installed.
    pub strategy: InstallStrategy,
    /// Ref the installation will track.
    pub pin: crate::lockfile::PinKind,
}

/// Concrete installation mechanism chosen during resolution.
#[derive(Debug)]
#[non_exhaustive]
pub enum InstallStrategy {
    /// Download the checksum-pinned archives of a registry release.
    Pinned {
        /// One archive for a host plugin, one per guest platform for a
        /// guest plugin.
        assets: Vec<PinnedAsset>,
        /// Whether `file://` archive URLs are accepted (registries that are
        /// local directories).
        allow_file_urls: bool,
    },
    /// Download release assets of a repository given as `owner/repo`.
    GitHubRelease {
        /// Release the assets belong to.
        release: Release,
        /// The asset for this host first, then those of the other guest
        /// platforms, which only a guest plugin installs.
        assets: Vec<(Target, ReleaseAsset)>,
    },
    /// Clone and build from source.
    Source {
        /// HTTPS clone URL of the repository.
        clone_url: String,
        /// Ref to check out.
        source_ref: SourceRef,
        /// Subdirectory of the repository holding the plugin.
        subdir: Option<String>,
    },
    /// Build or copy from a local directory.
    Local {
        /// Local plugin directory.
        path: PathBuf,
    },
}

/// User preference between prebuilt assets and source builds for releases.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub enum RequestedStrategy {
    /// Require a prebuilt asset; fail if none matches the platform.
    PrebuiltOnly,
    /// Always build from source.
    SourceOnly,
    /// Use a prebuilt asset when available, else build from source.
    #[default]
    PrebuiltWithFallback,
}

/// Whether installs and updates enforce plugin API compatibility.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiCheck {
    /// Only pick and install releases whose plugin API this host supports.
    #[default]
    Enforce,
    /// Skip the compatibility check (`--ignore-api`). The API is still
    /// recorded when it can be read, and the release/manifest version check
    /// still applies.
    Ignore,
}

/// How [`resolve_plugin`](crate::install::resolve_plugin) picks a release.
#[derive(Debug, Clone, Copy)]
pub struct ResolveOptions {
    /// Prebuilt vs source preference.
    pub strategy: RequestedStrategy,
    /// Whether the latest release may be a pre-release ([`Channel::Nightly`],
    /// `--pre`) or must be stable ([`Channel::Stable`], the default).
    pub channel: Channel,
    /// Whether incompatible plugin APIs are rejected.
    pub api_check: ApiCheck,
}

impl Default for ResolveOptions {
    fn default() -> Self {
        Self {
            strategy: RequestedStrategy::default(),
            channel: Channel::Stable,
            api_check: ApiCheck::default(),
        }
    }
}

/// Parse `name`, `name@version`, `owner/repo`, `owner/repo@version`, or a local
/// path (`/`, `./`, `../`, `~`) into a [`PluginSpecifier`].
///
/// # Errors
///
/// Returns [`RegistryError::InvalidSpecifier`] for empty input, an empty version
/// after `@`, an empty or unsafe name, or an empty owner or repo.
pub fn parse_specifier(input: &str) -> Result<PluginSpecifier> {
    if input.is_empty() {
        return Err(RegistryError::InvalidSpecifier(input.to_string()));
    }

    if input.starts_with('/')
        || input.starts_with("./")
        || input.starts_with("../")
        || input.starts_with('~')
    {
        let expanded = if let Some(rest) = input.strip_prefix('~') {
            match std::env::var("HOME") {
                Ok(home) => PathBuf::from(home).join(rest.trim_start_matches('/')),
                Err(_) => PathBuf::from(input),
            }
        } else {
            PathBuf::from(input)
        };
        // Placeholder; the canonical name is read from the directory's
        // plugin.toml during resolution.
        let name = expanded
            .file_name()
            .map_or_else(|| input.to_string(), |n| n.to_string_lossy().to_string());
        return Ok(PluginSpecifier {
            name,
            selector: RefSelector::LatestRelease,
            source: SpecifierSource::Local { path: expanded },
            registry: None,
        });
    }

    let (name_part, version) = match input.split_once('@') {
        Some((name, ver)) if !ver.is_empty() => (name, Some(ver.to_string())),
        Some((_, _)) => return Err(RegistryError::InvalidSpecifier(input.to_string())),
        None => (input, None),
    };

    if name_part.is_empty() {
        return Err(RegistryError::InvalidSpecifier(input.to_string()));
    }

    let (source, name) = if let Some((owner, repo)) = name_part.split_once('/') {
        if owner.is_empty() || repo.is_empty() {
            return Err(RegistryError::InvalidSpecifier(input.to_string()));
        }
        (
            SpecifierSource::Direct {
                owner: owner.to_string(),
                repo: repo.to_string(),
                subdir: None,
            },
            repo.to_string(),
        )
    } else {
        (SpecifierSource::Registry, name_part.to_string())
    };
    validate_plugin_name(&name)?;

    let selector = match version {
        Some(v) => RefSelector::Release(v),
        None => RefSelector::LatestRelease,
    };

    Ok(PluginSpecifier {
        name,
        selector,
        source,
        registry: None,
    })
}

/// Fold the `--release` / `--branch` / `--rev` flags into a final selector.
/// clap enforces that at most one flag is set and that `--branch`/`--rev` do
/// not combine with `--prebuilt`; this function only has to reconcile a flag
/// with a `name@version` already baked into `parsed`.
///
/// # Errors
///
/// Returns [`RegistryError::ConflictingSelectors`] if more than one flag is set,
/// or if `--release` is combined with a `name@version` specifier.
pub fn resolve_selector(
    parsed: RefSelector,
    release: Option<String>,
    branch: Option<String>,
    rev: Option<String>,
) -> Result<RefSelector> {
    let flag = match (release, branch, rev) {
        (None, None, None) => None,
        (Some(v), None, None) => Some(RefSelector::Release(v)),
        (None, Some(b), None) => Some(RefSelector::Branch(b)),
        (None, None, Some(r)) => Some(RefSelector::Commit(r)),
        _ => {
            return Err(RegistryError::ConflictingSelectors(
                "use only one of --release, --branch, --rev".to_string(),
            ));
        }
    };

    match (parsed, flag) {
        (parsed, None) => Ok(parsed),
        (RefSelector::LatestRelease, Some(flag)) => Ok(flag),
        (RefSelector::Release(_), Some(_)) => Err(RegistryError::ConflictingSelectors(
            "specify the version with --release or name@version, not both".to_string(),
        )),
        // parse_specifier only ever produces LatestRelease or Release.
        (other, Some(_)) => Ok(other),
    }
}

/// Find the release asset named `<plugin>-<version>-<target>.tar.gz`, the
/// version being the release tag without its `v`.
#[must_use]
pub fn find_matching_asset<'a>(
    release: &'a Release,
    plugin_name: &str,
    target: Target,
) -> Option<&'a ReleaseAsset> {
    let expected = format!(
        "{plugin_name}-{}-{target}.tar.gz",
        Release::version_from_tag(&release.tag_name)
    );
    release.assets.iter().find(|a| a.name == expected)
}
