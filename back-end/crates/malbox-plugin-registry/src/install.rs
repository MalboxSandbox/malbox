use crate::client::RegistryClient;
use crate::deps::{UnmetDependency, check_soft_deps};
use crate::error::{RegistryError, Result};
use crate::index::PluginMetadata;
use crate::lockfile::{InstallMethod, InstallSource, LockedPlugin, Lockfile, PinKind};
use crate::resolve::{
    ApiCheck, InstallStrategy, Platform, PluginSpecifier, RefSelector, RequestedStrategy,
    ResolveOptions, ResolvedPlugin, SourceRef, SpecifierSource, find_matching_asset,
};
use crate::source;
use malbox_config::plugins::ContainersConfig;
use malbox_installer::github::{GitHubClient, Release, ReleaseAsset};
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_manifest::api::{ApiVersion, check_compatible};
use malbox_plugin_manifest::binary::parse_plugin_manifest;
use malbox_plugin_manifest::{ManifestError, Pins, PluginManifest};
use std::path::{Path, PathBuf};

/// What to do when the plugin's target directory already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExistingInstall {
    /// Fail with [`RegistryError::AlreadyInstalled`].
    Reject,
    /// Replace the existing installation.
    Replace,
}

/// Summary of a completed installation.
#[derive(Debug)]
pub struct InstallOutcome {
    /// Installed plugin name.
    pub name: String,
    /// Installed version, tag-derived version, branch name or commit.
    pub version: String,
    /// Plugin type label from the manifest (`host` or `guest`).
    pub plugin_type: String,
    /// Directory the plugin was installed into.
    pub plugin_dir: PathBuf,
    /// Plugin API the installed plugin targets, when it could be read.
    pub api: Option<ApiVersion>,
    /// Declared registry dependencies the installed plugins do not satisfy.
    pub unmet_deps: Vec<UnmetDependency>,
}

/// A plugin directory moved into the plugins directory after passing
/// [`StageChecks`].
#[derive(Debug)]
pub struct InstalledPlugin {
    /// Plugin type label from the manifest (`host` or `guest`).
    pub plugin_type: String,
    /// Directory the plugin was installed into.
    pub plugin_dir: PathBuf,
    /// Plugin API the plugin targets; `None` only when the check was
    /// skipped and the API could not be read.
    pub api: Option<ApiVersion>,
    /// Image digest and dataset hashes pinned during the install.
    pub pins: Pins,
}

/// Checks a staged plugin directory must pass before it replaces the
/// installed copy.
#[derive(Debug, Clone, Default)]
pub struct StageChecks {
    /// Version the release tag promises; the manifest `[plugin] version` must
    /// match it. `None` for branch, commit and local installs.
    pub expected_version: Option<String>,
    /// Whether an incompatible or unreadable plugin API is rejected.
    pub api_check: ApiCheck,
    /// Container settings the plugin's image, datasets and container Python
    /// environment are prepared with, including whether image signatures
    /// are required.
    pub containers: ContainersConfig,
}

/// Resolve `specifier` to a concrete source and install it into `plugins_dir`.
///
/// # Errors
///
/// Returns any error from [`resolve_plugin`] or [`install_resolved_plugin`].
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors resolve_plugin + install_resolved_plugin parameters"
)]
pub async fn resolve_and_install(
    specifier: &PluginSpecifier,
    registry_client: &RegistryClient,
    plugins_dir: &Path,
    platform: &Platform,
    options: ResolveOptions,
    existing: ExistingInstall,
    containers: &ContainersConfig,
    observer: &dyn ProgressObserver,
) -> Result<InstallOutcome> {
    let resolved = resolve_plugin(specifier, registry_client, platform, options).await?;
    install_resolved_plugin(
        resolved,
        plugins_dir,
        existing,
        options.api_check,
        containers,
        observer,
    )
    .await
}

/// Resolve a specifier to a concrete install strategy, version and pin without
/// installing anything.
///
/// For registry plugins whose metadata lists releases, the latest-release
/// selector picks the newest release on `options.channel` whose plugin API
/// this host supports, unless the API check is ignored.
///
/// # Errors
///
/// Returns [`RegistryError::InvalidPlugin`] or a manifest error for a bad local
/// directory, [`RegistryError::PluginNotFound`] for an unknown registry name,
/// [`RegistryError::NoCompatibleRelease`] when no listed release is compatible,
/// [`RegistryError::IncompatibleApi`] when an explicitly requested release is
/// listed with an incompatible API, [`RegistryError::NoPlatformAsset`] when a
/// prebuilt-only install has no asset, and network/GitHub errors from the
/// registry or release lookups.
pub async fn resolve_plugin(
    specifier: &PluginSpecifier,
    registry_client: &RegistryClient,
    platform: &Platform,
    options: ResolveOptions,
) -> Result<ResolvedPlugin> {
    let (owner, repo, metadata, source) = match &specifier.source {
        SpecifierSource::Local { path } => return resolve_local(path, options.api_check),
        SpecifierSource::Registry => {
            let index = registry_client.fetch_index().await?;
            let entry = index
                .find(&specifier.name)
                .ok_or_else(|| RegistryError::PluginNotFound(specifier.name.clone()))?;

            let (owner, repo) = entry.repository.split_once('/').ok_or_else(|| {
                RegistryError::GitHub(format!("invalid repository: {}", entry.repository))
            })?;

            let meta = registry_client
                .fetch_plugin_metadata(&specifier.name)
                .await?;

            (
                owner.to_string(),
                repo.to_string(),
                Some(meta),
                InstallSource::Registry,
            )
        }
        SpecifierSource::Direct { owner, repo } => {
            (owner.clone(), repo.clone(), None, InstallSource::Direct)
        }
    };

    let clone_url = format!("https://github.com/{owner}/{repo}.git");

    let (install_strategy, version, pin) = match &specifier.selector {
        RefSelector::Branch(name) => (
            InstallStrategy::Source {
                clone_url,
                source_ref: SourceRef::Named(name.clone()),
            },
            name.clone(),
            PinKind::Branch { name: name.clone() },
        ),
        RefSelector::Commit(sha) => (
            InstallStrategy::Source {
                clone_url,
                source_ref: SourceRef::Commit(sha.clone()),
            },
            sha.clone(),
            PinKind::Commit,
        ),
        RefSelector::LatestRelease | RefSelector::Release(_) => {
            let release = ReleaseTarget {
                owner: &owner,
                repo: &repo,
                metadata: metadata.as_ref(),
            };
            let (strat, version) =
                resolve_release(specifier, &release, clone_url, platform, options).await?;
            (strat, version, PinKind::Release)
        }
    };

    Ok(ResolvedPlugin {
        name: specifier.name.clone(),
        version,
        repository: format!("{owner}/{repo}"),
        source,
        metadata,
        strategy: install_strategy,
        pin,
    })
}

/// Resolve a local plugin directory using the name and version from its manifest.
fn resolve_local(path: &Path, api_check: ApiCheck) -> Result<ResolvedPlugin> {
    let manifest = load_manifest(path, api_check)?;
    Ok(ResolvedPlugin {
        name: manifest.plugin.name,
        version: manifest.plugin.version,
        repository: String::new(),
        source: InstallSource::Local,
        metadata: None,
        strategy: InstallStrategy::Local {
            path: path.to_path_buf(),
        },
        pin: PinKind::Local,
    })
}

/// GitHub repository and registry metadata a release is picked from.
struct ReleaseTarget<'a> {
    owner: &'a str,
    repo: &'a str,
    /// Registry metadata; `None` for direct installs.
    metadata: Option<&'a PluginMetadata>,
}

/// Pick the release for a release selector and choose prebuilt vs source per
/// `options.strategy`, returning the strategy and the tag-derived version.
async fn resolve_release(
    specifier: &PluginSpecifier,
    target: &ReleaseTarget<'_>,
    clone_url: String,
    platform: &Platform,
    options: ResolveOptions,
) -> Result<(InstallStrategy, String)> {
    let gh = GitHubClient::new(target.owner, target.repo)?;
    let release = match (&specifier.selector, options.api_check, target.metadata) {
        (RefSelector::Release(v), ApiCheck::Enforce, Some(meta)) => {
            meta.check_release_api(Release::version_from_tag(v))?;
            gh.release_for_version(v).await?
        }
        (RefSelector::Release(v), _, _) => gh.release_for_version(v).await?,
        (_, ApiCheck::Enforce, Some(meta)) => {
            let listed = meta.compatible_release(options.channel)?;
            gh.release_for_version(&listed.version.to_string()).await?
        }
        _ => gh.latest_release(options.channel).await?,
    };

    let strat = match options.strategy {
        RequestedStrategy::SourceOnly => InstallStrategy::Source {
            clone_url,
            source_ref: SourceRef::Named(release.tag_name),
        },
        RequestedStrategy::PrebuiltOnly => {
            let asset = find_matching_asset(&release, &specifier.name, platform)
                .ok_or_else(|| RegistryError::NoPlatformAsset {
                    plugin: specifier.name.clone(),
                    platform: platform.asset_suffix(),
                })?
                .clone();
            InstallStrategy::Prebuilt { release, asset }
        }
        RequestedStrategy::PrebuiltWithFallback => {
            match find_matching_asset(&release, &specifier.name, platform).cloned() {
                Some(asset) => InstallStrategy::Prebuilt { release, asset },
                None => InstallStrategy::Source {
                    clone_url,
                    source_ref: SourceRef::Named(release.tag_name.clone()),
                },
            }
        }
    };

    let version = Release::version_from_tag(match &strat {
        InstallStrategy::Prebuilt { release, .. } => release.tag_name.as_str(),
        InstallStrategy::Source { source_ref, .. } => match source_ref {
            SourceRef::Named(r) => r.as_str(),
            SourceRef::Commit(c) => c.as_str(),
        },
        InstallStrategy::Local { .. } => unreachable!("local handled above"),
    })
    .to_string();

    Ok((strat, version))
}

/// Install an already-resolved plugin into `plugins_dir` and record it in the lockfile.
///
/// The fetched or built plugin is staged and checked (manifest, release tag
/// vs manifest version, and plugin API unless `api_check` is
/// [`ApiCheck::Ignore`]) before it replaces any existing installation, so a
/// failed check leaves the existing installation untouched.
///
/// # Errors
///
/// Returns [`RegistryError::AlreadyInstalled`] if the target exists and `existing`
/// is [`ExistingInstall::Reject`]; [`RegistryError::VersionMismatch`],
/// [`RegistryError::IncompatibleApi`] or [`RegistryError::PluginApi`] when the
/// staged plugin fails its checks; otherwise download, checksum, extraction,
/// build, manifest validation, filesystem and lockfile errors.
pub async fn install_resolved_plugin(
    resolved: ResolvedPlugin,
    plugins_dir: &Path,
    existing: ExistingInstall,
    api_check: ApiCheck,
    containers: &ContainersConfig,
    observer: &dyn ProgressObserver,
) -> Result<InstallOutcome> {
    let dest = plugins_dir.join(&resolved.name);
    if dest.exists() && existing == ExistingInstall::Reject {
        return Err(RegistryError::AlreadyInstalled(resolved.name.clone()));
    }

    let pin = resolved.pin.clone();
    let checks = StageChecks {
        expected_version: (pin == PinKind::Release).then(|| resolved.version.clone()),
        api_check,
        containers: containers.clone(),
    };

    let local_path = match &resolved.strategy {
        InstallStrategy::Local { path } => Some(path.to_string_lossy().to_string()),
        _ => None,
    };

    let (installed, commit, checksum) = match &resolved.strategy {
        InstallStrategy::Prebuilt { release, asset } => {
            let prebuilt =
                install_prebuilt(&resolved, release, asset, plugins_dir, &checks, observer).await?;
            (prebuilt.installed, None, Some(prebuilt.checksum))
        }
        InstallStrategy::Source {
            clone_url,
            source_ref,
        } => {
            let outcome = source::build_from_source(
                clone_url,
                source_ref,
                &resolved.name,
                plugins_dir,
                &checks,
                observer,
            )
            .await?;
            (outcome.installed, Some(outcome.commit), None)
        }
        InstallStrategy::Local { path } => {
            let installed =
                source::install_from_local(path, &resolved.name, plugins_dir, &checks, observer)
                    .await?;
            (installed, None, None)
        }
    };

    let (install_method, asset_name) = match &resolved.strategy {
        InstallStrategy::Prebuilt { asset, .. } => {
            (InstallMethod::Prebuilt, Some(asset.name.clone()))
        }
        InstallStrategy::Source { .. } | InstallStrategy::Local { .. } => {
            (InstallMethod::Source, None)
        }
    };

    let lockfile = record_install(
        plugins_dir,
        &resolved,
        LockedPlugin {
            version: resolved.version.clone(),
            repository: resolved.repository.clone(),
            source: resolved.source.clone(),
            install_method,
            asset: asset_name,
            checksum,
            installed_at: chrono::Utc::now().to_rfc3339(),
            pin,
            commit,
            path: local_path,
            api: installed.api,
            image: installed.pins.image.clone(),
            datasets: installed.pins.datasets.clone(),
        },
    )?;

    let unmet_deps = resolved
        .metadata
        .as_ref()
        .map_or_else(Vec::new, |meta| check_soft_deps(&meta.requires, &lockfile));

    Ok(InstallOutcome {
        name: resolved.name,
        version: resolved.version,
        plugin_type: installed.plugin_type,
        plugin_dir: installed.plugin_dir,
        api: installed.api,
        unmet_deps,
    })
}

/// Insert `entry` for the resolved plugin into the lockfile and persist it.
fn record_install(
    plugins_dir: &Path,
    resolved: &ResolvedPlugin,
    entry: LockedPlugin,
) -> Result<Lockfile> {
    let lockfile_path = Lockfile::lockfile_path(plugins_dir);
    let mut lockfile = Lockfile::load(&lockfile_path)?;
    lockfile.plugins.insert(resolved.name.clone(), entry);
    lockfile.write(&lockfile_path)?;
    Ok(lockfile)
}

/// A prebuilt asset installed by [`install_prebuilt`].
struct PrebuiltInstall {
    /// The installed plugin directory.
    installed: InstalledPlugin,
    /// `sha256:<hex>` digest of the downloaded archive.
    checksum: String,
}

/// Download, verify and extract a prebuilt release asset, check it, then move
/// it into the plugins directory.
async fn install_prebuilt(
    resolved: &ResolvedPlugin,
    release: &Release,
    asset: &ReleaseAsset,
    plugins_dir: &Path,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<PrebuiltInstall> {
    let (owner, repo) = resolved
        .repository
        .split_once('/')
        .ok_or_else(|| RegistryError::GitHub("invalid repository".into()))?;

    let gh = GitHubClient::new(owner, repo)?;

    observer.step_started("Downloading asset");
    let download = gh
        .download_verified(release, &asset.browser_download_url, &mut |done, total| {
            observer.download_progress(done, total, "plugin archive");
        })
        .await?;
    observer.step_completed("Downloading asset", &format_megabytes(download.bytes.len()));

    std::fs::create_dir_all(plugins_dir)?;

    observer.step_started("Extracting archive");
    let extract_dir = tempfile::tempdir_in(plugins_dir)?;
    extract_tarball(&download.bytes, extract_dir.path())?;
    let extracted = find_extracted_subdir(extract_dir.path())?;
    // Stage under the plugin's own name: the entry point falls back to the
    // directory name, so checks must see the directory as it will be installed.
    let staging = tempfile::tempdir_in(plugins_dir)?;
    let staged = staging.path().join(&resolved.name);
    std::fs::rename(&extracted, &staged)?;
    observer.step_completed("Extracting archive", "");

    observer.step_started("Validating plugin manifest");
    let verified = verify_staged_plugin(&staged, checks)
        .inspect_err(|e| observer.step_failed("Validating plugin manifest", &e.to_string()))?;
    observer.step_completed("Validating plugin manifest", "");
    let pins = prepare_staged(&staged, &verified, checks, observer).await?;

    observer.step_started("Installing to plugins directory");
    let dest = plugins_dir.join(&resolved.name);
    replace_installed(&staged, &dest, staging.path())
        .inspect_err(|e| observer.step_failed("Installing to plugins directory", &e.to_string()))?;
    observer.step_completed("Installing to plugins directory", "");

    Ok(PrebuiltInstall {
        installed: verified.into_installed(dest, pins),
        checksum: format!("sha256:{}", download.sha256),
    })
}

/// Format a byte count as mebibytes with one decimal, e.g. `"3.2 MB"`.
#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "display-only size; precision loss above 2^52 bytes is irrelevant"
)]
fn format_megabytes(len: usize) -> String {
    format!("{:.1} MB", len as f64 / 1_048_576.0)
}

/// Unpack a gzip-compressed tarball into `dest`.
pub(crate) fn extract_tarball(bytes: &[u8], dest: &Path) -> Result<()> {
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    archive
        .unpack(dest)
        .map_err(|e| RegistryError::InvalidPlugin {
            path: dest.to_path_buf(),
            reason: format!("failed to extract tarball: {e}"),
        })
}

/// The single top-level directory of an extracted archive, or `base` itself
/// when the archive has several.
pub(crate) fn find_extracted_subdir(base: &Path) -> Result<PathBuf> {
    let mut dirs = Vec::new();
    for entry in std::fs::read_dir(base)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }

    match dirs.as_slice() {
        [] => Err(RegistryError::InvalidPlugin {
            path: base.to_path_buf(),
            reason: "empty archive".into(),
        }),
        [only] => Ok(only.clone()),
        _ => Ok(base.to_path_buf()),
    }
}

/// Path of `plugin.toml` inside `plugin_dir`, which must exist.
fn manifest_path(plugin_dir: &Path) -> Result<PathBuf> {
    let manifest_path = plugin_dir.join("plugin.toml");
    if !manifest_path.exists() {
        return Err(RegistryError::InvalidPlugin {
            path: plugin_dir.to_path_buf(),
            reason: "plugin.toml not found".into(),
        });
    }
    Ok(manifest_path)
}

/// Load and validate the `plugin.toml` inside an extracted plugin directory.
///
/// A declared `[plugin] api` is not judged here; installs judge it once the
/// plugin's name and version are known. When the manifest does not parse, the
/// plugin's embedded info record is consulted so a plugin built for a newer
/// plugin API reports that instead of an unknown-key error.
///
/// # Errors
///
/// Returns [`RegistryError::InvalidPlugin`] if `plugin.toml` is missing, or
/// [`RegistryError::Manifest`] if it fails to parse or validate
/// ([`ManifestError::UnsupportedApi`] when the cause is a newer plugin API).
pub fn validate_extracted_plugin(plugin_dir: &Path) -> Result<PluginManifest> {
    load_manifest(plugin_dir, ApiCheck::Enforce)
}

/// Load and validate `plugin.toml` without judging its declared plugin API.
///
/// Under [`ApiCheck::Enforce`] a parse failure is re-diagnosed with
/// [`parse_plugin_manifest`], reporting [`ManifestError::UnsupportedApi`] when
/// the plugin targets an API this host does not support.
pub(crate) fn load_manifest(plugin_dir: &Path, api_check: ApiCheck) -> Result<PluginManifest> {
    let path = manifest_path(plugin_dir)?;
    match (
        malbox_plugin_manifest::parse_manifest_unchecked(&path),
        api_check,
    ) {
        (Ok(manifest), _) => Ok(manifest),
        (Err(err), ApiCheck::Enforce) => match parse_plugin_manifest(plugin_dir) {
            Err(unsupported @ ManifestError::UnsupportedApi(_)) => Err(unsupported.into()),
            _ => Err(err.into()),
        },
        (Err(err), ApiCheck::Ignore) => Err(err.into()),
    }
}

/// A staged plugin directory that passed its [`StageChecks`].
pub(crate) struct VerifiedPlugin {
    manifest: PluginManifest,
    api: Option<ApiVersion>,
}

impl VerifiedPlugin {
    /// The staged plugin's manifest.
    pub(crate) fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    /// Describe the plugin once it has been moved to `plugin_dir`.
    pub(crate) fn into_installed(self, plugin_dir: PathBuf, pins: Pins) -> InstalledPlugin {
        InstalledPlugin {
            plugin_type: format!("{:?}", self.manifest.plugin.plugin_type).to_lowercase(),
            plugin_dir,
            api: self.api,
            pins,
        }
    }
}

/// Prepare a verified staged plugin for installation: datasets, image pin and
/// container Python environment (see [`crate::container_assets::prepare`]),
/// then the host Python environment.
pub(crate) async fn prepare_staged(
    staged: &Path,
    verified: &VerifiedPlugin,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<Pins> {
    let manifest = verified.manifest();
    let pins =
        crate::container_assets::prepare(staged, manifest, &checks.containers, observer).await?;
    crate::python_env::provision(staged, manifest, observer).await?;
    Ok(pins)
}

/// Check a staged plugin directory before it is installed: manifest validity,
/// the release tag vs manifest version, and the plugin API.
pub(crate) fn verify_staged_plugin(dir: &Path, checks: &StageChecks) -> Result<VerifiedPlugin> {
    let manifest = load_manifest(dir, checks.api_check)?;
    let plugin = &manifest.plugin;

    if let Some(expected) = &checks.expected_version
        && !same_version(expected, &plugin.version)
    {
        return Err(RegistryError::VersionMismatch {
            plugin: plugin.name.clone(),
            tag_version: expected.clone(),
            manifest_version: plugin.version.clone(),
        });
    }

    let resolved = crate::verify::manifest_api(&manifest, &manifest.entry_point(dir));
    let api = match (checks.api_check, resolved) {
        (ApiCheck::Enforce, Err(source)) => {
            return Err(RegistryError::PluginApi {
                plugin: plugin.name.clone(),
                source,
            });
        }
        (ApiCheck::Enforce, Ok(resolved)) => {
            check_compatible(resolved.api).map_err(|source| RegistryError::IncompatibleApi {
                plugin: plugin.name.clone(),
                version: plugin.version.clone(),
                source,
            })?;
            Some(resolved.api)
        }
        (ApiCheck::Ignore, resolved) => resolved.ok().map(|r| r.api),
    };

    Ok(VerifiedPlugin { manifest, api })
}

/// Whether two version strings name the same version: semver precedence when
/// both parse, exact text otherwise.
pub(crate) fn same_version(a: &str, b: &str) -> bool {
    match (semver::Version::parse(a), semver::Version::parse(b)) {
        (Ok(a), Ok(b)) => a.cmp_precedence(&b).is_eq(),
        _ => a == b,
    }
}

/// Move the verified `staged` directory to `dest`. An existing `dest` is first
/// moved aside into `scratch` (a temporary directory on the same filesystem,
/// which deletes it on drop) and restored if the move fails. If it cannot be
/// restored either, it is moved to a hidden sibling of `dest` (see
/// [`hidden_backup_path`]) so it survives `scratch`.
pub(crate) fn replace_installed(staged: &Path, dest: &Path, scratch: &Path) -> Result<()> {
    if !dest.exists() {
        std::fs::rename(staged, dest)?;
        return Ok(());
    }
    // Plugin names cannot start with '.', so this never collides with `staged`.
    let previous = scratch.join(".previous");
    std::fs::rename(dest, &previous)?;
    let Err(install) = std::fs::rename(staged, dest) else {
        return Ok(());
    };
    let Err(restore) = std::fs::rename(&previous, dest) else {
        return Err(install.into());
    };
    let kept = hidden_backup_path(dest);
    let kept = match std::fs::rename(&previous, &kept) {
        Ok(()) => format!("kept at {}", kept.display()),
        Err(e) => format!(
            "could not be kept ({e}) and is lost with {}",
            previous.display()
        ),
    };
    Err(RegistryError::ReplaceFailed {
        dest: dest.to_path_buf(),
        install,
        restore,
        kept,
    })
}

/// A free hidden sibling of `dest` to keep its previous copy in:
/// `.<name>.previous`, or `.<name>.previous.<n>` for the first `n` not in use.
/// Hidden so the daemon's plugin scan and watcher never load it as a plugin.
fn hidden_backup_path(dest: &Path) -> PathBuf {
    let name = dest.file_name().unwrap_or_default().to_string_lossy();
    let with = |tail: &str| dest.with_file_name(format!(".{name}.previous{tail}"));
    let mut candidate = with("");
    let mut n = 1_u32;
    while candidate.exists() {
        candidate = with(&format!(".{n}"));
        n = n.saturating_add(1);
    }
    candidate
}

#[cfg(test)]
mod tests {
    use super::hidden_backup_path;

    #[test]
    fn backup_path_is_hidden_and_skips_taken_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dest = tmp.path().join("my-plugin");
        assert_eq!(
            hidden_backup_path(&dest),
            tmp.path().join(".my-plugin.previous")
        );
        std::fs::create_dir(tmp.path().join(".my-plugin.previous")).expect("mkdir");
        assert_eq!(
            hidden_backup_path(&dest),
            tmp.path().join(".my-plugin.previous.1")
        );
    }
}
