use crate::catalog::{
    PluginRecord, Provenance, ReleaseCapabilities, ReleasePolicy, ReleaseRecord, is_plain_subdir,
};
use crate::deps::{UnmetDependency, check_soft_deps};
use crate::download::{FileUrls, PinnedAsset, fetch_pinned};
use crate::error::{RegistryError, Result};
use crate::lockfile::{
    InstallMethod, InstallSource, LockedAsset, LockedPlugin, LockedRegistry, Lockfile, PinKind,
};
use crate::resolve::{
    ApiCheck, InstallContext, InstallStrategy, PluginSpecifier, RefSelector, RequestedStrategy,
    ResolveContext, ResolveOptions, ResolvedPlugin, SourceRef, SpecifierSource,
    find_matching_asset,
};
use crate::source;
use crate::target::Target;
use malbox_installer::github::{GitHubClient, Release, ReleaseAsset};
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_core::api::{ApiVersion, check_compatible};
use malbox_plugin_core::manifest::binary::{
    PluginApiError, parse_plugin_manifest, resolve_plugin_api,
};
use malbox_plugin_core::manifest::{
    Capabilities, ManifestError, Pins, PluginManifest, PluginTypeConfig,
};
use std::path::{Path, PathBuf};

/// Progress step listing the capabilities a WASM plugin is granted.
const GRANT_STEP: &str = "Granting capabilities";
const DOWNLOAD_STEP: &str = "Downloading asset";
const EXTRACT_STEP: &str = "Extracting archive";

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
    /// Version the release promises; the manifest `[plugin] version` must
    /// match it. `None` for branch, commit and local installs.
    pub expected_version: Option<String>,
    /// Name the registry lists the plugin under; the manifest `[plugin]
    /// name` must equal it. `None` for direct and local installs.
    pub expected_name: Option<String>,
    /// Capabilities the registry release declares; the manifest's
    /// `[capabilities]` must equal them. `None` when the release lists none.
    pub expected_capabilities: Option<ReleaseCapabilities>,
    /// Whether an incompatible or unreadable plugin API is rejected.
    pub api_check: ApiCheck,
}

/// Resolve a specifier to a concrete install strategy, version and pin without
/// installing anything.
///
/// A registry plugin's release is picked from the registry's release files:
/// the newest one on `options.channel` that is not yanked, is verified when
/// `ctx.require_verified` asks for it, and whose plugin API this host
/// supports (unless the API check is ignored). No network is used for it.
///
/// # Errors
///
/// Returns [`RegistryError::InvalidPlugin`] or a manifest error for a bad local
/// directory; for registry plugins [`RegistryError::PluginNotFound`],
/// [`RegistryError::UnknownRegistry`], [`RegistryError::AmbiguousPlugin`],
/// [`RegistryError::NoReleases`], [`RegistryError::NoCompatibleRelease`], and
/// for an explicitly requested release [`RegistryError::ReleaseNotFound`],
/// [`RegistryError::Yanked`], [`RegistryError::UnverifiedBuild`] or
/// [`RegistryError::IncompatibleApi`]; [`RegistryError::DirectDisabled`] for an
/// `owner/repo` specifier when those are switched off, and GitHub errors from
/// its release lookup; [`RegistryError::NoPlatformAsset`] when a prebuilt-only
/// install has no archive for this host.
pub async fn resolve_plugin(
    specifier: &PluginSpecifier,
    ctx: &ResolveContext<'_>,
    options: ResolveOptions,
) -> Result<ResolvedPlugin> {
    match &specifier.source {
        SpecifierSource::Local { path } => resolve_local(path, options.api_check),
        SpecifierSource::Registry => resolve_registry(specifier, ctx, options),
        SpecifierSource::Direct {
            owner,
            repo,
            subdir,
        } => {
            let direct = Direct {
                owner,
                repo,
                subdir: subdir.as_deref(),
            };
            resolve_direct(specifier, &direct, ctx, options).await
        }
    }
}

/// Resolve a local plugin directory using the name and version from its manifest.
fn resolve_local(path: &Path, api_check: ApiCheck) -> Result<ResolvedPlugin> {
    let manifest = load_manifest(path, api_check)?;
    Ok(ResolvedPlugin {
        name: manifest.plugin.name,
        version: manifest.plugin.version,
        repository: String::new(),
        subdir: None,
        source: InstallSource::Local,
        registry: None,
        record: None,
        release: None,
        strategy: InstallStrategy::Local {
            path: path.to_path_buf(),
        },
        pin: PinKind::Local,
    })
}

/// The strategy a release selector resolves to under `requested`: the
/// prebuilt one when there is something to download, a source build when
/// asked for or as the fallback.
fn release_strategy(
    requested: RequestedStrategy,
    prebuilt: Option<InstallStrategy>,
    from_source: InstallStrategy,
    no_asset: impl FnOnce() -> RegistryError,
) -> Result<InstallStrategy> {
    match (requested, prebuilt) {
        (RequestedStrategy::SourceOnly, _) | (RequestedStrategy::PrebuiltWithFallback, None) => {
            Ok(from_source)
        }
        (RequestedStrategy::PrebuiltOnly, None) => Err(no_asset()),
        (RequestedStrategy::PrebuiltOnly | RequestedStrategy::PrebuiltWithFallback, Some(p)) => {
            Ok(p)
        }
    }
}

/// The release of `record` an explicit `name@version` asks for.
fn explicit_release<'a>(
    record: &'a PluginRecord,
    version: &str,
    ctx: &ResolveContext<'_>,
    api_check: ApiCheck,
) -> Result<&'a ReleaseRecord> {
    let plugin = || record.name.clone();
    let parsed = semver::Version::parse(Release::version_from_tag(version)).map_err(|e| {
        RegistryError::InvalidSpecifier(format!("'{version}' is not a release version: {e}"))
    })?;
    let version = parsed.to_string();
    let release = record
        .release(&parsed)
        .ok_or_else(|| RegistryError::ReleaseNotFound {
            plugin: plugin(),
            version: version.clone(),
        })?;
    if let Some(reason) = &release.yanked {
        return Err(RegistryError::Yanked {
            plugin: plugin(),
            version,
            reason: reason.clone(),
        });
    }
    if ctx.require_verified && release.provenance == Provenance::None {
        return Err(RegistryError::UnverifiedBuild {
            plugin: plugin(),
            version,
        });
    }
    if api_check == ApiCheck::Enforce {
        check_compatible(release.api).map_err(|source| RegistryError::IncompatibleApi {
            plugin: plugin(),
            version,
            source,
        })?;
    }
    Ok(release)
}

/// Resolve a plugin name through the loaded registries.
fn resolve_registry(
    specifier: &PluginSpecifier,
    ctx: &ResolveContext<'_>,
    options: ResolveOptions,
) -> Result<ResolvedPlugin> {
    let (registry, record) = ctx
        .registries
        .find(&specifier.name, specifier.registry.as_deref())?;
    let policy = ReleasePolicy {
        require_verified: ctx.require_verified,
    };
    let from_source = |source_ref| InstallStrategy::Source {
        clone_url: format!("https://github.com/{}.git", record.repository),
        source_ref,
        subdir: record.path.clone(),
    };

    let (strategy, version, pin, release) = match &specifier.selector {
        RefSelector::Branch(name) => (
            from_source(SourceRef::Named(name.clone())),
            name.clone(),
            PinKind::Branch { name: name.clone() },
            None,
        ),
        RefSelector::Commit(sha) => (
            from_source(SourceRef::Commit(sha.clone())),
            sha.clone(),
            PinKind::Commit,
            None,
        ),
        selector @ (RefSelector::LatestRelease | RefSelector::Release(_)) => {
            let release = match (selector, options.api_check) {
                (RefSelector::Release(version), api_check) => {
                    explicit_release(record, version, ctx, api_check)?
                }
                (_, ApiCheck::Enforce) => record.compatible_release(options.channel, policy)?,
                (_, ApiCheck::Ignore) => record.newest_release(options.channel, policy)?,
            };
            let assets: Vec<PinnedAsset> = release
                .prebuilt_assets(record.plugin_type, ctx.host)
                .into_iter()
                .map(PinnedAsset::from)
                .collect();
            let prebuilt = (!assets.is_empty()).then(|| InstallStrategy::Pinned {
                assets,
                allow_file_urls: registry.is_local(),
            });
            let strategy = release_strategy(
                options.strategy,
                prebuilt,
                from_source(SourceRef::Commit(release.commit.clone())),
                || RegistryError::NoPlatformAsset {
                    plugin: record.name.clone(),
                    platform: match record.plugin_type {
                        PluginTypeConfig::Guest => "guest".to_string(),
                        PluginTypeConfig::Host => host_label(ctx.host),
                    },
                },
            )?;
            (
                strategy,
                release.version.to_string(),
                PinKind::Release,
                Some(release.clone()),
            )
        }
    };

    Ok(ResolvedPlugin {
        name: record.name.clone(),
        version,
        repository: record.repository.clone(),
        subdir: record.path.clone(),
        source: InstallSource::Registry,
        registry: Some(LockedRegistry {
            name: registry.name.clone(),
            rev: registry.rev.clone(),
        }),
        record: Some(record.clone()),
        release,
        strategy,
        pin,
    })
}

/// Name of the host target in messages.
fn host_label(host: Option<Target>) -> String {
    host.map_or_else(|| "this host".to_string(), |host| host.to_string())
}

/// A repository given as `owner/repo`.
struct Direct<'a> {
    owner: &'a str,
    repo: &'a str,
    subdir: Option<&'a str>,
}

/// The assets of `release` an install of `plugin` downloads on `host`: the
/// platform-independent archive or else the host's first, then the archives
/// of the other guest platforms. Empty when the release has no archive for
/// this host.
fn direct_assets(
    release: &Release,
    plugin: &str,
    host: Option<Target>,
) -> Vec<(Target, ReleaseAsset)> {
    let asset = |target| find_matching_asset(release, plugin, target).cloned();
    let Some(primary) = [Some(Target::Any), host]
        .into_iter()
        .flatten()
        .find_map(|target| asset(target).map(|a| (target, a)))
    else {
        return Vec::new();
    };
    let primary_target = primary.0;
    let mut assets = vec![primary];
    assets.extend(
        [Target::LinuxX64, Target::WindowsX64]
            .into_iter()
            .filter(|target| *target != primary_target)
            .filter_map(|target| asset(target).map(|a| (target, a))),
    );
    assets
}

/// Resolve an `owner/repo` specifier through the repository's GitHub releases.
async fn resolve_direct(
    specifier: &PluginSpecifier,
    direct: &Direct<'_>,
    ctx: &ResolveContext<'_>,
    options: ResolveOptions,
) -> Result<ResolvedPlugin> {
    if !ctx.allow_direct {
        return Err(RegistryError::DirectDisabled);
    }
    if let Some(subdir) = direct.subdir
        && !is_plain_subdir(subdir)
    {
        return Err(RegistryError::InvalidSpecifier(format!(
            "plugin path '{subdir}' must be a relative path inside the repository"
        )));
    }
    let name = specifier.install_name()?;
    let Direct {
        owner,
        repo,
        subdir,
    } = *direct;
    let from_source = |source_ref| InstallStrategy::Source {
        clone_url: format!("https://github.com/{owner}/{repo}.git"),
        source_ref,
        subdir: subdir.map(str::to_string),
    };

    let (strategy, version, pin) = match &specifier.selector {
        RefSelector::Branch(name) => (
            from_source(SourceRef::Named(name.clone())),
            name.clone(),
            PinKind::Branch { name: name.clone() },
        ),
        RefSelector::Commit(sha) => (
            from_source(SourceRef::Commit(sha.clone())),
            sha.clone(),
            PinKind::Commit,
        ),
        selector @ (RefSelector::LatestRelease | RefSelector::Release(_)) => {
            let gh = GitHubClient::new(owner, repo)?;
            let release = match selector {
                RefSelector::Release(version) => gh.release_for_version(version).await?,
                _ => gh.latest_release(options.channel).await?,
            };
            let version = release.version().to_string();
            let source = from_source(SourceRef::Named(release.tag_name.clone()));
            let assets = direct_assets(&release, &name, ctx.host);
            let prebuilt =
                (!assets.is_empty()).then_some(InstallStrategy::GitHubRelease { release, assets });
            let strategy = release_strategy(options.strategy, prebuilt, source, || {
                RegistryError::NoPlatformAsset {
                    plugin: name.clone(),
                    platform: host_label(ctx.host),
                }
            })?;
            (strategy, version, PinKind::Release)
        }
    };

    Ok(ResolvedPlugin {
        name,
        version,
        repository: format!("{owner}/{repo}"),
        subdir: subdir.map(str::to_string),
        source: InstallSource::Direct,
        registry: None,
        record: None,
        release: None,
        strategy,
        pin,
    })
}

/// What an install strategy put into the plugins directory.
struct Fetched {
    installed: InstalledPlugin,
    method: InstallMethod,
    /// Commit a source build checked out, or a registry release was built from.
    commit: Option<String>,
    /// The archives a prebuilt install downloaded.
    assets: Vec<LockedAsset>,
}

/// Install an already-resolved plugin into `ctx.plugins_dir` and record it in
/// the lockfile. The caller holds the [install lock](crate::lock).
///
/// The fetched or built plugin is staged and checked (manifest, name and
/// capabilities against the registry, release vs manifest version, and
/// plugin API unless `api_check` is [`ApiCheck::Ignore`]) before it replaces
/// any existing installation, so a failed check leaves the existing
/// installation untouched.
///
/// # Errors
///
/// Returns [`RegistryError::AlreadyInstalled`] if the target exists and `existing`
/// is [`ExistingInstall::Reject`]; [`RegistryError::ChecksumMismatch`] when a
/// registry archive does not match its pinned size and SHA-256;
/// [`RegistryError::InvalidPlugin`] when the archives of a release disagree or
/// the plugin is not the one the registry lists;
/// [`RegistryError::VersionMismatch`], [`RegistryError::IncompatibleApi`] or
/// [`RegistryError::PluginApi`] when the staged plugin fails its checks;
/// otherwise download, extraction, build, manifest validation, filesystem and
/// lockfile errors.
pub async fn install_resolved_plugin(
    resolved: ResolvedPlugin,
    ctx: &InstallContext<'_>,
    existing: ExistingInstall,
    api_check: ApiCheck,
    observer: &dyn ProgressObserver,
) -> Result<InstallOutcome> {
    let plugins_dir = ctx.plugins_dir;
    let dest = plugins_dir.join(&resolved.name);
    if dest.exists() && existing == ExistingInstall::Reject {
        return Err(RegistryError::AlreadyInstalled(resolved.name.clone()));
    }

    let checks = StageChecks {
        expected_version: (resolved.pin == PinKind::Release).then(|| resolved.version.clone()),
        expected_name: (resolved.source == InstallSource::Registry).then(|| resolved.name.clone()),
        expected_capabilities: resolved
            .release
            .as_ref()
            .and_then(|release| release.capabilities.clone()),
        api_check,
    };

    let fetched = fetch(&resolved, ctx, &checks, observer).await?;
    let Fetched {
        installed,
        method,
        commit,
        assets,
    } = fetched;

    let local_path = match &resolved.strategy {
        InstallStrategy::Local { path } => Some(path.to_string_lossy().to_string()),
        _ => None,
    };
    let lockfile = record_install(
        plugins_dir,
        &resolved.name,
        LockedPlugin {
            version: resolved.version.clone(),
            repository: resolved.repository.clone(),
            source: resolved.source,
            install_method: method,
            registry: resolved.registry.clone(),
            subdir: resolved.subdir.clone(),
            assets,
            installed_at: chrono::Utc::now().to_rfc3339(),
            pin: resolved.pin.clone(),
            commit,
            path: local_path,
            api: installed.api,
            datasets: installed.pins.datasets.clone(),
        },
    )?;

    let unmet_deps = resolved.record.as_ref().map_or_else(Vec::new, |record| {
        check_soft_deps(&record.requires, &lockfile)
    });

    Ok(InstallOutcome {
        name: resolved.name,
        version: resolved.version,
        plugin_type: installed.plugin_type,
        plugin_dir: installed.plugin_dir,
        api: installed.api,
        unmet_deps,
    })
}

/// Fetch or build the plugin as its strategy says, check it against
/// `checks`, and move it into the plugins directory.
async fn fetch(
    resolved: &ResolvedPlugin,
    ctx: &InstallContext<'_>,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<Fetched> {
    let plugins_dir = ctx.plugins_dir;
    Ok(match &resolved.strategy {
        InstallStrategy::Pinned {
            assets,
            allow_file_urls,
        } => {
            let file_urls = if *allow_file_urls {
                FileUrls::Allow
            } else {
                FileUrls::Refuse
            };
            let installed =
                install_pinned(resolved, assets, file_urls, ctx, checks, observer).await?;
            Fetched {
                installed,
                method: InstallMethod::Prebuilt,
                commit: resolved.release.as_ref().map(|r| r.commit.clone()),
                assets: assets
                    .iter()
                    .map(|asset| LockedAsset {
                        target: asset.target,
                        sha256: asset.sha256.clone(),
                    })
                    .collect(),
            }
        }
        InstallStrategy::GitHubRelease { release, assets } => {
            install_github(resolved, release, assets, plugins_dir, checks, observer).await?
        }
        InstallStrategy::Source {
            clone_url,
            source_ref,
            subdir,
        } => {
            let outcome = source::build_from_source(
                clone_url,
                source_ref,
                subdir.as_deref(),
                &resolved.name,
                plugins_dir,
                checks,
                observer,
            )
            .await?;
            Fetched {
                installed: outcome.installed,
                method: InstallMethod::Source,
                commit: Some(outcome.commit),
                assets: Vec::new(),
            }
        }
        InstallStrategy::Local { path } => Fetched {
            installed: source::install_from_local(
                path,
                &resolved.name,
                plugins_dir,
                checks,
                observer,
            )
            .await?,
            method: InstallMethod::Source,
            commit: None,
            assets: Vec::new(),
        },
    })
}

/// Insert `entry` for plugin `name` into the lockfile and persist it.
fn record_install(plugins_dir: &Path, name: &str, entry: LockedPlugin) -> Result<Lockfile> {
    let lockfile_path = Lockfile::lockfile_path(plugins_dir);
    let mut lockfile = Lockfile::load(&lockfile_path)?;
    lockfile.plugins.insert(name.to_string(), entry);
    lockfile.write(&lockfile_path)?;
    Ok(lockfile)
}

/// Run `work` as the progress step `step`.
fn in_step<T>(
    observer: &dyn ProgressObserver,
    step: &str,
    work: impl FnOnce() -> Result<(T, String)>,
) -> Result<T> {
    observer.step_started(step);
    match work() {
        Ok((value, detail)) => {
            observer.step_completed(step, &detail);
            Ok(value)
        }
        Err(e) => {
            observer.step_failed(step, &e.to_string());
            Err(e)
        }
    }
}

/// Download and verify the pinned archives of a registry release, stage them
/// as one plugin directory, check it, then move it into the plugins directory.
async fn install_pinned(
    resolved: &ResolvedPlugin,
    assets: &[PinnedAsset],
    file_urls: FileUrls,
    ctx: &InstallContext<'_>,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<InstalledPlugin> {
    observer.step_started(DOWNLOAD_STEP);
    let mut archives = Vec::with_capacity(assets.len());
    let mut size = 0_usize;
    for asset in assets {
        let bytes = fetch_pinned(asset, ctx.asset_mirror, file_urls, observer)
            .await
            .inspect_err(|e| observer.step_failed(DOWNLOAD_STEP, &e.to_string()))?;
        size = size.saturating_add(bytes.len());
        archives.push((asset.target, bytes));
    }
    observer.step_completed(DOWNLOAD_STEP, &format_megabytes(size));

    let staging = in_step(observer, EXTRACT_STEP, || {
        let staging = stage_archives(&archives, &resolved.name, ctx.plugins_dir)?;
        Ok((staging, String::new()))
    })?;
    staging.install(ctx.plugins_dir, checks, observer).await
}

/// Download the release assets of an `owner/repo` install (checked against
/// their `.sha256` sidecars when published), stage and check them, then move
/// the plugin into the plugins directory. Only a guest plugin takes the
/// archives of the other platforms.
async fn install_github(
    resolved: &ResolvedPlugin,
    release: &Release,
    assets: &[(Target, ReleaseAsset)],
    plugins_dir: &Path,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<Fetched> {
    let (owner, repo) = resolved
        .repository
        .split_once('/')
        .ok_or_else(|| RegistryError::GitHub("invalid repository".into()))?;
    let gh = GitHubClient::new(owner, repo)?;
    let Some(((primary_target, primary), others)) = assets.split_first() else {
        return Err(RegistryError::NoPlatformAsset {
            plugin: resolved.name.clone(),
            platform: host_label(Target::host()),
        });
    };
    let download = async |asset: &ReleaseAsset| {
        gh.download_verified(release, &asset.browser_download_url, &mut |done, total| {
            observer.download_progress(done, total, "plugin archive");
        })
        .await
    };

    observer.step_started(DOWNLOAD_STEP);
    let first = download(primary)
        .await
        .inspect_err(|e| observer.step_failed(DOWNLOAD_STEP, &e.to_string()))?;
    observer.step_completed(DOWNLOAD_STEP, &format_megabytes(first.bytes.len()));
    let mut locked = vec![LockedAsset {
        target: *primary_target,
        sha256: first.sha256,
    }];

    let mut staging = in_step(observer, EXTRACT_STEP, || {
        let staging = Staging::new(&first.bytes, &resolved.name, plugins_dir)?;
        Ok((staging, String::new()))
    })?;
    let is_guest = load_manifest(&staging.staged, checks.api_check)
        .is_ok_and(|manifest| manifest.plugin.plugin_type == PluginTypeConfig::Guest);
    if is_guest {
        for (target, asset) in others {
            let step = format!("Downloading {target} asset");
            observer.step_started(&step);
            let merged = match download(asset).await {
                Ok(other) => staging.merge(&other.bytes).map(|()| other.sha256),
                Err(e) => Err(e.into()),
            };
            let sha256 = merged.inspect_err(|e| observer.step_failed(&step, &e.to_string()))?;
            observer.step_completed(&step, "");
            locked.push(LockedAsset {
                target: *target,
                sha256,
            });
        }
    }

    Ok(Fetched {
        installed: staging.install(plugins_dir, checks, observer).await?,
        method: InstallMethod::Prebuilt,
        commit: None,
        assets: locked,
    })
}

/// The archives of one release being put together as one plugin directory,
/// inside a temporary directory of the plugins directory.
pub(crate) struct Staging {
    tmp: tempfile::TempDir,
    /// The plugin directory, named after the plugin: the entry point falls
    /// back to the directory name, so checks must see the directory as it
    /// will be installed.
    staged: PathBuf,
    /// Archives extracted so far.
    extracted: usize,
}

impl Staging {
    /// Extract the first archive of plugin `name`.
    fn new(bytes: &[u8], name: &str, plugins_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(plugins_dir)?;
        let tmp = tempfile::tempdir_in(plugins_dir)?;
        let staged = tmp.path().join(name);
        let mut staging = Self {
            tmp,
            staged,
            extracted: 0,
        };
        let extracted = staging.extract(bytes)?;
        // Later archives are merged into this one: a symlink in it would let
        // them write outside the plugins directory.
        archive_files(&extracted, Path::new(""), &mut Vec::new())?;
        std::fs::rename(extracted, &staging.staged)?;
        Ok(staging)
    }

    /// Unpack an archive into a directory of its own; returns its plugin
    /// directory.
    fn extract(&mut self, bytes: &[u8]) -> Result<PathBuf> {
        let dir = self.tmp.path().join(format!(".extract-{}", self.extracted));
        self.extracted = self.extracted.saturating_add(1);
        std::fs::create_dir(&dir)?;
        extract_tarball(bytes, &dir)?;
        find_extracted_subdir(&dir)
    }

    /// Add the files of a further archive of the same release. Its
    /// `plugin.toml` must be the staged one byte for byte, and no other file
    /// may differ from one already staged.
    fn merge(&mut self, bytes: &[u8]) -> Result<()> {
        let extracted = self.extract(bytes)?;
        let disagree = |file: &Path| RegistryError::InvalidPlugin {
            path: self.staged.clone(),
            reason: format!("archives of one release disagree on {}", file.display()),
        };
        let manifest = Path::new("plugin.toml");
        if !extracted.join(manifest).is_file() {
            return Err(disagree(manifest));
        }
        let mut files = Vec::new();
        archive_files(&extracted, Path::new(""), &mut files)?;
        for file in files {
            let (from, to) = (extracted.join(&file), self.staged.join(&file));
            match std::fs::symlink_metadata(&to) {
                Ok(meta) => {
                    if !meta.is_file() || std::fs::read(&from)? != std::fs::read(&to)? {
                        return Err(disagree(&file));
                    }
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::rename(&from, &to)?;
        }
        Ok(())
    }

    /// Check the staged plugin, prepare it, and move it into `plugins_dir`.
    async fn install(
        self,
        plugins_dir: &Path,
        checks: &StageChecks,
        observer: &dyn ProgressObserver,
    ) -> Result<InstalledPlugin> {
        let verified = in_step(observer, "Validating plugin manifest", || {
            Ok((verify_staged_plugin(&self.staged, checks)?, String::new()))
        })?;
        let pins = prepare_staged(&self.staged, &verified, observer).await?;
        let dest = plugins_dir.join(self.staged.file_name().unwrap_or_default());
        in_step(observer, "Installing to plugins directory", || {
            replace_installed(&self.staged, &dest, self.tmp.path())?;
            Ok(((), String::new()))
        })?;
        Ok(verified.into_installed(dest, pins))
    }
}

/// Regular files under `dir`, as paths relative to it. Anything that is
/// neither a file nor a directory is refused.
fn archive_files(dir: &Path, relative: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir.join(relative))? {
        let entry = entry?;
        let path = relative.join(entry.file_name());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            archive_files(dir, &path, files)?;
        } else if file_type.is_file() {
            files.push(path);
        } else {
            return Err(RegistryError::InvalidPlugin {
                path: dir.join(&path),
                reason: "archives may only hold regular files and directories".into(),
            });
        }
    }
    Ok(())
}

/// Stage the archives of one release (one per target) of plugin `name` as a
/// single plugin directory inside a temporary directory of `plugins_dir`.
pub(crate) fn stage_archives(
    archives: &[(Target, Vec<u8>)],
    name: &str,
    plugins_dir: &Path,
) -> Result<Staging> {
    let Some(((_, first), others)) = archives.split_first() else {
        return Err(RegistryError::InvalidPlugin {
            path: plugins_dir.join(name),
            reason: "the release has no archive to install".into(),
        });
    };
    let mut staging = Staging::new(first, name, plugins_dir)?;
    for (_, bytes) in others {
        staging.merge(bytes)?;
    }
    Ok(staging)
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
///
/// Files get the extraction time, not the archive's: release archives store
/// mtime 0 for reproducibility, and 1970 timestamps break tools that zip the
/// installed files, such as Ansible's `win_copy` deploying guest plugin assets
/// (ZIP cannot represent dates before 1980).
pub(crate) fn extract_tarball(bytes: &[u8], dest: &Path) -> Result<()> {
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    archive.set_preserve_mtime(false);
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
        malbox_plugin_core::manifest::parse_manifest_unchecked(&path),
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

    /// Plugin API the staged plugin targets; `None` only when the check was
    /// skipped and the API could not be read.
    pub(crate) fn api(&self) -> Option<ApiVersion> {
        self.api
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

/// Prepare a verified staged plugin for installation: report the
/// capabilities a WASM plugin is granted (installing is the consent), then
/// datasets (see [`crate::datasets::prepare`]) and the Python environment.
pub(crate) async fn prepare_staged(
    staged: &Path,
    verified: &VerifiedPlugin,
    observer: &dyn ProgressObserver,
) -> Result<Pins> {
    let manifest = verified.manifest();
    if manifest.capabilities != Capabilities::default() {
        observer.step_started(GRANT_STEP);
        observer.step_completed(GRANT_STEP, &manifest.capabilities.summary());
    }
    let pins = crate::datasets::prepare(staged, manifest, observer).await?;
    crate::python_env::provision(staged, manifest, observer).await?;
    Ok(pins)
}

/// Check a staged plugin directory before it is installed: manifest validity,
/// the name and capabilities the registry lists, the release vs manifest
/// version, and the plugin API.
pub(crate) fn verify_staged_plugin(dir: &Path, checks: &StageChecks) -> Result<VerifiedPlugin> {
    let manifest = load_manifest(dir, checks.api_check)?;
    let plugin = &manifest.plugin;
    let invalid = |reason: String| RegistryError::InvalidPlugin {
        path: dir.to_path_buf(),
        reason,
    };

    if let Some(expected) = &checks.expected_name
        && *expected != plugin.name
    {
        return Err(invalid(format!(
            "archive holds plugin '{}', expected '{expected}'",
            plugin.name
        )));
    }
    if let Some(expected) = &checks.expected_capabilities
        && *expected != ReleaseCapabilities::from(&manifest.capabilities)
    {
        return Err(invalid(
            "capabilities differ from the registry entry".to_string(),
        ));
    }

    if let Some(expected) = &checks.expected_version
        && !same_version(expected, &plugin.version)
    {
        return Err(RegistryError::VersionMismatch {
            plugin: plugin.name.clone(),
            tag_version: expected.clone(),
            manifest_version: plugin.version.clone(),
        });
    }

    // Copying and archive extraction already check all nested entries. Also
    // reject releases that omit the declared directory or supply a file.
    if let Some(assets) = manifest.assets_dir(dir) {
        source::check_assets_root(&assets).map_err(|e| {
            invalid(format!(
                "invalid assets directory {}: {e}",
                assets.display()
            ))
        })?;
    }

    let resolved = staged_api(&manifest, dir)?;
    let api = match (checks.api_check, resolved) {
        (ApiCheck::Enforce, Err(source)) => {
            return Err(RegistryError::PluginApi {
                plugin: plugin.name.clone(),
                source,
            });
        }
        (ApiCheck::Enforce, Ok(resolved)) => {
            check_compatible(resolved).map_err(|source| RegistryError::IncompatibleApi {
                plugin: plugin.name.clone(),
                version: plugin.version.clone(),
                source,
            })?;
            // Discovery rejects a connector below its own API floor.
            malbox_plugin_core::manifest::check_connector_api(&manifest)?;
            Some(resolved)
        }
        (ApiCheck::Ignore, resolved) => resolved.ok(),
    };

    Ok(VerifiedPlugin { manifest, api })
}

/// The plugin API of the staged plugin in `dir`.
///
/// A guest plugin directory may hold a binary per platform (`<name>` and
/// `<name>.exe`): each one present is read, and they must agree. A helper
/// plugin has no main binary; its manifest declares the API.
fn staged_api(
    manifest: &PluginManifest,
    dir: &Path,
) -> Result<std::result::Result<ApiVersion, PluginApiError>> {
    let declared = manifest.plugin.api;
    let entry_point = manifest.entry_point(dir);
    if manifest.plugin.plugin_type != PluginTypeConfig::Guest {
        return Ok(resolve_plugin_api(declared, &entry_point).map(|r| r.api));
    }
    if !manifest.detonation.helper.is_empty()
        && let Some(api) = declared
    {
        return Ok(Ok(api));
    }
    let linux = if entry_point.extension().is_some_and(|ext| ext == "exe") {
        entry_point.with_extension("")
    } else {
        entry_point.clone()
    };
    let mut windows = linux.clone().into_os_string();
    windows.push(".exe");
    let binaries: Vec<PathBuf> = [linux, PathBuf::from(windows)]
        .into_iter()
        .filter(|path| path.is_file())
        .collect();
    let Some((first, rest)) = binaries.split_first() else {
        return Ok(resolve_plugin_api(declared, &entry_point).map(|r| r.api));
    };
    let api = match resolve_plugin_api(declared, first) {
        Ok(resolved) => resolved.api,
        Err(e) => return Ok(Err(e)),
    };
    for other in rest {
        match resolve_plugin_api(declared, other) {
            Ok(resolved) if resolved.api == api => {}
            Ok(_) => {
                return Err(RegistryError::InvalidPlugin {
                    path: dir.to_path_buf(),
                    reason: "guest binaries target different plugin APIs".into(),
                });
            }
            Err(e) => return Ok(Err(e)),
        }
    }
    Ok(Ok(api))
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
    use super::{extract_tarball, hidden_backup_path};
    use crate::package::pack_dir;

    #[test]
    fn extracted_release_files_are_not_dated_before_1980() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let staged = tmp.path().join("staged");
        std::fs::create_dir_all(staged.join("assets")).expect("mkdir");
        std::fs::write(staged.join("assets/a.txt"), b"a").expect("write");
        let archive = tmp.path().join("p.tar.gz");
        pack_dir(&staged, "p", &archive).expect("pack");

        let out = tmp.path().join("out");
        extract_tarball(&std::fs::read(&archive).expect("read"), &out).expect("extract");

        let modified = std::fs::metadata(out.join("p/assets/a.txt"))
            .and_then(|m| m.modified())
            .expect("mtime");
        // 1980-01-01T00:00:00Z, the earliest ZIP timestamp.
        let zip_epoch = std::time::UNIX_EPOCH + std::time::Duration::from_hours(87_648);
        assert!(modified >= zip_epoch, "{modified:?}");
    }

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
