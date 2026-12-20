use crate::catalog::{PluginRecord, ReleasePolicy};
use crate::error::{RegistryError, Result};
use crate::install::{ExistingInstall, install_resolved_plugin, load_manifest};
use crate::lockfile::{InstallMethod, InstallSource, LockedPlugin, Lockfile, PinKind};
use crate::resolve::{
    ApiCheck, InstallContext, PluginSpecifier, RefSelector, RequestedStrategy, ResolveContext,
    ResolveOptions, SpecifierSource,
};
use malbox_installer::Channel;
use malbox_installer::github::GitHubClient;
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_core::manifest::Capabilities;
use std::path::Path;

/// Whether an update proceeds only when something newer exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UpdateMode {
    /// Update only when a newer release or branch head is available.
    IfNewer,
    /// Reinstall even when already up to date (never applies to local installs).
    Force,
}

/// How [`update_plugin`] and [`check_for_update`] pick the target release.
#[derive(Debug, Clone, Copy)]
pub struct UpdateOptions {
    /// Whether to reinstall when already up to date.
    pub mode: UpdateMode,
    /// Whether release-pinned plugins may move to a pre-release
    /// ([`Channel::Nightly`], `--pre`) or only to stable releases
    /// ([`Channel::Stable`], the default).
    pub channel: Channel,
    /// Whether incompatible plugin APIs are rejected.
    pub api_check: ApiCheck,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self {
            mode: UpdateMode::IfNewer,
            channel: Channel::Stable,
            api_check: ApiCheck::default(),
        }
    }
}

/// Result of [`update_plugin`] for one plugin.
#[derive(Debug)]
pub struct UpdateOutcome {
    /// Plugin name.
    pub name: String,
    /// Version recorded before the update.
    pub old_version: String,
    /// Latest available version, or the installed one after updating.
    pub new_version: String,
    /// Whether a reinstall actually happened.
    pub updated: bool,
    /// How the update changed the plugin's `[capabilities]` grants; `None`
    /// when they are unchanged or no reinstall happened.
    pub capabilities: Option<CapabilityChange>,
}

/// A change to a WASM plugin's granted capabilities made by an update.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CapabilityChange {
    /// The plugin now holds these grants (a [`Capabilities::summary`] line).
    Granted(String),
    /// The plugin no longer declares any capabilities.
    Removed,
}

impl CapabilityChange {
    /// The change between the grants before and after a reinstall, if any.
    fn between(before: &Capabilities, after: &Capabilities) -> Option<Self> {
        if before == after {
            None
        } else if *after == Capabilities::default() {
            Some(Self::Removed)
        } else {
            Some(Self::Granted(after.summary()))
        }
    }
}

/// The installed plugin's capabilities; defaults when its manifest is
/// missing or unreadable, so any grant the new version declares is reported.
fn installed_capabilities(plugin_dir: &Path) -> Capabilities {
    load_manifest(plugin_dir, ApiCheck::Ignore).map_or_default(|m| m.capabilities)
}

/// Whether `latest` is a strictly newer semver than `current`; unparsable
/// versions never need an update.
#[must_use]
pub fn needs_update(current: &str, latest: &str) -> bool {
    let Ok(current) = semver::Version::parse(current) else {
        return false;
    };
    let Ok(latest) = semver::Version::parse(latest) else {
        return false;
    };
    latest > current
}

/// Outcome of [`check_for_update`]: what to install and whether to do so.
#[derive(Debug)]
pub struct UpdateCheck {
    /// Selector to resolve when installing the update.
    pub selector: RefSelector,
    /// Whether an update should be installed.
    pub should_update: bool,
    /// Latest available version or commit for the tracked ref.
    pub latest: String,
}

/// The GitHub owner and repository a lockfile entry was installed from.
fn owner_repo(locked: &LockedPlugin) -> Result<(&str, &str)> {
    locked
        .repository
        .split_once('/')
        .ok_or_else(|| RegistryError::GitHub(format!("invalid repository: {}", locked.repository)))
}

/// Determine whether a tracked plugin has an available update, keyed on its
/// recorded pin. Does not install anything.
///
/// A release-pinned registry plugin is checked against `record`, its entry in
/// the registry it was installed from: the newest release on
/// `options.channel` that `policy` admits and whose plugin API this host
/// supports (any API when the check is ignored). No network is used for it.
/// A release-pinned `owner/repo` install asks GitHub for the latest release.
///
/// # Errors
///
/// Returns [`RegistryError::Lockfile`] for a release-pinned registry plugin
/// without `record`, [`RegistryError::GitHub`] for a malformed repository,
/// [`RegistryError::NoCompatibleRelease`] when the registry lists releases but
/// none is compatible, and network or GitHub errors from the release or
/// branch-head lookup.
pub async fn check_for_update(
    locked: &LockedPlugin,
    record: Option<&PluginRecord>,
    policy: ReleasePolicy,
    options: UpdateOptions,
) -> Result<UpdateCheck> {
    let force = options.mode == UpdateMode::Force;

    match &locked.pin {
        PinKind::Release => {
            let latest = match (locked.source, record) {
                (InstallSource::Registry, None) => {
                    return Err(RegistryError::Lockfile(
                        "a registry plugin's lockfile entry names no registry; reinstall it"
                            .to_string(),
                    ));
                }
                (InstallSource::Registry, Some(record)) => match options.api_check {
                    ApiCheck::Enforce => record.compatible_release(options.channel, policy)?,
                    ApiCheck::Ignore => record.newest_release(options.channel, policy)?,
                }
                .version
                .to_string(),
                _ => {
                    let (owner, repo) = owner_repo(locked)?;
                    GitHubClient::new(owner, repo)?
                        .latest_release(options.channel)
                        .await?
                        .version()
                        .to_string()
                }
            };
            let should_update = force || needs_update(&locked.version, &latest);
            Ok(UpdateCheck {
                selector: release_selector(&locked.version, &latest),
                should_update,
                latest,
            })
        }
        PinKind::Branch { name } => {
            let (owner, repo) = owner_repo(locked)?;
            let clone_url = format!("https://github.com/{owner}/{repo}.git");
            let head = crate::source::remote_branch_head(&clone_url, name).await?;
            let changed = locked.commit.as_deref() != Some(head.as_str());
            Ok(UpdateCheck {
                selector: RefSelector::Branch(name.clone()),
                should_update: force || changed,
                latest: head,
            })
        }
        PinKind::Commit => {
            // Pinned to an exact commit; only a forced rebuild does anything.
            let sha = locked
                .commit
                .clone()
                .unwrap_or_else(|| locked.version.clone());
            Ok(UpdateCheck {
                selector: RefSelector::Commit(sha.clone()),
                should_update: force,
                latest: sha,
            })
        }
        PinKind::Local => Ok(UpdateCheck {
            selector: RefSelector::LatestRelease,
            should_update: false,
            latest: locked.version.clone(),
        }),
    }
}

/// Which release to install for a release-pinned plugin at `installed` when
/// the newest eligible release is `latest`: the latest release only when it is
/// newer, otherwise the installed version again, so a forced reinstall of a
/// pre-release does not switch to an older stable release.
#[must_use]
pub fn release_selector(installed: &str, latest: &str) -> RefSelector {
    if needs_update(installed, latest) {
        RefSelector::LatestRelease
    } else {
        RefSelector::Release(installed.to_string())
    }
}

/// Check plugin `name` for an update and reinstall it from the same source,
/// registry and install method when one is available or `options.mode`
/// forces it. The caller holds the [install lock](crate::lock).
///
/// # Errors
///
/// Returns [`RegistryError::NotInstalled`] if `name` is not in the lockfile,
/// [`RegistryError::InvalidPlugin`] for local installs that need reinstalling,
/// [`RegistryError::UnknownRegistry`] or [`RegistryError::PluginNotFound`]
/// when the registry the plugin came from no longer lists it, and any error
/// from [`check_for_update`], resolution or installation (including API
/// compatibility failures).
pub async fn update_plugin(
    name: &str,
    lockfile: &Lockfile,
    rctx: &ResolveContext<'_>,
    ictx: &InstallContext<'_>,
    options: UpdateOptions,
    observer: &dyn ProgressObserver,
) -> Result<UpdateOutcome> {
    let locked = lockfile
        .plugins
        .get(name)
        .ok_or_else(|| RegistryError::NotInstalled(name.to_string()))?;
    let registry = locked.registry.as_ref().map(|r| r.name.clone());

    let record = match (locked.source, &locked.pin, &registry) {
        (InstallSource::Registry, PinKind::Release, Some(registry)) => {
            Some(rctx.registries.find(name, Some(registry))?.1)
        }
        _ => None,
    };
    let policy = ReleasePolicy {
        require_verified: rctx.require_verified,
    };

    let check = check_for_update(locked, record, policy, options).await?;
    if !check.should_update {
        return Ok(UpdateOutcome {
            name: name.to_string(),
            old_version: locked.version.clone(),
            new_version: check.latest,
            updated: false,
            capabilities: None,
        });
    }

    let strategy = match locked.install_method {
        InstallMethod::Prebuilt => RequestedStrategy::PrebuiltOnly,
        InstallMethod::Source => RequestedStrategy::SourceOnly,
    };

    let specifier = PluginSpecifier {
        name: name.to_string(),
        selector: check.selector,
        registry,
        source: match locked.source {
            InstallSource::Registry => SpecifierSource::Registry,
            InstallSource::Direct => {
                let (owner, repo) = owner_repo(locked)?;
                SpecifierSource::Direct {
                    owner: owner.to_string(),
                    repo: repo.to_string(),
                    subdir: locked.subdir.clone(),
                }
            }
            // The CLI skips local plugins before calling update; defensive guard.
            InstallSource::Local => {
                return Err(RegistryError::InvalidPlugin {
                    path: std::path::PathBuf::from(locked.path.clone().unwrap_or_default()),
                    reason: "local plugins cannot be updated; reinstall from the source path"
                        .into(),
                });
            }
        },
    };

    let resolve_options = ResolveOptions {
        strategy,
        channel: options.channel,
        api_check: options.api_check,
    };
    let resolved = crate::install::resolve_plugin(&specifier, rctx, resolve_options).await?;
    let old_version = locked.version.clone();
    let new_version = resolved.version.clone();
    let install_dir = ictx.plugins_dir.join(name);
    let before = installed_capabilities(&install_dir);

    install_resolved_plugin(
        resolved,
        ictx,
        ExistingInstall::Replace,
        options.api_check,
        observer,
    )
    .await?;

    Ok(UpdateOutcome {
        name: name.to_string(),
        old_version,
        new_version,
        updated: true,
        capabilities: CapabilityChange::between(&before, &installed_capabilities(&install_dir)),
    })
}
