use crate::client::RegistryClient;
use crate::error::{RegistryError, Result};
use crate::index::PluginMetadata;
use crate::install::{ExistingInstall, install_resolved_plugin, load_manifest};
use crate::lockfile::{InstallMethod, InstallSource, LockedPlugin, Lockfile, PinKind};
use crate::resolve::{
    ApiCheck, Platform, PluginSpecifier, RefSelector, RequestedStrategy, ResolveOptions,
    SpecifierSource,
};
use malbox_installer::Channel;
use malbox_installer::github::GitHubClient;
use malbox_installer::progress::NullObserver;
use malbox_plugin_manifest::Capabilities;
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

/// Determine whether a tracked plugin has an available update, keyed on its
/// recorded pin. Does not install anything.
///
/// For release pins, `metadata` (registry plugins only) narrows the latest
/// release to the newest one on `options.channel` with a compatible plugin
/// API, unless the API check is ignored.
///
/// # Errors
///
/// Returns [`RegistryError::GitHub`] for a malformed repository,
/// [`RegistryError::NoCompatibleRelease`] when the registry lists releases but
/// none is compatible, and network or GitHub errors from the release or
/// branch-head lookup.
pub async fn check_for_update(
    locked: &LockedPlugin,
    metadata: Option<&PluginMetadata>,
    options: UpdateOptions,
) -> Result<UpdateCheck> {
    let force = options.mode == UpdateMode::Force;

    let (owner, repo) = locked.repository.split_once('/').ok_or_else(|| {
        RegistryError::GitHub(format!("invalid repository: {}", locked.repository))
    })?;
    let clone_url = format!("https://github.com/{owner}/{repo}.git");

    match &locked.pin {
        PinKind::Release => {
            let latest = match (options.api_check, metadata) {
                (ApiCheck::Enforce, Some(meta)) => meta
                    .compatible_release(options.channel)?
                    .version
                    .to_string(),
                _ => GitHubClient::new(owner, repo)?
                    .latest_release(options.channel)
                    .await?
                    .version()
                    .to_string(),
            };
            let should_update = force || needs_update(&locked.version, &latest);
            Ok(UpdateCheck {
                selector: release_selector(&locked.version, &latest),
                should_update,
                latest,
            })
        }
        PinKind::Branch { name } => {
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

/// Check plugin `name` for an update and reinstall it from the same source and
/// install method when one is available or `options.mode` forces it.
///
/// # Errors
///
/// Returns [`RegistryError::NotInstalled`] if `name` is not in the lockfile,
/// [`RegistryError::InvalidPlugin`] for local installs that need reinstalling,
/// and any error from fetching registry metadata, [`check_for_update`],
/// resolution or installation (including API compatibility failures).
pub async fn update_plugin(
    name: &str,
    lockfile: &Lockfile,
    registry_client: &RegistryClient,
    plugins_dir: &Path,
    platform: &Platform,
    options: UpdateOptions,
) -> Result<UpdateOutcome> {
    let locked = lockfile
        .plugins
        .get(name)
        .ok_or_else(|| RegistryError::NotInstalled(name.to_string()))?;

    let (owner, repo) = locked.repository.split_once('/').ok_or_else(|| {
        RegistryError::GitHub(format!("invalid repository: {}", locked.repository))
    })?;

    let metadata = match (&locked.source, &locked.pin) {
        (InstallSource::Registry, PinKind::Release) => {
            Some(registry_client.fetch_plugin_metadata(name).await?)
        }
        _ => None,
    };

    let check = check_for_update(locked, metadata.as_ref(), options).await?;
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
        source: match locked.source {
            InstallSource::Registry => SpecifierSource::Registry,
            InstallSource::Direct => SpecifierSource::Direct {
                owner: owner.to_string(),
                repo: repo.to_string(),
            },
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
    let resolved =
        crate::install::resolve_plugin(&specifier, registry_client, platform, resolve_options)
            .await?;
    let old_version = locked.version.clone();
    let new_version = resolved.version.clone();
    let install_dir = plugins_dir.join(name);
    let before = installed_capabilities(&install_dir);

    install_resolved_plugin(
        resolved,
        plugins_dir,
        ExistingInstall::Replace,
        options.api_check,
        &NullObserver,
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
