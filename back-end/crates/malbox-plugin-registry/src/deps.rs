use crate::catalog::Dependency;
use crate::lockfile::{InstallSource, Lockfile, PinKind};
use crate::registries::RegistrySet;
use std::fmt;
use std::path::{Path, PathBuf};

/// Why a declared registry dependency is not satisfied.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnmetReason {
    /// The dependency is not installed.
    Missing,
    /// The installed version does not satisfy the requirement.
    VersionMismatch {
        /// Installed version.
        installed: semver::Version,
    },
    /// The installed plugin has no release version to check (a branch or
    /// commit pin, or a non-semver version).
    UnknownVersion {
        /// What is installed, e.g. `branch main`.
        installed: String,
    },
}

impl fmt::Display for UnmetReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(f, "not installed"),
            Self::VersionMismatch { installed } => {
                write!(f, "installed version {installed} does not satisfy it")
            }
            Self::UnknownVersion { installed } => write!(
                f,
                "installed {installed} is not a release version, so it cannot be checked"
            ),
        }
    }
}

/// A declared registry dependency the installed plugins do not satisfy.
#[derive(Debug, Clone)]
pub struct UnmetDependency {
    /// The dependency as declared in registry metadata.
    pub dependency: Dependency,
    /// Why it is unmet.
    pub reason: UnmetReason,
}

impl fmt::Display for UnmetDependency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}: {}",
            self.dependency.name, self.dependency.version, self.reason
        )
    }
}

/// Why `dep` is unmet by the plugins in `lockfile`, or `None` when satisfied.
#[must_use]
pub fn unmet_reason(dep: &Dependency, lockfile: &Lockfile) -> Option<UnmetReason> {
    let Some(locked) = lockfile.plugins.get(&dep.name) else {
        return Some(UnmetReason::Missing);
    };
    let unknown = || UnmetReason::UnknownVersion {
        installed: locked.pin.label(&locked.version),
    };
    if matches!(locked.pin, PinKind::Branch { .. } | PinKind::Commit) {
        return Some(unknown());
    }
    match semver::Version::parse(&locked.version) {
        Ok(installed) if dep.version.matches(&installed) => None,
        Ok(installed) => Some(UnmetReason::VersionMismatch { installed }),
        Err(_) => Some(unknown()),
    }
}

/// The dependencies in `requires` that `lockfile` does not satisfy, in order.
#[must_use]
pub fn check_soft_deps(requires: &[Dependency], lockfile: &Lockfile) -> Vec<UnmetDependency> {
    requires
        .iter()
        .filter_map(|dep| {
            unmet_reason(dep, lockfile).map(|reason| UnmetDependency {
                dependency: dep.clone(),
                reason,
            })
        })
        .collect()
}

/// A problem found by [`check_startup_deps`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum StartupDepIssue {
    /// An installed registry plugin declares a dependency that is unmet.
    Unmet {
        /// Installed plugin that declares the dependency.
        plugin: String,
        /// The unmet dependency.
        dependency: UnmetDependency,
    },
    /// The installed version of a registry plugin was withdrawn.
    Yanked {
        /// Installed plugin.
        plugin: String,
        /// Installed version.
        version: String,
        /// Why the release was withdrawn.
        reason: String,
    },
    /// The lockfile could not be read or parsed, so nothing was checked.
    Unreadable {
        /// File that could not be used.
        path: PathBuf,
        /// Why it could not be used.
        reason: String,
    },
}

impl fmt::Display for StartupDepIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unmet { plugin, dependency } => {
                write!(f, "plugin '{plugin}' requires {dependency}")
            }
            Self::Yanked {
                plugin,
                version,
                reason,
            } => write!(
                f,
                "{plugin} {version} was yanked from its registry: {reason}"
            ),
            Self::Unreadable { path, reason } => write!(
                f,
                "cannot check plugin dependencies using {}: {reason}",
                path.display()
            ),
        }
    }
}

/// Unmet registry dependencies and yanked versions of installed registry
/// plugins, judged by the loaded `registries` (no network). A plugin whose
/// registry is not loaded, or no longer lists it, is skipped; an unreadable
/// lockfile is reported as the only issue. Sorted by plugin.
#[must_use]
pub fn check_startup_deps(plugins_dir: &Path, registries: &RegistrySet) -> Vec<StartupDepIssue> {
    let lockfile_path = Lockfile::lockfile_path(plugins_dir);
    let lockfile = match Lockfile::load(&lockfile_path) {
        Ok(lockfile) => lockfile,
        Err(e) => {
            return vec![StartupDepIssue::Unreadable {
                path: lockfile_path,
                reason: e.to_string(),
            }];
        }
    };

    let mut registry_plugins: Vec<_> = lockfile
        .plugins
        .iter()
        .filter(|(_, plugin)| plugin.source == InstallSource::Registry)
        .collect();
    registry_plugins.sort_by_key(|(name, _)| name.as_str());

    let mut issues = Vec::new();
    for (name, locked) in registry_plugins {
        let Some(record) = locked
            .registry
            .as_ref()
            .and_then(|registry| registries.get(&registry.name))
            .and_then(|registry| registry.catalog.plugins.get(name))
        else {
            continue;
        };
        if locked.pin == PinKind::Release
            && let Ok(version) = semver::Version::parse(&locked.version)
            && let Some(reason) = record.release(&version).and_then(|r| r.yanked.clone())
        {
            issues.push(StartupDepIssue::Yanked {
                plugin: name.clone(),
                version: locked.version.clone(),
                reason,
            });
        }
        issues.extend(
            check_soft_deps(&record.requires, &lockfile)
                .into_iter()
                .map(|dependency| StartupDepIssue::Unmet {
                    plugin: name.clone(),
                    dependency,
                }),
        );
    }
    issues
}
