use crate::client::Cache;
use crate::index::{Dependency, PluginMetadata};
use crate::lockfile::{InstallSource, Lockfile, PinKind};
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
    /// The lockfile or a cached metadata file could not be read or parsed, so
    /// its dependencies were not checked.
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
            Self::Unreadable { path, reason } => write!(
                f,
                "cannot check plugin dependencies using {}: {reason}",
                path.display()
            ),
        }
    }
}

/// Unmet registry dependencies of installed plugins, using only cached
/// metadata (no network). Plugins with no cached metadata are skipped;
/// unreadable lockfiles and metadata are reported as issues. Sorted by plugin.
#[must_use]
pub fn check_startup_deps(plugins_dir: &Path, cache_dir: &Path) -> Vec<StartupDepIssue> {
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

    let cache = Cache::new(cache_dir.to_path_buf());
    let mut registry_plugins: Vec<&String> = lockfile
        .plugins
        .iter()
        .filter(|(_, plugin)| matches!(plugin.source, InstallSource::Registry))
        .map(|(name, _)| name)
        .collect();
    registry_plugins.sort();

    let mut issues = Vec::new();
    for name in registry_plugins {
        let key = format!("plugins/{name}.json");
        let unreadable = |reason: String| StartupDepIssue::Unreadable {
            path: cache_dir.join(&key),
            reason,
        };
        let bytes = match cache.read(&key) {
            Ok(Some((bytes, _))) => bytes,
            Ok(None) => continue,
            Err(e) => {
                issues.push(unreadable(e.to_string()));
                continue;
            }
        };
        let metadata = match PluginMetadata::from_json(&bytes, name) {
            Ok(metadata) => metadata,
            Err(e) => {
                issues.push(unreadable(e.to_string()));
                continue;
            }
        };
        issues.extend(
            check_soft_deps(&metadata.requires, &lockfile)
                .into_iter()
                .map(|dependency| StartupDepIssue::Unmet {
                    plugin: name.clone(),
                    dependency,
                }),
        );
    }
    issues
}
