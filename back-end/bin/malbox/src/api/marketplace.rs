//! Marketplace data, read from the daemon or built from the local registries.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A plugin a registry lists.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct MarketplacePlugin {
    /// Registry listing it.
    pub registry: String,
    /// Plugin name.
    pub name: String,
    /// One-line description.
    pub description: String,
    /// `host` or `guest`.
    pub plugin_type: String,
    /// Whether the malbox project maintains it.
    pub official: bool,
    /// Who wrote it.
    pub authors: Vec<String>,
    /// SPDX license expression.
    pub license: Option<String>,
    /// Categories it is listed under.
    pub categories: Vec<String>,
    /// Search keywords.
    pub keywords: Vec<String>,
    /// Project page.
    pub homepage: Option<String>,
    /// Source repository.
    pub repository: String,
    /// Release an install would pick, if any.
    pub latest: Option<Release>,
    /// How it is installed, if it is.
    pub installed: Option<Installed>,
    /// Whether `latest` is newer than the installed release.
    pub update_available: bool,
}

/// A published release.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct Release {
    /// Version.
    pub version: String,
    /// Plugin API it was built for.
    pub api: String,
    /// `native`, `python` or `wasm`.
    pub runtime: String,
    /// `malbox-release-workflow` for verified builds, else `none`.
    pub provenance: String,
    /// Why it was withdrawn, if it was.
    pub yanked: Option<String>,
    /// Whether this malbox supports its plugin API.
    pub compatible: bool,
    /// Platforms it ships archives for.
    pub targets: Vec<String>,
    /// Whether an archive fits this host.
    pub installable: bool,
    /// What a WASM plugin is granted.
    pub capabilities: Option<Value>,
}

/// How a plugin is installed.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct Installed {
    /// Installed version.
    pub version: String,
    /// What updates follow, such as `branch main`.
    pub pin: String,
    /// `registry`, `direct` or `local`.
    pub source: String,
    /// Registry it came from.
    pub registry: Option<String>,
    /// `prebuilt` or `source`.
    pub method: String,
}

/// A plugin with its releases and dependencies.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct PluginDetail {
    /// The plugin as listed.
    pub plugin: MarketplacePlugin,
    /// Every release, newest first.
    pub releases: Vec<Release>,
    /// Plugins it works with.
    pub requires: Vec<Dependency>,
}

/// An optional dependency of a plugin.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct Dependency {
    /// Plugin name.
    pub name: String,
    /// Accepted versions.
    pub version: String,
    /// Why the installed plugins do not satisfy it, if they do not.
    pub unmet: Option<String>,
}

/// A configured registry.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct Registry {
    /// Registry name.
    pub name: String,
    /// `git` or `path`.
    pub kind: String,
    /// Repository URL or directory.
    pub location: String,
    /// Branch or revision followed.
    pub reference: Option<String>,
    /// Commit in use.
    pub rev: Option<String>,
    /// When it was fetched.
    pub fetched_at: Option<String>,
    /// Plugins it lists.
    pub plugins: usize,
    /// Why it, or some of its files, did not load.
    pub problems: Vec<String>,
}

/// What a refresh did to one registry.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct RegistryRefresh {
    /// Registry name.
    pub name: String,
    /// Commit used before.
    pub previous: Option<String>,
    /// Commit used now; absent for a directory.
    pub rev: Option<String>,
    /// Why it could not be fetched.
    pub error: Option<String>,
}
