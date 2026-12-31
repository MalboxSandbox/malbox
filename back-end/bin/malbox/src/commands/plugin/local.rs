//! Plugins on this host, without a daemon: the `--local` half of `malbox plugin`.

pub(super) mod install;
pub(super) mod update;

use super::market::{self, Filter, InstallRecord, InstallState, LoadedPlugin};
use crate::api::marketplace::{
    Dependency, Installed, MarketplacePlugin, PluginDetail, Registry, RegistryRefresh, Release,
};
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format;
use crate::utils::install_renderer::InstallRenderer;
use clap::Args;
use malbox_config::PluginsConfig;
use malbox_installer::Channel;
use malbox_plugin_core::api::{ApiVersion, check_compatible};
use malbox_plugin_core::manifest::{PluginManifest, PluginTypeConfig, parse_manifest};
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::catalog::{
    PluginRecord, ReleaseCapabilities, ReleasePolicy, ReleaseRecord,
};
use malbox_plugin_registry::deps::unmet_reason;
use malbox_plugin_registry::lock::{self, InstallLock};
use malbox_plugin_registry::lockfile::{InstallSource, LockedPlugin, Lockfile, PinKind};
use malbox_plugin_registry::maintain::{MirrorScope, mirror_assets};
use malbox_plugin_registry::registries::{
    LoadedRegistry, RefreshMode, RegistrySet, Rollback, SourceKind, refresh,
};
use malbox_plugin_registry::remove::remove_plugin;
use malbox_plugin_registry::resolve::{ApiCheck, InstallContext, ResolveContext};
use malbox_plugin_registry::target::Target;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

/// Release selection flags shared by `install` and `update`.
#[derive(Args)]
pub(crate) struct ReleaseFlags {
    /// Consider pre-releases when picking the latest release
    #[arg(long)]
    pre: bool,

    /// Install even if the plugin targets a plugin API this malbox does not support
    #[arg(long)]
    ignore_api: bool,
}

impl ReleaseFlags {
    /// Release channel the latest release is picked from.
    pub(crate) fn channel(&self) -> Channel {
        if self.pre {
            Channel::Nightly
        } else {
            Channel::Stable
        }
    }

    /// Whether plugin API compatibility is enforced.
    pub(crate) fn api_check(&self) -> ApiCheck {
        if self.ignore_api {
            ApiCheck::Ignore
        } else {
            ApiCheck::Enforce
        }
    }
}

/// The configured refresh policy: fetch registries older than
/// `registry_refresh_secs`, or with it at 0 only those never fetched.
pub(crate) fn refresh_mode(cfg: &PluginsConfig) -> RefreshMode {
    RefreshMode::IfStale(match cfg.registry_refresh_secs {
        0 => Duration::MAX,
        secs => Duration::from_secs(secs),
    })
}

/// `CliError` of a registry failure.
#[expect(
    clippy::needless_pass_by_value,
    reason = "used as `map_err(failed)`, which passes the error by value"
)]
pub(crate) fn failed(e: RegistryError) -> CliError {
    CliError::CommandFailed(e.to_string())
}

/// Load the configured registries, fetching them as `mode` asks, and print
/// why any of them is missing, stale or incomplete.
pub(crate) async fn open_registries(cfg: &PluginsConfig, mode: RefreshMode) -> Result<RegistrySet> {
    let set = RegistrySet::open(&cfg.effective_registries(), &cfg.registry_cache_dir, mode)
        .await
        .map_err(failed)?;
    for warning in &set.warnings {
        format::warn(warning);
    }
    Ok(set)
}

/// What installs and updates resolve against and install into.
pub(crate) fn contexts<'a>(
    cfg: &'a PluginsConfig,
    set: &'a RegistrySet,
) -> (ResolveContext<'a>, InstallContext<'a>) {
    (
        ResolveContext {
            registries: set,
            host: Target::host(),
            allow_direct: cfg.allow_direct,
            require_verified: cfg.require_verified_build,
        },
        InstallContext {
            plugins_dir: &cfg.directory,
            asset_mirror: cfg.asset_mirror.as_deref(),
        },
    )
}

/// Take the install lock of `plugins_dir`, saying so when another plugin
/// operation (a CLI command or the daemon) holds it.
pub(crate) fn hold_install_lock(plugins_dir: &Path) -> Result<InstallLock> {
    if let Some(held) = lock::try_acquire(plugins_dir).map_err(failed)? {
        return Ok(held);
    }
    format::note("Waiting for another plugin operation");
    lock::acquire(plugins_dir).map_err(failed)
}

/// Display label for a recorded plugin API: the version, flagged when this
/// malbox cannot load it, or `unknown` when none was recorded.
pub(crate) fn api_label(api: Option<ApiVersion>) -> String {
    match api {
        None => "unknown".to_string(),
        Some(api) if check_compatible(api).is_ok() => api.to_string(),
        Some(api) => format!("{api} (incompatible)"),
    }
}

/// Asks whether to reinstall something already present. Unlike
/// [`Context::confirm`], "no" is an answer the caller acts on, and also the
/// one without a terminal, so a scripted run never silently rebuilds. Callers
/// skip this when `--force` or `-y` was given.
fn confirm_reinstall(prompt: &str) -> bool {
    std::io::stdin().is_terminal()
        && std::io::stderr().is_terminal()
        && dialoguer::Confirm::with_theme(&format::malbox_theme())
            .with_prompt(prompt)
            .default(false)
            .interact()
            .unwrap_or(false)
}

/// The `[plugins]` configuration; the defaults when no configuration exists.
pub(crate) async fn load_plugin_config() -> Result<PluginsConfig> {
    match malbox_config::load_config().await {
        Ok(config) => Ok(config.plugins.clone()),
        Err(malbox_config::ConfigError::NotFound) => Ok(PluginsConfig::default()),
        Err(e) => Err(e.into()),
    }
}

fn read_lockfile(plugins_dir: &Path) -> Result<Lockfile> {
    Lockfile::load(&Lockfile::lockfile_path(plugins_dir)).map_err(failed)
}

/// When the registries are fetched before they are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fetch {
    /// Those older than `registry_refresh_secs`.
    IfStale,
    /// None; they are used as last fetched.
    Never,
}

impl Fetch {
    fn mode(self, cfg: &PluginsConfig) -> RefreshMode {
        match self {
            Self::IfStale => refresh_mode(cfg),
            Self::Never => RefreshMode::Offline,
        }
    }
}

/// The marketplace as this host's registries list it.
pub(super) async fn marketplace(
    fetch: Fetch,
    filter: &Filter,
) -> Result<(Vec<MarketplacePlugin>, Vec<Registry>)> {
    let cfg = load_plugin_config().await?;
    let set = open_registries(&cfg, fetch.mode(&cfg)).await?;
    let lockfile = read_lockfile(&cfg.directory)?;
    let mut plugins = Vec::new();
    for registry in &set.registries {
        if filter
            .registry
            .as_ref()
            .is_some_and(|r| *r != registry.name)
        {
            continue;
        }
        let query = filter.query.as_deref().unwrap_or_default();
        plugins.extend(
            registry
                .catalog
                .search(query)
                .into_iter()
                .map(|record| listed(&cfg, &set, registry, record, &lockfile))
                .filter(|p| filter.kind.is_none_or(|kind| kind == p.plugin_type))
                .filter(|p| filter.admits(InstallState::of(p))),
        );
    }
    // open_registries already printed what is wrong with them.
    let registries = set.registries.iter().map(registry_view).collect();
    Ok((plugins, registries))
}

/// Text of a value the registry crate serializes as a string.
fn wire(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text,
        _ => "?".into(),
    }
}

fn type_name(kind: PluginTypeConfig) -> String {
    match kind {
        PluginTypeConfig::Host => "host",
        PluginTypeConfig::Guest => "guest",
    }
    .into()
}

fn release_view(record: &PluginRecord, release: &ReleaseRecord) -> Release {
    Release {
        version: release.version.to_string(),
        api: release.api.to_string(),
        runtime: wire(&release.runtime),
        provenance: wire(&release.provenance),
        yanked: release.yanked.clone(),
        compatible: check_compatible(release.api).is_ok(),
        targets: release
            .assets
            .iter()
            .map(|a| a.target.to_string())
            .collect(),
        installable: !release
            .prebuilt_assets(record.plugin_type, Target::host())
            .is_empty(),
        capabilities: release
            .capabilities
            .as_ref()
            .and_then(|c| serde_json::to_value(c).ok()),
    }
}

/// `record` as the marketplace lists it. An installed plugin belongs to the
/// registry its lockfile entry names; one installed from a repository or a
/// directory is shown on the first registry listing its name.
fn listed(
    cfg: &PluginsConfig,
    set: &RegistrySet,
    registry: &LoadedRegistry,
    record: &PluginRecord,
    lockfile: &Lockfile,
) -> MarketplacePlugin {
    let policy = ReleasePolicy {
        require_verified: cfg.require_verified_build,
    };
    let compatible = record.compatible_release(Channel::Stable, policy).ok();
    let latest = compatible.or_else(|| record.newest_release(Channel::Stable, policy).ok());
    let locked = lockfile.plugins.get(&record.name).filter(|locked| {
        match (locked.source, &locked.registry) {
            (InstallSource::Registry, from) => {
                from.as_ref().is_some_and(|from| from.name == registry.name)
            }
            _ => set
                .registries
                .iter()
                .find(|r| r.catalog.plugins.contains_key(&record.name))
                .is_some_and(|first| first.name == registry.name),
        }
    });
    let update_available = locked
        .filter(|l| l.source == InstallSource::Registry && l.pin == PinKind::Release)
        .zip(compatible)
        .is_some_and(|(locked, newest)| is_newer(&newest.version, &locked.version));
    MarketplacePlugin {
        registry: registry.name.clone(),
        name: record.name.clone(),
        description: record.description.clone(),
        plugin_type: type_name(record.plugin_type),
        official: record.official,
        authors: record.authors.clone(),
        license: record.license.clone(),
        categories: record.categories.clone(),
        keywords: record.keywords.clone(),
        homepage: record.homepage.clone(),
        repository: record.repository.clone(),
        latest: latest.map(|release| release_view(record, release)),
        installed: locked.map(|locked| Installed {
            version: locked.version.clone(),
            pin: locked.pin.label(&locked.version),
            source: wire(&locked.source),
            registry: locked.registry.as_ref().map(|r| r.name.clone()),
            method: wire(&locked.install_method),
        }),
        update_available,
    }
}

/// Whether `newest` is above the version `installed` spells.
fn is_newer<V: FromStr + PartialOrd>(newest: &V, installed: &str) -> bool {
    installed
        .parse::<V>()
        .is_ok_and(|installed| *newest > installed)
}

fn registry_view(registry: &LoadedRegistry) -> Registry {
    let (kind, location, reference) = match &registry.kind {
        SourceKind::Git { url, reference } => ("git", without_userinfo(url), Some(reference)),
        SourceKind::Path { path } => ("path", path.display().to_string(), None),
        _ => ("unknown", String::new(), None),
    };
    Registry {
        name: registry.name.clone(),
        kind: kind.into(),
        location,
        reference: reference.cloned(),
        rev: registry.rev.clone(),
        fetched_at: registry.fetched_at.map(|at| at.to_rfc3339()),
        plugins: registry.catalog.plugins.len(),
        problems: Vec::new(),
    }
}

/// `url` without a user and password, which may hold an access token.
fn without_userinfo(url: &str) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(url) else {
        return url.to_owned();
    };
    if parsed.username().is_empty() && parsed.password().is_none() {
        return url.to_owned();
    }
    // Both only fail for URLs without a host, which hold no user either.
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.into()
}

/// An installed plugin from its lockfile entry and `plugin.toml`.
fn installed_view(
    name: &str,
    locked: Option<&LockedPlugin>,
    manifest: Option<&PluginManifest>,
) -> LoadedPlugin {
    LoadedPlugin {
        name: name.to_owned(),
        version: locked
            .map(|l| l.version.clone())
            .or_else(|| manifest.map(|m| m.plugin.version.clone()))
            .unwrap_or_else(|| "?".into()),
        plugin_type: manifest.map_or_else(|| "?".into(), |m| type_name(m.plugin.plugin_type)),
        description: manifest.and_then(|m| m.plugin.description.clone()),
        api: locked.and_then(|l| l.api).map(|api| api.to_string()),
        runtime: None,
        capabilities: manifest
            .filter(|m| m.is_wasm())
            .and_then(|m| serde_json::to_value(ReleaseCapabilities::from(&m.capabilities)).ok()),
        parameters: BTreeMap::new(),
        install: locked.map(|l| InstallRecord {
            pin: l.pin.label(&l.version),
            source: match &l.registry {
                Some(registry) => registry.name.clone(),
                None => wire(&l.source),
            },
            installed_at: l.installed_at.clone(),
            commit: l.commit.clone(),
            compatible: l.api.is_none_or(|api| check_compatible(api).is_ok()),
        }),
    }
}

fn read_manifest(plugins_dir: &Path, name: &str) -> Option<PluginManifest> {
    parse_manifest(&plugins_dir.join(name).join("plugin.toml")).ok()
}

/// `malbox plugin list --local`.
pub(super) async fn list(ctx: &Context, kind: Option<&str>) -> Result<()> {
    let cfg = load_plugin_config().await?;
    let lockfile = read_lockfile(&cfg.directory)?;
    let mut names: Vec<String> = lockfile.plugins.keys().cloned().collect();
    names.extend(lockfile.untracked_plugins(&cfg.directory).map_err(failed)?);
    names.sort_unstable();
    let plugins: Vec<LoadedPlugin> = names
        .iter()
        .map(|name| {
            let manifest = read_manifest(&cfg.directory, name);
            installed_view(name, lockfile.plugins.get(name), manifest.as_ref())
        })
        .filter(|p| kind.is_none_or(|kind| kind == p.plugin_type))
        .collect();
    if ctx.json() {
        return print_json(&plugins);
    }
    market::print_loaded(&plugins);
    Ok(())
}

/// `malbox plugin show --local`.
pub(super) async fn show(
    ctx: &Context,
    name: &str,
    registry: Option<&str>,
    fetch: Fetch,
) -> Result<()> {
    let cfg = load_plugin_config().await?;
    let set = open_registries(&cfg, fetch.mode(&cfg)).await?;
    let lockfile = read_lockfile(&cfg.directory)?;
    let details: Vec<PluginDetail> = set
        .registries
        .iter()
        .filter(|r| registry.is_none_or(|name| name == r.name))
        .filter_map(|r| Some((r, r.catalog.plugins.get(name)?)))
        .map(|(r, record)| PluginDetail {
            plugin: listed(&cfg, &set, r, record, &lockfile),
            releases: record
                .releases
                .iter()
                .map(|release| release_view(record, release))
                .collect(),
            requires: record
                .requires
                .iter()
                .map(|dep| Dependency {
                    name: dep.name.clone(),
                    version: dep.version.to_string(),
                    unmet: unmet_reason(dep, &lockfile).map(|reason| reason.to_string()),
                })
                .collect(),
        })
        .collect();
    let locked = lockfile.plugins.get(name);
    let manifest = read_manifest(&cfg.directory, name);
    let installed = (locked.is_some() || manifest.is_some())
        .then(|| installed_view(name, locked, manifest.as_ref()));
    if installed.is_none() && details.is_empty() {
        return Err(CliError::NotFound(format!(
            "no installed or marketplace plugin is named '{name}'"
        )));
    }
    if ctx.json() {
        return print_json(&json!({ "installed": installed, "marketplace": details }));
    }
    market::plugin_page(name, installed.as_ref(), &details).print();
    Ok(())
}

/// `malbox plugin remove --local`.
pub(super) async fn remove(ctx: &Context, names: &[String]) -> Result<()> {
    let cfg = load_plugin_config().await?;
    let _lock = hold_install_lock(&cfg.directory)?;
    for name in names {
        remove_plugin(name, &cfg.directory).map_err(failed)?;
        ctx.done(format!("{name} removed"));
    }
    Ok(())
}

/// `malbox plugin registry list --local`.
pub(super) async fn registries() -> Result<Vec<Registry>> {
    let cfg = load_plugin_config().await?;
    let set = open_registries(&cfg, RefreshMode::Offline).await?;
    Ok(set.registries.iter().map(registry_view).collect())
}

/// `malbox plugin registry refresh --local`.
pub(super) async fn refresh_registries(
    name: Option<&str>,
    rollback: Rollback,
) -> Result<Vec<RegistryRefresh>> {
    let cfg = load_plugin_config().await?;
    let sources = cfg.effective_registries();
    let reports = refresh(&sources, &cfg.registry_cache_dir, name, rollback).await;
    Ok(reports
        .into_iter()
        .map(|r| RegistryRefresh {
            name: r.name,
            previous: r.previous,
            rev: r.rev,
            error: r.error,
        })
        .collect())
}

/// `malbox plugin registry mirror`.
pub(super) async fn mirror(ctx: &Context, dir: &Path, scope: MirrorScope) -> Result<()> {
    let cfg = load_plugin_config().await?;
    let set = open_registries(&cfg, refresh_mode(&cfg)).await?;
    let renderer =
        InstallRenderer::new(format!("Mirroring release archives into {}", dir.display()));
    let written = mirror_assets(&set, dir, scope, &renderer)
        .await
        .map_err(failed)?;
    if ctx.json() {
        return print_json(&json!({ "written": written, "directory": dir }));
    }
    format::success(format!("{written} archives written to {}", dir.display()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_urls_lose_their_credentials() {
        assert_eq!(
            without_userinfo("https://user:token@git.example/r.git"),
            "https://git.example/r.git"
        );
        for kept in ["https://git.example/r.git", "git@git.example:r.git"] {
            assert_eq!(without_userinfo(kept), kept);
        }
    }
}
