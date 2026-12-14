mod info;
mod install;
mod list;
mod package;
mod registry;
mod remove;
mod search;
mod update;
mod verify;

use clap::{Args, Parser, Subcommand};
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::CliError;
use malbox_cli_common::error::Result;
use malbox_cli_common::utils::format::Brand;
use malbox_config::PluginsConfig;
use malbox_installer::Channel;
use malbox_plugin_manifest::api::{ApiVersion, check_compatible};
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::lock::{self, InstallLock};
use malbox_plugin_registry::registries::{RefreshMode, RegistrySet};
use malbox_plugin_registry::resolve::{ApiCheck, InstallContext, ResolveContext};
use malbox_plugin_registry::target::Target;
use std::path::Path;
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Manage installed plugins on this host")]
pub(crate) struct PluginCommand {
    #[command(subcommand)]
    command: PluginCommands,
}

#[derive(Subcommand)]
enum PluginCommands {
    /// Install a plugin from the registry or a GitHub repository
    Install(install::InstallCommand),
    /// Remove an installed plugin
    Remove(remove::RemoveCommand),
    /// List installed plugins
    List(list::ListCommand),
    /// Search the plugin registry
    Search(search::SearchCommand),
    /// Show detailed information about a plugin
    Info(info::InfoCommand),
    /// Update installed plugins to their latest versions
    Update(update::UpdateCommand),
    /// Check a plugin directory or release archive against this malbox's plugin API
    Verify(verify::VerifyCommand),
    /// Build and package a plugin into release archives
    Package(package::PackageCommand),
    /// Manage plugin registries
    Registry(registry::RegistryCommand),
}

impl Command for PluginCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            PluginCommands::Install(cmd) => cmd.execute(ctx).await,
            PluginCommands::Remove(cmd) => cmd.execute(ctx).await,
            PluginCommands::List(cmd) => cmd.execute(ctx).await,
            PluginCommands::Search(cmd) => cmd.execute(ctx).await,
            PluginCommands::Info(cmd) => cmd.execute(ctx).await,
            PluginCommands::Update(cmd) => cmd.execute(ctx).await,
            PluginCommands::Verify(cmd) => cmd.execute(ctx).await,
            PluginCommands::Package(cmd) => cmd.execute(ctx).await,
            PluginCommands::Registry(cmd) => cmd.execute(ctx).await,
        }
    }
}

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

/// `--offline`, for commands that read the plugin registries.
#[derive(Args)]
pub(crate) struct OfflineFlag {
    /// Use the registries as last fetched; never fetch them
    #[arg(long)]
    pub(crate) offline: bool,
}

impl OfflineFlag {
    /// When the registries are fetched before they are read.
    pub(crate) fn mode(&self, cfg: &PluginsConfig) -> RefreshMode {
        if self.offline {
            RefreshMode::Offline
        } else {
            refresh_mode(cfg)
        }
    }
}

/// Registry flags of commands that look one plugin up.
#[derive(Args)]
pub(crate) struct RegistryFlags {
    /// Registry to look the plugin up in, when several list it
    #[arg(long, value_name = "NAME")]
    pub(crate) registry: Option<String>,

    #[command(flatten)]
    pub(crate) offline: OfflineFlag,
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
    let warn = Brand::warning();
    for warning in &set.warnings {
        eprintln!("  {} {warning}", warn.apply_to("\u{26a0}"));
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
    println!("  \u{25b8} Waiting for another plugin operation...");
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

/// Interactive yes/no for reinstalling something already present. Unlike the
/// shared `format::confirm`, a non-interactive terminal defaults to No so a
/// scripted run never silently rebuilds. Callers skip this when `--force`/`-y`
/// was given.
pub(crate) fn confirm_reinstall(prompt: &str) -> bool {
    use std::io::IsTerminal;
    if !std::io::stderr().is_terminal() {
        return false;
    }
    dialoguer::Confirm::with_theme(&malbox_cli_common::utils::format::malbox_theme())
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
