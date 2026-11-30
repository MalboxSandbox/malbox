mod info;
mod install;
mod list;
mod remove;
mod search;
mod update;
mod verify;

use clap::{Args, Parser, Subcommand};
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::Result;
use malbox_config::{PluginsConfig, RegistryConfig};
use malbox_installer::Channel;
use malbox_plugin_manifest::api::{ApiVersion, check_compatible};
use malbox_plugin_registry::resolve::ApiCheck;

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
    /// Check a plugin directory or release tarball against this malbox's plugin API
    Verify(verify::VerifyCommand),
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

pub(crate) async fn load_plugin_config() -> Result<(PluginsConfig, RegistryConfig)> {
    match malbox_config::load_config().await {
        Ok(config) => {
            let registry = config.plugins.registry.clone().unwrap_or_default();
            Ok((config.plugins.clone(), registry))
        }
        Err(malbox_config::ConfigError::NotFound) => {
            Ok((PluginsConfig::default(), RegistryConfig::default()))
        }
        Err(e) => Err(e.into()),
    }
}
