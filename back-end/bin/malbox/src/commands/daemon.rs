use crate::commands::Command;
use clap::{Parser, Subcommand};
use malbox_cli_common::context::Context;
use malbox_cli_common::error::{CliError, Result};

pub(crate) mod config;
mod guest;
pub(crate) mod install;
pub(crate) mod plugin;
pub(crate) mod provider;
mod search;
mod start;
pub(crate) mod upgrade;

/// Set by the malbox container images; `malbox daemon` commands that manage a bare-metal
/// installation refuse to run when it is set.
const CONTAINER_ENV: &str = "MALBOX_CONTAINER";

/// Fails when running inside a malbox container image, where compose runs `malboxd` and the
/// image tag selects the version.
///
/// # Errors
///
/// Returns [`CliError::CommandFailed`] naming `command` when `MALBOX_CONTAINER` is set to a
/// non-empty value.
fn refuse_in_container(command: &str) -> Result<()> {
    if std::env::var_os(CONTAINER_ENV).is_some_and(|v| !v.is_empty()) {
        return Err(CliError::CommandFailed(format!(
            "`malbox daemon {command}` manages a bare-metal installation and is unavailable in \
             the container image, where compose runs malboxd and the image tag selects the \
             version (https://docs.malbox.app/installation/container)"
        )));
    }
    Ok(())
}

#[derive(Parser)]
#[command(
    about = "Manage the malbox daemon",
    long_about = "Manage the malbox daemon installation, configuration, providers, and plugins.\n\n\
                  These commands run on the analysis host and manage the local daemon installation.\n\
                  For analysis operations, use the top-level commands (task, machine, image)."
)]
pub(crate) struct DaemonCommand {
    #[command(subcommand)]
    pub command: DaemonCommands,
}

#[derive(Subcommand)]
pub(crate) enum DaemonCommands {
    /// Start the malbox daemon
    Start(start::StartArgs),
    /// Install and set up malbox
    Install(install::InstallCommand),
    /// Upgrade malbox to the latest version
    Upgrade(upgrade::UpgradeCommand),
    /// Manage daemon configuration
    Config(config::ConfigCommand),
    /// Manage virtualization providers
    Provider(provider::ProviderCommand),
    /// Manage installed plugins on this host
    Plugin(plugin::PluginCommand),
    /// Inspect and rebuild the search index
    Search(search::SearchCommand),
    /// Preview guest profiles
    Guest(guest::GuestCommand),
}

impl DaemonCommands {
    /// Name under `malbox daemon` of a command that manages a bare-metal installation;
    /// `None` for commands that also work in the container image.
    fn bare_metal_name(&self) -> Option<&'static str> {
        match self {
            Self::Start(_) => Some("start"),
            Self::Install(_) => Some("install"),
            Self::Upgrade(_) => Some("upgrade"),
            Self::Provider(cmd) => cmd.bare_metal_name(),
            Self::Config(_) | Self::Plugin(_) | Self::Search(_) | Self::Guest(_) => None,
        }
    }
}

impl Command for DaemonCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        if let Some(name) = self.command.bare_metal_name() {
            refuse_in_container(name)?;
        }
        match self.command {
            DaemonCommands::Start(cmd) => cmd.execute(ctx).await,
            DaemonCommands::Install(cmd) => cmd.execute(ctx).await,
            DaemonCommands::Upgrade(cmd) => cmd.execute(ctx).await,
            DaemonCommands::Config(cmd) => cmd.execute(ctx).await,
            DaemonCommands::Provider(cmd) => cmd.execute(ctx).await,
            DaemonCommands::Plugin(cmd) => cmd.execute(ctx).await,
            DaemonCommands::Search(cmd) => cmd.execute(ctx).await,
            DaemonCommands::Guest(cmd) => cmd.execute(ctx).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bare_metal_name(args: &[&str]) -> Option<&'static str> {
        DaemonCommand::try_parse_from(std::iter::once("daemon").chain(args.iter().copied()))
            .expect("daemon arguments parse")
            .command
            .bare_metal_name()
    }

    #[test]
    fn only_installation_commands_are_refused_in_container() {
        let cases: &[(&[&str], Option<&str>)] = &[
            (&["start"], Some("start")),
            (&["install"], Some("install")),
            (&["upgrade", "--rollback"], Some("upgrade")),
            (
                &["provider", "install", "libvirt"],
                Some("provider install"),
            ),
            (
                &["provider", "uninstall", "libvirt"],
                Some("provider uninstall"),
            ),
            (&["provider", "rebuild"], Some("provider rebuild")),
            (&["provider", "list"], None),
            (&["plugin", "list"], None),
            (&["config", "init"], None),
        ];
        for &(args, want) in cases {
            assert_eq!(
                bare_metal_name(args),
                want,
                "malbox daemon {}",
                args.join(" ")
            );
        }
    }
}
