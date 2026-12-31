mod connector;
mod package;
mod registry;
mod verify;

use crate::commands::Command;
use crate::context::Context;
use crate::error::Result;
use clap::{Parser, Subcommand};

/// Develop plugins and maintain registries.
#[derive(Parser)]
#[command(
    long_about = "Develop plugins and maintain registries, on this host and without a daemon.",
    after_help = "Examples:\n  \
                  malbox dev package ./my-plugin\n  \
                  malbox dev verify dist/my-plugin-1.0.0-linux-x64.tar.gz\n  \
                  malbox dev connector ./my-connector --indicator network.domain=example.com\n  \
                  malbox dev registry check ./registry"
)]
pub(crate) struct DevCommand {
    #[command(subcommand)]
    command: DevCommands,
}

#[derive(Subcommand)]
enum DevCommands {
    /// Build and package a plugin into release archives
    Package(package::PackageCommand),
    /// Check a plugin directory or release archive against this malbox's plugin API
    Verify(verify::VerifyCommand),
    /// Run a connector once on this machine, through the daemon's WASM runtime
    Connector(Box<connector::ConnectorCommand>),
    /// Check a registry repository or add a release to it
    Registry(registry::RegistryCommand),
}

impl Command for DevCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            DevCommands::Package(cmd) => cmd.execute(ctx).await,
            DevCommands::Verify(cmd) => cmd.execute(ctx).await,
            DevCommands::Connector(cmd) => cmd.execute(ctx).await,
            DevCommands::Registry(cmd) => cmd.execute(ctx).await,
        }
    }
}
