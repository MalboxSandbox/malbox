mod test;

use clap::{Parser, Subcommand};
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::Result;

#[derive(Parser)]
#[command(about = "Develop connectors (WASM plugins with a [connector] table)")]
pub(crate) struct ConnectorCommand {
    #[command(subcommand)]
    command: ConnectorCommands,
}

#[derive(Subcommand)]
enum ConnectorCommands {
    /// Run a connector once on this machine, through the daemon's WASM runtime
    Test(test::TestCommand),
}

impl Command for ConnectorCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            ConnectorCommands::Test(cmd) => cmd.execute(ctx).await,
        }
    }
}
