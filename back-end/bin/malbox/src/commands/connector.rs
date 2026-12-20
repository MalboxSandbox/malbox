mod test;

use crate::command::Command;
use crate::context::Context;
use crate::error::Result;
use clap::{Parser, Subcommand};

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
