use crate::commands::Command;
use crate::context::Context;
use crate::error::Result;
use clap::{CommandFactory, Parser};
use clap_complete::Shell;

#[derive(Parser)]
pub(crate) struct CompletionCommand {
    #[arg(value_enum)]
    shell: Shell,
}

impl Command for CompletionCommand {
    #[expect(clippy::unused_async_trait_impl, reason = "synchronous command")]
    async fn execute(self, _ctx: &Context) -> Result<()> {
        let mut cmd = crate::commands::Cli::command();
        clap_complete::generate(self.shell, &mut cmd, "malbox", &mut std::io::stdout());
        Ok(())
    }
}
