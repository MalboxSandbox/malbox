use crate::commands::Command;
use clap::{Parser, Subcommand};
use malbox_cli_common::api::ApiClient;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::Result;
use malbox_cli_common::utils::format::Detail;

#[derive(Parser)]
#[command(
    about = "Inspect the CLI's credentials",
    long_about = "Inspect the account and credential the CLI authenticates with.\n\n\
                  The token is read from MALBOX_TOKEN, then api.token_file in cli.toml,\n\
                  then <config_dir>/secrets/cli-token. With --api-url, only MALBOX_TOKEN\n\
                  is used.",
    after_help = "Examples:\n  malbox auth whoami"
)]
pub(crate) struct AuthCommand {
    #[command(subcommand)]
    command: AuthCommands,
}

#[derive(Subcommand)]
enum AuthCommands {
    /// Show the authenticated user, its roles and the credential in use
    Whoami,
}

impl Command for AuthCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            AuthCommands::Whoami => whoami(&ctx.api).await,
        }
    }
}

async fn whoami(api: &ApiClient) -> Result<()> {
    let me = api.whoami().await?;

    let mut detail = Detail::new();
    detail
        .field("Username", &me.username)
        .field_opt("Display name", me.display_name.as_deref())
        .field("Roles", me.roles.join(", "))
        .field("Credential", &me.credential);
    if me.password_change_required {
        detail.field("Password", "change required");
    }
    detail.print();
    Ok(())
}
