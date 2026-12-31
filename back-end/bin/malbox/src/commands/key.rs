use crate::commands::Command;
use crate::commands::auth::SignInArgs;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format;
use crate::output::table::Table;
use crate::output::text::{age, view};
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use serde_json::{Value, json};

/// Manage your API keys.
#[derive(Parser)]
#[command(
    long_about = "Manage your API keys.\n\n\
                  These commands ask for your password: the daemon does not let an API key\n\
                  create, list or revoke keys.",
    after_help = "Examples:\n  \
                  malbox key create ci --permissions task:read,task:create --expires-in-days 90\n  \
                  malbox key list\n  \
                  malbox key revoke ci"
)]
pub(crate) struct KeyCommand {
    #[command(subcommand)]
    command: KeyCommands,
}

#[derive(Subcommand)]
enum KeyCommands {
    /// List your API keys
    List(SignInArgs),
    /// Create an API key and print its token, which is shown only once
    Create(CreateArgs),
    /// Revoke an API key
    Revoke {
        /// Key name or ID
        key: String,
        #[command(flatten)]
        sign_in: SignInArgs,
    },
}

#[derive(Args)]
struct CreateArgs {
    /// Name, unique among your keys
    name: String,
    /// Restrict the key to these permissions (comma-separated or repeated)
    #[arg(long, value_delimiter = ',', value_name = "PERMISSION")]
    permissions: Vec<String>,
    /// Days until the key expires (default: never)
    #[arg(long, value_name = "DAYS")]
    expires_in_days: Option<u32>,
    #[command(flatten)]
    sign_in: SignInArgs,
}

/// Metadata of an API key.
#[derive(Deserialize)]
pub(super) struct ApiKey {
    pub(super) id: String,
    pub(super) name: String,
    prefix: String,
    permissions: Option<Vec<String>>,
    created_on: String,
    expires_on: Option<String>,
    last_used_on: Option<String>,
}

impl Command for KeyCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            KeyCommands::List(sign_in) => {
                let (session, _) = sign_in.sign_in(ctx).await?;
                let keys = session.get(&["auth", "api-keys"]).await;
                session.sign_out().await?;
                ctx.render(&keys?, print_keys)
            }
            KeyCommands::Create(args) => create(ctx, args).await,
            KeyCommands::Revoke { key, sign_in } => {
                let (session, _) = sign_in.sign_in(ctx).await?;
                let revoked: Result<String> = async {
                    let keys = view(&session.get(&["auth", "api-keys"]).await?)?;
                    let key = find(keys, &key)?;
                    ctx.confirm(&format!("Revoke the API key '{}'?", key.name))?;
                    session.delete(&["auth", "api-keys", &key.id]).await?;
                    Ok(key.name)
                }
                .await;
                session.sign_out().await?;
                ctx.done(format!("API key '{}' revoked", revoked?));
                Ok(())
            }
        }
    }
}

/// The key with this ID or name.
pub(super) fn find(keys: Vec<ApiKey>, name: &str) -> Result<ApiKey> {
    keys.into_iter()
        .find(|k| k.id == name || k.name == name)
        .ok_or_else(|| CliError::NotFound(format!("no API key is named '{name}'")))
}

async fn create(ctx: &Context, args: CreateArgs) -> Result<()> {
    let body = json!({
        "name": args.name,
        "permissions": (!args.permissions.is_empty()).then_some(args.permissions),
        "expires_in_days": args.expires_in_days,
    });
    let (session, _) = args.sign_in.sign_in(ctx).await?;
    let created = session.post(&["auth", "api-keys"], &body).await;
    // The token is shown even if signing out fails: it cannot be read again.
    let signed_out = session.sign_out().await;
    ctx.render(&created?, |created: Value| {
        println!("{}", created["token"].as_str().unwrap_or_default());
        format::note("Store this token now; it is not shown again.");
    })?;
    signed_out
}

/// Prints a table of API keys.
#[expect(
    clippy::needless_pass_by_value,
    reason = "used as the text half of Context::render, which passes the view by value"
)]
pub(super) fn print_keys(keys: Vec<ApiKey>) {
    if keys.is_empty() {
        format::note("No API keys.");
        return;
    }
    let mut table = Table::new(&[
        "NAME",
        "STARTS WITH",
        "PERMISSIONS",
        "CREATED",
        "LAST USED",
        "EXPIRES",
    ]);
    table.pin(0);
    for k in &keys {
        table.row([
            k.name.clone(),
            k.prefix.clone(),
            k.permissions
                .as_ref()
                .map_or_else(|| "all of the user's".into(), |p| p.join(", ")),
            age(&k.created_on),
            k.last_used_on
                .as_deref()
                .map_or_else(|| "never".into(), age),
            k.expires_on.as_deref().map_or_else(|| "never".into(), age),
        ]);
    }
    table.print();
}
