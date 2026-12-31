use crate::api::ApiClient;
use crate::commands::Command;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{self, Tone};
use crate::output::table::{Detail, Table};
use crate::output::text::{age, view};
use crate::utils::cli_config::CliConfigEdit;
use clap::{Args, Parser, Subcommand};
use dialoguer::{Input, Password};
use malbox_config::cli::load_api_token;
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;
use std::io::IsTerminal;

/// Save an API key and manage your account.
#[derive(Parser)]
#[command(
    long_about = "Save an API key and manage your account.\n\n\
                  The CLI takes its API key from MALBOX_TOKEN, then api.token_file in cli.toml\n\
                  (which 'auth login' sets), then <config_dir>/secrets/cli-token. With --api-url,\n\
                  only MALBOX_TOKEN is used.\n\n\
                  Commands marked (password) ask for your password: the daemon does not let an\n\
                  API key manage passwords, keys or sessions.",
    after_help = "Examples:\n  \
                  malbox auth login\n  \
                  malbox auth login --url https://malbox.example.com\n  \
                  malbox auth login --with-token < key.txt\n  \
                  malbox auth whoami"
)]
pub(crate) struct AuthCommand {
    #[command(subcommand)]
    command: AuthCommands,
}

#[derive(Subcommand)]
enum AuthCommands {
    /// Check an API key and save it for later commands
    Login {
        /// Daemon to use from now on
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Read the API key from stdin
        #[arg(long)]
        with_token: bool,
    },
    /// Forget the API key saved by login
    Logout,
    /// Show the account and credential in use
    Whoami,
    /// Change your password (password)
    Password(SignInArgs),
    /// List your web sessions (password)
    Sessions(SignInArgs),
    /// End one of your web sessions (password)
    EndSession {
        /// Session ID, as `malbox auth sessions` shows it
        id: String,
        #[command(flatten)]
        sign_in: SignInArgs,
    },
    /// Request an account on the daemon
    Register {
        /// Login name
        username: String,
        /// Human-readable name
        #[arg(long, value_name = "NAME")]
        display_name: Option<String>,
    },
}

/// Who signs in for commands an API key may not run.
#[derive(Args)]
pub(super) struct SignInArgs {
    /// Your login name [default: the account of your API key]
    #[arg(long, value_name = "NAME")]
    username: Option<String>,
}

/// `GET /v1/auth/me`.
#[derive(Deserialize)]
struct Identity {
    username: String,
    display_name: Option<String>,
    roles: Vec<String>,
    permissions: Vec<String>,
    credential: String,
    password_change_required: bool,
}

#[derive(Deserialize)]
struct Session {
    id: String,
    created_on: String,
    last_seen_on: String,
    expires_on: String,
    user_agent: Option<String>,
    current: bool,
}

impl Command for AuthCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            AuthCommands::Login { url, with_token } => {
                let source = if with_token {
                    KeySource::Stdin
                } else {
                    KeySource::Prompt
                };
                login(ctx, url, source).await
            }
            AuthCommands::Logout => logout(ctx),
            AuthCommands::Whoami => {
                let value = ctx.api.get(&["auth", "me"]).await?;
                ctx.render(&value, |me: Identity| {
                    let mut detail = Detail::new();
                    detail
                        .field("Account", &me.username)
                        .field_opt("Name", me.display_name.as_deref())
                        .field("Roles", me.roles.join(", "))
                        .field("Permissions", me.permissions.join("\n"))
                        .field("Credential", me.credential.replace('_', " "))
                        .field("Daemon", ctx.api.base_url());
                    if me.password_change_required {
                        detail.field("Password", "change required: malbox auth password");
                    }
                    detail.print();
                })
            }
            AuthCommands::Password(args) => password(ctx, args).await,
            AuthCommands::Sessions(args) => {
                let (session, _) = args.sign_in(ctx).await?;
                let value = session.get(&["auth", "sessions"]).await;
                session.sign_out().await?;
                ctx.render(&value?, print_sessions)
            }
            AuthCommands::EndSession { id, sign_in } => {
                let (session, _) = sign_in.sign_in(ctx).await?;
                let ended = session.delete(&["auth", "sessions", &id]).await;
                session.sign_out().await?;
                ended?;
                ctx.done("Session ended");
                Ok(())
            }
            AuthCommands::Register {
                username,
                display_name,
            } => {
                warn_if_exposed(&ctx.api);
                let body = json!({
                    "username": username,
                    "display_name": display_name,
                    "password": new_password("Password")?,
                });
                ctx.api.post(&["auth", "register"], &body).await?;
                ctx.done(format!(
                    "Account '{username}' requested; an administrator has to approve it"
                ));
                Ok(())
            }
        }
    }
}

impl SignInArgs {
    /// Asks for the password and signs in; also returns the password.
    ///
    /// The caller ends the session with [`ApiClient::sign_out`].
    pub(super) async fn sign_in(self, ctx: &Context) -> Result<(ApiClient, String)> {
        warn_if_exposed(&ctx.api);
        let username = match self.username {
            Some(username) => username,
            None => match ctx.api.get(&["auth", "me"]).await {
                Ok(me) => view::<Identity>(&me)?.username,
                Err(CliError::Unauthenticated | CliError::Token(_)) => {
                    Input::with_theme(&format::malbox_theme())
                        .with_prompt("Username")
                        .interact_text()?
                }
                Err(e) => return Err(e),
            },
        };
        let password = Password::with_theme(&format::malbox_theme())
            .with_prompt(format!("Password of {username}"))
            .interact()?;
        Ok((ctx.api.sign_in(&username, &password).await?, password))
    }
}

fn warn_if_exposed(api: &ApiClient) {
    if api.is_exposed() {
        format::warn(format!(
            "{} is not encrypted: others on the network can read what you type",
            api.base_url()
        ));
    }
}

/// Asks for a new password twice.
pub(super) fn new_password(prompt: &str) -> Result<String> {
    Ok(Password::with_theme(&format::malbox_theme())
        .with_prompt(prompt)
        .with_confirmation("Repeat it", "The passwords differ")
        .interact()?)
}

/// Where login reads the API key from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeySource {
    Prompt,
    Stdin,
}

async fn login(ctx: &Context, url: Option<String>, source: KeySource) -> Result<()> {
    let url = url.unwrap_or_else(|| ctx.api.base_url().to_owned());
    // Checks the URL before asking for a secret to send there.
    let api = ApiClient::new(&url, Ok(None))?;
    api.health().await?;
    warn_if_exposed(&api);
    let token = if source == KeySource::Stdin {
        std::io::read_to_string(std::io::stdin())?
    } else if std::io::stdin().is_terminal() {
        format::note(format!(
            "Create an API key at {} under Automation, then paste it here.",
            api.base_url()
        ));
        Password::with_theme(&format::malbox_theme())
            .with_prompt("API key")
            .interact()?
    } else {
        return Err(CliError::InvalidArgument(
            "no terminal to ask for the API key on; pipe it in with --with-token".into(),
        ));
    };
    let token = token.trim();
    if token.is_empty() {
        return Err(CliError::InvalidArgument("the API key is empty".into()));
    }

    let api = ApiClient::new(&url, Ok(Some(token.to_owned())))?;
    let me: Identity = view(&api.get(&["auth", "me"]).await.map_err(|e| match e {
        CliError::Unauthenticated => {
            CliError::CommandFailed(format!("{url} does not accept this API key"))
        }
        other => other,
    })?)?;
    let path = CliConfigEdit::load()?.log_in(api.base_url(), token)?;
    ctx.done(format!(
        "Signed in to {} as {} ({})",
        api.base_url(),
        me.username,
        me.roles.join(", ")
    ));
    format::note(format!("API key saved to {}", path.display()));
    if std::env::var_os("MALBOX_TOKEN").is_some_and(|token| !token.is_empty()) {
        format::warn("MALBOX_TOKEN is set and used instead of the saved key; unset it");
    }
    Ok(())
}

fn logout(ctx: &Context) -> Result<()> {
    let outcome = CliConfigEdit::load()?.log_out()?;
    if !outcome.removed_key {
        format::note("No API key was saved by malbox auth login.");
        return Ok(());
    }
    ctx.done("Saved API key removed; it stays valid until you revoke it in the web UI");
    if let Some(url) = outcome.forgotten_url {
        format::note(format!(
            "No longer using {url}; commands go to the local daemon"
        ));
    }
    let config = malbox_config::cli::load_cli_config()?;
    let source = malbox_config::cli::ApiUrlSource::ConfigFile;
    if matches!(load_api_token(&config, source), Ok(Some(_))) {
        format::note("Another key is still used: MALBOX_TOKEN or the daemon's own cli-token");
    }
    Ok(())
}

async fn password(ctx: &Context, args: SignInArgs) -> Result<()> {
    let (session, current) = args.sign_in(ctx).await?;
    let changed = match new_password("New password") {
        Ok(new) => {
            let body = json!({ "current_password": current, "new_password": new });
            session
                .send(Method::POST, &["auth", "password"], Some(&body))
                .await
        }
        Err(e) => Err(e),
    };
    // Changing the password may have ended this session already.
    let signed_out = session.sign_out().await;
    changed?;
    if let Err(e) = signed_out
        && !matches!(e, CliError::Unauthenticated)
    {
        return Err(e);
    }
    ctx.done("Password changed");
    Ok(())
}

fn print_sessions(sessions: Vec<Session>) {
    // The session of this very command ended with it.
    let others: Vec<Session> = sessions.into_iter().filter(|s| !s.current).collect();
    if others.is_empty() {
        format::note("You have no web sessions.");
        return;
    }
    let mut table = Table::new(&["ID", "STARTED", "LAST USED", "EXPIRES", "BROWSER"]);
    table.pin(0);
    for s in &others {
        table.row([
            s.id.clone(),
            age(&s.created_on),
            age(&s.last_seen_on),
            age(&s.expires_on),
            s.user_agent
                .clone()
                .unwrap_or_else(|| Tone::Muted.label("unknown")),
        ]);
    }
    table.print();
}
