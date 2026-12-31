use crate::commands::Command;
use crate::commands::auth::new_password;
use crate::commands::key::{find, print_keys};
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{self, Tone};
use crate::output::table::{Detail, Table};
use crate::output::text::{age, join, time, view};
use crate::types::Role;
use clap::{Args, Parser, Subcommand};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Map, Value, json};

/// Manage accounts and account requests.
#[derive(Parser)]
#[command(
    long_about = "Manage accounts and account requests. Requires the user:manage permission.",
    after_help = "Examples:\n  \
                  malbox user create alice --role analyst\n  \
                  malbox user update alice --role analyst,operator\n  \
                  malbox user disable alice\n  \
                  malbox user requests\n  \
                  malbox user approve bob --role submitter"
)]
pub(crate) struct UserCommand {
    #[command(subcommand)]
    command: UserCommands,
}

#[derive(Subcommand)]
enum UserCommands {
    /// List all accounts
    List,
    /// Show an account
    Show(Username),
    /// Create an account; asks for a temporary password
    Create {
        /// Login name (lowercase letters, digits, '.', '_', '-'; 2 to 32 characters)
        username: String,
        #[command(flatten)]
        roles: Roles,
        /// Human-readable name
        #[arg(long, value_name = "NAME")]
        display_name: Option<String>,
    },
    /// Replace an account's roles or name
    Update(UpdateArgs),
    /// Disable an account and end its sessions
    Disable(Username),
    /// Re-enable a disabled account
    Enable(Username),
    /// Set a temporary password for an account
    ResetPassword(Username),
    /// End every web session of an account
    EndSessions(Username),
    /// List an account's API keys
    Keys(Username),
    /// Revoke an API key of an account
    RevokeKey {
        #[command(flatten)]
        user: Username,
        /// Key name or ID, as `malbox user keys` shows it
        key: String,
    },
    /// List what each role may do
    Roles,
    /// List account requests waiting for approval
    Requests,
    /// Approve an account request
    Approve {
        #[command(flatten)]
        user: Username,
        #[command(flatten)]
        roles: Roles,
    },
    /// Reject an account request
    Reject(Username),
}

#[derive(Args)]
struct Username {
    /// Login name
    username: String,
}

#[derive(Args)]
struct Roles {
    /// Roles (comma-separated or repeated)
    #[arg(long = "role", value_enum, value_delimiter = ',', required = true)]
    roles: Vec<Role>,
}

#[derive(Args)]
struct UpdateArgs {
    /// Login name
    username: String,
    #[command(flatten)]
    changes: Changes,
}

#[derive(Args)]
#[group(required = true, multiple = true)]
struct Changes {
    /// New roles, replacing the current ones (comma-separated or repeated)
    #[arg(long = "role", value_enum, value_delimiter = ',')]
    roles: Vec<Role>,
    /// New human-readable name
    #[arg(long, value_name = "NAME")]
    display_name: Option<String>,
}

#[derive(Deserialize)]
struct User {
    id: String,
    username: String,
    display_name: Option<String>,
    roles: Vec<String>,
    disabled: bool,
    password_change_required: bool,
    created_on: String,
}

#[derive(Deserialize)]
struct Request {
    id: String,
    username: String,
    display_name: Option<String>,
    created_on: String,
}

impl User {
    fn state(&self) -> String {
        if self.disabled {
            Tone::Muted.label("disabled")
        } else if self.password_change_required {
            Tone::Waiting.label("must change password")
        } else {
            Tone::Good.label("active")
        }
    }
}

impl Command for UserCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            UserCommands::List => list(ctx).await,
            UserCommands::Show(user) => {
                let id = user.id(ctx).await?;
                let value = ctx.api.get(&["users", &id]).await?;
                ctx.render(&value, |u: User| {
                    Detail::new()
                        .field("Account", &u.username)
                        .field_opt("Name", u.display_name.as_deref())
                        .field("ID", &u.id)
                        .field("State", u.state())
                        .field("Roles", join(&u.roles))
                        .field("Created", time(&u.created_on))
                        .print();
                })
            }
            UserCommands::Create {
                username,
                roles,
                display_name,
            } => create(ctx, &username, &roles, display_name.as_deref()).await,
            UserCommands::Update(args) => {
                let mut body = Map::new();
                if !args.changes.roles.is_empty() {
                    body.insert("roles".into(), json!(args.changes.roles));
                }
                if let Some(name) = args.changes.display_name {
                    body.insert("display_name".into(), name.into());
                }
                update(ctx, &args.username, &body.into(), |u| {
                    format!("'{}' updated: {}", u.username, join(&u.roles))
                })
                .await
            }
            UserCommands::Disable(user) => {
                ctx.confirm(&format!(
                    "Disable '{}'? Their sessions end and their API keys stop working.",
                    user.username
                ))?;
                let body = json!({ "disabled": true });
                update(ctx, &user.username, &body, |u| {
                    format!("'{}' disabled", u.username)
                })
                .await
            }
            UserCommands::Enable(user) => {
                let body = json!({ "disabled": false });
                update(ctx, &user.username, &body, |u| {
                    format!("'{}' enabled", u.username)
                })
                .await
            }
            UserCommands::ResetPassword(user) => {
                let id = user.id(ctx).await?;
                let body = json!({ "password": new_password("Temporary password")? });
                ctx.api.post(&["users", &id, "password"], &body).await?;
                ctx.done(format!(
                    "Password of '{}' reset; their sessions and API keys are revoked",
                    user.username
                ));
                Ok(())
            }
            UserCommands::EndSessions(user) => {
                let id = user.id(ctx).await?;
                ctx.api.delete(&["users", &id, "sessions"]).await?;
                ctx.done(format!("Sessions of '{}' ended", user.username));
                Ok(())
            }
            UserCommands::Keys(user) => {
                let id = user.id(ctx).await?;
                let value = ctx.api.get(&["users", &id, "api-keys"]).await?;
                ctx.render(&value, print_keys)
            }
            UserCommands::RevokeKey { user, key } => revoke_key(ctx, &user, &key).await,
            UserCommands::Roles => roles(ctx).await,
            UserCommands::Requests => requests(ctx).await,
            UserCommands::Approve { user, roles } => approve(ctx, &user, &roles).await,
            UserCommands::Reject(user) => {
                let id = user.request_id(ctx).await?;
                ctx.confirm(&format!("Reject the request of '{}'?", user.username))?;
                ctx.api.delete(&["registrations", &id]).await?;
                ctx.done(format!("Request of '{}' rejected", user.username));
                Ok(())
            }
        }
    }
}

async fn create(
    ctx: &Context,
    username: &str,
    roles: &Roles,
    display_name: Option<&str>,
) -> Result<()> {
    let body = json!({
        "username": username,
        "display_name": display_name,
        "password": new_password("Temporary password")?,
        "roles": roles.roles,
    });
    let value = ctx.api.post(&["users"], &body).await?;
    ctx.render(&value, |u: User| {
        format::success(format!(
            "Account '{}' created with {}",
            u.username,
            join(&u.roles)
        ));
        format::note("They choose their own password at the first sign-in.");
    })
}

async fn revoke_key(ctx: &Context, user: &Username, key: &str) -> Result<()> {
    let id = user.id(ctx).await?;
    let keys = view(&ctx.api.get(&["users", &id, "api-keys"]).await?)?;
    let key = find(keys, key)?;
    ctx.confirm(&format!(
        "Revoke the API key '{}' of '{}'?",
        key.name, user.username
    ))?;
    ctx.api.delete(&["users", &id, "api-keys", &key.id]).await?;
    ctx.done(format!("API key '{}' revoked", key.name));
    Ok(())
}

async fn approve(ctx: &Context, user: &Username, roles: &Roles) -> Result<()> {
    let id = user.request_id(ctx).await?;
    let body = json!({ "roles": roles.roles });
    let value = ctx
        .api
        .post(&["registrations", &id, "approve"], &body)
        .await?;
    ctx.render(&value, |u: User| {
        format::success(format!("'{}' approved with {}", u.username, join(&u.roles)));
    })
}

impl Username {
    /// ID of the account; the API addresses accounts by ID.
    async fn id(&self, ctx: &Context) -> Result<String> {
        resolve(ctx, &self.username).await
    }

    /// ID of the account request.
    async fn request_id(&self, ctx: &Context) -> Result<String> {
        view::<Vec<Request>>(&ctx.api.get(&["registrations"]).await?)?
            .into_iter()
            .find(|r| r.username == self.username)
            .map(|r| r.id)
            .ok_or_else(|| {
                CliError::NotFound(format!("'{}' has not requested an account", self.username))
            })
    }
}

async fn resolve(ctx: &Context, username: &str) -> Result<String> {
    view::<Vec<User>>(&ctx.api.get(&["users"]).await?)?
        .into_iter()
        .find(|u| u.username == username)
        .map(|u| u.id)
        .ok_or_else(|| CliError::NotFound(format!("no account is named '{username}'")))
}

async fn update(
    ctx: &Context,
    username: &str,
    body: &Value,
    outcome: impl FnOnce(&User) -> String + Send,
) -> Result<()> {
    let id = resolve(ctx, username).await?;
    let value = ctx
        .api
        .send(Method::PATCH, &["users", &id], Some(body))
        .await?;
    ctx.render(&value, |user: User| format::success(outcome(&user)))
}

async fn list(ctx: &Context) -> Result<()> {
    let value = ctx.api.get(&["users"]).await?;
    ctx.render(&value, |users: Vec<User>| {
        let mut table = Table::new(&["USERNAME", "NAME", "ROLES", "STATE", "CREATED"]);
        table.pin(0);
        for u in &users {
            table.row([
                u.username.clone(),
                u.display_name.clone().unwrap_or_else(|| "-".into()),
                join(&u.roles),
                u.state(),
                age(&u.created_on),
            ]);
        }
        table.print();
    })
}

async fn roles(ctx: &Context) -> Result<()> {
    #[derive(Deserialize)]
    struct Definition {
        name: String,
        permissions: Vec<String>,
    }
    let value = ctx.api.get(&["roles"]).await?;
    ctx.render(&value, |roles: Vec<Definition>| {
        let mut detail = Detail::new();
        for role in &roles {
            detail.field(&role.name, join(&role.permissions));
        }
        detail.print();
    })
}

async fn requests(ctx: &Context) -> Result<()> {
    let value = ctx.api.get(&["registrations"]).await?;
    ctx.render(&value, |requests: Vec<Request>| {
        if requests.is_empty() {
            format::note("No account requests.");
            return;
        }
        let mut table = Table::new(&["USERNAME", "NAME", "REQUESTED"]);
        for r in &requests {
            table.row([
                r.username.clone(),
                r.display_name.clone().unwrap_or_else(|| "-".into()),
                age(&r.created_on),
            ]);
        }
        table.print();
        format::hint("malbox user approve <USERNAME> --role <ROLE>");
    })
}
