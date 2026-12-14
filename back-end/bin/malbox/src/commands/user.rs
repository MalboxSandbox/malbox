use crate::commands::Command;
use clap::{Parser, Subcommand};
use dialoguer::Password;
use malbox_cli_common::api::ApiClient;
use malbox_cli_common::api::users::{CreateUserRequest, UpdateUserRequest, User};
use malbox_cli_common::context::Context;
use malbox_cli_common::error::{CliError, Result};
use malbox_cli_common::types::Role;
use malbox_cli_common::utils::format::{self, Table};
use malbox_cli_common::utils::progress::Spinner;

#[derive(Parser)]
#[command(
    about = "Manage user accounts",
    long_about = "Create users, assign roles, disable or enable accounts, and reset passwords.\n\
                  Requires the user:manage permission.",
    after_help = "Examples:\n  \
                  malbox user list\n  \
                  malbox user create alice --role analyst\n  \
                  malbox user set-roles alice --role operator\n  \
                  malbox user disable alice\n  \
                  malbox user reset-password alice"
)]
pub(crate) struct UserCommand {
    #[command(subcommand)]
    command: UserCommands,
}

#[derive(Subcommand)]
enum UserCommands {
    /// List all users
    List,
    /// Create a user; the password is prompted for
    #[command(after_help = "Examples:\n  \
                            malbox user create alice --role analyst\n  \
                            malbox user create bob --role submitter --display-name 'Bob B.'")]
    Create(CreateArgs),
    /// Replace the roles of a user
    #[command(
        after_help = "Examples:\n  malbox user set-roles alice --role analyst --role operator"
    )]
    SetRoles(SetRolesArgs),
    /// Disable a user and revoke their sessions
    Disable(UsernameArgs),
    /// Re-enable a disabled user
    Enable(UsernameArgs),
    /// Set a new password for a user; the password is prompted for
    ResetPassword(UsernameArgs),
}

#[derive(Parser)]
struct CreateArgs {
    /// Login name (lowercase letters, digits, '.', '_', '-'; 2 to 32 characters)
    username: String,
    /// Role to assign (repeatable)
    #[arg(long = "role", value_enum, required = true)]
    roles: Vec<Role>,
    /// Human-readable name
    #[arg(long)]
    display_name: Option<String>,
}

#[derive(Parser)]
struct SetRolesArgs {
    /// Login name
    username: String,
    /// Role to assign (repeatable)
    #[arg(long = "role", value_enum, required = true)]
    roles: Vec<Role>,
}

#[derive(Parser)]
struct UsernameArgs {
    /// Login name
    username: String,
}

impl Command for UserCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let api = &ctx.api;
        match self.command {
            UserCommands::List => list(api).await,
            UserCommands::Create(args) => create(api, args).await,
            UserCommands::SetRoles(args) => set_roles(api, args).await,
            UserCommands::Disable(args) => set_state(api, &args.username, Account::Disabled).await,
            UserCommands::Enable(args) => set_state(api, &args.username, Account::Enabled).await,
            UserCommands::ResetPassword(args) => reset_password(api, &args.username).await,
        }
    }
}

async fn list(api: &ApiClient) -> Result<()> {
    let users = api.list_users().await?;

    let mut table = Table::new(&["USERNAME", "ROLES", "STATE"]);
    for user in &users {
        table.add_row(vec![
            user.username.clone(),
            roles_display(user),
            state(user).to_string(),
        ]);
    }
    table.print();
    format::total(users.len(), "user");
    Ok(())
}

async fn create(api: &ApiClient, args: CreateArgs) -> Result<()> {
    let password = prompt_password()?;

    let spinner = Spinner::start(format!("Creating user '{}'...", args.username));
    let user = api
        .create_user(&CreateUserRequest {
            username: args.username,
            display_name: args.display_name,
            password,
            roles: args.roles,
        })
        .await?;
    drop(spinner);

    format::success(format!(
        "User '{}' created with roles: {}. They must change the password at first login.",
        user.username,
        roles_display(&user),
    ));
    Ok(())
}

async fn set_roles(api: &ApiClient, args: SetRolesArgs) -> Result<()> {
    let id = resolve_id(api, &args.username).await?;
    let user = api
        .update_user(
            &id,
            &UpdateUserRequest {
                roles: Some(args.roles),
                ..UpdateUserRequest::default()
            },
        )
        .await?;
    format::success(format!(
        "User '{}' now has roles: {}.",
        user.username,
        roles_display(&user),
    ));
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Account {
    Enabled,
    Disabled,
}

async fn set_state(api: &ApiClient, username: &str, target: Account) -> Result<()> {
    let disabled = target == Account::Disabled;
    let id = resolve_id(api, username).await?;
    let user = api
        .update_user(
            &id,
            &UpdateUserRequest {
                disabled: Some(disabled),
                ..UpdateUserRequest::default()
            },
        )
        .await?;
    let outcome = if disabled { "disabled" } else { "enabled" };
    format::success(format!("User '{}' {outcome}.", user.username));
    Ok(())
}

async fn reset_password(api: &ApiClient, username: &str) -> Result<()> {
    let id = resolve_id(api, username).await?;
    let password = prompt_password()?;
    api.reset_user_password(&id, &password).await?;
    format::success(format!(
        "Password of '{username}' reset; their sessions were revoked and they must change it at next login."
    ));
    Ok(())
}

/// Looks up the id of `username`; the API addresses users by id.
async fn resolve_id(api: &ApiClient, username: &str) -> Result<String> {
    api.list_users()
        .await?
        .into_iter()
        .find(|user| user.username == username)
        .map(|user| user.id)
        .ok_or_else(|| CliError::InvalidArgument(format!("no such user: {username}")))
}

fn prompt_password() -> Result<String> {
    Ok(Password::with_theme(&format::malbox_theme())
        .with_prompt("Password")
        .with_confirmation("Confirm password", "Passwords do not match")
        .interact()?)
}

fn roles_display(user: &User) -> String {
    if user.roles.is_empty() {
        "-".to_string()
    } else {
        user.roles.join(", ")
    }
}

fn state(user: &User) -> &'static str {
    if user.disabled {
        "disabled"
    } else if user.password_change_required {
        "password change required"
    } else {
        "active"
    }
}
