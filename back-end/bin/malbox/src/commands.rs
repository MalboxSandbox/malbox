use clap::{Parser, Subcommand};
use malbox_cli_common::context::Context;
use malbox_cli_common::error::Result;
use malbox_cli_common::types::OutputFormat;

pub(crate) mod auth;
pub(crate) mod completion;
pub(crate) mod connector;
pub(crate) mod daemon;
pub(crate) mod image;
pub(crate) mod machine;
pub(crate) mod plugin;
pub(crate) mod task;
pub(crate) mod user;

#[derive(Parser)]
#[command(
    author,
    version,
    about = "malbox - malware analysis sandbox",
    long_about = "malbox - malware analysis sandbox\n\nSubmit samples, manage analysis tasks, and administer the sandbox.\nUse 'malbox daemon' for host-local daemon management.",
    after_help = "Use 'malbox <command> --help' for more information about a command."
)]
pub(crate) struct Cli {
    #[arg(long, global = true, default_value = "text")]
    pub format: OutputFormat,

    #[arg(long, global = true)]
    pub api_url: Option<String>,

    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[arg(short, long, global = true)]
    pub yes: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Manage analysis tasks
    Task(task::TaskCommand),
    /// Manage VM images
    Image(image::ImageCommand),
    /// Manage analysis machines
    Machine(machine::MachineCommand),
    /// View analysis plugins
    Plugin(plugin::PluginCommand),
    /// Inspect the CLI's credentials
    Auth(auth::AuthCommand),
    /// Manage user accounts
    User(user::UserCommand),
    /// Manage the malbox daemon
    Daemon(daemon::DaemonCommand),
    /// Develop connectors
    Connector(connector::ConnectorCommand),
    /// Generate shell completions
    Completion(completion::CompletionCommand),
}

pub(crate) use malbox_cli_common::command::Command;

impl Command for Cli {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            Commands::Task(cmd) => cmd.execute(ctx).await,
            Commands::Image(cmd) => cmd.execute(ctx).await,
            Commands::Machine(cmd) => cmd.execute(ctx).await,
            Commands::Plugin(cmd) => cmd.execute(ctx).await,
            Commands::Auth(cmd) => cmd.execute(ctx).await,
            Commands::User(cmd) => cmd.execute(ctx).await,
            Commands::Daemon(cmd) => cmd.execute(ctx).await,
            Commands::Connector(cmd) => cmd.execute(ctx).await,
            Commands::Completion(cmd) => cmd.execute(ctx).await,
        }
    }
}
