//! The command tree.

use crate::context::Context;
use crate::error::Result;
use crate::types::OutputFormat;
use clap::{CommandFactory, Parser, Subcommand};
use std::fmt::Write as _;

mod artifact;
mod audit;
mod auth;
mod completion;
mod daemon;
mod dev;
pub(crate) mod explore;
mod identify;
mod image;
mod index;
mod indicator;
mod key;
mod machine;
mod plugin;
mod raw;
mod recipe;
mod report;
mod sample;
mod search;
mod snapshot;
mod status;
mod submit;
mod task;
mod transform;
mod user;

pub(crate) use crate::command::Command;

/// Submit samples, read reports and administer the malbox sandbox.
#[derive(Parser)]
#[command(
    name = "malbox",
    author,
    version,
    disable_help_subcommand = true,
    after_help = "Examples:\n  \
                  malbox submit invoice.exe --watch\n  \
                  malbox task report 412\n  \
                  malbox plugin browse\n\n\
                  task, artifact, sample, indicator and plugin open an interactive list\n\
                  without a subcommand, and submit asks for the sample.\n\n\
                  Run 'malbox <command> --help' for a command's options and examples."
)]
pub(crate) struct Cli {
    /// Output format
    #[arg(
        long,
        global = true,
        value_enum,
        default_value = "text",
        hide_possible_values = true,
        value_name = "text|json",
        help_heading = "Global options"
    )]
    format: OutputFormat,

    /// Same as --format json
    #[arg(long, global = true, help_heading = "Global options")]
    json: bool,

    /// Daemon URL; only `MALBOX_TOKEN` is sent to it [default: from cli.toml]
    #[arg(
        long,
        global = true,
        value_name = "URL",
        help_heading = "Global options"
    )]
    pub api_url: Option<String>,

    /// Answer confirmation prompts with yes
    #[arg(short, long, global = true, help_heading = "Global options")]
    pub yes: bool,

    /// Log what the CLI does to stderr
    #[arg(short, long, global = true, help_heading = "Global options")]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

impl Cli {
    /// The output format asked for.
    pub(crate) fn format(&self) -> OutputFormat {
        if self.json {
            OutputFormat::Json
        } else {
            self.format
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Submit samples for analysis
    Submit(Box<submit::SubmitCommand>),
    /// List, follow and control analysis tasks
    Task(task::TaskCommand),
    /// Download, rescan and control files a task produced
    Artifact(artifact::ArtifactCommand),
    /// Search samples and look them up by hash
    Sample(sample::SampleCommand),
    /// Browse, look up and refresh indicators
    Indicator(indicator::IndicatorCommand),
    /// Search samples, tasks, results and indicators
    Search(search::SearchCommand),

    /// List and provision analysis machines
    Machine(machine::MachineCommand),
    /// List and delete machine snapshots
    Snapshot(snapshot::SnapshotCommand),
    /// Manage VM images
    Image(image::ImageCommand),
    /// Browse the marketplace and manage plugins
    Plugin(Box<plugin::PluginCommand>),
    /// Manage recipes
    Recipe(recipe::RecipeCommand),
    /// Manage transforms
    Transform(transform::TransformCommand),
    /// Test and edit file type identification
    Identify(identify::IdentifyCommand),
    /// Inspect and rebuild the search index
    Index(index::IndexCommand),

    /// Save an API key and manage your account
    Auth(auth::AuthCommand),
    /// Manage your API keys
    Key(key::KeyCommand),
    /// Manage accounts and account requests
    User(user::UserCommand),
    /// Read the audit log
    Audit(audit::AuditCommand),

    /// Show the daemon's health at a glance
    Status(status::StatusCommand),
    /// Install and run the daemon on this host
    Daemon(daemon::DaemonCommand),
    /// Develop plugins and maintain registries
    Dev(dev::DevCommand),
    /// Send a raw API request
    Api(raw::ApiCommand),
    /// Generate shell completions
    Completion(completion::CompletionCommand),
}

impl Commands {
    /// How to do the same without a daemon, for commands with `--local`.
    pub(crate) fn local_hint(&self) -> Option<&'static str> {
        match self {
            Self::Plugin(plugin) if plugin.is_interactive() => {
                Some("Look at the marketplace without a daemon: malbox plugin browse --local")
            }
            Self::Plugin(_) => {
                Some("Work on this host's plugins directory without a daemon: add --local")
            }
            _ => None,
        }
    }
}

/// Sections of `malbox --help`.
const GROUPS: [(&str, &[&str]); 4] = [
    (
        "Analyze",
        &[
            "submit",
            "task",
            "artifact",
            "sample",
            "indicator",
            "search",
        ],
    ),
    (
        "Configure",
        &[
            "machine",
            "snapshot",
            "image",
            "plugin",
            "recipe",
            "transform",
            "identify",
            "index",
        ],
    ),
    ("Accounts", &["auth", "key", "user", "audit"]),
    ("System", &["status", "daemon", "dev", "api", "completion"]),
];

/// Commands that open an interactive list when given no subcommand.
const VIEWS: [&str; 5] = ["task", "artifact", "sample", "indicator", "plugin"];

/// The clap command, with the subcommands of `--help` grouped.
pub(crate) fn cli() -> clap::Command {
    let command = Cli::command();
    let mut groups = String::new();
    for (title, names) in GROUPS {
        let _ = writeln!(groups, "{title}:");
        for name in names {
            let about = command
                .find_subcommand(name)
                .and_then(clap::Command::get_about)
                .map_or_default(ToString::to_string);
            let _ = writeln!(groups, "  {name:<12}{about}");
        }
        groups.push('\n');
    }
    // Without a terminal there is nothing to open, so a subcommand is needed.
    let command = if crate::tui::interactive() {
        command
    } else {
        VIEWS.iter().fold(command, |command, name| {
            command.mut_subcommand(name, |c| {
                c.subcommand_required(true).arg_required_else_help(true)
            })
        })
    };
    command.help_template(format!(
        "{{about}}\n\n{{usage-heading}} {{usage}}\n\n{groups}Options:\n{{options}}{{after-help}}"
    ))
}

impl Command for Cli {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            Commands::Submit(cmd) => cmd.execute(ctx).await,
            Commands::Task(cmd) => cmd.execute(ctx).await,
            Commands::Artifact(cmd) => cmd.execute(ctx).await,
            Commands::Sample(cmd) => cmd.execute(ctx).await,
            Commands::Indicator(cmd) => cmd.execute(ctx).await,
            Commands::Search(cmd) => cmd.execute(ctx).await,
            Commands::Machine(cmd) => cmd.execute(ctx).await,
            Commands::Snapshot(cmd) => cmd.execute(ctx).await,
            Commands::Image(cmd) => cmd.execute(ctx).await,
            Commands::Plugin(cmd) => cmd.execute(ctx).await,
            Commands::Recipe(cmd) => cmd.execute(ctx).await,
            Commands::Transform(cmd) => cmd.execute(ctx).await,
            Commands::Identify(cmd) => cmd.execute(ctx).await,
            Commands::Index(cmd) => cmd.execute(ctx).await,
            Commands::Auth(cmd) => cmd.execute(ctx).await,
            Commands::Key(cmd) => cmd.execute(ctx).await,
            Commands::User(cmd) => cmd.execute(ctx).await,
            Commands::Audit(cmd) => cmd.execute(ctx).await,
            Commands::Status(cmd) => cmd.execute(ctx).await,
            Commands::Daemon(cmd) => cmd.execute(ctx).await,
            Commands::Dev(cmd) => cmd.execute(ctx).await,
            Commands::Api(cmd) => cmd.execute(ctx).await,
            Commands::Completion(cmd) => cmd.execute(ctx).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_tree_is_valid() {
        cli().debug_assert();
    }

    #[test]
    fn help_lists_every_command_once() {
        let mut grouped: Vec<&str> = GROUPS
            .iter()
            .flat_map(|(_, names)| *names)
            .copied()
            .collect();
        grouped.sort_unstable();
        let command = Cli::command();
        let mut all: Vec<&str> = command
            .get_subcommands()
            .map(clap::Command::get_name)
            .collect();
        all.sort_unstable();
        assert_eq!(grouped, all);
    }
}
