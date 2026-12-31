use crate::command::Command;
use crate::commands::plugin::local::failed;
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format::{INDENT, Tone};
use crate::output::table::Detail;
use crate::output::text::plural;
use crate::utils::install_renderer::InstallRenderer;
use clap::{Args, Parser, Subcommand, ValueEnum};
use malbox_installer::progress::NullObserver;
use malbox_plugin_registry::catalog::Provenance;
use malbox_plugin_registry::maintain::{CheckOptions, add_release, check_registry};
use malbox_plugin_registry::package::ReleaseDraft;
use std::path::PathBuf;

/// Maintain a registry repository.
#[derive(Parser)]
pub(crate) struct RegistryCommand {
    #[command(subcommand)]
    command: RegistryCommands,
}

#[derive(Subcommand)]
enum RegistryCommands {
    /// Check a registry repository (registry CI)
    Check(CheckArgs),
    /// Add a packaged release to a registry repository
    AddRelease(AddReleaseArgs),
}

#[derive(Args)]
struct CheckArgs {
    /// Registry repository directory
    dir: PathBuf,

    /// Git revision to compare with: published releases must not change since
    #[arg(long, value_name = "REV")]
    base: Option<String>,

    /// Download and verify the release archives (only those added since --base, when given)
    #[arg(long)]
    download: bool,
}

#[derive(Args)]
struct AddReleaseArgs {
    /// Registry repository directory
    dir: PathBuf,

    /// Release draft written by `malbox dev package`
    #[arg(long, value_name = "FILE")]
    draft: PathBuf,

    /// URL the release archives are hosted under
    #[arg(long, value_name = "URL")]
    url_base: String,

    /// How the archives were built
    #[arg(long, value_enum, default_value = "none")]
    provenance: ProvenanceArg,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProvenanceArg {
    /// Built and attested by the shared malbox release workflow
    #[value(name = "malbox-release-workflow")]
    ReleaseWorkflow,
    /// Nothing ties the archives to a build
    None,
}

impl Command for RegistryCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            RegistryCommands::Check(args) => check(ctx, args).await,
            RegistryCommands::AddRelease(args) => add(ctx, &args),
        }
    }
}

async fn check(ctx: &Context, args: CheckArgs) -> Result<()> {
    let opts = CheckOptions {
        base: args.base.as_deref(),
        download: args.download,
    };
    let report = if ctx.json() || !args.download {
        check_registry(&args.dir, &opts, &NullObserver).await
    } else {
        let renderer = InstallRenderer::new(format!("Checking registry {}", args.dir.display()));
        check_registry(&args.dir, &opts, &renderer).await
    }
    .map_err(failed)?;
    if ctx.json() {
        print_json(&report)?;
    } else {
        Detail::new()
            .field("Plugins", report.plugins)
            .field("Releases", report.releases)
            .field("Problems", report.problems.len())
            .print();
        for problem in &report.problems {
            println!("{INDENT}{}", Tone::Bad.label(problem));
        }
    }
    if report.problems.is_empty() {
        Ok(())
    } else {
        Err(CliError::CommandFailed(format!(
            "{} found",
            plural(report.problems.len(), "problem")
        )))
    }
}

fn add(ctx: &Context, args: &AddReleaseArgs) -> Result<()> {
    let draft_error = |e: &dyn std::fmt::Display| {
        CliError::CommandFailed(format!("release draft {}: {e}", args.draft.display()))
    };
    let text = std::fs::read(&args.draft).map_err(|e| draft_error(&e))?;
    let draft: ReleaseDraft = serde_json::from_slice(&text).map_err(|e| draft_error(&e))?;
    if draft.schema_version != ReleaseDraft::SCHEMA_VERSION {
        return Err(CliError::CommandFailed(format!(
            "{} has schema version {}, but this malbox reads only version {}",
            args.draft.display(),
            draft.schema_version,
            ReleaseDraft::SCHEMA_VERSION
        )));
    }
    let provenance = match args.provenance {
        ProvenanceArg::ReleaseWorkflow => Provenance::ReleaseWorkflow,
        ProvenanceArg::None => Provenance::None,
    };
    let added = add_release(&args.dir, &draft, &args.url_base, provenance).map_err(failed)?;
    if ctx.json() {
        print_json(&added)?;
    } else {
        println!("path={}", added.path.display());
        println!("sensitive_change={}", added.sensitive_change);
    }
    Ok(())
}
