use super::{failed, load_plugin_config, open_registries, refresh_mode};
use crate::utils::install_renderer::InstallRenderer;
use clap::{Args, Parser, Subcommand, ValueEnum};
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::{CliError, Result};
use malbox_cli_common::types::OutputFormat;
use malbox_cli_common::utils::format::{Brand, Table};
use malbox_installer::progress::NullObserver;
use malbox_plugin_registry::catalog::Provenance;
use malbox_plugin_registry::maintain::{
    CheckOptions, MirrorScope, add_release, check_registry, mirror_assets,
};
use malbox_plugin_registry::package::ReleaseDraft;
use malbox_plugin_registry::registries::{RefreshMode, Rollback, SourceKind, refresh};
use std::path::PathBuf;

#[derive(Parser)]
pub(crate) struct RegistryCommand {
    #[command(subcommand)]
    command: RegistryCommands,
}

#[derive(Subcommand)]
enum RegistryCommands {
    /// List the configured registries as last fetched
    List,
    /// Fetch the configured git registries
    Update(UpdateArgs),
    /// Check a registry repository (registry CI)
    Check(CheckArgs),
    /// Add a packaged release to a registry repository
    AddRelease(AddReleaseArgs),
    /// Download the release archives of the configured registries into a mirror directory
    Mirror(MirrorArgs),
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

    /// Release draft written by `malbox daemon plugin package`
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

#[derive(Args)]
struct MirrorArgs {
    /// Mirror directory (use it as `[plugins] asset_mirror`)
    dir: PathBuf,

    /// Every release, not only the newest one of each plugin
    #[arg(long)]
    all_versions: bool,
}

#[derive(Args)]
struct UpdateArgs {
    /// Registry to fetch (all git registries if omitted)
    name: Option<String>,

    /// Accept a registry whose branch no longer contains the revision fetched before
    #[arg(long)]
    reset: bool,
}

impl Command for RegistryCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            RegistryCommands::List => list().await,
            RegistryCommands::Update(args) => update(args).await,
            RegistryCommands::Check(args) => check(args, &ctx.format).await,
            RegistryCommands::AddRelease(args) => add(&args, &ctx.format),
            RegistryCommands::Mirror(args) => mirror(args).await,
        }
    }
}

async fn check(args: CheckArgs, format: &OutputFormat) -> Result<()> {
    let json = matches!(format, OutputFormat::Json);
    let opts = CheckOptions {
        base: args.base.as_deref(),
        download: args.download,
    };
    let report = if json || !args.download {
        check_registry(&args.dir, &opts, &NullObserver).await
    } else {
        let renderer =
            InstallRenderer::new(format!("\u{27d0} Checking registry {}", args.dir.display()));
        check_registry(&args.dir, &opts, &renderer).await
    }
    .map_err(failed)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "  {} plugin(s), {} release(s), {} problem(s)",
            report.plugins,
            report.releases,
            report.problems.len()
        );
        for problem in &report.problems {
            println!("  {} {problem}", Brand::error().apply_to("\u{2717}"));
        }
    }
    if report.problems.is_empty() {
        Ok(())
    } else {
        Err(CliError::CommandFailed(format!(
            "{} problem(s) found",
            report.problems.len()
        )))
    }
}

fn add(args: &AddReleaseArgs, format: &OutputFormat) -> Result<()> {
    let json = matches!(format, OutputFormat::Json);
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
    if json {
        println!("{}", serde_json::to_string_pretty(&added)?);
    } else {
        println!("path={}", added.path.display());
        println!("sensitive_change={}", added.sensitive_change);
    }
    Ok(())
}

async fn mirror(args: MirrorArgs) -> Result<()> {
    let cfg = load_plugin_config().await?;
    let set = open_registries(&cfg, refresh_mode(&cfg)).await?;
    let renderer = InstallRenderer::new(format!(
        "\u{27d0} Mirroring release archives into {}",
        args.dir.display()
    ));
    let scope = if args.all_versions {
        MirrorScope::AllVersions
    } else {
        MirrorScope::Newest
    };
    let written = mirror_assets(&set, &args.dir, scope, &renderer)
        .await
        .map_err(failed)?;
    renderer.finish_line(&format!(
        "{written} asset(s) written to {}",
        args.dir.display()
    ));
    Ok(())
}

/// First 12 characters of a revision.
fn short(rev: &str) -> &str {
    rev.get(..12).unwrap_or(rev)
}

async fn list() -> Result<()> {
    let cfg = load_plugin_config().await?;
    let set = open_registries(&cfg, RefreshMode::Offline).await?;
    if set.registries.is_empty() {
        println!("  No registry is available.");
        return Ok(());
    }
    let mut table = Table::new(&["NAME", "SOURCE", "REV", "FETCHED", "PLUGINS"]);
    table.set_indent(2);
    for registry in &set.registries {
        let source = match &registry.kind {
            SourceKind::Git { url, reference } => format!("{url} ({reference})"),
            SourceKind::Path { path } => path.display().to_string(),
            _ => String::new(),
        };
        table.add_row(vec![
            registry.name.clone(),
            source,
            registry
                .rev
                .as_deref()
                .map_or_else(|| "-".to_string(), |rev| short(rev).to_string()),
            registry.fetched_at.map_or_else(
                || "-".to_string(),
                |at| at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            ),
            registry.catalog.plugins.len().to_string(),
        ]);
    }
    table.print();
    Ok(())
}

async fn update(args: UpdateArgs) -> Result<()> {
    let cfg = load_plugin_config().await?;
    let rollback = if args.reset {
        Rollback::Accept
    } else {
        Rollback::Reject
    };
    let reports = refresh(
        &cfg.effective_registries(),
        &cfg.registry_cache_dir,
        args.name.as_deref(),
        rollback,
    )
    .await;
    let mut errors = 0_usize;
    for report in &reports {
        let name = &report.name;
        match (&report.error, &report.previous, &report.rev) {
            (Some(error), _, _) => {
                errors += 1;
                println!("  {name:<16} error: {error}");
            }
            (None, _, None) => println!("  {name:<16} local directory"),
            (None, Some(previous), Some(rev)) if previous == rev => {
                println!("  {name:<16} {} up to date", short(rev));
            }
            (None, Some(previous), Some(rev)) => {
                println!("  {name:<16} {} \u{2192} {}", short(previous), short(rev));
            }
            (None, None, Some(rev)) => println!("  {name:<16} {}", short(rev)),
        }
    }
    if errors == 0 {
        Ok(())
    } else {
        Err(CliError::CommandFailed(format!(
            "{errors} registry update(s) failed"
        )))
    }
}
