use super::failed;
use crate::utils::install_renderer::InstallRenderer;
use clap::Parser;
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::Result;
use malbox_cli_common::types::OutputFormat;
use malbox_plugin_registry::package::{PackageOptions, PackageOutcome, describe, package_plugin};
use malbox_plugin_registry::target::Target;
use std::path::PathBuf;

#[derive(Parser)]
pub(crate) struct PackageCommand {
    /// Plugin source directory (holds plugin.toml)
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Directory the archives and the release draft are written to
    #[arg(long, value_name = "DIR", default_value = "dist")]
    out: PathBuf,

    /// Package only this target (any, linux-x64, windows-x64); repeatable
    #[arg(long, value_name = "TARGET")]
    target: Vec<Target>,

    /// Package an already-built binary or component instead of building it; repeatable
    #[arg(long, value_name = "TARGET=FILE", value_parser = target_path)]
    artifact: Vec<(Target, PathBuf)>,

    /// Installed malbox C++ SDK to build a `CMake` plugin against; repeatable
    #[arg(long, value_name = "TARGET=DIR", value_parser = target_path)]
    cpp_sdk: Vec<(Target, PathBuf)>,

    /// Source commit to record (default: HEAD of the source directory)
    #[arg(long, value_name = "SHA")]
    commit: Option<String>,

    /// Fail unless this release tag names the manifest version (v<version> or <name>-v<version>)
    #[arg(long, value_name = "TAG")]
    expect_tag: Option<String>,

    /// Print what would be built, without building
    #[arg(long)]
    list_targets: bool,
}

/// Parse `<target>=<path>`.
fn target_path(value: &str) -> std::result::Result<(Target, PathBuf), String> {
    let (target, path) = value
        .split_once('=')
        .filter(|(_, path)| !path.is_empty())
        .ok_or_else(|| "expected <target>=<path>".to_string())?;
    let target = target.parse::<Target>().map_err(|e| e.to_string())?;
    Ok((target, PathBuf::from(path)))
}

impl Command for PackageCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let json = matches!(ctx.format, OutputFormat::Json);

        let plan = describe(&self.path).map_err(failed)?;
        if self.list_targets {
            if json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                println!("  name:     {}", plan.name);
                println!("  version:  {}", plan.version);
                println!("  kind:     {}", plan.kind.as_str());
                println!("  targets:  {}", target_list(&plan));
            }
            return Ok(());
        }

        let renderer =
            InstallRenderer::new(format!("\u{27d0} Packaging {} {}", plan.name, plan.version));
        let options = PackageOptions {
            out_dir: self.out,
            commit: self.commit,
            expect_tag: self.expect_tag,
            targets: self.target,
            artifacts: self.artifact.into_iter().collect(),
            cpp_sdk: self.cpp_sdk.into_iter().collect(),
        };
        let outcome = package_plugin(&self.path, &options, &renderer)
            .await
            .map_err(failed)?;

        if json {
            println!("{}", serde_json::to_string_pretty(&outcome)?);
            return Ok(());
        }
        println!();
        for asset in &outcome.assets {
            println!(
                "  {}  sha256:{}  {} bytes",
                asset.file, asset.sha256, asset.size
            );
        }
        if let Some(draft) = &outcome.draft {
            println!("  {}", draft.display());
        }
        Ok(())
    }
}

fn target_list(plan: &PackageOutcome) -> String {
    plan.targets
        .iter()
        .map(|t| t.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}
