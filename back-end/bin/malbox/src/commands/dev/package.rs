use crate::command::Command;
use crate::commands::plugin::local::failed;
use crate::context::{Context, print_json};
use crate::error::Result;
use crate::output::format::{self, INDENT};
use crate::output::table::Detail;
use crate::output::text::bytes;
use crate::utils::install_renderer::InstallRenderer;
use clap::Parser;
use malbox_plugin_registry::package::{PackageOptions, PackageOutcome, describe, package_plugin};
use malbox_plugin_registry::target::Target;
use std::path::PathBuf;

/// Build and package a plugin into release archives.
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
        let plan = describe(&self.path).map_err(failed)?;
        if self.list_targets {
            if ctx.json() {
                print_json(&plan)?;
            } else {
                Detail::new()
                    .field("Name", &plan.name)
                    .field("Version", &plan.version)
                    .field("Kind", plan.kind.as_str())
                    .field("Targets", target_list(&plan))
                    .print();
            }
            return Ok(());
        }

        let renderer = InstallRenderer::new(format!("Packaging {} {}", plan.name, plan.version));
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

        if ctx.json() {
            return print_json(&outcome);
        }
        for asset in &outcome.assets {
            let size = bytes(i64::try_from(asset.size).unwrap_or(i64::MAX));
            format::success(format!("{}  {size}", asset.file));
            println!("{INDENT}  sha256 {}", asset.sha256);
        }
        if let Some(draft) = &outcome.draft {
            Detail::new()
                .field("Release draft", draft.display())
                .print();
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
