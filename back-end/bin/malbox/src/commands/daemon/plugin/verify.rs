use clap::Parser;
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::{CliError, Result};
use malbox_cli_common::types::OutputFormat;
use malbox_cli_common::utils::format::Brand;
use malbox_plugin_manifest::api::{PLUGIN_API, PLUGIN_API_MIN_SUPPORTED};
use malbox_plugin_manifest::binary::PluginApiSource;
use malbox_plugin_registry::verify::{VerifyReport, verify_plugin};
use std::path::PathBuf;

#[derive(Parser)]
pub(crate) struct VerifyCommand {
    /// Plugin directory or release archive (`<plugin>-<version>-<target>.tar.gz`)
    path: PathBuf,
}

impl Command for VerifyCommand {
    #[expect(clippy::unused_async_trait_impl, reason = "synchronous command")]
    async fn execute(self, ctx: &Context) -> Result<()> {
        let report = verify_plugin(&self.path);
        match ctx.format {
            OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
            _ => print_report(&report),
        }

        if report.is_ok() {
            Ok(())
        } else {
            Err(CliError::CommandFailed(format!(
                "{} failed verification with {} problem(s)",
                self.path.display(),
                report.problems.len()
            )))
        }
    }
}

fn print_report(report: &VerifyReport) {
    let unknown = || "?".to_string();
    println!(
        "  Name:          {}",
        report.name.clone().unwrap_or_else(unknown)
    );
    println!(
        "  Version:       {}",
        report.version.clone().unwrap_or_else(unknown)
    );
    println!(
        "  Type:          {}",
        report.plugin_type.clone().unwrap_or_else(unknown)
    );
    match (report.api, &report.api_source) {
        (Some(api), Some(source)) => {
            println!("  Plugin API:    {api} (from {})", source_label(*source));
        }
        (Some(api), None) => println!("  Plugin API:    {api}"),
        (None, _) => println!("  Plugin API:    unknown"),
    }
    println!(
        "  Compatible:    {} (this malbox supports {PLUGIN_API_MIN_SUPPORTED}..={PLUGIN_API})",
        if report.compatible { "yes" } else { "no" }
    );
    println!();
    if report.is_ok() {
        println!(
            "  {} Plugin passed verification",
            Brand::success().apply_to("\u{2713}")
        );
    }
    for problem in &report.problems {
        println!("  {} {problem}", Brand::error().apply_to("\u{2717}"));
    }
}

/// Human-readable name of where a plugin API was read from.
fn source_label(source: PluginApiSource) -> &'static str {
    match source {
        PluginApiSource::BinaryRecord => "binary",
        PluginApiSource::Manifest => "manifest",
        _ => "unknown source",
    }
}
