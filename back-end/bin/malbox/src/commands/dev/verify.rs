use crate::command::Command;
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format::{self, INDENT, Tone};
use crate::output::table::Detail;
use crate::output::text::plural;
use clap::Parser;
use malbox_plugin_core::api::{PLUGIN_API, PLUGIN_API_MIN_SUPPORTED};
use malbox_plugin_core::manifest::binary::PluginApiSource;
use malbox_plugin_registry::verify::{VerifyReport, verify_plugin};
use std::path::PathBuf;

/// Check a plugin directory or release archive against this malbox's plugin API.
#[derive(Parser)]
pub(crate) struct VerifyCommand {
    /// Plugin directory or release archive (`<plugin>-<version>-<target>.tar.gz`)
    path: PathBuf,
}

impl Command for VerifyCommand {
    #[expect(clippy::unused_async_trait_impl, reason = "synchronous command")]
    async fn execute(self, ctx: &Context) -> Result<()> {
        let report = verify_plugin(&self.path);
        if ctx.json() {
            print_json(&report)?;
        } else {
            print_report(&report);
        }

        if report.is_ok() {
            Ok(())
        } else {
            Err(CliError::CommandFailed(format!(
                "{} has {}",
                self.path.display(),
                plural(report.problems.len(), "problem")
            )))
        }
    }
}

fn print_report(report: &VerifyReport) {
    let known = |value: &Option<String>| value.clone().unwrap_or_else(|| "?".into());
    let api = match (report.api, &report.api_source) {
        (Some(api), Some(source)) => format!("{api} (from {})", source_label(*source)),
        (Some(api), None) => api.to_string(),
        (None, _) => "unknown".into(),
    };
    let supported = format!("this malbox supports {PLUGIN_API_MIN_SUPPORTED} to {PLUGIN_API}");
    let compatible = if report.compatible {
        Tone::Good.label(supported)
    } else {
        Tone::Bad.label(supported)
    };
    Detail::new()
        .field("Name", known(&report.name))
        .field("Version", known(&report.version))
        .field("Type", known(&report.plugin_type))
        .field("Plugin API", api)
        .field("Compatible", compatible)
        .print();
    if report.is_ok() {
        format::success("The plugin can be installed");
    }
    for problem in &report.problems {
        println!("{INDENT}{}", Tone::Bad.label(problem));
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
