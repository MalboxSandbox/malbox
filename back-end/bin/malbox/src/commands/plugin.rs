use crate::api::ApiClient;
use crate::api::plugins::PluginInfo;
use crate::commands::Command;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{self, Detail, Table, styled_status};
use crate::types::OutputFormat;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    about = "View analysis plugins",
    after_help = "Examples:\n  malbox plugin list\n  malbox plugin list --type guest\n  malbox plugin info guest-exec-checker"
)]
pub(crate) struct PluginCommand {
    #[command(subcommand)]
    command: PluginCommands,
}

#[derive(Subcommand)]
enum PluginCommands {
    /// List registered plugins
    List(ListArgs),
    /// Show a plugin and the parameters a task may set with --param
    Info(InfoArgs),
}

#[derive(Parser)]
struct ListArgs {
    /// Filter by plugin type (e.g., "guest", "host")
    #[arg(long)]
    r#type: Option<String>,
}

#[derive(Parser)]
struct InfoArgs {
    /// Plugin name, as `malbox plugin list` shows it
    name: String,
}

impl Command for PluginCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            PluginCommands::List(args) => list(&ctx.api, args).await,
            PluginCommands::Info(args) => info(ctx, args).await,
        }
    }
}

async fn list(api: &ApiClient, args: ListArgs) -> Result<()> {
    let plugins = api.list_plugins(args.r#type.as_deref()).await?;

    if plugins.is_empty() {
        format::empty("No plugins found.");
        return Ok(());
    }

    let mut table = Table::new(&["NAME", "VERSION", "TYPE", "API", "STATE", "DESCRIPTION"]);

    for p in &plugins {
        table.add_row(vec![
            p.name.clone(),
            p.version.clone(),
            p.plugin_type.clone(),
            p.api.clone(),
            styled_status(&p.state),
            p.description.as_deref().unwrap_or("-").to_string(),
        ]);
    }

    table.print();
    format::total(plugins.len(), "plugin");
    Ok(())
}

async fn info(ctx: &Context, args: InfoArgs) -> Result<()> {
    let plugin = find_plugin(ctx.api.list_plugins(None).await?, &args.name)?;
    if matches!(ctx.format, OutputFormat::Json) {
        println!("{}", serde_json::to_string_pretty(&plugin)?);
        return Ok(());
    }

    Detail::new()
        .field("Name", &plugin.name)
        .field("Version", &plugin.version)
        .field("Type", &plugin.plugin_type)
        .field_opt("Description", plugin.description.as_deref())
        .print();
    println!();
    let rows = parameter_rows(&plugin);
    if rows.is_empty() {
        format::empty("No editable task parameters.");
        return Ok(());
    }
    let mut table = Table::new(&["PARAMETER", "TYPE", "DEFAULT", "DESCRIPTION"]);
    // Names and defaults are copied into --param.
    table.pin(0);
    table.pin(2);
    for row in rows {
        table.add_row(row);
    }
    table.print();
    Ok(())
}

/// The plugin named exactly `name`.
fn find_plugin(plugins: Vec<PluginInfo>, name: &str) -> Result<PluginInfo> {
    plugins
        .into_iter()
        .find(|p| p.name == name)
        .ok_or_else(|| CliError::CommandFailed(format!("plugin '{name}' not found")))
}

/// One row per task parameter, by name: name, type, default as JSON, and
/// description.
fn parameter_rows(plugin: &PluginInfo) -> Vec<Vec<String>> {
    plugin
        .parameters
        .iter()
        .map(|(name, p)| {
            vec![
                name.clone(),
                p.kind.clone(),
                p.default.to_string(),
                p.description.as_deref().unwrap_or("-").to_string(),
            ]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plugin(parameters: &serde_json::Value) -> PluginInfo {
        serde_json::from_value(serde_json::json!({
            "name": "guest-exec-checker",
            "version": "0.1.0",
            "description": null,
            "plugin_type": "guest",
            "state": "ephemeral",
            "api": "3.2",
            "parameters": parameters,
        }))
        .unwrap()
    }

    #[test]
    fn parameter_rows_are_sorted_json_defaults() {
        let p = plugin(&serde_json::json!({
            "label": {"type": "string", "default": "say \"hi\"", "description": null},
            "include_process_listing": {"type": "bool", "default": true, "description": "Show it"},
            "items": {"type": "list", "default": ["a", "b"], "description": null},
        }));
        assert_eq!(
            parameter_rows(&p),
            [
                ["include_process_listing", "bool", "true", "Show it"],
                ["items", "list", r#"["a","b"]"#, "-"],
                ["label", "string", r#""say \"hi\"""#, "-"],
            ]
        );
        assert_eq!(
            parameter_rows(&plugin(&serde_json::json!({}))),
            Vec::<Vec<String>>::new()
        );
    }

    #[test]
    fn find_plugin_matches_the_exact_name() {
        let found = find_plugin(vec![plugin(&serde_json::json!({}))], "guest-exec-checker");
        assert_eq!(found.unwrap().name, "guest-exec-checker");
        let missing = find_plugin(vec![plugin(&serde_json::json!({}))], "guest-exec");
        assert!(matches!(
            missing,
            Err(CliError::CommandFailed(m)) if m == "plugin 'guest-exec' not found"
        ));
    }
}
