use super::{OfflineFlag, load_plugin_config, open_registries};
use clap::Parser;
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::Result;
use malbox_cli_common::utils::format::{Table, truncate};
use malbox_installer::Channel;
use malbox_plugin_core::manifest::PluginTypeConfig;
use malbox_plugin_registry::catalog::ReleasePolicy;

/// Widest description printed before it is shortened.
const DESCRIPTION_WIDTH: usize = 60;

#[derive(Parser)]
pub(crate) struct SearchCommand {
    /// Search query (matches name, description, categories and keywords)
    query: String,

    #[command(flatten)]
    offline: OfflineFlag,
}

impl Command for SearchCommand {
    async fn execute(self, _ctx: &Context) -> Result<()> {
        let plugins_config = load_plugin_config().await?;
        let registries =
            open_registries(&plugins_config, self.offline.mode(&plugins_config)).await?;

        let mut table = Table::new(&["NAME", "VERSION", "TYPE", "REGISTRY", "DESCRIPTION"]);
        table.set_indent(2);
        let mut found = 0_usize;
        for registry in &registries.registries {
            for record in registry.catalog.search(&self.query) {
                let version = record
                    .newest_release(Channel::Stable, ReleasePolicy::default())
                    .map_or_else(|_| "-".to_string(), |release| release.version.to_string());
                table.add_row(vec![
                    record.name.clone(),
                    version,
                    type_label(record.plugin_type).to_string(),
                    registry.name.clone(),
                    truncate(&record.description, DESCRIPTION_WIDTH),
                ]);
                found += 1;
            }
        }

        if found == 0 {
            println!("  No plugins found matching '{}'", self.query);
            return Ok(());
        }
        table.print();
        println!("\n  {found} plugin(s) found");

        Ok(())
    }
}

/// `host` or `guest`.
pub(super) fn type_label(plugin_type: PluginTypeConfig) -> &'static str {
    match plugin_type {
        PluginTypeConfig::Host => "host",
        PluginTypeConfig::Guest => "guest",
    }
}
