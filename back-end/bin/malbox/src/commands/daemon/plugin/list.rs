use super::{api_label, load_plugin_config};
use clap::Parser;
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::Result;
use malbox_cli_common::utils::format::Brand;
use malbox_plugin_manifest::api::{PLUGIN_API, PLUGIN_API_MIN_SUPPORTED, check_compatible};
use malbox_plugin_manifest::parse_manifest;
use malbox_plugin_registry::lockfile::Lockfile;

#[derive(Parser)]
pub(crate) struct ListCommand;

impl Command for ListCommand {
    async fn execute(self, _ctx: &Context) -> Result<()> {
        let plugins_config = load_plugin_config().await?;
        let plugins_dir = &plugins_config.directory;
        let lockfile_path = Lockfile::lockfile_path(plugins_dir);
        let lockfile = Lockfile::load(&lockfile_path)
            .map_err(|e| malbox_cli_common::error::CliError::CommandFailed(e.to_string()))?;

        let untracked = lockfile
            .untracked_plugins(plugins_dir)
            .map_err(|e| malbox_cli_common::error::CliError::CommandFailed(e.to_string()))?;

        if lockfile.plugins.is_empty() && untracked.is_empty() {
            println!("  No plugins installed.");
            return Ok(());
        }

        println!(
            "  {:<20} {:<22} {:<8} {:<18} {:<12} SOURCE",
            "NAME", "VERSION", "TYPE", "API", "STATUS"
        );

        let mut tracked: Vec<_> = lockfile.plugins.iter().collect();
        tracked.sort_by_key(|(name, _)| name.as_str());

        let mut incompatible = Vec::new();
        for (name, plugin) in tracked {
            let manifest_path = plugins_dir.join(name).join("plugin.toml");
            let plugin_type = if manifest_path.exists() {
                parse_manifest(&manifest_path).map_or_else(
                    |_| "?".into(),
                    |m| format!("{:?}", m.plugin.plugin_type).to_lowercase(),
                )
            } else {
                "?".into()
            };

            let source = match (plugin.source, &plugin.registry) {
                (malbox_plugin_registry::lockfile::InstallSource::Registry, Some(registry)) => {
                    format!("registry:{}", registry.name)
                }
                (malbox_plugin_registry::lockfile::InstallSource::Registry, None) => {
                    "registry".to_string()
                }
                (malbox_plugin_registry::lockfile::InstallSource::Direct, _) => {
                    "direct".to_string()
                }
                (malbox_plugin_registry::lockfile::InstallSource::Local, _) => "local".to_string(),
            };

            if plugin.api.is_some_and(|api| check_compatible(api).is_err()) {
                incompatible.push(name.as_str());
            }

            println!(
                "  {:<20} {:<22} {:<8} {:<18} {:<12} {}",
                name,
                plugin.pin.label(&plugin.version),
                plugin_type,
                api_label(plugin.api),
                "tracked",
                source
            );
        }

        for name in &untracked {
            let plugin_type = parse_manifest(&plugins_dir.join(name).join("plugin.toml"))
                .map_or_else(
                    |_| "?".into(),
                    |m| format!("{:?}", m.plugin.plugin_type).to_lowercase(),
                );

            let version = parse_manifest(&plugins_dir.join(name).join("plugin.toml"))
                .map_or_else(|_| "?".into(), |m| m.plugin.version);

            println!(
                "  {:<20} {:<22} {:<8} {:<18} {:<12} \u{2014}",
                name, version, plugin_type, "?", "untracked"
            );
        }

        let total = lockfile.plugins.len() + untracked.len();
        println!("\n  {total} plugin(s) installed");

        if !incompatible.is_empty() {
            println!(
                "\n  {} {} target a plugin API outside {PLUGIN_API_MIN_SUPPORTED}..={PLUGIN_API} and will not load: {}",
                Brand::warning().apply_to("\u{26a0}"),
                incompatible.len(),
                incompatible.join(", ")
            );
            println!("    Update them with `malbox daemon plugin update <name>`.");
        }

        Ok(())
    }
}
