use super::{api_label, load_plugin_config};
use clap::Parser;
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::{CliError, Result};
use malbox_plugin_registry::client::RegistryClient;
use malbox_plugin_registry::deps::unmet_reason;
use malbox_plugin_registry::lockfile::Lockfile;

#[derive(Parser)]
pub(crate) struct InfoCommand {
    /// Plugin name
    name: String,
}

impl Command for InfoCommand {
    async fn execute(self, _ctx: &Context) -> Result<()> {
        let (plugins_config, registry_config) = load_plugin_config().await?;
        let plugins_dir = &plugins_config.directory;

        let lockfile_path = Lockfile::lockfile_path(plugins_dir);
        let lockfile =
            Lockfile::load(&lockfile_path).map_err(|e| CliError::CommandFailed(e.to_string()))?;

        let client = RegistryClient::new(
            &registry_config.repository,
            registry_config.cache_dir.clone(),
        )
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;

        let mut found = false;
        let manifest_path = plugins_dir.join(&self.name).join("plugin.toml");
        let installed_manifest = manifest_path
            .exists()
            .then(|| malbox_plugin_manifest::parse_manifest(&manifest_path).ok())
            .flatten();
        let print_capabilities = || {
            if let Some(manifest) = installed_manifest.as_ref().filter(|m| m.is_wasm()) {
                println!("  Capabilities:  {}", manifest.capabilities.summary());
            }
        };

        if let Ok(meta) = client.fetch_plugin_metadata(&self.name).await {
            found = true;
            println!("  Name:          {}", meta.name);
            println!("  Description:   {}", meta.description);
            println!("  Type:          {}", meta.plugin_type);
            print_capabilities();
            println!("  Repository:    {}", meta.repository);
            if !meta.authors.is_empty() {
                println!("  Authors:       {}", meta.authors.join(", "));
            }
            if let Some(ref license) = meta.license {
                println!("  License:       {license}");
            }
            if !meta.categories.is_empty() {
                println!("  Categories:    {}", meta.categories.join(", "));
            }
            if !meta.keywords.is_empty() {
                println!("  Keywords:      {}", meta.keywords.join(", "));
            }
            if let Some(url) = &meta.homepage {
                println!("  Homepage:      {url}");
            }
            if !meta.requires.is_empty() {
                println!("  Dependencies:");
                for dep in &meta.requires {
                    match unmet_reason(dep, &lockfile) {
                        Some(reason) => println!("    - {} {} ({reason})", dep.name, dep.version),
                        None => println!("    - {} {}", dep.name, dep.version),
                    }
                }
            }
            if !meta.releases.is_empty() {
                let mut releases: Vec<_> = meta.releases.iter().collect();
                releases.sort_by(|a, b| b.version.cmp(&a.version));
                println!("  Releases:");
                for release in releases {
                    println!(
                        "    - {:<16} plugin API {}",
                        release.version,
                        api_label(Some(release.api))
                    );
                }
            }
        } else if let Some(manifest) = &installed_manifest {
            found = true;
            println!("  Name:          {}", manifest.plugin.name);
            if let Some(ref desc) = manifest.plugin.description {
                println!("  Description:   {desc}");
            }
            println!("  Version:       {}", manifest.plugin.version);
            println!("  Type:          {:?}", manifest.plugin.plugin_type);
            print_capabilities();
            if !manifest.plugin.authors.is_empty() {
                println!("  Authors:       {}", manifest.plugin.authors.join(", "));
            }
            println!("  (local plugin \u{2014} not in registry)");
        }

        if let Some(installed) = lockfile.plugins.get(&self.name) {
            found = true;
            print_installed(installed);
        }

        if !found {
            println!("  Plugin '{}' not found.", self.name);
        }

        Ok(())
    }
}

/// Print how and when a plugin was installed.
fn print_installed(installed: &malbox_plugin_registry::lockfile::LockedPlugin) {
    println!();
    println!(
        "  Installed:     {}",
        installed.pin.label(&installed.version)
    );
    if let Some(ref commit) = installed.commit {
        println!("  Commit:        {commit}");
    }
    println!("  Install date:  {}", installed.installed_at);
    println!("  Plugin API:    {}", api_label(installed.api));

    let source = match installed.source {
        malbox_plugin_registry::lockfile::InstallSource::Registry => "registry",
        malbox_plugin_registry::lockfile::InstallSource::Direct => "direct",
        malbox_plugin_registry::lockfile::InstallSource::Local => "local",
    };
    println!("  Source:        {source}");
}
