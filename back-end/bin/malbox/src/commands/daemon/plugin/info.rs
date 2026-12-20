use super::search::type_label;
use super::{RegistryFlags, api_label, failed, load_plugin_config, open_registries};
use clap::Parser;
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::Result;
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::catalog::{PluginRecord, Provenance, ReleaseRecord, Runtime};
use malbox_plugin_registry::deps::unmet_reason;
use malbox_plugin_registry::lockfile::{InstallSource, LockedPlugin, Lockfile};
use malbox_plugin_registry::registries::LoadedRegistry;

#[derive(Parser)]
pub(crate) struct InfoCommand {
    /// Plugin name
    name: String,

    #[command(flatten)]
    registry_flags: RegistryFlags,
}

impl Command for InfoCommand {
    async fn execute(self, _ctx: &Context) -> Result<()> {
        let plugins_config = load_plugin_config().await?;
        let plugins_dir = &plugins_config.directory;

        let lockfile_path = Lockfile::lockfile_path(plugins_dir);
        let lockfile = Lockfile::load(&lockfile_path).map_err(failed)?;
        let registries = open_registries(
            &plugins_config,
            self.registry_flags.offline.mode(&plugins_config),
        )
        .await?;

        let mut found = false;
        let manifest_path = plugins_dir.join(&self.name).join("plugin.toml");
        let installed_manifest = manifest_path
            .exists()
            .then(|| malbox_plugin_core::manifest::parse_manifest(&manifest_path).ok())
            .flatten();
        let print_capabilities = || {
            if let Some(manifest) = installed_manifest.as_ref().filter(|m| m.is_wasm()) {
                println!("  Capabilities:  {}", manifest.capabilities.summary());
            }
        };

        // Without --registry, prefer the registry the plugin was installed
        // from, so a name listed by several registries is not ambiguous.
        let registry = self.registry_flags.registry.as_deref().or_else(|| {
            lockfile
                .plugins
                .get(&self.name)
                .and_then(|locked| locked.registry.as_ref())
                .map(|locked| locked.name.as_str())
                .filter(|name| registries.get(name).is_some())
        });
        match registries.find(&self.name, registry) {
            Ok((registry, record)) => {
                found = true;
                print_record(registry, record, &lockfile, &print_capabilities);
            }
            Err(RegistryError::PluginNotFound(_)) => {
                if let Some(manifest) = &installed_manifest {
                    found = true;
                    println!("  Name:          {}", manifest.plugin.name);
                    if let Some(desc) = &manifest.plugin.description {
                        println!("  Description:   {desc}");
                    }
                    println!("  Version:       {}", manifest.plugin.version);
                    println!(
                        "  Type:          {}",
                        type_label(manifest.plugin.plugin_type)
                    );
                    print_capabilities();
                    if !manifest.plugin.authors.is_empty() {
                        println!("  Authors:       {}", manifest.plugin.authors.join(", "));
                    }
                    println!("  (local plugin \u{2014} not in a registry)");
                }
            }
            Err(e) => return Err(failed(e)),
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

/// Print what `registry` lists about a plugin.
fn print_record(
    registry: &LoadedRegistry,
    record: &PluginRecord,
    lockfile: &Lockfile,
    print_capabilities: &dyn Fn(),
) {
    println!("  Name:          {}", record.name);
    println!("  Description:   {}", record.description);
    println!("  Type:          {}", type_label(record.plugin_type));
    print_capabilities();
    match &registry.rev {
        Some(rev) => println!(
            "  Registry:      {} ({})",
            registry.name,
            rev.get(..12).unwrap_or(rev)
        ),
        None => println!("  Registry:      {}", registry.name),
    }
    println!(
        "  Official:      {}",
        if record.official { "yes" } else { "no" }
    );
    match &record.path {
        Some(path) => println!("  Repository:    {} ({path})", record.repository),
        None => println!("  Repository:    {}", record.repository),
    }
    if !record.authors.is_empty() {
        println!("  Authors:       {}", record.authors.join(", "));
    }
    if let Some(license) = &record.license {
        println!("  License:       {license}");
    }
    if !record.categories.is_empty() {
        println!("  Categories:    {}", record.categories.join(", "));
    }
    if !record.keywords.is_empty() {
        println!("  Keywords:      {}", record.keywords.join(", "));
    }
    if let Some(url) = &record.homepage {
        println!("  Homepage:      {url}");
    }
    if !record.requires.is_empty() {
        println!("  Dependencies:");
        for dep in &record.requires {
            match unmet_reason(dep, lockfile) {
                Some(reason) => println!("    - {} {} ({reason})", dep.name, dep.version),
                None => println!("    - {} {}", dep.name, dep.version),
            }
        }
    }
    if !record.releases.is_empty() {
        println!("  Releases:");
        for release in &record.releases {
            println!("    - {}", release_line(release));
        }
    }
}

/// One release: version, plugin API, runtime, build provenance and, when
/// withdrawn, why.
fn release_line(release: &ReleaseRecord) -> String {
    let runtime = match release.runtime {
        Runtime::Native => "native",
        Runtime::Python => "python",
        Runtime::Wasm => "wasm",
        _ => "unknown runtime",
    };
    let provenance = match release.provenance {
        Provenance::ReleaseWorkflow => "verified build",
        _ => "unverified build",
    };
    let yanked = release
        .yanked
        .as_ref()
        .map_or_default(|reason| format!(" (yanked: {reason})"));
    format!(
        "{:<16} plugin API {}  {runtime}  {provenance}{yanked}",
        release.version,
        api_label(Some(release.api))
    )
}

/// Print how and when a plugin was installed.
fn print_installed(installed: &LockedPlugin) {
    println!();
    println!(
        "  Installed:     {}",
        installed.pin.label(&installed.version)
    );
    if let Some(commit) = &installed.commit {
        println!("  Commit:        {commit}");
    }
    println!("  Install date:  {}", installed.installed_at);
    println!("  Plugin API:    {}", api_label(installed.api));

    let source = match (installed.source, &installed.registry) {
        (InstallSource::Registry, Some(registry)) => format!("registry {}", registry.name),
        (InstallSource::Registry, None) => "registry".to_string(),
        (InstallSource::Direct, _) => "direct".to_string(),
        (InstallSource::Local, _) => "local".to_string(),
    };
    println!("  Source:        {source}");
}
