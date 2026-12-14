use super::{
    RegistryFlags, ReleaseFlags, api_label, confirm_reinstall, contexts, failed, hold_install_lock,
    load_plugin_config, open_registries,
};
use crate::utils::install_renderer::InstallRenderer;
use clap::Parser;
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::{CliError, Result};
use malbox_cli_common::utils::format::Brand;
use malbox_installer::Channel;
use malbox_plugin_registry::deps::{UnmetDependency, UnmetReason};
use malbox_plugin_registry::install::{ExistingInstall, install_resolved_plugin, resolve_plugin};
use malbox_plugin_registry::registries::RegistrySet;
use malbox_plugin_registry::resolve::{
    InstallStrategy, RefSelector, RequestedStrategy, ResolveOptions, SpecifierSource,
    parse_specifier, resolve_selector,
};
use malbox_plugin_registry::target::Target;

#[derive(Parser)]
pub(crate) struct InstallCommand {
    /// Plugin name, name@version, or owner/repo
    plugin: String,

    /// Force build from source (skip prebuilt asset search)
    #[arg(long, conflicts_with = "prebuilt")]
    source: bool,

    /// Only use prebuilt assets (error if none available)
    #[arg(long, conflicts_with = "source")]
    prebuilt: bool,

    /// Install a specific published release (e.g. 1.2.3)
    #[arg(long, value_name = "VERSION", conflicts_with_all = ["branch", "rev"])]
    release: Option<String>,

    /// Build from a branch's latest commit (source build)
    #[arg(long, value_name = "NAME", conflicts_with_all = ["release", "rev", "prebuilt"])]
    branch: Option<String>,

    /// Build from a specific commit; expects a full 40-char SHA (source build)
    #[arg(long, value_name = "SHA", conflicts_with_all = ["release", "branch", "prebuilt"])]
    rev: Option<String>,

    /// Subdirectory of the repository holding the plugin; owner/repo installs only
    #[arg(long, value_name = "DIR")]
    path: Option<String>,

    /// Overwrite existing installation
    #[arg(long)]
    force: bool,

    #[command(flatten)]
    release_flags: ReleaseFlags,

    #[command(flatten)]
    registry_flags: RegistryFlags,
}

/// Where the plugin artifact comes from; drives step list, header and summary.
#[derive(Clone, Copy)]
enum InstallMethod {
    Local,
    Source,
    Prebuilt,
}

impl InstallMethod {
    /// Progress renderer titled for this install, with its known steps pre-listed.
    fn renderer(self, name: &str, pin_label: &str) -> InstallRenderer {
        let header = match self {
            Self::Local => format!("\u{27d0} Installing {name} ({pin_label}) from local source"),
            Self::Source => format!("\u{27d0} Installing {name} ({pin_label}) from source"),
            Self::Prebuilt => format!("\u{27d0} Installing {name} ({pin_label})"),
        };
        let renderer = InstallRenderer::new(&header);
        match self {
            // Local steps stream in from install_from_local (build or copy);
            // no fixed pending list, since we do not know which until it runs.
            Self::Local => {}
            // Build step names depend on the plugin kind and target, and
            // steps reported later are appended in order, so only the fixed
            // leading steps are pre-listed.
            Self::Source => {
                renderer.add_pending_steps(&["Cloning repository", "Detecting build system"]);
            }
            Self::Prebuilt => renderer.add_pending_steps(&[
                "Downloading asset",
                "Extracting archive",
                "Validating plugin manifest",
                "Installing to plugins directory",
            ]),
        }
        renderer
    }

    fn summary(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Source => "from source",
            Self::Prebuilt => "prebuilt",
        }
    }
}

impl InstallCommand {
    /// Validates the CLI ref flags against the specifier and picks the build
    /// strategy, updating `specifier.selector` from `--release/--branch/--rev`.
    fn requested_strategy(
        &self,
        specifier: &mut malbox_plugin_registry::resolve::PluginSpecifier,
    ) -> Result<RequestedStrategy> {
        if matches!(specifier.source, SpecifierSource::Local { .. })
            && (self.release.is_some()
                || self.branch.is_some()
                || self.rev.is_some()
                || self.source
                || self.prebuilt
                || self.release_flags.channel() == Channel::Nightly)
        {
            return Err(CliError::CommandFailed(
                "--release/--branch/--rev/--source/--prebuilt/--pre do not apply to a local path"
                    .into(),
            ));
        }

        specifier.selector = resolve_selector(
            specifier.selector.clone(),
            self.release.clone(),
            self.branch.clone(),
            self.rev.clone(),
        )
        .map_err(failed)?;

        match (&mut specifier.source, &self.path) {
            (SpecifierSource::Direct { subdir, .. }, path) => subdir.clone_from(path),
            (_, Some(_)) => {
                return Err(CliError::CommandFailed(
                    "--path only applies to owner/repo".into(),
                ));
            }
            (_, None) => {}
        }
        match specifier.source {
            SpecifierSource::Registry => {
                specifier.registry.clone_from(&self.registry_flags.registry);
            }
            _ if self.registry_flags.registry.is_some() => {
                return Err(CliError::CommandFailed(
                    "--registry only applies to registry plugin names".into(),
                ));
            }
            SpecifierSource::Direct { .. } if self.registry_flags.offline.offline => {
                return Err(CliError::CommandFailed(
                    "--offline does not apply to owner/repo, which always contacts GitHub".into(),
                ));
            }
            _ => {}
        }

        let is_source_ref = matches!(
            specifier.selector,
            RefSelector::Branch(_) | RefSelector::Commit(_)
        );

        Ok(if is_source_ref || self.source {
            RequestedStrategy::SourceOnly
        } else if self.prebuilt {
            RequestedStrategy::PrebuiltOnly
        } else {
            RequestedStrategy::PrebuiltWithFallback
        })
    }
}

impl Command for InstallCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let plugins_config = load_plugin_config().await?;
        let plugins_dir = &plugins_config.directory;

        let mut specifier = parse_specifier(&self.plugin).map_err(failed)?;

        let is_local = matches!(specifier.source, SpecifierSource::Local { .. });
        let strategy = self.requested_strategy(&mut specifier)?;

        if is_local {
            println!("  \u{25b8} Reading local plugin...");
        } else {
            println!("  \u{25b8} Fetching plugin metadata...");
        }
        // Only a registry lookup reads the registries.
        let registries = if matches!(specifier.source, SpecifierSource::Registry) {
            let mode = self.registry_flags.offline.mode(&plugins_config);
            open_registries(&plugins_config, mode).await?
        } else {
            RegistrySet::default()
        };
        let (resolve_ctx, install_ctx) = contexts(&plugins_config, &registries);

        let options = ResolveOptions {
            strategy,
            channel: self.release_flags.channel(),
            api_check: self.release_flags.api_check(),
        };
        let resolved = resolve_plugin(&specifier, &resolve_ctx, options)
            .await
            .map_err(failed)?;

        if matches!(strategy, RequestedStrategy::PrebuiltWithFallback)
            && matches!(resolved.strategy, InstallStrategy::Source { .. })
        {
            warn_no_prebuilt(&resolved.name);
            if !ctx.yes && !confirm_build_from_source()? {
                println!("  Installation cancelled.");
                return Ok(());
            }
        }

        // Ask before taking the lock: a concurrent install that lands in
        // between surfaces as an "already installed" error, not a stalled prompt.
        let installed = plugins_dir.join(&resolved.name).exists();
        let force = if installed {
            if !(self.force
                || ctx.yes
                || confirm_reinstall(&format!(
                    "{} is already installed. Reinstall {}? ",
                    resolved.name,
                    resolved.pin.label(&resolved.version)
                )))
            {
                println!("  Installation cancelled.");
                return Ok(());
            }
            true
        } else {
            self.force
        };
        let _lock = hold_install_lock(plugins_dir)?;

        let method = if is_local {
            InstallMethod::Local
        } else if matches!(resolved.strategy, InstallStrategy::Source { .. }) {
            InstallMethod::Source
        } else {
            InstallMethod::Prebuilt
        };
        let pin = resolved.pin.clone();

        let renderer = method.renderer(&resolved.name, &pin.label(&resolved.version));

        let existing = if force {
            ExistingInstall::Replace
        } else {
            ExistingInstall::Reject
        };
        let outcome = install_resolved_plugin(
            resolved,
            &install_ctx,
            existing,
            options.api_check,
            &renderer,
        )
        .await
        .map_err(failed)?;

        let method = method.summary();
        renderer.finish_line(&format!(
            "{} {} installed ({} plugin, {method}, plugin API {})",
            outcome.name,
            pin.label(&outcome.version),
            outcome.plugin_type,
            api_label(outcome.api),
        ));

        print_unmet_deps(&outcome.unmet_deps);

        Ok(())
    }
}

/// Warns about each unmet optional dependency, with why and how to fix it.
fn print_unmet_deps(unmet_deps: &[UnmetDependency]) {
    if unmet_deps.is_empty() {
        return;
    }
    let warn = Brand::warning();
    let dim = Brand::dim();
    println!();
    for unmet in unmet_deps {
        let dep = &unmet.dependency;
        println!(
            "  {} {} {} {} {}",
            warn.apply_to("\u{26a0}"),
            warn.apply_to("Unmet optional dependency:"),
            dep.name,
            dim.apply_to(&dep.version),
            dim.apply_to(format!("({})", unmet.reason)),
        );
        let hint = match unmet.reason {
            UnmetReason::Missing => "Install with: malbox daemon plugin install",
            _ => "Update with: malbox daemon plugin update",
        };
        println!("    {}", dim.apply_to(format!("{hint} {}", dep.name)));
    }
}

fn warn_no_prebuilt(name: &str) {
    println!(
        "  {} No prebuilt asset for {} on {}",
        Brand::warning().apply_to("\u{26a0}"),
        name,
        Target::host().map_or("this host", Target::as_str)
    );
}

/// Asks whether to fall back to a source build; `false` means the user declined.
fn confirm_build_from_source() -> Result<bool> {
    dialoguer::Confirm::new()
        .with_prompt("  Build from source?")
        .default(false)
        .interact()
        .map_err(|e| CliError::CommandFailed(e.to_string()))
}
