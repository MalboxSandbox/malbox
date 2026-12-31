use super::{
    ReleaseFlags, api_label, confirm_reinstall, contexts, failed, hold_install_lock,
    load_plugin_config, open_registries,
};
use crate::commands::plugin::LocalFlags;
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format;
use crate::utils::install_renderer::InstallRenderer;
use clap::Args;
use malbox_installer::Channel;
use malbox_plugin_registry::deps::{UnmetDependency, UnmetReason};
use malbox_plugin_registry::install::{ExistingInstall, install_resolved_plugin, resolve_plugin};
use malbox_plugin_registry::registries::RegistrySet;
use malbox_plugin_registry::resolve::{
    InstallStrategy, RefSelector, RequestedStrategy, ResolveOptions, SpecifierSource,
    parse_specifier, resolve_selector,
};
use malbox_plugin_registry::target::Target;
use serde_json::{Value, json};

/// `malbox plugin install`, through the daemon or on this host.
#[derive(Args)]
#[command(after_help = "Examples:\n  \
                  malbox plugin install yara-scanner\n  \
                  malbox plugin install yara-scanner@1.2.0\n  \
                  malbox plugin install yara-scanner --branch main\n  \
                  malbox plugin install acme-corp/plugins --path plugins/custom\n  \
                  malbox plugin install ./my-plugin        into this host's plugins directory")]
pub(crate) struct InstallCommand {
    /// Plugin name, name@version, owner/repo, or a directory on this host (./my-plugin)
    pub(in crate::commands::plugin) plugin: String,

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

    /// Replace an existing installation
    #[arg(long)]
    pub(in crate::commands::plugin) force: bool,

    #[command(flatten)]
    release_flags: ReleaseFlags,

    /// Registry to look the plugin up in, when several list it
    #[arg(long, value_name = "NAME")]
    registry: Option<String>,

    #[command(flatten)]
    pub(in crate::commands::plugin) flags: LocalFlags,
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
            Self::Local => format!("Installing {name} ({pin_label}) from local source"),
            Self::Source => format!("Installing {name} ({pin_label}) from source"),
            Self::Prebuilt => format!("Installing {name} ({pin_label})"),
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
    /// Body of `POST /v1/marketplace/install`.
    pub(in crate::commands::plugin) fn request(&self) -> Value {
        let strategy = if self.source {
            "source"
        } else if self.prebuilt {
            "prebuilt"
        } else {
            "auto"
        };
        json!({
            "plugin": self.plugin,
            "registry": self.registry,
            "release": self.release,
            "branch": self.branch,
            "rev": self.rev,
            "path": self.path,
            "strategy": strategy,
            "pre": self.release_flags.pre,
            "ignore_api": self.release_flags.ignore_api,
            "force": self.force,
        })
    }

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
                specifier.registry.clone_from(&self.registry);
            }
            _ if self.registry.is_some() => {
                return Err(CliError::CommandFailed(
                    "--registry only applies to registry plugin names".into(),
                ));
            }
            SpecifierSource::Direct { .. } if self.flags.offline => {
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

impl InstallCommand {
    /// Installs into this host's plugins directory.
    pub(in crate::commands::plugin) async fn run_local(self, ctx: &Context) -> Result<()> {
        let plugins_config = load_plugin_config().await?;
        let plugins_dir = &plugins_config.directory;

        let mut specifier = parse_specifier(&self.plugin).map_err(failed)?;

        let is_local = matches!(specifier.source, SpecifierSource::Local { .. });
        let strategy = self.requested_strategy(&mut specifier)?;

        // Only a registry lookup reads the registries.
        let registries = if matches!(specifier.source, SpecifierSource::Registry) {
            open_registries(&plugins_config, self.flags.fetch().mode(&plugins_config)).await?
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
            format::warn(format!(
                "{} has no prebuilt archive for {}",
                resolved.name,
                Target::host().map_or("this host", Target::as_str)
            ));
            ctx.confirm("Build it from source?")?;
        }

        // Ask before taking the lock: a concurrent install that lands in
        // between surfaces as an "already installed" error, not a stalled prompt.
        let installed = plugins_dir.join(&resolved.name).exists();
        let force = if installed {
            if !(self.force
                || ctx.yes
                || confirm_reinstall(&format!(
                    "{} is already installed. Reinstall {}?",
                    resolved.name,
                    resolved.pin.label(&resolved.version)
                )))
            {
                format::note(format!(
                    "{} is already installed and was left as it is (--force replaces it)",
                    resolved.name
                ));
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

        if ctx.json() {
            print_json(&json!({
                "name": outcome.name,
                "version": outcome.version,
                "plugin_type": outcome.plugin_type,
                "directory": outcome.plugin_dir,
                "api": outcome.api,
                "method": method.summary(),
            }))?;
        } else {
            format::success(format!(
                "{} {} installed ({} plugin, {}, plugin API {})",
                outcome.name,
                if is_local {
                    outcome.version.clone()
                } else {
                    pin.label(&outcome.version)
                },
                outcome.plugin_type,
                method.summary(),
                api_label(outcome.api),
            ));
        }
        report_unmet(&outcome.unmet_deps);
        Ok(())
    }
}

/// Names each unmet optional dependency, with why and how to fix it.
fn report_unmet(unmet_deps: &[UnmetDependency]) {
    for unmet in unmet_deps {
        let dep = &unmet.dependency;
        format::warn(format!(
            "Works with {} {} ({})",
            dep.name, dep.version, unmet.reason
        ));
        let verb = match unmet.reason {
            UnmetReason::Missing => "install",
            _ => "update",
        };
        format::hint(format!("malbox plugin {verb} {} --local", dep.name));
    }
}
