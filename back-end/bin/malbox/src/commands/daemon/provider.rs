//! Provider management commands.
//!
//! Manages which provider crates are compiled into the malbox daemon.
//! Providers are toggled in the daemon config's `[providers]` section and
//! compiled in by rebuilding the installed binaries (Cargo features) from
//! the installed version's source.

use crate::commands::Command;
use crate::utils::install_renderer::InstallRenderer;
use clap::{Parser, Subcommand};
use malbox_cli_common::context::Context;
use malbox_cli_common::error::{CliError, Result};
use malbox_installer::features::{default_features, provider_feature, split_features};
use malbox_installer::github::GitHubClient;
use malbox_installer::manifest::Manifest;
use malbox_installer::{GITHUB_OWNER, GITHUB_REPO};

pub(crate) mod install;
pub(crate) mod list;
pub(crate) mod rebuild;
pub(crate) mod uninstall;

pub(crate) use install::InstallCommand;
pub(crate) use list::ListCommand;
pub(crate) use rebuild::RebuildCommand;
pub(crate) use uninstall::UninstallCommand;

#[derive(Parser)]
#[command(about = "Manage virtualization providers")]
pub(crate) struct ProviderCommand {
    #[command(subcommand)]
    command: ProviderCommands,
}

#[derive(Subcommand)]
enum ProviderCommands {
    /// List providers enabled in the daemon config
    List(ListCommand),
    /// Install a provider
    Install(InstallCommand),
    /// Uninstall a provider
    Uninstall(UninstallCommand),
    /// Rebuild daemon with current provider configuration
    Rebuild(RebuildCommand),
}

impl ProviderCommand {
    /// Name under `malbox daemon` of a command that changes the installed daemon binaries;
    /// `None` for read-only commands.
    pub(crate) fn bare_metal_name(&self) -> Option<&'static str> {
        match self.command {
            ProviderCommands::List(_) => None,
            ProviderCommands::Install(_) => Some("provider install"),
            ProviderCommands::Uninstall(_) => Some("provider uninstall"),
            ProviderCommands::Rebuild(_) => Some("provider rebuild"),
        }
    }
}

impl Command for ProviderCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            ProviderCommands::List(cmd) => cmd.execute(ctx).await,
            ProviderCommands::Install(cmd) => cmd.execute(ctx).await,
            ProviderCommands::Uninstall(cmd) => cmd.execute(ctx).await,
            ProviderCommands::Rebuild(cmd) => cmd.execute(ctx).await,
        }
    }
}

/// Validate a provider name against the features the build knows about.
pub(crate) fn ensure_known_provider(name: &str) -> Result<&'static str> {
    provider_feature(name).ok_or_else(|| {
        let known: Vec<&str> = malbox_installer::features::known_providers().collect();
        CliError::CommandFailed(format!(
            "unknown provider '{name}' - known providers: {}",
            known.join(", ")
        ))
    })
}

/// Cargo features the installed binaries should carry for `providers`,
/// keeping the provisioner choices recorded in the manifest.
pub(crate) fn desired_features(manifest: &Manifest, providers: &[String]) -> Result<Vec<String>> {
    let mut features = Vec::new();
    for provider in providers {
        features.push(ensure_known_provider(provider)?.to_string());
    }
    let provisioners = if manifest.daemon.provisioners.is_empty() {
        split_features(&default_features()).1
    } else {
        manifest.daemon.provisioners.clone()
    };
    features.extend(
        provisioners
            .iter()
            .map(|provisioner| format!("provisioner-{provisioner}")),
    );
    Ok(features)
}

/// True when the installed binaries already carry exactly `features`.
pub(crate) fn binary_matches(manifest: &Manifest, features: &[String]) -> bool {
    let mut have = manifest.daemon.features.clone();
    have.sort_unstable();
    let mut want = features.to_vec();
    want.sort_unstable();
    have == want
}

/// Recompile the installed binaries with `features` and swap them in.
pub(crate) async fn rebuild_daemon(features: &[String]) -> Result<()> {
    let manifest_path = Manifest::default_path();
    let manifest =
        Manifest::load(&manifest_path).map_err(|e| CliError::CommandFailed(e.to_string()))?;

    let renderer = InstallRenderer::new(format!(
        "Rebuilding malbox v{} with features: {}",
        manifest.version,
        features.join(", ")
    ));
    renderer.add_pending_steps(&[
        "Stopping daemon",
        "Installing malbox binaries",
        "Starting rebuilt daemon",
    ]);
    renderer.add_recovery_hints(
        "Stopping daemon",
        &["Force stop: systemctl --user stop malbox"],
    );
    renderer.add_recovery_hints(
        "Installing malbox binaries",
        &["Re-run `malbox daemon provider rebuild` to retry"],
    );
    renderer.add_recovery_hints(
        "Starting rebuilt daemon",
        &["Start manually: systemctl --user start malbox"],
    );

    let github = GitHubClient::new(GITHUB_OWNER, GITHUB_REPO)
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;
    let manifest = malbox_installer::rebuild::run(features, &github, &manifest_path, &renderer)
        .await
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;

    renderer.finish_line(&format!(
        "Daemon rebuilt (providers: {})",
        if manifest.daemon.providers.is_empty() {
            "none".to_string()
        } else {
            manifest.daemon.providers.join(", ")
        }
    ));
    Ok(())
}
