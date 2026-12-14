use super::{
    OfflineFlag, ReleaseFlags, confirm_reinstall, contexts, failed, hold_install_lock,
    load_plugin_config, open_registries,
};
use crate::utils::install_renderer::InstallRenderer;
use clap::Parser;
use malbox_cli_common::command::Command;
use malbox_cli_common::context::Context;
use malbox_cli_common::error::{CliError, Result};
use malbox_installer::ProgressObserver;
use malbox_plugin_registry::lockfile::{LockedPlugin, Lockfile, PinKind};
use malbox_plugin_registry::update::{
    CapabilityChange, UpdateMode, UpdateOptions, UpdateOutcome, update_plugin,
};
use std::sync::LazyLock;

#[derive(Parser)]
pub(crate) struct UpdateCommand {
    /// Plugin name to update (updates all if omitted)
    name: Option<String>,

    /// Re-install even if already at latest version
    #[arg(long)]
    force: bool,

    #[command(flatten)]
    release_flags: ReleaseFlags,

    #[command(flatten)]
    offline: OfflineFlag,
}

impl Command for UpdateCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let plugins_config = load_plugin_config().await?;
        let plugins_dir = &plugins_config.directory;
        let mut lock = Some(hold_install_lock(plugins_dir)?);

        let lockfile_path = Lockfile::lockfile_path(plugins_dir);
        let lockfile = Lockfile::load(&lockfile_path).map_err(failed)?;

        if lockfile.plugins.is_empty() {
            println!("  No tracked plugins to update.");
            return Ok(());
        }

        println!("  \u{25b8} Checking for updates...\n");
        let registries =
            open_registries(&plugins_config, self.offline.mode(&plugins_config)).await?;
        let (resolve_ctx, install_ctx) = contexts(&plugins_config, &registries);
        let update = async |name: &str, lockfile: &Lockfile, options: UpdateOptions| {
            let renderer = UpdateRenderer::new(name);
            update_plugin(
                name,
                lockfile,
                &resolve_ctx,
                &install_ctx,
                options,
                &renderer,
            )
            .await
        };

        let plugin_names = self.target_names(&lockfile)?;

        let is_single = self.name.is_some();
        let mut updated_count = 0usize;
        let mut up_to_date_count = 0usize;

        for name in &plugin_names {
            if matches!(lockfile.plugins[name].pin, PinKind::Local) {
                println!(
                    "  {name:<20} local - skipped (reinstall with `malbox daemon plugin install <path>`)"
                );
                continue;
            }
            let options = self.update_options();
            match update(name, &lockfile, options).await {
                Ok(outcome) if outcome.updated => {
                    println!(
                        "  {:<20} {} \u{2192} {}   updated",
                        outcome.name, outcome.old_version, outcome.new_version
                    );
                    report_capabilities(&outcome);
                    updated_count += 1;
                }
                Ok(outcome) => {
                    // Up to date. For a single-target run, offer to reinstall.
                    let reinstall = is_single
                        && (self.force || ctx.yes || {
                            // Never hold the install lock while waiting on the user.
                            drop(lock.take());
                            confirm_reinstall(&reinstall_prompt(
                                name,
                                &lockfile.plugins[name],
                                &outcome.old_version,
                            ))
                        });
                    if reinstall {
                        let _relock = match lock {
                            Some(_) => None,
                            None => Some(hold_install_lock(plugins_dir)?),
                        };
                        // Another operation may have run while unlocked.
                        let current = Lockfile::load(&lockfile_path).map_err(failed)?;
                        let forced = UpdateOptions {
                            mode: UpdateMode::Force,
                            ..options
                        };
                        match update(name, &current, forced).await {
                            Ok(o2) => {
                                println!(
                                    "  {:<20} {} \u{2192} {}   reinstalled",
                                    o2.name, o2.old_version, o2.new_version
                                );
                                report_capabilities(&o2);
                                updated_count += 1;
                            }
                            Err(e) => println!("  {name:<20} error: {e}"),
                        }
                    } else {
                        println!("  {:<20} {:<20}   up to date", name, outcome.old_version);
                        up_to_date_count += 1;
                    }
                }
                Err(e) => println!("  {name:<20} error: {e}"),
            }
        }

        report_untracked(&lockfile, plugins_dir)?;

        println!(
            "\n  \u{2713} {updated_count} plugin(s) updated, {up_to_date_count} already up to date"
        );

        Ok(())
    }
}

impl UpdateCommand {
    /// Plugins this run should update: the named one (which must be tracked)
    /// or every plugin in the lockfile.
    fn target_names(&self, lockfile: &Lockfile) -> Result<Vec<String>> {
        if let Some(name) = &self.name {
            if !lockfile.plugins.contains_key(name) {
                return Err(CliError::CommandFailed(format!(
                    "plugin '{name}' is not installed or not tracked"
                )));
            }
            Ok(vec![name.clone()])
        } else {
            Ok(lockfile.plugins.keys().cloned().collect())
        }
    }

    /// Update options from the command-line flags.
    fn update_options(&self) -> UpdateOptions {
        UpdateOptions {
            mode: if self.force {
                UpdateMode::Force
            } else {
                UpdateMode::IfNewer
            },
            channel: self.release_flags.channel(),
            api_check: self.release_flags.api_check(),
        }
    }
}

/// Progress of one plugin's update, drawn from the first step on: a plugin
/// that is up to date prints nothing.
struct UpdateRenderer {
    renderer: LazyLock<InstallRenderer, Box<dyn FnOnce() -> InstallRenderer + Send>>,
}

impl UpdateRenderer {
    fn new(name: &str) -> Self {
        let header = format!("\u{27d0} Updating {name}");
        Self {
            renderer: LazyLock::new(Box::new(move || InstallRenderer::new(header))),
        }
    }

    fn renderer(&self) -> &InstallRenderer {
        &self.renderer
    }
}

impl ProgressObserver for UpdateRenderer {
    fn step_started(&self, step: &str) {
        self.renderer().step_started(step);
    }
    fn step_completed(&self, step: &str, detail: &str) {
        self.renderer().step_completed(step, detail);
    }
    fn step_failed(&self, step: &str, error: &str) {
        self.renderer().step_failed(step, error);
    }
    fn build_progress(&self, compiled: usize, total: usize, crate_name: &str) {
        self.renderer().build_progress(compiled, total, crate_name);
    }
    fn build_output(&self, line: &str) {
        self.renderer().build_output(line);
    }
    fn download_progress(&self, done: u64, total: Option<u64>, label: &str) {
        self.renderer().download_progress(done, total, label);
    }
}

/// Question asked before reinstalling an up-to-date plugin.
fn reinstall_prompt(name: &str, locked: &LockedPlugin, current: &str) -> String {
    if matches!(locked.pin, PinKind::Commit) {
        format!(
            "{name} is pinned to {}. Rebuild the same commit? ",
            locked.pin.label(&locked.version)
        )
    } else {
        format!("{name} is up to date ({current}). Reinstall? ")
    }
}

/// Prints how an update changed the plugin's granted capabilities.
fn report_capabilities(outcome: &UpdateOutcome) {
    match &outcome.capabilities {
        Some(CapabilityChange::Granted(summary)) => {
            println!("    \u{26a0} capabilities changed, now granted: {summary}");
        }
        Some(CapabilityChange::Removed) => println!("    capabilities removed"),
        Some(_) | None => {}
    }
}

/// Lists plugins present on disk but absent from the lockfile, which updates skip.
fn report_untracked(lockfile: &Lockfile, plugins_dir: &std::path::Path) -> Result<()> {
    let untracked = lockfile
        .untracked_plugins(plugins_dir)
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;
    if !untracked.is_empty() {
        println!(
            "\n  \u{26a0} {} untracked plugin(s) skipped: {}",
            untracked.len(),
            untracked.join(", ")
        );
        println!("    Re-install with `malbox daemon plugin install` to enable updates.");
    }
    Ok(())
}
