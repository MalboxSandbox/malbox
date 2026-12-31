use super::{
    ReleaseFlags, confirm_reinstall, contexts, failed, hold_install_lock, load_plugin_config,
    open_registries,
};
use crate::commands::plugin::LocalFlags;
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format;
use crate::output::text::{join, plural};
use crate::utils::install_renderer::InstallRenderer;
use clap::Args;
use malbox_installer::ProgressObserver;
use malbox_plugin_registry::lockfile::{LockedPlugin, Lockfile, PinKind};
use malbox_plugin_registry::update::{
    CapabilityChange, UpdateMode, UpdateOptions, UpdateOutcome, update_plugin,
};
use serde_json::{Value, json};
use std::sync::LazyLock;

/// `malbox plugin update`, through the daemon or on this host.
#[derive(Args)]
pub(crate) struct UpdateCommand {
    /// Plugins to update (all if omitted)
    #[arg(value_name = "NAME")]
    pub(in crate::commands::plugin) names: Vec<String>,

    /// Reinstall even if already up to date
    #[arg(long)]
    force: bool,

    #[command(flatten)]
    release_flags: ReleaseFlags,

    #[command(flatten)]
    pub(in crate::commands::plugin) local: LocalFlags,
}

impl UpdateCommand {
    /// Body of `POST /v1/marketplace/update` for the plugin `name`.
    pub(in crate::commands::plugin) fn request(&self, name: &str) -> Value {
        json!({
            "plugin": name,
            "force": self.force,
            "pre": self.release_flags.pre,
            "ignore_api": self.release_flags.ignore_api,
        })
    }

    /// Updates plugins in this host's plugins directory. A plugin that fails
    /// does not stop the others.
    pub(in crate::commands::plugin) async fn run_local(self, ctx: &Context) -> Result<()> {
        let plugins_config = load_plugin_config().await?;
        let plugins_dir = &plugins_config.directory;
        let mut lock = Some(hold_install_lock(plugins_dir)?);
        let lockfile_path = Lockfile::lockfile_path(plugins_dir);
        let lockfile = Lockfile::load(&lockfile_path).map_err(failed)?;
        let names = self.target_names(&lockfile)?;

        let registries =
            open_registries(&plugins_config, self.local.fetch().mode(&plugins_config)).await?;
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

        let options = self.update_options();
        let mut results = Vec::new();
        let mut errors = Vec::new();
        for name in &names {
            let locked = &lockfile.plugins[name];
            if matches!(locked.pin, PinKind::Local) {
                format::note(format!(
                    "{name} came from a directory; run malbox plugin install <directory> again"
                ));
                continue;
            }
            let mut result = update(name, &lockfile, options).await;
            // Asked for by name and already current: offer to reinstall.
            if let Ok(outcome) = &result
                && !outcome.updated
                && names.len() == 1
                && !self.names.is_empty()
                && (ctx.yes || {
                    // Never hold the install lock while waiting on the user.
                    drop(lock.take());
                    confirm_reinstall(&reinstall_prompt(name, locked, &outcome.old_version))
                })
            {
                if lock.is_none() {
                    lock = Some(hold_install_lock(plugins_dir)?);
                }
                // Another operation may have run while unlocked.
                let current = Lockfile::load(&lockfile_path).map_err(failed)?;
                let forced = UpdateOptions {
                    mode: UpdateMode::Force,
                    ..options
                };
                result = update(name, &current, forced).await;
            }
            match result {
                Ok(outcome) => {
                    if !ctx.json() {
                        print_outcome(&outcome);
                    }
                    results.push(json!({
                        "name": outcome.name,
                        "old_version": outcome.old_version,
                        "new_version": outcome.new_version,
                        "updated": outcome.updated,
                    }));
                }
                Err(e) => {
                    results.push(json!({ "name": name, "error": e.to_string() }));
                    errors.push(format!("{name}: {e}"));
                }
            }
        }
        drop(lock);

        if self.names.is_empty() {
            report_untracked(&lockfile, plugins_dir)?;
        }
        if ctx.json() {
            print_json(&results)?;
        } else if results.is_empty() {
            format::note("No plugin to update.");
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(CliError::CommandFailed(errors.join("\n")))
        }
    }

    /// Plugins this run should update: the named ones (which must be
    /// tracked) or every plugin in the lockfile.
    fn target_names(&self, lockfile: &Lockfile) -> Result<Vec<String>> {
        if self.names.is_empty() {
            let mut names: Vec<String> = lockfile.plugins.keys().cloned().collect();
            names.sort_unstable();
            return Ok(names);
        }
        match self
            .names
            .iter()
            .find(|name| !lockfile.plugins.contains_key(*name))
        {
            Some(name) => Err(CliError::NotFound(format!(
                "plugin '{name}' is not installed or not tracked"
            ))),
            None => Ok(self.names.clone()),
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
            "{name} is pinned to {}. Rebuild the same commit?",
            locked.pin.label(&locked.version)
        )
    } else {
        format!("{name} is up to date ({current}). Reinstall?")
    }
}

/// Prints what an update did, and how it changed the plugin's permissions.
fn print_outcome(outcome: &UpdateOutcome) {
    if !outcome.updated {
        format::success(format!(
            "{} is up to date ({})",
            outcome.name, outcome.old_version
        ));
        return;
    }
    format::success(format!(
        "{} {} \u{2192} {}",
        outcome.name, outcome.old_version, outcome.new_version
    ));
    match &outcome.capabilities {
        Some(CapabilityChange::Granted(summary)) => {
            format::warn(format!("Its permissions changed, now granted: {summary}"));
        }
        Some(CapabilityChange::Removed) => format::note("It no longer needs any permission."),
        Some(_) | None => {}
    }
}

/// Names plugins present on disk but absent from the lockfile, which updates skip.
fn report_untracked(lockfile: &Lockfile, plugins_dir: &std::path::Path) -> Result<()> {
    let untracked = lockfile.untracked_plugins(plugins_dir).map_err(failed)?;
    if !untracked.is_empty() {
        format::warn(format!(
            "{} without an install record, so not updated: {}",
            plural(untracked.len(), "plugin"),
            join(&untracked)
        ));
        format::hint("Install them again with malbox plugin install to track them");
    }
    Ok(())
}
