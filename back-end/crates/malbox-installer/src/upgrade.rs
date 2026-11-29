use crate::config::{DaemonSource, FrontendSource, UpgradeConfig};
use crate::config::{InstallConfig, SearchStrategy};
use crate::error::{InstallError, Step};
use crate::github::GitHubClient;
use crate::manifest::Manifest;
use crate::progress::{ProgressObserver, observe};
use crate::steps::daemon::release_arch;
use std::path::Path;

/// Upgrades the installation to the newest release on its (or the reconfigured) channel.
///
/// Backs up the current binary for rollback, reinstalls daemon and front end, checks
/// database connectivity, and restarts a systemd-managed daemon.
///
/// # Errors
///
/// Returns [`InstallError::AlreadyUpToDate`] when no newer release exists (unless forced or
/// reconfiguring), manifest/GitHub/network errors, and [`InstallError::StepFailed`] when an
/// install step fails.
pub async fn run(
    upgrade_config: &UpgradeConfig,
    github: &GitHubClient,
    manifest_path: &Path,
    observer: &dyn ProgressObserver,
) -> crate::Result<Manifest> {
    let mut manifest = Manifest::load(manifest_path)?;

    // A reconfigure can switch channels; fetch from the channel the new
    // configuration tracks.
    let channel = upgrade_config
        .reconfigure
        .as_ref()
        .map_or(manifest.channel, |r| r.channel);
    let release = github.latest_release(channel).await?;
    let new_version = release.version();

    // A reconfigure rebuilds with new choices even on the same version.
    if !upgrade_config.force
        && upgrade_config.reconfigure.is_none()
        && !is_upgrade(&manifest.version, new_version)
    {
        return Err(InstallError::AlreadyUpToDate(manifest.version.clone()));
    }

    // Stop daemon if systemd is configured
    if manifest.systemd.enabled
        && let Some(unit) = &manifest.systemd.unit
    {
        observer.step_started("Stopping daemon");
        let _ = crate::steps::systemd::stop_service(unit).await;
        observer.step_completed("Stopping daemon", "");
    }

    // Back up the current binary and persist the manifest immediately: if
    // the upgrade dies halfway, the on-disk manifest must already know about
    // the backup for `upgrade --rollback` to find it.
    if manifest.daemon.path.exists() {
        let prev_path = manifest.daemon.path.with_extension("prev");
        tokio::fs::copy(&manifest.daemon.path, &prev_path).await?;
        manifest.daemon.prev_path = Some(prev_path);
        manifest.daemon.prev_version = Some(manifest.daemon.version.clone());
        manifest.save(manifest_path)?;
    }

    let (daemon_source, features, frontend_source) =
        resolve_sources(upgrade_config.reconfigure.as_ref(), &manifest, &release);

    // Upgrade binaries
    let bin_dir = manifest.daemon.path.parent().unwrap_or(Path::new("."));
    let result = observe(
        Step::Daemon,
        observer,
        crate::steps::daemon::execute(
            &daemon_source,
            &features,
            bin_dir,
            github,
            &release,
            observer,
        )
        .await,
    )?;
    manifest.daemon.path = result.daemon;
    manifest.cli.path = result.malbox;

    // Upgrade frontend
    let data_dir = manifest
        .frontend
        .path
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let frontend = observe(
        Step::Frontend,
        observer,
        crate::steps::frontend::execute(&frontend_source, &data_dir, github, &release, observer)
            .await,
    )?;
    manifest.frontend.path = frontend.path;
    manifest.frontend.prev_path = frontend.prev_path;

    // Connectivity check only - the upgraded daemon migrates its own schema
    // at startup.
    observe(
        Step::Postgres,
        observer,
        crate::steps::postgres::verify(&manifest.postgres, observer).await,
    )?;

    // Record upgrade
    manifest.record_upgrade(new_version, None);
    manifest.channel = channel;
    // Persist the feature set the installed binaries actually carry so the
    // next from-source upgrade replays it (this also fills manifests that
    // predate feature recording).
    manifest.daemon.features = features.clone();
    if let Some(reconfig) = &upgrade_config.reconfigure {
        apply_reconfigure(&mut manifest, reconfig, &daemon_source, &frontend_source);
        observer.step_started(SEARCH_LABEL);
        let change =
            match reconfigure_search(&mut manifest, &reconfig.search, &data_dir, observer).await {
                Ok(change) => change,
                Err(e) => {
                    observer.step_failed(SEARCH_LABEL, &e.to_string());
                    return Err(e);
                }
            };
        // Written before the restart so the daemon starts on the new backend.
        if change == SearchChange::Switched {
            write_search_config(&manifest, observer);
        }
        observer.step_completed(SEARCH_LABEL, change.detail());
    }

    // Restart daemon if systemd is configured
    if manifest.systemd.enabled
        && let Some(unit) = &manifest.systemd.unit
    {
        observer.step_started("Starting upgraded daemon");
        crate::steps::systemd::start_service(unit).await?;
        observer.step_completed("Starting upgraded daemon", "");
    }

    manifest.save(manifest_path)?;
    Ok(manifest)
}

const SEARCH_LABEL: &str = "Configuring search backend";

/// Outcome of [`reconfigure_search`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SearchChange {
    /// Same backend, nothing to do.
    Unchanged,
    /// Same backend; the managed instance was reconfigured and restarted.
    InstanceUpdated,
    /// A different backend was provisioned; `[search]` must follow.
    Switched,
}

impl SearchChange {
    fn detail(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::InstanceUpdated => "managed OpenSearch updated",
            Self::Switched => "updated",
        }
    }
}

/// Point the daemon config's `[search]` at the manifest's choice. A failure
/// only warns: the user can fix the section by hand.
fn write_search_config(manifest: &Manifest, observer: &dyn ProgressObserver) {
    let Some(path) = malbox_config::config_file_path() else {
        observer
            .build_output("no daemon configuration found - set [search] in malbox.toml manually");
        return;
    };
    if let Err(e) = crate::steps::config::write_search_section(&path, &manifest.search) {
        observer.build_output(&format!(
            "could not update [search] in {}: {e} - set it manually",
            path.display()
        ));
    }
}

/// Switch the search backend to `new`, tearing down the old managed
/// instance and provisioning the new one (unit or session, following the
/// manifest's systemd choice), and record the choice in `manifest`.
async fn reconfigure_search(
    manifest: &mut Manifest,
    new: &SearchStrategy,
    data_dir: &Path,
    observer: &dyn ProgressObserver,
) -> crate::Result<SearchChange> {
    use crate::steps::opensearch::{self, NativeOpenSearch, OpenSearchContainer};
    use crate::steps::systemd::{self, OpenSearchUnit, UnitInstall};

    let services: UnitInstall = manifest.systemd.enabled.into();
    let current = crate::install::search_strategy_from(&manifest.search);
    if current == *new {
        // A changed vm.max_map_count only takes effect once the instance is
        // reconfigured and restarted.
        let allow_mmap = opensearch::mmap_ok();
        if manifest.search.managed_runtime().is_none() || allow_mmap == manifest.search.allow_mmap {
            return Ok(SearchChange::Unchanged);
        }
        manifest.search.allow_mmap = allow_mmap;
        match opensearch::managed_unit(&manifest.search, data_dir)? {
            Some(OpenSearchUnit::Native(os)) => {
                os.write_config(allow_mmap.into()).await?;
                if services == UnitInstall::Install {
                    systemd::restart_opensearch_unit(&OpenSearchUnit::Native(os)).await?;
                } else {
                    os.stop_session().await?;
                    os.start_session().await?;
                }
            }
            Some(OpenSearchUnit::Container(os)) => {
                if services == UnitInstall::Install {
                    systemd::install_opensearch_unit(&OpenSearchUnit::Container(os.clone()))
                        .await?;
                } else {
                    os.start_session().await?;
                }
                manifest.search.engine = Some(os.engine);
            }
            None => {}
        }
        return Ok(SearchChange::InstanceUpdated);
    }

    opensearch::teardown(&manifest.search, data_dir, services).await?;

    let mut engine = None;
    let mut allow_mmap = false;
    match new {
        SearchStrategy::Setup { runtime } => {
            let os = opensearch::provision(*runtime, data_dir, services, observer).await?;
            if services == UnitInstall::Install {
                let unit = match &os.engine {
                    Some(engine) => OpenSearchUnit::Container(OpenSearchContainer::managed(
                        engine,
                        os.allow_mmap.into(),
                    )),
                    None => OpenSearchUnit::Native(NativeOpenSearch::managed(data_dir)),
                };
                systemd::install_opensearch_unit(&unit).await?;
            }
            engine = os.engine;
            allow_mmap = os.allow_mmap;
        }
        SearchStrategy::Existing {
            url,
            username,
            password_file,
            ca_cert,
        } => {
            if let Err(e) = opensearch::test_connection(
                url,
                username.as_deref(),
                password_file.as_deref(),
                ca_cert.as_deref(),
            )
            .await
            {
                observer.build_output(&format!(
                    "OpenSearch not reachable yet ({e}); the daemon retries in the background"
                ));
            }
        }
        SearchStrategy::Postgres => {}
    }

    let mut record = crate::install::search_manifest(new);
    record.engine = engine;
    record.allow_mmap = allow_mmap;
    manifest.search = record;
    Ok(SearchChange::Switched)
}

/// Determine sources - reconfigure wins, otherwise replay from the manifest.
fn resolve_sources(
    reconfigure: Option<&InstallConfig>,
    manifest: &Manifest,
    release: &crate::github::Release,
) -> (DaemonSource, Vec<String>, FrontendSource) {
    if let Some(reconfig) = reconfigure {
        return (
            reconfig.daemon.clone(),
            reconfig.features.clone(),
            reconfig.frontend.clone(),
        );
    }

    let prebuilt_asset = (manifest.daemon.source == "prebuilt")
        .then(release_arch)
        .flatten()
        .and_then(|arch| release.find_daemon_asset(arch));

    let daemon_source = match prebuilt_asset {
        Some(asset) => DaemonSource::Prebuilt {
            url: asset.browser_download_url.clone(),
        },
        None => DaemonSource::Compile,
    };

    // Replay the exact cargo feature set recorded at install time.
    // Manifests that predate feature recording fall back to the
    // default set.
    let features = if manifest.daemon.features.is_empty() {
        crate::features::default_features()
    } else {
        manifest.daemon.features.clone()
    };

    let frontend_source = match release.find_web_asset() {
        Some(asset) => FrontendSource::Prebuilt {
            url: asset.browser_download_url.clone(),
        },
        None => FrontendSource::Compile,
    };

    (daemon_source, features, frontend_source)
}

/// Record the reconfigured installation choices in the manifest.
fn apply_reconfigure(
    manifest: &mut Manifest,
    reconfig: &InstallConfig,
    daemon_source: &DaemonSource,
    frontend_source: &FrontendSource,
) {
    manifest.daemon.providers.clone_from(&reconfig.providers);
    manifest
        .daemon
        .provisioners
        .clone_from(&reconfig.provisioners);
    manifest.daemon.source = match daemon_source {
        DaemonSource::Prebuilt { .. } => "prebuilt",
        DaemonSource::Compile => "compiled",
    }
    .to_string();
    manifest.frontend.source = match frontend_source {
        FrontendSource::Prebuilt { .. } => "prebuilt",
        FrontendSource::Compile => "compiled",
    }
    .to_string();
}

/// True when `remote` is strictly newer than `local`. Falls back to plain
/// inequality when either side is not valid semver (custom tags), matching
/// the historical behavior.
fn is_upgrade(local: &str, remote: &str) -> bool {
    match (
        semver::Version::parse(local),
        semver::Version::parse(remote),
    ) {
        (Ok(local), Ok(remote)) => remote > local,
        _ => local != remote,
    }
}

/// Restores the binaries and front-end bundle backed up by the last upgrade or rebuild.
///
/// # Errors
///
/// Returns [`InstallError::Manifest`] when no backup is recorded or it no longer exists,
/// [`InstallError::Io`] when files cannot be moved or the manifest saved, and step errors
/// when the systemd service cannot be restarted.
pub async fn rollback(manifest_path: &Path, observer: &dyn ProgressObserver) -> crate::Result<()> {
    let mut manifest = Manifest::load(manifest_path)?;

    let prev_path =
        manifest.daemon.prev_path.clone().ok_or_else(|| {
            InstallError::Manifest("no previous binary to rollback to".to_string())
        })?;

    if !prev_path.exists() {
        return Err(InstallError::Manifest(format!(
            "previous binary not found at {}",
            prev_path.display()
        )));
    }

    // Stop daemon
    if manifest.systemd.enabled
        && let Some(unit) = &manifest.systemd.unit
    {
        let _ = crate::steps::systemd::stop_service(unit).await;
    }

    // Swap binaries. Rename, not copy: atomic, and immune to ETXTBSY when
    // malboxd is rolling itself back.
    observer.step_started("Rolling back malbox binaries");
    tokio::fs::rename(&prev_path, &manifest.daemon.path).await?;
    manifest.daemon.prev_path = None;
    if let Some(prev_version) = manifest.daemon.prev_version.take() {
        manifest.version = prev_version.clone();
        manifest.daemon.version = prev_version;
    }
    observer.step_completed("Rolling back malbox binaries", "");

    // Restore the previous front-end bundle when one was kept.
    if let Some(web_prev) = manifest.frontend.prev_path.take()
        && web_prev.exists()
    {
        observer.step_started("Rolling back front-end assets");
        if manifest.frontend.path.exists() {
            tokio::fs::remove_dir_all(&manifest.frontend.path).await?;
        }
        tokio::fs::rename(&web_prev, &manifest.frontend.path).await?;
        observer.step_completed("Rolling back front-end assets", "");
    }

    manifest.updated_at = chrono::Utc::now().to_rfc3339();

    // Restart daemon
    if manifest.systemd.enabled
        && let Some(unit) = &manifest.systemd.unit
    {
        observer.step_started("Starting rolled-back daemon");
        crate::steps::systemd::start_service(unit).await?;
        observer.step_completed("Starting rolled-back daemon", "");
    }

    manifest.save(manifest_path)?;
    Ok(())
}
