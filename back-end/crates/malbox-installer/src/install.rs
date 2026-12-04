use crate::config::{
    DaemonSource, FrontendSource, InstallConfig, PostgresStrategy, SearchStrategy, StorageStrategy,
    storage_strategy_from,
};
use crate::error::{InstallError, Step};
use crate::github::{GitHubClient, Release};
use crate::manifest::{
    CliManifest, DaemonManifest, FrontendManifest, Manifest, PostgresManifest, SearchManifest,
    StorageManifest, SystemdManifest,
};
use crate::progress::{ProgressObserver, observe};
use crate::steps::systemd::UnitInstall;
use std::path::{Path, PathBuf};

/// Builds the manifest for a fresh install before any step runs, recording the
/// intended install paths so an interrupted install can be resumed.
#[must_use]
pub fn build_initial_manifest(
    config: &InstallConfig,
    version: &str,
    arch: &str,
    daemon_path: &str,
    malbox_path: &str,
    frontend_path: &str,
) -> Manifest {
    let now = chrono::Utc::now().to_rfc3339();

    let daemon_source = match &config.daemon {
        DaemonSource::Prebuilt { .. } => "prebuilt",
        DaemonSource::Compile => "compiled",
    };

    let frontend_source = match &config.frontend {
        FrontendSource::Prebuilt { .. } => "prebuilt",
        FrontendSource::Compile => "compiled",
    };

    let postgres = match &config.postgres {
        PostgresStrategy::Existing { url } => PostgresManifest {
            strategy: "existing".to_string(),
            url: url.clone(),
            runtime: None,
            engine: None,
        },
        PostgresStrategy::Setup { runtime } => PostgresManifest {
            strategy: "setup".to_string(),
            url: crate::steps::postgres::setup_url(*runtime),
            runtime: Some(runtime.as_str().to_string()),
            engine: None,
        },
    };

    Manifest {
        version: version.to_string(),
        schema_version: 1,
        installed_at: now.clone(),
        updated_at: now,
        arch: arch.to_string(),
        channel: config.channel,
        daemon: DaemonManifest {
            source: daemon_source.to_string(),
            version: version.to_string(),
            commit: None,
            path: PathBuf::from(daemon_path),
            prev_path: None,
            prev_version: None,
            providers: config.providers.clone(),
            provisioners: config.provisioners.clone(),
            features: config.features.clone(),
        },
        frontend: FrontendManifest {
            source: frontend_source.to_string(),
            path: PathBuf::from(frontend_path),
            prev_path: None,
        },
        postgres,
        systemd: SystemdManifest {
            enabled: config.systemd,
            unit: if config.systemd {
                Some("malbox.service".to_string())
            } else {
                None
            },
        },
        cli: CliManifest {
            path: PathBuf::from(malbox_path),
        },
        search: search_manifest(&config.search),
        storage: storage_manifest(&config.storage),
        last_completed_step: None,
    }
}

pub(crate) fn search_manifest(strategy: &SearchStrategy) -> SearchManifest {
    match strategy {
        SearchStrategy::Postgres => SearchManifest::default(),
        SearchStrategy::Existing {
            url,
            username,
            password_file,
            ca_cert,
        } => SearchManifest {
            strategy: "existing".to_string(),
            url: Some(url.clone()),
            username: username.clone(),
            password_file: password_file.clone(),
            ca_cert: ca_cert.clone(),
            ..SearchManifest::default()
        },
        SearchStrategy::Setup { runtime } => SearchManifest {
            strategy: "setup".to_string(),
            url: Some(crate::steps::opensearch::OPENSEARCH_LOCAL_URL.to_string()),
            runtime: Some(runtime.as_str().to_string()),
            ..SearchManifest::default()
        },
    }
}

fn storage_manifest(strategy: &StorageStrategy) -> StorageManifest {
    match strategy {
        StorageStrategy::Local => StorageManifest::default(),
        StorageStrategy::S3 {
            bucket,
            endpoint,
            region,
            access_key_id,
            secret_access_key_file,
            allow_http,
        } => StorageManifest {
            backend: "s3".to_string(),
            bucket: Some(bucket.clone()),
            endpoint: endpoint.clone(),
            region: Some(region.clone()),
            access_key_id: access_key_id.clone(),
            secret_access_key_file: secret_access_key_file.clone(),
            allow_http: *allow_http,
        },
    }
}

/// Reconstructs the search choice recorded in a manifest.
#[must_use]
pub fn search_strategy_from(m: &SearchManifest) -> SearchStrategy {
    if let Some(runtime) = m.managed_runtime() {
        return SearchStrategy::Setup { runtime };
    }
    match m.strategy.as_str() {
        "existing" => SearchStrategy::Existing {
            url: m.url.clone().unwrap_or_default(),
            username: m.username.clone(),
            password_file: m.password_file.clone(),
            ca_cert: m.ca_cert.clone(),
        },
        _ => SearchStrategy::Postgres,
    }
}

/// Performs a fresh install of `release` according to `config`, saving progress to
/// `manifest_path` after every step.
///
/// # Errors
///
/// Returns [`InstallError::Environment`] when the home directory is unknown,
/// [`InstallError::Io`] for filesystem failures, and [`InstallError::StepFailed`]
/// when an install step fails.
pub async fn run(
    config: &InstallConfig,
    github: &GitHubClient,
    release: &Release,
    manifest_path: &std::path::Path,
    observer: &dyn ProgressObserver,
) -> crate::Result<Manifest> {
    let bin_dir = crate::xdg_dir(dirs::executable_dir(), ".local/bin")?;
    tokio::fs::create_dir_all(&bin_dir).await?;

    let data_dir = crate::xdg_dir(dirs::data_local_dir(), ".local/share")?.join("malbox");
    tokio::fs::create_dir_all(&data_dir).await?;

    let config_dir = crate::install_config_dir()?;

    let manifest = build_initial_manifest(
        config,
        release.version(),
        &arch_label(),
        &bin_dir.join("malboxd").display().to_string(),
        &bin_dir.join("malbox").display().to_string(),
        &data_dir.join("web").display().to_string(),
    );

    let plan = StepPlan {
        manifest,
        resume_after: None,
        bin_dir,
        data_dir,
        config_dir,
    };
    run_steps(config, github, release, manifest_path, observer, plan).await
}

/// Continue an interrupted installation from the step after the last
/// completed one, re-deriving the installation choices recorded in the
/// manifest. Pins to the release the interrupted install was installing
/// rather than floating to the latest.
///
/// # Errors
///
/// Returns [`InstallError::Manifest`] when the install already completed, manifest or
/// GitHub errors when the release cannot be found, and step errors as in [`run`].
pub async fn resume(
    github: &GitHubClient,
    manifest_path: &Path,
    observer: &dyn ProgressObserver,
) -> crate::Result<Manifest> {
    let manifest = Manifest::load(manifest_path)?;
    let Some(last_completed) = manifest.last_completed_step else {
        return Err(InstallError::Manifest(
            "nothing to resume - the installation is complete".to_string(),
        ));
    };

    let release = github.release_for_version(&manifest.version).await?;
    let config = config_from_manifest(&manifest, &release);

    // The initial manifest records the intended paths up front, so the
    // install directories are recoverable no matter where the install died.
    let bin_dir = parent_of(&manifest.daemon.path);
    let data_dir = parent_of(&manifest.frontend.path);
    let config_dir = parent_of(manifest_path);

    let plan = StepPlan {
        manifest,
        resume_after: Some(last_completed),
        bin_dir,
        data_dir,
        config_dir,
    };
    run_steps(&config, github, &release, manifest_path, observer, plan).await
}

struct StepPlan {
    manifest: Manifest,
    /// Skip steps up to and including this one (resume).
    resume_after: Option<Step>,
    bin_dir: PathBuf,
    data_dir: PathBuf,
    config_dir: PathBuf,
}

async fn run_steps(
    config: &InstallConfig,
    github: &GitHubClient,
    release: &Release,
    manifest_path: &Path,
    observer: &dyn ProgressObserver,
    plan: StepPlan,
) -> crate::Result<Manifest> {
    let StepPlan {
        mut manifest,
        resume_after,
        bin_dir,
        data_dir,
        config_dir,
    } = plan;
    let should_run = |step: Step| resume_after.is_none_or(|last| step.is_after(last));

    if should_run(Step::Daemon) {
        let result = observe(
            Step::Daemon,
            observer,
            crate::steps::daemon::execute(
                &config.daemon,
                &config.features,
                &bin_dir,
                github,
                release,
                observer,
            )
            .await,
        )?;
        manifest.daemon.path = result.daemon;
        manifest.cli.path = result.malbox;
        manifest.mark_step_completed(Step::Daemon);
        manifest.save(manifest_path)?;
    }

    if should_run(Step::Frontend) {
        let frontend = observe(
            Step::Frontend,
            observer,
            crate::steps::frontend::execute(&config.frontend, &data_dir, github, release, observer)
                .await,
        )?;
        manifest.frontend.path = frontend.path;
        manifest.frontend.prev_path = frontend.prev_path;
        manifest.mark_step_completed(Step::Frontend);
        manifest.save(manifest_path)?;
    }

    let services: UnitInstall = config.systemd.into();
    run_service_steps(
        config,
        &mut manifest,
        manifest_path,
        &data_dir,
        services,
        &should_run,
        observer,
    )
    .await?;

    let config_path = config_dir.join("malbox.toml");
    run_setup_steps(
        config,
        &mut manifest,
        manifest_path,
        &config_dir,
        &should_run,
        observer,
    )
    .await?;

    let unit = observe(
        Step::Systemd,
        observer,
        async {
            let (postgres_unit, opensearch_unit) = if services == UnitInstall::Install {
                (
                    crate::steps::postgres::managed_unit(&manifest.postgres, &data_dir)?,
                    crate::steps::opensearch::managed_unit(&manifest.search, &data_dir)?,
                )
            } else {
                (None, None)
            };
            crate::steps::systemd::execute(
                services,
                &manifest.daemon.path,
                &config_path,
                postgres_unit.as_ref(),
                opensearch_unit.as_ref(),
                observer,
            )
            .await
        }
        .await,
    )?;
    manifest.systemd.unit = unit;
    manifest.mark_step_completed(Step::Systemd);

    manifest.mark_complete();
    manifest.save(manifest_path)?;

    Ok(manifest)
}

/// The configuration and restricted plugin runtime steps, recording each in
/// the manifest once it ran.
async fn run_setup_steps(
    config: &InstallConfig,
    manifest: &mut Manifest,
    manifest_path: &Path,
    config_dir: &Path,
    should_run: &(dyn Fn(Step) -> bool + Sync),
    observer: &dyn ProgressObserver,
) -> crate::Result<()> {
    if should_run(Step::Config) {
        observe(
            Step::Config,
            observer,
            crate::steps::config::execute(
                config_dir,
                &config.providers,
                &manifest.postgres.url,
                &manifest.frontend.path,
                &crate::steps::config::search_config_from(&manifest.search),
                &crate::steps::config::storage_config_from(&manifest.storage),
                observer,
            )
            .await,
        )?;
        manifest.mark_step_completed(Step::Config);
        manifest.save(manifest_path)?;
    }

    if should_run(Step::PluginRuntime) {
        observe(
            Step::PluginRuntime,
            observer,
            crate::steps::plugin_runtime::execute(observer).await,
        )?;
        manifest.mark_step_completed(Step::PluginRuntime);
        manifest.save(manifest_path)?;
    }
    Ok(())
}

/// The managed-service steps (`PostgreSQL`, search backend), recording their
/// outcome in the manifest after each one.
async fn run_service_steps(
    config: &InstallConfig,
    manifest: &mut Manifest,
    manifest_path: &Path,
    data_dir: &Path,
    services: UnitInstall,
    should_run: &(dyn Fn(Step) -> bool + Sync),
    observer: &dyn ProgressObserver,
) -> crate::Result<()> {
    if should_run(Step::Postgres) {
        let pg = observe(
            Step::Postgres,
            observer,
            crate::steps::postgres::execute(&config.postgres, data_dir, services, observer).await,
        )?;
        manifest.postgres.url = pg.url;
        manifest.postgres.engine = pg.engine;
        manifest.mark_step_completed(Step::Postgres);
        manifest.save(manifest_path)?;
    }

    if should_run(Step::OpenSearch) {
        let os = observe(
            Step::OpenSearch,
            observer,
            crate::steps::opensearch::execute(&config.search, data_dir, services, observer).await,
        )?;
        manifest.search.engine = os.engine;
        manifest.search.allow_mmap = os.allow_mmap;
        manifest.mark_step_completed(Step::OpenSearch);
        manifest.save(manifest_path)?;
    }
    Ok(())
}

/// Reconstruct the installation choices recorded in an interrupted install's
/// manifest, re-deriving release-dependent download URLs the same way the
/// wizard does.
fn config_from_manifest(manifest: &Manifest, release: &Release) -> InstallConfig {
    // "prebuilt" was a user choice; honor it when the release still has the
    // asset. "compiled" stays compiled.
    let daemon = match (
        manifest.daemon.source.as_str(),
        crate::steps::daemon::release_arch(),
    ) {
        ("prebuilt", Some(arch)) => match release.find_daemon_asset(arch) {
            Some(asset) => DaemonSource::Prebuilt {
                url: asset.browser_download_url.clone(),
            },
            None => DaemonSource::Compile,
        },
        _ => DaemonSource::Compile,
    };

    let frontend = match release.find_web_asset() {
        Some(asset) => FrontendSource::Prebuilt {
            url: asset.browser_download_url.clone(),
        },
        None => FrontendSource::Compile,
    };

    let postgres = match manifest.postgres.managed_runtime() {
        Some(runtime) => PostgresStrategy::Setup { runtime },
        None => PostgresStrategy::Existing {
            url: manifest.postgres.url.clone(),
        },
    };

    let features = if manifest.daemon.features.is_empty() {
        crate::features::default_features()
    } else {
        manifest.daemon.features.clone()
    };

    InstallConfig {
        providers: manifest.daemon.providers.clone(),
        provisioners: manifest.daemon.provisioners.clone(),
        features,
        channel: manifest.channel,
        daemon,
        frontend,
        postgres,
        systemd: manifest.systemd.enabled,
        search: search_strategy_from(&manifest.search),
        storage: storage_strategy_from(&manifest.storage),
    }
}

fn parent_of(path: &Path) -> PathBuf {
    path.parent().unwrap_or(Path::new(".")).to_path_buf()
}

/// Architecture label recorded in the manifest. Uses the release asset
/// vocabulary (`linux-x64`) so the manifest speaks the same language as the
/// artifacts it describes; platforms without prebuilt assets fall back to a
/// plain `arch-os` pair.
fn arch_label() -> String {
    match crate::steps::daemon::release_arch() {
        Some(arch) => arch.to_string(),
        None => format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
    }
}
