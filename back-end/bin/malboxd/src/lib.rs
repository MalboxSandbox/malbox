//! The malbox daemon: wires configuration, database, providers, plugins, the
//! scheduler and the HTTP API together and runs them until shutdown.

use malbox_config::Config;
use malbox_database::repositories::{indicators, plugin_store};
use malbox_database::{PgPool, init_database};
use malbox_file_identification::{Identifier, Reload, SourcesWatcher};
use malbox_guest::pki::{GuestPki, NetworkCa};
use malbox_http::http;
use malbox_hunt::{HuntCore, HuntHandle, WorkerCommand};
use malbox_machinery::ProviderHandle;
use malbox_machinery::provider::{create_provider, list_providers};
use malbox_plugin_manager::discovery::PluginRegistry;
use malbox_plugin_manager::discovery::settings::RegistrySettings;
use malbox_plugin_manager::discovery::snapshot::PluginSnapshot;
use malbox_plugin_manager::discovery::types::PluginId;
use malbox_plugin_manager::manager::PluginManager;
use malbox_plugin_manager::manager::ipc_reactor::{IpcReactor, IpcReactorHandle};
use malbox_plugin_transport::daemon::GuestClientTls;
use malbox_resources::{MachinePool, ResolvedTransport, resolve_transport};
use malbox_scheduler::{OrchestratorCore, OrchestratorHandle};
use malbox_utils::BlobStore;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, info_span, instrument, warn};

/// How often the plugin reload task retries stopping instances of removed
/// plugins that were busy with a task.
const PLUGIN_RETIRE_RETRY: Duration = Duration::from_secs(5);

/// How often expired keys of WASM plugins are deleted; a plugin's own puts
/// also delete its expired keys.
const PLUGIN_STORE_SWEEP: Duration = Duration::from_secs(3600);

mod bootstrap;
/// Daemon error type and result alias.
pub mod error;
mod image_store;
mod providers;
mod provisioners;
mod signal;
mod wasm_store;

pub use error::DaemonError;

/// Start the search indexer.
async fn start_search(
    config: &Config,
    db: &PgPool,
    shutdown_token: &CancellationToken,
) -> error::Result<(
    Arc<malbox_search::SearchService>,
    tokio::task::JoinHandle<()>,
)> {
    let _span = info_span!("init.search").entered();
    malbox_search::start(&config.search, db.clone(), shutdown_token.child_token())
        .await
        .map_err(|e| match e {
            malbox_search::SearchError::Config(msg) => {
                DaemonError::Configuration(format!("Invalid search config: {msg}"))
            }
            e => DaemonError::Internal(format!("Failed to start search: {e}")),
        })
}

/// Spawn the IPC reactor thread.
fn start_ipc_reactor() -> error::Result<(IpcReactorHandle, std::thread::JoinHandle<()>)> {
    let _span = info_span!("init.ipc_reactor").entered();
    IpcReactor::spawn()
        .map_err(|e| DaemonError::Internal(format!("Failed to start IPC reactor: {e}")))
}

/// Start executing hunt runs and livehunts, in worker processes of this program.
async fn start_hunts(
    config: &Config,
    db: &PgPool,
    blobs: &Arc<BlobStore>,
    shutdown_token: &CancellationToken,
) -> error::Result<(HuntHandle, JoinHandle<()>)> {
    let core = HuntCore {
        db: db.clone(),
        blobs: Arc::clone(blobs),
        settings: Arc::new(config.hunts.clone()),
        worker: WorkerCommand::this_program()
            .map_err(|e| DaemonError::Internal(format!("Cannot find this program: {e}")))?,
    };
    malbox_hunt::start(core, shutdown_token.child_token())
        .await
        .map_err(|e| DaemonError::Internal(format!("Failed to start hunts: {e}")))
}

/// Boots every daemon subsystem, serves HTTP until `shutdown_token` fires, then tears down.
///
/// # Errors
///
/// Returns an error when configuration validation fails, the
/// identification sources are invalid, the database cannot be
/// initialised, the provider, plugin registry, IPC reactor, plugin manager or
/// orchestrator fail to start, machine reconciliation fails, or the HTTP server errors.
#[instrument(skip_all, err)]
pub async fn run(config: &Config, shutdown_token: CancellationToken) -> error::Result<()> {
    validate_config(config)?;
    let identifier = init_identifier(config)?;
    let identify_reload_join = start_identify_watch(config, &identifier, &shutdown_token);

    let db = {
        let _span = info_span!("init.database").entered();
        init_database(&config.database).await?
    };
    bootstrap::ensure_admin(&db, &config.paths).await?;

    start_image_watcher(config, &db, &shutdown_token);
    start_plugin_store_sweep(&db, &shutdown_token);

    let (provider_arc, transport) = init_provider(config)?;
    // The scan runs each host plugin's `--describe`, so it blocks.
    let registry = {
        let plugins = config.plugins.clone();
        let span = tracing::Span::current();
        tokio::task::spawn_blocking(move || span.in_scope(|| init_registry(&plugins)))
            .await
            .map_err(|e| DaemonError::Internal(format!("Plugin registry task failed: {e}")))??
    };

    let network_ca = init_network_ca(config)?;
    let (pki, machine_pool) = init_machine_pool(config, &provider_arc, &db, network_ca.as_deref())?;
    reconcile_machines(&machine_pool, config).await?;

    // Spawn the IPC reactor thread (owns all daemon-side iceoryx2 state)
    // and initialize the plugin manager.
    let (ipc, ipc_join) = start_ipc_reactor()?;

    // Register signal handlers AFTER iceoryx2 init. iceoryx2 overwrites
    // process-wide sigaction handlers during shared memory setup; any
    // tokio::signal listeners registered earlier are silently dead.
    signal::spawn_signal_handlers(&shutdown_token);

    let plugin_manager = init_plugin_manager(config, &db, &registry, &ipc, &pki, &shutdown_token)?;

    warn_missing_soft_deps(config).await;
    start_registry_refresh(config, &shutdown_token);

    let blobs = init_blob_store(config).await?;

    let (search, search_join) = start_search(config, &db, &shutdown_token).await?;
    let (hunts, hunts_join) = start_hunts(config, &db, &blobs, &shutdown_token).await?;

    let (orchestrator, orchestrator_join) = {
        let _span = info_span!("init.orchestrator").entered();
        malbox_scheduler::start(
            orchestrator_core(
                config,
                &db,
                &blobs,
                &identifier,
                &plugin_manager,
                network_ca,
            ),
            Arc::clone(&plugin_manager),
            Arc::clone(&machine_pool),
            transport,
            config.paths.data_dir.join("captures"),
            shutdown_token.child_token(),
        )
        .await
        .map_err(|e| DaemonError::Internal(format!("Failed to start orchestrator: {e}")))?
    };

    let plugin_reload_join = Some(start_plugin_reload(
        &db,
        &registry,
        &plugin_manager,
        &orchestrator,
        &shutdown_token,
    ));

    // Start HTTP server (this blocks until shutdown — no init span here;
    // per-request spans come from `tower_http::TraceLayer` inside `serve`).
    http::serve(
        config.clone(),
        db.clone(),
        orchestrator,
        blobs,
        machine_pool,
        registry,
        search,
        shutdown_token.child_token(),
        identifier,
        hunts,
    )
    .await
    .map_err(|e| DaemonError::Internal(e.to_string()))?;

    // --- Sequenced teardown ---
    info!("HTTP server stopped, beginning teardown...");

    let teardown = async {
        if orchestrator_join.await.is_err() {
            warn!("Orchestrator task panicked during shutdown");
        }
        if search_join.await.is_err() {
            warn!("Search indexer task panicked during shutdown");
        }
        if hunts_join.await.is_err() {
            warn!("Hunt service task panicked during shutdown");
        }
        join_reload_task(plugin_reload_join, "Plugin reload").await;
        join_reload_task(identify_reload_join, "Identification sources reload").await;
        plugin_manager.shutdown().await;
        db.close().await;
        info!("Daemon shut down");
    };

    if tokio::time::timeout(std::time::Duration::from_secs(30), teardown)
        .await
        .is_err()
    {
        warn!("Graceful shutdown timed out after 30s");
    }

    // Stop the IPC reactor last: late scheduler workers draining during the
    // teardown window (and a future DaemonShutdown broadcast) emit through
    // its handle. The join blocks this thread for at most one reactor tick;
    // acceptable since the runtime is already in teardown.
    ipc.shutdown();
    if ipc_join.join().is_err() {
        warn!("IPC reactor thread panicked during shutdown");
    }

    Ok(())
}

/// What the orchestrator shares with the rest of the daemon.
fn orchestrator_core(
    config: &Config,
    db: &PgPool,
    blobs: &Arc<BlobStore>,
    identifier: &Arc<Identifier>,
    plugin_manager: &PluginManager,
    network_ca: Option<Arc<NetworkCa>>,
) -> OrchestratorCore {
    OrchestratorCore {
        db: db.clone(),
        blobs: Arc::clone(blobs),
        settings: Arc::new(config.orchestration.clone()),
        network: Arc::new(config.network.clone()),
        network_ca,
        identifier: Arc::<Identifier>::clone(identifier),
        events: Arc::new(plugin_manager.emitter().clone()),
        guest: Arc::new(config.guest.clone()),
    }
}

/// Build the configured blob store for uploads and job outputs and check it is reachable.
async fn init_blob_store(config: &Config) -> error::Result<Arc<BlobStore>> {
    let blobs = BlobStore::from_config(&config.storage, &config.paths)
        .map_err(|e| DaemonError::Configuration(format!("Invalid storage config: {e}")))?;
    blobs
        .probe()
        .await
        .map_err(|e| DaemonError::Configuration(format!("blob storage unreachable: {e}")))?;
    Ok(Arc::new(blobs))
}

/// Start the image store watcher when `[images]` is configured and its path exists.
fn start_image_watcher(config: &Config, db: &PgPool, shutdown_token: &CancellationToken) {
    let _span = info_span!("init.image_store").entered();
    if let Some(images_config) = &config.images {
        let store_path = std::path::PathBuf::from(&images_config.store_path);
        if store_path.exists() {
            image_store::spawn_image_watcher(store_path, db.clone(), shutdown_token.child_token());
        } else {
            warn!(path = %images_config.store_path, "Image store path does not exist");
        }
    }
}

/// Checks provider, machine and orchestration settings against what this binary supports.
fn validate_config(config: &Config) -> error::Result<()> {
    let _span = info_span!("init.providers").entered();

    let compiled_providers: Vec<String> = list_providers()
        .into_iter()
        .map(std::string::ToString::to_string)
        .collect();

    debug!(providers = ?compiled_providers, "Providers compiled into daemon");

    config
        .providers
        .validate(&compiled_providers)
        .map_err(|e| DaemonError::Configuration(e.to_string()))?;

    malbox_config::validate_machine_configs(&config.machines)
        .map_err(|e| DaemonError::Configuration(format!("Invalid machine config: {e}")))?;

    malbox_config::validate_orchestration(&config.orchestration)
        .map_err(|e| DaemonError::Configuration(format!("Invalid orchestration config: {e}")))?;

    malbox_config::validate_network(&config.network, &config.orchestration)
        .map_err(|e| DaemonError::Configuration(format!("Invalid network config: {e}")))?;

    malbox_config::validate_storage(&config.storage)
        .map_err(|e| DaemonError::Configuration(format!("Invalid storage config: {e}")))?;

    malbox_config::validate_search(&config.search)
        .map_err(|e| DaemonError::Configuration(format!("Invalid search config: {e}")))?;
    malbox_config::validate_auth(&config.auth)
        .map_err(|e| DaemonError::Configuration(format!("Invalid auth config: {e}")))?;
    malbox_config::validate_plugins(&config.plugins)
        .map_err(|e| DaemonError::Configuration(format!("Invalid plugins config: {e}")))?;
    malbox_config::validate_hunts(&config.hunts)
        .map_err(|e| DaemonError::Configuration(format!("Invalid hunts config: {e}")))?;
    Ok(())
}

/// Compiles the stock identification sources and the user sources in
/// `[identify] dir` into the identifier every file identification in this
/// process uses (orchestrator and HTTP uploads alike). With `watch`, first
/// creates `dir` and its `rules/` and `magic/` subdirectories.
fn init_identifier(config: &Config) -> error::Result<Arc<Identifier>> {
    let _span = info_span!("init.identify").entered();
    let dir = &config.identify.dir;
    if config.identify.watch {
        for path in [dir.clone(), dir.join("rules"), dir.join("magic")] {
            if let Err(e) = std::fs::create_dir_all(&path) {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "Cannot create identification source directory"
                );
            }
        }
    }
    let identifier = Identifier::open(dir, &config.paths.cache_dir)
        .map_err(|e| DaemonError::Configuration(format!("Invalid identification sources: {e}")))?;
    let status = identifier.status();
    info!(
        dir = %dir.display(),
        user_mapping_rows = status.counts.user_mapping_rows,
        user_yara_rules = status.counts.user_yara_rules,
        user_magic_files = status.counts.user_magic_files,
        disabled_stock_rules = status.counts.disabled_stock_rules,
        magika = status.magika.available,
        "Identification sources loaded"
    );
    Ok(Arc::new(identifier))
}

/// With `[identify] watch`, starts the task that reloads the identifier
/// when a source file changes. Watching is a convenience, so a failure
/// (e.g. the inotify watch limit) only costs reloading: the daemon warns and
/// keeps the sources loaded at startup (API edits still apply).
fn start_identify_watch(
    config: &Config,
    identifier: &Arc<Identifier>,
    shutdown_token: &CancellationToken,
) -> Option<JoinHandle<()>> {
    if !config.identify.watch {
        return None;
    }
    let watcher = match SourcesWatcher::start(&config.identify.dir) {
        Ok(watcher) => watcher,
        Err(error) => {
            warn!(%error, "Identification sources are not watched; rule changes need a daemon restart");
            return None;
        }
    };
    let identifier = Arc::clone(identifier);
    let token = shutdown_token.child_token();
    Some(tokio::spawn(async move {
        // The watch started after `Identifier::open`; catch changes made in
        // between (a no-op when the sources on disk are the loaded ones).
        reload_identifier(&identifier).await;
        loop {
            tokio::select! {
                () = token.cancelled() => break,
                () = watcher.changed() => {}
            }
            reload_identifier(&identifier).await;
        }
    }))
}

/// Reloads the identification sources from disk off the runtime and logs
/// the outcome.
async fn reload_identifier(identifier: &Arc<Identifier>) {
    let reload = Arc::clone(identifier);
    match tokio::task::spawn_blocking(move || reload.reload()).await {
        Ok(Ok(Reload::Reloaded { generation })) => {
            info!(generation, "Identification sources reloaded");
        }
        Ok(Ok(_)) => debug!("Identification sources unchanged"),
        Ok(Err(e)) => warn!(
            error = %e,
            "Identification sources not reloaded; keeping the previous ones"
        ),
        Err(e) => warn!(error = %e, "Identification sources reload task failed"),
    }
}

/// Awaits an optional reload task at shutdown, logging if it panicked.
async fn join_reload_task(join: Option<JoinHandle<()>>, task: &str) {
    if let Some(join) = join
        && join.await.is_err()
    {
        warn!("{task} task panicked during shutdown");
    }
}

/// Creates the default provider and resolves the optional guest-access transport.
fn init_provider(
    config: &Config,
) -> error::Result<(Arc<ProviderHandle>, Option<Arc<ResolvedTransport>>)> {
    let _span = info_span!("init.provider").entered();

    let provider_name = config
        .providers
        .get_default()
        .or_else(|| config.providers.enabled.first().map(String::as_str))
        .ok_or_else(|| {
            DaemonError::Internal(
                "No providers enabled. Add providers to config [providers] section".to_string(),
            )
        })?;

    info!(provider = %provider_name, "Provider selected");

    // Get provider-specific configuration from the config
    let provider_config = config.providers.configs.get(provider_name).ok_or_else(|| {
        DaemonError::Internal(format!(
            "No configuration found for provider '{provider_name}'. Add [providers.{provider_name}] section to config"
        ))
    })?;

    // Create the provider
    let provider = create_provider(provider_name, provider_config).map_err(|e| {
        DaemonError::Internal(format!("Failed to create provider '{provider_name}': {e}"))
    })?;

    let provider_arc = Arc::new(provider);

    // Resolve guest access transport (if configured)
    let transport = if let Some(ref ga_config) = config.guest_access {
        let resolved = resolve_transport(&provider_arc, ga_config).map_err(|e| {
            DaemonError::Configuration(format!("Guest access transport resolution failed: {e}"))
        })?;

        info!(
            transport = ?ga_config.transport,
            "Guest access transport selected"
        );
        Some(Arc::new(resolved))
    } else {
        warn!("No guest access configured — tasks requiring guest access will fail");
        None
    };

    Ok((provider_arc, transport))
}

/// Ensures the plugin directory exists and loads the plugin registry from it,
/// watching the directory when `plugins.watch` is set.
fn init_registry(plugins: &malbox_config::PluginsConfig) -> error::Result<Arc<PluginRegistry>> {
    let _span = info_span!("init.plugins").entered();

    let plugin_dir = &plugins.directory;

    // Ensure plugin directory exists
    if !plugin_dir.exists() {
        std::fs::create_dir_all(plugin_dir).map_err(|e| {
            DaemonError::Internal(format!(
                "Failed to create plugin directory '{}': {e}",
                plugin_dir.display()
            ))
        })?;
    }

    let settings = Arc::new(RegistrySettings {
        plugins: plugins.clone(),
    });
    let registry = if plugins.watch {
        PluginRegistry::watching(plugin_dir.clone(), settings)
    } else {
        PluginRegistry::new(plugin_dir.clone(), settings)
    };
    let registry = Arc::new(registry.map_err(|e| {
        DaemonError::Internal(format!("Failed to initialize plugin registry: {e}"))
    })?);

    info!(
        dir = %plugin_dir.display(),
        watch = plugins.watch,
        "Plugin registry initialized"
    );

    Ok(registry)
}

/// Loads or creates the CA of network simulators when a route is one.
fn init_network_ca(config: &Config) -> error::Result<Option<Arc<NetworkCa>>> {
    let simulated = config
        .network
        .routes
        .values()
        .any(|route| matches!(route, malbox_config::RouteConfig::Simulator { .. }));
    if !simulated {
        return Ok(None);
    }
    NetworkCa::load_or_create(&config.paths.data_dir.join("pki"))
        .map(|ca| Some(Arc::new(ca)))
        .map_err(|e| DaemonError::Internal(format!("Failed to load network simulator CA: {e}")))
}

/// Loads the guest plugin CA from `<data_dir>/pki`, creating it (and the
/// daemon's client certificate) on first start, and creates the machine pool,
/// which issues guest plugin credentials from it at provisioning.
fn init_machine_pool(
    config: &Config,
    provider: &Arc<ProviderHandle>,
    db: &PgPool,
    network_ca: Option<&NetworkCa>,
) -> error::Result<(Arc<GuestPki>, Arc<MachinePool>)> {
    let _span = info_span!("init.guest_pki").entered();
    let pki = GuestPki::load_or_create(&config.paths.data_dir.join("pki"))
        .map_err(|e| DaemonError::Internal(format!("Failed to load guest plugin CA: {e}")))?;
    let pki = Arc::new(pki);
    let guest = &config.guest;
    let pool = MachinePool::new(
        Arc::clone(provider),
        db.clone(),
        Arc::clone(&pki),
        malbox_resources::GuestArtifacts {
            profiles: malbox_guest::profile::ProfileStore::new(&guest.profiles_dir),
            default_profile: guest.default_profile.clone(),
            build_presets: malbox_guest::build::PresetStore::new(&guest.build_presets_dir),
            variants: malbox_guest::build::VariantStore::new(&guest.variants_dir),
            network_ca_pem: network_ca.map(|ca| ca.cert_pem().to_string()),
        },
    );
    Ok((pki, Arc::new(pool)))
}

/// Creates the plugin manager, whose health loop starts the host plugin
/// pools; it reaches guest plugins with the daemon's client certificate and
/// runs WASM plugins with their key/value store and rate limits in `db`.
fn init_plugin_manager(
    config: &Config,
    db: &PgPool,
    registry: &Arc<PluginRegistry>,
    ipc: &IpcReactorHandle,
    guest_pki: &GuestPki,
    shutdown_token: &CancellationToken,
) -> error::Result<Arc<PluginManager>> {
    let _span = info_span!("init.plugin_manager").entered();
    let daemon_cert = guest_pki.daemon_cert();
    let wasm_config = &config.plugins.wasm;
    let wasm = malbox_plugin_wasm::Runtime::new(malbox_plugin_wasm::WasmSettings {
        cache_dir: wasm_config
            .cache_dir
            .clone()
            .unwrap_or_else(|| config.paths.cache_dir.join("wasm")),
        secrets_dir: wasm_config
            .secrets_dir
            .clone()
            .unwrap_or_else(|| config.paths.config_dir.join("secrets")),
        store: Arc::new(wasm_store::DbHostStore { db: db.clone() }),
    })
    .map_err(|e| DaemonError::Internal(format!("Failed to start the WASM plugin runtime: {e}")))?;
    Ok(Arc::new(PluginManager::new(
        Arc::clone(registry),
        ipc.clone(),
        Duration::from_secs(10),
        shutdown_token.child_token(),
        GuestClientTls::from_pem(
            guest_pki.ca_pem(),
            &daemon_cert.cert_pem,
            &daemon_cert.key_pem,
        ),
        wasm,
    )))
}

/// Starts a task that applies plugin directory changes until shutdown:
/// those the watcher sees when `plugins.watch` is set, and those requested
/// after a plugin was installed, updated or removed through the API. It
/// rescans changed plugins, lets the plugin manager start, restart or stop
/// persistent instances (never interrupting a running task), rebuilds the
/// scheduler's routing table so new plugins are routed and removed ones are
/// not, and deletes the stored data of uninstalled plugins.
fn start_plugin_reload(
    db: &PgPool,
    registry: &Arc<PluginRegistry>,
    manager: &Arc<PluginManager>,
    orchestrator: &OrchestratorHandle,
    shutdown_token: &CancellationToken,
) -> JoinHandle<()> {
    let db = db.clone();
    let registry = Arc::clone(registry);
    let manager = Arc::clone(manager);
    let orchestrator = orchestrator.clone();
    let token = shutdown_token.child_token();
    tokio::spawn(async move {
        let mut deferred = 0;
        loop {
            // A retry tick can cut a settle wait short; applying whatever is
            // pending then keeps those changes from waiting for the next event.
            tokio::select! {
                () = token.cancelled() => break,
                () = registry.changed() => {}
                () = tokio::time::sleep(PLUGIN_RETIRE_RETRY), if deferred > 0 => {}
            }

            let before = registry.snapshot();
            // Rescanning runs host plugins' `--describe`, so it blocks.
            let rescan = Arc::clone(&registry);
            let diff = match tokio::task::spawn_blocking(move || rescan.apply_pending()).await {
                Ok(diff) => diff,
                Err(e) => {
                    warn!(error = %e, "Plugin rescan task failed");
                    continue;
                }
            };
            for (dir, error) in &diff.errors {
                warn!(dir = %dir.display(), %error, "Plugin directory not reloaded");
            }
            let changed = diff.changes_plugins();
            if changed {
                info!(
                    added = ?plugin_names(&diff.added),
                    updated = ?plugin_names(&diff.updated),
                    removed = ?plugin_names(&diff.removed),
                    "Plugin registry reloaded"
                );
            } else if deferred == 0 {
                continue;
            }

            deferred = manager.reconcile().await;
            if changed {
                let after = registry.snapshot();
                // Routing first: an indicator connector's answer writers that
                // get past the purge must find it uninstalled.
                if let Err(e) = orchestrator.reload_routing(&after) {
                    warn!(error = %e, "Plugin routing not updated; keeping the previous routing table");
                }
                purge_uninstalled(&db, &before, &after, &diff.removed).await;
            }
        }
    })
}

/// When `plugins.registry_refresh_secs` is not 0, starts a task that fetches
/// the configured git registries right away and then every
/// `registry_refresh_secs` until shutdown. A failed fetch keeps the previous
/// copy and is logged; a rolled-back registry is resolved by an operator
/// with `malbox daemon plugin registry update --reset`.
fn start_registry_refresh(config: &Config, shutdown_token: &CancellationToken) {
    use malbox_plugin_registry::registries::{Rollback, refresh};
    let secs = config.plugins.registry_refresh_secs;
    if secs == 0 {
        return;
    }
    let sources = config.plugins.effective_registries();
    let cache_dir = config.plugins.registry_cache_dir.clone();
    let token = shutdown_token.child_token();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(secs));
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = token.cancelled() => break,
                _ = interval.tick() => {}
            }
            for report in refresh(&sources, &cache_dir, None, Rollback::Reject).await {
                match (&report.error, &report.previous, &report.rev) {
                    (Some(error), _, _) => {
                        warn!(registry = %report.name, %error, "Plugin registry not refreshed");
                    }
                    (None, previous, Some(rev)) if previous.as_ref() != Some(rev) => {
                        info!(registry = %report.name, %rev, "Plugin registry refreshed");
                    }
                    _ => {}
                }
            }
        }
    });
}

/// Deletes the key/value store and rate windows of each removed plugin that
/// was uninstalled: its directory no longer holds a `plugin.toml` and no
/// other directory registers its name. A plugin removed because its
/// manifest became invalid or targets an unsupported plugin API keeps them.
async fn purge_uninstalled(
    db: &PgPool,
    before: &PluginSnapshot,
    after: &PluginSnapshot,
    removed: &[PluginId],
) {
    for id in removed {
        let uninstalled = after.get(id).is_none()
            && before
                .get(id)
                .is_some_and(|entry| !entry.plugin_dir.join("plugin.toml").is_file());
        if !uninstalled {
            continue;
        }
        match plugin_store::purge(db, id.as_str()).await {
            Ok(()) => info!(plugin = %id, "Deleted the stored data of an uninstalled plugin"),
            Err(e) => {
                warn!(plugin = %id, error = %e, "Stored data of an uninstalled plugin not deleted");
            }
        }
        match indicators::purge_connector(db, id.as_str()).await {
            Ok(()) => {
                info!(plugin = %id, "Deleted the indicator enrichments of an uninstalled plugin");
            }
            Err(e) => {
                warn!(plugin = %id, error = %e, "Indicator enrichments of an uninstalled plugin not deleted");
            }
        }
    }
}

/// Starts the task that deletes the expired WASM plugin keys of every
/// plugin every [`PLUGIN_STORE_SWEEP`] until shutdown.
fn start_plugin_store_sweep(db: &PgPool, shutdown_token: &CancellationToken) {
    let db = db.clone();
    let token = shutdown_token.child_token();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PLUGIN_STORE_SWEEP);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = token.cancelled() => break,
                _ = interval.tick() => {}
            }
            match plugin_store::sweep_expired(&db).await {
                Ok(0) => {}
                Ok(deleted) => debug!(deleted, "Deleted expired plugin keys"),
                Err(e) => warn!(error = %e, "Expired plugin keys not deleted"),
            }
        }
    });
}

/// Plugin names for log fields.
fn plugin_names(ids: &[PluginId]) -> Vec<&str> {
    ids.iter().map(PluginId::as_str).collect()
}

/// Reconciles DB machines against provider state and the configured machine list.
async fn reconcile_machines(machine_pool: &MachinePool, config: &Config) -> error::Result<()> {
    let _span = info_span!("init.reconcile").entered();
    machine_pool
        .reconcile()
        .await
        .map_err(|e| DaemonError::Internal(format!("Failed to reconcile machine pool: {e}")))?;

    machine_pool
        .reconcile_config(&config.machines)
        .await
        .map_err(|e| DaemonError::Internal(format!("Config reconciliation failed: {e}")))?;
    Ok(())
}

/// Logs a warning for each unmet optional plugin dependency, each installed
/// plugin version its registry has yanked, and an unreadable lockfile, judged
/// by the registries as last fetched (read-only, no network calls).
async fn warn_missing_soft_deps(config: &Config) {
    use malbox_plugin_registry::registries::{RefreshMode, RegistrySet};
    let registries = match RegistrySet::open(
        &config.plugins.effective_registries(),
        &config.plugins.registry_cache_dir,
        RefreshMode::Offline,
    )
    .await
    {
        Ok(registries) => registries,
        Err(e) => {
            tracing::debug!("plugin registries unavailable, dependencies not checked: {e}");
            return;
        }
    };
    let issues =
        malbox_plugin_registry::deps::check_startup_deps(&config.plugins.directory, &registries);
    for issue in &issues {
        tracing::warn!("{issue}");
    }
}
