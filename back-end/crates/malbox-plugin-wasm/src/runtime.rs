//! The engine: compilation with a persistent code cache, the linker with the
//! host imports, the epoch ticker that bounds run time, and the shared HTTP
//! client.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use wasmtime::component::{HasSelf, Linker};
use wasmtime::{Cache, CacheConfig, Config, Engine};

use crate::bindings::connector::ConnectorPre;
use crate::bindings::connector::malbox::plugin::connector_types;
use crate::bindings::{Plugin, PluginPre};
use crate::component::{Component, Pre};
use crate::host::State;
use crate::http::PublicResolver;
use crate::{Grants, HostStore, WasmError, WasmSettings};

/// How often the epoch advances: the granularity of timeouts and
/// cancellation.
pub(crate) const EPOCH_TICK: Duration = Duration::from_millis(100);

/// Timeout of every HTTP request a plugin makes.
pub(crate) const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs WASM plugins: compiles their components (reusing cached machine
/// code) and checks them against the `plugin` or `connector` world of
/// `malbox:plugin`. Cheap to clone.
#[derive(Clone)]
pub struct Runtime {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("secrets_dir", &self.inner.shared.secrets_dir)
            .finish_non_exhaustive()
    }
}

struct Inner {
    engine: Engine,
    linker: Linker<State>,
    shared: Arc<Shared>,
}

/// What every run of every component needs from the runtime. The runtime
/// and each [`Component`] hold it, so the epoch ticker keeps running while
/// any of them can still run a guest.
pub(crate) struct Shared {
    pub(crate) client: reqwest::Client,
    pub(crate) store: Arc<dyn HostStore>,
    pub(crate) secrets_dir: PathBuf,
    /// Base URLs that replace granted hosts; empty outside tests.
    pub(crate) redirect: BTreeMap<String, String>,
    /// Stops the epoch ticker once the last holder is gone.
    stop: Arc<AtomicBool>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Runtime {
    /// Set up the engine and start its epoch ticker.
    ///
    /// # Errors
    ///
    /// [`WasmError::Engine`] when the code cache, the engine, the linker or
    /// the HTTP client cannot be set up.
    pub fn new(settings: WasmSettings) -> Result<Self, WasmError> {
        Self::build(settings, BTreeMap::new())
    }

    /// [`Runtime::new`], with requests for each granted host in `redirect`
    /// sent to its base URL instead (plain http allowed). For tests and
    /// `malbox connector test`, which serve a plugin's API locally.
    ///
    /// # Errors
    ///
    /// As [`Runtime::new`].
    #[cfg(feature = "redirect")]
    pub fn with_redirect(
        settings: WasmSettings,
        redirect: BTreeMap<String, String>,
    ) -> Result<Self, WasmError> {
        Self::build(settings, redirect)
    }

    fn build(
        settings: WasmSettings,
        redirect: BTreeMap<String, String>,
    ) -> Result<Self, WasmError> {
        let engine_err = |e: &dyn std::fmt::Display| WasmError::Engine {
            reason: format!("{e:#}"),
        };
        std::fs::create_dir_all(&settings.cache_dir).map_err(|e| WasmError::Engine {
            reason: format!(
                "creating cache directory {}: {e}",
                settings.cache_dir.display()
            ),
        })?;
        let mut cache = CacheConfig::new();
        cache.with_directory(&settings.cache_dir);
        let mut config = Config::new();
        config.epoch_interruption(true);
        config.cache(Some(Cache::new(cache).map_err(|e| engine_err(&e))?));
        let engine = Engine::new(&config).map_err(|e| engine_err(&e))?;

        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker).map_err(|e| engine_err(&e))?;
        Plugin::add_to_linker::<State, HasSelf<State>>(&mut linker, |state| state)
            .map_err(|e| engine_err(&e))?;
        // The connector world adds one interface to the plugin world's
        // imports; `Connector::add_to_linker` would define `host` again.
        connector_types::add_to_linker::<State, HasSelf<State>>(&mut linker, |state| state)
            .map_err(|e| engine_err(&e))?;

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(PublicResolver)
            .timeout(HTTP_TIMEOUT)
            .user_agent(concat!("malbox/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| engine_err(&e))?;

        let stop = Arc::new(AtomicBool::new(false));
        let ticker = engine.clone();
        let ticking = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("malbox-wasm-epoch".to_owned())
            .spawn(move || {
                while !ticking.load(Ordering::Relaxed) {
                    std::thread::sleep(EPOCH_TICK);
                    ticker.increment_epoch();
                }
            })
            .map_err(|e| engine_err(&e))?;

        Ok(Self {
            inner: Arc::new(Inner {
                engine,
                linker,
                shared: Arc::new(Shared {
                    client,
                    store: settings.store,
                    secrets_dir: settings.secrets_dir,
                    redirect,
                    stop,
                }),
            }),
        })
    }

    /// Compile (or load cached code for) `grants.component` and check it
    /// against the world `grants.connector` selects: `connector` when set,
    /// else `plugin`.
    ///
    /// # Errors
    ///
    /// [`WasmError::InvalidComponent`] when the file cannot be read, is not
    /// a component, or does not implement the world with the imports the
    /// host provides; [`WasmError::Engine`] when the compile worker fails.
    pub async fn load(&self, plugin: &str, grants: Grants) -> Result<Component, WasmError> {
        let inner = Arc::clone(&self.inner);
        let path = grants.component.clone();
        let connector = grants.connector.clone();
        let world = if connector.is_some() {
            "connector"
        } else {
            "plugin"
        };
        let pre = tokio::task::spawn_blocking(move || -> wasmtime::Result<Pre> {
            let component = wasmtime::component::Component::from_file(&inner.engine, &path)?;
            let instance = inner.linker.instantiate_pre(&component)?;
            Ok(match connector {
                None => Pre::Plugin(PluginPre::new(instance)?),
                Some(connector) => Pre::Connector(ConnectorPre::new(instance)?, connector),
            })
        })
        .await
        .map_err(|e| WasmError::Engine {
            reason: format!("compiling {plugin}: {e}"),
        })?
        .map_err(|e| WasmError::InvalidComponent {
            path: grants.component.clone(),
            reason: format!("not a {world} component: {e:#}"),
        })?;
        Ok(Component::new(
            plugin.to_owned(),
            grants,
            self.inner.engine.clone(),
            pre,
            Arc::clone(&self.inner.shared),
        ))
    }
}
