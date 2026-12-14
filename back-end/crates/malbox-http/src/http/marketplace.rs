//! The plugin marketplace: configured registries, the plugins they list, and
//! installing, updating and removing plugins as background operations.

pub(crate) mod ops;

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{
        IntoResponse,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures::Stream;
use malbox_auth::Permission;
use malbox_config::{PluginsConfig, RegistrySourceConfig};
use malbox_database::PgPool;
use malbox_installer::Channel;
use malbox_plugin_internal::registry::PluginRegistry;
use malbox_plugin_internal::registry::manifest::PluginTypeConfig;
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::catalog::{self, PluginRecord, ReleasePolicy, ReleaseRecord};
use malbox_plugin_registry::deps::unmet_reason;
use malbox_plugin_registry::error::validate_plugin_name;
use malbox_plugin_registry::install::{ExistingInstall, install_resolved_plugin, resolve_plugin};
use malbox_plugin_registry::lock;
use malbox_plugin_registry::lockfile::{self, Lockfile, PinKind};
use malbox_plugin_registry::registries::{
    self, LoadedRegistry, RefreshMode, RegistrySet, Rollback, SourceKind,
};
use malbox_plugin_registry::remove::remove_plugin;
use malbox_plugin_registry::resolve::{
    ApiCheck, InstallContext, PluginSpecifier, RefSelector, RequestedStrategy, ResolveContext,
    ResolveOptions, SpecifierSource, parse_specifier, resolve_selector,
};
use malbox_plugin_registry::target::Target;
use malbox_plugin_registry::update::{UpdateMode, UpdateOptions, update_plugin};
use malbox_plugin_transport::api::check_compatible;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::runtime::Handle;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use self::ops::{Op, OpEvent, OpKind, OpObserver, OperationDto};
use super::AppState;
use super::audit::{self, Actor};
use super::auth::principal::Principal;
use super::auth::routes::{Access, Routes};
use super::plugins::PluginType;
use super::{Result, error::Error};

/// Interval of keep-alive comments on idle operation streams.
const KEEP_ALIVE: Duration = Duration::from_secs(15);

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
// `item_schema` types are not collected from the path, so register the event.
#[openapi(
    paths(
        list_registries,
        refresh_registries,
        list_marketplace_plugins,
        get_marketplace_plugin,
        install_plugin,
        update_plugin_op,
        remove_plugin_op,
        list_plugin_operations,
        get_plugin_operation,
        stream_plugin_operation
    ),
    components(schemas(OpEvent))
)]
pub(crate) struct ApiDoc;

pub(crate) fn routes() -> Routes {
    let read = Access::Authenticated;
    let manage = Access::Permission(Permission::PluginManage);
    Routes::new()
        .get("/v1/marketplace/registries", read, list_registries)
        .post(
            "/v1/marketplace/registries/refresh",
            manage,
            refresh_registries,
        )
        .get("/v1/marketplace/plugins", read, list_marketplace_plugins)
        .get(
            "/v1/marketplace/plugins/{registry}/{name}",
            read,
            get_marketplace_plugin,
        )
        .post("/v1/marketplace/install", manage, install_plugin)
        .post("/v1/marketplace/update", manage, update_plugin_op)
        .post("/v1/marketplace/remove", manage, remove_plugin_op)
        .get("/v1/marketplace/operations", manage, list_plugin_operations)
        .get(
            "/v1/marketplace/operations/{id}",
            manage,
            get_plugin_operation,
        )
        .get(
            "/v1/marketplace/operations/{id}/events",
            manage,
            stream_plugin_operation,
        )
}

// Schema mirrors of registry types, which live in `malbox-plugin-registry`
// and cannot derive `ToSchema`.

/// What executes a release.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase", as = PluginRuntime)]
#[expect(dead_code, reason = "OpenAPI mirror of `catalog::Runtime`")]
enum Runtime {
    /// A native executable.
    Native,
    /// A Python entry point in a provisioned environment.
    Python,
    /// A WebAssembly component.
    Wasm,
}

/// How the registry knows where a release's archives were built.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "OpenAPI mirror of `catalog::Provenance`")]
enum Provenance {
    /// Built by the shared malbox release workflow, whose build attestation
    /// the registry verified.
    #[schema(rename = "malbox-release-workflow")]
    ReleaseWorkflow,
    /// Nothing ties the archives to a build.
    #[schema(rename = "none")]
    None,
}

/// The capabilities a WASM release is granted on install.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "OpenAPI mirror of `catalog::ReleaseCapabilities`")]
struct ReleaseCapabilities {
    /// Whether the plugin may read the sample bytes.
    sample: bool,
    /// `host:port` destinations the plugin may reach.
    egress: Vec<String>,
    /// Names of the secrets the plugin may use.
    secrets: Vec<String>,
    /// Request rate limits as `N/unit`.
    rate: Vec<String>,
    /// Linear-memory request in MiB.
    memory_mb: Option<u32>,
}

/// How an installed plugin was located.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
#[expect(dead_code, reason = "OpenAPI mirror of `lockfile::InstallSource`")]
enum InstallSource {
    /// Looked up in a registry.
    Registry,
    /// Installed straight from a GitHub `owner/repo`.
    Direct,
    /// Installed from a directory on the daemon host.
    Local,
}

/// Whether a plugin was installed prebuilt or built from source.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
#[expect(dead_code, reason = "OpenAPI mirror of `lockfile::InstallMethod`")]
enum InstallMethod {
    /// Downloaded release archives.
    Prebuilt,
    /// Built from a source checkout or local directory.
    Source,
}

/// A configured plugin registry.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = MarketplaceRegistry)]
struct RegistryDto {
    /// Configured name.
    name: String,
    /// `git` or `path`.
    kind: &'static str,
    /// Git URL or directory.
    location: String,
    /// What a git registry follows: `branch <name>` or `rev <sha>`.
    reference: Option<String>,
    /// Fetched commit of a git registry.
    rev: Option<String>,
    /// When a git registry was last fetched (RFC 3339).
    fetched_at: Option<String>,
    /// Plugins it lists.
    plugins: usize,
    /// Why it is missing, stale or incomplete.
    problems: Vec<String>,
}

/// What a refresh did to one registry.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = RegistryRefresh)]
struct RefreshDto {
    /// Registry name.
    name: String,
    /// Commit in use before.
    previous: Option<String>,
    /// Commit in use now; `null` for a local directory or a failed first fetch.
    rev: Option<String>,
    /// Why the fetch failed; the previous copy stays in use.
    error: Option<String>,
}

/// One published release.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = MarketplaceRelease)]
struct ReleaseDto {
    /// Release version.
    version: String,
    /// Plugin API it targets, as `MAJOR.MINOR`.
    api: String,
    /// What executes it.
    #[schema(value_type = Runtime)]
    runtime: catalog::Runtime,
    /// How its archives were built.
    #[schema(value_type = Provenance)]
    provenance: catalog::Provenance,
    /// Why it was withdrawn; a yanked release is never installed.
    yanked: Option<String>,
    /// Whether this daemon supports its plugin API.
    compatible: bool,
    /// Targets of its archives: `any`, `linux-x64`, `windows-x64`.
    targets: Vec<String>,
    /// Whether a prebuilt archive fits this daemon host; otherwise an
    /// install builds from source.
    installable: bool,
    /// Capabilities a WASM release is granted.
    #[schema(value_type = Option<ReleaseCapabilities>)]
    capabilities: Option<catalog::ReleaseCapabilities>,
}

/// How a marketplace plugin is installed on this daemon.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = InstalledPluginState)]
struct InstalledDto {
    /// Installed version, branch or commit.
    version: String,
    /// What the install tracks, e.g. `v1.2.0` or `branch main`.
    pin: String,
    /// How it was located.
    #[schema(value_type = InstallSource)]
    source: lockfile::InstallSource,
    /// Registry it was installed from.
    registry: Option<String>,
    /// Prebuilt or built from source.
    #[schema(value_type = InstallMethod)]
    method: lockfile::InstallMethod,
}

/// A plugin listed by a registry.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = MarketplacePlugin)]
struct MarketplacePluginDto {
    /// Registry listing it.
    registry: String,
    /// Plugin name.
    name: String,
    /// Short description.
    description: String,
    /// Where it runs.
    #[schema(value_type = PluginType)]
    plugin_type: PluginTypeConfig,
    /// Maintained by the registry's owner.
    official: bool,
    /// Authors.
    authors: Vec<String>,
    /// SPDX license identifier.
    license: Option<String>,
    /// Categories.
    categories: Vec<String>,
    /// Search keywords.
    keywords: Vec<String>,
    /// Project homepage.
    homepage: Option<String>,
    /// GitHub `owner/repo` of its sources.
    repository: String,
    /// The release an install picks: the newest stable one this daemon
    /// supports, else the newest stable one.
    latest: Option<ReleaseDto>,
    /// How it is installed, when it is.
    installed: Option<InstalledDto>,
    /// Whether a newer compatible release than the installed one exists.
    update_available: bool,
}

/// A plugin another plugin needs.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = MarketplaceDependency)]
struct DependencyDto {
    /// Required plugin.
    name: String,
    /// Version requirement.
    version: String,
    /// Why the installed plugins do not satisfy it; `null` when they do.
    unmet: Option<String>,
}

/// A registry plugin with all its releases.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = MarketplacePluginDetail)]
struct MarketplacePluginDetailDto {
    /// The plugin.
    plugin: MarketplacePluginDto,
    /// Its releases, newest first.
    releases: Vec<ReleaseDto>,
    /// Plugins it needs.
    requires: Vec<DependencyDto>,
}

/// Prebuilt or source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
#[schema(as = InstallStrategy)]
enum Strategy {
    /// A prebuilt archive when one fits, else a source build.
    #[default]
    Auto,
    /// Only a prebuilt archive.
    Prebuilt,
    /// Always build from source.
    Source,
}

/// What to install.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = InstallPluginRequest)]
struct InstallRequest {
    /// `name`, `name@version`, `owner/repo`, `owner/repo@version`, or an
    /// absolute path on the daemon host.
    plugin: String,
    /// Registry to look the name up in, when several list it.
    #[serde(default)]
    registry: Option<String>,
    /// Release version.
    #[serde(default)]
    release: Option<String>,
    /// Build the head of this branch.
    #[serde(default)]
    branch: Option<String>,
    /// Build this commit (40 hex digits).
    #[serde(default)]
    rev: Option<String>,
    /// Subdirectory of an `owner/repo` holding the plugin.
    #[serde(default)]
    path: Option<String>,
    /// Prebuilt or source.
    #[serde(default)]
    strategy: Strategy,
    /// Consider pre-releases.
    #[serde(default)]
    pre: bool,
    /// Install a plugin targeting an unsupported plugin API.
    #[serde(default)]
    ignore_api: bool,
    /// Replace an existing installation.
    #[serde(default)]
    force: bool,
}

/// What to update.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = UpdatePluginRequest)]
struct UpdateRequest {
    /// Installed plugin name.
    plugin: String,
    /// Reinstall even when up to date.
    #[serde(default)]
    force: bool,
    /// Consider pre-releases.
    #[serde(default)]
    pre: bool,
    /// Accept a release targeting an unsupported plugin API.
    #[serde(default)]
    ignore_api: bool,
}

/// What to remove.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = RemovePluginRequest)]
struct RemoveRequest {
    /// Installed plugin name.
    plugin: String,
}

/// Which registries to refresh.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = RefreshRegistriesRequest)]
struct RefreshRequest {
    /// Only this registry; every git registry when omitted.
    #[serde(default)]
    registry: Option<String>,
    /// Accept a registry whose branch no longer contains the revision
    /// fetched before.
    #[serde(default)]
    reset: bool,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
struct PluginsQuery {
    /// Case-insensitive search over name, description, categories and keywords.
    q: Option<String>,
    /// Only `host` or `guest` plugins.
    #[serde(rename = "type")]
    #[param(value_type = Option<PluginType>)]
    plugin_type: Option<PluginTypeConfig>,
    /// Only plugins of this registry.
    registry: Option<String>,
}

/// The API error of a registry failure in a request handler.
fn registry_error(e: RegistryError) -> Error {
    match e {
        RegistryError::UnknownRegistry(_) | RegistryError::PluginNotFound(_) => {
            Error::ResourceNotFound(e.to_string())
        }
        e => Error::Internal(e.to_string()),
    }
}

/// The registries as last fetched, and the lockfile when `with_lockfile`;
/// requests never fetch. Reading them walks and parses many files, so it runs
/// on a blocking thread rather than the daemon's single runtime thread.
async fn read_offline(
    cfg: &PluginsConfig,
    with_lockfile: WithLockfile,
) -> Result<(RegistrySet, Lockfile)> {
    let cfg = cfg.clone();
    let handle = Handle::current();
    tokio::task::spawn_blocking(move || {
        let set = handle
            .block_on(RegistrySet::open(
                &cfg.effective_registries(),
                &cfg.registry_cache_dir,
                RefreshMode::Offline,
            ))
            .map_err(registry_error)?;
        let lockfile = match with_lockfile {
            WithLockfile::Yes => load_lockfile(&cfg)?,
            WithLockfile::No => Lockfile::empty(),
        };
        Ok((set, lockfile))
    })
    .await
    .map_err(|e| Error::Internal(e.to_string()))?
}

/// Whether [`read_offline`] reads the lockfile too.
#[derive(Debug, Clone, Copy)]
enum WithLockfile {
    Yes,
    No,
}

fn load_lockfile(cfg: &PluginsConfig) -> Result<Lockfile> {
    Lockfile::load(&Lockfile::lockfile_path(&cfg.directory)).map_err(registry_error)
}

/// The refresh policy of operations: fetch registries older than
/// `registry_refresh_secs`, or with it at 0 only those never fetched.
fn refresh_mode(cfg: &PluginsConfig) -> RefreshMode {
    RefreshMode::IfStale(match cfg.registry_refresh_secs {
        0 => Duration::MAX,
        secs => Duration::from_secs(secs),
    })
}

fn release_policy(cfg: &PluginsConfig) -> ReleasePolicy {
    ReleasePolicy {
        require_verified: cfg.require_verified_build,
    }
}

fn release_dto(record: &PluginRecord, release: &ReleaseRecord, host: Option<Target>) -> ReleaseDto {
    ReleaseDto {
        version: release.version.to_string(),
        api: release.api.to_string(),
        runtime: release.runtime,
        provenance: release.provenance,
        yanked: release.yanked.clone(),
        compatible: check_compatible(release.api).is_ok(),
        targets: release
            .assets
            .iter()
            .map(|a| a.target.to_string())
            .collect(),
        installable: !release.prebuilt_assets(record.plugin_type, host).is_empty(),
        capabilities: release.capabilities.clone(),
    }
}

/// `record` of `reg` as the marketplace lists it, with its install state in
/// `lockfile`. An installed plugin belongs to the registry its lockfile entry
/// names; one installed from a repository or a directory is shown on the
/// first registry of `set` listing its name.
fn plugin_dto(
    set: &RegistrySet,
    reg: &LoadedRegistry,
    record: &PluginRecord,
    lockfile: &Lockfile,
    host: Option<Target>,
    policy: ReleasePolicy,
) -> MarketplacePluginDto {
    let compatible = record.compatible_release(Channel::Stable, policy).ok();
    let latest = compatible
        .or_else(|| record.newest_release(Channel::Stable, policy).ok())
        .map(|release| release_dto(record, release, host));

    let locked = lockfile.plugins.get(&record.name).filter(|locked| {
        match (locked.source, &locked.registry) {
            (lockfile::InstallSource::Registry, Some(installed_from)) => {
                installed_from.name == reg.name
            }
            (lockfile::InstallSource::Registry, None) => false,
            _ => set
                .registries
                .iter()
                .find(|r| r.catalog.plugins.contains_key(&record.name))
                .is_some_and(|first| first.name == reg.name),
        }
    });
    let update_available = locked.is_some_and(|locked| {
        locked.source == lockfile::InstallSource::Registry
            && locked.pin == PinKind::Release
            && semver::Version::parse(&locked.version)
                .is_ok_and(|installed| compatible.is_some_and(|c| c.version > installed))
    });
    let installed = locked.map(|locked| InstalledDto {
        version: locked.version.clone(),
        pin: locked.pin.label(&locked.version),
        source: locked.source,
        registry: locked.registry.as_ref().map(|r| r.name.clone()),
        method: locked.install_method,
    });

    MarketplacePluginDto {
        registry: reg.name.clone(),
        name: record.name.clone(),
        description: record.description.clone(),
        plugin_type: record.plugin_type,
        official: record.official,
        authors: record.authors.clone(),
        license: record.license.clone(),
        categories: record.categories.clone(),
        keywords: record.keywords.clone(),
        homepage: record.homepage.clone(),
        repository: record.repository.clone(),
        latest,
        installed,
        update_available,
    }
}

/// A configured registry as the API lists it: loaded, or with the warnings
/// explaining why it is not.
fn registry_dto(
    source: &RegistrySourceConfig,
    loaded: Option<&LoadedRegistry>,
    warnings: &[String],
) -> RegistryDto {
    let prefix = format!("registry '{}'", source.name);
    let (kind, location, reference) = match loaded.map(|r| &r.kind) {
        Some(SourceKind::Git { url, reference }) => {
            ("git", without_userinfo(url), Some(reference.clone()))
        }
        Some(SourceKind::Path { path }) => ("path", path.display().to_string(), None),
        _ => match (&source.git, &source.path) {
            (Some(url), _) => (
                "git",
                without_userinfo(url),
                Some(match (&source.rev, &source.branch) {
                    (Some(rev), _) => format!("rev {rev}"),
                    (None, Some(branch)) => format!("branch {branch}"),
                    (None, None) => "branch main".to_owned(),
                }),
            ),
            (None, path) => (
                "path",
                path.as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                None,
            ),
        },
    };
    RegistryDto {
        name: source.name.clone(),
        kind,
        location,
        reference,
        rev: loaded.and_then(|r| r.rev.clone()),
        fetched_at: loaded.and_then(|r| r.fetched_at).map(|at| at.to_rfc3339()),
        plugins: loaded.map_or(0, |r| r.catalog.plugins.len()),
        problems: warnings
            .iter()
            .filter(|w| w.starts_with(&prefix))
            .cloned()
            .collect(),
    }
}

/// `url` without the user and password of `scheme://user:password@host/…`,
/// which may hold an access token. A `user@host:path` URL names only a user.
fn without_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{scheme}://{}", &rest[at + 1..]),
        None => url.to_owned(),
    }
}

/// List plugin registries
///
/// Returns every configured registry as last fetched, with the number of
/// plugins it lists and the problems that keep it, or some of its files, from
/// loading. A registry that never loaded is listed with its problems and no
/// plugins.
#[utoipa::path(
    get,
    path = "/v1/marketplace/registries",
    tag = "marketplace",
    operation_id = "list_registries",
    responses(
        (status = 200, description = "Every configured registry.", body = Vec<RegistryDto>),
        (status = 500, description = "The registry cache could not be read.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn list_registries(State(state): State<AppState>) -> Result<Json<Vec<RegistryDto>>> {
    let cfg = &state.config.plugins;
    let (set, _) = read_offline(cfg, WithLockfile::No).await?;
    Ok(Json(
        cfg.effective_registries()
            .iter()
            .map(|source| registry_dto(source, set.get(&source.name), &set.warnings))
            .collect(),
    ))
}

/// Refresh plugin registries
///
/// Fetches the configured git registries, or only `registry`, and reports
/// what each now uses. A registry that fails to fetch keeps its previous
/// copy and reports why. A registry whose branch was rewound is refused
/// unless `reset` is set. Needs `plugin:manage`.
#[utoipa::path(
    post,
    path = "/v1/marketplace/registries/refresh",
    tag = "marketplace",
    operation_id = "refresh_registries",
    request_body = RefreshRequest,
    responses(
        (status = 200, description = "What happened to each registry.", body = Vec<RefreshDto>),
        (status = 404, description = "`registry` is not configured.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The body has an unknown or wrongly typed field.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn refresh_registries(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<RefreshRequest>,
) -> Result<Json<Vec<RefreshDto>>> {
    let cfg = &state.config.plugins;
    let sources = cfg.effective_registries();
    if let Some(name) = &req.registry
        && !sources.iter().any(|s| s.name == *name)
    {
        return Err(registry_error(RegistryError::UnknownRegistry(name.clone())));
    }
    let rollback = if req.reset {
        Rollback::Accept
    } else {
        Rollback::Reject
    };
    let reports = registries::refresh(
        &sources,
        &cfg.registry_cache_dir,
        req.registry.as_deref(),
        rollback,
    )
    .await;
    audit::record(
        &state.pool,
        Actor::from(&principal),
        "registry.refreshed",
        req.registry
            .as_ref()
            .map(|name| format!("registry:{name}"))
            .as_deref(),
        json!({
            "reset": req.reset,
            "errors": reports.iter().filter(|r| r.error.is_some()).count(),
        }),
    )
    .await;
    Ok(Json(
        reports
            .into_iter()
            .map(|r| RefreshDto {
                name: r.name,
                previous: r.previous,
                rev: r.rev,
                error: r.error,
            })
            .collect(),
    ))
}

/// List marketplace plugins
///
/// Returns the plugins the registries list, as last fetched, with the
/// release an install would pick and how each is installed here. A plugin
/// listed by several registries appears once per registry.
#[utoipa::path(
    get,
    path = "/v1/marketplace/plugins",
    tag = "marketplace",
    operation_id = "list_marketplace_plugins",
    params(PluginsQuery),
    responses(
        (status = 200, description = "The matching plugins, by registry and name.", body = Vec<MarketplacePluginDto>),
        (status = 400, description = "The query has an unknown parameter or `type` is not `host` or `guest`.", body = crate::http::openapi::ErrorBody),
        (status = 500, description = "The registry cache or the lockfile could not be read.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn list_marketplace_plugins(
    State(state): State<AppState>,
    Query(query): Query<PluginsQuery>,
) -> Result<Json<Vec<MarketplacePluginDto>>> {
    let cfg = &state.config.plugins;
    let (set, lockfile) = read_offline(cfg, WithLockfile::Yes).await?;
    let host = Target::host();
    let policy = release_policy(cfg);
    let q = query.q.as_deref().unwrap_or_default();
    let mut plugins = Vec::new();
    for reg in &set.registries {
        if query.registry.as_ref().is_some_and(|r| *r != reg.name) {
            continue;
        }
        for record in reg.catalog.search(q) {
            if query.plugin_type.is_some_and(|t| t != record.plugin_type) {
                continue;
            }
            plugins.push(plugin_dto(&set, reg, record, &lockfile, host, policy));
        }
    }
    Ok(Json(plugins))
}

/// Get a marketplace plugin
///
/// Returns one plugin of a registry with every release and its
/// dependencies, each with why the installed plugins do not satisfy it.
#[utoipa::path(
    get,
    path = "/v1/marketplace/plugins/{registry}/{name}",
    tag = "marketplace",
    operation_id = "get_marketplace_plugin",
    params(
        ("registry" = String, Path, description = "Registry name."),
        ("name" = String, Path, description = "Plugin name."),
    ),
    responses(
        (status = 200, description = "The plugin.", body = MarketplacePluginDetailDto),
        (status = 404, description = "The registry is not configured or not loaded, or does not list the plugin.", body = crate::http::openapi::ErrorBody),
        (status = 500, description = "The registry cache or the lockfile could not be read.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_marketplace_plugin(
    State(state): State<AppState>,
    Path((registry, name)): Path<(String, String)>,
) -> Result<Json<MarketplacePluginDetailDto>> {
    let cfg = &state.config.plugins;
    let (set, lockfile) = read_offline(cfg, WithLockfile::Yes).await?;
    let (reg, record) = set.find(&name, Some(&registry)).map_err(registry_error)?;
    let host = Target::host();
    Ok(Json(MarketplacePluginDetailDto {
        plugin: plugin_dto(&set, reg, record, &lockfile, host, release_policy(cfg)),
        releases: record
            .releases
            .iter()
            .map(|release| release_dto(record, release, host))
            .collect(),
        requires: record
            .requires
            .iter()
            .map(|dep| DependencyDto {
                name: dep.name.clone(),
                version: dep.version.to_string(),
                unmet: unmet_reason(dep, &lockfile).map(|reason| reason.to_string()),
            })
            .collect(),
    }))
}

/// A validated install request.
#[derive(Debug)]
struct InstallPlan {
    /// Name the plugin is installed under; names the operation.
    name: String,
    specifier: PluginSpecifier,
    options: ResolveOptions,
    existing: ExistingInstall,
}

/// Check an install request and work out what it installs.
///
/// # Errors
///
/// [`Error::UnprocessableEntity`] naming the offending field.
fn plan_install(req: InstallRequest) -> Result<InstallPlan> {
    let InstallRequest {
        plugin,
        registry,
        release,
        branch,
        rev,
        path,
        strategy,
        pre,
        ignore_api,
        force,
    } = req;
    let invalid =
        |field: &'static str, message: String| Error::unprocessable_entity([(field, message)]);
    let mut specifier = parse_specifier(&plugin).map_err(|e| invalid("plugin", e.to_string()))?;
    let is_local = matches!(specifier.source, SpecifierSource::Local { .. });
    if is_local
        && (registry.is_some()
            || release.is_some()
            || branch.is_some()
            || rev.is_some()
            || path.is_some()
            || strategy != Strategy::Auto
            || pre)
    {
        return Err(invalid(
            "plugin",
            "registry, release, branch, rev, path, strategy and pre do not apply to a local path"
                .to_owned(),
        ));
    }
    specifier.selector = resolve_selector(specifier.selector, release, branch, rev)
        .map_err(|e| invalid("release", e.to_string()))?;
    let source_ref = matches!(
        specifier.selector,
        RefSelector::Branch(_) | RefSelector::Commit(_)
    );
    if source_ref && strategy == Strategy::Prebuilt {
        return Err(invalid(
            "strategy",
            "a branch or commit is always built from source".to_owned(),
        ));
    }
    match &mut specifier.source {
        SpecifierSource::Direct { subdir, .. } => *subdir = path,
        _ if path.is_some() => {
            return Err(invalid(
                "path",
                "path only applies to owner/repo".to_owned(),
            ));
        }
        _ => {}
    }
    specifier.registry = registry;
    let name = specifier
        .install_name()
        .map_err(|e| invalid("path", e.to_string()))?;

    let strategy = match strategy {
        _ if source_ref => RequestedStrategy::SourceOnly,
        Strategy::Auto => RequestedStrategy::PrebuiltWithFallback,
        Strategy::Prebuilt => RequestedStrategy::PrebuiltOnly,
        Strategy::Source => RequestedStrategy::SourceOnly,
    };
    Ok(InstallPlan {
        name,
        specifier,
        options: ResolveOptions {
            strategy,
            channel: if pre {
                Channel::Nightly
            } else {
                Channel::Stable
            },
            api_check: if ignore_api {
                ApiCheck::Ignore
            } else {
                ApiCheck::Enforce
            },
        },
        existing: if force {
            ExistingInstall::Replace
        } else {
            ExistingInstall::Reject
        },
    })
}

/// Check a plugin name in a request body.
fn checked_name(name: &str) -> Result<()> {
    validate_plugin_name(name).map_err(|e| Error::unprocessable_entity([("plugin", e.to_string())]))
}

/// What an operation task needs from the daemon.
struct OpContext {
    cfg: PluginsConfig,
    registry: Arc<PluginRegistry>,
    pool: PgPool,
    shutdown: CancellationToken,
    user_id: Uuid,
    username: String,
    credential: &'static str,
}

impl OpContext {
    fn new(state: &AppState, principal: &Principal) -> Self {
        Self {
            cfg: state.config.plugins.clone(),
            registry: Arc::clone(&state.plugin_registry),
            pool: state.pool.clone(),
            shutdown: state.shutdown.clone(),
            user_id: principal.user_id,
            username: principal.username.clone(),
            credential: principal.credential_label(),
        }
    }

    fn resolve_ctx<'a>(&'a self, set: &'a RegistrySet) -> ResolveContext<'a> {
        ResolveContext {
            registries: set,
            host: Target::host(),
            allow_direct: self.cfg.allow_direct,
            require_verified: self.cfg.require_verified_build,
        }
    }

    fn install_ctx(&self) -> InstallContext<'_> {
        InstallContext {
            plugins_dir: &self.cfg.directory,
            asset_mirror: self.cfg.asset_mirror.as_deref(),
        }
    }

    /// Load the registries for an install or update, as a step of `op`.
    async fn registries(&self, observer: &OpObserver) -> Result<RegistrySet, String> {
        const STEP: &str = "Reading plugin registries";
        let observer: &dyn malbox_installer::ProgressObserver = observer;
        observer.step_started(STEP);
        let set = RegistrySet::open(
            &self.cfg.effective_registries(),
            &self.cfg.registry_cache_dir,
            refresh_mode(&self.cfg),
        )
        .await
        .map_err(|e| e.to_string())
        .inspect_err(|e| observer.step_failed(STEP, e))?;
        for warning in &set.warnings {
            observer.build_output(warning);
        }
        observer.step_completed(STEP, &format!("{} registries", set.registries.len()));
        Ok(set)
    }
}

/// What an operation does once it holds the install lock.
enum Work {
    Install(InstallPlan),
    Update {
        plugin: String,
        options: UpdateOptions,
    },
    Remove {
        plugin: String,
    },
}

impl Work {
    fn kind(&self) -> OpKind {
        match self {
            Self::Install(_) => OpKind::Install,
            Self::Update { .. } => OpKind::Update,
            Self::Remove { .. } => OpKind::Remove,
        }
    }

    /// The plugin the work is on.
    fn plugin(&self) -> &str {
        match self {
            Self::Install(plan) => &plan.name,
            Self::Update { plugin, .. } | Self::Remove { plugin } => plugin,
        }
    }
}

/// How often an operation retries the install lock while another holds it.
const LOCK_RETRY: Duration = Duration::from_millis(500);

/// Run `work` as the operation `op`: wait for the install lock, do the work,
/// have the plugin registry rescan the plugin, finish `op`, and audit it.
async fn run_operation(op: Arc<Op>, ctx: Arc<OpContext>, work: Work) {
    const WAIT: &str = "Waiting for other plugin operations";
    let observer = OpObserver(Arc::clone(&op));
    op.emit(OpEvent::StepStarted {
        step: WAIT.to_owned(),
    });
    // Polled rather than blocking on the lock, so shutdown ends the wait.
    let _lock = loop {
        match lock::try_acquire(&ctx.cfg.directory) {
            Ok(Some(lock)) => break lock,
            Ok(None) => {}
            Err(e) => return fail_early(&op, &ctx, WAIT, e.to_string()).await,
        }
        tokio::select! {
            () = ctx.shutdown.cancelled() => {
                return fail_early(&op, &ctx, WAIT, "daemon shutting down".to_owned()).await;
            }
            () = tokio::time::sleep(LOCK_RETRY) => {}
        }
    };
    op.emit(OpEvent::StepCompleted {
        step: WAIT.to_owned(),
        detail: String::new(),
    });
    op.set_running();

    let (succeeded, failed) = op.kind().audit_actions();
    let result = perform(&op, &ctx, &observer, work).await;

    let mut detail = Map::new();
    detail.insert("operation".to_owned(), json!(op.id()));
    let (action, target) = match &result {
        Ok((name, version)) => {
            ctx.registry.request_rescan(&ctx.cfg.directory.join(name));
            if let Some(version) = version {
                detail.insert("version".to_owned(), json!(version));
            }
            if let Some(locked) = Lockfile::load(&Lockfile::lockfile_path(&ctx.cfg.directory))
                .ok()
                .and_then(|lockfile| lockfile.plugins.get(name).cloned())
            {
                detail.insert("source".to_owned(), json!(locked.source));
                if let Some(registry) = &locked.registry {
                    detail.insert("registry".to_owned(), json!(registry.name));
                }
            }
            (succeeded, name.clone())
        }
        Err(error) => {
            detail.insert("error".to_owned(), json!(error));
            (failed, op.plugin().to_owned())
        }
    };
    op.finish(result.map(|(_, version)| version));
    ctx.audit(action, &target, Value::Object(detail)).await;
}

/// Do `work`; returns the plugin's name and its version, or why it failed.
async fn perform(
    op: &Op,
    ctx: &OpContext,
    observer: &OpObserver,
    work: Work,
) -> Result<(String, Option<String>), String> {
    match work {
        Work::Install(plan) => {
            let set = ctx.registries(observer).await?;
            let resolved = resolve_plugin(&plan.specifier, &ctx.resolve_ctx(&set), plan.options)
                .await
                .map_err(|e| e.to_string())?;
            let outcome = install_resolved_plugin(
                resolved,
                &ctx.install_ctx(),
                plan.existing,
                plan.options.api_check,
                observer,
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok((outcome.name, Some(outcome.version)))
        }
        Work::Update { plugin, options } => {
            let lockfile = Lockfile::load(&Lockfile::lockfile_path(&ctx.cfg.directory))
                .map_err(|e| e.to_string())?;
            let set = ctx.registries(observer).await?;
            let outcome = update_plugin(
                &plugin,
                &lockfile,
                &ctx.resolve_ctx(&set),
                &ctx.install_ctx(),
                options,
                observer,
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok((plugin, Some(outcome.new_version)))
        }
        Work::Remove { plugin } => {
            const STEP: &str = "Removing plugin";
            op.emit(OpEvent::StepStarted {
                step: STEP.to_owned(),
            });
            let version = Lockfile::load(&Lockfile::lockfile_path(&ctx.cfg.directory))
                .ok()
                .and_then(|lockfile| lockfile.plugins.get(&plugin).map(|p| p.version.clone()));
            // Operations run on a blocking thread already.
            match remove_plugin(&plugin, &ctx.cfg.directory).map_err(|e| e.to_string()) {
                Ok(()) => {
                    op.emit(OpEvent::StepCompleted {
                        step: STEP.to_owned(),
                        detail: String::new(),
                    });
                    Ok((plugin, version))
                }
                Err(error) => {
                    op.emit(OpEvent::StepFailed {
                        step: STEP.to_owned(),
                        error: error.clone(),
                    });
                    Err(error)
                }
            }
        }
    }
}

/// Finish `op` failed before it ran, and audit it.
async fn fail_early(op: &Op, ctx: &OpContext, step: &str, error: String) {
    op.emit(OpEvent::StepFailed {
        step: step.to_owned(),
        error: error.clone(),
    });
    op.finish(Err(error.clone()));
    let (_, failed) = op.kind().audit_actions();
    ctx.audit(
        failed,
        op.plugin(),
        json!({ "operation": op.id(), "error": error }),
    )
    .await;
}

impl OpContext {
    async fn audit(&self, action: &str, plugin: &str, detail: Value) {
        let actor = Actor {
            id: Some(self.user_id),
            name: Some(&self.username),
            credential: self.credential,
        };
        audit::record(
            &self.pool,
            actor,
            action,
            Some(&format!("plugin:{plugin}")),
            detail,
        )
        .await;
    }
}

/// Accept `work` as a new operation and run it in the background.
fn spawn_operation(
    state: &AppState,
    principal: &Principal,
    work: Work,
) -> Result<(StatusCode, Json<OperationDto>)> {
    let op = state
        .ops
        .start(work.kind(), work.plugin(), &principal.username)?;
    let ctx = Arc::new(OpContext::new(state, principal));
    let (run_op, run_ctx) = (Arc::clone(&op), Arc::clone(&ctx));
    let dto = op.dto();
    tokio::spawn(async move {
        let aborted = supervise(Arc::clone(&op), move || {
            run_operation(run_op, run_ctx, work)
        })
        .await;
        if let Some(error) = aborted {
            let (_, failed) = op.kind().audit_actions();
            ctx.audit(
                failed,
                op.plugin(),
                json!({ "operation": op.id(), "error": error }),
            )
            .await;
        }
    });
    Ok((StatusCode::ACCEPTED, Json(dto)))
}

/// Run the future `run` makes for `op` to its end and return why it aborted
/// when it panicked before finishing `op`; `op` then finishes failed, so
/// listeners see the end and the plugin takes new operations again.
///
/// Installs extract, hash and copy files synchronously, which would stall
/// every request on the daemon's single runtime thread, so the future runs on
/// a blocking thread; the runtime still drives its I/O and timers.
async fn supervise<F, Fut>(op: Arc<Op>, run: F) -> Option<String>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    let handle = Handle::current();
    let ended = tokio::task::spawn_blocking(move || handle.block_on(run())).await;
    let error = format!("operation aborted: {}", ended.err()?);
    if !op.is_active() {
        return None;
    }
    op.finish(Err(error.clone()));
    Some(error)
}

/// Install a plugin
///
/// Starts installing a plugin from a registry, a GitHub `owner/repo`, or a
/// directory on the daemon host, and returns the operation at once. Follow it
/// with `GET /v1/marketplace/operations/{id}/events`. Registries are fetched
/// first when older than `[plugins] registry_refresh_secs`. Source builds run
/// the plugin's build on the daemon host. The daemon loads the plugin when
/// the operation succeeds. Needs `plugin:manage`.
#[utoipa::path(
    post,
    path = "/v1/marketplace/install",
    tag = "marketplace",
    operation_id = "install_plugin",
    request_body = InstallRequest,
    responses(
        (status = 202, description = "The operation was accepted.", body = OperationDto),
        (status = 409, description = "Another operation on this plugin is in progress.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "A field is invalid or does not combine with the others: `plugin` (not a specifier, or a local path with other options), `release` (more than one of `release`, `branch` and `rev`, or a version given twice), `strategy` (`prebuilt` with a branch or commit), `path` (without `owner/repo`).", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn install_plugin(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<InstallRequest>,
) -> Result<impl IntoResponse> {
    spawn_operation(&state, &principal, Work::Install(plan_install(req)?))
}

/// Update a plugin
///
/// Starts updating an installed plugin from where it was installed and
/// returns the operation at once. A plugin already up to date finishes
/// without change unless `force` is set. Needs `plugin:manage`.
#[utoipa::path(
    post,
    path = "/v1/marketplace/update",
    tag = "marketplace",
    operation_id = "update_plugin",
    request_body = UpdateRequest,
    responses(
        (status = 202, description = "The operation was accepted.", body = OperationDto),
        (status = 404, description = "The plugin is not installed through the marketplace or the CLI.", body = crate::http::openapi::ErrorBody),
        (status = 409, description = "Another operation on this plugin is in progress.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`plugin` is not a valid plugin name.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn update_plugin_op(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<UpdateRequest>,
) -> Result<impl IntoResponse> {
    checked_name(&req.plugin)?;
    if !load_lockfile(&state.config.plugins)?
        .plugins
        .contains_key(&req.plugin)
    {
        return Err(Error::ResourceNotFound(format!(
            "plugin '{}' is not installed or not tracked",
            req.plugin
        )));
    }
    let options = UpdateOptions {
        mode: if req.force {
            UpdateMode::Force
        } else {
            UpdateMode::IfNewer
        },
        channel: if req.pre {
            Channel::Nightly
        } else {
            Channel::Stable
        },
        api_check: if req.ignore_api {
            ApiCheck::Ignore
        } else {
            ApiCheck::Enforce
        },
    };
    spawn_operation(
        &state,
        &principal,
        Work::Update {
            plugin: req.plugin,
            options,
        },
    )
}

/// Remove a plugin
///
/// Starts removing an installed plugin and returns the operation at once.
/// The daemon unloads the plugin when the operation succeeds. Needs
/// `plugin:manage`.
#[utoipa::path(
    post,
    path = "/v1/marketplace/remove",
    tag = "marketplace",
    operation_id = "remove_plugin",
    request_body = RemoveRequest,
    responses(
        (status = 202, description = "The operation was accepted.", body = OperationDto),
        (status = 404, description = "No plugin of this name is installed.", body = crate::http::openapi::ErrorBody),
        (status = 409, description = "Another operation on this plugin is in progress.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "`plugin` is not a valid plugin name.", body = crate::http::openapi::UnprocessableBody),
    )
)]
async fn remove_plugin_op(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<RemoveRequest>,
) -> Result<impl IntoResponse> {
    checked_name(&req.plugin)?;
    if !state.config.plugins.directory.join(&req.plugin).is_dir() {
        return Err(Error::ResourceNotFound(format!(
            "plugin '{}' is not installed",
            req.plugin
        )));
    }
    spawn_operation(&state, &principal, Work::Remove { plugin: req.plugin })
}

/// List plugin operations
///
/// Returns the recent plugin operations of this daemon run, newest first,
/// without their events. Needs `plugin:manage`.
#[utoipa::path(
    get,
    path = "/v1/marketplace/operations",
    tag = "marketplace",
    operation_id = "list_plugin_operations",
    responses(
        (status = 200, description = "Recent operations, newest first.", body = Vec<OperationDto>),
    )
)]
async fn list_plugin_operations(State(state): State<AppState>) -> Json<Vec<OperationDto>> {
    Json(state.ops.list().iter().map(|op| op.dto()).collect())
}

/// Get a plugin operation
///
/// Returns one plugin operation with its events so far. Needs
/// `plugin:manage`.
#[utoipa::path(
    get,
    path = "/v1/marketplace/operations/{id}",
    tag = "marketplace",
    operation_id = "get_plugin_operation",
    params(("id" = Uuid, Path, description = "Operation ID.")),
    responses(
        (status = 200, description = "The operation.", body = OperationDto),
        (status = 400, description = "`id` is not a UUID.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No recent operation has this ID.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_plugin_operation(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<OperationDto>> {
    let op = state.ops.get(id).ok_or_else(operation_not_found)?;
    Ok(Json(op.dto_with_events()))
}

fn operation_not_found() -> Error {
    Error::ResourceNotFound("Operation not found".to_owned())
}

/// Follow a plugin operation
///
/// Opens a [Server-Sent Events](https://html.spec.whatwg.org/multipage/server-sent-events.html)
/// stream of the operation's events: first every event so far, then each new
/// one. Each event is named after its `type`. The stream ends after
/// `finished`, at once when the operation has finished already. It also ends
/// when the daemon shuts down or the client falls too far behind; read
/// `GET /v1/marketplace/operations/{id}` then. Idle streams carry a
/// keep-alive comment every 15 seconds. Needs `plugin:manage`.
#[utoipa::path(
    get,
    path = "/v1/marketplace/operations/{id}/events",
    tag = "marketplace",
    operation_id = "stream_plugin_operation",
    params(("id" = Uuid, Path, description = "Operation ID.")),
    responses(
        (
            status = 200,
            description = "The operation's events.",
            content_type = "text/event-stream",
            item_schema = OpEvent
        ),
        (status = 400, description = "`id` is not a UUID.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No recent operation has this ID.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn stream_plugin_operation(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Sse<impl Stream<Item = std::result::Result<Event, Infallible>>>> {
    let op = state.ops.get(id).ok_or_else(operation_not_found)?;
    let (past, live) = op.subscribe();
    let stream = operation_events(past, live, state.shutdown);
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(KEEP_ALIVE)))
}

/// `past` events, then those of `live` until `finished`, `shutdown`, or the
/// receiver lags or closes.
fn operation_events(
    past: Vec<OpEvent>,
    live: broadcast::Receiver<OpEvent>,
    shutdown: CancellationToken,
) -> impl Stream<Item = std::result::Result<Event, Infallible>> {
    let finished = past.iter().any(|e| matches!(e, OpEvent::Finished { .. }));
    let live = (!finished).then_some(live);
    futures::stream::unfold(
        (past.into_iter(), live, shutdown),
        |(mut past, mut live, shutdown)| async move {
            if let Some(event) = past.next() {
                return Some((Ok(sse_event(&event)), (past, live, shutdown)));
            }
            let rx = live.as_mut()?;
            let event = tokio::select! {
                () = shutdown.cancelled() => return None,
                next = rx.recv() => next.ok()?,
            };
            if matches!(event, OpEvent::Finished { .. }) {
                live = None;
            }
            Some((Ok(sse_event(&event)), (past, live, shutdown)))
        },
    )
}

fn sse_event(event: &OpEvent) -> Event {
    let named = Event::default().event(event.name());
    named.clone().json_data(event).unwrap_or(named)
}

#[cfg(test)]
mod tests {
    use super::ops::OpStatus;
    use super::*;
    use malbox_plugin_registry::catalog::Catalog;
    use malbox_plugin_registry::lockfile::{LockedPlugin, LockedRegistry};
    use std::collections::BTreeMap;

    fn write(path: &std::path::Path, value: &Value) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
    }

    /// A loaded registry `name` listing host plugin `p` with `releases`
    /// as `(version, api, yanked)`.
    fn registry(name: &str, releases: &[(&str, &str, bool)]) -> LoadedRegistry {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        write(
            &dir.join("registry.json"),
            &json!({"schema_version": 1, "name": name, "owner": {"name": "t"}}),
        );
        write(
            &dir.join("plugins/p/plugin.json"),
            &json!({"schema_version": 3, "name": "p", "description": "d",
                "repository": "o/p", "type": "host"}),
        );
        for (version, api, yanked) in releases {
            write(
                &dir.join(format!("plugins/p/releases/{version}.json")),
                &json!({"schema_version": 1, "version": version, "api": api,
                    "commit": "a".repeat(40), "runtime": "python", "provenance": "none",
                    "yanked": yanked.then_some("broken"),
                    "assets": [{"target": "any", "url": "https://e/a.tar.gz",
                        "sha256": "0".repeat(64), "size": 1}]}),
            );
        }
        LoadedRegistry {
            name: name.to_owned(),
            kind: SourceKind::Path {
                path: dir.to_path_buf(),
            },
            rev: None,
            fetched_at: None,
            catalog: Catalog::load(dir).unwrap(),
        }
    }

    fn installed(version: &str, from: Option<&str>) -> Lockfile {
        let mut lockfile = Lockfile::empty();
        lockfile.plugins.insert(
            "p".to_owned(),
            LockedPlugin {
                version: version.to_owned(),
                repository: "o/p".to_owned(),
                source: if from.is_some() {
                    lockfile::InstallSource::Registry
                } else {
                    lockfile::InstallSource::Direct
                },
                install_method: lockfile::InstallMethod::Prebuilt,
                registry: from.map(|name| LockedRegistry {
                    name: name.to_owned(),
                    rev: None,
                }),
                subdir: None,
                assets: Vec::new(),
                installed_at: "2026-01-01T00:00:00Z".to_owned(),
                pin: PinKind::Release,
                commit: None,
                path: None,
                api: None,
                datasets: BTreeMap::new(),
            },
        );
        lockfile
    }

    fn dto(set: &RegistrySet, reg: usize, lockfile: &Lockfile) -> MarketplacePluginDto {
        let reg = &set.registries[reg];
        plugin_dto(
            set,
            reg,
            &reg.catalog.plugins["p"],
            lockfile,
            Some(Target::LinuxX64),
            ReleasePolicy::default(),
        )
    }

    fn set(registries: Vec<LoadedRegistry>) -> RegistrySet {
        RegistrySet {
            registries,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn update_is_available_for_a_newer_compatible_release() {
        let set = set(vec![registry(
            "official",
            &[("0.1.0", "3.0", false), ("0.2.0", "3.0", false)],
        )]);
        let plugin = dto(&set, 0, &installed("0.1.0", Some("official")));
        assert!(plugin.update_available);
        let installed_state = plugin.installed.expect("installed");
        assert_eq!(installed_state.version, "0.1.0");
        assert_eq!(installed_state.registry.as_deref(), Some("official"));
        let latest = plugin.latest.expect("a release");
        assert_eq!(latest.version, "0.2.0");
        assert!(latest.compatible && latest.installable);

        assert!(!dto(&set, 0, &installed("0.2.0", Some("official"))).update_available);
    }

    #[test]
    fn yanked_or_incompatible_releases_are_no_update() {
        let yanked = set(vec![registry(
            "official",
            &[("0.1.0", "3.0", false), ("0.2.0", "3.0", true)],
        )]);
        let plugin = dto(&yanked, 0, &installed("0.1.0", Some("official")));
        assert!(!plugin.update_available);
        assert_eq!(plugin.latest.unwrap().version, "0.1.0");

        let incompatible = set(vec![registry(
            "official",
            &[("0.1.0", "3.0", false), ("0.2.0", "99.0", false)],
        )]);
        assert!(!dto(&incompatible, 0, &installed("0.1.0", Some("official"))).update_available);
    }

    #[test]
    fn installs_belong_to_their_registry() {
        let set = set(vec![
            registry("official", &[("0.1.0", "3.0", false)]),
            registry("team", &[("0.1.0", "3.0", false)]),
        ]);
        let from_team = installed("0.1.0", Some("team"));
        assert!(dto(&set, 0, &from_team).installed.is_none());
        assert!(dto(&set, 1, &from_team).installed.is_some());

        // An install from a repository shows on the first registry listing it.
        let direct = installed("0.1.0", None);
        assert!(dto(&set, 0, &direct).installed.is_some());
        assert!(dto(&set, 1, &direct).installed.is_none());
        assert!(!dto(&set, 0, &direct).update_available);

        let latest_incompatible = set_of_one(&[("0.1.0", "99.0", false)]);
        let plugin = dto(&latest_incompatible, 0, &Lockfile::empty());
        let latest = plugin.latest.expect("the newest release");
        assert!(!latest.compatible);
        assert!(plugin.installed.is_none());
    }

    #[test]
    fn registry_locations_hide_credentials() {
        let source = RegistrySourceConfig {
            name: "team".to_owned(),
            git: Some("https://bot:ghp_secret@github.com/o/r.git".to_owned()),
            branch: None,
            rev: None,
            path: None,
        };
        let listed = registry_dto(&source, None, &[]);
        assert_eq!(listed.location, "https://github.com/o/r.git");

        let mut loaded = registry("team", &[]);
        loaded.kind = SourceKind::Git {
            url: "ssh://deploy:hunter2@git.example/o/r@main".to_owned(),
            reference: "branch main".to_owned(),
        };
        let listed = registry_dto(&source, Some(&loaded), &[]);
        assert_eq!(listed.location, "ssh://git.example/o/r@main");

        for kept in ["git@github.com:o/r.git", "file:///srv/r", "https://e/a@b"] {
            assert_eq!(without_userinfo(kept), kept);
        }
    }

    fn set_of_one(releases: &[(&str, &str, bool)]) -> RegistrySet {
        set(vec![registry("official", releases)])
    }

    fn field(err: &Error) -> Vec<String> {
        match err {
            Error::UnprocessableEntity { errors } => {
                errors.keys().map(ToString::to_string).collect()
            }
            other => panic!("expected 422, got {other:?}"),
        }
    }

    fn req(plugin: &str) -> InstallRequest {
        InstallRequest {
            plugin: plugin.to_owned(),
            ..InstallRequest::default()
        }
    }

    #[test]
    fn install_requests_name_the_conflicting_field() {
        let cases = [
            (req("bad name!"), "plugin"),
            (
                InstallRequest {
                    release: Some("1.0.0".into()),
                    branch: Some("main".into()),
                    ..req("p")
                },
                "release",
            ),
            (
                InstallRequest {
                    release: Some("1.0.0".into()),
                    ..req("p@1.0.0")
                },
                "release",
            ),
            (
                InstallRequest {
                    strategy: Strategy::Prebuilt,
                    rev: Some("a".repeat(40)),
                    ..req("p")
                },
                "strategy",
            ),
            (
                InstallRequest {
                    path: Some("plugins/p".into()),
                    ..req("p")
                },
                "path",
            ),
            (
                InstallRequest {
                    pre: true,
                    ..req("/srv/plugins/p")
                },
                "plugin",
            ),
            (
                InstallRequest {
                    path: Some("plugins/file.info".into()),
                    ..req("owner/repo")
                },
                "path",
            ),
        ];
        for (request, expected) in cases {
            let shown = format!("{request:?}");
            let err = plan_install(request).unwrap_err();
            assert_eq!(field(&err), [expected], "{shown}");
        }
    }

    #[test]
    fn install_requests_map_to_resolve_options() {
        let plan = plan_install(req("p")).unwrap();
        assert!(matches!(
            plan.options.strategy,
            RequestedStrategy::PrebuiltWithFallback
        ));
        assert_eq!(plan.options.channel, Channel::Stable);
        assert_eq!(plan.options.api_check, ApiCheck::Enforce);
        assert_eq!(plan.existing, ExistingInstall::Reject);

        let plan = plan_install(InstallRequest {
            strategy: Strategy::Prebuilt,
            pre: true,
            ignore_api: true,
            force: true,
            registry: Some("team".into()),
            ..req("p")
        })
        .unwrap();
        assert!(matches!(
            plan.options.strategy,
            RequestedStrategy::PrebuiltOnly
        ));
        assert_eq!(plan.options.channel, Channel::Nightly);
        assert_eq!(plan.options.api_check, ApiCheck::Ignore);
        assert_eq!(plan.existing, ExistingInstall::Replace);
        assert_eq!(plan.specifier.registry.as_deref(), Some("team"));

        let plan = plan_install(InstallRequest {
            branch: Some("main".into()),
            path: Some("plugins/p".into()),
            ..req("owner/repo")
        })
        .unwrap();
        assert!(matches!(
            plan.options.strategy,
            RequestedStrategy::SourceOnly
        ));
        assert!(matches!(
            &plan.specifier.source,
            SpecifierSource::Direct { subdir: Some(dir), .. } if dir == "plugins/p"
        ));
        // A monorepo plugin's operation is named after the plugin.
        assert_eq!(Work::Install(plan).plugin(), "p");
        assert_eq!(
            Work::Install(plan_install(req("owner/repo")).unwrap()).plugin(),
            "repo"
        );

        let plan = plan_install(InstallRequest {
            strategy: Strategy::Source,
            ..req("p")
        })
        .unwrap();
        assert!(matches!(
            plan.options.strategy,
            RequestedStrategy::SourceOnly
        ));
    }

    #[tokio::test]
    async fn panicking_operations_end_failed() {
        use futures::StreamExt;
        let ops = ops::Ops::default();
        let op = ops.start(OpKind::Install, "p", "admin").unwrap();
        let (past, live) = op.subscribe();
        let stream = operation_events(past, live, CancellationToken::new());

        let error = supervise(Arc::clone(&op), || async { panic!("boom") }).await;
        assert!(error.is_some_and(|e| e.contains("boom")));
        assert!(!op.is_active());
        let events = stream.collect::<Vec<_>>().await;
        assert_eq!(events.len(), 1, "listeners see the end");
        assert!(matches!(
            op.subscribe().0.last(),
            Some(OpEvent::Finished {
                status: OpStatus::Failed,
                ..
            })
        ));
        // The plugin takes new operations again.
        let next = ops.start(OpKind::Install, "p", "admin").unwrap();

        let finished = Arc::clone(&next);
        let error = supervise(Arc::clone(&next), move || async move {
            finished.finish(Ok(Some("1.0.0".to_owned())));
        })
        .await;
        assert!(error.is_none());
        assert!(matches!(
            next.subscribe().0.last(),
            Some(OpEvent::Finished {
                status: OpStatus::Succeeded,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn finished_operations_replay_and_end() {
        use futures::StreamExt;
        let ops = ops::Ops::default();
        let op = ops.start(OpKind::Remove, "p", "admin").unwrap();
        op.emit(OpEvent::StepStarted { step: "a".into() });
        op.finish(Ok(None));
        let (past, live) = op.subscribe();
        let events: Vec<_> = operation_events(past, live, CancellationToken::new())
            .collect()
            .await;
        assert_eq!(events.len(), 2, "the stream ends after `finished`");

        let running = ops.start(OpKind::Install, "q", "admin").unwrap();
        let (past, live) = running.subscribe();
        let stream = operation_events(past, live, CancellationToken::new());
        running.emit(OpEvent::StepStarted { step: "b".into() });
        running.finish(Err("boom".into()));
        running.emit(OpEvent::StepStarted {
            step: "after".into(),
        });
        assert_eq!(stream.collect::<Vec<_>>().await.len(), 2);
    }
}
