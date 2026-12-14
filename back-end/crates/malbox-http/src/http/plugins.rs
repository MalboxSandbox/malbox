use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result};
use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use malbox_database::PgPool;
use malbox_plugin_internal::registry::manifest::{
    ExecutionContextConfig, PluginStateConfig, PluginTypeConfig,
};
use malbox_plugin_internal::registry::types::{Launch, PluginEntry};
use malbox_plugin_transport::api::ApiVersion;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
#[openapi(paths(list_plugins, available_plugins))]
pub(crate) struct ApiDoc;

pub(crate) fn routes() -> Routes {
    Routes::new()
        .get("/v1/plugins", Access::Authenticated, list_plugins)
        .get(
            "/v1/plugins/available",
            Access::Authenticated,
            available_plugins,
        )
}

// Schema mirrors of the plugin manifest enums, which live in the
// plugin-facing `malbox-plugin-manifest` crate and cannot derive `ToSchema`.

/// Where a plugin runs.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
#[expect(dead_code, reason = "OpenAPI mirror of `PluginTypeConfig`")]
pub(super) enum PluginType {
    /// Runs as a process on the analysis host.
    Host,
    /// Runs inside a guest analysis machine.
    Guest,
}

/// How long a plugin process lives.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
#[expect(dead_code, reason = "OpenAPI mirror of `PluginStateConfig`")]
enum PluginState {
    /// One long-lived process serves all tasks.
    Persistent,
    /// A fresh process is started per task.
    Ephemeral,
    /// The process lives as long as its scope.
    Scoped,
}

/// How a plugin's jobs may run alongside others.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
#[expect(dead_code, reason = "OpenAPI mirror of `ExecutionContextConfig`")]
enum ExecutionContext {
    /// No other plugin runs while this one runs.
    Exclusive,
    /// The plugin's jobs run one at a time.
    Sequential,
    /// Jobs may run concurrently alongside other parallel plugins.
    Parallel,
    /// No concurrency restrictions.
    Unrestricted,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct PluginQuery {
    /// Only plugins of this type: `host` or `guest`. Any other value is
    /// ignored and lists every plugin.
    #[serde(rename = "type")]
    plugin_type: Option<String>,
}

/// An installed plugin.
#[derive(Serialize, utoipa::ToSchema)]
struct PluginInfo {
    /// Plugin name.
    name: String,
    /// Plugin version.
    version: String,
    /// Description from the plugin manifest.
    description: Option<String>,
    /// Where the plugin runs.
    #[schema(value_type = PluginType)]
    plugin_type: PluginTypeConfig,
    /// Process lifetime.
    #[schema(value_type = PluginState)]
    state: PluginStateConfig,
    /// Concurrency policy.
    #[schema(value_type = ExecutionContext)]
    execution: ExecutionContextConfig,
    /// Path of the plugin binary on the daemon host.
    binary_path: String,
    /// Directory the plugin is installed in on the daemon host.
    plugin_dir: String,
    /// Plugin API version the plugin targets, as `MAJOR.MINOR`.
    #[schema(value_type = String, example = "3.0")]
    api: ApiVersion,
    /// `native` or `wasm` for host plugins; `null` for guest plugins.
    runtime: Option<&'static str>,
    /// Dataset hashes pinned at install, by dataset name.
    datasets: BTreeMap<String, String>,
    /// Most instances of the plugin that run at once.
    instances_max: usize,
    /// Identity of what the plugin computes with; results are reused from
    /// the cache only for the same fingerprint.
    fingerprint: String,
    /// What a WASM plugin is granted; `null` for other plugins.
    capabilities: Option<CapabilitiesInfo>,
}

/// The grants of a WASM plugin.
#[derive(Serialize, utoipa::ToSchema)]
struct CapabilitiesInfo {
    /// Granted `host:port` destinations.
    egress: Vec<String>,
    /// Secret names the plugin may use.
    secrets: Vec<String>,
    /// Whether the plugin may read the sample.
    sample: bool,
    /// Request rate limits as declared, as `N/unit`.
    rate: Vec<String>,
    /// Linear-memory limit in MiB.
    memory_mb: u32,
}

impl CapabilitiesInfo {
    fn of(entry: &PluginEntry) -> Option<Self> {
        let Launch::Wasm(grants) = &entry.launch else {
            return None;
        };
        Some(Self {
            egress: grants
                .egress
                .iter()
                .map(|(host, port)| format!("{host}:{port}"))
                .collect(),
            secrets: grants.secrets.clone(),
            sample: grants.sample,
            rate: entry.manifest.capabilities.rate.clone(),
            memory_mb: grants.memory_mb,
        })
    }
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct AvailablePluginsQuery {
    /// Only count snapshots of machines on this platform, `windows` or
    /// `linux`, when deciding whether a guest plugin is provisioned.
    platform: Option<String>,
}

/// A host plugin you can select for a task.
#[derive(Serialize, utoipa::ToSchema)]
struct HostPluginInfo {
    /// Plugin name.
    name: String,
    /// Plugin version.
    version: String,
    /// Description from the plugin manifest.
    description: Option<String>,
    /// Concurrency policy.
    #[schema(value_type = ExecutionContext)]
    execution: ExecutionContextConfig,
    /// `native` or `wasm`.
    runtime: &'static str,
}

/// A guest plugin and the snapshots it is installed in.
#[derive(Serialize, utoipa::ToSchema)]
struct GuestPluginInfo {
    /// Plugin name.
    name: String,
    /// Plugin version.
    version: String,
    /// Description from the plugin manifest.
    description: Option<String>,
    /// Concurrency policy.
    #[schema(value_type = ExecutionContext)]
    execution: ExecutionContextConfig,
    /// Whether at least one snapshot has the plugin installed.
    provisioned: bool,
    /// IDs of the snapshots the plugin is installed in.
    snapshot_ids: Vec<Uuid>,
}

/// Plugins you can select for a task.
#[derive(Serialize, utoipa::ToSchema)]
struct AvailablePluginsResponse {
    /// Installed host plugins.
    host: Vec<HostPluginInfo>,
    /// Installed guest plugins, without launch-helper plugins.
    guest: Vec<GuestPluginInfo>,
}

/// List installed plugins
///
/// Returns every plugin installed in the daemon's plugin registry, host and
/// guest, with its manifest settings, install location, plugin API version
/// and, for WASM plugins, their granted capabilities.
#[utoipa::path(
    get,
    path = "/v1/plugins",
    tag = "plugins",
    operation_id = "list_plugins",
    params(PluginQuery),
    responses(
        (status = 200, description = "The installed plugins.", body = Vec<PluginInfo>),
    )
)]
async fn list_plugins(
    State(state): State<AppState>,
    Query(query): Query<PluginQuery>,
) -> impl IntoResponse {
    let snapshot = state.plugin_registry.snapshot();

    let type_filter = query.plugin_type.as_deref().and_then(|t| match t {
        "guest" => Some(PluginTypeConfig::Guest),
        "host" => Some(PluginTypeConfig::Host),
        _ => None,
    });

    let entries: Vec<PluginInfo> = snapshot
        .list()
        .filter(|e| {
            type_filter
                .as_ref()
                .is_none_or(|t| e.manifest.plugin.plugin_type == *t)
        })
        .map(|e| PluginInfo {
            name: e.manifest.plugin.name.clone(),
            version: e.manifest.plugin.version.clone(),
            description: e.manifest.plugin.description.clone(),
            plugin_type: e.manifest.plugin.plugin_type,
            state: e.manifest.runtime.state,
            execution: e.manifest.runtime.execution,
            binary_path: e.binary_path.to_string_lossy().to_string(),
            plugin_dir: e.plugin_dir.to_string_lossy().to_string(),
            api: e.api,
            runtime: (e.manifest.plugin.plugin_type == PluginTypeConfig::Host)
                .then(|| e.launch.kind()),
            datasets: e.pins.datasets.clone(),
            instances_max: e.pool.max,
            fingerprint: e.fingerprint.clone(),
            capabilities: CapabilitiesInfo::of(e),
        })
        .collect();

    (StatusCode::OK, Json(entries))
}

/// List plugins available for tasks
///
/// Returns the plugins you can select when submitting a task: every host
/// plugin, and every guest plugin with the snapshots it is installed in.
/// A guest plugin is `provisioned` when at least one snapshot has it, so a
/// detonation can use it. Launch-helper guest plugins run from the host and
/// are left out.
#[utoipa::path(
    get,
    path = "/v1/plugins/available",
    tag = "plugins",
    operation_id = "list_available_plugins",
    params(AvailablePluginsQuery),
    responses(
        (status = 200, description = "Host and guest plugins.", body = AvailablePluginsResponse),
    )
)]
async fn available_plugins(
    State(state): State<AppState>,
    Query(query): Query<AvailablePluginsQuery>,
) -> Result<impl IntoResponse> {
    let registry_snapshot = state.plugin_registry.snapshot();

    let host: Vec<HostPluginInfo> = registry_snapshot
        .by_type(PluginTypeConfig::Host)
        .into_iter()
        .map(|e| HostPluginInfo {
            name: e.manifest.plugin.name.clone(),
            version: e.manifest.plugin.version.clone(),
            description: e.manifest.plugin.description.clone(),
            execution: e.manifest.runtime.execution,
            runtime: e.launch.kind(),
        })
        .collect();

    let provisioned_map: std::collections::HashMap<String, Vec<Uuid>> =
        fetch_provisioned_guest_plugins(&state.pool, query.platform.as_deref()).await?;

    let guest: Vec<GuestPluginInfo> = registry_snapshot
        .by_type(PluginTypeConfig::Guest)
        .into_iter()
        // Launch-helper plugins run from the host and are never provisioned.
        .filter(|e| e.manifest.detonation.helper.is_empty())
        .map(|e| {
            let name = &e.manifest.plugin.name;
            let snapshot_ids = provisioned_map
                .get(name.as_str())
                .cloned()
                .unwrap_or_default();
            GuestPluginInfo {
                name: name.clone(),
                version: e.manifest.plugin.version.clone(),
                description: e.manifest.plugin.description.clone(),
                execution: e.manifest.runtime.execution,
                provisioned: !snapshot_ids.is_empty(),
                snapshot_ids,
            }
        })
        .collect();

    Ok(Json(AvailablePluginsResponse { host, guest }))
}

async fn fetch_provisioned_guest_plugins(
    pool: &PgPool,
    platform: Option<&str>,
) -> std::result::Result<std::collections::HashMap<String, Vec<Uuid>>, sqlx::Error> {
    let rows: Vec<(Uuid, serde_json::Value)> = if let Some(plat) = platform {
        sqlx::query_as(
            r"
            SELECT ms.id, ms.guest_plugins
            FROM machine_snapshots ms
            JOIN machines m ON ms.machine_id = m.id
            WHERE m.platform::text = $1
              AND ms.guest_plugins IS NOT NULL
              AND ms.guest_plugins != '[]'::jsonb
            ",
        )
        .bind(plat)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as(
            r"
            SELECT id, guest_plugins
            FROM machine_snapshots
            WHERE guest_plugins IS NOT NULL
              AND guest_plugins != '[]'::jsonb
            ",
        )
        .fetch_all(pool)
        .await?
    };

    let mut map: std::collections::HashMap<String, Vec<Uuid>> = std::collections::HashMap::new();
    for (snapshot_id, plugins_json) in rows {
        if let Ok(names) = serde_json::from_value::<Vec<String>>(plugins_json) {
            for name in names {
                map.entry(name).or_default().push(snapshot_id);
            }
        }
    }
    Ok(map)
}
