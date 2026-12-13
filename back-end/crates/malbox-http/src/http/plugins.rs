use crate::http::{AppState, Result};
use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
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

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/plugins", get(list_plugins))
        .route("/v1/plugins/available", get(available_plugins))
}

#[derive(Deserialize)]
struct PluginQuery {
    #[serde(rename = "type")]
    plugin_type: Option<String>,
}

#[derive(Serialize)]
struct PluginInfo {
    name: String,
    version: String,
    description: Option<String>,
    plugin_type: PluginTypeConfig,
    state: PluginStateConfig,
    execution: ExecutionContextConfig,
    binary_path: String,
    plugin_dir: String,
    /// Plugin API the plugin targets.
    api: ApiVersion,
    /// `native` or `wasm`; `None` for guest plugins.
    runtime: Option<&'static str>,
    /// Dataset hashes pinned at install, by dataset name.
    datasets: BTreeMap<String, String>,
    /// Most instances the plugin runs at once.
    instances_max: usize,
    /// Identity of what the plugin computes with; part of the result-cache key.
    fingerprint: String,
    /// What a WASM plugin is granted; `None` for other plugins.
    capabilities: Option<CapabilitiesInfo>,
}

/// The grants of a WASM plugin.
#[derive(Serialize)]
struct CapabilitiesInfo {
    /// Granted `host:port` destinations.
    egress: Vec<String>,
    /// Secret names the plugin may use.
    secrets: Vec<String>,
    /// Whether the plugin may read the sample.
    sample: bool,
    /// Request rate limits as declared (`N/unit`).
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

#[derive(Deserialize)]
struct AvailablePluginsQuery {
    platform: Option<String>,
}

#[derive(Serialize)]
struct HostPluginInfo {
    name: String,
    version: String,
    description: Option<String>,
    execution: ExecutionContextConfig,
    /// `native` or `wasm`.
    runtime: &'static str,
}

#[derive(Serialize)]
struct GuestPluginInfo {
    name: String,
    version: String,
    description: Option<String>,
    execution: ExecutionContextConfig,
    provisioned: bool,
    snapshot_ids: Vec<Uuid>,
}

#[derive(Serialize)]
struct AvailablePluginsResponse {
    host: Vec<HostPluginInfo>,
    guest: Vec<GuestPluginInfo>,
}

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
