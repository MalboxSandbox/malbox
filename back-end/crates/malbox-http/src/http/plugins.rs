use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result};
use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use malbox_database::PgPool;
use malbox_plugin_core::api::ApiVersion;
use malbox_plugin_core::manifest::{
    ExecutionContextConfig, ParameterKind, ParameterScope, PluginStateConfig, PluginTypeConfig,
};
use malbox_plugin_manager::discovery::types::{Launch, PluginEntry};
use malbox_scheduler::routing::RoutingTable;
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
// plugin-facing `malbox-plugin-core` crate and cannot derive `ToSchema`.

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

/// Value type of a plugin parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
enum ParameterType {
    /// `true` or `false`.
    Bool,
    /// A signed 64-bit integer.
    Int,
    /// A string.
    String,
    /// A list of strings; a task's value replaces the whole list.
    List,
}

impl From<ParameterKind> for ParameterType {
    fn from(kind: ParameterKind) -> Self {
        match kind {
            ParameterKind::Bool => Self::Bool,
            ParameterKind::Int => Self::Int,
            ParameterKind::String => Self::String,
            ParameterKind::List => Self::List,
        }
    }
}

/// A plugin parameter a task may set in `params.plugin_params`.
#[derive(Debug, Clone, PartialEq, Serialize, utoipa::ToSchema)]
struct ParameterInfo {
    /// Value type.
    #[serde(rename = "type")]
    kind: ParameterType,
    /// Value used when the task does not set one; of `type`.
    default: serde_json::Value,
    /// What the parameter does.
    description: Option<String>,
}

/// The parameters tasks may set for `entry`, by name. Empty when the
/// routing table does not route tasks to exactly these declarations (a
/// launch helper, a fetch connector, or a reload in progress).
fn task_parameters(entry: &PluginEntry, routing: &RoutingTable) -> BTreeMap<String, ParameterInfo> {
    let declared = &entry.manifest.parameters;
    if routing.plugin_parameters(&entry.manifest.plugin.name) != Some(declared) {
        return BTreeMap::new();
    }
    declared
        .iter()
        .filter(|(_, p)| p.scope == ParameterScope::Task)
        .map(|(name, p)| {
            let info = ParameterInfo {
                kind: p.kind.into(),
                default: serde_json::to_value(&p.default)
                    .expect("a validated default is a bool, int, string or list of strings"),
                description: p.description.clone(),
            };
            (name.clone(), info)
        })
        .collect()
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
    /// Parameters a task may set for the plugin, by name.
    parameters: BTreeMap<String, ParameterInfo>,
}

impl PluginInfo {
    fn of(e: &PluginEntry, routing: &RoutingTable) -> Self {
        Self {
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
            parameters: task_parameters(e, routing),
        }
    }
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
    /// Parameters a task may set for the plugin, by name.
    parameters: BTreeMap<String, ParameterInfo>,
}

impl HostPluginInfo {
    fn of(e: &PluginEntry, routing: &RoutingTable) -> Self {
        Self {
            name: e.manifest.plugin.name.clone(),
            version: e.manifest.plugin.version.clone(),
            description: e.manifest.plugin.description.clone(),
            execution: e.manifest.runtime.execution,
            runtime: e.launch.kind(),
            parameters: task_parameters(e, routing),
        }
    }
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
    /// Parameters a task may set for the plugin, by name.
    parameters: BTreeMap<String, ParameterInfo>,
}

impl GuestPluginInfo {
    fn of(e: &PluginEntry, routing: &RoutingTable, snapshot_ids: Vec<Uuid>) -> Self {
        Self {
            name: e.manifest.plugin.name.clone(),
            version: e.manifest.plugin.version.clone(),
            description: e.manifest.plugin.description.clone(),
            execution: e.manifest.runtime.execution,
            provisioned: !snapshot_ids.is_empty(),
            snapshot_ids,
            parameters: task_parameters(e, routing),
        }
    }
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
    let routing = state.orchestrator.routing();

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
        .map(|e| PluginInfo::of(e, &routing))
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
    let routing = state.orchestrator.routing();

    let host: Vec<HostPluginInfo> = registry_snapshot
        .by_type(PluginTypeConfig::Host)
        .into_iter()
        .map(|e| HostPluginInfo::of(e, &routing))
        .collect();

    let provisioned_map: std::collections::HashMap<String, Vec<Uuid>> =
        fetch_provisioned_guest_plugins(&state.pool, query.platform.as_deref()).await?;

    let guest: Vec<GuestPluginInfo> = registry_snapshot
        .by_type(PluginTypeConfig::Guest)
        .into_iter()
        // Launch-helper plugins run from the host and are never provisioned.
        .filter(|e| e.manifest.detonation.helper.is_empty())
        .map(|e| {
            let snapshot_ids = provisioned_map
                .get(e.manifest.plugin.name.as_str())
                .cloned()
                .unwrap_or_default();
            GuestPluginInfo::of(e, &routing, snapshot_ids)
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

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_plugin_core::api::PLUGIN_API;
    use malbox_plugin_core::jobs::PluginJob;
    use malbox_plugin_core::manifest::{Pins, PluginManifest, ResolvedRuntimeConfig};
    use malbox_plugin_manager::discovery::snapshot::PluginSnapshot;
    use malbox_plugin_manager::discovery::types::{PluginId, PoolPolicy};
    use serde_json::json;
    use std::path::PathBuf;
    use std::time::SystemTime;

    /// Task parameters of every kind, plus an admin parameter whose name,
    /// description and value carry a sentinel that must never be listed.
    const MIXED: &str = r#"
[parameters.enabled]
type = "bool"
default = true
description = "Turn it on"

[parameters.limit]
type = "int"
default = -7

[parameters.label]
type = "string"
default = "say \"hi\""

[parameters.items]
type = "list"
default = ["a", "b"]

[parameters.sentinel_key]
type = "string"
default = "sentinel-value"
description = "sentinel description"
scope = "admin"
"#;

    const ADMIN_ONLY: &str = r#"
[parameters.sentinel_key]
type = "string"
default = "sentinel-value"
scope = "admin"
"#;

    fn entry(name: &str, kind: &str, extra: &str) -> PluginEntry {
        let manifest: PluginManifest = toml::from_str(&format!(
            "[plugin]\nname = \"{name}\"\nversion = \"1.0.0\"\ntype = \"{kind}\"\n\n\
             [runtime]\nstate = \"ephemeral\"\nexecution = \"parallel\"\n{extra}"
        ))
        .expect("valid manifest");
        let (launch, jobs) = if kind == "host" {
            let launch = Launch::Process {
                program: PathBuf::from("/plugins").join(name),
                interpreter: None,
            };
            (launch, [PluginJob::AnalyzeArtifact].into())
        } else {
            (Launch::Guest, std::collections::BTreeSet::new())
        };
        PluginEntry {
            id: PluginId::new(name),
            runtime_config: ResolvedRuntimeConfig::from_raw(&manifest.runtime),
            binary_path: PathBuf::from("/plugins").join(name),
            plugin_dir: PathBuf::from("/plugins").join(name),
            registered_at: SystemTime::now(),
            api: PLUGIN_API,
            launch,
            pool: PoolPolicy {
                min: 0,
                max: 1,
                recycle_after: None,
            },
            fingerprint: String::new(),
            pins: Pins::default(),
            jobs,
            manifest,
        }
    }

    fn entries() -> Vec<PluginEntry> {
        vec![
            entry("scanner", "host", MIXED),
            entry("tracer", "guest", MIXED),
            entry("quiet", "guest", ADMIN_ONLY),
            entry(
                "injector",
                "guest",
                &format!("{MIXED}\n[detonation]\nhelper = {{ linux-x64 = \"h\" }}\n"),
            ),
        ]
    }

    fn routing(entries: Vec<PluginEntry>) -> RoutingTable {
        RoutingTable::from_registry(&PluginSnapshot::from_entries(entries), &[])
            .expect("routing table")
    }

    fn listed(info: &impl Serialize) -> serde_json::Value {
        let text = serde_json::to_string(info).expect("serializable");
        assert!(!text.contains("sentinel"), "admin parameter leaked: {text}");
        serde_json::from_str::<serde_json::Value>(&text).expect("JSON")["parameters"].clone()
    }

    #[test]
    fn plugin_dtos_list_only_task_parameters() {
        let routing = routing(entries());
        let [scanner, tracer, quiet, injector]: [PluginEntry; 4] =
            entries().try_into().expect("four entries");
        let expected = json!({
            "enabled": {"type": "bool", "default": true, "description": "Turn it on"},
            "items": {"type": "list", "default": ["a", "b"], "description": null},
            "label": {"type": "string", "default": "say \"hi\"", "description": null},
            "limit": {"type": "int", "default": -7, "description": null},
        });
        assert_eq!(listed(&PluginInfo::of(&scanner, &routing)), expected);
        assert_eq!(listed(&HostPluginInfo::of(&scanner, &routing)), expected);
        assert_eq!(listed(&PluginInfo::of(&tracer, &routing)), expected);
        assert_eq!(
            listed(&GuestPluginInfo::of(&tracer, &routing, Vec::new())),
            expected
        );
        assert_eq!(
            listed(&GuestPluginInfo::of(&quiet, &routing, Vec::new())),
            json!({})
        );
        assert_eq!(listed(&PluginInfo::of(&injector, &routing)), json!({}));
    }

    #[test]
    fn declarations_routing_does_not_hold_list_nothing() {
        let tracer = entry("tracer", "guest", MIXED);
        let stale = routing(vec![entry("tracer", "guest", "")]);
        assert!(task_parameters(&tracer, &stale).is_empty());
        assert!(task_parameters(&tracer, &RoutingTable::default()).is_empty());
        assert_eq!(
            task_parameters(&tracer, &routing(vec![tracer.clone()])).len(),
            4
        );
    }
}
