use crate::http::auth::routes::{Access, Routes};
use crate::http::{AppState, Result, error::Error};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use malbox_auth::Permission;
use malbox_config::provisioning::ProvisionStep;
use malbox_database::repositories::machinery::Machine;
use malbox_database::repositories::provision_runs::ProvisionRun;
use malbox_database::repositories::snapshots::{self, MachineSnapshot, SnapshotWithMachine};
use malbox_resources::error::ResourceError;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use tracing::info;

/// OpenAPI operations of this module.
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    list_machines,
    get_machine,
    list_snapshots,
    delete_snapshot,
    provision_machine,
    list_provisions,
    list_all_snapshots
))]
pub(crate) struct ApiDoc;

pub(crate) fn routes() -> Routes {
    let read = Access::Authenticated;
    let manage = Access::Permission(Permission::MachineManage);
    Routes::new()
        .get("/v1/machines", read, list_machines)
        .get("/v1/machines/{id}", read, get_machine)
        .get("/v1/machines/{id}/snapshots", read, list_snapshots)
        .delete(
            "/v1/machines/{id}/snapshots/{snapshot_id}",
            manage,
            delete_snapshot,
        )
        .post("/v1/machines/{id}/provision", manage, provision_machine)
        .get("/v1/machines/{id}/provisions", read, list_provisions)
        .get("/v1/snapshots", read, list_all_snapshots)
}

/// List machines
///
/// Returns every analysis machine, ordered by ID, with its platform,
/// lifecycle status, resources and provider details.
#[utoipa::path(
    get,
    path = "/v1/machines",
    tag = "machines",
    operation_id = "list_machines",
    responses(
        (status = 200, description = "Every machine.", body = Vec<Machine>),
    )
)]
async fn list_machines(State(state): State<AppState>) -> Result<impl IntoResponse> {
    let machines = state
        .machine_pool
        .list()
        .await
        .map_err(|e| resource_error(&e))?;
    Ok(Json(machines))
}

/// Get a machine
///
/// Returns one analysis machine.
#[utoipa::path(
    get,
    path = "/v1/machines/{id}",
    tag = "machines",
    operation_id = "get_machine",
    params(("id" = i32, Path, description = "Machine ID.")),
    responses(
        (status = 200, description = "The machine.", body = Machine),
        (status = 400, description = "`id` is not an integer.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No machine has this ID (`Machine not found`).", body = crate::http::openapi::ErrorBody),
    )
)]
async fn get_machine(
    State(state): State<AppState>,
    Path(id): Path<i32>,
) -> Result<impl IntoResponse> {
    state
        .machine_pool
        .get(id)
        .await
        .map_err(|e| resource_error(&e))?
        .map(Json)
        .ok_or_else(|| Error::ResourceNotFound("Machine not found".to_owned()))
}

/// List a machine's snapshots
///
/// Returns the snapshots of machine `id`, oldest first. `is_active` marks
/// the snapshot detonations use by default. A machine without snapshots, or
/// an unknown machine ID, returns an empty list.
#[utoipa::path(
    get,
    path = "/v1/machines/{id}/snapshots",
    tag = "snapshots",
    operation_id = "list_machine_snapshots",
    params(("id" = i32, Path, description = "Machine ID.")),
    responses(
        (status = 200, description = "The machine's snapshots.", body = Vec<MachineSnapshot>),
        (status = 400, description = "`id` is not an integer.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn list_snapshots(
    State(state): State<AppState>,
    Path(id): Path<i32>,
) -> Result<impl IntoResponse> {
    let snaps = snapshots::fetch_snapshots_for_machine(&state.pool, id)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch snapshots: {e}")))?;
    Ok(Json(snaps))
}

/// Delete a snapshot
///
/// Deletes the snapshot named `snapshot_id` of machine `id` from the
/// provider and from Malbox, together with the provisioning runs that
/// created it. If the provider fails to delete it, the snapshot is still
/// removed from Malbox. Delete a snapshot before provisioning a new one with
/// the same name. Refused while the machine is in use.
// Provider deletion is best-effort so the database never keeps an orphaned
// reference.
#[utoipa::path(
    delete,
    path = "/v1/machines/{id}/snapshots/{snapshot_id}",
    tag = "snapshots",
    operation_id = "delete_machine_snapshot",
    params(
        ("id" = i32, Path, description = "Machine ID."),
        ("snapshot_id" = String, Path, description = "Snapshot **name**, such as `ready`, not its UUID."),
    ),
    responses(
        (status = 204, description = "The snapshot is deleted."),
        (status = 400, description = "`id` is not an integer.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "The machine has no snapshot with this name.", body = crate::http::openapi::ErrorBody),
        (status = 409, description = "The machine is running a task or being provisioned.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn delete_snapshot(
    State(state): State<AppState>,
    Path((machine_id, snapshot_name)): Path<(i32, String)>,
) -> Result<impl IntoResponse> {
    let snapshot = snapshots::fetch_snapshot_by_name(&state.pool, machine_id, &snapshot_name)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch snapshot: {e}")))?
        .ok_or_else(|| Error::ResourceNotFound(format!("Snapshot '{snapshot_name}' not found")))?;

    // Delete from provider + DB via the machine pool.
    state
        .machine_pool
        .delete_snapshot(machine_id, &snapshot)
        .await
        .map_err(|e| resource_error(&e))?;

    Ok(StatusCode::NO_CONTENT)
}

/// One provisioning step to run on a machine.
// Provisioner-agnostic: `config` is passed through to the provisioner.
#[derive(Deserialize, utoipa::ToSchema)]
struct ProvisionMachineRequest {
    /// Provisioner that runs the step, such as `ansible`.
    #[schema(example = "ansible")]
    provisioner: String,
    /// Provisioner-specific configuration. For `ansible`: `playbook`
    /// (required), `inventory`, `extra_vars`, `timeout`, `ansible_bin` and
    /// `winrm`. Paths are resolved on the daemon host. Defaults to an empty
    /// object.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    config: Option<serde_json::Value>,
    /// Names of registered guest plugins to deploy. The daemon issues the
    /// machine's TLS credentials and embeds them, with the guest profile's
    /// ports and directories, into each plugin binary. Launch-helper plugins
    /// run from the host and cannot be provisioned.
    #[serde(default)]
    plugins: Option<Vec<String>>,
    /// Guest profile template for the snapshot. Omitted: the starting
    /// snapshot's guest profile is kept, or `[guest] default_profile` is used
    /// when it has none. Naming a different template than the starting
    /// snapshot's fails the run.
    #[serde(default)]
    guest_profile: Option<String>,
    /// Snapshot to create and activate after the step succeeds. Must not
    /// already exist on the machine. Omitted: no snapshot is taken.
    #[serde(default)]
    snapshot: Option<String>,
    /// Snapshot to restore before the step. Defaults to `base`.
    #[serde(default)]
    revert_to: Option<String>,
}

/// Provision a machine
///
/// Runs one provisioning step on machine `id` and waits for it to finish,
/// which can take minutes. The machine must be `ready`; it is `provisioning`
/// during the step and returns to `ready` afterwards.
///
/// On a provider with snapshot support, the step:
///
/// 1. restores `revert_to` (default `base`);
/// 2. chooses the guest profile and, if `plugins` is set, configures each
///    guest plugin binary for the machine;
/// 3. starts the machine and waits for its management service (Windows
///    Remote Management on port 5986 for Windows, SSH on port 22 for Linux;
///    containers skip this wait);
/// 4. runs the provisioner;
/// 5. after success, stops the machine and, if `snapshot` is set, creates
///    that snapshot, makes it the machine's active snapshot, and records the
///    guest profile and plugins in it.
///
/// Providers without snapshot support skip the restore and the snapshot.
///
/// The response is the recorded run. A step that fails once it has started
/// still returns `200`, with `status` `Failed` and the reason in
/// `error_message`; no snapshot is created then. List past runs with
/// `GET /v1/machines/{id}/provisions`.
#[utoipa::path(
    post,
    path = "/v1/machines/{id}/provision",
    tag = "machines",
    operation_id = "provision_machine",
    params(("id" = i32, Path, description = "Machine ID.")),
    request_body = ProvisionMachineRequest,
    responses(
        (status = 200, description = "The step ran; `status` tells whether it succeeded.", body = ProvisionRun),
        (status = 400, description = "A requested guest plugin is unregistered, is a launch helper, or has missing or unsafe assets; `id` is not an integer; or the body is not valid JSON.", body = crate::http::openapi::ErrorBody),
        (status = 404, description = "No machine has this ID.", body = crate::http::openapi::ErrorBody),
        (status = 409, description = "The machine is not `ready` (for example while another step runs), has no provider ID or IP address yet, or already has a snapshot named `snapshot`.", body = crate::http::openapi::ErrorBody),
        (status = 415, description = "The request lacks `Content-Type: application/json`.", body = crate::http::openapi::ErrorBody),
        (status = 422, description = "The body lacks `provisioner` or has a wrongly typed field.", body = crate::http::openapi::ErrorBody),
        (status = 500, description = "The step could not start because of a provider or database error.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn provision_machine(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<ProvisionMachineRequest>,
) -> Result<impl IntoResponse> {
    // Convert the opaque JSON config to a TOML value for the provisioner
    let config = match req.config {
        Some(json_val) => json_to_toml(json_val),
        None => toml::Value::Table(toml::map::Map::new()),
    };

    // Resolve guest plugin binaries from the registry.
    let plugin_names = req.plugins.unwrap_or_default();
    let mut guest_binaries = BTreeMap::new();
    let mut guest_assets = BTreeMap::new();
    if !plugin_names.is_empty() {
        let registry_snapshot = state.plugin_registry.snapshot();
        let guest_plugins =
            registry_snapshot.by_type(malbox_plugin_core::manifest::PluginTypeConfig::Guest);
        for name in &plugin_names {
            let found = guest_plugins
                .iter()
                .find(|p| p.manifest.plugin.name == *name);
            let error = match found {
                Some(entry) if !entry.manifest.detonation.helper.is_empty() => format!(
                    "'{name}' is a helper plugin; it runs from the host and is not provisioned"
                ),
                Some(entry) => {
                    info!(
                        plugin = name.as_str(),
                        binary = %entry.binary_path.display(),
                        "Resolved guest plugin for provisioning"
                    );
                    guest_binaries.insert(name.clone(), entry.binary_path.clone());
                    if let Some(dir) = entry.manifest.assets_dir(&entry.plugin_dir) {
                        guest_assets.insert(name.clone(), provision_assets(name, dir).await?);
                    }
                    continue;
                }
                None => format!("Guest plugin '{name}' not found in registry"),
            };
            return Err(Error::BadRequest(error));
        }
    }

    let step = ProvisionStep {
        provisioner_type: req.provisioner,
        snapshot: req.snapshot,
        config,
        guest_plugins: plugin_names,
        guest_profile: req.guest_profile,
        guest_binaries,
        guest_assets,
    };

    let run = state
        .machine_pool
        .run_provision_step(id, &step, req.revert_to.as_deref())
        .await
        .map_err(|e| resource_error(&e))?;
    Ok(Json(run))
}

/// Recheck the installed tree before starting a run: it may have changed
/// since installation. Keep the recursive filesystem walk off the executor.
async fn provision_assets(name: &str, dir: PathBuf) -> Result<PathBuf> {
    tokio::task::spawn_blocking(move || {
        malbox_plugin_registry::source::validate_assets(&dir)?;
        Ok::<_, malbox_plugin_registry::RegistryError>(dir)
    })
    .await
    .map_err(|e| Error::Internal(format!("Failed to check plugin assets: {e}")))?
    .map_err(|e| {
        let reason = match e {
            malbox_plugin_registry::RegistryError::InvalidPlugin { reason, .. } => reason,
            other => other.to_string(),
        };
        Error::BadRequest(format!(
            "Guest plugin '{name}' has invalid [build] assets: {reason}; reinstall the plugin with its assets before provisioning"
        ))
    })
}

/// List provisioning runs
///
/// Returns the provisioning runs of machine `id`, newest first, with their
/// status, configuration and the snapshot each successful run created. An
/// unknown machine ID returns an empty list.
#[utoipa::path(
    get,
    path = "/v1/machines/{id}/provisions",
    tag = "machines",
    operation_id = "list_machine_provisions",
    params(("id" = i32, Path, description = "Machine ID.")),
    responses(
        (status = 200, description = "The machine's provisioning runs.", body = Vec<ProvisionRun>),
        (status = 400, description = "`id` is not an integer.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn list_provisions(
    State(state): State<AppState>,
    Path(id): Path<i32>,
) -> Result<impl IntoResponse> {
    let runs = malbox_database::repositories::provision_runs::fetch_provision_runs_for_machine(
        &state.pool,
        id,
    )
    .await
    .map_err(|e| Error::Internal(format!("Failed to fetch provision runs: {e}")))?;
    Ok(Json(runs))
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct SnapshotQuery {
    /// Machine platform: `windows` or `linux` (lowercase). Other values
    /// match nothing.
    platform: String,
}

/// List snapshots by platform
///
/// Returns the snapshots of every machine on `platform`, newest first, with
/// the name of their machine and the guest plugins installed in them. Use it
/// to pick a snapshot for a detonation.
#[utoipa::path(
    get,
    path = "/v1/snapshots",
    tag = "snapshots",
    operation_id = "list_snapshots",
    params(SnapshotQuery),
    responses(
        (status = 200, description = "Snapshots on the platform.", body = Vec<SnapshotWithMachine>),
        (status = 400, description = "`platform` is missing.", body = crate::http::openapi::ErrorBody),
    )
)]
async fn list_all_snapshots(
    State(state): State<AppState>,
    Query(query): Query<SnapshotQuery>,
) -> Result<impl IntoResponse> {
    let snaps = snapshots::fetch_snapshots_by_platform(&state.pool, &query.platform)
        .await
        .map_err(|e| Error::Internal(format!("Failed to fetch snapshots: {e}")))?;
    Ok(Json(snaps))
}

/// Convert a `serde_json::Value` to a `toml::Value`.
fn json_to_toml(val: serde_json::Value) -> toml::Value {
    match val {
        serde_json::Value::Null => toml::Value::String(String::new()),
        serde_json::Value::Bool(b) => toml::Value::Boolean(b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                toml::Value::Integer(i)
            } else if let Some(f) = n.as_f64() {
                toml::Value::Float(f)
            } else {
                toml::Value::String(n.to_string())
            }
        }
        serde_json::Value::String(s) => toml::Value::String(s),
        serde_json::Value::Array(arr) => {
            toml::Value::Array(arr.into_iter().map(json_to_toml).collect())
        }
        serde_json::Value::Object(obj) => {
            let mut map = toml::map::Map::new();
            for (k, v) in obj {
                map.insert(k, json_to_toml(v));
            }
            toml::Value::Table(map)
        }
    }
}

/// Classify a machine pool failure: a missing machine or snapshot is `404`,
/// a machine in the wrong state or a taken snapshot name `409`, and anything
/// else an internal error whose details are logged, not returned.
fn resource_error(err: &ResourceError) -> Error {
    match err {
        ResourceError::MachineNotFound { .. } | ResourceError::SnapshotNotFound { .. } => {
            Error::ResourceNotFound(err.to_string())
        }
        ResourceError::MachineAssigned { .. }
        | ResourceError::InvalidMachineState { .. }
        | ResourceError::MachineNotReady { .. }
        | ResourceError::SnapshotExists { .. } => Error::Conflict(err.to_string()),
        _ => Error::Internal(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(err: &ResourceError) -> StatusCode {
        resource_error(err).into_response().status()
    }

    #[tokio::test]
    async fn provisioning_rejects_missing_or_unsafe_assets() {
        let plugin = tempfile::tempdir().unwrap();
        let assets = plugin.path().join("tools");
        let err = provision_assets("agent", assets.clone()).await.unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("agent") && message.contains("reinstall"),
            "{message}"
        );
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);

        std::fs::create_dir_all(assets.join("dist")).unwrap();
        std::os::unix::fs::symlink(plugin.path(), assets.join("dist/link")).unwrap();
        let err = provision_assets("agent", assets).await.unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn unknown_machine_is_not_found() {
        let err = ResourceError::MachineNotFound { id: "7".to_owned() };
        assert_eq!(status(&err), StatusCode::NOT_FOUND);
    }

    #[test]
    fn taken_snapshot_name_is_a_conflict() {
        let err = ResourceError::SnapshotExists {
            machine_id: 7,
            name: "ready".to_owned(),
        };
        let error = resource_error(&err);
        let message = error.to_string();
        assert!(message.contains("'ready'"), "{message}");
        assert_eq!(error.into_response().status(), StatusCode::CONFLICT);
    }

    #[test]
    fn machine_in_wrong_state_is_a_conflict() {
        let err = ResourceError::InvalidMachineState {
            id: 7,
            status: "provisioning".to_owned(),
            expected: "ready".to_owned(),
        };
        assert_eq!(status(&err), StatusCode::CONFLICT);
    }

    #[test]
    fn provider_failures_are_internal() {
        let err = ResourceError::Provider("libvirt unreachable".to_owned());
        assert_eq!(status(&err), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
