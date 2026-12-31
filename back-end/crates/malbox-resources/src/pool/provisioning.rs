//! Provisioning: allocate VM, wait for endpoint, run provisioning steps, snapshot, mark ready.

use crate::error::{ResourceError, Result};
use malbox_config::MachineConfig;
use malbox_database::repositories::machinery::{self, MachinePlatform, MachineStatusDb};
use malbox_database::repositories::provision_runs::{self, ProvisionRun};
use malbox_database::repositories::snapshots;
use malbox_guest::profile::{GuestPlatform, ProfileInstance};
use malbox_machinery::Machine;
use malbox_machinery::machine::{CreateMachineParams, ManagementAccess};
use malbox_machinery::provider::capabilities::{Allocate, StopMode};
use malbox_machinery::provisioner::{
    DeployedGuestPlugin, ProvisionContext, ProvisionStatus, create_provisioner,
};

use super::guest_embed;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use tokio::time::Instant;
use tracing::{info, instrument, warn};

/// Compute a deterministic hash of a `provider_config` value.
pub(crate) fn hash_provider_config(config: Option<&toml::Value>) -> String {
    match config {
        Some(val) => {
            let json = serde_json::to_string(val).unwrap_or_default();
            let hash = Sha256::digest(json.as_bytes());
            hex::encode(hash)
        }
        None => "none".to_string(),
    }
}

use super::MachinePool;

/// Name of the base snapshot created during initial machine provisioning.
/// This snapshot represents the clean OS state and is always preserved.
pub(crate) const BASE_SNAPSHOT_NAME: &str = "base";

/// Build provider creation parameters from a config-declared machine definition.
fn build_create_params(config: &MachineConfig, image_path: &str) -> CreateMachineParams {
    let platform = match config.platform {
        malbox_config::types::Platform::Windows => malbox_machinery::Platform::Windows,
        malbox_config::types::Platform::Linux => malbox_machinery::Platform::Linux,
    };

    let arch = match config.arch {
        malbox_config::Arch::X64 => malbox_machinery::Arch::X64,
        malbox_config::Arch::X86 => malbox_machinery::Arch::X86,
    };

    CreateMachineParams {
        name: config.name.clone(),
        platform,
        arch,
        cpus: config.cpus,
        memory_mb: config.memory,
        disk_size_mb: config.disk_size,
        base_image: if image_path.is_empty() {
            None
        } else {
            Some(image_path.to_string())
        },
        provider_config: config.provider_config.clone(),
    }
}

/// Build provider creation parameters from DB record (for revert path).
fn build_create_params_from_db(
    db_machine: &machinery::Machine,
    image_path: &str,
    provider_config: Option<toml::Value>,
) -> CreateMachineParams {
    let platform = match db_machine.platform {
        MachinePlatform::Windows => malbox_machinery::Platform::Windows,
        MachinePlatform::Linux => malbox_machinery::Platform::Linux,
    };
    let arch = match db_machine.arch {
        machinery::MachineArch::X64 => malbox_machinery::Arch::X64,
        machinery::MachineArch::X86 => malbox_machinery::Arch::X86,
    };

    CreateMachineParams {
        name: db_machine.name.clone(),
        platform,
        arch,
        cpus: db_machine
            .cpus
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(2),
        memory_mb: db_machine
            .memory_mb
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(2048),
        disk_size_mb: db_machine
            .disk_size_mb
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(65536),
        base_image: if image_path.is_empty() {
            None
        } else {
            Some(image_path.to_string())
        },
        provider_config,
    }
}

impl MachinePool {
    /// Create a machine from an image and take a base snapshot.
    #[instrument(skip_all, fields(machine_id), err)]
    pub(crate) async fn setup_machine(&self, machine_id: i32, image_path: &str) -> Result<()> {
        let allocate = self.provider.allocate();

        let db_machine = machinery::fetch_machine(&self.db, machine_id)
            .await
            .map_err(ResourceError::Database)?
            .ok_or(ResourceError::MachineNotFound {
                id: machine_id.to_string(),
            })?;

        machinery::update_machine_status(&self.db, machine_id, MachineStatusDb::Creating, None)
            .await
            .map_err(ResourceError::Database)?;

        let provider_config = self
            .provider_configs
            .read()
            .expect("provider config lock poisoned")
            .get(&db_machine.name)
            .cloned();
        let params = build_create_params_from_db(&db_machine, image_path, provider_config);
        let mut machine = allocate
            .create(&params)
            .await
            .map_err(|e| ResourceError::AllocationFailed(e.to_string()))?;

        // Start temporarily to get an IP via DHCP
        allocate
            .start(&machine)
            .await
            .map_err(|e| ResourceError::AllocationFailed(e.to_string()))?;

        wait_for_endpoint(
            allocate.as_ref(),
            &mut machine,
            std::time::Duration::from_mins(2),
        )
        .await?;

        let ip_str = machine
            .endpoint()
            .map_or_default(|ep| ep.address.to_string());

        machinery::set_machine_provider_info(
            &self.db,
            machine_id,
            self.provider.name(),
            &machine.id.0,
            &ip_str,
        )
        .await
        .map_err(ResourceError::Database)?;

        // Stop before snapshotting — produces an internal disk-only snapshot
        allocate
            .stop(&machine, StopMode::Force)
            .await
            .map_err(|e| ResourceError::Provider(format!("Failed to stop VM: {e}")))?;

        // Create the "base" snapshot
        if let Some(snapshot_cap) = self.provider.snapshot() {
            let snap_id = snapshot_cap
                .create_snapshot(&machine, BASE_SNAPSHOT_NAME)
                .await
                .map_err(|e| ResourceError::Provider(e.to_string()))?;

            snapshots::insert_snapshot(
                &self.db,
                machine_id,
                BASE_SNAPSHOT_NAME,
                &snap_id.0,
                Some("Clean OS disk state"),
                None,
                None,
                None,
                snapshots::SnapshotActivation::Activate,
            )
            .await
            .map_err(ResourceError::Database)?;

            info!(
                machine_id,
                provider_id = %snap_id,
                "Base snapshot created (disk-only)"
            );
        }

        machinery::update_machine_status(&self.db, machine_id, MachineStatusDb::Ready, None)
            .await
            .map_err(ResourceError::Database)?;

        self.machine_available.notify_waiters();
        info!(machine_id, "Machine is ready");

        Ok(())
    }

    /// Create a machine from a config definition: allocate, wait for endpoint, base snapshot.
    /// Does NOT mark the machine Ready — the caller is responsible for that.
    #[instrument(skip_all, fields(machine_id), err)]
    pub(crate) async fn setup_machine_from_config(
        &self,
        machine_id: i32,
        image_path: &str,
        config: &MachineConfig,
    ) -> Result<()> {
        let allocate = self.provider.allocate();

        machinery::update_machine_status(&self.db, machine_id, MachineStatusDb::Creating, None)
            .await
            .map_err(ResourceError::Database)?;

        let params = build_create_params(config, image_path);
        let mut machine = allocate
            .create(&params)
            .await
            .map_err(|e| ResourceError::AllocationFailed(e.to_string()))?;

        allocate
            .start(&machine)
            .await
            .map_err(|e| ResourceError::AllocationFailed(e.to_string()))?;

        wait_for_endpoint(
            allocate.as_ref(),
            &mut machine,
            std::time::Duration::from_mins(2),
        )
        .await?;

        let ip_str = machine
            .endpoint()
            .map_or_default(|ep| ep.address.to_string());

        machinery::set_machine_provider_info(
            &self.db,
            machine_id,
            self.provider.name(),
            &machine.id.0,
            &ip_str,
        )
        .await
        .map_err(ResourceError::Database)?;

        allocate
            .stop(&machine, StopMode::Force)
            .await
            .map_err(|e| ResourceError::Provider(format!("Failed to stop VM: {e}")))?;

        if let Some(snapshot_cap) = self.provider.snapshot() {
            let snap_id = snapshot_cap
                .create_snapshot(&machine, BASE_SNAPSHOT_NAME)
                .await
                .map_err(|e| ResourceError::Provider(e.to_string()))?;

            snapshots::insert_snapshot(
                &self.db,
                machine_id,
                BASE_SNAPSHOT_NAME,
                &snap_id.0,
                Some("Clean OS disk state"),
                None,
                None,
                None,
                snapshots::SnapshotActivation::Activate,
            )
            .await
            .map_err(ResourceError::Database)?;

            info!(
                machine_id,
                provider_id = %snap_id,
                "Base snapshot created (disk-only)"
            );
        }

        Ok(())
    }

    /// Run a provisioning step against a ready machine.
    ///
    /// Returns the completed `ProvisionRun` record.
    ///
    /// # Errors
    ///
    /// Fails if the machine is not ready, lacks a provider ID or valid IP,
    /// the requested snapshot name is taken, or a database update fails.
    /// Provisioner failures are recorded in the returned run, not returned.
    #[instrument(skip_all, fields(machine_id, step = %step.provisioner_type), err)]
    pub async fn run_provision_step(
        &self,
        machine_id: i32,
        step: &malbox_config::provisioning::ProvisionStep,
        revert_to: Option<&str>,
    ) -> Result<ProvisionRun> {
        // Atomic Ready → Provisioning transition (prevents concurrent provisioning)
        let Some(db_machine) = machinery::transition_to_provisioning(&self.db, machine_id)
            .await
            .map_err(ResourceError::Database)?
        else {
            return Err(self.not_provisionable(machine_id).await);
        };

        // If the step creates a snapshot, check the name isn't already taken in the DB.
        if let Some(snap_name) = &step.snapshot {
            let existing = match snapshots::fetch_snapshots_for_machine(&self.db, machine_id).await
            {
                Ok(existing) => existing,
                Err(e) => {
                    self.restore_ready(machine_id).await;
                    return Err(ResourceError::Database(e));
                }
            };

            if existing.iter().any(|s| s.name == *snap_name) {
                self.restore_ready(machine_id).await;
                return Err(ResourceError::SnapshotExists {
                    machine_id,
                    name: snap_name.clone(),
                });
            }
        }

        // Validate preconditions before creating the provision run
        let target = match provision_target(&db_machine) {
            Ok(target) => target,
            Err(e) => {
                self.restore_ready(machine_id).await;
                return Err(e);
            }
        };

        // Convert step config to JSON for storage
        let config_json = serde_json::to_value(&step.config).ok();

        // Insert provision run record (after validation passes)
        let run = provision_runs::insert_provision_run(
            &self.db,
            machine_id,
            &step.provisioner_type,
            config_json.as_ref(),
        )
        .await
        .map_err(ResourceError::Database)?;

        // Run the provisioner
        let result = self
            .do_provision_step(machine_id, &target, step, revert_to)
            .await;

        let failed = result.is_err();
        let recorded = self
            .record_provision_result(machine_id, run.id, step, result)
            .await;
        if failed {
            self.clean_up_failed_step(machine_id, &target).await;
        } else {
            self.restore_ready(machine_id).await;
        }
        let completed_run = recorded?;

        info!(machine_id, run_id = %completed_run.id, status = ?completed_run.status, "Provisioning step complete");
        Ok(completed_run)
    }

    /// Why machine `machine_id` could not enter `Provisioning`: it does not
    /// exist, or it is not `Ready`.
    async fn not_provisionable(&self, machine_id: i32) -> ResourceError {
        match machinery::fetch_machine(&self.db, machine_id).await {
            Ok(Some(machine)) => ResourceError::InvalidMachineState {
                id: machine_id,
                status: format!("{:?}", machine.status).to_lowercase(),
                expected: "ready".to_string(),
            },
            Ok(None) => ResourceError::MachineNotFound {
                id: machine_id.to_string(),
            },
            Err(e) => ResourceError::Database(e),
        }
    }

    /// Put a machine back in service after a failed step, which can leave the
    /// VM running on a half-provisioned disk: restore a snapshot, or take the
    /// machine out of service when that fails.
    async fn clean_up_failed_step(&self, machine_id: i32, target: &ProvisionTarget) {
        match self
            .restore_clean(machine_id, Some(&target.provider_id))
            .await
        {
            Ok(true) => {}
            // Without a snapshot no detonation can use the machine anyway.
            Ok(false) => self.restore_ready(machine_id).await,
            Err(e) => {
                warn!(machine_id, error = %e, "Cannot restore the machine after a failed provisioning step");
                let _ = machinery::update_machine_status(
                    &self.db,
                    machine_id,
                    MachineStatusDb::Failed,
                    Some(&e.to_string()),
                )
                .await;
            }
        }
    }

    /// Best-effort reset of a machine back to `Ready` after a provisioning attempt.
    async fn restore_ready(&self, machine_id: i32) {
        let _ =
            machinery::update_machine_status(&self.db, machine_id, MachineStatusDb::Ready, None)
                .await;
    }

    /// Mark the provision run as succeeded or failed according to `result`.
    async fn record_provision_result(
        &self,
        machine_id: i32,
        run_id: uuid::Uuid,
        step: &malbox_config::provisioning::ProvisionStep,
        result: Result<()>,
    ) -> Result<ProvisionRun> {
        match result {
            Ok(()) => {
                // Look up the snapshot by name (if one was requested)
                let snapshot_id = if let Some(snap_name) = &step.snapshot {
                    snapshots::fetch_snapshots_for_machine(&self.db, machine_id)
                        .await
                        .ok()
                        .and_then(|snaps| snaps.iter().find(|s| s.name == *snap_name).map(|s| s.id))
                } else {
                    None
                };

                provision_runs::update_provision_run_success(&self.db, run_id, None, snapshot_id)
                    .await
                    .map_err(ResourceError::Database)
            }
            Err(e) => {
                let output_json = serde_json::to_value(e.to_string()).ok();
                provision_runs::update_provision_run_failed(
                    &self.db,
                    run_id,
                    &e.to_string(),
                    output_json.as_ref(),
                )
                .await
                .map_err(ResourceError::Database)
            }
        }
    }

    /// Inner provisioning logic.
    ///
    /// Reverts to the specified snapshot (or "base" by default), starts the VM,
    /// waits for the management service, runs the provisioner, and snapshots.
    async fn do_provision_step(
        &self,
        machine_id: i32,
        target: &ProvisionTarget,
        step: &malbox_config::provisioning::ProvisionStep,
        revert_to: Option<&str>,
    ) -> Result<()> {
        let ProvisionTarget {
            provider_id,
            platform,
            ..
        } = target;
        let platform = *platform;
        let allocate = self.provider.allocate();
        let provider_vms = allocate
            .list()
            .await
            .map_err(|e| ResourceError::Provider(e.to_string()))?;

        let runtime_vm = provider_vms
            .iter()
            .find(|vm| vm.id.0 == *provider_id)
            .ok_or_else(|| ResourceError::MachineNotFound {
                id: provider_id.clone(),
            })?;

        // Validate provisioner config early — before starting the VM.
        // This catches errors like missing playbook paths without the cost
        // of booting the VM and waiting for connectivity.
        let provisioner = create_provisioner(&step.provisioner_type, &step.config)
            .map_err(|e| ResourceError::Provisioner(e.to_string()))?;

        // Revert to a snapshot so we provision from a clean state
        let base = self
            .revert_before_provisioning(
                machine_id,
                runtime_vm,
                revert_to.unwrap_or(BASE_SNAPSHOT_NAME),
            )
            .await?;
        let profile = self.profile_for_step(target, base.as_ref(), step)?;

        self.delete_stale_step_snapshot(machine_id, runtime_vm, step)
            .await?;

        // Start the VM (snapshot revert may leave it running or stopped)
        allocate
            .start(runtime_vm)
            .await
            .map_err(|e| ResourceError::Provider(format!("Failed to start VM: {e}")))?;

        let access = allocate.management_access(runtime_vm, platform);
        let ip = self
            .management_ip(machine_id, runtime_vm, target, &access)
            .await?;

        // Configured binaries live here until the provisioner has copied them.
        let embed_dir = tempfile::Builder::new()
            .prefix("malbox-guest-")
            .tempdir()
            .map_err(|e| ResourceError::Internal(format!("cannot create embed dir: {e}")))?;
        let guest_plugins = self
            .embed_guest_plugins(target, ip, step, &profile, embed_dir.path())
            .await?;

        let context = ProvisionContext {
            endpoint: malbox_machinery::machine::MachineEndpoint {
                address: ip,
                id: provider_id.clone(),
                platform,
            },
            config: step.config.clone(),
            access,
            guest_profile: Some(profile.playbook_vars()),
            guest_plugins,
            network_ca_pem: self.guest.network_ca_pem.clone(),
        };

        info!(
            machine_id,
            provisioner = provisioner.name(),
            snapshot = ?step.snapshot,
            "Running provisioning step"
        );

        let result = provisioner
            .provision(&context)
            .await
            .map_err(|e| ResourceError::Provisioner(e.to_string()))?;

        if result.status == ProvisionStatus::Failed {
            return Err(ResourceError::Provisioner(format!(
                "Step '{}' failed: {}",
                provisioner.name(),
                result.output.as_deref().unwrap_or("no output"),
            )));
        }

        // Stop the VM before snapshotting — produces an internal disk-only
        // snapshot. Reverts restore the disk cleanly and the VM boots fresh.
        allocate
            .stop(runtime_vm, StopMode::Graceful)
            .await
            .map_err(|e| ResourceError::Provider(format!("Failed to stop VM: {e}")))?;

        self.snapshot_after_provisioning(machine_id, runtime_vm, step, &profile)
            .await
    }

    /// The address of the booted `runtime_vm`, once its management service
    /// answers there, recorded when the boot changed it.
    ///
    /// Machines managed through the container engine are not waited for.
    async fn management_ip(
        &self,
        machine_id: i32,
        runtime_vm: &Machine,
        target: &ProvisionTarget,
        access: &ManagementAccess,
    ) -> Result<IpAddr> {
        let allocate = self.provider.allocate();
        let ip = if let ManagementAccess::Network { port } = *access {
            info!(
                machine_id,
                recorded = %target.ip, port,
                "Waiting for management service"
            );
            super::wait_for_port(
                allocate.as_ref(),
                runtime_vm,
                Some(target.ip),
                port,
                std::time::Duration::from_mins(3),
                "Management service",
            )
            .await?
        } else {
            info!(
                machine_id,
                "Management via container engine, skipping TCP wait"
            );
            allocate
                .resolve_endpoint(runtime_vm)
                .await
                .map_err(|e| ResourceError::Provider(e.to_string()))?
                .map_or(target.ip, |endpoint| endpoint.address)
        };
        if ip != target.ip {
            info!(machine_id, old = %target.ip, new = %ip, "Machine address changed");
            machinery::set_machine_ip(&self.db, machine_id, &ip.to_string())
                .await
                .map_err(ResourceError::Database)?;
        }
        Ok(ip)
    }

    /// Restore the DB-tracked snapshot `revert_name` so provisioning starts
    /// clean, returning its row.
    ///
    /// `None` when the provider has no snapshot capability.
    async fn revert_before_provisioning(
        &self,
        machine_id: i32,
        runtime_vm: &Machine,
        revert_name: &str,
    ) -> Result<Option<snapshots::MachineSnapshot>> {
        let Some(snapshot_cap) = self.provider.snapshot() else {
            return Ok(None);
        };
        let snap = snapshots::fetch_snapshots_for_machine(&self.db, machine_id)
            .await
            .map_err(ResourceError::Database)?
            .into_iter()
            .find(|s| s.name == revert_name)
            .ok_or_else(|| {
                ResourceError::Internal(format!(
                    "Snapshot '{revert_name}' not found on machine {machine_id}"
                ))
            })?;

        info!(
            machine_id,
            snapshot = revert_name,
            "Reverting to snapshot before provisioning"
        );
        snapshot_cap
            .restore_snapshot(
                runtime_vm,
                &malbox_machinery::SnapshotId(snap.provider_snapshot_id.clone()),
            )
            .await
            .map_err(|e| ResourceError::Provider(format!("Snapshot revert failed: {e}")))?;
        Ok(Some(snap))
    }

    /// Delete a provider snapshot named like the step's target that the DB
    /// does not track (e.g. left over from a DB-only delete).
    ///
    /// Runs after the revert so the machine no longer uses the stale
    /// snapshot (container engines refuse to remove an image in use).
    async fn delete_stale_step_snapshot(
        &self,
        machine_id: i32,
        runtime_vm: &Machine,
        step: &malbox_config::provisioning::ProvisionStep,
    ) -> Result<()> {
        let Some(snap_name) = &step.snapshot else {
            return Ok(());
        };
        let Some(snapshot_cap) = self.provider.snapshot() else {
            return Ok(());
        };
        let Ok(provider_snaps) = snapshot_cap.list_snapshots(runtime_vm).await else {
            return Ok(());
        };
        let db_snaps = snapshots::fetch_snapshots_for_machine(&self.db, machine_id)
            .await
            .map_err(ResourceError::Database)?;

        if let Some(stale) = provider_snaps.iter().find(|ps| {
            ps.name == *snap_name && !db_snaps.iter().any(|ds| ds.provider_snapshot_id == ps.id.0)
        }) {
            warn!(
                machine_id,
                snapshot = snap_name,
                "Stale provider snapshot found (not in DB), deleting before provisioning"
            );
            snapshot_cap.delete_snapshot(&stale.id).await.map_err(|e| {
                ResourceError::Provider(format!(
                    "Failed to delete stale provider snapshot '{snap_name}': {e}"
                ))
            })?;
        }
        Ok(())
    }

    /// Take and record the step's requested snapshot, if any, with the
    /// guest profile instance it was provisioned with.
    async fn snapshot_after_provisioning(
        &self,
        machine_id: i32,
        runtime_vm: &Machine,
        step: &malbox_config::provisioning::ProvisionStep,
        profile: &ProfileInstance,
    ) -> Result<()> {
        let Some(snap_name) = &step.snapshot else {
            return Ok(());
        };
        let Some(snapshot_cap) = self.provider.snapshot() else {
            warn!(
                machine_id,
                snapshot = snap_name,
                "Step requests snapshot but provider does not support snapshots"
            );
            return Ok(());
        };
        let snap_id = snapshot_cap
            .create_snapshot(runtime_vm, snap_name)
            .await
            .map_err(|e| ResourceError::Provider(e.to_string()))?;

        let guest_plugins_json = if step.guest_plugins.is_empty() {
            None
        } else {
            Some(serde_json::json!(step.guest_plugins))
        };
        let profile_json = serde_json::to_value(profile)
            .map_err(|e| ResourceError::Internal(format!("cannot encode guest profile: {e}")))?;

        snapshots::insert_snapshot(
            &self.db,
            machine_id,
            snap_name,
            &snap_id.0,
            None,
            None,
            guest_plugins_json.as_ref(),
            Some(&profile_json),
            snapshots::SnapshotActivation::Activate,
        )
        .await
        .map_err(ResourceError::Database)?;

        info!(
            machine_id,
            snapshot = snap_name,
            guest_profile = profile.template.as_str(),
            provider_id = %snap_id,
            "Snapshot created (disk-only)"
        );
        Ok(())
    }

    /// The guest profile instance a step provisions under: the base
    /// snapshot's when it has one (and the step names no other template),
    /// else a fresh instance of the step's template or
    /// `[guest] default_profile`.
    fn profile_for_step(
        &self,
        target: &ProvisionTarget,
        base: Option<&snapshots::MachineSnapshot>,
        step: &malbox_config::provisioning::ProvisionStep,
    ) -> Result<ProfileInstance> {
        let invalid =
            |e: malbox_guest::profile::ProfileError| ResourceError::GuestProfile(e.to_string());
        let inherited = base
            .and_then(|snap| snap.guest_profile.clone().map(|p| (snap.name.clone(), p)))
            .map(|(snap, value)| {
                serde_json::from_value::<ProfileInstance>(value)
                    .map(|profile| (snap.clone(), profile))
                    .map_err(|e| {
                        ResourceError::GuestProfile(format!(
                            "snapshot '{snap}' has an unreadable guest profile: {e}"
                        ))
                    })
            })
            .transpose()?;
        let mut profile = match inherited {
            Some((_, profile))
                if step
                    .guest_profile
                    .as_ref()
                    .is_none_or(|name| *name == profile.template) =>
            {
                profile
            }
            Some((snap, profile)) => {
                return Err(ResourceError::GuestProfile(format!(
                    "snapshot '{snap}' already uses guest profile '{}'; provision from a snapshot without a guest profile to use '{}'",
                    profile.template,
                    step.guest_profile.as_deref().unwrap_or_default()
                )));
            }
            None => {
                let template = step
                    .guest_profile
                    .as_ref()
                    .unwrap_or(&self.guest.default_profile);
                let platform = match target.platform {
                    malbox_machinery::Platform::Windows => GuestPlatform::Windows,
                    malbox_machinery::Platform::Linux => GuestPlatform::Linux,
                };
                let seed = u64::from_le_bytes(guest_embed::random_bytes()?);
                self.guest
                    .profiles
                    .load(template)
                    .and_then(|t| {
                        t.instantiate(platform, &malbox_guest::pki::dns_label(&target.name), seed)
                    })
                    .map_err(invalid)?
            }
        };
        profile.add_plugins(&step.guest_plugins).map_err(invalid)?;
        Ok(profile)
    }

    /// Post-configure hooks of the guest profile's build preset, with the
    /// guest profile file they get as `{profile}` (written to `out_dir`);
    /// `None` without a build preset.
    async fn post_configure_hooks(
        &self,
        profile: &ProfileInstance,
        out_dir: &std::path::Path,
    ) -> Result<Option<(malbox_guest::build::Preset, std::path::PathBuf)>> {
        let Some(name) = &profile.build_preset else {
            return Ok(None);
        };
        let preset = self
            .guest
            .build_presets
            .load(name)
            .map_err(|e| ResourceError::GuestProfile(e.to_string()))?;
        let json = out_dir.join("profile.json");
        let bytes = serde_json::to_vec(profile)
            .map_err(|e| ResourceError::Internal(format!("cannot encode guest profile: {e}")))?;
        tokio::fs::write(&json, bytes).await.map_err(|e| {
            ResourceError::Internal(format!("cannot write {}: {e}", json.display()))
        })?;
        Ok(Some((preset, json)))
    }

    /// Embed `profile` into every guest plugin `step` deploys, in `out_dir`.
    async fn embed_guest_plugins(
        &self,
        target: &ProvisionTarget,
        machine_ip: IpAddr,
        step: &malbox_config::provisioning::ProvisionStep,
        profile: &ProfileInstance,
        out_dir: &std::path::Path,
    ) -> Result<Vec<DeployedGuestPlugin>> {
        if step.guest_plugins.is_empty() {
            return Ok(Vec::new());
        }
        let cert = self
            .guest_pki
            .issue_guest_server(&profile.server_name)
            .map_err(|e| {
                ResourceError::Internal(format!(
                    "failed to issue guest TLS certificate for '{}': {e}",
                    profile.server_name
                ))
            })?;
        info!(
            machine = target.name.as_str(),
            server_name = profile.server_name.as_str(),
            "Issued guest plugin TLS certificate"
        );
        let tls = guest_embed::GuestTls {
            ca: self.guest_pki.ca_pem(),
            cert: &cert.cert_pem,
            key: &cert.key_pem,
        };
        let hooks = self.post_configure_hooks(profile, out_dir).await?;
        let mut slots = Vec::with_capacity(step.guest_plugins.len());
        let mut wanted: Vec<(String, std::path::PathBuf)> =
            Vec::with_capacity(step.guest_plugins.len());
        for name in &step.guest_plugins {
            slots.push(profile.plugin(name).ok_or_else(|| {
                ResourceError::Internal(format!(
                    "guest profile has no slots for guest plugin '{name}'"
                ))
            })?);
            let installed = step.guest_binaries.get(name).ok_or_else(|| {
                ResourceError::GuestProfile(format!(
                    "guest plugin '{name}' has no binary to deploy"
                ))
            })?;
            wanted.push((name.clone(), installed.clone()));
        }
        // Picking variants reads the variant store: off the async workers.
        let sources = {
            let variants = self.guest.variants.clone();
            let profile = profile.clone();
            tokio::task::spawn_blocking(move || {
                wanted
                    .iter()
                    .map(|(name, installed)| {
                        guest_embed::select_source(&variants, &profile, name, installed)
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .await
            .map_err(|e| ResourceError::Internal(format!("variant selection failed: {e}")))??
        };
        let mut deployed = Vec::with_capacity(sources.len());
        for ((name, slots), source) in step.guest_plugins.iter().zip(slots).zip(sources) {
            let mut plugin = guest_embed::embed_plugin(
                profile,
                slots,
                &source,
                machine_ip,
                &tls,
                out_dir,
                step.guest_assets.get(name).map(std::path::PathBuf::as_path),
            )
            .await?;
            if let Some((preset, json)) = &hooks {
                plugin = guest_embed::post_configure(
                    preset,
                    self.guest.build_presets.dir(),
                    profile,
                    json,
                    plugin,
                )
                .await?;
            }
            info!(
                machine = target.name.as_str(),
                plugin = name.as_str(),
                source = %source.path.display(),
                "Configured guest plugin"
            );
            deployed.push(plugin);
        }
        Ok(deployed)
    }
}

/// A machine about to be provisioned.
struct ProvisionTarget {
    /// Machine name; guest plugin certificates are issued for it.
    name: String,
    provider_id: String,
    /// Management IP recorded before the boot; the boot may change it.
    ip: IpAddr,
    platform: malbox_machinery::Platform,
}

/// Validate that a machine can be provisioned and collect what provisioning needs.
fn provision_target(db_machine: &machinery::Machine) -> Result<ProvisionTarget> {
    let provider_id = match db_machine.provider_id.as_deref() {
        Some(id) if !id.is_empty() => id.to_string(),
        _ => {
            return Err(ResourceError::MachineNotReady {
                reason: "Machine has no provider_id".to_string(),
            });
        }
    };
    let Some(ip_str) = db_machine.ip.as_deref() else {
        return Err(ResourceError::MachineNotReady {
            reason: "Machine has no IP address".to_string(),
        });
    };
    let ip = ip_str
        .parse()
        .map_err(|e| ResourceError::Internal(format!("Invalid IP in DB: {e}")))?;
    let platform = match db_machine.platform {
        MachinePlatform::Windows => malbox_machinery::Platform::Windows,
        MachinePlatform::Linux => malbox_machinery::Platform::Linux,
    };
    Ok(ProvisionTarget {
        name: db_machine.name.clone(),
        provider_id,
        ip,
        platform,
    })
}

/// Wait until a machine has an endpoint (IP address) available.
///
/// Polls the provider's `resolve_endpoint` method with exponential backoff.
async fn wait_for_endpoint(
    allocate: &dyn Allocate,
    machine: &mut Machine,
    timeout: std::time::Duration,
) -> Result<()> {
    if machine.endpoint().is_some() {
        return Ok(());
    }

    let start = Instant::now();
    let mut interval = std::time::Duration::from_millis(200);
    let max_interval = std::time::Duration::from_secs(10);

    info!(
        machine_id = %machine.id(),
        timeout_secs = timeout.as_secs(),
        "Waiting for machine endpoint"
    );

    loop {
        match allocate.resolve_endpoint(machine).await {
            Ok(Some(endpoint)) => {
                info!(
                    machine_id = %machine.id(),
                    address = %endpoint.address,
                    elapsed_secs = start.elapsed().as_secs(),
                    "Machine endpoint resolved"
                );
                machine.set_endpoint(Some(endpoint));
                return Ok(());
            }
            Ok(None) => {}
            Err(e) => {
                warn!(
                    machine_id = %machine.id(),
                    error = %e,
                    "Error resolving endpoint, will retry"
                );
            }
        }

        if start.elapsed() >= timeout {
            return Err(ResourceError::Timeout(format!(
                "Machine {} did not obtain an endpoint within {}s",
                machine.id(),
                timeout.as_secs(),
            )));
        }

        tokio::time::sleep(interval).await;
        interval = (interval * 2).min(max_interval);
    }
}
