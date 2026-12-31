//! Machine revert logic — restore to clean state after task completion.

use crate::error::{ResourceError, Result};
use malbox_database::repositories::images;
use malbox_database::repositories::machinery::{self, MachineStatusDb};
use malbox_database::repositories::snapshots::{self, MachineSnapshot};
use malbox_machinery::ProviderHandle;
use malbox_machinery::provider::capabilities::snapshot::SnapshotId;
use tracing::{info, warn};

use super::MachinePool;

/// The snapshot that gives a machine a clean disk: its active one, else its
/// newest. `snaps` is ordered oldest first.
fn clean_snapshot(snaps: &[MachineSnapshot]) -> Option<&MachineSnapshot> {
    snaps.iter().find(|s| s.is_active).or_else(|| snaps.last())
}

impl MachinePool {
    /// Bring a machine back to a clean disk by restoring its active snapshot,
    /// or its newest when none is active, and mark it ready.
    ///
    /// Its snapshots hold provisioned state that recreating the machine would
    /// lose, so `false`, meaning it must be recreated, is only returned when
    /// there is none left to lose: it has no snapshot, or its VM is gone.
    pub(super) async fn restore_clean(
        &self,
        machine_id: i32,
        provider_id: Option<&str>,
    ) -> Result<bool> {
        let Some(provider_id) = provider_id else {
            return Ok(false);
        };
        let snaps = snapshots::fetch_snapshots_for_machine(&self.db, machine_id)
            .await
            .map_err(ResourceError::Database)?;
        let Some(snap) = clean_snapshot(&snaps) else {
            return Ok(false);
        };
        if self.provider.snapshot().is_none() {
            return Err(ResourceError::SnapshotRestoreFailed {
                id: machine_id,
                reason: "the provider cannot restore snapshots".into(),
            });
        }
        if !self
            .restore_provider_snapshot(machine_id, provider_id, &snap.provider_snapshot_id)
            .await?
        {
            return Ok(false);
        }
        machinery::update_machine_status(&self.db, machine_id, MachineStatusDb::Ready, None)
            .await
            .map_err(ResourceError::Database)?;
        self.machine_available.notify_waiters();
        if snap.is_active {
            info!(machine_id, snapshot = %snap.name, "Machine restored from its snapshot");
        } else {
            warn!(
                machine_id,
                snapshot = %snap.name,
                "Machine has no active snapshot, restored its newest; tasks must name a snapshot to run on it"
            );
        }
        Ok(true)
    }

    /// Revert a machine to a clean state after task completion.
    ///
    /// Restores a snapshot ([`Self::restore_clean`]); without one, or when
    /// the VM is gone, sets the machine up from its image again.
    pub(crate) async fn revert_machine(&self, machine_id: i32) -> Result<()> {
        let db_machine = machinery::fetch_machine(&self.db, machine_id)
            .await
            .map_err(ResourceError::Database)?
            .ok_or(ResourceError::MachineNotFound {
                id: machine_id.to_string(),
            })?;

        if self
            .restore_clean(machine_id, db_machine.provider_id.as_deref())
            .await?
        {
            return Ok(());
        }

        info!(
            machine_id,
            "No snapshot to restore, setting the machine up from its image"
        );

        if let Some(ref provider_id) = db_machine.provider_id {
            let _ = destroy_by_provider_id(&self.provider, provider_id).await;
        }

        // Clean up old snapshot records before re-provisioning
        let _ = snapshots::delete_snapshots_for_machine(&self.db, machine_id).await;

        let image_id = db_machine
            .image_id
            .ok_or_else(|| ResourceError::Internal("Machine has no image_id".to_string()))?;
        let image_path = images::fetch_image_by_id(&self.db, image_id)
            .await
            .map_err(ResourceError::Database)?
            .ok_or_else(|| ResourceError::Internal(format!("Image with id {image_id} not found")))?
            .path;

        machinery::update_machine_status(&self.db, machine_id, MachineStatusDb::Creating, None)
            .await
            .map_err(ResourceError::Database)?;

        self.setup_machine(machine_id, &image_path).await
    }

    /// Restore a provider-side snapshot onto the machine's VM.
    ///
    /// Returns `false` when the provider has no snapshot capability or the VM
    /// is not known to the provider; nothing is restored in that case.
    pub(crate) async fn restore_provider_snapshot(
        &self,
        machine_id: i32,
        provider_id: &str,
        provider_snapshot_id: &str,
    ) -> Result<bool> {
        let Some(snapshot_cap) = self.provider.snapshot() else {
            return Ok(false);
        };
        let provider_vms = self
            .provider
            .allocate()
            .list()
            .await
            .map_err(|e| ResourceError::Provider(e.to_string()))?;
        let Some(runtime_vm) = provider_vms.iter().find(|vm| vm.id.0 == provider_id) else {
            return Ok(false);
        };
        snapshot_cap
            .restore_snapshot(runtime_vm, &SnapshotId(provider_snapshot_id.to_string()))
            .await
            .map_err(|e| ResourceError::SnapshotRestoreFailed {
                id: machine_id,
                reason: e.to_string(),
            })?;
        Ok(true)
    }
}

/// Destroy a VM by its provider-side ID.
pub(crate) async fn destroy_by_provider_id(
    provider: &ProviderHandle,
    provider_id: &str,
) -> Result<()> {
    let allocate = provider.allocate();
    let provider_vms = allocate
        .list()
        .await
        .map_err(|e| ResourceError::Provider(e.to_string()))?;

    if let Some(vm) = provider_vms.iter().find(|vm| vm.id.0 == provider_id) {
        allocate
            .destroy(vm)
            .await
            .map_err(|e| ResourceError::DeallocationFailed(e.to_string()))?;
    }

    Ok(())
}
