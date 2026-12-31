//! Machine pool for managing persistent, user-created machines.

mod acquire;
mod guest_embed;
mod provisioning;
mod reconcile;
mod revert;

pub use acquire::{AcquireOutcome, MachineRequest};

use crate::error::{ResourceError, Result};
use malbox_database::PgPool;
use malbox_database::repositories::machinery::{self, MachinePlatform, MachineStatusDb};
use malbox_guest::build::{PresetStore, VariantStore};
use malbox_guest::pki::GuestPki;
use malbox_guest::profile::ProfileStore;
use malbox_machinery::ProviderHandle;
use malbox_machinery::machine::MachineEndpoint;
use malbox_machinery::provider::capabilities::Allocate;
use malbox_machinery::{Machine as RuntimeMachine, MachineId, Platform};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use tokio::sync::Notify;
use tracing::{debug, error, info};

/// Database row describing a pool machine.
pub type DbMachine = machinery::Machine;

/// Central machine pool that owns all lifecycle operations.
///
/// All heavy work (provisioning, reverting) is spawned into background tokio
/// tasks so that API calls return immediately.  The `machine_available`
/// [`Notify`] is signalled whenever a machine transitions to `ready`.
#[derive(Clone, Debug)]
pub struct MachinePool {
    pub(crate) provider: Arc<ProviderHandle>,
    pub(crate) db: PgPool,
    /// Signalled whenever a machine becomes `ready`; acquirers wait on it.
    pub machine_available: Arc<Notify>,
    /// Config-declared `provider_config` per machine name. The DB stores only
    /// its hash, so revert-by-reprovision reads the value from here.
    /// Populated by `reconcile_config`.
    pub(crate) provider_configs: Arc<RwLock<HashMap<String, toml::Value>>>,
    /// Guest CA that issues each machine's guest plugin server certificate
    /// when provisioning deploys guest plugins.
    pub(crate) guest_pki: Arc<GuestPki>,
    /// Guest profile templates and built guest variants used when provisioning.
    pub(crate) guest: Arc<GuestArtifacts>,
}

/// Where provisioning finds guest profiles and built guest variants.
#[derive(Debug)]
pub struct GuestArtifacts {
    /// Guest profile templates.
    pub profiles: ProfileStore,
    /// Template used when a provisioning step names none and its base
    /// snapshot has no guest profile.
    pub default_profile: String,
    /// Build presets (`[guest] build_presets_dir`); their `post-configure`
    /// hooks run at provisioning.
    pub build_presets: PresetStore,
    /// Built guest variants (`[guest] variants_dir`), deployed for guest
    /// profiles with a build preset.
    pub variants: VariantStore,
    /// PEM certificate of the CA network simulators use; provisioning makes
    /// guests trust it. `None` when no simulator is configured.
    pub network_ca_pem: Option<String>,
}

impl MachinePool {
    /// Create a pool backed by `provider` and the machine tables in `db`,
    /// issuing guest plugin TLS credentials from `guest_pki` and naming guest
    /// artefacts after the guest profiles in `guest`.
    pub fn new(
        provider: Arc<ProviderHandle>,
        db: PgPool,
        guest_pki: Arc<GuestPki>,
        guest: GuestArtifacts,
    ) -> Self {
        Self {
            provider,
            db,
            machine_available: Arc::new(Notify::new()),
            provider_configs: Arc::new(RwLock::new(HashMap::new())),
            guest_pki,
            guest: Arc::new(guest),
        }
    }

    /// The provider's packet capture, if it advertises one.
    #[must_use]
    pub fn packet_capture(&self) -> Option<Arc<dyn malbox_machinery::PacketCapture>> {
        self.provider.packet_capture()
    }

    /// Release a machine after task completion.
    ///
    /// Marks the machine as `reverting` and spawns an async revert.
    ///
    /// # Errors
    ///
    /// Fails if the machine cannot be marked as released in the database.
    pub async fn release(&self, machine_id: i32) -> Result<()> {
        machinery::release_machine(&self.db, machine_id)
            .await
            .map_err(ResourceError::Database)?;

        let pool = self.clone();
        tokio::spawn(async move {
            if let Err(e) = pool.revert_machine(machine_id).await {
                error!(machine_id, error = %e, "Background revert failed");
                let _ = machinery::update_machine_status(
                    &pool.db,
                    machine_id,
                    MachineStatusDb::Failed,
                    Some(&e.to_string()),
                )
                .await;
            }
        });

        Ok(())
    }

    /// Fetch a single machine by ID.
    ///
    /// # Errors
    ///
    /// Fails if the database query fails.
    pub async fn get(&self, machine_id: i32) -> Result<Option<DbMachine>> {
        machinery::fetch_machine(&self.db, machine_id)
            .await
            .map_err(ResourceError::Database)
    }

    /// List all machines.
    ///
    /// # Errors
    ///
    /// Fails if the database query fails.
    pub async fn list(&self) -> Result<Vec<DbMachine>> {
        machinery::fetch_all_machines(&self.db)
            .await
            .map_err(ResourceError::Database)
    }

    /// Delete a snapshot from both the provider and the database.
    ///
    /// Provider deletion is best-effort: if it fails the DB record is still
    /// removed so the system doesn't get stuck with an orphaned reference.
    ///
    /// # Errors
    ///
    /// Fails if the machine is in use, or if deleting the snapshot's
    /// provision runs or its row fails.
    pub async fn delete_snapshot(
        &self,
        machine_id: i32,
        snapshot: &malbox_database::repositories::snapshots::MachineSnapshot,
    ) -> Result<()> {
        use malbox_database::repositories::{provision_runs, snapshots};
        use malbox_machinery::provider::capabilities::snapshot::SnapshotId;

        let machine = self
            .get(machine_id)
            .await?
            .ok_or(ResourceError::MachineNotFound {
                id: machine_id.to_string(),
            })?;
        match machine.status {
            MachineStatusDb::Ready | MachineStatusDb::Failed => {}
            MachineStatusDb::Assigned => {
                return Err(ResourceError::MachineAssigned { id: machine_id });
            }
            busy => {
                return Err(ResourceError::InvalidMachineState {
                    id: machine_id,
                    status: format!("{busy:?}").to_lowercase(),
                    expected: "ready".to_string(),
                });
            }
        }

        if let Some(snapshot_cap) = self.provider.snapshot() {
            let snap_id = SnapshotId(snapshot.provider_snapshot_id.clone());
            if let Err(e) = snapshot_cap.delete_snapshot(&snap_id).await {
                tracing::warn!(
                    machine_id,
                    snapshot = snapshot.name.as_str(),
                    error = %e,
                    "Failed to delete snapshot from provider (continuing with DB cleanup)"
                );
            }
        }

        provision_runs::delete_provision_runs_for_snapshot(&self.db, snapshot.id)
            .await
            .map_err(ResourceError::Database)?;

        snapshots::delete_snapshot(&self.db, snapshot.id)
            .await
            .map_err(ResourceError::Database)?;

        info!(
            machine_id,
            snapshot = snapshot.name.as_str(),
            "Snapshot deleted"
        );
        Ok(())
    }

    /// Fetch the guest plugin names from the active snapshot for a machine.
    ///
    /// Returns an empty list if there is no active snapshot or the snapshot
    /// has no guest plugins recorded.
    ///
    /// # Errors
    ///
    /// Fails if the active snapshot cannot be fetched from the database.
    pub async fn get_active_snapshot_guest_plugins(&self, machine_id: i32) -> Result<Vec<String>> {
        use malbox_database::repositories::snapshots;

        let snap = snapshots::fetch_active_snapshot(&self.db, machine_id)
            .await
            .map_err(ResourceError::Database)?;

        let plugins = snap
            .and_then(|s| s.guest_plugins)
            .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
            .unwrap_or_default();

        Ok(plugins)
    }

    /// Start an acquired machine's VM and wait for guest plugin gRPC `port`
    /// to become reachable, returning the machine with the address it
    /// answered on.
    ///
    /// After a snapshot revert the VM is stopped. Workers must call this before
    /// attempting to connect to guest plugins, and connect to the returned
    /// machine's address: a boot can change it (a new DHCP lease), and the
    /// change is recorded.
    ///
    /// # Errors
    ///
    /// Fails if the machine lacks a provider ID or its recorded IP is invalid,
    /// the provider cannot start it, or the port is unreachable within two
    /// minutes.
    pub async fn start_and_wait(&self, db_machine: &DbMachine, port: u16) -> Result<DbMachine> {
        let runtime_machine = runtime_machine(db_machine)?;
        let known = runtime_machine.endpoint().map(|e| e.address);

        // Start the VM (idempotent if already running).
        let allocate = self.provider.allocate();
        allocate
            .start(&runtime_machine)
            .await
            .map_err(|e| ResourceError::Provider(format!("Failed to start VM: {e}")))?;

        info!(
            machine_id = db_machine.id,
            ip = ?known,
            "VM started, waiting for guest plugin port"
        );

        let ip = wait_for_port(
            allocate.as_ref(),
            &runtime_machine,
            known,
            port,
            std::time::Duration::from_mins(2),
            "Guest plugin",
        )
        .await?;
        self.record_ip(db_machine, ip).await
    }

    /// `db_machine` with `ip` as its address, recorded when it changed.
    pub(crate) async fn record_ip(&self, db_machine: &DbMachine, ip: IpAddr) -> Result<DbMachine> {
        let ip = ip.to_string();
        if db_machine.ip.as_deref() == Some(ip.as_str()) {
            return Ok(db_machine.clone());
        }
        info!(
            machine_id = db_machine.id,
            old = ?db_machine.ip,
            new = %ip,
            "Machine address changed"
        );
        let id = db_machine
            .id
            .ok_or_else(|| ResourceError::Internal("Machine has no id".into()))?;
        machinery::set_machine_ip(&self.db, id, &ip)
            .await
            .map_err(ResourceError::Database)
    }
}

/// The provider's view of `db_machine`, at its recorded address.
fn runtime_machine(db_machine: &DbMachine) -> Result<RuntimeMachine> {
    let provider_id = db_machine
        .provider_id
        .as_deref()
        .ok_or_else(|| ResourceError::Internal("Machine has no provider_id".into()))?;
    let known: Option<IpAddr> = db_machine
        .ip
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(|e| ResourceError::Internal(format!("Invalid IP: {e}")))?;
    let platform = match db_machine.platform {
        MachinePlatform::Windows => Platform::Windows,
        MachinePlatform::Linux => Platform::Linux,
    };
    let mut machine = RuntimeMachine::new(MachineId(provider_id.to_string()));
    machine.set_endpoint(known.map(|address| MachineEndpoint {
        address,
        id: provider_id.to_string(),
        platform,
    }));
    Ok(machine)
}

/// Wait until `port` on `machine` accepts TCP connections, for at most
/// `timeout`, and return the address that accepted.
///
/// Starts from `known`, the address recorded for the machine, and switches
/// to the one the provider reports as soon as it reports one: a boot can
/// change a machine's address. `what` names the service in the timeout
/// error.
pub(crate) async fn wait_for_port(
    allocate: &dyn Allocate,
    machine: &RuntimeMachine,
    known: Option<IpAddr>,
    port: u16,
    timeout: std::time::Duration,
    what: &str,
) -> Result<IpAddr> {
    let start = std::time::Instant::now();
    let connect_timeout = std::time::Duration::from_secs(5);
    let mut interval = std::time::Duration::from_millis(200);
    let max_interval = std::time::Duration::from_secs(10);
    let mut ip = known;

    loop {
        match allocate.resolve_endpoint(machine).await {
            Ok(Some(endpoint)) => ip = Some(endpoint.address),
            Ok(None) => {}
            Err(e) => {
                debug!(machine_id = %machine.id(), error = %e, "Resolving the address failed");
            }
        }
        if let Some(ip) = ip {
            let addr = std::net::SocketAddr::new(ip, port);
            if let Ok(Ok(_)) =
                tokio::time::timeout(connect_timeout, tokio::net::TcpStream::connect(addr)).await
            {
                info!(%addr, elapsed_secs = start.elapsed().as_secs(), "{what} port reachable");
                return Ok(ip);
            }
        }

        if start.elapsed() >= timeout {
            let at = ip.map_or_else(|| "no address".to_string(), |ip| format!("{ip}:{port}"));
            return Err(ResourceError::Timeout(format!(
                "{what} at {at} not reachable within {}s",
                timeout.as_secs(),
            )));
        }

        debug!(
            ip = ?ip,
            port,
            elapsed_secs = start.elapsed().as_secs(),
            "Waiting for {what}..."
        );
        tokio::time::sleep(interval).await;
        interval = (interval * 2).min(max_interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_machinery::machine::CreateMachineParams;
    use malbox_machinery::provider::capabilities::StopMode;
    use std::error::Error;

    type Res<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

    /// A provider that reports `address` for every machine, or nothing.
    struct Reports(Option<IpAddr>);

    #[async_trait::async_trait]
    impl Allocate for Reports {
        async fn create(&self, _: &CreateMachineParams) -> Res<RuntimeMachine> {
            unimplemented!()
        }
        async fn destroy(&self, _: &RuntimeMachine) -> Res<()> {
            unimplemented!()
        }
        async fn start(&self, _: &RuntimeMachine) -> Res<()> {
            Ok(())
        }
        async fn stop(&self, _: &RuntimeMachine, _: StopMode) -> Res<()> {
            unimplemented!()
        }
        async fn list(&self) -> Res<Vec<RuntimeMachine>> {
            unimplemented!()
        }
        async fn resolve_endpoint(&self, m: &RuntimeMachine) -> Res<Option<MachineEndpoint>> {
            Ok(self.0.map(|address| MachineEndpoint {
                address,
                id: m.id().to_string(),
                platform: Platform::Windows,
            }))
        }
    }

    async fn listener(ip: &str) -> (tokio::net::TcpListener, u16) {
        let l = tokio::net::TcpListener::bind((ip, 0)).await.expect("bind");
        let port = l.local_addr().expect("addr").port();
        (l, port)
    }

    #[tokio::test]
    async fn a_boot_on_another_address_is_followed() {
        let (_guest, port) = listener("127.0.0.2").await;
        let machine = RuntimeMachine::new(MachineId("vm".into()));
        let stale = "127.0.0.3".parse().ok();
        let fresh: IpAddr = "127.0.0.2".parse().expect("ip");

        let ip = wait_for_port(
            &Reports(Some(fresh)),
            &machine,
            stale,
            port,
            std::time::Duration::from_secs(5),
            "Guest plugin",
        )
        .await
        .expect("reachable on the reported address");

        assert_eq!(ip, fresh);
    }

    #[tokio::test]
    async fn the_recorded_address_serves_providers_that_report_none() {
        let (_guest, port) = listener("127.0.0.1").await;
        let machine = RuntimeMachine::new(MachineId("vm".into()));
        let known: IpAddr = "127.0.0.1".parse().expect("ip");

        let ip = wait_for_port(
            &Reports(None),
            &machine,
            Some(known),
            port,
            std::time::Duration::from_secs(5),
            "Guest plugin",
        )
        .await
        .expect("reachable on the recorded address");

        assert_eq!(ip, known);
    }

    #[tokio::test]
    async fn timing_out_names_the_address_tried() {
        let machine = RuntimeMachine::new(MachineId("vm".into()));
        let err = wait_for_port(
            &Reports(None),
            &machine,
            None,
            9,
            std::time::Duration::from_millis(300),
            "Management service",
        )
        .await
        .expect_err("no address to try");

        assert!(
            err.to_string()
                .contains("Management service at no address not reachable"),
            "{err}"
        );
    }
}
