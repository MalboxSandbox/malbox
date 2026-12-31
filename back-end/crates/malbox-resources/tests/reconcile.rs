//! Recovery of machines against a real Postgres. Gated on
//! `MALBOX_TEST_DATABASE_URL` (an admin URL); each test creates and drops
//! its own `malbox_test_{uuid}` database.

#[path = "../../malbox-database/tests/common/mod.rs"]
mod common;

use common::TestDb;
use malbox_config::MachineConfig;
use malbox_config::provisioning::ProvisionStep;
use malbox_database::repositories::snapshots;
use malbox_guest::build::{PresetStore, VariantStore};
use malbox_guest::pki::GuestPki;
use malbox_guest::profile::ProfileStore;
use malbox_machinery::machine::{CreateMachineParams, MachineEndpoint, MachineId};
use malbox_machinery::provider::ProviderCapabilities;
use malbox_machinery::provider::capabilities::StopMode;
use malbox_machinery::provider::capabilities::snapshot::{SnapshotId, SnapshotInfo};
use malbox_machinery::{Allocate, Machine, ProviderHandle, Snapshot};
use malbox_resources::{GuestArtifacts, MachinePool, ResourceError};
use sqlx::PgPool;
use std::error::Error;
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// A provider that may know the VM `vm` and may be able to restore it.
#[derive(Default)]
struct FakeProvider {
    vm_exists: bool,
    restorable: bool,
    calls: Mutex<Vec<String>>,
}

impl FakeProvider {
    fn record(&self, call: impl Into<String>) {
        self.calls.lock().expect("calls").push(call.into());
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("calls").clone()
    }
}

#[async_trait::async_trait]
impl Allocate for FakeProvider {
    async fn create(&self, _: &CreateMachineParams) -> Res<Machine> {
        self.record("create");
        Err("no capacity".into())
    }
    async fn destroy(&self, _: &Machine) -> Res<()> {
        self.record("destroy");
        Ok(())
    }
    async fn start(&self, _: &Machine) -> Res<()> {
        Ok(())
    }
    async fn stop(&self, _: &Machine, _: StopMode) -> Res<()> {
        Ok(())
    }
    async fn list(&self) -> Res<Vec<Machine>> {
        Ok(self
            .vm_exists
            .then(|| Machine::new(MachineId("vm".into())))
            .into_iter()
            .collect())
    }
    async fn resolve_endpoint(&self, _: &Machine) -> Res<Option<MachineEndpoint>> {
        Ok(None)
    }
}

#[async_trait::async_trait]
impl Snapshot for FakeProvider {
    async fn create_snapshot(&self, _: &Machine, _: &str) -> Res<SnapshotId> {
        Err("unexpected".into())
    }
    async fn restore_snapshot(&self, _: &Machine, snapshot: &SnapshotId) -> Res<()> {
        self.record(format!("restore {}", snapshot.0));
        if self.restorable {
            Ok(())
        } else {
            Err("disk is busy".into())
        }
    }
    async fn delete_snapshot(&self, snapshot: &SnapshotId) -> Res<()> {
        self.record(format!("delete {}", snapshot.0));
        Ok(())
    }
    async fn list_snapshots(&self, _: &Machine) -> Res<Vec<SnapshotInfo>> {
        Ok(Vec::new())
    }
}

/// A machine in `status` with the snapshots `base` and the newer `light`, of
/// which `active` is active.
async fn insert_machine(pool: &PgPool, status: &str, active: Option<&str>) -> i32 {
    let image: uuid::Uuid = sqlx::query_scalar(
        "insert into images (name, platform, arch, path) \
         values ('win10', 'windows', 'x64', '/x') returning id",
    )
    .fetch_one(pool)
    .await
    .expect("insert image");
    let id: i32 = sqlx::query_scalar(
        "insert into machines (name, arch, platform, status, error_message, provider_id, ip, \
         image_id, image_name, cpus, memory_mb, disk_size_mb, provider_config_hash) \
         values ('win', 'x64', 'windows', $2::machine_status, 'slow boot', 'vm', '127.0.0.1', \
         $1, 'win10', 2, 4096, 65536, 'none') returning id",
    )
    .bind(image)
    .bind(status)
    .fetch_one(pool)
    .await
    .expect("insert machine");
    for (name, age_mins) in [("base", 20), ("light", 10)] {
        sqlx::query(
            "insert into machine_snapshots \
             (machine_id, name, provider_snapshot_id, is_active, created_at) \
             values ($1, $2, $2, $3, now() - make_interval(mins => $4))",
        )
        .bind(id)
        .bind(name)
        .bind(active == Some(name))
        .bind(age_mins)
        .execute(pool)
        .await
        .expect("insert snapshot");
    }
    id
}

/// A machine pool over `provider`.
fn machine_pool(pool: &PgPool, provider: &Arc<FakeProvider>) -> MachinePool {
    let allocate: Arc<dyn Allocate> = Arc::<FakeProvider>::clone(provider);
    let snapshot: Arc<dyn Snapshot> = Arc::<FakeProvider>::clone(provider);
    let handle = ProviderHandle::__from_registration(
        "fake",
        allocate,
        ProviderCapabilities {
            snapshot: Some(snapshot),
            ..Default::default()
        },
    );
    let dir = tempfile::tempdir().expect("tempdir");
    MachinePool::new(
        Arc::new(handle),
        pool.clone(),
        Arc::new(GuestPki::load_or_create(&dir.path().join("pki")).expect("guest CA")),
        GuestArtifacts {
            profiles: ProfileStore::new(dir.path()),
            default_profile: "default".into(),
            build_presets: PresetStore::new(dir.path()),
            variants: VariantStore::new(dir.path()),
            network_ca_pem: None,
        },
    )
}

/// The machine's status, its error and its snapshots.
async fn state(pool: &PgPool, id: i32) -> (String, Option<String>, Vec<String>) {
    let (status, error) =
        sqlx::query_as("select status::text, error_message from machines where id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("machine");
    let snapshots = sqlx::query_scalar(
        "select name from machine_snapshots where machine_id = $1 order by name",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .expect("snapshots");
    (status, error, snapshots)
}

/// Reconcile a failed machine whose active snapshot is `active` against
/// `provider`; returns its [`state`].
async fn reconcile(
    pool: &PgPool,
    provider: &Arc<FakeProvider>,
    active: Option<&str>,
) -> (String, Option<String>, Vec<String>) {
    let id = insert_machine(pool, "failed", active).await;
    let config: MachineConfig = toml::from_str(
        "name = 'win'\nimage = 'win10'\nplatform = 'windows'\narch = 'x64'\n\
         cpus = 2\nmemory = 4096\ndisk_size = 65536",
    )
    .expect("machine config");
    machine_pool(pool, provider)
        .reconcile_config(&[config])
        .await
        .expect("reconcile");
    state(pool, id).await
}

/// A provider that knows the VM and restores its snapshots.
fn healthy() -> Arc<FakeProvider> {
    Arc::new(FakeProvider {
        vm_exists: true,
        restorable: true,
        ..Default::default()
    })
}

#[tokio::test]
async fn a_failed_machine_returns_on_its_active_snapshot() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let provider = healthy();

    let (status, error, snapshots) = reconcile(&db.pool, &provider, Some("light")).await;

    assert_eq!((status.as_str(), error), ("ready", None));
    assert_eq!(snapshots, ["base", "light"]);
    assert_eq!(provider.calls(), ["restore light"]);
    db.drop().await;
}

#[tokio::test]
async fn a_machine_that_cannot_be_restored_keeps_its_snapshots() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let provider = Arc::new(FakeProvider {
        vm_exists: true,
        ..Default::default()
    });

    let (status, error, snapshots) = reconcile(&db.pool, &provider, Some("light")).await;

    assert_eq!(status, "failed");
    assert!(error.is_some_and(|e| e.contains("disk is busy")));
    assert_eq!(snapshots, ["base", "light"]);
    assert_eq!(provider.calls(), ["restore light"]);
    db.drop().await;
}

#[tokio::test]
async fn a_failed_machine_whose_vm_is_gone_is_recreated() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let provider = Arc::new(FakeProvider::default());

    let (status, _, snapshots) = reconcile(&db.pool, &provider, Some("light")).await;

    assert_eq!(status, "failed");
    assert_eq!(snapshots, [""; 0]);
    assert_eq!(provider.calls(), ["create"]);
    db.drop().await;
}

#[tokio::test]
async fn a_failed_machine_without_an_active_snapshot_returns_on_its_newest() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let provider = healthy();

    let (status, _, snapshots) = reconcile(&db.pool, &provider, None).await;

    assert_eq!(status, "ready");
    assert_eq!(snapshots, ["base", "light"]);
    assert_eq!(provider.calls(), ["restore light"]);
    db.drop().await;
}

#[tokio::test]
async fn a_released_machine_without_an_active_snapshot_keeps_the_others() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let provider = healthy();
    let id = insert_machine(&db.pool, "assigned", None).await;

    let machines = machine_pool(&db.pool, &provider);
    machines.release(id).await.expect("release");
    // The revert runs in the background.
    tokio::time::timeout(Duration::from_secs(20), async {
        while state(&db.pool, id).await.0 == "reverting" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the revert ends");

    let (status, _, snapshots) = state(&db.pool, id).await;
    assert_eq!(status, "ready");
    assert_eq!(snapshots, ["base", "light"]);
    assert_eq!(provider.calls(), ["restore light"]);
    db.drop().await;
}

#[tokio::test]
async fn a_machine_in_use_keeps_its_snapshots() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let provider = healthy();
    let id = insert_machine(&db.pool, "assigned", Some("light")).await;
    let machines = machine_pool(&db.pool, &provider);
    let light = snapshots::fetch_snapshot_by_name(&db.pool, id, "light")
        .await
        .expect("query")
        .expect("snapshot");

    let error = machines
        .delete_snapshot(id, &light)
        .await
        .expect_err("the machine runs a task");

    assert!(
        matches!(error, ResourceError::MachineAssigned { .. }),
        "{error}"
    );
    assert_eq!(state(&db.pool, id).await.2, ["base", "light"]);
    assert_eq!(provider.calls(), [""; 0]);
    db.drop().await;
}

#[tokio::test]
async fn a_failed_provisioning_step_restores_the_active_snapshot() {
    let Some(db) = TestDb::create().await else {
        return;
    };
    let step: ProvisionStep = toml::from_str("type = 'missing'").expect("step");
    let id = insert_machine(&db.pool, "ready", Some("light")).await;

    let provider = healthy();
    let run = machine_pool(&db.pool, &provider)
        .run_provision_step(id, &step, None)
        .await
        .expect("the failure is recorded in the run");
    assert!(run.error_message.is_some());
    assert_eq!(state(&db.pool, id).await.0, "ready");
    assert_eq!(provider.calls(), ["restore light"]);

    // A machine that cannot be cleaned must not be detonated on.
    let provider = Arc::new(FakeProvider {
        vm_exists: true,
        ..Default::default()
    });
    machine_pool(&db.pool, &provider)
        .run_provision_step(id, &step, None)
        .await
        .expect("the failure is recorded in the run");
    let (status, error, snapshots) = state(&db.pool, id).await;
    assert_eq!(status, "failed");
    assert!(error.is_some_and(|e| e.contains("disk is busy")));
    assert_eq!(snapshots, ["base", "light"]);
    db.drop().await;
}
