//! Live tests of the managed runtimes, gated by `MALBOX_TEST_MANAGED_LIVE=1`.
//!
//! They run against podman/docker and the network, in temp dirs, on free
//! ports, with unique container/volume names, and never touch systemd or the
//! real install. Run with
//! `MALBOX_TEST_MANAGED_LIVE=1 cargo test -p malbox-installer --test managed_live -- --ignored`.
//! Set `MALBOX_TEST_OPENSEARCH_TARBALL=<path>` to cache the
//! ~1.1 GB `OpenSearch` tarball between runs (filled on the first run).

use malbox_installer::NullObserver;
use malbox_installer::steps::container::detect_container_engine;
use malbox_installer::steps::opensearch::{
    Mmap, NativeOpenSearch, OpenSearchContainer, test_connection,
};
use malbox_installer::steps::postgres::PostgresContainer;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Fails the test unless `MALBOX_TEST_MANAGED_LIVE=1` is set.
fn require_live() {
    assert!(
        std::env::var("MALBOX_TEST_MANAGED_LIVE").is_ok_and(|v| v == "1"),
        "MALBOX_TEST_MANAGED_LIVE=1 is required for this ignored live test"
    );
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("bind an ephemeral port")
}

fn unique(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default();
    format!("{prefix}-{}-{nanos}", std::process::id())
}

/// Removes a test container and its volume, also when the test panics.
struct ContainerGuard {
    engine: String,
    name: String,
    volume: String,
}

impl Drop for ContainerGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new(&self.engine)
            .args(["rm", "-f", &self.name])
            .output();
        let _ = std::process::Command::new(&self.engine)
            .args(["volume", "rm", "-f", &self.volume])
            .output();
    }
}

fn exists(engine: &str, kind: &str, name: &str) -> bool {
    std::process::Command::new(engine)
        .args([kind, "inspect", name])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[tokio::test]
#[ignore = "needs MALBOX_TEST_MANAGED_LIVE=1; run with --ignored"]
async fn container_postgres_session() {
    require_live();
    let engine = detect_container_engine().expect("podman or docker");
    let name = unique("malbox-test-pg");
    let pg = PostgresContainer {
        engine: engine.to_string(),
        volume: format!("{name}-data"),
        name,
        host_port: free_port(),
        user: "malbox".to_string(),
    };
    let guard = ContainerGuard {
        engine: pg.engine.clone(),
        name: pg.name.clone(),
        volume: pg.volume.clone(),
    };

    pg.ensure_port_available(malbox_installer::Step::Postgres)
        .await
        .unwrap();
    pg.prepare(&NullObserver).await.unwrap();
    pg.start_session(malbox_installer::Step::Postgres)
        .await
        .unwrap();
    assert!(pg.is_ready().await);
    assert_eq!(
        pg.url(),
        format!("postgres://malbox@localhost:{}", pg.host_port)
    );

    // A second server on the same port is reported as a conflict.
    let other = PostgresContainer {
        name: unique("malbox-test-pg-other"),
        ..pg.clone()
    };
    let err = other
        .ensure_port_available(malbox_installer::Step::Postgres)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("another PostgreSQL is already listening"),
        "{err}"
    );

    pg.remove().await;
    assert!(!exists(engine, "container", &pg.name));
    drop(guard);
    assert!(!exists(engine, "volume", &pg.volume));
}

#[tokio::test]
#[ignore = "needs MALBOX_TEST_MANAGED_LIVE=1; run with --ignored"]
async fn container_opensearch_session() {
    require_live();
    let engine = detect_container_engine().expect("podman or docker");
    let name = unique("malbox-test-os");
    let os = OpenSearchContainer {
        engine: engine.to_string(),
        volume: format!("{name}-data"),
        name,
        host_port: free_port(),
        allow_mmap: false,
    };
    let guard = ContainerGuard {
        engine: os.engine.clone(),
        name: os.name.clone(),
        volume: os.volume.clone(),
    };

    os.prepare(&NullObserver).await.unwrap();
    os.start_session().await.unwrap();
    test_connection(&os.url(), None, None, None).await.unwrap();

    os.remove().await;
    assert!(!exists(engine, "container", &os.name));
    drop(guard);
    assert!(!exists(engine, "volume", &os.volume));
}

#[tokio::test]
#[ignore = "needs MALBOX_TEST_MANAGED_LIVE=1; run with --ignored"]
async fn native_opensearch_session() {
    require_live();
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let os = NativeOpenSearch {
        root: tmp.path().join("opensearch"),
        http_port: free_port(),
    };

    if let Some(cache) = std::env::var_os("MALBOX_TEST_OPENSEARCH_TARBALL").map(PathBuf::from) {
        if !cache.exists() {
            let fetched = os.fetch_tarball(&NullObserver).await.unwrap();
            std::fs::copy(&fetched, &cache).unwrap();
        }
        std::fs::create_dir_all(&os.root).unwrap();
        if std::fs::hard_link(&cache, os.tarball_path()).is_err() {
            std::fs::copy(&cache, os.tarball_path()).unwrap();
        }
    }

    os.prepare(&NullObserver).await.unwrap();
    assert!(os.bin().exists());
    assert!(
        !os.tarball_path().exists(),
        "tarball deleted after extraction"
    );
    // Idempotent: a second prepare skips download and extraction.
    os.prepare(&NullObserver).await.unwrap();

    os.write_config(Mmap::Disabled).await.unwrap();
    let start = os.start_session().await;
    if start.is_err() {
        for log in std::fs::read_dir(os.logs_dir())
            .into_iter()
            .flatten()
            .flatten()
        {
            println!("--- {}", log.path().display());
            println!(
                "{}",
                std::fs::read_to_string(log.path()).unwrap_or_default()
            );
        }
    }
    let stopped = async {
        start?;
        test_connection(&os.url(), None, None, None)
            .await
            .map_err(malbox_installer::InstallError::Environment)?;
        assert!(os.running_pid().is_some());
        Ok::<(), malbox_installer::InstallError>(())
    }
    .await;
    os.stop_session().await.unwrap();
    stopped.unwrap();
    assert!(os.running_pid().is_none());
}
