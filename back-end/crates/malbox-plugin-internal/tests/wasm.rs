//! WASM plugins through the plugin manager, with the probe component of
//! `crates/malbox-plugin-wasm/tests/fixtures/probe`. Gated on
//! `MALBOX_TEST_WASM=1`; needs the `wasm32-wasip2` target.

mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use common::LiveManager;
use malbox_plugin_internal::manager::error::ManagerError;
use malbox_plugin_internal::manager::handle::{OutputFormat, TaskObservers};
use malbox_plugin_internal::registry::PluginRegistry;
use malbox_plugin_internal::registry::settings::RegistrySettings;
use malbox_plugin_internal::registry::types::{Launch, PluginId};
use malbox_plugin_transport::job_config;
use tempfile::TempDir;

const TIMEOUT: Duration = Duration::from_secs(30);

/// Whether the WASM tests are enabled; says why not otherwise.
#[expect(clippy::print_stderr, reason = "the skip notice of every WASM test")]
fn enabled() -> bool {
    if std::env::var("MALBOX_TEST_WASM").as_deref() == Ok("1") {
        true
    } else {
        eprintln!("skipping: set MALBOX_TEST_WASM=1");
        false
    }
}

/// Build the probe component with `features` into `target_dir` (a no-op
/// when fresh) and return it.
fn build_probe(features: &[&str], target_dir: &str) -> PathBuf {
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../malbox-plugin-wasm/tests/fixtures/probe");
    let target = dir.join(target_dir);
    let status = Command::new(env!("CARGO"))
        .args(["build", "--quiet", "--release", "--target", "wasm32-wasip2"])
        .arg("--manifest-path")
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        .args(features.iter().flat_map(|f| ["--features", f]))
        .status()
        .expect("run cargo");
    assert!(status.success(), "building the probe component failed");
    target.join("wasm32-wasip2/release/malbox_wasm_probe.wasm")
}

static PROBE: LazyLock<PathBuf> = LazyLock::new(|| build_probe(&[], "target"));
static PROBE_V2: LazyLock<PathBuf> = LazyLock::new(|| build_probe(&["v2"], "target/v2"));

/// `<tmp>/<name>` holding a WASM plugin whose component is a copy of
/// `component`.
fn plugin_dir(tmp: &Path, name: &str, component: &[u8]) -> PathBuf {
    let dir = tmp.join(name);
    std::fs::create_dir_all(&dir).expect("plugin dir");
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            r#"
[plugin]
name = "{name}"
version = "0.1.0"
type = "host"
api = "2.2"
component = "probe.wasm"

[runtime]
state = "persistent"
execution = "sequential"
"#
        ),
    )
    .expect("write plugin.toml");
    std::fs::write(dir.join("probe.wasm"), component).expect("write component");
    dir
}

/// Run a `report` task on `id` and return the report's summary. Retries
/// the acquire while the health loop is still loading the pool's instance.
async fn report_summary(live: &LiveManager, id: &PluginId, sample: &Path) -> String {
    let deadline = std::time::Instant::now() + TIMEOUT;
    let handle = loop {
        match live.manager.acquire(id, 1).await {
            Ok(handle) => break handle,
            Err(ManagerError::PluginBusy(_)) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("acquire failed: {e}"),
        }
    };
    let config = HashMap::from([(
        job_config::PARAMS.to_owned(),
        r#"{"mode":"report"}"#.to_owned(),
    )]);
    let outputs = handle
        .execute_task(
            1,
            sample.to_str().expect("utf-8 sample path"),
            config,
            TIMEOUT,
            TaskObservers::default(),
        )
        .await
        .expect("report task");
    handle.release().await;
    let [report] = outputs.as_slice() else {
        panic!("expected one output, got {outputs:?}");
    };
    assert_eq!(
        report.result_name, "report",
        "the only output is the report"
    );
    assert_eq!(report.format, OutputFormat::Json, "reports are JSON");
    let report: serde_json::Value = serde_json::from_slice(&report.data).expect("report json");
    report["summary"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_runs_the_new_component() {
    if !enabled() {
        return;
    }
    let tmp = TempDir::new().expect("tempdir");
    let plugins = tmp.path().join("plugins");
    let dir = plugin_dir(
        &plugins,
        "wasm-probe",
        &std::fs::read(&*PROBE).expect("probe"),
    );
    let sample = tmp.path().join("sample.bin");
    std::fs::write(&sample, b"sample").expect("sample");
    let registry = Arc::new(
        PluginRegistry::watching(plugins, Arc::new(RegistrySettings::default()))
            .expect("scan plugin dir"),
    );
    let id = PluginId::new("wasm-probe");
    assert!(matches!(
        registry.snapshot().get(&id).map(|e| &e.launch),
        Some(Launch::Wasm(_))
    ));
    let live = LiveManager::start(
        Arc::clone(&registry),
        Duration::from_mins(1),
        tmp.path().join(".logs"),
    );

    assert_eq!(report_summary(&live, &id, &sample).await, "ok");

    let staged = tmp.path().join("probe.wasm.new");
    std::fs::copy(&*PROBE_V2, &staged).expect("stage v2");
    std::fs::rename(&staged, dir.join("probe.wasm")).expect("replace component");
    tokio::time::timeout(TIMEOUT, registry.changed())
        .await
        .expect("the registry notices the new component");
    let diff = registry.apply_pending();
    assert!(diff.errors.is_empty(), "{:?}", diff.errors);
    live.manager.reconcile().await;

    assert_eq!(report_summary(&live, &id, &sample).await, "ok-v2");
    live.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn truncated_component_is_an_invalid_component() {
    if !enabled() {
        return;
    }
    let tmp = TempDir::new().expect("tempdir");
    let plugins = tmp.path().join("plugins");
    let bytes = std::fs::read(&*PROBE).expect("probe");
    plugin_dir(&plugins, "wasm-truncated", &bytes[..bytes.len() / 2]);
    let registry = Arc::new(
        PluginRegistry::new(plugins, Arc::new(RegistrySettings::default()))
            .expect("scan plugin dir"),
    );
    let live = LiveManager::start(registry, Duration::from_mins(1), tmp.path().join(".logs"));
    let result = live
        .manager
        .acquire(&PluginId::new("wasm-truncated"), 1)
        .await;
    assert!(
        matches!(result, Err(ManagerError::InvalidComponent(..))),
        "{result:?}"
    );
    live.shutdown().await;
}
