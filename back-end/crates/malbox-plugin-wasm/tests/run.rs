//! The probe component (`tests/fixtures/probe`) run through the host.
//! Gated on `MALBOX_TEST_WASM=1`; needs the `wasm32-wasip2` target.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use malbox_plugin_transport::artifact::{ArtifactMeta, ArtifactRelation};
use malbox_plugin_transport::job_config;
use malbox_plugin_wasm::{
    Component, Grants, MemoryStore, Output, OutputLimits, RateLimit, RunError, RunRequest, Runtime,
    WasmError, WasmSettings,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const SECRET: &str = "s3cr3t-value";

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

/// The probe component, built once per test process (a no-op when fresh).
static PROBE: LazyLock<PathBuf> = LazyLock::new(|| {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/probe");
    let status = Command::new(env!("CARGO"))
        .args([
            "build",
            "--quiet",
            "--release",
            "--target",
            "wasm32-wasip2",
            "--manifest-path",
        ])
        .arg(dir.join("Cargo.toml"))
        .status()
        .expect("run cargo");
    assert!(status.success(), "building the probe component failed");
    dir.join("target/wasm32-wasip2/release/malbox_wasm_probe.wasm")
});

/// A runtime with its own cache and secrets, the probe's `key` secret set.
struct Env {
    runtime: Runtime,
    dir: TempDir,
}

impl Env {
    fn new() -> Self {
        Self::with_redirect(BTreeMap::new())
    }

    fn with_redirect(redirect: BTreeMap<String, String>) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let secrets = dir.path().join("secrets/probe");
        std::fs::create_dir_all(&secrets).expect("secrets dir");
        std::fs::write(secrets.join("key"), format!("{SECRET}\n")).expect("secret file");
        std::fs::write(dir.path().join("sample.bin"), b"0123456789").expect("sample");
        let settings = WasmSettings {
            cache_dir: dir.path().join("cache"),
            secrets_dir: dir.path().join("secrets"),
            store: Arc::new(MemoryStore::new()),
        };
        let runtime = Runtime::with_redirect(settings, redirect).expect("runtime");
        Self { runtime, dir }
    }

    async fn load(&self, configure: impl FnOnce(&mut Grants)) -> Component {
        let mut grants = Grants {
            component: PROBE.clone(),
            sample: false,
            egress: BTreeSet::new(),
            secrets: vec!["key".to_owned()],
            rate: Vec::new(),
            memory_mb: 64,
        };
        configure(&mut grants);
        self.runtime
            .load("probe", grants)
            .await
            .expect("load probe")
    }

    fn request(&self, params: &Value, state: Option<&str>, timeout: Duration) -> RunRequest {
        let mut config = HashMap::from([
            (job_config::PARAMS.to_owned(), params.to_string()),
            (job_config::ARTIFACT_SHA256.to_owned(), "ab".repeat(32)),
            (job_config::MAX_ARTIFACTS.to_owned(), "10".to_owned()),
        ]);
        if let Some(state) = state {
            config.insert(job_config::CONTINUATION.to_owned(), state.to_owned());
        }
        RunRequest {
            task_id: 1,
            sample_path: self.dir.path().join("sample.bin"),
            config,
            timeout,
            progress: None,
            limits: OutputLimits {
                max_output_bytes: 1 << 20,
                max_task_bytes: 4 << 20,
                max_outputs: 16,
            },
        }
    }
}

async fn run(
    env: &Env,
    component: &Component,
    params: Value,
    state: Option<&str>,
) -> Result<Vec<Output>, RunError> {
    component
        .run(env.request(&params, state, Duration::from_secs(30)))
        .await
}

/// The summary of the single report among `outputs`.
fn summary(outputs: &[Output]) -> String {
    let [report] = outputs else {
        panic!("expected one output, got {outputs:?}");
    };
    assert_eq!(report.name, "report", "the only output is the report");
    let report: malbox_report::Report =
        serde_json::from_slice(&report.data).expect("a valid report");
    report.summary.unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn report_and_nothing() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let probe = env.load(|_| {}).await;
    let outputs = run(&env, &probe, json!({"mode": "report"}), None)
        .await
        .unwrap();
    assert!(outputs[0].json);
    assert_eq!(summary(&outputs), "ok");
    let outputs = run(&env, &probe, json!({"mode": "nothing"}), None)
        .await
        .unwrap();
    assert_eq!(outputs, [], "nothing to report means no outputs");
}

#[tokio::test(flavor = "multi_thread")]
async fn defer_carries_state_across_runs() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let probe = env.load(|_| {}).await;
    let params = json!({"mode": "defer"});
    let deferral = |outputs: &[Output]| -> Value {
        let [output] = outputs else {
            panic!("expected one output, got {outputs:?}");
        };
        assert_eq!(output.name, "malbox.defer");
        assert!(output.json && output.artifact.is_none());
        serde_json::from_slice(&output.data).unwrap()
    };
    let first = deferral(&run(&env, &probe, params.clone(), None).await.unwrap());
    assert_eq!(first, json!({"state": r#"{"n":1}"#, "after_secs": 1}));
    let second = deferral(
        &run(&env, &probe, params.clone(), first["state"].as_str())
            .await
            .unwrap(),
    );
    assert_eq!(second["state"], r#"{"n":2}"#);
    let third = run(&env, &probe, params, second["state"].as_str())
        .await
        .unwrap();
    assert_eq!(summary(&third), "done");
}

#[tokio::test(flavor = "multi_thread")]
async fn failures_map_to_run_errors() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let probe = env.load(|_| {}).await;
    match run(&env, &probe, json!({"mode": "transient"}), None).await {
        Err(RunError::Transient { after, reason }) => {
            assert_eq!(after, Duration::from_secs(5));
            assert_eq!(reason, "probe asked to wait");
        }
        other => panic!("expected transient, got {other:?}"),
    }
    match run(&env, &probe, json!({"mode": "fail"}), None).await {
        Err(RunError::Failed(message)) => assert_eq!(message, "probe failed"),
        other => panic!("expected failed, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn endless_loop_times_out() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let probe = env.load(|_| {}).await;
    let start = Instant::now();
    let result = probe
        .run(env.request(&json!({"mode": "loop"}), None, Duration::from_secs(1)))
        .await;
    assert!(matches!(result, Err(RunError::Timeout)), "{result:?}");
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn memory_limit_traps_the_guest_only() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let probe = env.load(|g| g.memory_mb = 64).await;
    match run(&env, &probe, json!({"mode": "alloc"}), None).await {
        Err(RunError::Failed(message)) => assert!(message.contains("trapped"), "{message}"),
        other => panic!("expected a trap, got {other:?}"),
    }
    let outputs = run(&env, &probe, json!({"mode": "report"}), None)
        .await
        .unwrap();
    assert_eq!(summary(&outputs), "ok", "the component still runs");
}

#[tokio::test(flavor = "multi_thread")]
async fn sample_access_needs_the_grant() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let denied = env.load(|_| {}).await;
    let outputs = run(&env, &denied, json!({"mode": "sample"}), None)
        .await
        .unwrap();
    assert!(summary(&outputs).contains("sample access not granted"));
    let granted = env.load(|g| g.sample = true).await;
    let outputs = run(&env, &granted, json!({"mode": "sample"}), None)
        .await
        .unwrap();
    assert_eq!(summary(&outputs), "len=10");
}

#[tokio::test(flavor = "multi_thread")]
async fn artifacts_and_drop_requests() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let probe = env.load(|_| {}).await;
    let outputs = run(&env, &probe, json!({"mode": "emit"}), None)
        .await
        .unwrap();
    assert_eq!(
        outputs,
        [Output {
            name: "child.bin".to_owned(),
            data: b"hello".to_vec(),
            json: false,
            artifact: Some(ArtifactMeta {
                relation: ArtifactRelation::Extracted,
                analyze: true,
                allow_dynamic_recursion: false,
            }),
        }]
    );
    let outputs = run(&env, &probe, json!({"mode": "drop"}), None)
        .await
        .unwrap();
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].name, "malbox.drop");
}

/// A plain-HTTP server answering every request with 200 and a body that
/// holds the secret; records each request's `X-Key` header.
async fn serve() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let base = format!(
        "http://{}",
        listener.local_addr().expect("listener address")
    );
    let keys = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&keys);
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = conn.read(&mut buf).await.expect("read request");
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                let text = String::from_utf8_lossy(&request).into_owned();
                if let Some(key) = text.lines().find_map(|l| {
                    l.strip_prefix("x-key: ")
                        .or_else(|| l.strip_prefix("X-Key: "))
                }) {
                    seen.lock().expect("lock").push(key.to_owned());
                }
                let body = format!("hello {SECRET}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                conn.write_all(response.as_bytes())
                    .await
                    .expect("write response");
            });
        }
    });
    (base, keys)
}

fn api_egress(grants: &mut Grants) {
    grants.egress = BTreeSet::from([("api.example".to_owned(), 443)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn http_fills_and_redacts_secrets() {
    if !enabled() {
        return;
    }
    let (base, keys) = serve().await;
    let env = Env::with_redirect(BTreeMap::from([("api.example".to_owned(), base)]));
    let probe = env.load(api_egress).await;
    let params = json!({"mode": "http", "url": "https://api.example/v1"});
    let outputs = run(&env, &probe, params, None).await.unwrap();
    let summary = summary(&outputs);
    assert!(summary.starts_with("status=200 "), "{summary}");
    assert!(!summary.contains(SECRET), "{summary}");
    assert!(summary.contains("[secret]"), "{summary}");
    assert_eq!(*keys.lock().unwrap(), [SECRET]);

    let params = json!({"mode": "http", "url": "https://other.example/"});
    let outputs = run(&env, &probe, params, None).await.unwrap();
    assert!(self::summary(&outputs).contains("egress denied"));
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limit_turns_into_a_transient_failure() {
    if !enabled() {
        return;
    }
    let (base, _) = serve().await;
    let env = Env::with_redirect(BTreeMap::from([("api.example".to_owned(), base)]));
    let probe = env
        .load(|g| {
            api_egress(g);
            g.rate = vec![RateLimit {
                count: 2,
                window_secs: 60,
            }];
        })
        .await;
    let params = json!({"mode": "http", "url": "https://api.example/v1"});
    for _ in 0..2 {
        run(&env, &probe, params.clone(), None).await.unwrap();
    }
    match run(&env, &probe, params, None).await {
        Err(RunError::Transient { after, reason }) => {
            assert_eq!(reason, "rate limit reached");
            assert!(after >= Duration::from_secs(1) && after <= Duration::from_secs(60));
        }
        other => panic!("expected transient, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn key_value_store_persists_across_runs() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let probe = env.load(|_| {}).await;
    let outputs = run(&env, &probe, json!({"mode": "kv", "value": "v1"}), None)
        .await
        .unwrap();
    assert_eq!(summary(&outputs), "v1");
    let outputs = run(&env, &probe, json!({"mode": "kv"}), None)
        .await
        .unwrap();
    assert_eq!(summary(&outputs), "v1");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_sockets_files_or_environment() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let probe = env.load(|_| {}).await;
    let tcp = summary(
        &run(&env, &probe, json!({"mode": "tcp"}), None)
            .await
            .unwrap(),
    );
    assert!(tcp.to_lowercase().contains("permission denied"), "{tcp}");
    let fs = summary(
        &run(&env, &probe, json!({"mode": "fs"}), None)
            .await
            .unwrap(),
    );
    assert!(fs.to_lowercase().contains("no such file"), "{fs}");
    let vars = summary(
        &run(&env, &probe, json!({"mode": "env"}), None)
            .await
            .unwrap(),
    );
    assert_eq!(vars, "0");
}

#[tokio::test(flavor = "multi_thread")]
async fn truncated_component_is_invalid() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let bytes = std::fs::read(&*PROBE).unwrap();
    let truncated = env.dir.path().join("truncated.wasm");
    std::fs::write(&truncated, &bytes[..bytes.len() / 2]).unwrap();
    let grants = Grants {
        component: truncated,
        sample: false,
        egress: BTreeSet::new(),
        secrets: Vec::new(),
        rate: Vec::new(),
        memory_mb: 64,
    };
    let result = env.runtime.load("probe", grants).await;
    assert!(
        matches!(result, Err(WasmError::InvalidComponent { .. })),
        "{result:?}"
    );
}
