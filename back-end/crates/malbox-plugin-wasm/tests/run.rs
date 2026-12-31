//! The probe component (`tests/fixtures/probe`) run through the host.
//! Gated on `MALBOX_TEST_WASM=1`; needs the `wasm32-wasip2` target.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use malbox_plugin_core::artifact::{ArtifactMeta, ArtifactRelation};
use malbox_plugin_core::failure::FailureCode;
use malbox_plugin_core::job_config;
use malbox_plugin_core::manifest::{ConnectorConfig, RateLimit};
use malbox_plugin_core::report::{
    ReportBuilder, ReportEntry, ReportError, ReportReader, TaskSummary,
};
use malbox_plugin_wasm::{
    Component, Grants, MemoryStore, Output, OutputLimits, RunError, RunRequest, Runtime, WasmError,
    WasmSettings,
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

/// Build the fixture crate `name` for `wasm32-wasip2` (a no-op when fresh)
/// and return the path of its component `file`.
fn build_fixture(name: &str, file: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    let status = Command::new(env!("CARGO"))
        .args([
            "build",
            "--locked",
            "--quiet",
            "--release",
            "--target",
            "wasm32-wasip2",
            "--manifest-path",
        ])
        .arg(dir.join("Cargo.toml"))
        .status()
        .expect("run cargo");
    assert!(status.success(), "building the {name} component failed");
    dir.join("target/wasm32-wasip2/release").join(file)
}

/// The probe component, built once per test process.
static PROBE: LazyLock<PathBuf> =
    LazyLock::new(|| build_fixture("probe", "malbox_wasm_probe.wasm"));

/// The connector probe component, built once per test process.
static CONNECTOR_PROBE: LazyLock<PathBuf> =
    LazyLock::new(|| build_fixture("connector-probe", "malbox_connector_probe.wasm"));

/// The plugin API 3.0 component, built once per test process.
static LEGACY_PROBE: LazyLock<PathBuf> =
    LazyLock::new(|| build_fixture("legacy-probe", "malbox_legacy_probe.wasm"));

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
            connector: None,
        };
        configure(&mut grants);
        self.runtime
            .load("probe", grants)
            .await
            .expect("load probe")
    }

    /// The connector probe serving `connector`'s trigger.
    async fn load_connector(&self, connector: ConnectorConfig) -> Component {
        let grants = connector_grants(CONNECTOR_PROBE.clone(), Some(connector));
        self.runtime
            .load("connector-probe", grants)
            .await
            .expect("load connector probe")
    }

    /// A request carrying `config` on top of the usual job config.
    fn connector_request(&self, config: &[(&str, String)]) -> RunRequest {
        let mut req = self.request(&json!({}), None, Duration::from_secs(30));
        for (key, value) in config {
            req.config.insert((*key).to_owned(), value.clone());
        }
        req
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
            reports: None,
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
    let report: malbox_plugin_core::report::Report =
        serde_json::from_slice(&report.data).expect("a valid report");
    report.summary.unwrap_or_default()
}

/// Grants with nothing granted, for `component` serving `connector`.
fn connector_grants(component: PathBuf, connector: Option<ConnectorConfig>) -> Grants {
    Grants {
        component,
        sample: false,
        egress: BTreeSet::new(),
        secrets: Vec::new(),
        rate: Vec::new(),
        memory_mb: 64,
        connector,
    }
}

/// The single report among `outputs`.
fn report(outputs: &[Output]) -> malbox_plugin_core::report::Report {
    let [output] = outputs else {
        panic!("expected one output, got {outputs:?}");
    };
    assert_eq!(output.name, "report", "the only output is the report");
    serde_json::from_slice(&output.data).expect("a valid report")
}

#[tokio::test(flavor = "multi_thread")]
async fn connector_gets_the_artifact() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let connector = env
        .load_connector(ConnectorConfig::Artifact { max_depth: None })
        .await;
    let outputs = connector.run(env.connector_request(&[])).await.unwrap();
    assert_eq!(summary(&outputs), format!("artifact:{}", "ab".repeat(32)));
}

#[tokio::test(flavor = "multi_thread")]
async fn connector_indicators_answer_each_indicator() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let connector = env
        .load_connector(ConnectorConfig::Indicator {
            kinds: vec!["network.domain".to_owned()],
            ttl_secs: 86_400,
            ttl_missing_secs: 21_600,
        })
        .await;
    let indicators = json!([
        {"kind": "network.domain", "value": "evil.example"},
        {"kind": "network.domain", "value": "unknown.example"},
    ]);
    let outputs = connector
        .run(env.connector_request(&[(job_config::INDICATORS, indicators.to_string())]))
        .await
        .unwrap();
    let [output] = outputs.as_slice() else {
        panic!("expected one output, got {outputs:?}");
    };
    assert_eq!(output.name, malbox_plugin_core::ANSWERS_RESULT_NAME);
    let answers: malbox_plugin_core::report::Answers =
        serde_json::from_slice(&output.data).expect("valid answers");
    assert_eq!(answers.retry, None);
    let [evil, unknown] = answers.answers.as_slice() else {
        panic!("expected two answers, got {answers:?}");
    };
    assert_eq!(evil.indicator.value, "evil.example");
    let malbox_plugin_core::report::Answer::Found { enrichment } = &evil.answer else {
        panic!("expected found, got {:?}", evil.answer);
    };
    assert_eq!(
        enrichment.classification,
        Some(malbox_plugin_core::report::Classification::Malicious)
    );
    assert_eq!(enrichment.score, Some(80));
    assert_eq!(unknown.indicator.value, "unknown.example");
    assert_eq!(unknown.answer, malbox_plugin_core::report::Answer::NotFound);
}

/// One report, id 3, whose summary is `upstream`.
#[derive(Debug)]
struct FakeReports;

#[async_trait::async_trait]
impl ReportReader for FakeReports {
    async fn index(&self) -> Result<Vec<ReportEntry>, ReportError> {
        let mut entry = ReportEntry::default();
        entry.id = 3;
        entry.plugin = "pe".into();
        entry.version = "1.0.0".into();
        Ok(vec![entry])
    }

    async fn report(&self, id: i32) -> Result<String, ReportError> {
        if id != 3 {
            return Err(ReportError::NotFound(id));
        }
        let report = ReportBuilder::new("pe", "1.0.0")
            .summary("upstream")
            .build();
        Ok(serde_json::to_string(&report).expect("encode report"))
    }
}

/// A task connector request for task 7.
fn task_request(env: &Env, reports: Option<Arc<dyn ReportReader>>) -> RunRequest {
    let summary_json = serde_json::to_string(&TaskSummary {
        task_id: 7,
        target: "sample.exe".to_owned(),
        sha256: "ab".repeat(32),
        ..TaskSummary::default()
    })
    .expect("encode task summary");
    let mut req = env.connector_request(&[(job_config::TASK_SUMMARY, summary_json)]);
    req.reports = reports;
    req
}

#[tokio::test(flavor = "multi_thread")]
async fn task_connector_reads_reports() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let connector = env.load_connector(ConnectorConfig::Task {}).await;
    let outputs = connector
        .run(task_request(&env, Some(Arc::new(FakeReports))))
        .await
        .unwrap();
    let report = report(&outputs);
    assert_eq!(report.summary.as_deref(), Some("task:7:1:upstream"));
}

#[tokio::test(flavor = "multi_thread")]
async fn task_connector_without_reader_fails() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let connector = env.load_connector(ConnectorConfig::Task {}).await;
    match connector.run(task_request(&env, None)).await {
        Err(RunError::Failed(_, message)) => assert!(
            message.contains("only available to task connectors"),
            "{message}"
        ),
        other => panic!("expected a failure, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fetch_returns_the_sample_or_nothing() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let connector = env
        .load_connector(ConnectorConfig::Fetch { priority: 0 })
        .await;
    let outputs = connector
        .run(env.connector_request(&[(job_config::FETCH_HASH, "ab".repeat(32))]))
        .await
        .unwrap();
    assert_eq!(
        outputs,
        [Output {
            name: "malbox.sample".to_owned(),
            data: b"sample-bytes".to_vec(),
            json: false,
            artifact: None,
        }]
    );
    let outputs = connector
        .run(env.connector_request(&[(job_config::FETCH_HASH, "00".repeat(32))]))
        .await
        .unwrap();
    assert_eq!(outputs, [], "a missing sample is no output");
}

#[tokio::test(flavor = "multi_thread")]
async fn worlds_do_not_mix() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let plugin_as_connector = env
        .runtime
        .load(
            "probe",
            connector_grants(PROBE.clone(), Some(ConnectorConfig::Task {})),
        )
        .await;
    assert!(
        matches!(plugin_as_connector, Err(WasmError::InvalidComponent { .. })),
        "{plugin_as_connector:?}"
    );
    let connector_as_plugin = env
        .runtime
        .load(
            "connector-probe",
            connector_grants(CONNECTOR_PROBE.clone(), None),
        )
        .await;
    assert!(
        matches!(connector_as_plugin, Err(WasmError::InvalidComponent { .. })),
        "{connector_as_plugin:?}"
    );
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
    for (params, code, message) in [
        (
            json!({"mode": "fail"}),
            FailureCode::PluginError,
            "probe failed",
        ),
        (
            json!({"mode": "fail-coded"}),
            FailureCode::ToolFailed,
            "probe tool failed",
        ),
        (
            json!({"mode": "fail-after-recovery"}),
            FailureCode::PluginError,
            "probe failed",
        ),
        (
            json!({}),
            FailureCode::Configuration,
            "invalid parameters: missing field `mode`",
        ),
    ] {
        assert_failed(run(&env, &probe, params, None).await, code, message);
    }
}

/// `result` is a failure with `code` whose message starts with `message`.
fn assert_failed(result: Result<Vec<Output>, RunError>, code: FailureCode, message: &str) {
    match result {
        Err(RunError::Failed(got, text)) => {
            assert_eq!(got, code, "{text}");
            assert!(text.starts_with(message), "{text}");
        }
        other => panic!("expected failed, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unset_secret_or_missing_egress_is_a_configuration_failure() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let params = json!({"mode": "http-fail", "url": "https://api.example/"});
    let configure = |g: &mut Grants| {
        api_egress(g);
        g.secrets.push("unset".to_owned());
    };
    let probe = env.load(configure).await;
    assert_failed(
        run(&env, &probe, params.clone(), None).await,
        FailureCode::Configuration,
        "secret unset is not set",
    );
    let probe = env.load(|_| {}).await;
    assert_failed(
        run(&env, &probe, params, None).await,
        FailureCode::Configuration,
        "no egress granted",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_component_built_against_api_3_0_still_runs() {
    if !enabled() {
        return;
    }
    let env = Env::new();
    let legacy = env
        .load(|g| {
            g.component.clone_from(&LEGACY_PROBE);
            api_egress(g);
            g.secrets.push("unset".to_owned());
        })
        .await;
    assert_failed(
        run(&env, &legacy, json!({"mode": "own"}), None).await,
        FailureCode::PluginError,
        "legacy failed",
    );
    assert_failed(
        run(&env, &legacy, json!({}), None).await,
        FailureCode::Configuration,
        "secret unset is not set",
    );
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
        Err(RunError::Failed(code, message)) => {
            assert_eq!(code, FailureCode::ResourceLimit, "{message}");
            assert!(message.contains("trapped"), "{message}");
        }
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
        connector: None,
    };
    let result = env.runtime.load("probe", grants).await;
    assert!(
        matches!(result, Err(WasmError::InvalidComponent { .. })),
        "{result:?}"
    );
}
