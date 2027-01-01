//! Orchestrator end-to-end against a real Postgres, with fake runners.
//!
//! Gated on `MALBOX_TEST_DATABASE_URL` (an admin URL); each test creates and
//! drops its own `malbox_test_{uuid}` database.

#![expect(clippy::unwrap_used, reason = "test code: failures should panic")]
#![expect(
    clippy::print_stdout,
    reason = "test harness reports skipped database tests on stdout"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use malbox_config::OrchestrationConfig;
use malbox_database::outcome::{
    CancelCause, DetonationEnd, DropReason, ErrorCode, SkipReason, StopReason,
};
use malbox_database::repositories::artifacts::{self, TaskArtifact};
use malbox_database::repositories::job_logs;
use malbox_database::repositories::jobs::{self, Job, NewJob};
use malbox_database::repositories::machinery::MachinePlatform;
use malbox_database::repositories::plugin_reports::{self, DbClassification};
use malbox_database::repositories::samples::{self, Sample};
use malbox_database::repositories::tasks::{self, Task, TaskState, TaskVisibility};
use malbox_file_identification::{Identification, Identify, IdentifyTrace};
use malbox_plugin_core::artifact::{ArtifactMeta, ArtifactRelation};
use malbox_plugin_core::job_config;
use malbox_plugin_core::manifest::{ConnectorConfig, Stage};
use malbox_plugin_core::report::{Classification, Gap, GapCode, ReportBuilder, ReportEntry};
use malbox_plugin_manager::manager::handle::{OutputFormat, PluginOutput, TaskProgress};
use malbox_scheduler::fetch::FetchError;
use malbox_scheduler::gaps::{TaskGap, TaskGapCause, task_gaps};
use malbox_scheduler::routing::anchored;
use malbox_scheduler::{
    AcquireResult, AnalyzerSpec, ArtifactAction, ArtifactMatch, ArtifactRule, CacheUse,
    ChildDetonate, DescendantPolicy, DetonationJobRequest, DetonationProfile, DetonationRun,
    DetonationRunner, GuestLogCapture, HostJobRequest, HostJobRunner, JobRunError, Lease,
    LiveEvent, NewSubmission, OrchestratorCore, OrchestratorHandle, PluginOutputs, RoutingTable,
    SubmissionParams, create_task, start_with_runners,
};
use malbox_utils::{BlobStore, hashing};
use serde_json::json;
use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[path = "../src/testdb.rs"]
mod testdb;
use testdb::TestDb;

// ----- fakes ----------------------------------------------------------------

/// Types files by their name's extension.
struct FakeIdentify;

impl Identify for FakeIdentify {
    fn identify(&self, _data: &[u8], name: Option<&str>) -> Identification {
        let ext = name.and_then(|n| n.rsplit_once('.')).map(|(_, e)| e);
        let (artifact_type, mime) = match ext {
            Some("zip") => ("archive/zip", "application/zip"),
            Some("exe") => ("executable/windows/pe32", "application/x-dosexec"),
            Some("sh") => ("code/shell", "text/x-shellscript"),
            Some("pcap") => ("network/pcap", "application/vnd.tcpdump.pcap"),
            _ => ("text/plain", "text/plain"),
        };
        Identification {
            artifact_type: artifact_type.into(),
            mime: mime.into(),
            description: format!("fake {artifact_type}"),
            trace: IdentifyTrace::default(),
        }
    }

    fn canonical_extension(&self, _artifact_type: &str, _mime: &str) -> Option<String> {
        None
    }
}

enum Reply {
    Outputs(Vec<PluginOutput>),
    Fail(JobRunError),
    /// Run until cancelled.
    Block,
    /// Report these progress values in a burst, then finish without outputs.
    Progress(Vec<f64>),
}

type HostScript = dyn Fn(&str, &str, u32) -> Reply + Send + Sync;
/// What one run read through its report reader: the index and every report
/// in it, or `None` when it had no reader.
type ReportReads = Option<(Vec<ReportEntry>, Vec<serde_json::Value>)>;
type FetchScript = dyn Fn(&str, &str) -> Result<Option<Vec<u8>>, JobRunError> + Send + Sync;

/// Scripted host runner: `script(analyzer, artifact name, call index)`,
/// and `fetch(connector, hash)` for fetch connectors.
struct FakeHostRunner {
    script: Box<HostScript>,
    fetch: Option<Box<FetchScript>>,
    calls: Mutex<HashMap<(String, String), u32>>,
    /// The job config of every run, in call order.
    configs: Mutex<Vec<HashMap<String, String>>>,
    /// Fetch connectors asked, in call order.
    fetches: Mutex<Vec<String>>,
    /// What every run read through its report reader, in call order.
    reads: Mutex<Vec<(String, ReportReads)>>,
}

impl FakeHostRunner {
    fn new(script: impl Fn(&str, &str, u32) -> Reply + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            script: Box::new(script),
            fetch: None,
            calls: Mutex::default(),
            configs: Mutex::default(),
            fetches: Mutex::default(),
            reads: Mutex::default(),
        })
    }

    /// A runner that only fetches, with `fetch(connector, hash)`.
    fn fetching(
        fetch: impl Fn(&str, &str) -> Result<Option<Vec<u8>>, JobRunError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            script: Box::new(|_, _, _| Reply::Outputs(vec![])),
            fetch: Some(Box::new(fetch)),
            calls: Mutex::default(),
            configs: Mutex::default(),
            fetches: Mutex::default(),
            reads: Mutex::default(),
        })
    }

    fn calls(&self, analyzer: &str, name: &str) -> u32 {
        self.calls
            .lock()
            .unwrap()
            .get(&(analyzer.to_string(), name.to_string()))
            .copied()
            .unwrap_or(0)
    }
}

#[async_trait]
impl HostJobRunner for FakeHostRunner {
    async fn run(
        &self,
        req: HostJobRequest,
        cancel: CancellationToken,
    ) -> Result<Vec<PluginOutput>, JobRunError> {
        let name = req.config[job_config::ARTIFACT_NAME].clone();
        self.configs.lock().unwrap().push(req.config.clone());
        let reads = match &req.reports {
            Some(reader) => {
                let index = reader.index().await.unwrap();
                let mut reports = Vec::new();
                for entry in &index {
                    let json = reader.report(entry.id).await.unwrap();
                    reports.push(serde_json::from_str(&json).unwrap());
                }
                Some((index, reports))
            }
            None => None,
        };
        self.reads
            .lock()
            .unwrap()
            .push((req.spec.name.clone(), reads));
        let n = {
            let mut calls = self.calls.lock().unwrap();
            let c = calls
                .entry((req.spec.name.clone(), name.clone()))
                .or_default();
            *c += 1;
            *c - 1
        };
        match (self.script)(&req.spec.name, &name, n) {
            Reply::Outputs(o) => Ok(o),
            Reply::Fail(e) => Err(e),
            Reply::Block => {
                cancel.cancelled().await;
                Err(JobRunError::Canceled)
            }
            Reply::Progress(steps) => {
                for progress in steps {
                    req.progress.report(
                        &req.spec.name,
                        TaskProgress {
                            progress,
                            message: format!("step {progress}"),
                        },
                    );
                }
                Ok(vec![])
            }
        }
    }

    async fn fetch(
        &self,
        spec: &AnalyzerSpec,
        config: HashMap<String, String>,
    ) -> Result<Option<Vec<u8>>, JobRunError> {
        self.fetches.lock().unwrap().push(spec.name.clone());
        match &self.fetch {
            Some(fetch) => fetch(&spec.name, &config[job_config::FETCH_HASH]),
            None => Ok(None),
        }
    }

    async fn enrich(
        &self,
        spec: &AnalyzerSpec,
        config: HashMap<String, String>,
        _cancel: CancellationToken,
    ) -> Result<Vec<PluginOutput>, JobRunError> {
        self.configs.lock().unwrap().push(config);
        let n = {
            let mut calls = self.calls.lock().unwrap();
            let c = calls
                .entry((spec.name.clone(), "lookup".to_owned()))
                .or_default();
            *c += 1;
            *c - 1
        };
        match (self.script)(&spec.name, "lookup", n) {
            Reply::Outputs(o) => Ok(o),
            Reply::Fail(e) => Err(e),
            Reply::Block | Reply::Progress(_) => Ok(vec![]),
        }
    }
}

type DetonationScript = dyn Fn(&str) -> Vec<PluginOutputs> + Send + Sync;

/// In-memory machine slots with scripted per-plugin outputs:
/// `script(artifact name)`.
struct FakeDetonationRunner {
    lease: Option<Lease>,
    free: Mutex<usize>,
    unserviceable: Option<String>,
    script: Box<DetonationScript>,
    runs: Mutex<Vec<String>>,
    /// `(artifact name, companion guest paths)` per run.
    companions: Mutex<Vec<(String, Vec<String>)>>,
    /// Guest logs the next run returns.
    guest_logs: Mutex<Vec<GuestLogCapture>>,
    /// When set, a run lasts until its job is canceled, and its observation
    /// ends for this reason.
    until_canceled: Mutex<Option<StopReason>>,
}

impl FakeDetonationRunner {
    fn idle() -> Self {
        Self {
            lease: None,
            free: Mutex::new(0),
            unserviceable: None,
            script: Box::new(|_| Vec::new()),
            runs: Mutex::default(),
            companions: Mutex::default(),
            guest_logs: Mutex::default(),
            until_canceled: Mutex::default(),
        }
    }

    /// Never called: for tests without detonation profiles.
    fn none() -> Arc<Self> {
        Arc::new(Self::idle())
    }

    fn unserviceable(message: &str) -> Arc<Self> {
        Arc::new(Self {
            unserviceable: Some(message.to_string()),
            ..Self::idle()
        })
    }

    fn slots(
        lease: Lease,
        slots: usize,
        script: impl Fn(&str) -> Vec<PluginOutputs> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            lease: Some(lease),
            free: Mutex::new(slots),
            unserviceable: None,
            script: Box::new(script),
            runs: Mutex::default(),
            companions: Mutex::default(),
            guest_logs: Mutex::default(),
            until_canceled: Mutex::default(),
        })
    }

    fn runs(&self) -> Vec<String> {
        self.runs.lock().unwrap().clone()
    }

    fn set_guest_logs(&self, logs: Vec<GuestLogCapture>) {
        *self.guest_logs.lock().unwrap() = logs;
    }

    /// Companion guest paths staged for `name`'s last detonation.
    fn companions_of(&self, name: &str) -> Option<Vec<String>> {
        self.companions
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, c)| c.clone())
    }
}

#[async_trait]
impl DetonationRunner for FakeDetonationRunner {
    async fn acquire(
        &self,
        _request: &malbox_scheduler::DetonationRequest,
        _task_id: i32,
    ) -> AcquireResult {
        if let Some(m) = &self.unserviceable {
            return AcquireResult::Unserviceable(m.clone());
        }
        let mut free = self.free.lock().unwrap();
        match &self.lease {
            Some(lease) if *free > 0 => {
                *free -= 1;
                AcquireResult::Acquired(lease.clone())
            }
            _ => AcquireResult::Busy,
        }
    }

    async fn abandon(&self, _lease: Lease) {
        *self.free.lock().unwrap() += 1;
    }

    async fn run(
        &self,
        _lease: Lease,
        req: DetonationJobRequest,
        cancel: CancellationToken,
    ) -> DetonationRun {
        let name = req.base_config[job_config::ARTIFACT_NAME].clone();
        self.runs.lock().unwrap().push(name.clone());
        self.companions.lock().unwrap().push((
            name.clone(),
            req.companions
                .iter()
                .map(|c| c.guest_path.clone())
                .collect(),
        ));
        let mut end = OBSERVED;
        let until_canceled = *self.until_canceled.lock().unwrap();
        if let Some(reason) = until_canceled {
            cancel.cancelled().await;
            end.reason = reason;
        }
        let out = (self.script)(&name);
        *self.free.lock().unwrap() += 1;
        DetonationRun {
            result: Ok(out),
            guest_logs: std::mem::take(&mut *self.guest_logs.lock().unwrap()),
            gaps: vec![],
            end: Some(end),
        }
    }
}

/// How a fake detonation ends.
const OBSERVED: DetonationEnd = DetonationEnd {
    reason: StopReason::Timeout,
    observed_secs: 9,
    window_secs: 10,
    sample_running: Some(true),
};

// ----- outputs and routing ----------------------------------------------------

fn artifact(name: &str, data: &[u8], relation: ArtifactRelation) -> PluginOutput {
    PluginOutput {
        result_name: name.to_string(),
        data: data.to_vec(),
        format: OutputFormat::Bytes,
        artifact: Some(ArtifactMeta {
            relation,
            analyze: relation.default_analyze(),
            allow_dynamic_recursion: false,
        }),
        log: false,
    }
}

fn report(plugin: &str, labels: &[&str]) -> PluginOutput {
    let body = json!({
        "schema_version": malbox_plugin_core::report::SCHEMA_VERSION,
        "plugin": {"id": plugin, "version": "1.0.0"},
        "verdict": {"classification": "unknown", "labels": labels},
    });
    PluginOutput {
        result_name: "report".into(),
        data: serde_json::to_vec(&body).unwrap(),
        format: OutputFormat::Json,
        artifact: None,
        log: false,
    }
}

/// A report declaring `gap`.
fn gap_report(plugin: &str, gap: Gap) -> PluginOutput {
    PluginOutput {
        result_name: "report".into(),
        data: serde_json::to_vec(&ReportBuilder::new(plugin, "1.0.0").gap(gap).build()).unwrap(),
        format: OutputFormat::Json,
        artifact: None,
        log: false,
    }
}

/// A report without a verdict carrying `indicators` as `(kind, value)`.
fn ioc_report(plugin: &str, indicators: &[(&str, &str)]) -> PluginOutput {
    let indicators: Vec<_> = indicators
        .iter()
        .map(|(kind, value)| json!({"kind": kind, "value": value}))
        .collect();
    let body = json!({
        "schema_version": malbox_plugin_core::report::SCHEMA_VERSION,
        "plugin": {"id": plugin, "version": "1.0.0"},
        "indicators": indicators,
    });
    PluginOutput {
        result_name: "report".into(),
        data: serde_json::to_vec(&body).unwrap(),
        format: OutputFormat::Json,
        artifact: None,
        log: false,
    }
}

fn deferral(state: &str, after_secs: u64) -> PluginOutput {
    PluginOutput {
        result_name: malbox_plugin_core::DEFER_RESULT_NAME.into(),
        data: serde_json::to_vec(&json!({"state": state, "after_secs": after_secs})).unwrap(),
        format: OutputFormat::Json,
        artifact: None,
        log: false,
    }
}

fn shared(value: &serde_json::Value) -> PluginOutput {
    PluginOutput {
        result_name: "malbox.shared".into(),
        data: serde_json::to_vec(value).unwrap(),
        format: OutputFormat::Json,
        artifact: None,
        log: false,
    }
}

fn log_output(name: &str, data: &[u8], format: OutputFormat) -> PluginOutput {
    PluginOutput {
        result_name: name.to_string(),
        data: data.to_vec(),
        format,
        artifact: None,
        log: true,
    }
}

fn spec(name: &str, stage: Stage, accepts: &str) -> AnalyzerSpec {
    AnalyzerSpec {
        name: name.into(),
        version: "1.0.0".into(),
        fingerprint: "fp-1".into(),
        stage,
        category: stage.as_str().into(),
        accepts: anchored(accepts).unwrap(),
        rejects: None,
        sources_exclude: vec![],
        timeout: Duration::from_secs(30),
        cacheable: true,
        recursion_prevention: vec![],
        uses_indicators: false,
        monitored_keys: vec![],
        parameters: BTreeMap::new(),
        connector: None,
    }
}

fn profile(name: &str, accepts: &str) -> DetonationProfile {
    DetonationProfile {
        name: name.into(),
        accepts: anchored(accepts).unwrap(),
        platform: MachinePlatform::Linux,
        arch: None,
        snapshot: None,
        tags: vec![],
        guest_plugins: vec!["mon".into()],
        timeout: Duration::from_secs(10),
        plugins: vec![],
        route: None,
    }
}

fn routing(analyzers: Vec<AnalyzerSpec>, profiles: Vec<DetonationProfile>) -> RoutingTable {
    RoutingTable::new(
        analyzers,
        BTreeMap::from([("mon".to_string(), BTreeMap::new())]),
        profiles,
    )
}

fn mon(outputs: Vec<PluginOutput>) -> Vec<PluginOutputs> {
    vec![PluginOutputs {
        plugin: "mon".into(),
        result: Ok(outputs),
    }]
}

// ----- environment --------------------------------------------------------------

struct Env {
    db: TestDb,
    _dir: tempfile::TempDir,
    core: OrchestratorCore,
}

struct Running {
    handle: OrchestratorHandle,
    join: JoinHandle<()>,
    token: CancellationToken,
}

impl Env {
    async fn new(adjust: impl FnOnce(&mut OrchestrationConfig)) -> Option<Self> {
        let db = TestDb::create().await?;
        let dir = tempfile::tempdir().expect("tempdir");
        let mut settings = OrchestrationConfig {
            retry_backoff_secs: 0,
            detonation_decision_window_secs: 1,
            ..Default::default()
        };
        adjust(&mut settings);
        let core = OrchestratorCore {
            db: db.pool.clone(),
            blobs: Arc::new(BlobStore::local(dir.path()).expect("blob store")),
            settings: Arc::new(settings),
            network: Arc::default(),
            network_ca: None,
            identifier: Arc::new(FakeIdentify),
            events: Arc::new(()),
            guest: Arc::new(malbox_config::GuestConfig::default()),
        };
        Some(Self {
            db,
            _dir: dir,
            core,
        })
    }

    fn pool(&self) -> &PgPool {
        &self.db.pool
    }

    async fn start(
        &self,
        routing: RoutingTable,
        host: Arc<FakeHostRunner>,
        detonation: Arc<FakeDetonationRunner>,
    ) -> Running {
        let token = CancellationToken::new();
        let (handle, join) = start_with_runners(
            self.core.clone(),
            Arc::new(routing),
            host,
            detonation,
            token.clone(),
        )
        .await
        .expect("start orchestrator");
        Running {
            handle,
            join,
            token,
        }
    }

    /// `insert_sample` + `create_task`, without submitting.
    async fn create(
        &self,
        data: &[u8],
        name: &str,
        params: SubmissionParams,
    ) -> (Task, TaskArtifact) {
        self.create_on(data, name, params, None).await
    }

    /// [`Env::create`], detonating on `machine_id` when given.
    async fn create_on(
        &self,
        data: &[u8],
        name: &str,
        params: SubmissionParams,
        machine_id: Option<i32>,
    ) -> (Task, TaskArtifact) {
        let sha256 = hashing::get_sha256(data);
        self.core
            .blobs
            .put_sample(&sha256, bytes::Bytes::copy_from_slice(data))
            .await
            .expect("store sample");
        let sample = samples::insert_sample(
            self.pool(),
            Sample {
                file_size: i64::try_from(data.len()).expect("test sample fits in i64"),
                file_type: "fake".into(),
                md5: hashing::get_md5(data),
                crc32: hashing::get_crc32(data),
                sha1: hashing::get_sha1(data),
                sha256,
                sha512: hashing::get_sha512(data),
                ssdeep: "not-available".into(),
            },
        )
        .await
        .expect("insert sample");
        create_task(
            &self.core,
            NewSubmission {
                sample,
                identification: FakeIdentify.identify(data, Some(name)),
                target: name.into(),
                plugins: vec![],
                excluded_plugins: vec![],
                timeout: 60,
                priority: 1,
                platform: None,
                snapshot_id: None,
                machine_id,
                owner: None,
                visibility: TaskVisibility::Instance,
                tags: None,
                params,
                parent_task_id: None,
            },
        )
        .await
        .expect("create task")
    }

    async fn submit(
        &self,
        run: &Running,
        data: &[u8],
        name: &str,
        params: SubmissionParams,
    ) -> i32 {
        let (task, _) = self.create(data, name, params).await;
        run.handle.submit(task.id);
        task.id
    }

    /// [`Env::submit`] with an explicit machine.
    async fn submit_on(&self, run: &Running, data: &[u8], name: &str, machine_id: i32) -> i32 {
        let (task, _) = self
            .create_on(data, name, SubmissionParams::default(), Some(machine_id))
            .await;
        run.handle.submit(task.id);
        task.id
    }

    /// Seed a ready machine with one snapshot so leases satisfy foreign keys.
    async fn seed_machine(&self) -> Lease {
        let machine_id: i32 = sqlx::query_scalar(
            "insert into machines (name, arch, platform, status) \
             values ('m1', 'x64', 'linux', 'ready') returning id",
        )
        .fetch_one(self.pool())
        .await
        .expect("insert machine");
        let snapshot_id: Uuid = sqlx::query_scalar(
            "insert into machine_snapshots (machine_id, name, provider_snapshot_id, guest_plugins, is_active) \
             values ($1, 's1', 's1', '[\"mon\"]', true) returning id",
        )
        .bind(machine_id)
        .fetch_one(self.pool())
        .await
        .expect("insert snapshot");
        Lease {
            machine_id,
            snapshot_id,
        }
    }

    async fn wait_terminal(&self, task_id: i32) -> Task {
        for _ in 0..300 {
            let task = tasks::fetch_task(self.pool(), task_id)
                .await
                .unwrap()
                .unwrap();
            if task.status.is_terminal() {
                return task;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let jobs = jobs::fetch_task_jobs(self.pool(), task_id).await.unwrap();
        let states: Vec<_> = jobs
            .iter()
            .map(|j| (j.analyzer.clone(), j.artifact_id, j.state.clone()))
            .collect();
        panic!("task {task_id} did not finish within 30s; jobs: {states:?}");
    }

    async fn finish(self, run: Running) {
        run.token.cancel();
        run.join.await.expect("orchestrator join");
        self.db.drop().await;
    }

    /// Artifacts keyed by name: earliest incoming edge name, `"root"` for the root.
    async fn artifacts(&self, task_id: i32) -> HashMap<String, TaskArtifact> {
        let all = artifacts::fetch_task_artifacts(self.pool(), task_id)
            .await
            .unwrap();
        let edges = artifacts::fetch_task_edges(self.pool(), task_id)
            .await
            .unwrap();
        all.into_iter()
            .map(|a| {
                let name = edges
                    .iter()
                    .filter(|e| e.child_artifact_id == a.id && e.parent_artifact_id != a.id)
                    .min_by_key(|e| e.created_on)
                    .and_then(|e| e.name.clone())
                    .unwrap_or_else(|| "root".into());
                (name, a)
            })
            .collect()
    }

    async fn jobs(&self, task_id: i32) -> Vec<Job> {
        jobs::fetch_task_jobs(self.pool(), task_id).await.unwrap()
    }

    /// What the task's results are missing.
    async fn gaps(&self, task_id: i32) -> Vec<TaskGap> {
        let artifacts = artifacts::fetch_task_artifacts(self.pool(), task_id)
            .await
            .unwrap();
        task_gaps(&artifacts, &self.jobs(task_id).await)
    }
}

fn jobs_on<'a>(jobs: &'a [Job], artifact: &TaskArtifact) -> Vec<&'a Job> {
    jobs.iter()
        .filter(|j| j.artifact_id == artifact.id)
        .collect()
}

fn job<'a>(jobs: &'a [Job], artifact: &TaskArtifact, analyzer: &str) -> &'a Job {
    jobs.iter()
        .find(|j| j.artifact_id == artifact.id && j.analyzer == analyzer)
        .unwrap_or_else(|| panic!("no {analyzer} job on artifact {}", artifact.id))
}

fn zip_routing() -> RoutingTable {
    routing(
        vec![
            spec("extractor", Stage::Extract, "archive/zip"),
            spec("pe", Stage::Static, "executable/.*"),
        ],
        vec![],
    )
}

fn extract_two(analyzer: &str, name: &str, _n: u32) -> Reply {
    if analyzer == "extractor" && name == "a.zip" {
        Reply::Outputs(vec![
            artifact("x.exe", b"MZ x", ArtifactRelation::Extracted),
            artifact("y.txt", b"hello", ArtifactRelation::Extracted),
        ])
    } else {
        Reply::Outputs(vec![])
    }
}

const ZIP: &[u8] = b"PK zip root";

// ----- tests ------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zip_children_are_analysed() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let run = env
        .start(
            zip_routing(),
            FakeHostRunner::new(extract_two),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    assert_eq!(task.artifact_count, 3);
    let arts = env.artifacts(task_id).await;
    let (x, y) = (&arts["x.exe"], &arts["y.txt"]);
    assert_eq!((x.depth, y.depth), (1, 1));
    assert!(x.analyze && y.analyze);

    let jobs = env.jobs(task_id).await;
    let pe: Vec<_> = jobs.iter().filter(|j| j.analyzer == "pe").collect();
    assert_eq!(pe.len(), 1);
    assert_eq!(pe[0].artifact_id, x.id);

    let edges = artifacts::fetch_task_edges(env.pool(), task_id)
        .await
        .unwrap();
    assert_eq!(edges.len(), 2);
    for e in &edges {
        assert_eq!(e.relation, "extracted");
        assert_eq!(e.source_plugin.as_deref(), Some("extractor"));
        assert_eq!(e.parent_artifact_id, arts["root"].id);
    }
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn depth_limit_drops() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, name, _| {
        if analyzer == "extractor" {
            Reply::Outputs(vec![artifact(
                &format!("in-{name}"),
                format!("zip:{name}").as_bytes(),
                ArtifactRelation::Extracted,
            )])
        } else {
            Reply::Outputs(vec![])
        }
    });
    let run = env
        .start(zip_routing(), host, FakeDetonationRunner::none())
        .await;
    let params = SubmissionParams {
        max_depth: Some(2),
        ..Default::default()
    };
    let task_id = env.submit(&run, ZIP, "a.zip", params).await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    assert!(task.partial);
    let arts = env.artifacts(task_id).await;
    let level1 = &arts["in-a.zip"];
    assert!(level1.analyze);
    assert_eq!(level1.depth, 1);
    let level2 = &arts["in-in-a.zip"];
    assert_eq!(level2.depth, 2);
    assert_eq!(level2.state, "dropped");
    assert_eq!(level2.drop_reason, Some(DropReason::MaxDepth));
    assert!(!level2.analyze);
    assert_eq!(arts.len(), 3);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn self_extraction_breaks_loop() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, _| {
        if analyzer == "extractor" {
            Reply::Outputs(vec![artifact("copy.zip", ZIP, ArtifactRelation::Extracted)])
        } else {
            Reply::Outputs(vec![])
        }
    });
    let run = env
        .start(
            zip_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    let all = artifacts::fetch_task_artifacts(env.pool(), task_id)
        .await
        .unwrap();
    assert_eq!(all.len(), 1);
    let edges = artifacts::fetch_task_edges(env.pool(), task_id)
        .await
        .unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].parent_artifact_id, all[0].id);
    assert_eq!(edges[0].child_artifact_id, all[0].id);
    assert_eq!(host.calls("extractor", "a.zip"), 1);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retried_detonation_admits_only_the_successful_capture() {
    let Some(env) = Env::new(|c| c.max_attempts = 2).await else {
        return;
    };
    let lease = env.seed_machine().await;
    let host = FakeHostRunner::new(|_, _, _| Reply::Outputs(vec![]));
    let first = std::sync::atomic::AtomicBool::new(true);
    let runner = FakeDetonationRunner::slots(lease, 1, move |_| {
        let retry = first.swap(false, std::sync::atomic::Ordering::Relaxed);
        let payload = if retry { b"first" } else { b"final" };
        vec![
            PluginOutputs {
                plugin: "malbox.detonation".into(),
                result: Ok(vec![
                    report("malbox.detonation", &[]),
                    artifact("network.pcap", payload, ArtifactRelation::Pcap),
                ]),
            },
            PluginOutputs {
                plugin: "mon".into(),
                result: if retry {
                    Err(JobRunError::failed(ErrorCode::Timeout, "collector timeout"))
                } else {
                    Ok(vec![])
                },
            },
        ]
    });
    let routing = routing(
        vec![spec("network", Stage::Post, "network/pcap")],
        vec![profile("dyn", "executable/.*")],
    );
    let run = env.start(routing, Arc::clone(&host), runner).await;
    let id = env
        .submit(&run, b"MZ retries", "r.exe", SubmissionParams::default())
        .await;

    assert_eq!(env.wait_terminal(id).await.status, TaskState::Completed);
    let edges = artifacts::fetch_task_edges(env.pool(), id).await.unwrap();
    assert_eq!(
        edges.len(),
        1,
        "failed attempts must not leave capture edges"
    );
    let arts = env.artifacts(id).await;
    assert_eq!(arts["network.pcap"].sha256, hashing::get_sha256(b"final"));
    assert_eq!(host.calls("network", "network.pcap"), 1);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_logs_are_job_logs_not_artifacts() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|_, _, _| {
        Reply::Outputs(vec![
            report("logger", &[]),
            log_output("logger_status", br#"{"ok":true}"#, OutputFormat::Json),
        ])
    });
    let run = env
        .start(
            routing(vec![spec("logger", Stage::Static, ".*")], vec![]),
            host,
            FakeDetonationRunner::none(),
        )
        .await;
    let id = env
        .submit(&run, b"logged", "l.bin", SubmissionParams::default())
        .await;

    assert_eq!(env.wait_terminal(id).await.status, TaskState::Completed);
    assert_eq!(env.artifacts(id).await.len(), 1, "logs are not artifacts");
    let jobs = env.jobs(id).await;
    let logger = jobs.iter().find(|j| j.analyzer == "logger").unwrap();
    let logs = job_logs::fetch_job_logs(env.pool(), logger.id)
        .await
        .unwrap();
    assert_eq!(logs.len(), 1);
    let log = &logs[0];
    assert_eq!(
        (
            log.name.as_str(),
            log.format.as_str(),
            log.plugin_name.as_str(),
            log.size_bytes,
            log.truncated
        ),
        ("logger_status", "json", "logger", 11, false)
    );
    assert_eq!(log.attempt, logger.attempts);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_detonation_keeps_guest_logs() {
    let Some(env) = Env::new(|c| c.max_attempts = 1).await else {
        return;
    };
    let lease = env.seed_machine().await;
    let runner = FakeDetonationRunner::slots(lease, 1, |_| {
        vec![PluginOutputs {
            plugin: "mon".into(),
            result: Err(JobRunError::failed(ErrorCode::PluginError, "boom")),
        }]
    });
    runner.set_guest_logs(vec![GuestLogCapture {
        plugin: "mon".into(),
        boot: 1,
        text: b"[1] [INFO] [mon] up\n".to_vec(),
        truncated: false,
    }]);
    let run = env
        .start(
            routing(vec![], vec![profile("dyn", "executable/.*")]),
            FakeHostRunner::new(|_, _, _| Reply::Outputs(vec![])),
            runner,
        )
        .await;
    let id = env
        .submit(&run, b"MZ fails", "f.exe", SubmissionParams::default())
        .await;

    env.wait_terminal(id).await;
    let jobs = env.jobs(id).await;
    let detonation = jobs.iter().find(|j| j.kind == "detonation").unwrap();
    assert_eq!(detonation.state, "failed");
    assert_eq!(detonation.error_code, Some(ErrorCode::PluginError));
    assert_eq!(detonation.detonation_end.map(|end| end.0), Some(OBSERVED));
    let logs = job_logs::fetch_job_logs(env.pool(), detonation.id)
        .await
        .unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(
        (
            logs[0].name.as_str(),
            logs[0].format.as_str(),
            logs[0].plugin_name.as_str()
        ),
        ("guest-boot1.log", "text", "mon")
    );
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn job_log_budget_truncates_then_drops() {
    let Some(env) = Env::new(|c| c.max_job_log_bytes = 4).await else {
        return;
    };
    let host = FakeHostRunner::new(|_, _, _| {
        Reply::Outputs(vec![
            log_output("first", b"0123456789", OutputFormat::Bytes),
            log_output("second", b"x", OutputFormat::Bytes),
        ])
    });
    let run = env
        .start(
            routing(vec![spec("logger", Stage::Static, ".*")], vec![]),
            host,
            FakeDetonationRunner::none(),
        )
        .await;
    let id = env
        .submit(&run, b"chatty", "c.bin", SubmissionParams::default())
        .await;

    assert_eq!(env.wait_terminal(id).await.status, TaskState::Completed);
    let jobs = env.jobs(id).await;
    let logger = jobs.iter().find(|j| j.analyzer == "logger").unwrap();
    let logs = job_logs::fetch_job_logs(env.pool(), logger.id)
        .await
        .unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(
        (
            logs[0].size_bytes,
            logs[0].truncated,
            logs[0].format.as_str()
        ),
        (4, true, "text")
    );
    assert_eq!(logger.error_message, None);
    let [gap] = logger.gaps.as_slice() else {
        panic!("one gap expected: {:?}", logger.gaps);
    };
    assert_eq!(gap.plugin, "logger");
    assert_eq!(
        gap.gap,
        Gap::new(GapCode::LogLimit, "1 log cut short, 1 not stored")
            .count(2)
            .setting("max_job_log_bytes")
    );
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recoverable_retry() {
    let Some(env) = Env::new(|c| c.max_attempts = 3).await else {
        return;
    };
    let host = FakeHostRunner::new(|_, _, n| {
        if n < 2 {
            Reply::Fail(JobRunError::failed(ErrorCode::Internal, "flaky"))
        } else {
            Reply::Outputs(vec![])
        }
    });
    let run = env
        .start(
            routing(vec![spec("pe", Stage::Static, "executable/.*")], vec![]),
            host,
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"MZ r", "r.exe", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    let jobs = env.jobs(task_id).await;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].state, "completed");
    assert_eq!(jobs[0].attempts, 3);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deferred_job_reruns_with_its_state() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, n| {
        if n == 0 {
            Reply::Outputs(vec![deferral(r#"{"n":1}"#, 2)])
        } else {
            Reply::Outputs(vec![report(analyzer, &[])])
        }
    });
    let run = env
        .start(
            routing(vec![spec("pe", Stage::Static, "executable/.*")], vec![]),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"MZ d", "d.exe", SubmissionParams::default())
        .await;

    let mut deferred = None;
    for _ in 0..100 {
        let jobs = env.jobs(task_id).await;
        if let Some(j) = jobs.into_iter().find(|j| j.continuation.is_some()) {
            deferred = Some(j);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let deferred = deferred.expect("the job is deferred after its first run");
    assert_eq!(deferred.state, "ready");
    assert_eq!(deferred.attempts, 0, "a deferral consumes no attempt");
    assert_eq!(deferred.continuation.as_deref(), Some(r#"{"n":1}"#));
    assert!(
        deferred
            .not_before
            .is_some_and(|t| t > time::OffsetDateTime::now_utc()),
        "the rerun waits: {:?}",
        deferred.not_before
    );
    assert_eq!(host.calls("pe", "d.exe"), 1);

    let task = env.wait_terminal(task_id).await;
    assert_eq!(task.status, TaskState::Completed);
    let configs = host.configs.lock().unwrap().clone();
    assert_eq!(configs.len(), 2);
    assert!(!configs[0].contains_key(job_config::CONTINUATION));
    assert_eq!(configs[1][job_config::CONTINUATION], r#"{"n":1}"#);
    let jobs = env.jobs(task_id).await;
    assert_eq!(jobs[0].state, "completed");
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_after_does_not_consume_attempts() {
    let Some(env) = Env::new(|c| c.max_attempts = 3).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, n| {
        if n < 5 {
            Reply::Fail(JobRunError::RetryAfter {
                after: Duration::ZERO,
                message: "rate limited".into(),
            })
        } else {
            Reply::Outputs(vec![report(analyzer, &[])])
        }
    });
    let run = env
        .start(
            routing(vec![spec("pe", Stage::Static, "executable/.*")], vec![]),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"MZ w", "w.exe", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    assert_eq!(host.calls("pe", "w.exe"), 6);
    let jobs = env.jobs(task_id).await;
    assert_eq!(jobs[0].state, "completed");
    assert_eq!(jobs[0].attempts, 1);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nonrecoverable_fails_job_not_task() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, name, n| {
        if analyzer == "pe" {
            Reply::Fail(JobRunError::failed(ErrorCode::PluginError, "bad"))
        } else {
            extract_two(analyzer, name, n)
        }
    });
    let run = env
        .start(zip_routing(), host, FakeDetonationRunner::none())
        .await;
    let task_id = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    assert_eq!(task.error_count, 1);
    let arts = env.artifacts(task_id).await;
    let jobs = env.jobs(task_id).await;
    let pe = job(&jobs, &arts["x.exe"], "pe");
    assert_eq!(pe.state, "failed");
    assert_eq!(pe.error_code, Some(ErrorCode::PluginError));
    assert_eq!(pe.attempts, 1);
    assert!(task.partial, "the results of `pe` are missing");
    let gaps = env.gaps(task_id).await;
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!(
        gaps[0].cause,
        TaskGapCause::JobFailed(ErrorCode::PluginError)
    );
    assert_eq!(gaps[0].plugin.as_deref(), Some("pe"));
    assert_eq!(gaps[0].message, "bad");
    assert_eq!(gaps[0].job_id, Some(pe.id));
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_plugins_failure_code_decides_on_a_retry() {
    let Some(env) = Env::new(|c| c.max_attempts = 3).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, n| match analyzer {
        "strict" => Reply::Fail(JobRunError::failed(ErrorCode::InvalidInput, "truncated")),
        "remote" if n == 0 => Reply::Fail(JobRunError::failed(ErrorCode::Unavailable, "503")),
        _ => Reply::Outputs(vec![]),
    });
    let run = env
        .start(
            routing(
                vec![
                    spec("strict", Stage::Static, ".*"),
                    spec("remote", Stage::Static, ".*"),
                ],
                vec![],
            ),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"MZ c", "c.exe", SubmissionParams::default())
        .await;
    assert!(env.wait_terminal(task_id).await.partial);

    assert_eq!(host.calls("strict", "c.exe"), 1);
    assert_eq!(host.calls("remote", "c.exe"), 2);
    let root = &env.artifacts(task_id).await["root"];
    let jobs = env.jobs(task_id).await;
    let strict = job(&jobs, root, "strict");
    assert_eq!(strict.state, "failed");
    assert_eq!(strict.error_code, Some(ErrorCode::InvalidInput));
    let remote = job(&jobs, root, "remote");
    assert_eq!(remote.state, "completed");
    assert_eq!(remote.error_code, None);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declared_gap_makes_the_task_partial_and_is_not_cached() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let gap = Gap::new(GapCode::TimeLimit, "Emulation stopped after 5 s").setting("timeout");
    let declared = gap.clone();
    let host = FakeHostRunner::new(move |analyzer, _, n| {
        Reply::Outputs(vec![if n == 0 {
            gap_report(analyzer, declared.clone())
        } else {
            report(analyzer, &[])
        }])
    });
    let run = env
        .start(
            routing(vec![spec("pe", Stage::Static, ".*")], vec![]),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let first = env
        .submit(&run, b"MZ g", "g.exe", SubmissionParams::default())
        .await;
    assert!(env.wait_terminal(first).await.partial);
    let jobs = env.jobs(first).await;
    assert_eq!(jobs[0].state, "completed");
    assert_eq!(jobs[0].gaps.len(), 1);
    assert_eq!(jobs[0].gaps[0].plugin, "pe");
    assert_eq!(jobs[0].gaps[0].gap, gap);
    let gaps = env.gaps(first).await;
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].cause, TaskGapCause::Gap(GapCode::TimeLimit));
    assert_eq!(gaps[0].setting.as_deref(), Some("timeout"));

    // The second task runs the job again and, complete, stores its result.
    for (calls, state) in [(2, "completed"), (2, "cached")] {
        let task_id = env
            .submit(&run, b"MZ g", "g.exe", SubmissionParams::default())
            .await;
        assert!(!env.wait_terminal(task_id).await.partial);
        assert_eq!(host.calls("pe", "g.exe"), calls);
        assert_eq!(env.jobs(task_id).await[0].state, state);
    }
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_plugin_of_a_completed_detonation_is_a_gap() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let lease = env.seed_machine().await;
    let runner = FakeDetonationRunner::slots(lease, 1, |_| {
        let mut outputs = mon(vec![report("mon", &[])]);
        outputs.push(PluginOutputs {
            plugin: "net".into(),
            result: Err(JobRunError::failed(ErrorCode::Timeout, "no answer")),
        });
        outputs
    });
    let run = env
        .start(
            routing(vec![], vec![profile("dyn", ".*")]),
            FakeHostRunner::new(|_, _, _| Reply::Outputs(vec![])),
            runner,
        )
        .await;
    let task_id = env
        .submit(&run, b"MZ p", "p.exe", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    assert!(task.partial);
    let jobs = env.jobs(task_id).await;
    assert_eq!(jobs[0].state, "completed");
    assert_eq!(jobs[0].error_message, None);
    assert_eq!(jobs[0].detonation_end.map(|end| end.0), Some(OBSERVED));
    let [gap] = jobs[0].gaps.as_slice() else {
        panic!("one gap expected: {:?}", jobs[0].gaps);
    };
    assert_eq!(gap.plugin, "net");
    assert_eq!(gap.gap.code, GapCode::PluginFailed);
    assert_eq!(gap.gap.message, "no answer");
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn artifacts_over_the_job_limit_are_a_gap() {
    let Some(env) = Env::new(|c| c.max_artifacts_per_job = 1).await else {
        return;
    };
    let host = FakeHostRunner::new(|_, _, _| {
        Reply::Outputs(
            ["a", "b", "c"]
                .map(|n| artifact(n, n.as_bytes(), ArtifactRelation::Output))
                .into(),
        )
    });
    let run = env
        .start(
            routing(vec![spec("pe", Stage::Static, "executable/.*")], vec![]),
            host,
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"MZ l", "l.exe", SubmissionParams::default())
        .await;
    assert!(env.wait_terminal(task_id).await.partial);

    assert_eq!(env.artifacts(task_id).await.len(), 2, "the root and one");
    let gaps = env.gaps(task_id).await;
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!(gaps[0].cause, TaskGapCause::Gap(GapCode::FileLimit));
    assert_eq!(gaps[0].count, Some(2));
    assert_eq!(gaps[0].setting.as_deref(), Some("max_artifacts_per_job"));
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_user_or_a_plugin_chose_to_leave_out_is_no_gap() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|_, _, _| {
        Reply::Outputs(vec![
            artifact("junk.txt", b"junk", ArtifactRelation::Extracted),
            PluginOutput {
                result_name: malbox_plugin_core::DROP_RESULT_NAME.into(),
                data: b"{}".to_vec(),
                format: OutputFormat::Json,
                artifact: None,
                log: false,
            },
        ])
    });
    let run = env
        .start(
            routing(
                vec![
                    spec("filter", Stage::Extract, "executable/.*"),
                    spec("pe", Stage::Static, "executable/.*"),
                ],
                vec![],
            ),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let params: SubmissionParams = serde_json::from_value(json!({
        "artifact_rules": [{"match": {}, "action": "discard"}],
    }))
    .unwrap();
    let task_id = env.submit(&run, b"MZ n", "n.exe", params).await;
    let task = env.wait_terminal(task_id).await;

    let arts = env.artifacts(task_id).await;
    assert_eq!(arts["junk.txt"].drop_reason, Some(DropReason::Discarded));
    let jobs = env.jobs(task_id).await;
    let pe = job(&jobs, &arts["root"], "pe");
    assert_eq!(pe.state, "skipped");
    assert_eq!(pe.skip_reason, Some(SkipReason::DroppedByPlugin));
    assert_eq!(
        pe.error_message.as_deref(),
        Some("skipped: dropped by filter")
    );
    assert_eq!(env.gaps(task_id).await, []);
    assert!(!task.partial);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn root_all_failed_fails_task() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|_, _, _| {
        Reply::Fail(JobRunError::failed(ErrorCode::PluginError, "bad"))
    });
    let run = env
        .start(
            routing(vec![spec("pe", Stage::Static, "executable/.*")], vec![]),
            host,
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"MZ r", "r.exe", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Failed);
    assert_eq!(task.error_count, 1);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_hit_replays_children() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(extract_two);
    let run = env
        .start(
            zip_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;

    let first = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    assert_eq!(env.wait_terminal(first).await.status, TaskState::Completed);
    let second = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(second).await;
    assert_eq!(task.status, TaskState::Completed);

    let first_arts = env.artifacts(first).await;
    let first_jobs = env.jobs(first).await;
    let first_extractor = job(&first_jobs, &first_arts["root"], "extractor");
    assert_eq!(first_extractor.state, "completed");

    let arts = env.artifacts(second).await;
    let jobs = env.jobs(second).await;
    let extractor = job(&jobs, &arts["root"], "extractor");
    assert_eq!(extractor.state, "cached");
    assert_eq!(extractor.cached_from_job_id, Some(first_extractor.id));

    let shas = |a: &HashMap<String, TaskArtifact>| -> BTreeSet<String> {
        a.values().map(|x| x.sha256.clone()).collect()
    };
    assert_eq!(arts.len(), 3);
    assert_eq!(shas(&arts), shas(&first_arts));
    assert_eq!(task.artifact_count, 3);
    assert_eq!(host.calls("extractor", "a.zip"), 1);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_child_keeps_siblings() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, name, n| match (analyzer, name) {
        ("pe", "x.exe") => Reply::Block,
        _ => extract_two(analyzer, name, n),
    });
    let routing = routing(
        vec![
            spec("extractor", Stage::Extract, "archive/zip"),
            spec("pe", Stage::Static, "executable/.*"),
            spec("strings", Stage::Static, "text/.*"),
        ],
        vec![],
    );
    let run = env.start(routing, host, FakeDetonationRunner::none()).await;
    let task_id = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;

    let x = loop {
        let arts = env.artifacts(task_id).await;
        if let Some(x) = arts.get("x.exe") {
            let jobs = env.jobs(task_id).await;
            if jobs_on(&jobs, x)
                .iter()
                .any(|j| j.analyzer == "pe" && j.state == "running")
            {
                break x.clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    run.handle
        .cancel_artifact(task_id, x.id, DescendantPolicy::Cancel)
        .await
        .expect("cancel artifact");
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    assert!(task.partial);
    let arts = env.artifacts(task_id).await;
    assert_eq!(arts["x.exe"].state, "canceled");
    assert_eq!(arts["x.exe"].canceled_by, Some(CancelCause::User));
    let jobs = env.jobs(task_id).await;
    let pe = job(&jobs, &arts["x.exe"], "pe");
    assert_eq!(pe.state, "canceled");
    assert_eq!(pe.canceled_by, Some(CancelCause::User));
    assert_eq!(
        pe.error_message.as_deref(),
        Some("artifact canceled by user")
    );
    assert_eq!(arts["y.txt"].state, "done");
    assert_eq!(job(&jobs, &arts["y.txt"], "strings").state, "completed");
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn artifact_deadline_cancels_jobs_with_a_reason() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, _| match analyzer {
        "pe" => Reply::Block,
        _ => Reply::Outputs(vec![]),
    });
    let routing = routing(
        vec![
            spec("pe", Stage::Static, "executable/.*"),
            spec("late", Stage::Review, "executable/.*"),
        ],
        vec![],
    );
    let run = env.start(routing, host, FakeDetonationRunner::none()).await;
    let params = SubmissionParams {
        max_artifact_time_secs: Some(1),
        ..Default::default()
    };
    let task_id = env.submit(&run, b"MZ r", "r.exe", params).await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    assert!(task.partial);
    let arts = env.artifacts(task_id).await;
    assert_eq!(arts["root"].state, "canceled");
    assert_eq!(
        arts["root"].canceled_by,
        Some(CancelCause::ArtifactDeadline)
    );
    let jobs = env.jobs(task_id).await;
    // `pe` was running (canceled through its token), `late` never started.
    for analyzer in ["pe", "late"] {
        let j = job(&jobs, &arts["root"], analyzer);
        assert_eq!(j.state, "canceled", "{analyzer}");
        assert_eq!(
            j.canceled_by,
            Some(CancelCause::ArtifactDeadline),
            "{analyzer}"
        );
        assert_eq!(
            j.error_message.as_deref(),
            Some("artifact deadline reached (max_artifact_time_secs)"),
            "{analyzer}"
        );
    }
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machine_wait_does_not_use_the_artifact_budget() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let lease = env.seed_machine().await;
    // No free machine until the test frees one.
    let detonation = FakeDetonationRunner::slots(lease, 0, |_| mon(vec![]));
    let run = env
        .start(
            routing(vec![], vec![profile("dyn", ".*")]),
            FakeHostRunner::new(|_, _, _| Reply::Outputs(vec![])),
            Arc::clone(&detonation),
        )
        .await;
    let budget = 2;
    let params = SubmissionParams {
        max_artifact_time_secs: Some(budget),
        ..Default::default()
    };
    let task_id = env.submit(&run, b"MZ r", "r.exe", params).await;

    // Queued for a machine, the root has no deadline.
    let mut cleared = false;
    for _ in 0..100 {
        let root = &env.artifacts(task_id).await["root"];
        if root.state == "running" && root.deadline.is_none() {
            cleared = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(cleared, "the queued root kept its deadline");
    // Past the budget and at least one deadline sweep.
    tokio::time::sleep(Duration::from_secs(budget + 6)).await;
    let root = &env.artifacts(task_id).await["root"];
    assert_eq!(root.state, "running");
    assert_eq!(root.deadline, None);
    assert_eq!(env.jobs(task_id).await[0].state, "ready");

    let freed = time::OffsetDateTime::now_utc();
    *detonation.free.lock().unwrap() = 1;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    assert!(!task.partial);
    let root = &env.artifacts(task_id).await["root"];
    assert_eq!(root.state, "done");
    assert_eq!(root.canceled_by, None);
    let deadline = root.deadline.expect("a fresh deadline at dispatch");
    assert!(
        deadline >= freed + time::Duration::seconds(i64::try_from(budget).unwrap()),
        "deadline {deadline} not renewed at dispatch (freed at {freed})"
    );
    let jobs = env.jobs(task_id).await;
    assert_eq!(jobs[0].state, "completed");
    assert_eq!(detonation.runs(), vec!["r.exe"]);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detonation_without_time_to_run_is_not_started() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let lease = env.seed_machine().await;
    let detonation = FakeDetonationRunner::slots(lease, 1, |_| mon(vec![]));
    let run = env
        .start(
            routing(vec![], vec![profile("dyn", ".*")]),
            FakeHostRunner::new(|_, _, _| Reply::Outputs(vec![])),
            Arc::clone(&detonation),
        )
        .await;
    // Less than the profile's 10 s timeout plus the boot allowance.
    let params = SubmissionParams {
        deadline_secs: Some(60),
        ..Default::default()
    };
    let task_id = env.submit(&run, b"MZ r", "r.exe", params).await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    assert!(task.partial);
    let jobs = env.jobs(task_id).await;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].state, "skipped");
    assert_eq!(jobs[0].skip_reason, Some(SkipReason::NotEnoughTime));
    let message = jobs[0].error_message.as_deref().unwrap_or_default();
    assert!(
        message.starts_with("not enough task time left to detonate: "),
        "{message}"
    );
    assert!(message.contains("10 s timeout"), "{message}");
    assert_eq!(jobs[0].machine_id, None);
    assert_eq!(detonation.runs(), Vec::<String>::new());
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detonation_budget_by_interest() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let lease = env.seed_machine().await;
    let host = FakeHostRunner::new(|analyzer, name, _| {
        if analyzer == "extractor" && name == "a.zip" {
            Reply::Outputs(vec![
                artifact("a.exe", b"MZ a", ArtifactRelation::Extracted),
                artifact("b.sh", b"#!/bin/sh b", ArtifactRelation::Extracted),
                artifact("c.txt", b"c", ArtifactRelation::Extracted),
                artifact("d.exe", b"MZ d", ArtifactRelation::Extracted),
            ])
        } else {
            Reply::Outputs(vec![])
        }
    });
    let detonation = FakeDetonationRunner::slots(lease.clone(), 4, |_| mon(vec![]));
    let routing = routing(
        vec![spec("extractor", Stage::Extract, "archive/zip")],
        vec![profile("dyn", "executable/.*|code/.*")],
    );
    let run = env.start(routing, host, Arc::clone(&detonation)).await;
    let params = SubmissionParams {
        max_detonations: Some(2),
        ..Default::default()
    };
    let task_id = env.submit(&run, ZIP, "a.zip", params).await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    assert!(task.partial);
    let arts = env.artifacts(task_id).await;
    let jobs = env.jobs(task_id).await;
    assert!(
        jobs_on(&jobs, &arts["root"])
            .iter()
            .all(|j| j.kind == "host")
    );
    for name in ["a.exe", "d.exe"] {
        let j = job(&jobs, &arts[name], "dyn");
        assert_eq!(j.state, "completed", "{name}");
        assert_eq!(j.guest_plugins.as_deref(), Some(&["mon".to_string()][..]));
        assert_eq!(j.machine_id, Some(lease.machine_id));
    }
    let b = job(&jobs, &arts["b.sh"], "dyn");
    assert_eq!(b.state, "skipped");
    assert_eq!(
        b.error_message.as_deref(),
        Some("detonation budget reached")
    );
    assert!(jobs_on(&jobs, &arts["c.txt"]).is_empty());
    let mut runs = detonation.runs();
    runs.sort();
    assert_eq!(runs, vec!["a.exe", "d.exe"]);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_files_not_redetonated() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let lease = env.seed_machine().await;
    let host = FakeHostRunner::new(|_, _, _| Reply::Outputs(vec![]));
    let detonation = FakeDetonationRunner::slots(lease, 2, |name| {
        if name == "r.exe" {
            mon(vec![artifact(
                "drop.exe",
                b"MZ dropped",
                ArtifactRelation::Dropped,
            )])
        } else {
            mon(vec![])
        }
    });
    let routing = routing(
        vec![spec("pe", Stage::Static, "executable/.*")],
        vec![profile("dyn", "executable/.*")],
    );
    let run = env.start(routing, host, detonation).await;

    let profile_rule = ArtifactRule {
        detonate: ChildDetonate::Profile,
        ..Default::default()
    };
    for (mode, expected_detonations) in [(vec![], 0), (vec![profile_rule], 1)] {
        let params = SubmissionParams {
            artifact_rules: mode.clone(),
            ..Default::default()
        };
        let task_id = env.submit(&run, b"MZ root", "r.exe", params).await;
        let task = env.wait_terminal(task_id).await;
        assert_eq!(task.status, TaskState::Completed, "{mode:?}");

        let arts = env.artifacts(task_id).await;
        let jobs = env.jobs(task_id).await;
        assert_eq!(job(&jobs, &arts["root"], "dyn").state, "completed");
        let dropped = &arts["drop.exe"];
        assert!(dropped.analyze, "{mode:?}");
        let on_drop = jobs_on(&jobs, dropped);
        assert!(on_drop.iter().any(|j| j.analyzer == "pe"), "{mode:?}");
        let detonations: Vec<_> = on_drop.iter().filter(|j| j.kind == "detonation").collect();
        assert_eq!(detonations.len(), expected_detonations, "{mode:?}");
        for d in detonations {
            assert_eq!(d.state, "completed");
        }
        let edges = artifacts::fetch_task_edges(env.pool(), task_id)
            .await
            .unwrap();
        let edge = edges
            .iter()
            .find(|e| e.child_artifact_id == dropped.id)
            .unwrap();
        assert_eq!(edge.relation, "dropped");
        assert_eq!(edge.source_plugin.as_deref(), Some("mon"));
    }
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn monitored_key_rerun() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, name, n| match (analyzer, name, n) {
        ("extractor", "a.zip", 0) => Reply::Outputs(vec![report("extractor", &["encrypted"])]),
        ("extractor", "a.zip", _) => Reply::Outputs(vec![artifact(
            "x.exe",
            b"MZ x",
            ArtifactRelation::Extracted,
        )]),
        ("pw", _, _) => Reply::Outputs(vec![shared(&json!({"passwords": ["x"]}))]),
        _ => Reply::Outputs(vec![]),
    });
    let routing = routing(
        vec![
            AnalyzerSpec {
                monitored_keys: vec!["passwords".into()],
                ..spec("extractor", Stage::Extract, "archive/zip")
            },
            spec("pw", Stage::Static, "archive/zip"),
        ],
        vec![],
    );
    let run = env
        .start(routing, Arc::clone(&host), FakeDetonationRunner::none())
        .await;
    let task_id = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    let arts = env.artifacts(task_id).await;
    assert!(arts.contains_key("x.exe"));
    let jobs = env.jobs(task_id).await;
    let extractor = job(&jobs, &arts["root"], "extractor");
    assert_eq!(extractor.reruns, 1);
    assert_eq!(extractor.state, "completed");
    assert_eq!(host.calls("extractor", "a.zip"), 2);
    assert_eq!(task.shared_data, json!({"passwords": ["x"]}));
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_recovers_running_job() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let (task, root) = env
        .create(b"MZ r", "r.exe", SubmissionParams::default())
        .await;
    let inserted = jobs::insert_job(
        env.pool(),
        &NewJob {
            task_id: task.id,
            artifact_id: root.id,
            kind: "host",
            analyzer: "pe",
            stage: "static",
            priority: 1,
            state: "running",
            max_attempts: 3,
            ignore_cache: false,
            cache_key: None,
            snapshot_id: None,
            guest_plugins: None,
            detonation: None,
        },
    )
    .await
    .expect("insert job");
    sqlx::query("update jobs set attempts = 1 where id = $1")
        .bind(inserted.id)
        .execute(env.pool())
        .await
        .unwrap();

    let host = FakeHostRunner::new(|_, _, _| Reply::Outputs(vec![]));
    let run = env
        .start(
            routing(vec![spec("pe", Stage::Static, "executable/.*")], vec![]),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let finished = env.wait_terminal(task.id).await;

    assert_eq!(finished.status, TaskState::Completed);
    let jobs = env.jobs(task.id).await;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].id, inserted.id);
    assert_eq!(jobs[0].state, "completed");
    assert_eq!(jobs[0].attempts, 2);
    assert_eq!(host.calls("pe", "r.exe"), 1);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unserviceable_detonation() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let run = env
        .start(
            routing(vec![], vec![profile("dyn", ".*")]),
            FakeHostRunner::new(|_, _, _| Reply::Outputs(vec![])),
            FakeDetonationRunner::unserviceable("no machine"),
        )
        .await;
    let task_id = env
        .submit(&run, b"MZ r", "r.exe", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;

    let jobs = env.jobs(task_id).await;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].kind, "detonation");
    assert_eq!(jobs[0].state, "failed");
    assert_eq!(jobs[0].error_code, Some(ErrorCode::NoMachine));
    assert_eq!(jobs[0].error_message.as_deref(), Some("no machine"));
    assert_eq!(task.status, TaskState::Failed);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_events_follow_persisted_state() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|_, _, _| Reply::Progress(vec![0.2, 0.4, 0.6, 1.0]));
    let run = env
        .start(
            routing(vec![spec("pe", Stage::Static, "executable/.*")], vec![]),
            host,
            FakeDetonationRunner::none(),
        )
        .await;
    let mut rx = run.handle.subscribe();
    let task_id = env
        .submit(&run, b"MZ live", "live.exe", SubmissionParams::default())
        .await;

    let mut job_states = Vec::new();
    let mut progress = Vec::new();
    loop {
        let event = tokio::time::timeout(Duration::from_secs(30), rx.recv())
            .await
            .expect("live event within 30s")
            .unwrap();
        assert_eq!(event.task_id(), task_id);
        match event {
            LiveEvent::Job(j) => {
                if j.state == "completed" {
                    let row = jobs::fetch_job(env.pool(), j.job_id)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(row.state, "completed", "published after the write");
                    assert!(
                        run.handle.job_progress(task_id).is_empty(),
                        "progress is dropped once the job leaves running"
                    );
                }
                job_states.push(j.state);
            }
            LiveEvent::Progress(p) => progress.push(p.progress),
            LiveEvent::Task(t) if t.status == "completed" => {
                let task = tasks::fetch_task(env.pool(), task_id)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    task.status,
                    TaskState::Completed,
                    "published after the write"
                );
                break;
            }
            _ => {}
        }
    }

    // Pollers may publish the same state again, so check order, not contiguity.
    let mut expected = ["blocked", "ready", "running", "completed"]
        .into_iter()
        .peekable();
    for state in &job_states {
        if expected.peek() == Some(&state.as_str()) {
            expected.next();
        }
    }
    assert_eq!(expected.next(), None, "states out of order: {job_states:?}");
    assert_eq!(progress.first(), Some(&0.2));
    assert_eq!(
        progress.last(),
        Some(&1.0),
        "the final update is never throttled"
    );
    assert!(progress.len() < 4, "the burst is throttled: {progress:?}");
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pick_detonates_only_selected_members() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let lease = env.seed_machine().await;
    let host = FakeHostRunner::new(|analyzer, name, _| {
        if analyzer == "extractor" && name == "a.zip" {
            Reply::Outputs(vec![
                artifact("a.exe", b"MZ a", ArtifactRelation::Extracted),
                artifact("b.exe", b"MZ b", ArtifactRelation::Extracted),
                artifact("c.dll", b"MZ c", ArtifactRelation::Extracted),
            ])
        } else {
            Reply::Outputs(vec![])
        }
    });
    let detonation = FakeDetonationRunner::slots(lease, 4, |_| mon(vec![]));
    let routing = routing(
        vec![spec("extractor", Stage::Extract, "archive/zip")],
        vec![profile("dyn", "executable/.*")],
    );
    let run = env.start(routing, host, Arc::clone(&detonation)).await;
    let params = SubmissionParams {
        artifact_rules: vec![
            ArtifactRule {
                matches: ArtifactMatch {
                    name: vec!["b.*".into()],
                    ..Default::default()
                },
                detonate: ChildDetonate::Submission,
                ..Default::default()
            },
            ArtifactRule {
                detonate: ChildDetonate::Never,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let task_id = env.submit(&run, ZIP, "a.zip", params).await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    let arts = env.artifacts(task_id).await;
    let jobs = env.jobs(task_id).await;
    assert!(
        jobs_on(&jobs, &arts["root"])
            .iter()
            .all(|j| j.kind == "host")
    );
    assert_eq!(job(&jobs, &arts["b.exe"], "dyn").state, "completed");
    for name in ["a.exe", "c.dll"] {
        assert!(
            jobs_on(&jobs, &arts[name])
                .iter()
                .all(|j| j.kind != "detonation"),
            "{name}"
        );
    }
    assert_eq!(detonation.runs(), vec!["b.exe"]);
    env.finish(run).await;
}

fn name_rule(pattern: &str, action: ArtifactAction) -> ArtifactRule {
    ArtifactRule {
        matches: ArtifactMatch {
            name: vec![pattern.into()],
            ..Default::default()
        },
        action,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn artifact_rules_store_and_discard() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, name, _| {
        if analyzer == "extractor" && name == "a.zip" {
            Reply::Outputs(vec![
                artifact("a.exe", b"MZ a", ArtifactRelation::Extracted),
                artifact("b.png", b"png bytes", ArtifactRelation::Extracted),
                artifact("c.txt", b"some text", ArtifactRelation::Extracted),
            ])
        } else {
            Reply::Outputs(vec![])
        }
    });
    let routing = routing(
        vec![
            spec("extractor", Stage::Extract, "archive/zip"),
            spec("scan", Stage::Static, ".*"),
        ],
        vec![],
    );
    let run = env.start(routing, host, FakeDetonationRunner::none()).await;
    let params = SubmissionParams {
        artifact_rules: vec![
            name_rule("*.png", ArtifactAction::Discard),
            name_rule("*.txt", ArtifactAction::Store),
        ],
        ..Default::default()
    };
    let task_id = env.submit(&run, ZIP, "a.zip", params).await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    let arts = env.artifacts(task_id).await;
    let jobs = env.jobs(task_id).await;
    assert!(arts["a.exe"].analyze);
    assert_eq!(arts["a.exe"].artifact_rule, None);
    let png = &arts["b.png"];
    assert_eq!(png.state, "dropped");
    assert_eq!(png.drop_reason, Some(DropReason::Discarded));
    assert_eq!(png.storage_path, None);
    assert_eq!(png.artifact_rule, Some(0));
    assert!(jobs_on(&jobs, png).is_empty());
    let txt = &arts["c.txt"];
    assert_eq!(txt.state, "stored");
    assert!(!txt.analyze);
    assert!(txt.storage_path.is_some());
    assert_eq!(txt.artifact_rule, Some(1));
    assert!(jobs_on(&jobs, txt).is_empty());
    assert!(
        !task.partial,
        "a discard is the submitter's choice, not a limit"
    );
    env.finish(run).await;
}

/// Rules for the sample's files leave the sandbox's recordings alone, and a
/// file the sample dropped is not taken for a recording.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recordings_are_analysed_despite_a_catch_all_rule() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, name, _| {
        if analyzer == "extractor" && name == "a.zip" {
            Reply::Outputs(vec![
                artifact(
                    "recording",
                    b"MBXRSTL\x01 real",
                    ArtifactRelation::Telemetry,
                ),
                artifact("forged", b"MBXRSTL\x01 forged", ArtifactRelation::Dropped),
            ])
        } else {
            Reply::Outputs(vec![])
        }
    });
    let routing = routing(
        vec![
            spec("extractor", Stage::Extract, "archive/zip"),
            spec("behaviour", Stage::Post, "metadata/sandbox/.*"),
        ],
        vec![],
    );
    let run = env.start(routing, host, FakeDetonationRunner::none()).await;
    let params = SubmissionParams {
        artifact_rules: vec![
            ArtifactRule {
                matches: ArtifactMatch {
                    artifact_type: Some("executable/windows/.*".into()),
                    ..Default::default()
                },
                action: ArtifactAction::Analyze,
                ..Default::default()
            },
            ArtifactRule {
                action: ArtifactAction::Store,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let task_id = env.submit(&run, ZIP, "a.zip", params).await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    let arts = env.artifacts(task_id).await;
    let jobs = env.jobs(task_id).await;
    let recording = &arts["recording"];
    assert_eq!(
        recording.artifact_type,
        "metadata/sandbox/rustinel-recording"
    );
    assert_eq!(recording.identification, None);
    assert_eq!(recording.artifact_rule, None);
    assert_eq!(jobs_on(&jobs, recording).len(), 1);
    let forged = &arts["forged"];
    assert_eq!(forged.artifact_type, "text/plain");
    assert_eq!(forged.artifact_rule, Some(1));
    assert!(jobs_on(&jobs, forged).is_empty());
    env.finish(run).await;
}

/// A cache replay that would give a discarded row its blob counts those
/// bytes against `max_total_bytes`: over budget, the job runs instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_replay_attaching_a_blob_respects_the_byte_budget() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    // Different relations: edges with the same parent, child and relation
    // are one edge, which would leave `carve`'s cached run without children.
    let host = FakeHostRunner::new(|analyzer, name, _| match (analyzer, name) {
        ("unzip", "a.zip") => Reply::Outputs(vec![artifact(
            "x.exe",
            b"MZ x",
            ArtifactRelation::Extracted,
        )]),
        ("carve", "a.zip") => {
            Reply::Outputs(vec![artifact("x.exe", b"MZ x", ArtifactRelation::Unpacked)])
        }
        _ => Reply::Outputs(vec![]),
    });
    let routing = routing(
        vec![
            spec("unzip", Stage::Extract, "archive/zip"),
            spec("carve", Stage::Static, "archive/zip"),
        ],
        vec![],
    );
    let run = env
        .start(routing, Arc::clone(&host), FakeDetonationRunner::none())
        .await;
    let first = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    assert_eq!(env.wait_terminal(first).await.status, TaskState::Completed);

    // `unzip`'s x.exe is discarded; the budget only fits the root.
    let params = SubmissionParams {
        artifact_rules: vec![ArtifactRule {
            matches: ArtifactMatch {
                source: vec!["unzip".into()],
                ..Default::default()
            },
            action: ArtifactAction::Discard,
            ..Default::default()
        }],
        max_total_bytes: Some(u64::try_from(ZIP.len()).unwrap()),
        ..Default::default()
    };
    let second = env.submit(&run, ZIP, "a.zip", params).await;
    assert_eq!(env.wait_terminal(second).await.status, TaskState::Completed);

    let arts = env.artifacts(second).await;
    let x = &arts["x.exe"];
    assert_eq!(x.storage_path, None, "no blob beyond the budget");
    assert_eq!(x.drop_reason, Some(DropReason::Discarded));
    let jobs = env.jobs(second).await;
    assert_eq!(job(&jobs, &arts["root"], "carve").state, "completed");
    assert_eq!(
        host.calls("carve", "a.zip"),
        2,
        "the replay fell back to a run"
    );
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn artifact_rule_forces_analysis_with_its_plugins() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, name, _| {
        if analyzer == "extractor" && name == "a.zip" {
            Reply::Outputs(vec![artifact(
                "m.bin",
                b"memory dump",
                ArtifactRelation::Memdump,
            )])
        } else {
            Reply::Outputs(vec![])
        }
    });
    let routing = routing(
        vec![
            spec("extractor", Stage::Extract, "archive/zip"),
            spec("yara", Stage::Static, ".*"),
            spec("pe", Stage::Static, ".*"),
        ],
        vec![],
    );
    let run = env.start(routing, host, FakeDetonationRunner::none()).await;
    let params = SubmissionParams {
        artifact_rules: vec![ArtifactRule {
            matches: ArtifactMatch {
                relation: vec!["memdump".into()],
                ..Default::default()
            },
            action: ArtifactAction::Analyze,
            plugins: Some(vec!["yara".into()]),
            ..Default::default()
        }],
        ..Default::default()
    };
    let task_id = env.submit(&run, ZIP, "a.zip", params).await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    let arts = env.artifacts(task_id).await;
    let jobs = env.jobs(task_id).await;
    let dump = &arts["m.bin"];
    assert!(dump.analyze);
    assert_eq!(dump.artifact_rule, Some(0));
    let analyzers: Vec<&str> = jobs_on(&jobs, dump)
        .iter()
        .filter(|j| j.kind == "host")
        .map(|j| j.analyzer.as_str())
        .collect();
    assert_eq!(analyzers, ["yara"]);
    env.finish(run).await;
}

/// An archive submitted to a machine is not run itself: its extracted
/// programs, also those of nested archives, run on that machine instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archive_on_machine_detonates_its_members() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let lease = env.seed_machine().await;
    let host = FakeHostRunner::new(|analyzer, name, _| match (analyzer, name) {
        ("extractor", "a.zip") => Reply::Outputs(vec![
            artifact("x.exe", b"MZ x", ArtifactRelation::Extracted),
            artifact("y.txt", b"hello", ArtifactRelation::Extracted),
            artifact("inner.zip", b"PK inner", ArtifactRelation::Extracted),
        ]),
        ("extractor", "inner.zip") => Reply::Outputs(vec![artifact(
            "z.exe",
            b"MZ z",
            ArtifactRelation::Extracted,
        )]),
        _ => Reply::Outputs(vec![]),
    });
    let detonation = FakeDetonationRunner::slots(lease.clone(), 4, |_| mon(vec![]));
    let routing = routing(
        vec![spec("extractor", Stage::Extract, "archive/zip")],
        vec![],
    );
    let run = env.start(routing, host, Arc::clone(&detonation)).await;
    let task_id = env.submit_on(&run, ZIP, "a.zip", lease.machine_id).await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    let arts = env.artifacts(task_id).await;
    let jobs = env.jobs(task_id).await;
    for name in ["root", "inner.zip"] {
        let j = job(&jobs, &arts[name], "submission");
        assert_eq!(j.state, "skipped", "{name}");
        assert_eq!(
            j.error_message.as_deref(),
            Some("archive members are detonated instead"),
            "{name}"
        );
    }
    for name in ["x.exe", "z.exe"] {
        let j = job(&jobs, &arts[name], "submission");
        assert_eq!(j.state, "completed", "{name}");
        assert_eq!(j.machine_id, Some(lease.machine_id), "{name}");
    }
    assert!(
        jobs_on(&jobs, &arts["y.txt"])
            .iter()
            .all(|j| j.kind != "detonation")
    );
    let mut runs = detonation.runs();
    runs.sort();
    assert_eq!(runs, vec!["x.exe", "z.exe"]);
    env.finish(run).await;
}

/// An archive submitted to a machine that extracts nothing worth running,
/// e.g. without the right password, is run itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archive_on_machine_without_runnable_members_detonates_itself() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let lease = env.seed_machine().await;
    let host = FakeHostRunner::new(|analyzer, name, _| {
        if analyzer == "extractor" && name == "a.zip" {
            Reply::Outputs(vec![artifact(
                "y.txt",
                b"hello",
                ArtifactRelation::Extracted,
            )])
        } else {
            Reply::Outputs(vec![])
        }
    });
    let detonation = FakeDetonationRunner::slots(lease.clone(), 2, |_| mon(vec![]));
    let routing = routing(
        vec![spec("extractor", Stage::Extract, "archive/zip")],
        vec![],
    );
    let run = env.start(routing, host, Arc::clone(&detonation)).await;
    let task_id = env.submit_on(&run, ZIP, "a.zip", lease.machine_id).await;
    let task = env.wait_terminal(task_id).await;

    assert_eq!(task.status, TaskState::Completed);
    let arts = env.artifacts(task_id).await;
    let jobs = env.jobs(task_id).await;
    assert_eq!(job(&jobs, &arts["root"], "submission").state, "completed");
    assert_eq!(detonation.runs(), vec!["a.zip"]);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detonation_stages_archive_siblings() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let lease = env.seed_machine().await;
    let host = FakeHostRunner::new(|analyzer, name, _| {
        if analyzer == "extractor" && name == "a.zip" {
            Reply::Outputs(vec![
                artifact("a.exe", b"MZ a", ArtifactRelation::Extracted),
                artifact("lib.dll", b"MZ lib", ArtifactRelation::Extracted),
            ])
        } else {
            Reply::Outputs(vec![])
        }
    });
    let detonation = FakeDetonationRunner::slots(lease, 2, |_| mon(vec![]));
    let routing = routing(
        vec![spec("extractor", Stage::Extract, "archive/zip")],
        vec![profile("dyn", "executable/.*")],
    );
    let run = env.start(routing, host, Arc::clone(&detonation)).await;

    for (detonate_alone, expected) in [(false, vec!["lib.dll".to_string()]), (true, vec![])] {
        let params = SubmissionParams {
            detonate_alone,
            ..Default::default()
        };
        let task_id = env.submit(&run, ZIP, "a.zip", params).await;
        let task = env.wait_terminal(task_id).await;
        assert_eq!(task.status, TaskState::Completed, "{detonate_alone}");
        assert_eq!(
            detonation.companions_of("a.exe"),
            Some(expected),
            "{detonate_alone}"
        );
    }
    assert_eq!(detonation.runs().len(), 2);
    env.finish(run).await;
}

// ----- connectors ---------------------------------------------------------------

/// `ioc` (static) and the indicator connector `intel` (review) reading
/// `network.domain` indicators.
fn intel_routing() -> RoutingTable {
    intel_routing_with(86_400)
}

/// [`intel_routing`] with `intel`'s answers fresh for `ttl_secs`.
fn intel_routing_with(ttl_secs: u32) -> RoutingTable {
    routing(
        vec![
            spec("ioc", Stage::Static, ".*"),
            // Runs alongside `intel`: its indicators must not reach it.
            spec("late", Stage::Review, ".*"),
            AnalyzerSpec {
                connector: Some(ConnectorConfig::Indicator {
                    kinds: vec!["network.domain".into()],
                    ttl_secs,
                    ttl_missing_secs: ttl_secs,
                }),
                ..spec("intel", Stage::Review, ".*")
            },
        ],
        vec![],
    )
}

/// The answers output of an indicator connector: `answers` as
/// `(domain, classification)` found answers, and a retry when `retry_secs`.
fn answers(found: &[(&str, &str)], retry_secs: Option<u32>) -> PluginOutput {
    let answers: Vec<_> = found
        .iter()
        .map(|(value, classification)| {
            json!({
                "indicator": {"kind": "network.domain", "value": value},
                "status": "found",
                "enrichment": {"classification": classification, "score": 90},
            })
        })
        .collect();
    let mut body = json!({ "answers": answers });
    if let Some(after_secs) = retry_secs {
        body["retry"] = json!({"after_secs": after_secs, "reason": "rate limited"});
    }
    PluginOutput {
        result_name: malbox_plugin_core::ANSWERS_RESULT_NAME.into(),
        data: serde_json::to_vec(&body).unwrap(),
        format: OutputFormat::Json,
        artifact: None,
        log: false,
    }
}

/// The `intel` report of task `task_id`.
async fn intel_report(env: &Env, task_id: i32) -> plugin_reports::PluginReport {
    plugin_reports::fetch_plugin_reports_for_task(env.pool(), task_id)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.plugin_name == "intel")
        .expect("an intel report")
}

/// The `INDICATORS` of every run that had them, in call order.
fn indicator_batches(host: &FakeHostRunner) -> Vec<serde_json::Value> {
    host.configs
        .lock()
        .unwrap()
        .iter()
        .filter_map(|c| c.get(job_config::INDICATORS))
        .map(|json| serde_json::from_str(json).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn indicator_connector_gets_its_artifacts_matching_indicators() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, _| match analyzer {
        "ioc" => Reply::Outputs(vec![ioc_report(
            "ioc",
            &[
                ("network.domain", "a.example"),
                ("network.ipv4", "1.2.3.4"),
                ("network.domain", "a.example"),
            ],
        )]),
        "late" => Reply::Outputs(vec![ioc_report("late", &[("network.domain", "b.example")])]),
        "intel" => Reply::Outputs(vec![answers(&[("a.example", "malicious")], None)]),
        _ => Reply::Outputs(vec![]),
    });
    let run = env
        .start(
            intel_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"text", "a.txt", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;
    assert_eq!(task.status, TaskState::Completed);

    assert_eq!(
        indicator_batches(&host),
        [json!([{"kind": "network.domain", "value": "a.example"}])]
    );
    let jobs = env.jobs(task_id).await;
    let root = &env.artifacts(task_id).await["root"];
    assert_eq!(job(&jobs, root, "intel").state, "completed");
    assert_eq!(
        intel_report(&env, task_id).await.classification,
        Some(DbClassification::Malicious)
    );
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn indicator_answers_are_reused_across_tasks() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, n| match analyzer {
        "ioc" if n == 0 => {
            Reply::Outputs(vec![ioc_report("ioc", &[("network.domain", "A.Example.")])])
        }
        "ioc" => Reply::Outputs(vec![ioc_report("ioc", &[("network.domain", "a.example")])]),
        "intel" => Reply::Outputs(vec![answers(&[("a.example", "malicious")], None)]),
        _ => Reply::Outputs(vec![]),
    });
    let run = env
        .start(
            intel_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let mut tasks = Vec::new();
    for data in [b"one".as_slice(), b"two".as_slice()] {
        let task_id = env
            .submit(&run, data, "a.txt", SubmissionParams::default())
            .await;
        assert_eq!(
            env.wait_terminal(task_id).await.status,
            TaskState::Completed
        );
        tasks.push(task_id);
    }
    assert_eq!(host.calls("intel", "a.txt"), 1);
    for task_id in tasks {
        assert_eq!(
            intel_report(&env, task_id).await.classification,
            Some(DbClassification::Malicious)
        );
    }
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_answers_are_looked_up_again() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, _| match analyzer {
        "ioc" => Reply::Outputs(vec![ioc_report("ioc", &[("network.domain", "a.example")])]),
        "intel" => Reply::Outputs(vec![answers(&[("a.example", "malicious")], None)]),
        _ => Reply::Outputs(vec![]),
    });
    let run = env
        .start(
            intel_routing_with(0),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    for data in [b"one".as_slice(), b"two".as_slice()] {
        let task_id = env
            .submit(&run, data, "a.txt", SubmissionParams::default())
            .await;
        assert_eq!(
            env.wait_terminal(task_id).await.status,
            TaskState::Completed
        );
    }
    assert_eq!(host.calls("intel", "a.txt"), 2);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retried_lookup_asks_only_unanswered_indicators() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    // Answers are stale at once: only the job's own progress keeps the
    // retry from asking about `a.example` again.
    let host = FakeHostRunner::new(|analyzer, _, n| match analyzer {
        "ioc" => Reply::Outputs(vec![ioc_report(
            "ioc",
            &[
                ("network.domain", "a.example"),
                ("network.domain", "b.example"),
            ],
        )]),
        "intel" if n == 0 => Reply::Outputs(vec![answers(&[("a.example", "suspicious")], Some(1))]),
        "intel" => Reply::Outputs(vec![answers(&[("b.example", "malicious")], None)]),
        _ => Reply::Outputs(vec![]),
    });
    let run = env
        .start(
            intel_routing_with(0),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"text", "a.txt", SubmissionParams::default())
        .await;
    assert_eq!(
        env.wait_terminal(task_id).await.status,
        TaskState::Completed
    );

    assert_eq!(
        indicator_batches(&host),
        [
            json!([
                {"kind": "network.domain", "value": "a.example"},
                {"kind": "network.domain", "value": "b.example"},
            ]),
            json!([{"kind": "network.domain", "value": "b.example"}]),
        ]
    );
    let report = intel_report(&env, task_id).await;
    assert_eq!(report.summary.as_deref(), Some("2 of 2 indicators known"));
    assert_eq!(report.classification, Some(DbClassification::Malicious));
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unanswered_indicators_fail_and_relations_stay_out_of_the_report() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, _| match analyzer {
        "ioc" => Reply::Outputs(vec![ioc_report(
            "ioc",
            &[
                ("network.domain", "a.example"),
                ("network.domain", "b.example"),
            ],
        )]),
        // Answers `a.example` only, relating it to `c.example`.
        "intel" => Reply::Outputs(vec![PluginOutput {
            result_name: malbox_plugin_core::ANSWERS_RESULT_NAME.into(),
            data: serde_json::to_vec(&json!({"answers": [{
                "indicator": {"kind": "network.domain", "value": "a.example"},
                "status": "found",
                "enrichment": {
                    "classification": "malicious",
                    "score": 250,
                    "related": [{"kind": "network.domain", "value": "c.example"}],
                },
            }]}))
            .unwrap(),
            format: OutputFormat::Json,
            artifact: None,
            log: false,
        }]),
        _ => Reply::Outputs(vec![]),
    });
    let run = env
        .start(
            intel_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"text", "a.txt", SubmissionParams::default())
        .await;
    assert_eq!(
        env.wait_terminal(task_id).await.status,
        TaskState::Completed
    );

    let stored: Vec<(String, String, Option<i16>, Option<String>)> = sqlx::query_as(
        "select i.value, e.answer::text, e.score, e.error from indicator_enrichments e \
         join indicators i on i.id = e.indicator_id order by i.value",
    )
    .fetch_all(env.pool())
    .await
    .unwrap();
    assert_eq!(
        stored,
        [
            ("a.example".into(), "found".into(), Some(100), None),
            (
                "b.example".into(),
                "failed".into(),
                None,
                Some("no answer".into())
            ),
        ],
        "a score over 100 is read as 100; an unanswered indicator fails"
    );
    let gaps = env.gaps(task_id).await;
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!(gaps[0].cause, TaskGapCause::Gap(GapCode::ToolFailed));
    assert_eq!(gaps[0].message, "The lookup of 1 of 2 indicators failed");
    let report = intel_report(&env, task_id).await;
    assert_eq!(report.indicators, json!([]));
    let sighted: Vec<String> = sqlx::query_scalar(
        "select distinct i.value from indicator_sightings s join indicators i \
         on i.id = s.indicator_id where s.task_id = $1 order by 1",
    )
    .bind(task_id)
    .fetch_all(env.pool())
    .await
    .unwrap();
    assert_eq!(
        sighted,
        ["a.example", "b.example"],
        "c.example is only related"
    );
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_replay_records_sightings_from_the_copied_report() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|_, _, _| {
        Reply::Outputs(vec![ioc_report("ioc", &[("network.domain", "a.example")])])
    });
    let run = env
        .start(
            routing(vec![spec("ioc", Stage::Static, ".*")], vec![]),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let first = env
        .submit(&run, b"text", "a.txt", SubmissionParams::default())
        .await;
    assert_eq!(env.wait_terminal(first).await.status, TaskState::Completed);
    // As for a report stored before sightings existed, not backfilled yet.
    sqlx::query("delete from indicator_sightings")
        .execute(env.pool())
        .await
        .unwrap();

    let second = env
        .submit(&run, b"text", "a.txt", SubmissionParams::default())
        .await;
    assert_eq!(env.wait_terminal(second).await.status, TaskState::Completed);
    let jobs = env.jobs(second).await;
    let root = &env.artifacts(second).await["root"];
    assert_eq!(job(&jobs, root, "ioc").state, "cached");
    let sighted: i64 =
        sqlx::query_scalar("select count(*) from indicator_sightings where task_id = $1")
            .bind(second)
            .fetch_one(env.pool())
            .await
            .unwrap();
    assert_eq!(sighted, 1);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_lookup_asked_to_retry_now_waits() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, _| match analyzer {
        "intel" => Reply::Fail(JobRunError::RetryAfter {
            after: Duration::ZERO,
            message: "busy".into(),
        }),
        _ => Reply::Outputs(vec![]),
    });
    let run = env
        .start(
            intel_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let indicator_id: i64 = sqlx::query_scalar(
        "insert into indicators (kind, value) values ('network.domain', 'a.example') returning id",
    )
    .fetch_one(env.pool())
    .await
    .unwrap();
    run.handle
        .enqueue_enrichment(
            indicator_id,
            &["intel".to_owned()],
            malbox_scheduler::LookupMode::Force,
            None,
        )
        .await
        .unwrap();
    for _ in 0..100 {
        if host.calls("intel", "lookup") > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        host.calls("intel", "lookup"),
        1,
        "a retry of 0 s waits for the backoff, at least 1 s"
    );
    let attempts: i16 = sqlx::query_scalar("select attempts from indicator_enrichment_queue")
        .fetch_one(env.pool())
        .await
        .unwrap();
    assert_eq!(attempts, 0, "waiting is not failing");
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_lookup_runs_outside_tasks_and_notifies_earlier_tasks() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, name, _| match (analyzer, name) {
        ("ioc", _) => Reply::Outputs(vec![ioc_report("ioc", &[("network.domain", "a.example")])]),
        ("intel", "lookup") => Reply::Outputs(vec![answers(&[("a.example", "malicious")], None)]),
        ("intel", _) => Reply::Outputs(vec![answers(&[("a.example", "clean")], None)]),
        _ => Reply::Outputs(vec![]),
    });
    let run = env
        .start(
            intel_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"text", "a.txt", SubmissionParams::default())
        .await;
    assert_eq!(
        env.wait_terminal(task_id).await.status,
        TaskState::Completed
    );

    let indicator_id: i64 = sqlx::query_scalar(
        "select id from indicators where kind = 'network.domain' and value = 'a.example'",
    )
    .fetch_one(env.pool())
    .await
    .unwrap();
    let mut rx = run.handle.subscribe();
    run.handle
        .enqueue_enrichment(
            indicator_id,
            &["intel".to_owned()],
            malbox_scheduler::LookupMode::Force,
            None,
        )
        .await
        .unwrap();
    let event = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let LiveEvent::Indicator(e) = rx.recv().await.unwrap() {
                return e;
            }
        }
    })
    .await
    .expect("an indicator event within 10 s");
    assert_eq!(event.task_id, task_id);
    assert_eq!(event.indicator_id, indicator_id);
    assert_eq!(event.from.as_deref(), Some("clean"));
    assert_eq!(event.to, "malicious");
    assert_eq!(host.calls("intel", "lookup"), 1);

    let mut queued = 1;
    for _ in 0..50 {
        queued = sqlx::query_scalar::<_, i64>("select count(*) from indicator_enrichment_queue")
            .fetch_one(env.pool())
            .await
            .unwrap();
        if queued == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(queued, 0);
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn indicator_connector_is_skipped_without_indicators() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, _| match analyzer {
        "ioc" => Reply::Outputs(vec![ioc_report("ioc", &[("network.ipv4", "1.2.3.4")])]),
        _ => Reply::Outputs(vec![]),
    });
    let run = env
        .start(
            intel_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, b"text", "a.txt", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;
    assert_eq!(task.status, TaskState::Completed);

    let jobs = env.jobs(task_id).await;
    let root = &env.artifacts(task_id).await["root"];
    let intel = job(&jobs, root, "intel");
    assert_eq!(intel.state, "skipped");
    assert_eq!(
        intel.error_message.as_deref(),
        Some("skipped: no matching indicators")
    );
    assert_eq!(host.calls("intel", "a.txt"), 0);
    env.finish(run).await;
}

/// `zip_routing()` plus the task connector `push`.
fn push_routing() -> RoutingTable {
    let mut analyzers = vec![
        spec("extractor", Stage::Extract, "archive/zip"),
        spec("pe", Stage::Static, "executable/.*"),
    ];
    analyzers.push(AnalyzerSpec {
        connector: Some(ConnectorConfig::Task {}),
        ..spec("push", Stage::Final, ".*")
    });
    routing(analyzers, vec![])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_connector_runs_after_everything_else() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(extract_two);
    let run = env
        .start(
            push_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;
    assert_eq!(task.status, TaskState::Completed);

    let jobs = env.jobs(task_id).await;
    let root = &env.artifacts(task_id).await["root"];
    let push = job(&jobs, root, "push");
    assert_eq!(push.stage, "final");
    assert_eq!(push.state, "completed");
    assert_eq!(jobs.iter().filter(|j| j.analyzer == "push").count(), 1);

    let configs = host.configs.lock().unwrap().clone();
    let last = configs.last().expect("runner calls");
    let summary: malbox_plugin_core::report::TaskSummary =
        serde_json::from_str(&last[job_config::TASK_SUMMARY]).expect("a task summary");
    assert_eq!(summary.task_id, task_id);
    assert_eq!(summary.target, "a.zip");
    assert_eq!(
        configs
            .iter()
            .filter(|c| c.contains_key(job_config::TASK_SUMMARY))
            .count(),
        1,
        "only push gets the summary"
    );
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn final_plugin_reads_earlier_reports() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let routing = routing(
        vec![
            spec("extractor", Stage::Extract, "archive/zip"),
            spec("pe", Stage::Static, "executable/.*"),
            spec("summarize", Stage::Final, ".*"),
        ],
        vec![],
    );
    let host = FakeHostRunner::new(|analyzer, name, n| match analyzer {
        "pe" => Reply::Outputs(vec![ioc_report(
            "pe",
            &[("network.domain", "evil.example")],
        )]),
        "summarize" => {
            let report = ReportBuilder::new("summarize", "1.0.0")
                .verdict(Classification::Malicious, Some(100), None)
                .build();
            Reply::Outputs(vec![PluginOutput {
                result_name: "report".into(),
                data: serde_json::to_vec(&report).unwrap(),
                format: OutputFormat::Json,
                artifact: None,
                log: false,
            }])
        }
        _ => extract_two(analyzer, name, n),
    });
    let run = env
        .start(routing, Arc::clone(&host), FakeDetonationRunner::none())
        .await;
    let task_id = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;
    assert_eq!(task.status, TaskState::Completed);

    let jobs = env.jobs(task_id).await;
    let root = &env.artifacts(task_id).await["root"];
    assert_eq!(jobs.iter().filter(|j| j.analyzer == "summarize").count(), 1);
    let summarize = job(&jobs, root, "summarize");
    assert_eq!(summarize.stage, "final");
    assert_eq!(summarize.state, "completed");

    let reads = host.reads.lock().unwrap().clone();
    let with_reader: Vec<_> = reads.iter().filter(|(_, r)| r.is_some()).collect();
    assert_eq!(
        with_reader.len(),
        1,
        "only summarize gets a reader: {reads:?}"
    );
    let (analyzer, Some((index, reports))) = with_reader[0] else {
        unreachable!()
    };
    assert_eq!(analyzer, "summarize");
    assert!(index.iter().all(|e| e.plugin != "summarize"), "{index:?}");
    let pe = index
        .iter()
        .position(|e| e.plugin == "pe")
        .expect("pe report in the index");
    assert_eq!(index[pe].artifact.name, "x.exe");
    assert_eq!(index[pe].stage.as_deref(), Some("static"));
    assert_eq!(reports[pe]["indicators"][0]["value"], "evil.example");

    let stored = plugin_reports::fetch_plugin_reports_for_task(env.pool(), task_id)
        .await
        .unwrap();
    let summary = stored
        .iter()
        .find(|r| r.plugin_name == "summarize")
        .expect("summarize report stored");
    assert_eq!(summary.classification, None);
    assert_ne!(
        task.verdict_classification,
        Some(DbClassification::Malicious)
    );
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failing_task_connector_keeps_the_task_completed() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, name, n| match analyzer {
        "push" => Reply::Fail(JobRunError::failed(ErrorCode::PluginError, "push refused")),
        _ => extract_two(analyzer, name, n),
    });
    let run = env
        .start(
            push_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;
    assert_eq!(task.status, TaskState::Completed);
    let jobs = env.jobs(task_id).await;
    let root = &env.artifacts(task_id).await["root"];
    assert_eq!(job(&jobs, root, "push").state, "failed");
    assert_eq!(task.error_count, 0, "a failed push is not a task error");
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_task_does_not_push() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, _, _| match analyzer {
        "extractor" => Reply::Fail(JobRunError::failed(
            ErrorCode::InvalidInput,
            "broken archive",
        )),
        _ => Reply::Outputs(vec![]),
    });
    let run = env
        .start(
            push_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    let task = env.wait_terminal(task_id).await;
    assert_eq!(task.status, TaskState::Failed);
    let jobs = env.jobs(task_id).await;
    assert!(
        !jobs.iter().any(|j| j.analyzer == "push"),
        "no push job: {jobs:?}"
    );
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rescan_pushes_again() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|analyzer, name, n| match analyzer {
        "push" => Reply::Outputs(vec![ioc_report(
            "push",
            &[("network.domain", "push.example")],
        )]),
        _ => extract_two(analyzer, name, n),
    });
    let run = env
        .start(
            push_routing(),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let task_id = env
        .submit(&run, ZIP, "a.zip", SubmissionParams::default())
        .await;
    assert_eq!(
        env.wait_terminal(task_id).await.status,
        TaskState::Completed
    );
    let root = env.artifacts(task_id).await["root"].clone();
    run.handle
        .rescan_artifact(task_id, root.id, vec!["extractor".into()], CacheUse::Bypass)
        .await
        .expect("rescan");
    assert_eq!(
        env.wait_terminal(task_id).await.status,
        TaskState::Completed
    );
    assert_eq!(host.calls("push", "a.zip"), 2);
    assert_eq!(host.calls("extractor", "a.zip"), 2);
    // The second push does not read the first one's report.
    let configs = host.configs.lock().unwrap().clone();
    let last = configs.last().expect("runner calls");
    let summary: malbox_plugin_core::report::TaskSummary =
        serde_json::from_str(&last[job_config::TASK_SUMMARY]).unwrap();
    assert!(
        summary.indicators.iter().all(|i| i.value != "push.example"),
        "{summary:?}"
    );
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fetch_asks_connectors_by_priority_and_checks_the_digest() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let fetch_spec = |name: &str, priority: i32| AnalyzerSpec {
        connector: Some(ConnectorConfig::Fetch { priority }),
        ..spec(name, Stage::Static, ".*")
    };
    let wanted = b"the real sample";
    let hash = hashing::get_sha256(wanted);
    let host = FakeHostRunner::fetching(|connector, _| match connector {
        "high" => Ok(Some(b"something else".to_vec())),
        "low" => Ok(Some(b"the real sample".to_vec())),
        _ => Ok(None),
    });
    let run = env
        .start(
            routing(vec![fetch_spec("low", 1), fetch_spec("high", 5)], vec![]),
            Arc::clone(&host),
            FakeDetonationRunner::none(),
        )
        .await;
    let fetched = run.handle.fetch_sample(&hash).await.unwrap().unwrap();
    assert_eq!(fetched.data, wanted);
    assert_eq!(fetched.connector, "low");
    assert_eq!(*host.fetches.lock().unwrap(), ["high", "low"]);
    // Any case is accepted; anything but a digest is refused without asking.
    let upper = run.handle.fetch_sample(&hash.to_uppercase()).await.unwrap();
    assert_eq!(upper.map(|f| f.data), Some(wanted.to_vec()));
    assert!(matches!(
        run.handle.fetch_sample("abcd").await,
        Err(FetchError::InvalidHash(_))
    ));
    assert_eq!(host.fetches.lock().unwrap().len(), 4);

    // Nobody has it: the wrong digest is reported as a failure.
    let missing = run.handle.fetch_sample(&"0".repeat(64)).await;
    match missing {
        Err(FetchError::Failed(message)) => assert!(
            message.starts_with("high: returned a sample whose digest is "),
            "{message}"
        ),
        other => panic!("expected a failure, got {other:?}"),
    }
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fetch_without_connectors() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let run = env
        .start(
            zip_routing(),
            FakeHostRunner::fetching(|_, _| Ok(None)),
            FakeDetonationRunner::none(),
        )
        .await;
    assert!(matches!(
        run.handle.fetch_sample(&"a".repeat(64)).await,
        Err(FetchError::NoConnector)
    ));
    env.finish(run).await;
}

/// Run a detonation of plugins that report `result` until its job is
/// canceled and the observation ends for `reason`; the task and its job.
async fn canceled_detonation(
    env: &Env,
    reason: StopReason,
    result: impl Fn() -> Result<Vec<PluginOutput>, JobRunError> + Send + Sync + 'static,
) -> (Task, Job) {
    let lease = env.seed_machine().await;
    let runner = FakeDetonationRunner::slots(lease, 1, move |_| {
        vec![PluginOutputs {
            plugin: "mon".into(),
            result: result(),
        }]
    });
    *runner.until_canceled.lock().unwrap() = Some(reason);
    let run = env
        .start(
            routing(vec![], vec![profile("dyn", "executable/.*")]),
            FakeHostRunner::new(|_, _, _| Reply::Outputs(vec![])),
            Arc::<FakeDetonationRunner>::clone(&runner),
        )
        .await;
    let task_id = env
        .submit(&run, b"MZ c", "c.exe", SubmissionParams::default())
        .await;
    while runner.runs().is_empty() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let id = env.jobs(task_id).await[0].id;
    run.handle.cancel_job(task_id, id).await.expect("cancel");
    let task = env.wait_terminal(task_id).await;
    let job = env.jobs(task_id).await.swap_remove(0);
    assert_eq!(runner.runs().len(), 1, "not detonated again");
    run.token.cancel();
    run.join.await.expect("orchestrator join");
    (task, job)
}

/// What a plugin that stopped cleanly returns: a report and a dropped file.
fn mon_results() -> Vec<PluginOutput> {
    vec![
        report("mon", &["seen"]),
        artifact("dropped.txt", b"dropped", ArtifactRelation::Dropped),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn canceled_detonation_keeps_what_its_plugins_returned() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let (task, job) = canceled_detonation(&env, StopReason::Canceled, || Ok(mon_results())).await;
    assert_eq!(job.state, "canceled");
    assert_eq!(job.canceled_by, Some(CancelCause::User));
    assert_eq!(job.error_message.as_deref(), Some("job canceled by user"));
    assert_eq!(
        job.detonation_end.map(|end| end.reason),
        Some(StopReason::Canceled)
    );
    assert!(task.partial);
    let reports = plugin_reports::fetch_plugin_reports_for_task(env.pool(), task.id)
        .await
        .unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].labels, ["seen"]);
    let dropped = env.artifacts(task.id).await["dropped.txt"].clone();
    assert!(dropped.analyze, "admitted: {dropped:?}");
    assert_eq!(dropped.state, "done");
    env.db.drop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_after_the_observation_ended_keeps_the_completion() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let (task, job) = canceled_detonation(&env, StopReason::Timeout, || Ok(mon_results())).await;
    assert_eq!(job.state, "completed");
    assert_eq!(job.canceled_by, None);
    assert!(!task.partial);
    env.db.drop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn canceled_detonation_is_not_retried() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let failed = || Err(JobRunError::failed(ErrorCode::Timeout, "collector timeout"));
    let (_, job) = canceled_detonation(&env, StopReason::Timeout, failed).await;
    assert_eq!(job.state, "canceled");
    assert_eq!(job.canceled_by, Some(CancelCause::User));
    env.db.drop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detonation_end_is_stored_with_the_outcome() {
    let Some(env) = Env::new(|c| c.retry_backoff_secs = 3600).await else {
        return;
    };
    // Rejects an end on a job that is still running.
    for sql in [
        "create function reject_early_end() returns trigger language plpgsql as \
         $$ begin raise exception 'detonation_end of a running job'; end $$",
        "create trigger reject_early_end before update on jobs for each row \
         when (new.state = 'running' and new.detonation_end is not null) \
         execute function reject_early_end()",
    ] {
        sqlx::query(sql).execute(env.pool()).await.unwrap();
    }
    let lease = env.seed_machine().await;
    let runner = FakeDetonationRunner::slots(lease, 1, |name| {
        vec![PluginOutputs {
            plugin: "mon".into(),
            result: match name {
                "ok.exe" => Ok(vec![]),
                _ => Err(JobRunError::failed(ErrorCode::Timeout, "collector timeout")),
            },
        }]
    });
    let run = env
        .start(
            routing(vec![], vec![profile("dyn", "executable/.*")]),
            FakeHostRunner::new(|_, _, _| Reply::Outputs(vec![])),
            runner,
        )
        .await;
    for (name, state) in [("ok.exe", "completed"), ("retried.exe", "ready")] {
        let task_id = env
            .submit(&run, name.as_bytes(), name, SubmissionParams::default())
            .await;
        let job = loop {
            let job = env.jobs(task_id).await.into_iter().next();
            if let Some(job) = job
                && job.state == state
                && job.attempts == 1
            {
                break job;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(
            job.detonation_end.map(|end| end.0),
            Some(OBSERVED),
            "{name}"
        );
    }
    env.finish(run).await;
}

impl Env {
    /// The labels in the stored report of the root of `task_id`, read from
    /// the row and from the file it points to, and the file's path.
    async fn stored_report(&self, task_id: i32) -> Option<(Vec<String>, String, String)> {
        let reports = plugin_reports::fetch_plugin_reports_for_task(self.pool(), task_id)
            .await
            .unwrap();
        let row = reports.into_iter().next()?;
        let file = self.core.blobs.get_report(&row.report_path).await.unwrap();
        let file: serde_json::Value = serde_json::from_slice(&file.expect("stored")).unwrap();
        let label = file["verdict"]["labels"][0].as_str().unwrap().to_owned();
        Some((row.labels, label, row.report_path))
    }

    /// Rescan the root of `task_id` with every plugin.
    async fn rescan(&self, run: &Running, task_id: i32, cache: CacheUse) {
        let root = self.artifacts(task_id).await["root"].clone();
        run.handle
            .rescan_artifact(task_id, root.id, vec![], cache)
            .await
            .expect("rescan");
        self.wait_terminal(task_id).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rescan_leaves_the_reports_replayed_from_it_alone() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    let host = FakeHostRunner::new(|_, _, n| Reply::Outputs(vec![report("pe", &[&n.to_string()])]));
    let pe = routing(vec![spec("pe", Stage::Static, "executable/.*")], vec![]);
    let run = env.start(pe, host, FakeDetonationRunner::none()).await;
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let id = env
            .submit(&run, b"MZ r", "r.exe", SubmissionParams::default())
            .await;
        env.wait_terminal(id).await;
        tasks.push(id);
    }
    let (source, replayed) = (tasks[0], tasks[1]);
    assert_eq!(env.jobs(replayed).await[0].state, "cached");
    let first = env.stored_report(source).await.unwrap();
    assert_eq!(env.stored_report(replayed).await.unwrap(), first);

    env.rescan(&run, source, CacheUse::Bypass).await;
    let (labels, label, second_path) = env.stored_report(source).await.unwrap();
    assert_eq!((labels[0].as_str(), label.as_str()), ("1", "1"));
    assert_eq!(
        env.stored_report(replayed).await.unwrap(),
        first,
        "the other task's result does not change"
    );

    // Nobody points to the first report anymore: its file goes.
    env.rescan(&run, replayed, CacheUse::Bypass).await;
    let (labels, label, _) = env.stored_report(replayed).await.unwrap();
    assert_eq!((labels[0].as_str(), label.as_str()), ("2", "2"));
    assert!(!env.core.blobs.report_exists(&first.2).await.unwrap());
    assert!(env.core.blobs.report_exists(&second_path).await.unwrap());
    env.finish(run).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn report_of_an_interrupted_attempt_is_not_the_retrys() {
    let Some(env) = Env::new(|_| {}).await else {
        return;
    };
    // Only the first run of all reports something.
    let host = FakeHostRunner::new(|_, _, n| {
        Reply::Outputs(if n == 0 {
            vec![report("pe", &["stale"])]
        } else {
            vec![]
        })
    });
    let pe = || routing(vec![spec("pe", Stage::Static, "executable/.*")], vec![]);
    let run = env
        .start(pe(), Arc::clone(&host), FakeDetonationRunner::none())
        .await;
    let submit = async |run: &Running| {
        let id = env
            .submit(run, b"MZ r", "r.exe", SubmissionParams::default())
            .await;
        env.wait_terminal(id).await;
        id
    };
    let first = submit(&run).await;
    let (_, _, stale_path) = env.stored_report(first).await.unwrap();
    run.token.cancel();
    run.join.await.expect("orchestrator join");

    // As if the daemon had died between storing the report and completing
    // the job.
    for sql in [
        "update jobs set state = 'running', completed_on = null",
        "update task_artifacts set state = 'running'",
        "update tasks set status = 'running'",
        "delete from result_cache",
    ] {
        sqlx::query(sql).execute(env.pool()).await.unwrap();
    }
    let run = env
        .start(pe(), Arc::clone(&host), FakeDetonationRunner::none())
        .await;
    env.wait_terminal(first).await;
    assert_eq!(host.calls("pe", "r.exe"), 2);
    assert_eq!(env.jobs(first).await[0].state, "completed");
    assert_eq!(env.stored_report(first).await, None);
    assert!(!env.core.blobs.report_exists(&stale_path).await.unwrap());

    let second = submit(&run).await;
    assert_eq!(env.jobs(second).await[0].state, "cached");
    assert_eq!(env.stored_report(second).await, None);
    env.finish(run).await;
}
