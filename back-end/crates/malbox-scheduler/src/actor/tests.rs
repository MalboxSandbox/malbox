//! Actor tests against a real Postgres, playing the executors themselves.

use arc_swap::ArcSwap;
use malbox_config::OrchestrationConfig;
use malbox_database::repositories::samples::{self, Sample};
use malbox_database::repositories::tasks::TaskVisibility;
use malbox_file_identification::{Identification, Identify, IdentifyTrace};
use malbox_utils::BlobStore;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::RoutingTable;
use crate::executor::Executors;
use crate::live::LiveEvents;
use crate::policy::Decision;
use crate::running::RunningJobs;
use crate::submission::{NewSubmission, create_task};
use crate::testdb::TestDb;

struct PlainText;

impl Identify for PlainText {
    fn identify(&self, _data: &[u8], _name: Option<&str>) -> Identification {
        Identification {
            artifact_type: "text/plain".into(),
            mime: "text/plain".into(),
            description: "text".into(),
            trace: IdentifyTrace::default(),
        }
    }

    fn canonical_extension(&self, _artifact_type: &str, _mime: &str) -> Option<String> {
        None
    }
}

/// A running task with one job on its root artifact, and nothing else
/// running.
struct Fixture {
    db: TestDb,
    _dir: tempfile::TempDir,
    shared: Arc<Shared>,
    root: TaskArtifact,
    job: Job,
}

impl Fixture {
    async fn new() -> Option<Self> {
        let db = TestDb::create().await?;
        let dir = tempfile::tempdir().expect("tempdir");
        let core = OrchestratorCore {
            db: db.pool.clone(),
            blobs: Arc::new(BlobStore::local(dir.path()).expect("blob store")),
            settings: Arc::new(OrchestrationConfig::default()),
            network: Arc::default(),
            network_ca: None,
            identifier: Arc::new(PlainText),
            events: Arc::new(()),
            guest: Arc::default(),
        };
        let sample = samples::insert_sample(
            &db.pool,
            Sample {
                file_size: 1,
                file_type: "fake".into(),
                md5: "a".repeat(32),
                crc32: "a".repeat(8),
                sha1: "a".repeat(40),
                sha256: "a".repeat(64),
                sha512: "a".repeat(128),
                ssdeep: "not-available".into(),
            },
        )
        .await
        .expect("insert sample");
        let (task, root) = create_task(
            &core,
            NewSubmission {
                sample,
                identification: PlainText.identify(b"", None),
                target: "a.txt".into(),
                plugins: vec![],
                excluded_plugins: vec![],
                timeout: 60,
                priority: 1,
                platform: None,
                snapshot_id: None,
                machine_id: None,
                owner: None,
                visibility: TaskVisibility::Instance,
                tags: None,
                params: SubmissionParams::default(),
                parent_task_id: None,
            },
        )
        .await
        .expect("create task");
        let job = jobs::insert_job(
            &db.pool,
            &NewJob {
                task_id: task.id,
                artifact_id: root.id,
                kind: "detonation",
                analyzer: "dyn",
                stage: "dynamic",
                priority: 1,
                state: "ready",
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
        artifacts::update_artifact_state(&db.pool, root.id, "running", None, None)
            .await
            .expect("artifact runs");
        let token = CancellationToken::new();
        let routing = RoutingTable::new(Vec::new(), BTreeMap::new(), Vec::new());
        let shared = Arc::new(Shared {
            core: Arc::new(core),
            routing: Arc::new(ArcSwap::from_pointee(routing)),
            running: RunningJobs::new(token.clone()),
            live: Arc::new(LiveEvents::new()),
            executors: Executors::default(),
            // Nobody listens: the tests hand the actor its events.
            commands: mpsc::unbounded_channel().0,
            token,
        });
        Some(Self {
            db,
            _dir: dir,
            shared,
            root,
            job,
        })
    }

    async fn actor(&self) -> TaskActor {
        TaskActor::load(Arc::clone(&self.shared), self.root.task_id)
            .await
            .expect("load")
            .expect("task exists")
    }
}

#[tokio::test]
async fn an_ended_job_does_not_finish_the_task_before_its_files_are_admitted() {
    for retrying in [false, true] {
        let Some(f) = Fixture::new().await else {
            return;
        };
        let mut actor = f.actor().await;
        let job_id = f.job.id;

        // The job ends, with a file, before the actor hears it started.
        let sha256 = "b".repeat(64);
        let path = f
            .shared
            .core
            .blobs
            .put_sample(&sha256, "b".into())
            .await
            .expect("store file");
        let mut tx = f.db.pool.begin().await.expect("begin");
        let child = record_child(
            &mut tx,
            &NewChild {
                parent: &f.root,
                sha256: &sha256,
                size_bytes: 1,
                blob: Blob::Stored(&path),
                artifact_type: "text/plain",
                mime: "text/plain",
                identification: None,
                decision: Decision {
                    disposition: Disposition::Analyze,
                    rule: None,
                },
                bypass: false,
                relation: "dropped",
                source_job_id: job_id,
                source_plugin: Some("mon"),
                name: Some("b.txt"),
                plugin_analyze: true,
            },
        )
        .await
        .expect("record child")
        .expect("a new child");
        jobs::end_job(&mut *tx, job_id, JobEnd::Completed, None)
            .await
            .expect("end job");
        tx.commit().await.expect("commit");

        let late = if retrying {
            ActorEvent::JobRetrying { job_id }
        } else {
            ActorEvent::JobStarted { job_id }
        };
        actor.handle(late).await.expect("late event");
        assert!(!actor.try_finish().await.expect("try to finish"));

        let summary = IngestSummary {
            new_artifacts: vec![child],
            ..IngestSummary::default()
        };
        actor
            .handle(ActorEvent::JobFinished(JobFinished {
                job_id,
                outcome: JobOutcome::Completed(summary),
            }))
            .await
            .expect("job finished");
        assert!(actor.try_finish().await.expect("try to finish"));
        let child = artifacts::fetch_artifact(&f.db.pool, child)
            .await
            .expect("fetch child")
            .expect("child exists");
        assert!(child.analyze, "admitted");
        f.db.drop().await;
    }
}

#[tokio::test]
async fn a_canceled_retry_is_published_without_its_last_failure() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let code = ErrorCode::Timeout;
    jobs::schedule_retry(
        &f.db.pool,
        f.job.id,
        code,
        "slow",
        OffsetDateTime::now_utc(),
    )
    .await
    .expect("schedule retry");
    let mut actor = f.actor().await;
    assert_eq!(actor.jobs[&f.job.id].error_code, Some(code));

    let mut live = f.shared.live.subscribe();
    actor
        .cancel_jobs(&[f.job.id], JOB_CANCELED)
        .await
        .expect("cancel");
    let row = jobs::fetch_job(&f.db.pool, f.job.id)
        .await
        .expect("fetch job")
        .expect("job exists");
    let LiveEvent::Job(published) = live.try_recv().expect("an event") else {
        panic!("a job event expected");
    };
    assert_eq!(published.state, "canceled");
    assert_eq!(published.error_code, None);
    assert_eq!(LiveEvent::Job(published), LiveEvent::job(&row));
    f.db.drop().await;
}
