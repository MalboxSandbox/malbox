use std::collections::{BTreeSet, HashMap};

use futures::{StreamExt, TryStreamExt, stream};
use malbox_database::PgPool;
use malbox_database::error::DatabaseError;
use malbox_database::repositories::{
    artifacts::{ArtifactEdge, TaskArtifact, fetch_edges_from_job},
    jobs::{Job, fetch_task_jobs},
    plugin_reports::{
        DbClassification, PluginReport, fetch_plugin_report, fetch_plugin_reports_for_artifact,
    },
};
use malbox_plugin_sdk::report::{
    ArtifactRef, Block, Indicator, IndicatorKind, PluginInfo, Report, SCHEMA_VERSION, Section, Ttp,
};
use malbox_utils::BlobStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;

use crate::http::dto::{Aggregate, PluginReportView};
use crate::http::error::Error;

/// Full plugin reports read from the blob store at once while embedding them
/// in a report response.
const FULL_REPORT_CONCURRENCY: usize = 8;

#[expect(
    clippy::needless_pass_by_value,
    reason = "a `map_err` adapter, which hands over the error by value"
)]
fn db_err(e: DatabaseError) -> Error {
    Error::Internal(e.to_string())
}

/// A stored artifact and the edge that names it.
type Edge = (ArtifactEdge, TaskArtifact);

/// Encode `value` once into a raw JSON value for a report response.
///
/// # Errors
///
/// Returns [`Error::Internal`] when `value` fails to serialize.
fn to_raw(value: &impl Serialize) -> Result<Box<RawValue>, Error> {
    serde_json::value::to_raw_value(value)
        .map_err(|e| Error::Internal(format!("failed to encode plugin report: {e}")))
}

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
pub(crate) struct ArtifactLink {
    pub result_name: String,
    pub format: String,
    pub size_bytes: i64,
    pub url: String,
    pub artifact_id: i64,
    pub analyze: bool,
}

// ---------------------------------------------------------------------------
// Aggregation
// ---------------------------------------------------------------------------

/// Fold a set of plugin reports into a cross-plugin aggregate. Consumes the
/// reports so each row's `indicators`/`ttps` JSONB is moved out and parsed once
/// (no clone). `plugin_count` is supplied by the caller (declared plugins for a
/// task; distinct reported plugins for a sample).
pub(crate) fn aggregate_plugin_reports(reports: Vec<PluginReport>, plugin_count: u32) -> Aggregate {
    let mut out = Aggregate {
        plugin_count,
        ..Default::default()
    };

    let mut worst: Option<DbClassification> = None;
    let mut max_score: Option<u8> = None;
    let mut seen_iocs: BTreeSet<(IndicatorKind, String)> = BTreeSet::new();
    let mut seen_ttps: BTreeSet<String> = BTreeSet::new();

    for mut r in reports {
        out.report_count += 1;

        if let Some(c) = r.classification {
            *out.classifications
                .entry(c.label().to_string())
                .or_insert(0) += 1;
            worst = Some(match worst {
                Some(w) if w.severity() >= c.severity() => w,
                _ => c,
            });
        }

        if let Some(s) = r.score {
            // Scores are 0..=100; clamp anything out of range into `u8`.
            let s = u8::try_from(s.clamp(0, i16::from(u8::MAX))).expect("clamped into u8 range");
            max_score = Some(max_score.map_or(s, |m| m.max(s)));
        }

        let indicators = std::mem::take(&mut r.indicators);
        if let Ok(inds) = serde_json::from_value::<Vec<Indicator>>(indicators) {
            for ind in inds {
                if seen_iocs.insert((ind.kind.clone(), ind.value.clone())) {
                    out.indicators.push(ind);
                }
            }
        }

        let ttps = std::mem::take(&mut r.ttps);
        if let Ok(ts) = serde_json::from_value::<Vec<Ttp>>(ttps) {
            for ttp in ts {
                if seen_ttps.insert(ttp.id.clone()) {
                    out.ttps.push(ttp);
                }
            }
        }
    }

    out.verdict = worst.map(|w| w.label().to_string());
    out.score = max_score;
    out
}

pub(crate) fn build_plugin_report_envelope(report: &PluginReport) -> serde_json::Value {
    let mut envelope = serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "plugin": {
            "id": report.plugin_name,
            "version": report.plugin_version,
        },
    });

    if let Some(dn) = &report.display_name {
        envelope["plugin"]["display_name"] = serde_json::json!(dn);
    }

    if let Some(c) = report.classification {
        let mut verdict = serde_json::json!({
            "classification": c.label(),
        });
        if let Some(s) = report.score {
            verdict["score"] = serde_json::json!(s);
        }
        if let Some(conf) = report.confidence {
            verdict["confidence"] = serde_json::json!(conf.label());
        }
        if !report.labels.is_empty() {
            verdict["labels"] = serde_json::json!(report.labels);
        }
        envelope["verdict"] = verdict;
    }

    if report.indicators != serde_json::json!([]) {
        envelope["indicators"] = report.indicators.clone();
    }
    if report.ttps != serde_json::json!([]) {
        envelope["ttps"] = report.ttps.clone();
    }
    if let Some(s) = &report.summary {
        envelope["summary"] = serde_json::json!(s);
    }

    envelope
}

// ---------------------------------------------------------------------------
// Report loading / synthesis
// ---------------------------------------------------------------------------

/// Read a plugin's full report JSON from the blob store key `report_path`,
/// validated as a [`Report`] and reshaped by `shape`. A [`ReportShape::Full`]
/// report is kept as the stored bytes.
///
/// `Ok(None)` when the blob is missing or not a valid report, so the caller
/// can synthesize one.
///
/// # Errors
///
/// Returns [`Error::ServiceUnavailable`] when the blob backend fails, so
/// clients do not cache a synthesized stand-in for a report that exists, and
/// [`Error::Internal`] when a reshaped report fails to encode.
async fn load_full_report(
    blobs: &BlobStore,
    report_path: &str,
    shape: ReportShape<'_>,
) -> Result<Option<Box<RawValue>>, Error> {
    let bytes = match blobs.get_report(report_path).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(e) => {
            tracing::warn!(key = report_path, error = %e, "failed to read plugin report blob");
            return Err(Error::ServiceUnavailable(
                "blob storage is unavailable".to_string(),
            ));
        }
    };
    if !matches!(shape, ReportShape::Full) {
        let mut value = match serde_json::from_slice::<Value>(&bytes) {
            Ok(value) => value,
            Err(e) => {
                tracing::warn!(key = report_path, error = %e, "stored plugin report is not valid JSON; synthesizing");
                return Ok(None);
            }
        };
        if let Err(e) = Report::deserialize(&value) {
            tracing::warn!(key = report_path, error = %e, "stored plugin report is not valid JSON; synthesizing");
            return Ok(None);
        }
        shape.apply(&mut value);
        return to_raw(&value).map(Some);
    }
    if let Err(e) = serde_json::from_slice::<Report>(&bytes) {
        tracing::warn!(key = report_path, error = %e, "stored plugin report is not valid JSON; synthesizing");
        return Ok(None);
    }
    let raw = String::from_utf8(Vec::from(bytes))
        .map_err(|e| e.to_string())
        .and_then(|json| RawValue::from_string(json).map_err(|e| e.to_string()));
    match raw {
        Ok(raw) => Ok(Some(raw)),
        Err(e) => {
            tracing::warn!(key = report_path, error = %e, "stored plugin report is not valid JSON; synthesizing");
            Ok(None)
        }
    }
}

/// Encode a synthesized `report`, reshaped by `shape`.
///
/// # Errors
///
/// Returns [`Error::Internal`] when the report fails to encode.
fn encode_report(report: &Report, shape: ReportShape<'_>) -> Result<Box<RawValue>, Error> {
    if matches!(shape, ReportShape::Full) {
        return to_raw(report);
    }
    let mut value = serde_json::to_value(report)
        .map_err(|e| Error::Internal(format!("failed to encode plugin report: {e}")))?;
    shape.apply(&mut value);
    to_raw(&value)
}

/// How a full report is reshaped before a response embeds it.
#[derive(Clone, Copy, Debug)]
enum ReportShape<'a> {
    /// The report as stored.
    Full,
    /// Only the outline blocks of every section, recursively (see
    /// [`outline_sections`]).
    Outline,
    /// Only the top-level sections with one of the given ids.
    Sections(&'a [&'a str]),
}

impl ReportShape<'_> {
    /// Reshape the JSON of a valid [`Report`] in place.
    fn apply(self, report: &mut Value) {
        let Some(sections) = report.get_mut("sections").and_then(Value::as_array_mut) else {
            return;
        };
        match self {
            Self::Full => {}
            Self::Outline => outline_sections(sections),
            Self::Sections(ids) => sections.retain(|section| {
                section
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| ids.contains(&id))
            }),
        }
    }
}

/// Keep only the outline blocks of every section and, recursively, of its
/// `children`; a section that lost blocks gets `"omitted_blocks": <count>`.
fn outline_sections(sections: &mut [Value]) {
    for section in sections.iter_mut().filter_map(Value::as_object_mut) {
        if let Some(blocks) = section.get_mut("blocks").and_then(Value::as_array_mut) {
            let before = blocks.len();
            blocks.retain(is_outline_block);
            let omitted = before - blocks.len();
            if omitted > 0 {
                section.insert("omitted_blocks".to_string(), omitted.into());
            }
        }
        if let Some(children) = section.get_mut("children").and_then(Value::as_array_mut) {
            outline_sections(children);
        }
    }
}

/// Whether an outline keeps `block`: callouts, images, and process trees.
fn is_outline_block(block: &Value) -> bool {
    match block.get("type").and_then(Value::as_str) {
        Some("callout" | "image") => true,
        Some("tree") => block
            .get("style")
            .is_none_or(|style| style.as_str() == Some("process")),
        _ => false,
    }
}

fn edge_display_name(edge: &ArtifactEdge, child: &TaskArtifact) -> String {
    edge.name.clone().unwrap_or_else(|| child.sha256.clone())
}

fn is_json(child: &TaskArtifact) -> bool {
    child.mime == "application/json"
}

pub(crate) fn synthesize_report(
    plugin_name: &str,
    artifacts: &[(ArtifactEdge, TaskArtifact)],
) -> Report {
    let sections = artifacts
        .iter()
        .map(|(edge, child)| {
            let name = edge_display_name(edge, child);
            let block = if is_json(child) {
                Block::Json {
                    data: serde_json::json!({ "$ref": name }),
                    collapsed: true,
                }
            } else {
                Block::Download {
                    artifact: name.clone(),
                    label: format!("Download {name}"),
                }
            };
            Section {
                id: name.clone(),
                title: name,
                blocks: vec![block],
                source: None,
                collapsed: false,
                view: None,
                topic: None,
                children: Vec::new(),
            }
        })
        .collect();

    let artifact_refs: Vec<ArtifactRef> = artifacts
        .iter()
        .map(|(edge, child)| ArtifactRef::new(edge_display_name(edge, child), "other"))
        .collect();

    Report {
        schema_version: SCHEMA_VERSION,
        plugin: PluginInfo {
            id: plugin_name.to_string(),
            version: String::new(),
            display_name: None,
        },
        verdict: None,
        indicators: vec![],
        ttps: vec![],
        artifacts: artifact_refs,
        summary: None,
        sections,
        sources: vec![],
        views: vec![],
        raw: None,
    }
}

// ---------------------------------------------------------------------------
// Artifact links and plugin views
// ---------------------------------------------------------------------------

/// The edges `plugin_name` emitted, keeping only those with stored content.
pub(crate) fn plugin_edges(
    edges: &[(ArtifactEdge, TaskArtifact)],
    plugin_name: &str,
) -> Vec<(ArtifactEdge, TaskArtifact)> {
    edges
        .iter()
        .filter(|(e, c)| {
            e.source_plugin.as_deref() == Some(plugin_name) && c.storage_path.is_some()
        })
        .cloned()
        .collect()
}

pub(crate) fn artifact_links(
    task_id: i32,
    edges: &[(ArtifactEdge, TaskArtifact)],
) -> Vec<ArtifactLink> {
    edges
        .iter()
        .map(|(edge, child)| ArtifactLink {
            result_name: edge_display_name(edge, child),
            format: if is_json(child) { "json" } else { "bytes" }.to_string(),
            size_bytes: child.size_bytes,
            url: format!("/v1/tasks/{}/artifacts/{}/content", task_id, child.id),
            artifact_id: child.id,
            analyze: child.analyze,
        })
        .collect()
}

fn job_failed(job: &Job) -> bool {
    matches!(job.state.as_str(), "failed" | "canceled" | "skipped")
}

fn job_finished(job: &Job) -> bool {
    !matches!(job.state.as_str(), "blocked" | "ready" | "running")
}

/// Whether `job` failed to produce `plugin_name`'s report: a guest plugin of a
/// detonation fails once the detonation finishes without its report, any
/// other plugin only when its job failed.
fn job_failed_for_plugin(job: &Job, plugin_name: &str) -> bool {
    if job.kind == "detonation" && job.analyzer != plugin_name {
        job_finished(job)
    } else {
        job_failed(job)
    }
}

// ---------------------------------------------------------------------------
// Report detail (`?include=`)
// ---------------------------------------------------------------------------

/// How much of each plugin's report a report response embeds, chosen by the
/// `include` query parameter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ReportDetail {
    /// Summary envelopes without sections (no `include`).
    #[default]
    Summary,
    /// Every plugin's full report with sections (`include=sections`).
    Sections,
    /// Every plugin's full report with only the outline blocks of each
    /// section (`include=outline`): callouts, images, and process trees, a
    /// section that lost blocks carrying `omitted_blocks`.
    Outline,
}

impl ReportDetail {
    /// Parse the `include` query parameter.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnprocessableEntity`] for any value but `sections` or
    /// `outline`.
    pub(crate) fn from_include(include: Option<&str>) -> Result<Self, Error> {
        match include {
            None => Ok(Self::Summary),
            Some("sections") => Ok(Self::Sections),
            Some("outline") => Ok(Self::Outline),
            Some(_) => Err(Error::unprocessable_entity([(
                "include",
                "must be 'sections' or 'outline'",
            )])),
        }
    }
}

/// One plugin's report inputs on an artifact: its stored summary row, whether
/// it failed without one, and the stored artifacts it emitted.
struct PluginSource<'a> {
    plugin_name: &'a str,
    row: Option<&'a PluginReport>,
    failed: bool,
    edges: Vec<Edge>,
}

impl PluginSource<'_> {
    /// The full report as the per-plugin endpoints return it, reshaped by
    /// `shape`, and whether it was synthesized: the stored blob, else one
    /// synthesized from the emitted artifacts; `None` when the plugin failed
    /// without a report.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ServiceUnavailable`] when the blob backend fails and
    /// [`Error::Internal`] when a report fails to encode.
    async fn full_report(
        &self,
        blobs: &BlobStore,
        shape: ReportShape<'_>,
    ) -> Result<(Option<Box<RawValue>>, bool), Error> {
        let stored = match self.row {
            Some(row) => load_full_report(blobs, &row.report_path, shape).await?,
            None if self.failed => return Ok((None, false)),
            None => None,
        };
        if let Some(raw) = stored {
            return Ok((Some(raw), false));
        }
        let report = synthesize_report(self.plugin_name, &self.edges);
        Ok((Some(encode_report(&report, shape)?), true))
    }

    /// The plugin's view at `detail`, its artifacts linked under `task_id`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ServiceUnavailable`] when the blob backend fails and
    /// [`Error::Internal`] when a report fails to encode.
    async fn into_view(
        self,
        blobs: &BlobStore,
        task_id: i32,
        detail: ReportDetail,
        source_task_id: Option<i32>,
    ) -> Result<PluginReportView, Error> {
        let (report, synthesized) = match detail {
            ReportDetail::Summary => (
                self.row
                    .map(|row| to_raw(&build_plugin_report_envelope(row)))
                    .transpose()?,
                false,
            ),
            ReportDetail::Sections => self.full_report(blobs, ReportShape::Full).await?,
            ReportDetail::Outline => self.full_report(blobs, ReportShape::Outline).await?,
        };
        Ok(PluginReportView {
            plugin_name: self.plugin_name.to_string(),
            report,
            synthesized,
            failed: self.failed,
            artifacts: artifact_links(task_id, &self.edges),
            source_task_id,
        })
    }
}

/// Whether `job` ran `plugin_name` on `artifact_id`: as its analyzer, or as a
/// guest plugin of a detonation.
fn job_runs_plugin(job: &Job, artifact_id: i64, plugin_name: &str) -> bool {
    job.artifact_id == artifact_id
        && (job.analyzer == plugin_name
            || (job.kind == "detonation"
                && job.guest_plugins.iter().flatten().any(|p| p == plugin_name)))
}

/// `plugin_name`'s jobs on `artifact_id` and the stored artifacts they emitted
/// for it.
async fn plugin_jobs_and_edges(
    pool: &PgPool,
    task_id: i32,
    artifact_id: i64,
    plugin_name: &str,
) -> Result<(Vec<Job>, Vec<Edge>), DatabaseError> {
    let mut jobs = fetch_task_jobs(pool, task_id).await?;
    jobs.retain(|j| job_runs_plugin(j, artifact_id, plugin_name));
    let mut edges = Vec::new();
    for job in &jobs {
        edges.extend(plugin_edges(
            &fetch_edges_from_job(pool, job.id).await?,
            plugin_name,
        ));
    }
    Ok((jobs, edges))
}

/// Plugin views for one artifact, derived from its jobs: one view per host
/// job, and per detonation job one view per guest plugin with a report plus,
/// once the job has finished, a failed view for every guest plugin it ran
/// without producing one. At [`ReportDetail::Sections`] and
/// [`ReportDetail::Outline`] each view carries the full report the per-plugin
/// endpoint returns (outlined at `Outline`), read with bounded concurrency.
///
/// # Errors
///
/// Returns [`Error::Internal`] on a database failure and
/// [`Error::ServiceUnavailable`] when the blob backend fails.
pub(crate) async fn plugin_views_for_artifact(
    pool: &PgPool,
    blobs: &BlobStore,
    task_id: i32,
    artifact_id: i64,
    detail: ReportDetail,
) -> Result<Vec<PluginReportView>, Error> {
    let jobs: Vec<Job> = fetch_task_jobs(pool, task_id)
        .await
        .map_err(db_err)?
        .into_iter()
        .filter(|j| j.artifact_id == artifact_id)
        .collect();
    let reports = fetch_plugin_reports_for_artifact(pool, artifact_id)
        .await
        .map_err(db_err)?;
    let mut sources = Vec::new();

    for job in &jobs {
        let edges = fetch_edges_from_job(pool, job.id).await.map_err(db_err)?;
        if job.kind == "detonation" {
            let mut reported: BTreeSet<&str> = BTreeSet::new();
            for r in reports.iter().filter(|r| r.job_id == Some(job.id)) {
                reported.insert(r.plugin_name.as_str());
                sources.push(PluginSource {
                    plugin_name: &r.plugin_name,
                    row: Some(r),
                    failed: false,
                    edges: plugin_edges(&edges, &r.plugin_name),
                });
            }
            let finished = job_finished(job);
            for name in job.guest_plugins.iter().flatten() {
                if !reported.contains(name.as_str()) {
                    sources.push(PluginSource {
                        plugin_name: name,
                        row: None,
                        failed: finished,
                        edges: plugin_edges(&edges, name),
                    });
                }
            }
        } else {
            sources.push(PluginSource {
                plugin_name: &job.analyzer,
                row: reports.iter().find(|r| r.plugin_name == job.analyzer),
                failed: job_failed(job),
                edges: plugin_edges(&edges, &job.analyzer),
            });
        }
    }

    let views: Vec<_> = sources
        .into_iter()
        .map(|source| source.into_view(blobs, task_id, detail, None))
        .collect();
    await_views(views).await
}

/// Await `views` in order with at most [`FULL_REPORT_CONCURRENCY`] in flight.
///
/// The futures are built up front (they are lazy) so the stream's type names
/// no closure, which would make the handler future fail axum's `Send` check.
async fn await_views<F>(views: Vec<F>) -> Result<Vec<PluginReportView>, Error>
where
    F: Future<Output = Result<PluginReportView, Error>>,
{
    stream::iter(views)
        .buffered(FULL_REPORT_CONCURRENCY)
        .try_collect()
        .await
}

/// Plugin views of a sample rollup, one per latest report row, each naming the
/// task that produced it. The rows come from each plugin's latest finished
/// run, so each view equals `GET /v1/tasks/{source_task_id}/report/plugins/{plugin}?artifact_id=...`
/// for that run (at [`ReportDetail::Sections`] and [`ReportDetail::Outline`],
/// with the full or outlined report and emitted artifacts) and may differ
/// from the sample per-plugin endpoint
/// while a rescan is running. Jobs and edges are fetched up front; only the
/// blob reads run with bounded concurrency.
///
/// # Errors
///
/// Returns [`Error::Internal`] on a database failure and
/// [`Error::ServiceUnavailable`] when the blob backend fails.
pub(crate) async fn sample_plugin_views(
    pool: &PgPool,
    blobs: &BlobStore,
    reports: &[PluginReport],
    detail: ReportDetail,
) -> Result<Vec<PluginReportView>, Error> {
    let (jobs_by_task, edges_by_job) = match detail {
        ReportDetail::Summary => (HashMap::new(), HashMap::new()),
        ReportDetail::Sections | ReportDetail::Outline => {
            sample_jobs_and_edges(pool, reports).await.map_err(db_err)?
        }
    };
    let views: Vec<_> = sample_sources(reports, &jobs_by_task, &edges_by_job)
        .into_iter()
        .map(|source| {
            let task_id = source.row.map_or(0, |row| row.task_id);
            source.into_view(blobs, task_id, detail, Some(task_id))
        })
        .collect();
    await_views(views).await
}

/// The jobs of every task among `reports`, by task, and the edges of every
/// job that ran a row's plugin on its artifact, by job.
async fn sample_jobs_and_edges(
    pool: &PgPool,
    reports: &[PluginReport],
) -> Result<(HashMap<i32, Vec<Job>>, HashMap<i64, Vec<Edge>>), DatabaseError> {
    let task_ids: BTreeSet<i32> = reports.iter().map(|r| r.task_id).collect();
    let mut jobs_by_task = HashMap::with_capacity(task_ids.len());
    for task_id in task_ids {
        jobs_by_task.insert(task_id, fetch_task_jobs(pool, task_id).await?);
    }
    let job_ids: BTreeSet<i64> = reports
        .iter()
        .flat_map(|row| {
            jobs_by_task
                .get(&row.task_id)
                .into_iter()
                .flatten()
                .filter(|j| job_runs_plugin(j, row.artifact_id, &row.plugin_name))
                .map(|j| j.id)
        })
        .collect();
    let mut edges_by_job = HashMap::with_capacity(job_ids.len());
    for job_id in job_ids {
        edges_by_job.insert(job_id, fetch_edges_from_job(pool, job_id).await?);
    }
    Ok((jobs_by_task, edges_by_job))
}

/// One source per sample report row, carrying the stored artifacts its
/// plugin's jobs on the row's artifact emitted. Rows are finished reports, so
/// none is failed.
fn sample_sources<'a>(
    reports: &'a [PluginReport],
    jobs_by_task: &HashMap<i32, Vec<Job>>,
    edges_by_job: &HashMap<i64, Vec<Edge>>,
) -> Vec<PluginSource<'a>> {
    reports
        .iter()
        .map(|row| PluginSource {
            plugin_name: &row.plugin_name,
            row: Some(row),
            failed: false,
            edges: jobs_by_task
                .get(&row.task_id)
                .into_iter()
                .flatten()
                .filter(|j| job_runs_plugin(j, row.artifact_id, &row.plugin_name))
                .filter_map(|j| edges_by_job.get(&j.id))
                .flat_map(|edges| plugin_edges(edges, &row.plugin_name))
                .collect(),
        })
        .collect()
}

/// Single-plugin view for one artifact: the full report (or a synthesized one)
/// plus the plugin's emitted artifacts. `None` when the plugin never ran on it.
/// With `sections`, the report keeps only the top-level sections with those
/// ids.
///
/// # Errors
///
/// Returns [`Error::Internal`] on a database failure or when a report fails
/// to encode, and [`Error::ServiceUnavailable`] when the blob backend fails.
pub(crate) async fn single_plugin_view(
    pool: &PgPool,
    blobs: &BlobStore,
    task_id: i32,
    artifact_id: i64,
    plugin_name: &str,
    sections: Option<&[&str]>,
) -> Result<Option<SinglePluginView>, Error> {
    let (jobs, edges) = plugin_jobs_and_edges(pool, task_id, artifact_id, plugin_name)
        .await
        .map_err(db_err)?;
    let row = fetch_plugin_report(pool, artifact_id, plugin_name)
        .await
        .map_err(db_err)?;
    if jobs.is_empty() && row.is_none() {
        return Ok(None);
    }

    let shape = sections.map_or(ReportShape::Full, ReportShape::Sections);
    let source = PluginSource {
        plugin_name,
        row: row.as_ref(),
        failed: row.is_none() && jobs.iter().all(|j| job_failed_for_plugin(j, plugin_name)),
        edges,
    };
    let (report, synthesized) = source.full_report(blobs, shape).await?;
    Ok(Some(SinglePluginView {
        report,
        synthesized,
        failed: source.failed,
        artifacts: artifact_links(task_id, &source.edges),
    }))
}

/// Body of a single-plugin report, shared by the task and sample surfaces.
pub(crate) struct SinglePluginView {
    pub report: Option<Box<RawValue>>,
    pub synthesized: bool,
    pub failed: bool,
    pub artifacts: Vec<ArtifactLink>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;

    fn make_report(
        plugin: &str,
        classification: Option<DbClassification>,
        score: Option<i16>,
        indicators: &[Indicator],
        ttps: &[Ttp],
    ) -> PluginReport {
        PluginReport {
            id: 0,
            task_id: 1,
            artifact_id: 1,
            job_id: None,
            report_path: String::new(),
            plugin_name: plugin.to_string(),
            display_name: None,
            plugin_version: "1".to_string(),
            classification,
            score,
            confidence: None,
            labels: vec![],
            indicators: serde_json::to_value(indicators).unwrap(),
            ttps: serde_json::to_value(ttps).unwrap(),
            summary: None,
            section_count: 0,
            artifact_count: 0,
            created_on: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn aggregate_picks_worst_verdict() {
        let reports = vec![
            make_report("a", Some(DbClassification::Clean), Some(10), &[], &[]),
            make_report("b", Some(DbClassification::Malicious), Some(80), &[], &[]),
            make_report("c", Some(DbClassification::Suspicious), Some(50), &[], &[]),
        ];
        let agg = aggregate_plugin_reports(reports, 3);
        assert_eq!(agg.verdict.as_deref(), Some("malicious"));
        assert_eq!(agg.score, Some(80));
        assert_eq!(agg.classifications.get("malicious"), Some(&1));
        assert_eq!(agg.classifications.get("clean"), Some(&1));
        assert_eq!(agg.classifications.get("suspicious"), Some(&1));
        assert_eq!(agg.report_count, 3);
    }

    #[test]
    fn aggregate_dedupes_indicators_and_ttps() {
        let reports = vec![
            make_report(
                "a",
                None,
                None,
                &[
                    Indicator::new(IndicatorKind::HashSha256, "deadbeef"),
                    Indicator::new(IndicatorKind::NetworkIpv4, "1.2.3.4"),
                ],
                &[Ttp::new("T1055", "Process Injection")],
            ),
            make_report(
                "b",
                None,
                None,
                &[
                    Indicator::new(IndicatorKind::HashSha256, "deadbeef"), // dup
                    Indicator::new(IndicatorKind::NetworkDomain, "evil.tld"),
                ],
                &[
                    Ttp::new("T1055", "Process Injection (dup)"), // dup by id
                    Ttp::new("T1027", "Obfuscated Files"),
                ],
            ),
        ];
        let agg = aggregate_plugin_reports(reports, 2);
        assert_eq!(agg.indicators.len(), 3);
        assert_eq!(agg.ttps.len(), 2);
        let ttp_ids: BTreeSet<_> = agg.ttps.iter().map(|t| t.id.as_str()).collect();
        assert!(ttp_ids.contains("T1055"));
        assert!(ttp_ids.contains("T1027"));
    }

    #[test]
    fn aggregate_handles_no_verdicts() {
        let reports = vec![make_report("a", None, None, &[], &[])];
        let agg = aggregate_plugin_reports(reports, 1);
        assert!(agg.verdict.is_none());
        assert!(agg.score.is_none());
        assert_eq!(agg.report_count, 1);
        assert_eq!(agg.plugin_count, 1);
    }

    #[test]
    fn severity_ordering() {
        assert!(DbClassification::Clean.severity() < DbClassification::Unknown.severity());
        assert!(DbClassification::Unknown.severity() < DbClassification::Suspicious.severity());
        assert!(DbClassification::Suspicious.severity() < DbClassification::Malicious.severity());
    }

    #[test]
    fn synthesize_produces_valid_envelope() {
        #[expect(
            clippy::fn_params_excessive_bools,
            reason = "test fixture builder; the flag maps directly onto storage_path presence"
        )]
        fn pair(
            id: i64,
            name: &str,
            mime: &str,
            plugin: &str,
            stored: bool,
        ) -> (ArtifactEdge, TaskArtifact) {
            let now = OffsetDateTime::now_utc();
            (
                ArtifactEdge {
                    task_id: 42,
                    parent_artifact_id: 1,
                    child_artifact_id: id,
                    relation: "output".into(),
                    source_job_id: Some(7),
                    source_plugin: Some(plugin.into()),
                    name: Some(name.into()),
                    created_on: now,
                },
                TaskArtifact {
                    id,
                    task_id: 42,
                    sha256: format!("{id:064}"),
                    size_bytes: 10,
                    storage_path: stored.then(|| format!("samples/{id}")),
                    analyze: false,
                    sample_id: None,
                    depth: 1,
                    artifact_type: "unknown".into(),
                    mime: mime.into(),
                    state: "stored".into(),
                    drop_reason: None,
                    priority: 1,
                    deadline: None,
                    canceled_by: None,
                    promoted_task_id: None,
                    dynamic_recursion_bypass: false,
                    analyze_requested: false,
                    created_on: now,
                    identification: None,
                },
            )
        }
        let all = vec![
            pair(2, "matches.json", "application/json", "x", true),
            pair(3, "dump.bin", "application/octet-stream", "x", true),
            pair(4, "other.bin", "application/octet-stream", "y", true),
            pair(5, "refused.bin", "application/octet-stream", "x", false),
        ];
        let artifacts = plugin_edges(&all, "x");
        assert_eq!(artifacts.len(), 2);
        let links = artifact_links(42, &artifacts);
        assert_eq!(links[0].format, "json");
        assert_eq!(links[1].url, "/v1/tasks/42/artifacts/3/content");
        let r = synthesize_report("x", &artifacts);
        assert_eq!(r.plugin.id, "x");
        assert_eq!(r.sections.len(), 2);
        assert!(matches!(r.sections[0].blocks[0], Block::Json { .. }));
        assert!(matches!(r.sections[1].blocks[0], Block::Download { .. }));
        assert_eq!(r.artifacts.len(), 2);
        assert_eq!(r.schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn include_accepts_only_sections_or_outline() {
        assert_eq!(
            ReportDetail::from_include(None).unwrap(),
            ReportDetail::Summary
        );
        assert_eq!(
            ReportDetail::from_include(Some("sections")).unwrap(),
            ReportDetail::Sections
        );
        assert_eq!(
            ReportDetail::from_include(Some("outline")).unwrap(),
            ReportDetail::Outline
        );
        for bad in ["", "Sections", "Outline", "sections,raw", "raw"] {
            assert!(
                matches!(
                    ReportDetail::from_include(Some(bad)),
                    Err(Error::UnprocessableEntity { .. })
                ),
                "include={bad:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn views_embed_stored_or_synthesized_full_reports() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::local(dir.path()).unwrap();

        let mut full = synthesize_report("stored", &[]);
        full.summary = Some("from blob".to_string());
        full.sections = vec![Section {
            id: "s".to_string(),
            title: "S".to_string(),
            blocks: vec![],
            source: None,
            collapsed: false,
            view: None,
            topic: None,
            children: vec![],
        }];
        let mut stored = make_report(
            "stored",
            Some(DbClassification::Malicious),
            Some(90),
            &[],
            &[],
        );
        stored.report_path = blobs
            .put_report(1, 1, "stored", serde_json::to_vec(&full).unwrap().into())
            .await
            .unwrap();
        let mut missing = make_report("missing", None, None, &[], &[]);
        missing.report_path = BlobStore::report_key(1, 1, "missing");

        let view = |plugin_name, row, failed, detail| {
            let blobs = &blobs;
            async move {
                PluginSource {
                    plugin_name,
                    row,
                    failed,
                    edges: vec![],
                }
                .into_view(blobs, 1, detail, None)
                .await
                .unwrap()
            }
        };

        let json = |report: Option<Box<RawValue>>| -> serde_json::Value {
            serde_json::from_str(report.unwrap().get()).unwrap()
        };

        let summary = view("stored", Some(&stored), false, ReportDetail::Summary).await;
        assert!(!summary.synthesized);
        assert_eq!(json(summary.report), build_plugin_report_envelope(&stored));

        let loaded = view("stored", Some(&stored), false, ReportDetail::Sections).await;
        assert!(!loaded.synthesized);
        let report = json(loaded.report);
        assert_eq!(report["summary"], "from blob");
        assert_eq!(report["sections"][0]["id"], "s");

        let fallback = view("missing", Some(&missing), false, ReportDetail::Sections).await;
        assert!(fallback.synthesized);
        assert_eq!(json(fallback.report)["plugin"]["id"], "missing");

        let pending = view("pending", None, false, ReportDetail::Sections).await;
        assert!(pending.synthesized);
        assert!(pending.report.is_some());

        let failed = view("failed", None, true, ReportDetail::Sections).await;
        assert!(failed.failed);
        assert!(!failed.synthesized);
        assert!(failed.report.is_none());
    }

    /// A stored report with every outline-relevant block kind, a nested
    /// child section, and sections from two sources.
    fn shaped_report() -> serde_json::Value {
        let report = serde_json::json!({
            "schema_version": 3,
            "plugin": {"id": "bundle", "version": "1.0.0"},
            "summary": "kept",
            "sections": [
                {
                    "id": "overview",
                    "title": "Overview",
                    "blocks": [
                        {"type": "callout", "level": "note", "text": "c"},
                        {"type": "table", "columns": [{"key": "k", "label": "K"}], "rows": [{"k": 1}]},
                        {"type": "image", "artifact": "shot.png"},
                        {"type": "tree", "nodes": [{"label": "p"}]},
                        {"type": "tree", "nodes": [{"label": "p"}], "style": "process"},
                        {"type": "tree", "nodes": [{"label": "d"}], "style": "plain"},
                    ],
                    "source": "capa",
                    "children": [{
                        "id": "overview-child",
                        "title": "Child",
                        "blocks": [
                            {"type": "markdown", "text": "m"},
                            {"type": "callout", "level": "note", "text": "c"},
                        ],
                        "children": [{
                            "id": "overview-grandchild",
                            "title": "Grandchild",
                            "blocks": [{"type": "markdown", "text": "m"}],
                        }],
                    }],
                },
                {
                    "id": "clean",
                    "title": "Clean",
                    "blocks": [{"type": "callout", "level": "note", "text": "c"}],
                    "source": "floss",
                },
                {"id": "unsourced", "title": "Unsourced", "blocks": []},
            ],
            "views": [{"id": "behavior", "title": "Behavior"}],
        });
        Report::deserialize(&report).expect("fixture is a valid report");
        report
    }

    #[tokio::test]
    async fn outline_keeps_callouts_images_and_process_trees() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::local(dir.path()).unwrap();
        let mut row = make_report("bundle", None, None, &[], &[]);
        row.report_path = blobs
            .put_report(
                1,
                1,
                "bundle",
                serde_json::to_vec(&shaped_report()).unwrap().into(),
            )
            .await
            .unwrap();

        let view = PluginSource {
            plugin_name: "bundle",
            row: Some(&row),
            failed: false,
            edges: vec![],
        }
        .into_view(&blobs, 1, ReportDetail::Outline, None)
        .await
        .unwrap();
        assert!(!view.synthesized);
        let report: serde_json::Value = serde_json::from_str(view.report.unwrap().get()).unwrap();

        assert_eq!(report["summary"], "kept");
        assert_eq!(report["views"][0]["id"], "behavior");
        let overview = &report["sections"][0];
        let kept: Vec<_> = overview["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["type"].as_str().unwrap())
            .collect();
        assert_eq!(kept, ["callout", "image", "tree", "tree"]);
        assert!(
            overview["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|b| b.get("style").is_none_or(|s| s == "process"))
        );
        assert_eq!(overview["omitted_blocks"], 2);

        let child = &overview["children"][0];
        assert_eq!(child["blocks"].as_array().unwrap().len(), 1);
        assert_eq!(child["omitted_blocks"], 1);
        let grandchild = &child["children"][0];
        assert_eq!(grandchild["blocks"], serde_json::json!([]));
        assert_eq!(grandchild["omitted_blocks"], 1);

        assert!(report["sections"][1].get("omitted_blocks").is_none());
        assert!(report["sections"][2].get("omitted_blocks").is_none());
    }

    #[tokio::test]
    async fn sections_filter_keeps_only_named_top_level_sections() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::local(dir.path()).unwrap();
        let mut row = make_report("bundle", None, None, &[], &[]);
        row.report_path = blobs
            .put_report(
                1,
                1,
                "bundle",
                serde_json::to_vec(&shaped_report()).unwrap().into(),
            )
            .await
            .unwrap();
        let source = PluginSource {
            plugin_name: "bundle",
            row: Some(&row),
            failed: false,
            edges: vec![],
        };

        let (report, synthesized) = source
            .full_report(&blobs, ReportShape::Sections(&["overview", "unsourced"]))
            .await
            .unwrap();
        assert!(!synthesized);
        let report: serde_json::Value = serde_json::from_str(report.unwrap().get()).unwrap();
        let mut expected = shaped_report();
        expected["sections"].as_array_mut().unwrap().remove(1);
        assert_eq!(report, expected);

        let (report, _) = source
            .full_report(&blobs, ReportShape::Sections(&["none"]))
            .await
            .unwrap();
        let report: serde_json::Value = serde_json::from_str(report.unwrap().get()).unwrap();
        assert_eq!(report["sections"], serde_json::json!([]));
        assert_eq!(report["summary"], "kept");
    }

    fn make_job(id: i64, task_id: i32, artifact_id: i64, kind: &str, analyzer: &str) -> Job {
        Job {
            id,
            task_id,
            artifact_id,
            kind: kind.to_string(),
            analyzer: analyzer.to_string(),
            stage: "analysis".to_string(),
            priority: 0,
            state: "completed".to_string(),
            attempts: 1,
            max_attempts: 1,
            reruns: 0,
            ignore_cache: false,
            error_class: None,
            error_message: None,
            cache_key: None,
            cached_from_job_id: None,
            drop_requested: false,
            machine_id: None,
            snapshot_id: None,
            guest_plugins: None,
            detonation: None,
            not_before: None,
            started_on: None,
            completed_on: None,
            created_on: OffsetDateTime::now_utc(),
            continuation: None,
        }
    }

    fn make_edge(job_id: i64, child: i64, plugin: &str) -> Edge {
        let now = OffsetDateTime::now_utc();
        (
            ArtifactEdge {
                task_id: 1,
                parent_artifact_id: 1,
                child_artifact_id: child,
                relation: "output".into(),
                source_job_id: Some(job_id),
                source_plugin: Some(plugin.into()),
                name: Some(format!("{child}.bin")),
                created_on: now,
            },
            TaskArtifact {
                id: child,
                task_id: 1,
                sha256: format!("{child:064}"),
                size_bytes: 1,
                storage_path: Some(format!("samples/{child}")),
                analyze: false,
                sample_id: None,
                depth: 1,
                artifact_type: "unknown".into(),
                mime: "application/octet-stream".into(),
                state: "stored".into(),
                drop_reason: None,
                priority: 1,
                deadline: None,
                canceled_by: None,
                promoted_task_id: None,
                dynamic_recursion_bypass: false,
                analyze_requested: false,
                created_on: now,
                identification: None,
            },
        )
    }

    #[test]
    fn sample_sources_pick_each_rows_plugin_edges() {
        let mut host = make_report("host", None, None, &[], &[]);
        host.task_id = 1;
        let mut guest = make_report("guest", None, None, &[], &[]);
        guest.task_id = 2;
        let mut other_artifact = make_report("host", None, None, &[], &[]);
        other_artifact.task_id = 1;
        other_artifact.artifact_id = 9;
        let reports = vec![host, guest, other_artifact];

        let mut detonation = make_job(20, 2, 1, "detonation", "sandbox");
        detonation.guest_plugins = Some(vec!["guest".to_string()]);
        let jobs_by_task = HashMap::from([
            (
                1,
                vec![
                    make_job(10, 1, 1, "host", "host"),
                    make_job(11, 1, 1, "host", "unrelated"),
                ],
            ),
            (2, vec![detonation]),
        ]);
        let edges_by_job = HashMap::from([
            (10, vec![make_edge(10, 100, "host")]),
            (11, vec![make_edge(11, 110, "unrelated")]),
            (
                20,
                vec![make_edge(20, 200, "guest"), make_edge(20, 201, "sandbox")],
            ),
        ]);

        let sources = sample_sources(&reports, &jobs_by_task, &edges_by_job);
        let children =
            |s: &PluginSource<'_>| -> Vec<i64> { s.edges.iter().map(|(_, a)| a.id).collect() };
        assert_eq!(sources.len(), 3);
        assert!(sources.iter().all(|s| !s.failed && s.row.is_some()));
        assert_eq!(sources[0].plugin_name, "host");
        assert_eq!(children(&sources[0]), vec![100]);
        assert_eq!(sources[1].plugin_name, "guest");
        assert_eq!(children(&sources[1]), vec![200]);
        assert_eq!(children(&sources[2]), Vec::<i64>::new());

        let summary = sample_sources(&reports, &HashMap::new(), &HashMap::new());
        assert!(summary.iter().all(|s| s.edges.is_empty()));
    }

    #[tokio::test]
    async fn await_views_keeps_order_and_stops_on_error() {
        use std::time::Duration;

        let view = |name: &str| PluginReportView {
            plugin_name: name.to_string(),
            report: None,
            synthesized: false,
            failed: false,
            artifacts: vec![],
            source_task_id: None,
        };
        // `None` never finishes, so a collected result proves short-circuiting.
        let make = |delay: Option<u64>, result: Result<PluginReportView, Error>| async move {
            match delay {
                Some(ms) => tokio::time::sleep(Duration::from_millis(ms)).await,
                None => std::future::pending().await,
            }
            result
        };

        let ordered = await_views(vec![
            make(Some(30), Ok(view("a"))),
            make(Some(1), Ok(view("b"))),
            make(Some(15), Ok(view("c"))),
        ])
        .await
        .unwrap();
        let names: Vec<_> = ordered.iter().map(|v| v.plugin_name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c"]);

        let failed = await_views(vec![
            make(Some(5), Ok(view("a"))),
            make(Some(1), Err(Error::Internal("boom".to_string()))),
            make(None, Ok(view("never"))),
        ])
        .await;
        assert!(matches!(failed, Err(Error::Internal(m)) if m == "boom"));
    }
}
