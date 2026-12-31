//! The job of an indicator connector in a task: look up the indicators
//! without a fresh stored answer, store the answers, then write the task's
//! report from the stored answers.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use malbox_database::outcome::ErrorCode;
use malbox_database::repositories::indicators::{self, EnrichmentRow};
use malbox_database::repositories::jobs;
use malbox_plugin_core::report::{Answers, Enrichment, Indicator};
use malbox_plugin_core::{REPORT_RESULT_NAME, job_config};
use malbox_plugin_manager::manager::handle::{OutputFormat, PluginOutput};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;

use super::snapshot::{Known, snapshot_report};
use super::{announce, is_stale, store_answers};
use crate::ingest::is_answers;
use crate::routing::AnalyzerSpec;
use crate::runner::{HostJobRequest, HostJobRunner, JobRunError};
use crate::{OrchestratorCore, Shared};

/// The continuation of an indicator connector job between its retries: the
/// indicators it settled, never asked again by this job however short the
/// connector's TTL. A rerun clears it.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Progress {
    settled: HashSet<i64>,
}

/// A failure of the daemon itself.
fn internal(e: impl std::fmt::Display) -> JobRunError {
    JobRunError::failed(ErrorCode::Internal, e.to_string())
}

/// The stored answers of `connector` for `ids`, by indicator id.
async fn stored(
    core: &OrchestratorCore,
    connector: &str,
    ids: &[i64],
) -> Result<HashMap<i64, EnrichmentRow>, JobRunError> {
    Ok(indicators::fetch_enrichments(&core.db, connector, ids)
        .await
        .map_err(internal)?
        .into_iter()
        .map(|row| (row.indicator_id, row))
        .collect())
}

/// Run indicator connector job `req`: ask the connector only about the
/// indicators without a fresh stored answer, store its answers, and return
/// the task's report built from the stored found answers and what failed (no
/// output when there is neither). A connector that stopped early on a
/// transient failure makes the job retry after the wait it asked for; the
/// job's continuation makes the retry ask only about the rest.
pub(crate) async fn task_lookup(
    shared: &Shared,
    runner: &dyn HostJobRunner,
    mut req: HostJobRequest,
    cancel: CancellationToken,
) -> Result<Vec<PluginOutput>, JobRunError> {
    let core = &*shared.core;
    let spec = req.spec.clone();
    let task_id = req.task_id;
    let job_id = req.job.id;
    // The continuation is the scheduler's, not the connector's state.
    let mut progress: Progress = req
        .config
        .remove(job_config::CONTINUATION)
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default();
    let batch: Vec<Indicator> = req
        .config
        .get(job_config::INDICATORS)
        .and_then(|json| serde_json::from_str(json).ok())
        .ok_or_else(|| internal("invalid indicators"))?;
    let keys: Vec<(&str, &str)> = batch
        .iter()
        .map(|i| (i.kind.as_str(), i.value.as_str()))
        .collect();
    let ids = {
        let mut conn = core.db.acquire().await.map_err(internal)?;
        indicators::ensure_indicators(&mut conn, &keys)
            .await
            .map_err(internal)?
    };

    let now = OffsetDateTime::now_utc();
    let answers = stored(core, &spec.name, &ids).await?;
    let stale: Vec<(i64, Indicator)> = ids
        .iter()
        .zip(&batch)
        .filter(|(id, _)| !progress.settled.contains(id) && is_stale(answers.get(id), &spec, now))
        .map(|(id, i)| (*id, i.clone()))
        .collect();
    if !stale.is_empty() {
        let asked: Vec<&Indicator> = stale.iter().map(|(_, i)| i).collect();
        req.config.insert(
            job_config::INDICATORS.to_owned(),
            serde_json::to_string(&asked)
                .map_err(|e| internal(format!("encoding indicators: {e}")))?,
        );
        let outputs = runner.run(req, cancel).await?;
        let output = outputs.iter().find(|o| is_answers(o)).ok_or_else(|| {
            JobRunError::failed(
                ErrorCode::ProtocolViolation,
                "the indicator connector returned no answers",
            )
        })?;
        let answers: Answers = serde_json::from_slice(&output.data).map_err(|e| {
            JobRunError::failed(
                ErrorCode::ProtocolViolation,
                format!("invalid answers: {e}"),
            )
        })?;
        let stored = store_answers(shared, &spec, &stale, &answers)
            .await
            .map_err(internal)?;
        announce(core, &shared.live, &stored.changes, Some(task_id)).await;
        if let Some(retry) = answers.retry {
            progress.settled.extend(stored.settled);
            let continuation = serde_json::to_string(&progress)
                .map_err(|e| internal(format!("encoding progress: {e}")))?;
            jobs::set_continuation(&core.db, job_id, &continuation)
                .await
                .map_err(internal)?;
            return Err(JobRunError::RetryAfter {
                after: Duration::from_secs(u64::from(retry.after_secs)),
                message: retry.reason,
            });
        }
    }

    stored_report(core, &spec, &ids, &batch).await
}

/// The report on the stored answers of connector `spec` for `batch`, whose
/// ids are `ids`; none when no answer was found and none failed.
async fn stored_report(
    core: &OrchestratorCore,
    spec: &AnalyzerSpec,
    ids: &[i64],
    batch: &[Indicator],
) -> Result<Vec<PluginOutput>, JobRunError> {
    let rows = stored(core, &spec.name, ids).await?;
    let found: Vec<(&Indicator, Enrichment, OffsetDateTime)> = ids
        .iter()
        .zip(batch)
        .filter_map(|(id, indicator)| {
            let row = rows.get(id).filter(|r| r.answer == "found")?;
            let enrichment = serde_json::from_value(row.enrichment.clone()?).ok()?;
            Some((indicator, enrichment, row.fetched_on))
        })
        .collect();
    let failed = rows.values().filter(|r| r.answer == "failed").count();
    if found.is_empty() && failed == 0 {
        return Ok(Vec::new());
    }
    let known: Vec<Known<'_>> = found
        .iter()
        .map(|(indicator, enrichment, fetched_on)| Known {
            indicator,
            enrichment,
            fetched_on: *fetched_on,
        })
        .collect();
    let report = snapshot_report(&spec.name, &spec.version, &known, batch.len(), failed);
    let data =
        serde_json::to_vec(&report).map_err(|e| internal(format!("encoding report: {e}")))?;
    Ok(vec![PluginOutput {
        result_name: REPORT_RESULT_NAME.to_owned(),
        data,
        format: OutputFormat::Json,
        artifact: None,
        log: false,
    }])
}
