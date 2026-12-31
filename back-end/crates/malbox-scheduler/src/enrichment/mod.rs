//! Indicator enrichment: sightings of report indicators, the answers of
//! indicator connectors stored per indicator, the task-time lookup that
//! reuses fresh answers, and the backfill of sightings from older reports.

pub(crate) mod backfill;
mod snapshot;
mod store;
mod task;

use malbox_database::PgConnection;
use malbox_database::repositories::artifacts::TaskArtifact;
use malbox_database::repositories::indicators::{self, EnrichmentRow};
use malbox_database::repositories::plugin_reports;
use malbox_plugin_core::manifest::ConnectorConfig;
use malbox_plugin_core::report::Indicator;
use time::OffsetDateTime;

use crate::error::Result;
use crate::routing::AnalyzerSpec;

pub(crate) use store::{announce, store_answers};
pub(crate) use task::task_lookup;

/// Longest failure message stored per answer, in bytes: the messages come
/// from plugins, and one can fail a whole batch.
const MAX_ERROR_BYTES: usize = 4096;

/// `message`, cut to at most [`MAX_ERROR_BYTES`] on a character boundary.
pub(crate) fn bounded(message: &str) -> &str {
    &message[..message.floor_char_boundary(MAX_ERROR_BYTES)]
}

/// `(kind, canonical value)` of each indicator, without empty values.
pub(crate) fn canonical_keys(indicators: &[Indicator]) -> Vec<(&str, String)> {
    indicators
        .iter()
        .map(|i| (i.kind.as_str(), i.kind.canonical_value(&i.value)))
        .filter(|(_, v)| !v.is_empty())
        .collect()
}

/// Replace the sightings of report `report_id` with `indicators`.
pub(crate) async fn record_sightings(
    conn: &mut PgConnection,
    report_id: i32,
    task_id: i32,
    sample_id: Option<i64>,
    indicators: &[Indicator],
    seen_on: OffsetDateTime,
) -> Result<()> {
    let keys = canonical_keys(indicators);
    let keys: Vec<(&str, &str)> = keys.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let ids = indicators::ensure_indicators(conn, &keys).await?;
    indicators::replace_report_sightings(conn, report_id, task_id, sample_id, &ids, seen_on)
        .await?;
    Ok(())
}

/// Copy the report of job `from_job_id` onto artifact `artifact` and job
/// `to_job_id` of task `to_task_id` (cache replay), with sightings from the
/// copy's own indicators: the source's may not be backfilled yet.
/// Unreadable indicators are skipped, as by the backfill. Returns the stored
/// path of the copied report, or `None` when the job has none.
pub(crate) async fn replay_report(
    conn: &mut PgConnection,
    from_job_id: i64,
    artifact: &TaskArtifact,
    to_job_id: i64,
    to_task_id: i32,
) -> Result<Option<String>> {
    let Some(copy) =
        plugin_reports::copy_plugin_report(conn, from_job_id, artifact.id, to_job_id, to_task_id)
            .await?
    else {
        return Ok(None);
    };
    let found: Vec<Indicator> = serde_json::from_value(copy.indicators).unwrap_or_default();
    record_sightings(
        conn,
        copy.id,
        to_task_id,
        artifact.sample_id,
        &found,
        OffsetDateTime::now_utc(),
    )
    .await?;
    Ok(Some(copy.report_path))
}

/// `(ttl_secs, ttl_missing_secs)` of an indicator connector; zero for
/// anything else.
pub(crate) fn ttls(spec: &AnalyzerSpec) -> (u32, u32) {
    match &spec.connector {
        Some(ConnectorConfig::Indicator {
            ttl_secs,
            ttl_missing_secs,
            ..
        }) => (*ttl_secs, *ttl_missing_secs),
        _ => (0, 0),
    }
}

/// Whether `stored` must be looked up again by `spec` at `now`: there is
/// none, it is due for a refresh, or another connector version answered.
pub(crate) fn is_stale(
    stored: Option<&EnrichmentRow>,
    spec: &AnalyzerSpec,
    now: OffsetDateTime,
) -> bool {
    stored.is_none_or(|row| row.refresh_after <= now || row.connector_version != spec.version)
}
