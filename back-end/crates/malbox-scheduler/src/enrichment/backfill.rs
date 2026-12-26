//! One-off backfill of indicator sightings from the reports stored before
//! sightings existed. Resumes from its cursor on every start until done.

use malbox_database::PgPool;
use malbox_database::repositories::indicators;
use malbox_plugin_core::report::Indicator;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::record_sightings;
use crate::error::Result;

/// Reports backfilled per batch.
const BATCH: i64 = 500;

/// Record the sightings of every report in the backfill range, a batch at a
/// time, until it is done or `token` is cancelled. A failure stops the
/// backfill; the next start resumes it.
pub(crate) async fn run_backfill(db: PgPool, token: CancellationToken) {
    let mut total = 0usize;
    while !token.is_cancelled() {
        match backfill_batch(&db).await {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) => {
                warn!(error = %e, "indicator sightings backfill stopped");
                return;
            }
        }
    }
    if total > 0 {
        debug!(reports = total, "indicator sightings backfilled");
    }
}

/// Backfill one batch; returns how many reports it covered.
async fn backfill_batch(db: &PgPool) -> Result<usize> {
    let reports = indicators::fetch_backfill_batch(db, BATCH).await?;
    let Some(last) = reports.last().map(|r| r.id) else {
        return Ok(0);
    };
    for report in &reports {
        let Ok(found) = serde_json::from_value::<Vec<Indicator>>(report.indicators.clone()) else {
            continue;
        };
        let mut tx = db.begin().await?;
        record_sightings(
            &mut tx,
            report.id,
            report.task_id,
            report.sample_id,
            &found,
            report.created_on,
        )
        .await?;
        tx.commit().await?;
    }
    indicators::advance_backfill(db, last + 1).await?;
    Ok(reports.len())
}
