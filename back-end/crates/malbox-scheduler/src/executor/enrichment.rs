//! Indicator lookup worker: runs the lookups queued outside tasks (manual
//! lookups and refreshes), one batch of one connector at a time.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use malbox_database::repositories::indicators::{self, ClaimedAttempt, QueueClaim, QueuedLookup};
use malbox_plugin_core::job_config;
use malbox_plugin_core::manifest::ConnectorConfig;
use malbox_plugin_core::report::{Answer, Answers, Indicator, IndicatorAnswer, IndicatorKind};
use serde_json::Value;
use time::OffsetDateTime;
use tracing::warn;

use crate::Shared;
use crate::enrichment::{announce, bounded, is_stale, store_answers};
use crate::error::Result;
use crate::executor::retry_wait;
use crate::ingest::is_answers;
use crate::jobctx::MAX_INDICATORS;
use crate::params::{SubmissionParams, resolve_plugin_params};
use crate::routing::AnalyzerSpec;
use crate::runner::{HostJobRunner, JobRunError};

const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// How long a claimed batch is leased; an interrupted run is retried after it.
const QUEUE_LEASE_SECS: u32 = 900;

pub(crate) async fn run(shared: Arc<Shared>, runner: Arc<dyn HostJobRunner>) {
    let notify = Arc::clone(shared.executors.enrichment_notify());
    let mut poll = tokio::time::interval(POLL_INTERVAL);
    loop {
        match run_batch(&shared, runner.as_ref()).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => warn!(error = %e, "indicator lookup failed"),
        }
        if shared.token.is_cancelled() {
            return;
        }
        tokio::select! {
            () = shared.token.cancelled() => return,
            () = notify.notified() => {}
            _ = poll.tick() => {}
        }
    }
}

/// Claim and run one batch; `false` when nothing was due.
async fn run_batch(shared: &Shared, runner: &dyn HostJobRunner) -> Result<bool> {
    let db = &shared.core.db;
    let limit = i64::try_from(MAX_INDICATORS).unwrap_or(i64::MAX);
    let claimed = indicators::claim_enrichment_batch(db, limit, QUEUE_LEASE_SECS).await?;
    let Some(connector) = claimed.first().map(|q| q.connector.clone()) else {
        return Ok(false);
    };
    let spec = shared.routing.load().analyzer(&connector).cloned();
    let Some(spec) =
        spec.filter(|s| matches!(s.connector, Some(ConnectorConfig::Indicator { .. })))
    else {
        warn!(
            connector,
            "queued lookups of a missing indicator connector, dropped"
        );
        let claims: Vec<QueueClaim> = claimed.iter().map(QueuedLookup::claim).collect();
        indicators::delete_queued(db, &claims).await?;
        return Ok(true);
    };

    // Rows without a parseable kind cannot be asked about.
    let mut rows: Vec<(QueuedLookup, Indicator)> = Vec::with_capacity(claimed.len());
    for q in claimed {
        if let Ok(kind) = q.kind.parse::<IndicatorKind>() {
            let indicator = Indicator::new(kind, q.value.clone());
            rows.push((q, indicator));
        } else {
            warn!(
                kind = q.kind,
                "queued lookup of an unknown indicator kind, dropped"
            );
            indicators::delete_queued(db, &[q.claim()]).await?;
        }
    }

    // Fresh answers are only asked again when forced.
    let indicator_ids: Vec<i64> = rows.iter().map(|(q, _)| q.indicator_id).collect();
    let stored: HashMap<i64, _> = indicators::fetch_enrichments(db, &spec.name, &indicator_ids)
        .await?
        .into_iter()
        .map(|r| (r.indicator_id, r))
        .collect();
    let now = OffsetDateTime::now_utc();
    let (ask, fresh): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|(q, _)| q.force || is_stale(stored.get(&q.indicator_id), &spec, now));
    if !fresh.is_empty() {
        let fresh: Vec<QueueClaim> = fresh.iter().map(|(q, _)| q.claim()).collect();
        indicators::delete_queued(db, &fresh).await?;
    }
    if ask.is_empty() {
        return Ok(true);
    }

    let batch: Vec<&Indicator> = ask.iter().map(|(_, i)| i).collect();
    let params = resolve_plugin_params(&spec, &SubmissionParams::default());
    let config = HashMap::from([
        (
            job_config::INDICATORS.to_owned(),
            serde_json::to_string(&batch).unwrap_or_else(|_| "[]".to_owned()),
        ),
        (
            job_config::PARAMS.to_owned(),
            Value::Object(params).to_string(),
        ),
    ]);
    let result = runner
        .enrich(&spec, config, shared.token.child_token())
        .await;
    if shared.token.is_cancelled() {
        // Shutdown: the lease expires and the rows run again.
        return Ok(false);
    }
    settle(shared, &spec, &ask, result).await?;
    Ok(true)
}

/// When rows asked to be retried after `after` run again.
fn retry_at(shared: &Shared, after: Duration) -> OffsetDateTime {
    OffsetDateTime::now_utc() + retry_wait(after, shared.core.settings.retry_backoff_secs)
}

/// Store the outcome of a run asking about `ask` and settle its queue rows.
async fn settle(
    shared: &Shared,
    spec: &AnalyzerSpec,
    ask: &[(QueuedLookup, Indicator)],
    result: std::result::Result<
        Vec<malbox_plugin_manager::manager::handle::PluginOutput>,
        JobRunError,
    >,
) -> Result<()> {
    let db = &shared.core.db;
    let all: Vec<&(QueuedLookup, Indicator)> = ask.iter().collect();
    let outputs = match result {
        Ok(outputs) => outputs,
        Err(JobRunError::Canceled) => return Ok(()),
        Err(JobRunError::RetryAfter { after, .. }) => {
            let claims: Vec<QueueClaim> = ask.iter().map(|(q, _)| q.claim()).collect();
            indicators::delay_queued(db, &claims, retry_at(shared, after), ClaimedAttempt::Refund)
                .await?;
            return Ok(());
        }
        Err(JobRunError::Failed { code, message }) if !code.is_retryable() => {
            return fail_all(shared, spec, &all, &message).await;
        }
        Err(e) => {
            let max_attempts = i16::try_from(shared.core.settings.max_attempts).unwrap_or(i16::MAX);
            let (done, retry): (Vec<_>, Vec<_>) =
                ask.iter().partition(|(q, _)| q.attempts >= max_attempts);
            if !done.is_empty() {
                fail_all(shared, spec, &done, &e.to_string()).await?;
            }
            let backoff = shared.core.settings.retry_backoff_secs;
            for (q, _) in retry {
                let wait = backoff.saturating_mul(u64::try_from(q.attempts).unwrap_or(1));
                let at = OffsetDateTime::now_utc() + Duration::from_secs(wait);
                indicators::delay_queued(db, &[q.claim()], at, ClaimedAttempt::Keep).await?;
            }
            return Ok(());
        }
    };
    let answers = match outputs.iter().find(|o| is_answers(o)) {
        None => Err("the indicator connector returned no answers".to_owned()),
        Some(o) => {
            serde_json::from_slice::<Answers>(&o.data).map_err(|e| format!("invalid answers: {e}"))
        }
    };
    let answers = match answers {
        Ok(answers) => answers,
        Err(message) => return fail_all(shared, spec, &all, &message).await,
    };

    let requested: Vec<(i64, Indicator)> = ask
        .iter()
        .map(|(q, i)| (q.indicator_id, i.clone()))
        .collect();
    let stored = store_answers(shared, spec, &requested, &answers).await?;
    announce(&shared.core, &shared.live, &stored.changes, None).await;
    let (done, rest): (Vec<_>, Vec<_>) = ask
        .iter()
        .partition(|(q, _)| stored.settled.contains(&q.indicator_id));
    let done: Vec<QueueClaim> = done.iter().map(|(q, _)| q.claim()).collect();
    indicators::delete_queued(db, &done).await?;
    // Without a retry request, every requested indicator is settled.
    if let Some(retry) = &answers.retry {
        let rest: Vec<QueueClaim> = rest.iter().map(|(q, _)| q.claim()).collect();
        let at = retry_at(shared, Duration::from_secs(u64::from(retry.after_secs)));
        indicators::delay_queued(db, &rest, at, ClaimedAttempt::Refund).await?;
    }
    Ok(())
}

/// Store a failed answer with `message` (bounded) for each of `rows`, then
/// delete their queue rows.
async fn fail_all(
    shared: &Shared,
    spec: &AnalyzerSpec,
    rows: &[&(QueuedLookup, Indicator)],
    message: &str,
) -> Result<()> {
    let message = bounded(message);
    let failed = Answers {
        answers: rows
            .iter()
            .map(|(_, i)| IndicatorAnswer {
                indicator: i.clone(),
                answer: Answer::Failed {
                    error: message.to_owned(),
                },
            })
            .collect(),
        retry: None,
    };
    let requested: Vec<(i64, Indicator)> = rows
        .iter()
        .map(|(q, i)| (q.indicator_id, i.clone()))
        .collect();
    store_answers(shared, spec, &requested, &failed).await?;
    let claims: Vec<QueueClaim> = rows.iter().map(|(q, _)| q.claim()).collect();
    indicators::delete_queued(&shared.core.db, &claims).await?;
    Ok(())
}
