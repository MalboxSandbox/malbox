//! Storing an indicator connector's answers and announcing worse verdicts.

use std::collections::{HashMap, HashSet};

use malbox_database::repositories::indicators::{self, AnswerOutcome, StoredAnswer};
use malbox_database::repositories::plugin_reports::DbClassification;
use malbox_plugin_core::report::{Answer, Answers, Indicator};
use tracing::warn;

use super::{bounded, canonical_keys, ttls};
use crate::error::Result;
use crate::ingest::sdk_classification;
use crate::live::{IndicatorChanged, LiveEvent, LiveEvents};
use crate::routing::AnalyzerSpec;
use crate::{OrchestratorCore, Shared};

/// Tasks told about one worse verdict, at most.
const ANNOUNCED_TASKS: i64 = 100;

/// An indicator whose verdict got worse, to suspicious or malicious.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerdictChange {
    pub(crate) indicator_id: i64,
    pub(crate) kind: String,
    pub(crate) value: String,
    pub(crate) from: Option<DbClassification>,
    pub(crate) to: DbClassification,
}

/// Whether going `from` → `to` is worth telling the tasks that saw the
/// indicator: worse (no verdict is better than any) and at least suspicious.
fn worsened(from: Option<DbClassification>, to: DbClassification) -> bool {
    to.severity() >= DbClassification::Suspicious.severity()
        && from.is_none_or(|f| to.severity() > f.severity())
}

/// What [`store_answers`] stored.
#[derive(Debug, Default)]
pub(crate) struct Stored {
    /// The verdicts that got worse.
    pub(crate) changes: Vec<VerdictChange>,
    /// The requested indicators that need no more asking: answered, or
    /// recorded as failed because the connector neither answered them nor
    /// asked to be retried; all of them when the connector is uninstalled.
    pub(crate) settled: HashSet<i64>,
}

/// Store `answers` of indicator connector `spec` for `requested` (indicator
/// id and indicator asked about, canonical) and recompute their verdicts, in
/// one transaction.
///
/// An answer must echo its indicator exactly; answers for indicators that
/// were not asked about, and repeated answers, are ignored. Without a retry
/// request, a requested indicator left unanswered gets a failed answer.
/// Related indicators are stored as relations, never looked up. Nothing is
/// stored once the connector is uninstalled.
pub(crate) async fn store_answers(
    shared: &Shared,
    spec: &AnalyzerSpec,
    requested: &[(i64, Indicator)],
    answers: &Answers,
) -> Result<Stored> {
    let no_answer = Answer::Failed {
        error: "no answer".to_owned(),
    };
    let mut matched = match_answers(spec, requested, answers);
    if answers.retry.is_none() {
        let mut seen: HashSet<i64> = matched.iter().map(|(id, _)| *id).collect();
        for (id, _) in requested {
            if seen.insert(*id) {
                matched.push((*id, &no_answer));
            }
        }
    }
    if matched.is_empty() {
        return Ok(Stored::default());
    }

    let (ttl_secs, ttl_missing_secs) = ttls(spec);
    let ids: Vec<i64> = matched.iter().map(|(id, _)| *id).collect();
    let mut tx = shared.core.db.begin().await?;
    // Uninstalling purges the connector's answers once the writers holding
    // it are done, after taking it out of routing: a writer that gets the
    // hold later finds it gone.
    indicators::hold_connector(&mut tx, &spec.name).await?;
    if shared.routing.load().analyzer(&spec.name).is_none() {
        warn!(connector = %spec.name, "answers of an uninstalled indicator connector, dropped");
        return Ok(Stored {
            changes: Vec::new(),
            settled: requested.iter().map(|(id, _)| *id).collect(),
        });
    }
    let mut locked = indicators::lock_indicators(&mut tx, &ids).await?;
    let previous: HashMap<i64, Option<DbClassification>> =
        locked.previous().iter().copied().collect();
    for (indicator_id, answer) in &matched {
        let enrichment_json;
        let related: Vec<(i64, Option<&str>)>;
        let outcome = match answer {
            Answer::Found { enrichment } => {
                let keys = canonical_keys(&enrichment.related);
                let keys: Vec<(&str, &str)> = keys.iter().map(|(k, v)| (*k, v.as_str())).collect();
                let related_ids = indicators::ensure_indicators(locked.conn(), &keys).await?;
                // `canonical_keys` drops empty values: pair ids with the kept indicators.
                related = related_ids
                    .into_iter()
                    .zip(
                        enrichment
                            .related
                            .iter()
                            .filter(|i| !i.kind.canonical_value(&i.value).is_empty()),
                    )
                    .map(|(id, i)| (id, i.context.as_deref()))
                    .collect();
                enrichment_json = serde_json::to_value(enrichment).unwrap_or_default();
                AnswerOutcome::Found {
                    enrichment: &enrichment_json,
                    classification: enrichment.classification.map(sdk_classification),
                    score: enrichment.score.map(i16::from),
                    related: &related,
                }
            }
            Answer::NotFound => AnswerOutcome::NotFound,
            Answer::Failed { error } => AnswerOutcome::Failed {
                error: bounded(error),
            },
        };
        locked
            .store_answer(&StoredAnswer {
                indicator_id: *indicator_id,
                connector: &spec.name,
                connector_version: &spec.version,
                outcome,
                ttl_secs,
                ttl_missing_secs,
            })
            .await?;
    }
    let verdicts = locked.recompute_verdicts().await?;
    tx.commit().await?;

    let names: HashMap<i64, &Indicator> = requested.iter().map(|(id, i)| (*id, i)).collect();
    let mut changes: Vec<VerdictChange> = verdicts
        .into_iter()
        .filter_map(|(id, to, _)| {
            let to = to?;
            let from = previous.get(&id).copied().flatten();
            let indicator = names.get(&id)?;
            worsened(from, to).then(|| VerdictChange {
                indicator_id: id,
                kind: indicator.kind.as_str().to_owned(),
                value: indicator.value.clone(),
                from,
                to,
            })
        })
        .collect();
    changes.sort_by_key(|c| c.indicator_id);
    Ok(Stored {
        changes,
        settled: ids.into_iter().collect(),
    })
}

/// Each answer paired with the id of the requested indicator it answers;
/// answers for indicators that were not asked about, and repeated answers,
/// are logged and left out.
fn match_answers<'a>(
    spec: &AnalyzerSpec,
    requested: &[(i64, Indicator)],
    answers: &'a Answers,
) -> Vec<(i64, &'a Answer)> {
    let by_key: HashMap<(&str, &str), usize> = requested
        .iter()
        .enumerate()
        .map(|(n, (_, i))| ((i.kind.as_str(), i.value.as_str()), n))
        .collect();
    let mut answered = HashSet::new();
    let mut matched = Vec::new();
    for answer in &answers.answers {
        // The echo must be exact: canonicalizing it again could turn it into
        // another requested indicator.
        let key = (
            answer.indicator.kind.as_str(),
            answer.indicator.value.as_str(),
        );
        let Some(&n) = by_key.get(&key) else {
            warn!(
                connector = %spec.name,
                kind = %answer.indicator.kind,
                value = %answer.indicator.value,
                "answer for an indicator that was not asked about, ignored"
            );
            continue;
        };
        if !answered.insert(n) {
            warn!(
                connector = %spec.name,
                kind = %answer.indicator.kind,
                value = %answer.indicator.value,
                "repeated answer, ignored"
            );
            continue;
        }
        matched.push((requested[n].0, &answer.answer));
    }
    matched
}

/// Tell the tasks that saw each changed indicator (the latest
/// [`ANNOUNCED_TASKS`], without `exclude_task`) about its worse verdict.
pub(crate) async fn announce(
    core: &OrchestratorCore,
    live: &LiveEvents,
    changes: &[VerdictChange],
    exclude_task: Option<i32>,
) {
    for change in changes {
        let tasks = match indicators::recent_sighting_tasks(
            &core.db,
            change.indicator_id,
            exclude_task,
            ANNOUNCED_TASKS,
        )
        .await
        {
            Ok(tasks) => tasks,
            Err(e) => {
                warn!(indicator_id = change.indicator_id, error = %e, "failed to find the tasks of an indicator");
                continue;
            }
        };
        for task_id in tasks {
            live.publish(LiveEvent::Indicator(IndicatorChanged {
                task_id,
                indicator_id: change.indicator_id,
                indicator_kind: change.kind.clone(),
                value: change.value.clone(),
                from: change.from.map(|c| c.label().to_owned()),
                to: change.to.label().to_owned(),
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::worsened;
    use malbox_database::repositories::plugin_reports::DbClassification::{
        Clean, Malicious, Suspicious, Unknown,
    };

    #[test]
    fn only_worse_suspicious_or_malicious_verdicts_count() {
        assert!(worsened(None, Suspicious));
        assert!(worsened(Some(Clean), Malicious));
        assert!(worsened(Some(Suspicious), Malicious));
        assert!(!worsened(Some(Malicious), Malicious));
        assert!(!worsened(Some(Malicious), Suspicious));
        assert!(!worsened(None, Unknown));
        assert!(!worsened(Some(Clean), Unknown));
    }
}
