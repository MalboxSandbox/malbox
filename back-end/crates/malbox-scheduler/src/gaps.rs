//! What a task's results are missing: the gaps its jobs declared, and the
//! work that failed or that a limit or a cancel left undone.

use std::collections::{BTreeMap, HashSet};

use malbox_database::outcome::{CancelCause, DropReason, ErrorCode, SkipReason};
use malbox_database::repositories::artifacts::TaskArtifact;
use malbox_database::repositories::jobs::Job;
use malbox_plugin_core::report::{Gap, GapCode, Report};
use serde::Serialize;

use crate::actor::is_final;

/// Why something is missing: `kind` names the vocabulary of `code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", content = "code", rename_all = "snake_case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by malbox-http"
)]
pub enum TaskGapCause {
    /// A completed job is missing data.
    Gap(GapCode),
    /// A job failed.
    JobFailed(ErrorCode),
    /// A limit closed a job before it ran.
    JobSkipped(SkipReason),
    /// A limit kept an artifact from being analysed or stored.
    ArtifactDropped(DropReason),
    /// An artifact's or a job's analysis was canceled.
    Canceled(CancelCause),
}

/// One thing missing from a task's results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaskGap {
    /// Why it is missing.
    #[serde(flatten)]
    pub cause: TaskGapCause,
    /// What is missing, for the user.
    pub message: String,
    /// How many items are affected: jobs, artifacts, or what the gap counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// The setting or plugin parameter that raises the limit, when one does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    /// Plugin whose results are missing; `None` when it concerns a whole
    /// detonation or artifact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    /// Analyzer inside a plugin that bundles several.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Report section the data is missing from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// The artifact concerned, when it is a single one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<i64>,
    /// The job concerned, when it is a single one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<i64>,
}

/// Several jobs or artifacts missing for the same reason.
#[derive(Default)]
struct Group {
    count: u64,
    message: Option<String>,
    artifact_id: Option<i64>,
    job_id: Option<i64>,
}

impl Group {
    fn add(&mut self, message: Option<&str>, artifact_id: i64, job_id: Option<i64>) {
        self.count += 1;
        if self.count == 1 {
            self.message = message.map(str::to_owned);
            self.artifact_id = Some(artifact_id);
            self.job_id = job_id;
        } else {
            self.artifact_id = None;
            self.job_id = None;
        }
    }
}

/// What the results of the task with `artifacts` and `jobs` are missing;
/// empty when the analysis is complete. Task connectors do not count: they
/// add nothing to the results.
#[must_use]
pub fn task_gaps<'a>(
    artifacts: impl IntoIterator<Item = &'a TaskArtifact>,
    jobs: impl IntoIterator<Item = &'a Job>,
) -> Vec<TaskGap> {
    let mut groups: BTreeMap<(TaskGapCause, Option<&str>), Group> = BTreeMap::new();
    let mut canceled_artifacts = HashSet::new();
    for a in artifacts {
        if a.state == "canceled" {
            canceled_artifacts.insert(a.id);
            // Rows from before causes were recorded have none.
            let cause = a.canceled_by.unwrap_or(CancelCause::User);
            groups
                .entry((TaskGapCause::Canceled(cause), None))
                .or_default()
                .add(None, a.id, None);
        } else if a.state == "dropped"
            && let Some(reason) = a.drop_reason.filter(|r| r.setting().is_some())
        {
            groups
                .entry((TaskGapCause::ArtifactDropped(reason), None))
                .or_default()
                .add(None, a.id, None);
        }
    }

    let mut out = Vec::new();
    for j in jobs {
        if is_final(j) {
            continue;
        }
        let cause = match j.state.as_str() {
            "completed" | "cached" => {
                out.extend(j.gaps.iter().map(|g| TaskGap {
                    cause: TaskGapCause::Gap(g.gap.code),
                    message: g.gap.message.clone(),
                    count: g.gap.count,
                    setting: g.gap.setting.clone(),
                    plugin: Some(g.plugin.clone()),
                    source: g.gap.source.clone(),
                    section: g.gap.section.clone(),
                    artifact_id: Some(j.artifact_id),
                    job_id: Some(j.id),
                }));
                continue;
            }
            "failed" => TaskGapCause::JobFailed(j.error_code.unwrap_or(ErrorCode::Internal)),
            "skipped" => match j.skip_reason.filter(|r| r.is_limit()) {
                Some(reason) => TaskGapCause::JobSkipped(reason),
                None => continue,
            },
            // Counted once, with its artifact.
            "canceled" if canceled_artifacts.contains(&j.artifact_id) => continue,
            "canceled" => TaskGapCause::Canceled(j.canceled_by.unwrap_or(CancelCause::User)),
            _ => continue,
        };
        // A detonation's analyzer is the name of its profile, not a plugin.
        let plugin = (j.kind != "detonation").then_some(j.analyzer.as_str());
        groups.entry((cause, plugin)).or_default().add(
            j.error_message.as_deref(),
            j.artifact_id,
            Some(j.id),
        );
    }

    out.extend(groups.into_iter().map(|((cause, plugin), g)| TaskGap {
        cause,
        message: g.message.unwrap_or_else(|| describe(cause, g.count)),
        count: Some(g.count),
        setting: setting(cause).map(str::to_owned),
        plugin: plugin.map(str::to_owned),
        source: None,
        section: None,
        artifact_id: g.artifact_id,
        job_id: g.job_id,
    }));
    out
}

/// The gaps `report` declares, then one for every failed source that none
/// of them names: its findings are missing too. What a report lists is up to
/// the sample, so callers take only as many as they keep.
pub(crate) fn declared_gaps(report: &Report) -> impl Iterator<Item = Gap> + '_ {
    let mut named: HashSet<&str> = report
        .gaps
        .iter()
        .filter_map(|gap| gap.source.as_deref())
        .collect();
    let failed = report
        .sources
        .iter()
        .filter(move |source| source.failed && named.insert(&source.id))
        .map(|source| {
            let name = source.display_name.as_deref().unwrap_or(&source.id);
            Gap::new(
                GapCode::ToolFailed,
                format!("{name} failed; its results are missing"),
            )
            .source(&source.id)
        });
    report.gaps.iter().cloned().chain(failed)
}

/// The setting that raises the limit behind `cause`.
fn setting(cause: TaskGapCause) -> Option<&'static str> {
    match cause {
        TaskGapCause::JobSkipped(reason) => reason.setting(),
        TaskGapCause::ArtifactDropped(reason) => reason.setting(),
        TaskGapCause::Canceled(cause) => cause.setting(),
        TaskGapCause::Gap(_) | TaskGapCause::JobFailed(_) => None,
    }
}

/// What is missing when no message was recorded.
fn describe(cause: TaskGapCause, count: u64) -> String {
    let files = if count == 1 {
        "1 file".to_owned()
    } else {
        format!("{count} files")
    };
    match cause {
        TaskGapCause::ArtifactDropped(DropReason::TooLarge) => {
            format!("{files} not analysed: larger than the size limit")
        }
        TaskGapCause::ArtifactDropped(DropReason::MaxDepth) => {
            format!("{files} not analysed: nested too deep")
        }
        TaskGapCause::ArtifactDropped(DropReason::MaxArtifacts) => {
            format!("{files} not analysed: the task reached its number of files")
        }
        TaskGapCause::ArtifactDropped(DropReason::MaxTotalBytes) => {
            format!("{files} not stored: the task reached its storage limit")
        }
        TaskGapCause::ArtifactDropped(DropReason::Discarded) => {
            format!("{files} discarded by an artifact rule")
        }
        TaskGapCause::Canceled(cause) => {
            let why = match cause {
                CancelCause::User => "canceled by the user",
                CancelCause::TaskCanceled => "the task was canceled",
                CancelCause::ParentCanceled => "the file it came from was canceled",
                CancelCause::TaskDeadline => "the task deadline passed",
                CancelCause::ArtifactDeadline => "the time limit per file was reached",
            };
            format!("{files} not fully analysed: {why}")
        }
        TaskGapCause::Gap(_) | TaskGapCause::JobFailed(_) | TaskGapCause::JobSkipped(_) => {
            "No reason was recorded".to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use malbox_database::outcome::JobGap;
    use malbox_database::repositories::jobs::JobEnd;
    use malbox_plugin_core::manifest::Stage;
    use malbox_plugin_core::report::ReportBuilder;
    use sqlx::types::Json;
    use time::OffsetDateTime;

    use super::*;

    fn artifact(id: i64, state: &str) -> TaskArtifact {
        TaskArtifact {
            id,
            task_id: 1,
            sha256: format!("{id:064}"),
            size_bytes: 10,
            storage_path: None,
            analyze: true,
            sample_id: None,
            depth: 0,
            artifact_type: "application/octet-stream".into(),
            mime: "application/octet-stream".into(),
            state: state.into(),
            drop_reason: None,
            priority: 0,
            deadline: None,
            canceled_by: None,
            promoted_task_id: None,
            dynamic_recursion_bypass: false,
            analyze_requested: false,
            artifact_rule: None,
            created_on: OffsetDateTime::UNIX_EPOCH,
            identification: None,
        }
    }

    fn dropped(id: i64, reason: DropReason) -> TaskArtifact {
        TaskArtifact {
            drop_reason: Some(reason),
            ..artifact(id, "dropped")
        }
    }

    fn canceled(id: i64, cause: CancelCause) -> TaskArtifact {
        TaskArtifact {
            canceled_by: Some(cause),
            ..artifact(id, "canceled")
        }
    }

    fn job(id: i64, artifact_id: i64, end: JobEnd, message: &str) -> Job {
        Job {
            id,
            task_id: 1,
            artifact_id,
            kind: "host".into(),
            analyzer: "pe".into(),
            stage: Stage::Static.as_str().into(),
            priority: 0,
            state: end.state().into(),
            attempts: 1,
            max_attempts: 3,
            reruns: 0,
            ignore_cache: false,
            error_code: end.error_code(),
            skip_reason: end.skip_reason(),
            canceled_by: end.canceled_by(),
            error_message: Some(message.into()),
            gaps: Json(Vec::new()),
            detonation_end: None,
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
            created_on: OffsetDateTime::UNIX_EPOCH,
            continuation: None,
            guest_profile: None,
        }
    }

    #[test]
    fn same_failures_of_one_plugin_are_one_gap() {
        let timeout = JobEnd::Failed(ErrorCode::Timeout);
        let mut other = job(4, 4, timeout, "yara was slow");
        other.analyzer = "yara".into();
        let jobs = [
            job(1, 1, timeout, "first"),
            job(2, 2, timeout, "second"),
            job(3, 3, JobEnd::Failed(ErrorCode::InvalidInput), "not a PE"),
            other,
        ];
        let gaps = task_gaps([], &jobs);
        let seen: Vec<_> = gaps
            .iter()
            .map(|g| (g.cause, g.plugin.as_deref(), g.count, g.job_id))
            .collect();
        assert_eq!(
            seen,
            [
                (
                    TaskGapCause::JobFailed(ErrorCode::InvalidInput),
                    Some("pe"),
                    Some(1),
                    Some(3)
                ),
                (
                    TaskGapCause::JobFailed(ErrorCode::Timeout),
                    Some("pe"),
                    Some(2),
                    None
                ),
                (
                    TaskGapCause::JobFailed(ErrorCode::Timeout),
                    Some("yara"),
                    Some(1),
                    Some(4)
                ),
            ]
        );
        assert_eq!(gaps[0].message, "not a PE");
        assert_eq!(gaps[0].artifact_id, Some(3));
        assert_eq!(gaps[1].artifact_id, None);
    }

    #[test]
    fn limits_count_and_choices_do_not() {
        let artifacts = [
            dropped(1, DropReason::MaxDepth),
            dropped(2, DropReason::MaxDepth),
            dropped(3, DropReason::Discarded),
            artifact(4, "done"),
        ];
        let jobs = [
            job(1, 4, JobEnd::Completed, ""),
            job(2, 4, JobEnd::Skipped(SkipReason::DetonationBudget), "spent"),
            job(
                3,
                4,
                JobEnd::Skipped(SkipReason::DroppedByPlugin),
                "whitelisted",
            ),
            job(
                4,
                4,
                JobEnd::Skipped(SkipReason::MembersDetonated),
                "members",
            ),
        ];
        let gaps = task_gaps(&artifacts, &jobs);
        let seen: Vec<_> = gaps
            .iter()
            .map(|g| (g.cause, g.count, g.setting.as_deref()))
            .collect();
        assert_eq!(
            seen,
            [
                (
                    TaskGapCause::JobSkipped(SkipReason::DetonationBudget),
                    Some(1),
                    Some("max_detonations")
                ),
                (
                    TaskGapCause::ArtifactDropped(DropReason::MaxDepth),
                    Some(2),
                    Some("max_depth")
                ),
            ]
        );
    }

    #[test]
    fn jobs_canceled_with_their_artifact_are_not_counted_again() {
        let cause = CancelCause::ArtifactDeadline;
        let end = JobEnd::Canceled(Some(cause));
        let artifacts = [canceled(1, cause), artifact(2, "done")];
        let with_artifact = job(1, 1, end, "late");
        let gaps = task_gaps(&artifacts, [&with_artifact]);
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].cause, TaskGapCause::Canceled(cause));
        assert_eq!((gaps[0].artifact_id, gaps[0].job_id), (Some(1), None));

        let alone = job(2, 2, JobEnd::Canceled(Some(CancelCause::User)), "by user");
        let gaps = task_gaps(&artifacts[1..], [&alone]);
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].job_id, Some(2));
    }

    #[test]
    fn job_gaps_are_listed_one_by_one_and_connectors_left_out() {
        let gap = Gap::new(GapCode::EventsLost, "7 events lost")
            .count(7)
            .section("procs");
        let mut incomplete = job(1, 1, JobEnd::Completed, "");
        incomplete.gaps = Json(vec![JobGap {
            plugin: "mon".into(),
            gap,
        }]);
        let mut connector = job(2, 1, JobEnd::Failed(ErrorCode::Unavailable), "offline");
        connector.stage = Stage::Final.as_str().into();
        let gaps = task_gaps([], [&incomplete, &connector]);
        assert_eq!(
            serde_json::to_value(&gaps).expect("serializes"),
            serde_json::json!([{
                "kind": "gap",
                "code": "events_lost",
                "message": "7 events lost",
                "count": 7,
                "plugin": "mon",
                "section": "procs",
                "artifact_id": 1,
                "job_id": 1,
            }])
        );
    }

    #[test]
    fn a_failed_source_is_a_gap_unless_the_report_names_it() {
        let mut report = ReportBuilder::new("tools", "1")
            .gap(Gap::new(GapCode::TimeLimit, "capa ran out of time").source("capa"))
            .build();
        report.sources = serde_json::from_value(serde_json::json!([
            {"id": "capa", "failed": true},
            {"id": "floss", "display_name": "FLOSS", "failed": true},
            {"id": "yara"},
        ]))
        .expect("sources");
        let gaps: Vec<Gap> = declared_gaps(&report).collect();
        assert_eq!(gaps.len(), 2);
        assert_eq!(gaps[0].code, GapCode::TimeLimit);
        assert_eq!(
            gaps[1],
            Gap::new(GapCode::ToolFailed, "FLOSS failed; its results are missing").source("floss")
        );
    }
    #[test]
    fn failed_sources_are_listed_once_and_only_as_far_as_asked() {
        let mut report = ReportBuilder::new("tools", "1").build();
        let sources: Vec<_> = (0..200_000)
            .flat_map(|n| [n, n])
            .map(|n| serde_json::json!({"id": format!("tool-{n}"), "failed": true}))
            .collect();
        report.sources = serde_json::from_value(sources.into()).expect("sources");
        let first: Vec<Option<String>> = declared_gaps(&report).take(2).map(|g| g.source).collect();
        assert_eq!(first, [Some("tool-0".into()), Some("tool-1".into())]);
        // Comparing every source with every gap would take minutes.
        assert_eq!(declared_gaps(&report).count(), 200_000);
    }
}
