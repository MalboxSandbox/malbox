//! Drawing a task's artifacts and jobs as a tree.

use super::{artifact_state, outcome};
use crate::api::tasks::{ArtifactInfo, GapInfo, JobInfo, TaskTree};
use crate::output::format::{Brand, Tone, job_state, verdict};
use crate::output::text::plural;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Columns of a progress bar.
const BAR: usize = 16;

/// What running jobs reported last.
#[derive(Debug, Default)]
pub(super) struct Progress {
    /// Share done (0 to 1) and message, by job ID.
    pub jobs: HashMap<i64, (f64, String)>,
    /// Symbol drawn before running jobs, for animation.
    pub spinner: Option<String>,
}

/// One line per artifact and job, depth first. Each artifact appears once,
/// under its earliest parent edge (edges arrive ordered by creation), its
/// jobs before its children, siblings ordered by ID.
pub(super) fn lines(tree: &TaskTree, progress: &Progress) -> Vec<String> {
    let artifacts: HashMap<i64, &ArtifactInfo> = tree.artifacts.iter().map(|a| (a.id, a)).collect();
    let mut children = children(tree);
    let mut jobs: HashMap<i64, Vec<&JobInfo>> = HashMap::new();
    for j in &tree.jobs {
        jobs.entry(j.artifact_id).or_default().push(j);
    }

    let mut lines = Vec::new();
    // Artifacts to draw, next one last: ID, guides before it, and guides
    // before the lines below it.
    let mut stack: Vec<(i64, String, String)> = tree
        .root_artifact_id
        .map(|root| (root, String::new(), String::new()))
        .into_iter()
        .collect();
    while let Some((id, guide, below)) = stack.pop() {
        let Some(artifact) = artifacts.get(&id) else {
            continue;
        };
        lines.push(format!("{}{}", dim(&guide), artifact_line(artifact)));
        let kids = children.remove(&id).unwrap_or_default();
        let jobs = jobs.remove(&id).unwrap_or_default();
        for (index, job) in jobs.iter().enumerate() {
            let last = kids.is_empty() && index + 1 == jobs.len();
            let guide = format!(
                "{below}{}",
                if last {
                    "\u{2514}\u{2500} "
                } else {
                    "\u{251c}\u{2500} "
                }
            );
            lines.push(format!("{}{}", dim(&guide), job_line(job, progress)));
        }
        for (index, kid) in kids.iter().enumerate().rev() {
            let (branch, trunk) = if index + 1 == kids.len() {
                ("\u{2514}\u{2500} ", "   ")
            } else {
                ("\u{251c}\u{2500} ", "\u{2502}  ")
            };
            stack.push((*kid, format!("{below}{branch}"), format!("{below}{trunk}")));
        }
    }
    lines
}

/// The artifacts below each artifact by ID, each one once, under its
/// earliest parent.
pub(super) fn children(tree: &TaskTree) -> BTreeMap<i64, Vec<i64>> {
    let known: HashSet<i64> = tree.artifacts.iter().map(|a| a.id).collect();
    let mut placed: HashSet<i64> = tree.root_artifact_id.into_iter().collect();
    let mut children: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    for e in &tree.edges {
        if known.contains(&e.child_artifact_id) && placed.insert(e.child_artifact_id) {
            children
                .entry(e.parent_artifact_id)
                .or_default()
                .push(e.child_artifact_id);
        }
    }
    for siblings in children.values_mut() {
        siblings.sort_unstable();
    }
    children
}

fn dim(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    Brand::dim().apply_to(text).to_string()
}

fn artifact_line(a: &ArtifactInfo) -> String {
    let mut parts = vec![a.name.clone(), dim(&a.artifact_type)];
    if a.relation != "root" {
        parts.push(dim(&a.relation));
    }
    if !matches!(a.state.as_str(), "done" | "running") {
        parts.push(artifact_state(a));
    }
    if let Some(v) = &a.verdict {
        parts.push(verdict(Some(&v.classification), v.score));
    }
    if let Some(rule) = a.artifact_rule {
        parts.push(dim(&format!("rule {}", i32::from(rule) + 1)));
    }
    parts.push(dim(&format!("#{}", a.id)));
    parts.join("  ")
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "the share is clamped to 0..=1 before it is scaled to small numbers"
)]
pub(super) fn job_line(job: &JobInfo, progress: &Progress) -> String {
    let tone = Tone::of(job_state(&job.state));
    let mark = match (&progress.spinner, job.state.as_str()) {
        (Some(spinner), "running") => spinner.as_str(),
        _ => tone.symbol(),
    };
    let mut parts = vec![format!("{} {}", tone.style().apply_to(mark), job.analyzer)];
    if job.kind == "detonation" {
        parts.push(dim("detonation"));
    }
    match job.state.as_str() {
        "running" => {
            if let Some((share, message)) = progress.jobs.get(&job.id) {
                let share = share.clamp(0.0, 1.0);
                let filled = (share * BAR as f64).round() as usize;
                parts.push(format!(
                    "{}{} {:.0}%",
                    Brand::accent().apply_to("\u{2501}".repeat(filled)),
                    dim(&"\u{2500}".repeat(BAR - filled)),
                    share * 100.0
                ));
                if !message.is_empty() {
                    parts.push(message.replace('\n', " "));
                }
            }
        }
        "completed" => {}
        _ => parts.push(tone.style().apply_to(state_text(job)).to_string()),
    }
    parts.extend(job_notes(job));
    let mut reference = format!("job {}", job.id);
    if let Ok(logs @ 1..) = usize::try_from(job.log_count) {
        reference = format!("{reference}, {}", plural(logs, "log"));
    }
    parts.push(dim(&reference));
    parts.join("  ")
}

/// A job's state in words, with why it ended.
pub(super) fn state_text(job: &JobInfo) -> String {
    let state = job_state(&job.state);
    match outcome::job_reason(job) {
        Some(why) => format!("{state} ({why})"),
        None => state.to_owned(),
    }
}

/// Remarks about how a job went: the daemon's message, how a detonation's
/// observation ended, and what the results are missing.
pub(super) fn job_notes(job: &JobInfo) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(message) = &job.error_message {
        notes.push(message.replace('\n', " "));
    }
    if let Some(end) = &job.detonation_end {
        notes.push(dim(&outcome::detonation_end(end)));
    }
    if !job.gaps.is_empty() {
        let missing: Vec<String> = job
            .gaps
            .iter()
            .map(|gap| {
                // The line names the job's own plugin already.
                let plugin = gap.plugin.clone().filter(|plugin| *plugin != job.analyzer);
                outcome::gap_line(&GapInfo {
                    plugin,
                    ..gap.clone()
                })
            })
            .collect();
        let text = format!("incomplete: {}", missing.join("; "));
        notes.push(Brand::warning().apply_to(text).to_string());
    }
    notes
}

#[cfg(test)]
pub(super) mod fixtures {
    use super::*;

    pub(crate) fn artifact(id: i64, relation: &str, name: &str, state: &str) -> ArtifactInfo {
        ArtifactInfo {
            id,
            size_bytes: 1,
            artifact_type: "text/plain".into(),
            mime: "text/plain".into(),
            state: state.into(),
            drop_reason: None,
            canceled_by: None,
            artifact_rule: None,
            name: name.into(),
            relation: relation.into(),
            verdict: None,
        }
    }

    pub(crate) fn job(
        id: i64,
        artifact_id: i64,
        analyzer: &str,
        state: &str,
        log_count: i64,
    ) -> JobInfo {
        JobInfo {
            id,
            log_count,
            artifact_id,
            kind: "host".into(),
            analyzer: analyzer.into(),
            state: state.into(),
            error_code: None,
            skip_reason: None,
            canceled_by: None,
            error_message: None,
            gaps: Vec::new(),
            detonation_end: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{artifact, job};
    use super::*;
    use crate::api::tasks::{DetonationEndInfo, EdgeInfo};

    fn edge(parent: i64, child: i64) -> EdgeInfo {
        EdgeInfo {
            parent_artifact_id: parent,
            child_artifact_id: child,
        }
    }

    #[test]
    fn draws_jobs_before_children_and_every_artifact_once() {
        let tree = TaskTree {
            root_artifact_id: Some(1),
            artifacts: vec![
                artifact(1, "root", "sample.zip", "done"),
                artifact(2, "extracted", "test-sample.sh", "done"),
                ArtifactInfo {
                    drop_reason: Some("discarded".into()),
                    artifact_rule: Some(0),
                    ..artifact(3, "extracted", "logo.png", "dropped")
                },
                ArtifactInfo {
                    canceled_by: Some("artifact_deadline".into()),
                    ..artifact(4, "unpacked", "dump.exe", "canceled")
                },
            ],
            // The last edges name a known artifact again and close a cycle.
            edges: vec![edge(1, 2), edge(1, 3), edge(1, 4), edge(2, 4), edge(4, 1)],
            jobs: vec![
                job(10, 1, "extractor", "completed", 0),
                job(11, 2, "linux-dev", "running", 3),
                JobInfo {
                    error_message: Some("artifact deadline reached".into()),
                    ..job(12, 4, "win10-light", "canceled", 1)
                },
            ],
        };
        let progress = Progress {
            jobs: HashMap::from([(11, (0.5, "running sample".into()))]),
            spinner: None,
        };
        let drawn: Vec<String> = lines(&tree, &progress)
            .iter()
            .map(|line| console::strip_ansi_codes(line).into_owned())
            .collect();
        assert_eq!(
            drawn,
            [
                "sample.zip  text/plain  #1",
                "├─ ✓ extractor  job 10",
                "├─ test-sample.sh  text/plain  extracted  #2",
                "│  └─ ● linux-dev  ━━━━━━━━──────── 50%  running sample  job 11, 3 logs",
                "├─ logo.png  text/plain  extracted  – dropped (discarded)  rule 1  #3",
                "└─ dump.exe  text/plain  unpacked  – canceled (artifact deadline)  #4",
                "   └─ – win10-light  canceled  artifact deadline reached  job 12, 1 log",
            ]
        );
    }

    #[test]
    fn jobs_say_why_they_ended_and_what_they_miss() {
        let gap = |code: &str, message: &str, plugin: &str| GapInfo {
            kind: String::new(),
            code: code.into(),
            message: message.into(),
            count: None,
            setting: None,
            plugin: Some(plugin.into()),
            source: Some("capa".into()),
        };
        let drawn = |job: JobInfo| {
            let line = job_line(&job, &Progress::default());
            console::strip_ansi_codes(&line).into_owned()
        };
        for (line, want) in [
            (
                drawn(JobInfo {
                    error_code: Some("tool_timeout".into()),
                    error_message: Some("capa was stopped\nafter 60 s".into()),
                    ..job(1, 1, "detections", "failed", 0)
                }),
                "✗ detections  failed (a tool took too long)  capa was stopped after 60 s  job 1",
            ),
            (
                drawn(JobInfo {
                    skip_reason: Some("members_detonated".into()),
                    ..job(2, 1, "win10", "skipped", 0)
                }),
                "– win10  skipped (its files are detonated instead)  job 2",
            ),
            (
                drawn(JobInfo {
                    canceled_by: Some("newer_cause".into()),
                    ..job(3, 1, "win10", "canceled", 0)
                }),
                "– win10  canceled (newer cause)  job 3",
            ),
            // A retry keeps the last attempt's code but has not ended.
            (
                drawn(JobInfo {
                    error_code: Some("timeout".into()),
                    error_message: Some("took too long".into()),
                    ..job(4, 1, "win10", "ready", 0)
                }),
                "· win10  queued  took too long  job 4",
            ),
            (
                drawn(JobInfo {
                    gaps: vec![
                        gap("tool_failed", "exit status 1", "detections"),
                        gap("events_lost", "events were lost", "sysmon"),
                    ],
                    ..job(5, 1, "detections", "completed", 0)
                }),
                "✓ detections  incomplete: capa: exit status 1; sysmon (capa): events were lost  \
                 job 5",
            ),
            (
                drawn(JobInfo {
                    kind: "detonation".into(),
                    detonation_end: Some(DetonationEndInfo {
                        reason: "timeout".into(),
                        observed_secs: 300,
                        window_secs: 300,
                        sample_running: Some(true),
                    }),
                    ..job(6, 1, "win10", "completed", 0)
                }),
                "✓ win10  detonation  ended after 300 s: time limit, sample still running  job 6",
            ),
        ] {
            assert_eq!(line, want);
        }
    }
}
