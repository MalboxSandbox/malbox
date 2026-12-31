//! Rebooting the guest inside a detonation, and joining what a guest
//! plugin produced before and after.

use std::collections::{BTreeMap, HashSet};
use std::hash::Hash;
use std::net::SocketAddr;
use std::time::Duration;

use malbox_database::outcome::ErrorCode;
use malbox_database::repositories::machinery::MachinePlatform;
use malbox_plugin_core::REPORT_RESULT_NAME;
use malbox_plugin_core::report::{
    ArtifactRef, Gap, GapCode, Indicator, Report, Section, Ttp, Verdict,
};
use malbox_plugin_manager::manager::handle::{OutputFormat, PluginOutput};
use serde_json::json;
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::io::Run;
use super::{GuestResult, Session, bus};
use crate::gaps::declared_gaps;
use crate::ingest::MAX_REPORT_GAPS;
use crate::runner::JobRunError;

/// Reboots one detonation may ask for.
pub(crate) const MAX_REBOOTS: u32 = 2;
/// How long the guest may take to stop answering after the reboot command.
pub(crate) const DOWN_TIMEOUT: Duration = Duration::from_mins(1);
/// How long the guest may take to answer again.
pub(crate) const UP_TIMEOUT: Duration = Duration::from_mins(5);
/// Time limit of one connection probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
/// Pause between probes while waiting for the guest to go down.
const DOWN_POLL: Duration = Duration::from_millis(500);
/// First and longest pause between probes while waiting for the guest to
/// come back; the pause doubles in between.
const UP_BACKOFF: (Duration, Duration) = (Duration::from_millis(200), Duration::from_secs(5));

async fn accepts(addr: SocketAddr) -> bool {
    matches!(
        tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

/// Wait until `addr` stops accepting connections.
///
/// # Errors
///
/// `guest did not go down` when it still accepts after `limit`.
pub(crate) async fn wait_down(addr: SocketAddr, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    while accepts(addr).await {
        if Instant::now() >= deadline {
            return Err("guest did not go down".to_string());
        }
        tokio::time::sleep(DOWN_POLL).await;
    }
    Ok(())
}

/// Wait until `addr` accepts connections again.
///
/// # Errors
///
/// `guest did not come back` when it still refuses after `limit`.
pub(crate) async fn wait_up(addr: SocketAddr, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    let (mut pause, longest) = UP_BACKOFF;
    while !accepts(addr).await {
        if Instant::now() >= deadline {
            return Err("guest did not come back".to_string());
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(longest);
    }
    Ok(())
}

fn prefix_ids(section: &mut Section, prefix: &str) {
    section.id.insert_str(0, prefix);
    for child in &mut section.children {
        prefix_ids(child, prefix);
    }
}

/// The more severe of two verdicts; at equal severity the higher score,
/// then `current`.
fn worse(current: Option<Verdict>, other: Option<Verdict>) -> Option<Verdict> {
    let rank = |v: &Verdict| (v.classification.severity(), v.score.unwrap_or(0));
    match (current, other) {
        (Some(current), Some(other)) if rank(&other) > rank(&current) => Some(other),
        (Some(current), _) => Some(current),
        (None, other) => other,
    }
}

/// Add those of `items` to `merged` whose `key` is not among `known`, and
/// their keys to `known`. How many there are is up to the sample.
fn add_new<T, K: Eq + Hash>(
    merged: &mut Vec<T>,
    known: &mut HashSet<K>,
    items: Vec<T>,
    key: impl Fn(&T) -> K,
) {
    merged.extend(items.into_iter().filter(|item| known.insert(key(item))));
}

/// What one plugin reported on one boot.
pub(crate) struct BootReport {
    /// Number of the boot, from 1.
    pub(crate) boot: usize,
    /// The report as JSON.
    pub(crate) data: Vec<u8>,
}

/// One report for a plugin that reported on several boots, oldest first. The
/// last report is kept as it is and gains, in front of its own sections,
/// one section per earlier report (`boot-<n>`, "Before reboot <n>") holding
/// that report's sections with their ids prefixed `boot<n>.`. Indicators
/// (by kind and value), TTPs (by id), artifact references and gaps of the
/// earlier reports are added; the verdict is the most severe one. Of each
/// report's gaps, at most [`MAX_REPORT_GAPS`] are kept.
///
/// # Errors
///
/// The last report unchanged, when any of them does not parse.
pub(crate) fn merge_segment_reports(mut reports: Vec<BootReport>) -> Result<Vec<u8>, Vec<u8>> {
    let Some(BootReport { data: last, .. }) = reports.pop() else {
        return Ok(Vec::new());
    };
    if reports.is_empty() {
        return Ok(last);
    }
    let earlier: Option<Vec<(usize, Report)>> = reports
        .iter()
        .map(|report| Some((report.boot, serde_json::from_slice(&report.data).ok()?)))
        .collect();
    let (Some(earlier), Ok(mut merged)) = (earlier, serde_json::from_slice::<Report>(&last)) else {
        return Err(last);
    };

    // Its failed sources, before a gap of an earlier boot seems to name them.
    merged.gaps = declared_gaps(&merged).take(MAX_REPORT_GAPS).collect();
    let indicator_key = |i: &Indicator| (i.kind.clone(), i.value.clone());
    let ttp_key = |t: &Ttp| t.id.clone();
    let artifact_key = |a: &ArtifactRef| (a.result_name.clone(), a.kind.clone());
    let mut indicators: HashSet<_> = merged.indicators.iter().map(indicator_key).collect();
    let mut ttps: HashSet<_> = merged.ttps.iter().map(ttp_key).collect();
    let mut artifacts: HashSet<_> = merged.artifacts.iter().map(artifact_key).collect();
    let mut sections = Vec::with_capacity(earlier.len() + merged.sections.len());
    for (n, report) in earlier {
        merged
            .gaps
            .extend(declared_gaps(&report).take(MAX_REPORT_GAPS).map(|mut gap| {
                if let Some(section) = &mut gap.section {
                    section.insert_str(0, &format!("boot{n}."));
                }
                gap
            }));
        let mut children = report.sections;
        for section in &mut children {
            prefix_ids(section, &format!("boot{n}."));
        }
        sections.push(Section {
            id: format!("boot-{n}"),
            title: format!("Before reboot {n}"),
            blocks: Vec::new(),
            source: None,
            collapsed: false,
            view: None,
            topic: None,
            children,
        });
        add_new(
            &mut merged.indicators,
            &mut indicators,
            report.indicators,
            indicator_key,
        );
        add_new(&mut merged.ttps, &mut ttps, report.ttps, ttp_key);
        add_new(
            &mut merged.artifacts,
            &mut artifacts,
            report.artifacts,
            artifact_key,
        );
        merged.verdict = worse(merged.verdict.take(), report.verdict);
    }
    sections.append(&mut merged.sections);
    merged.sections = sections;
    serde_json::to_vec(&merged).map_err(|_| last)
}

fn is_report(output: &PluginOutput) -> bool {
    !output.log
        && output.artifact.is_none()
        && output.format == OutputFormat::Json
        && output.result_name == REPORT_RESULT_NAME
}

/// One result for a guest plugin that ran once per boot, oldest first: the
/// outputs of every successful run, with the per-boot reports merged into
/// one. The last run decides whether the plugin failed; when it did not,
/// the gap says which earlier results are missing.
pub(crate) fn merge_segments(mut segments: Vec<GuestResult>) -> (GuestResult, Option<Gap>) {
    let Some(last) = segments.pop() else {
        return (Ok(Vec::new()), None);
    };
    let last = match last {
        Ok(last) if !segments.is_empty() => last,
        only => return (only, None),
    };
    let mut missing = Vec::new();
    let mut outputs = Vec::new();
    let mut reports = Vec::new();
    segments.push(Ok(last));
    for (index, segment) in segments.into_iter().enumerate() {
        let boot = index + 1;
        match segment {
            Ok(segment) => {
                let (reported, others): (Vec<_>, Vec<_>) = segment.into_iter().partition(is_report);
                outputs.extend(others);
                // A plugin's last report replaces its earlier ones.
                reports.extend(reported.into_iter().next_back().map(|report| BootReport {
                    boot,
                    data: report.data,
                }));
            }
            Err(e) => missing.push(format!("it failed before reboot {boot}: {e}")),
        }
    }
    if !reports.is_empty() {
        let data = merge_segment_reports(reports).unwrap_or_else(|last| {
            missing.push("its reports from before a reboot could not be merged".to_string());
            last
        });
        outputs.push(PluginOutput {
            result_name: REPORT_RESULT_NAME.to_string(),
            data,
            format: OutputFormat::Json,
            artifact: None,
            log: false,
        });
    }
    let gap = (!missing.is_empty()).then(|| {
        Gap::new(
            GapCode::PluginFailed,
            format!("Results are missing: {}", missing.join("; ")),
        )
    });
    (Ok(outputs), gap)
}

/// Why a reboot did not happen.
#[derive(Debug)]
pub(super) enum RebootError {
    /// Not possible here; nothing was touched.
    Refused(String),
    /// It went wrong midway; the machine is in an unknown state.
    Failed(JobRunError),
}

impl Session<'_> {
    /// Reboot the guest: stop the guest plugins (their results so far are
    /// kept), reboot, wait for the guest to come back, and start the
    /// plugins again for the rest of the window. The sample is not
    /// launched again. The time the reboot took is added to the window.
    pub(super) async fn reboot(&mut self) -> Result<(), RebootError> {
        if let Some(why) = self.channel.reboot_refusal() {
            return Err(RebootError::Refused(why.to_string()));
        }
        if self.reboots >= MAX_REBOOTS {
            return Err(RebootError::Refused(format!(
                "a detonation reboots at most {MAX_REBOOTS} times"
            )));
        }
        let began = Instant::now();
        let window = self.remaining();
        let boot = self.reboots + 2;
        self.timeline
            .push(bus::REBOOT, format!("rebooting for boot {boot}"));
        self.emit(bus::REBOOT, json!({"phase": "begin"}));

        if let Some(watcher) = self.watcher.take() {
            watcher.abort();
            let _ = watcher.await;
        }
        // The sample does not survive the reboot, unless it persisted.
        self.running_root = None;
        // What it configured to start on boot cannot be told from the
        // system's own programs, so nothing ends the window early anymore.
        self.stop_tracking().await;
        let segment = self.stop_guests().await;
        self.segments.push(segment);

        let command: Vec<String> = match self.platform {
            MachinePlatform::Windows => vec!["shutdown.exe", "/r", "/t", "0", "/f"],
            MachinePlatform::Linux => vec!["sh", "-c", "reboot || systemctl reboot"],
        }
        .into_iter()
        .map(str::to_string)
        .collect();
        let lost = |e: String| RebootError::Failed(JobRunError::failed(ErrorCode::MachineLost, e));
        let channel = std::sync::Arc::clone(&self.channel);
        self.guest_exec(&command, None, &BTreeMap::new(), Run::Background)
            .await
            .map_err(|e| lost(format!("failed to start the reboot: {e}")))?;
        // Host plugins keep getting answers while the guest is away.
        self.serve_while(channel.rejoin()).await.map_err(lost)?;

        self.reboots += 1;
        // Plugin indexes are new.
        self.creator = None;
        let starter = self.starter;
        let events = self.tx.clone();
        self.guests = self
            .serve_while(starter.start(boot, window, &events))
            .await
            .map_err(RebootError::Failed)?;
        self.wait_guests_ready().await;

        let took = began.elapsed();
        for at in [&mut self.deadline, &mut self.launched_at]
            .into_iter()
            .flatten()
        {
            *at += took;
        }
        self.timeline.push(
            bus::REBOOT,
            format!("boot {boot} is up after {} s", took.as_secs()),
        );
        self.emit(bus::REBOOT, json!({"phase": "done"}));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_plugin_core::report::{Classification, IndicatorKind, ReportBuilder};
    use tokio::net::TcpListener;

    fn report(section: &str, build: impl FnOnce(ReportBuilder) -> ReportBuilder) -> Vec<u8> {
        let builder = ReportBuilder::new("mon", "1.0.0").section(section, "Section", |s| {
            s.subsection("detail", "Detail", |d| d.markdown("text"))
        });
        serde_json::to_vec(&build(builder).build()).expect("report encodes")
    }

    /// `reports` as those of the first boots.
    fn boots(reports: Vec<Vec<u8>>) -> Vec<BootReport> {
        reports
            .into_iter()
            .enumerate()
            .map(|(index, data)| BootReport {
                boot: index + 1,
                data,
            })
            .collect()
    }

    fn ids(sections: &[Section]) -> Vec<String> {
        sections
            .iter()
            .flat_map(|s| std::iter::once(s.id.clone()).chain(ids(&s.children)))
            .collect()
    }

    #[test]
    fn earlier_reports_become_sections_of_the_last() {
        let first = report("procs", |b| {
            b.verdict(Classification::Malicious, Some(90), None)
                .indicator(Indicator::new(IndicatorKind::NetworkDomain, "evil.example"))
                .ttp(Ttp::new("T1055", "Process Injection"))
                .gap(Gap::new(GapCode::EventsLost, "lost").section("procs"))
        });
        let second = report("procs", |b| {
            b.indicator(Indicator::new(IndicatorKind::NetworkDomain, "evil.example"))
                .indicator(Indicator::new(IndicatorKind::NetworkDomain, "two.example"))
        });
        let last = report("procs", |b| {
            b.verdict(Classification::Suspicious, Some(40), None)
                .indicator(Indicator::new(
                    IndicatorKind::NetworkDomain,
                    "three.example",
                ))
                .ttp(Ttp::new("T1055", "Process Injection"))
        });
        let merged: Report = serde_json::from_slice(
            &merge_segment_reports(boots(vec![first, second, last])).expect("ok"),
        )
        .expect("merged report parses");
        assert_eq!(
            merged.gaps,
            [Gap::new(GapCode::EventsLost, "lost").section("boot1.procs")]
        );

        assert_eq!(
            ids(&merged.sections),
            [
                "boot-1",
                "boot1.procs",
                "boot1.detail",
                "boot-2",
                "boot2.procs",
                "boot2.detail",
                "procs",
                "detail",
            ]
        );
        assert_eq!(merged.sections[0].title, "Before reboot 1");
        let domains: Vec<&str> = merged.indicators.iter().map(|i| i.value.as_str()).collect();
        assert_eq!(domains, ["three.example", "evil.example", "two.example"]);
        assert_eq!(merged.ttps.len(), 1, "same technique id once");
        let verdict = merged.verdict.expect("a verdict");
        assert_eq!(verdict.classification, Classification::Malicious);
        assert_eq!(verdict.score, Some(90));
    }

    #[test]
    fn large_reports_merge_in_linear_time() {
        // Comparing every item with every other would take minutes.
        const LEN: usize = 100_000;
        let large = |ids: std::ops::Range<usize>| {
            let mut report = ReportBuilder::new("mon", "1.0.0").build();
            for n in ids {
                let value = format!("{n}.example");
                report
                    .indicators
                    .push(Indicator::new(IndicatorKind::NetworkDomain, value.clone()));
                report.ttps.push(Ttp::new(value.clone(), "T"));
                report.artifacts.push(ArtifactRef {
                    result_name: value,
                    kind: "file".into(),
                    description: None,
                });
            }
            serde_json::to_vec(&report).expect("report encodes")
        };
        // Half of the first report is in the last one too.
        let reports = boots(vec![large(0..LEN), large(LEN / 2..LEN * 3 / 2)]);
        let merged: Report =
            serde_json::from_slice(&merge_segment_reports(reports).expect("ok")).expect("parses");
        let expected: Vec<String> = (LEN / 2..LEN * 3 / 2)
            .chain(0..LEN / 2)
            .map(|n| format!("{n}.example"))
            .collect();
        assert!(merged.indicators.iter().map(|i| &i.value).eq(&expected));
        assert!(merged.ttps.iter().map(|t| &t.id).eq(&expected));
        assert!(
            merged
                .artifacts
                .iter()
                .map(|a| &a.result_name)
                .eq(&expected)
        );
    }

    #[test]
    fn unparseable_report_leaves_the_last_one_unchanged() {
        let last = report("procs", |b| b);
        assert_eq!(
            merge_segment_reports(boots(vec![b"{not json".to_vec(), last.clone()])),
            Err(last.clone())
        );
        assert_eq!(
            merge_segment_reports(boots(vec![last.clone(), b"garbage".to_vec()])),
            Err(b"garbage".to_vec())
        );
        assert_eq!(merge_segment_reports(boots(vec![last.clone()])), Ok(last));
    }

    fn output(name: &str, data: &[u8]) -> PluginOutput {
        PluginOutput {
            result_name: name.to_string(),
            data: data.to_vec(),
            format: OutputFormat::Json,
            artifact: None,
            log: false,
        }
    }

    #[test]
    fn segments_concatenate_and_share_one_report() {
        let before = report("a", |b| b);
        let after = report("b", |b| b);
        let (merged, gap) = merge_segments(vec![
            Ok(vec![output("report", &before), output("pcap", b"1")]),
            Err(JobRunError::failed(ErrorCode::Timeout, "boot 2 hung")),
            Ok(vec![output("pcap", b"3"), output("report", &after)]),
        ]);
        let merged = merged.expect("the last run succeeded");
        let gap = gap.expect("the second run is missing");
        assert_eq!(gap.code, GapCode::PluginFailed);
        assert!(gap.message.contains("reboot 2: boot 2 hung"), "{gap:?}");
        let names: Vec<&str> = merged.iter().map(|o| o.result_name.as_str()).collect();
        assert_eq!(names, ["pcap", "pcap", "report"]);
        let merged_report: Report =
            serde_json::from_slice(&merged[2].data).expect("merged report parses");
        assert_eq!(
            ids(&merged_report.sections),
            ["boot-1", "boot1.a", "boot1.detail", "b", "detail"]
        );

        let (failed, gap) = merge_segments(vec![
            Ok(vec![output("report", &before)]),
            Err(JobRunError::failed(ErrorCode::MachineLost, "gone")),
        ]);
        assert!(failed.is_err());
        assert_eq!(gap, None, "the failure itself is reported");
    }

    #[test]
    fn sections_name_the_boot_a_report_is_from() {
        let failed = || Err(JobRunError::failed(ErrorCode::Timeout, "hung"));
        let (merged, gap) = merge_segments(vec![
            failed(),
            Ok(vec![
                output("report", &report("draft", |b| b)),
                output("report", &report("second", |b| b)),
            ]),
            Ok(vec![output("report", &report("third", |b| b))]),
        ]);
        let merged = merged.expect("the last run succeeded");
        let merged: Report = serde_json::from_slice(&merged[0].data).expect("merged report parses");
        assert_eq!(
            ids(&merged.sections),
            ["boot-2", "boot2.second", "boot2.detail", "third", "detail"]
        );
        assert_eq!(merged.sections[0].title, "Before reboot 2");
        assert!(gap.expect("a gap").message.contains("before reboot 1"));
    }

    #[test]
    fn a_source_failing_on_several_boots_is_a_gap_of_each() {
        let with_failures = |failures: usize, gap: Option<Gap>| {
            let mut report = ReportBuilder::new("mon", "1.0.0").build();
            report.gaps.extend(gap);
            let sources: Vec<_> = (0..failures)
                .map(|n| json!({"id": format!("tool-{n}"), "failed": true}))
                .collect();
            report.sources = serde_json::from_value(sources.into()).expect("sources");
            serde_json::to_vec(&report).expect("report encodes")
        };
        let merge = |first, last| -> Report {
            let merged = merge_segment_reports(boots(vec![first, last])).expect("ok");
            serde_json::from_slice(&merged).expect("merged report parses")
        };
        let slow = Gap::new(GapCode::TimeLimit, "ran out of time").source("tool-0");
        let merged = merge(with_failures(1, Some(slow.clone())), with_failures(1, None));
        let failed = Gap::new(
            GapCode::ToolFailed,
            "tool-0 failed; its results are missing",
        )
        .source("tool-0");
        assert_eq!(merged.gaps, [failed, slow]);

        // What the guest lists is not all kept.
        let many = || with_failures(10 * MAX_REPORT_GAPS, None);
        assert_eq!(merge(many(), many()).gaps.len(), 2 * MAX_REPORT_GAPS);
    }

    #[tokio::test]
    async fn port_wait_follows_a_listener_closing_and_reopening() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let short = Duration::from_millis(300);

        assert_eq!(
            wait_down(addr, short).await,
            Err("guest did not go down".to_string())
        );
        let closing = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(listener);
        });
        wait_down(addr, Duration::from_secs(10))
            .await
            .expect("the listener closed");
        closing.await.expect("closing task");

        assert_eq!(
            wait_up(addr, short).await,
            Err("guest did not come back".to_string())
        );
        let reopening = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            TcpListener::bind(addr).await.expect("rebind")
        });
        wait_up(addr, Duration::from_secs(10))
            .await
            .expect("the listener is back");
        drop(reopening.await.expect("reopening task"));
    }
}
