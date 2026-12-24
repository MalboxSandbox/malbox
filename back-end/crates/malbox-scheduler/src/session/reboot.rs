//! Rebooting the guest inside a detonation, and joining what a guest
//! plugin produced before and after.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use malbox_database::repositories::machinery::MachinePlatform;
use malbox_plugin_core::REPORT_RESULT_NAME;
use malbox_plugin_core::report::{Report, Section, Verdict};
use malbox_plugin_manager::manager::handle::{OutputFormat, PluginOutput};
use serde_json::json;
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::io::Run;
use super::{GuestResult, Session, bus};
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

/// One report for a plugin that reported once per boot, oldest first. The
/// last report is kept as it is and gains, in front of its own sections,
/// one section per earlier report (`boot-<n>`, "Before reboot <n>") holding
/// that report's sections with their ids prefixed `boot<n>.`. Indicators
/// (by kind and value), TTPs (by id) and artifact references of the earlier
/// reports are added; the verdict is the most severe one. If any report
/// does not parse, the last one is returned unchanged.
pub(crate) fn merge_segment_reports(mut reports: Vec<Vec<u8>>) -> Vec<u8> {
    let Some(last) = reports.pop() else {
        return Vec::new();
    };
    let earlier: Option<Vec<Report>> = reports
        .iter()
        .map(|data| serde_json::from_slice(data).ok())
        .collect();
    let (Some(earlier), Ok(mut merged)) = (earlier, serde_json::from_slice::<Report>(&last)) else {
        return last;
    };

    let mut sections = Vec::with_capacity(earlier.len() + merged.sections.len());
    for (index, report) in earlier.into_iter().enumerate() {
        let n = index + 1;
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
        for indicator in report.indicators {
            let known = merged
                .indicators
                .iter()
                .any(|i| i.kind == indicator.kind && i.value == indicator.value);
            if !known {
                merged.indicators.push(indicator);
            }
        }
        for ttp in report.ttps {
            if !merged.ttps.iter().any(|t| t.id == ttp.id) {
                merged.ttps.push(ttp);
            }
        }
        for artifact in report.artifacts {
            let known = merged
                .artifacts
                .iter()
                .any(|a| a.result_name == artifact.result_name && a.kind == artifact.kind);
            if !known {
                merged.artifacts.push(artifact);
            }
        }
        merged.verdict = worse(merged.verdict.take(), report.verdict);
    }
    sections.append(&mut merged.sections);
    merged.sections = sections;
    serde_json::to_vec(&merged).unwrap_or(last)
}

fn is_report(output: &PluginOutput) -> bool {
    !output.log
        && output.artifact.is_none()
        && output.format == OutputFormat::Json
        && output.result_name == REPORT_RESULT_NAME
}

/// One result for a guest plugin that ran once per boot, oldest first: the
/// outputs of every successful run, with the per-boot reports merged into
/// one. The last run decides whether the plugin failed.
pub(crate) fn merge_segments(mut segments: Vec<GuestResult>) -> GuestResult {
    let Some(last) = segments.pop() else {
        return Ok(Vec::new());
    };
    if segments.is_empty() {
        return last;
    }
    let last = last?;
    let (reports, mut outputs): (Vec<PluginOutput>, Vec<PluginOutput>) = segments
        .into_iter()
        .filter_map(Result::ok)
        .flatten()
        .chain(last)
        .partition(is_report);
    match reports.len() {
        0 => {}
        1 => outputs.extend(reports),
        _ => outputs.push(PluginOutput {
            result_name: REPORT_RESULT_NAME.to_string(),
            data: merge_segment_reports(reports.into_iter().map(|r| r.data).collect()),
            format: OutputFormat::Json,
            artifact: None,
            log: false,
        }),
    }
    Ok(outputs)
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
        let segment = self.stop_guests().await;
        self.segments.push(segment);

        let command: Vec<String> = match self.platform {
            MachinePlatform::Windows => vec!["shutdown.exe", "/r", "/t", "0", "/f"],
            MachinePlatform::Linux => vec!["sh", "-c", "reboot || systemctl reboot"],
        }
        .into_iter()
        .map(str::to_string)
        .collect();
        let lost = |e: String| RebootError::Failed(JobRunError::MachineLost(e));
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
        if let Some(deadline) = self.deadline.as_mut() {
            *deadline += took;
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
    use malbox_plugin_core::report::{
        Classification, Indicator, IndicatorKind, ReportBuilder, Ttp,
    };
    use tokio::net::TcpListener;

    fn report(section: &str, build: impl FnOnce(ReportBuilder) -> ReportBuilder) -> Vec<u8> {
        let builder = ReportBuilder::new("mon", "1.0.0").section(section, "Section", |s| {
            s.subsection("detail", "Detail", |d| d.markdown("text"))
        });
        serde_json::to_vec(&build(builder).build()).expect("report encodes")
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
        let merged: Report =
            serde_json::from_slice(&merge_segment_reports(vec![first, second, last]))
                .expect("merged report parses");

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
    fn unparseable_report_leaves_the_last_one_unchanged() {
        let last = report("procs", |b| b);
        assert_eq!(
            merge_segment_reports(vec![b"{not json".to_vec(), last.clone()]),
            last
        );
        assert_eq!(
            merge_segment_reports(vec![last.clone(), b"garbage".to_vec()]),
            b"garbage"
        );
        assert_eq!(merge_segment_reports(vec![last.clone()]), last);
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
        let merged = merge_segments(vec![
            Ok(vec![output("report", &before), output("pcap", b"1")]),
            Err(JobRunError::Timeout("boot 2 hung".into())),
            Ok(vec![output("pcap", b"3"), output("report", &after)]),
        ])
        .expect("the last run succeeded");
        let names: Vec<&str> = merged.iter().map(|o| o.result_name.as_str()).collect();
        assert_eq!(names, ["pcap", "pcap", "report"]);
        let merged_report: Report =
            serde_json::from_slice(&merged[2].data).expect("merged report parses");
        assert_eq!(
            ids(&merged_report.sections),
            ["boot-1", "boot1.a", "boot1.detail", "b", "detail"]
        );

        let failed = merge_segments(vec![
            Ok(vec![output("report", &before)]),
            Err(JobRunError::MachineLost("gone".into())),
        ]);
        assert!(matches!(failed, Err(JobRunError::MachineLost(_))));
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
