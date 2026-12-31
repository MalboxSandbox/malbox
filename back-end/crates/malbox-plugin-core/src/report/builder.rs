//! Fluent builder API for constructing [`Report`]s.
//!
//! Use [`ReportBuilder`] to assemble a report from its parts and
//! [`SectionBuilder`] (via [`ReportBuilder::section`]) to add presentation
//! blocks. See the [crate root](crate) for how the envelope
//! is structured.

use super::{
    ArtifactRef, Block, CalloutLevel, Classification, Column, Confidence, Gap, GraphEdge,
    GraphNode, Indicator, IndicatorKind, KvPair, PluginInfo, Report, ReportSource, ReportView,
    SCHEMA_VERSION, Section, TimelineEvent, TreeNode, TreeStyle, Ttp, Verdict,
};

// ---------- Small constructors on the leaf types ----------

impl Indicator {
    /// Create an indicator with a typed kind and value
    /// (e.g. `IndicatorKind::HashSha256`, `"abcd1234..."`).
    pub fn new(kind: IndicatorKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
            context: None,
            first_seen: None,
        }
    }
    /// Attach context describing where this IOC was observed.
    #[must_use]
    pub fn context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }
    /// Set the timestamp when this IOC was first observed.
    #[must_use]
    pub fn first_seen(mut self, ts: impl Into<String>) -> Self {
        self.first_seen = Some(ts.into());
        self
    }
}

impl Ttp {
    /// Create a TTP with a MITRE ATT&CK ID and name.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            evidence: None,
        }
    }
    /// Attach free-text evidence supporting this observation.
    #[must_use]
    pub fn evidence(mut self, ev: impl Into<String>) -> Self {
        self.evidence = Some(ev.into());
        self
    }
}

impl ArtifactRef {
    /// Create a reference to a sibling result by name and artifact type.
    pub fn new(result_name: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            result_name: result_name.into(),
            kind: kind.into(),
            description: None,
        }
    }
    /// Add a human-readable description of the artifact.
    #[must_use]
    pub fn description(mut self, desc: impl Into<String>) -> Self {
        self.description = Some(desc.into());
        self
    }
}

impl ReportSource {
    /// Create a source with the id sections refer to.
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            display_name: None,
            version: None,
            summary: None,
            verdict: None,
            failed: false,
        }
    }
    /// Set the human-friendly name.
    #[must_use]
    pub fn display_name(mut self, name: impl Into<String>) -> Self {
        self.display_name = Some(name.into());
        self
    }
    /// Set the analyzer's version.
    #[must_use]
    pub fn version(mut self, version: impl Into<String>) -> Self {
        self.version = Some(version.into());
        self
    }
    /// Set the analyzer's summary.
    #[must_use]
    pub fn summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }
    /// Set the analyzer's own verdict.
    #[must_use]
    pub fn verdict(mut self, verdict: Verdict) -> Self {
        self.verdict = Some(verdict);
        self
    }
    /// Mark the analyzer as failed.
    #[must_use]
    pub fn failed(mut self) -> Self {
        self.failed = true;
        self
    }
}

impl ReportView {
    /// Create a view with the id sections refer to and its tab label.
    pub fn new(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            icon: None,
        }
    }
    /// Set the frontend icon shown beside the label.
    #[must_use]
    pub fn icon(mut self, name: impl Into<String>) -> Self {
        self.icon = Some(name.into());
        self
    }
}

// ---------- Report mutation rules shared by every builder ----------

impl Report {
    /// Set the verdict's classification, score and confidence, keeping any
    /// labels already on it. `None` clears a previous score or confidence; a
    /// score above 100 is capped at 100.
    pub fn set_verdict(
        &mut self,
        classification: Classification,
        score: Option<u8>,
        confidence: Option<Confidence>,
    ) {
        let score = score.map(|s| s.min(100));
        match &mut self.verdict {
            Some(verdict) => {
                verdict.classification = classification;
                verdict.score = score;
                verdict.confidence = confidence;
            }
            None => {
                self.verdict = Some(Verdict {
                    classification,
                    score,
                    confidence,
                    labels: Vec::new(),
                });
            }
        }
    }

    /// Append labels to the verdict in order, duplicates included. The first
    /// label creates an `Unknown` verdict when there is none; no labels leave
    /// the report unchanged.
    pub fn append_labels<I, S>(&mut self, labels: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut labels = labels.into_iter().map(Into::into).peekable();
        if labels.peek().is_none() {
            return;
        }
        let verdict = self.verdict.get_or_insert_with(|| Verdict {
            classification: Classification::Unknown,
            score: None,
            confidence: None,
            labels: Vec::new(),
        });
        verdict.labels.extend(labels);
    }
}

// ---------- ReportBuilder ----------

/// Fluent builder for a [`Report`]. Finalise with [`ReportBuilder::build`].
#[derive(Debug)]
pub struct ReportBuilder {
    report: Report,
}

impl ReportBuilder {
    /// Start a new report for a plugin. `id` and `version` typically come
    /// from `env!("CARGO_PKG_NAME")` / `env!("CARGO_PKG_VERSION")`.
    pub fn new(plugin_id: impl Into<String>, plugin_version: impl Into<String>) -> Self {
        Self {
            report: Report {
                schema_version: SCHEMA_VERSION,
                plugin: PluginInfo {
                    id: plugin_id.into(),
                    version: plugin_version.into(),
                    display_name: None,
                },
                verdict: None,
                indicators: Vec::new(),
                ttps: Vec::new(),
                artifacts: Vec::new(),
                summary: None,
                sections: Vec::new(),
                sources: Vec::new(),
                views: Vec::new(),
                gaps: Vec::new(),
                raw: None,
            },
        }
    }

    /// Set a human-friendly plugin name for the frontend (e.g. `"YARA Scanner"`).
    #[must_use]
    pub fn display_name(mut self, name: impl Into<String>) -> Self {
        self.report.plugin.display_name = Some(name.into());
        self
    }

    /// Set a short summary shown at the top of the report.
    #[must_use]
    pub fn summary(mut self, summary: impl Into<String>) -> Self {
        self.report.summary = Some(summary.into());
        self
    }

    /// Set the verdict. `score` is optional (pass `None` when the plugin
    /// has no numeric score). Can be called before or after
    /// [`labels`](Self::labels); see [`Report::set_verdict`].
    #[must_use]
    pub fn verdict(
        mut self,
        classification: Classification,
        score: Option<u8>,
        confidence: Option<Confidence>,
    ) -> Self {
        self.report.set_verdict(classification, score, confidence);
        self
    }

    /// Append labels to the verdict. Can be called before or after
    /// [`verdict`](Self::verdict); see [`Report::append_labels`].
    #[must_use]
    pub fn labels<I, S>(mut self, labels: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.report.append_labels(labels);
        self
    }

    /// Add an indicator of compromise to the report's semantic layer.
    #[must_use]
    pub fn indicator(mut self, ind: Indicator) -> Self {
        self.report.indicators.push(ind);
        self
    }

    /// Add a MITRE ATT&CK technique observation.
    #[must_use]
    pub fn ttp(mut self, ttp: Ttp) -> Self {
        self.report.ttps.push(ttp);
        self
    }

    /// Register a sibling plugin result as an artifact.
    #[must_use]
    pub fn artifact(mut self, artifact: ArtifactRef) -> Self {
        self.report.artifacts.push(artifact);
        self
    }

    /// Add a sub-source (one analyzer of a bundling plugin); sections name it
    /// with [`SectionBuilder::source`].
    #[must_use]
    pub fn source(mut self, source: ReportSource) -> Self {
        self.report.sources.push(source);
        self
    }

    /// Add a top-level view (page tab); sections join it with
    /// [`SectionBuilder::view`].
    #[must_use]
    pub fn view(mut self, view: ReportView) -> Self {
        self.report.views.push(view);
        self
    }

    /// Declare something the analysis is missing; see [`Gap`].
    #[must_use]
    pub fn gap(mut self, gap: Gap) -> Self {
        self.report.gaps.push(gap);
        self
    }

    /// Append a section. The closure receives a [`SectionBuilder`] and
    /// returns it - the typical shape is `|s| s.heading(2, "...").table(...)`.
    #[must_use]
    pub fn section<F>(mut self, id: impl Into<String>, title: impl Into<String>, build: F) -> Self
    where
        F: FnOnce(SectionBuilder) -> SectionBuilder,
    {
        let sb = SectionBuilder::new(id, title);
        self.report.sections.push(build(sb).build());
        self
    }

    /// Attach the plugin's native JSON as an escape hatch. Rarely needed -
    /// prefer typed blocks.
    #[must_use]
    pub fn raw(mut self, value: impl serde::Serialize) -> Self {
        match serde_json::to_value(value) {
            Ok(v) => self.report.raw = Some(v),
            Err(e) => tracing::warn!("ReportBuilder::raw: serialization failed: {e}"),
        }
        self
    }

    /// Finalize and return the [`Report`].
    pub fn build(self) -> Report {
        self.report
    }
}

// ---------- SectionBuilder ----------

/// Builder for a single [`Section`]. One method per [`Block`] variant, plus
/// a `block(...)` escape hatch for forward compatibility.
#[derive(Debug)]
pub struct SectionBuilder {
    section: Section,
}

impl SectionBuilder {
    pub(crate) fn new(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            section: Section {
                id: id.into(),
                title: title.into(),
                blocks: Vec::new(),
                source: None,
                collapsed: false,
                view: None,
                topic: None,
                children: Vec::new(),
            },
        }
    }

    /// Attribute the section to the [`ReportSource`] with this id.
    #[must_use]
    pub fn source(mut self, id: impl Into<String>) -> Self {
        self.section.source = Some(id.into());
        self
    }

    /// Start the section collapsed.
    #[must_use]
    pub fn collapsed(mut self) -> Self {
        self.section.collapsed = true;
        self
    }

    /// Show the section in the [`ReportView`] with this id instead of the
    /// plugin's analysis tab.
    #[must_use]
    pub fn view(mut self, id: impl Into<String>) -> Self {
        self.section.view = Some(id.into());
        self
    }

    /// Set the section's topic (e.g. `"imports"`); see [`Section::topic`].
    #[must_use]
    pub fn topic(mut self, topic: impl Into<String>) -> Self {
        self.section.topic = Some(topic.into());
        self
    }

    /// Append a nested sub-section, rendered after this section's blocks.
    /// Its id must be unique in the report.
    #[must_use]
    pub fn subsection<F>(
        mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        build: F,
    ) -> Self
    where
        F: FnOnce(SectionBuilder) -> SectionBuilder,
    {
        let child = build(SectionBuilder::new(id, title)).build();
        self.section.children.push(child);
        self
    }

    /// Escape hatch - push any [`Block`] directly.
    #[must_use]
    pub fn block(mut self, block: Block) -> Self {
        self.section.blocks.push(block);
        self
    }

    /// Add a markdown text block.
    #[must_use]
    pub fn markdown(self, text: impl Into<String>) -> Self {
        self.block(Block::Markdown { text: text.into() })
    }

    /// Add a highlighted callout box with a severity level.
    #[must_use]
    pub fn callout(self, level: CalloutLevel, text: impl Into<String>) -> Self {
        self.block(Block::Callout {
            level,
            text: text.into(),
        })
    }

    /// Add a heading (level 1-6, maps to HTML heading levels).
    #[must_use]
    pub fn heading(self, level: u8, text: impl Into<String>) -> Self {
        self.block(Block::Heading {
            level: level.clamp(1, 6),
            text: text.into(),
        })
    }

    /// Add a horizontal divider.
    #[must_use]
    pub fn divider(self) -> Self {
        self.block(Block::Divider)
    }

    /// Add a key-value list.
    #[must_use]
    pub fn kv(self, pairs: impl IntoIterator<Item = KvPair>) -> Self {
        self.block(Block::Kv {
            pairs: pairs.into_iter().collect(),
        })
    }

    /// Add a data table. Sortable by default, not searchable.
    #[must_use]
    pub fn table(
        self,
        columns: impl IntoIterator<Item = Column>,
        rows: impl IntoIterator<Item = serde_json::Value>,
    ) -> Self {
        self.block(Block::Table {
            columns: columns.into_iter().collect(),
            rows: rows.into_iter().collect(),
            sortable: true,
            searchable: false,
        })
    }

    /// Add a syntax-highlighted code block.
    #[must_use]
    pub fn code(self, language: impl Into<String>, text: impl Into<String>) -> Self {
        self.block(Block::Code {
            language: language.into(),
            text: text.into(),
        })
    }

    /// Add an interactive JSON tree viewer (collapsed by default).
    #[must_use]
    pub fn json(self, data: impl serde::Serialize) -> Self {
        let v = match serde_json::to_value(data) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("SectionBuilder::json: serialization failed: {e}");
                serde_json::Value::Null
            }
        };
        self.block(Block::Json {
            data: v,
            collapsed: true,
        })
    }

    /// Add a hex dump. `bytes_b64` is the data as base64, `offset` is the starting address.
    #[must_use]
    pub fn hex(self, bytes_b64: impl Into<String>, offset: u64) -> Self {
        self.block(Block::Hex {
            bytes_b64: bytes_b64.into(),
            offset,
        })
    }

    /// Add an inline image resolved from a sibling artifact result.
    #[must_use]
    pub fn image(self, artifact: impl Into<String>, caption: Option<String>) -> Self {
        self.block(Block::Image {
            artifact: artifact.into(),
            caption,
        })
    }

    /// Add a download link resolved from a sibling artifact result.
    #[must_use]
    pub fn download(self, artifact: impl Into<String>, label: impl Into<String>) -> Self {
        self.block(Block::Download {
            artifact: artifact.into(),
            label: label.into(),
        })
    }

    /// Add a formatted IOC list.
    #[must_use]
    pub fn iocs(self, items: impl IntoIterator<Item = Indicator>) -> Self {
        self.block(Block::Iocs {
            items: items.into_iter().collect(),
        })
    }

    /// Add a formatted MITRE ATT&CK technique list.
    #[must_use]
    pub fn ttps(self, items: impl IntoIterator<Item = Ttp>) -> Self {
        self.block(Block::Ttps {
            items: items.into_iter().collect(),
        })
    }

    /// Add a collapsible process tree.
    #[must_use]
    pub fn tree(self, nodes: impl IntoIterator<Item = TreeNode>) -> Self {
        self.tree_styled(TreeStyle::Process, nodes)
    }

    /// Add a collapsible tree drawn in `style` (e.g. [`TreeStyle::Plain`]
    /// for a file or namespace hierarchy).
    #[must_use]
    pub fn tree_styled(self, style: TreeStyle, nodes: impl IntoIterator<Item = TreeNode>) -> Self {
        self.block(Block::Tree {
            nodes: nodes.into_iter().collect(),
            style,
        })
    }

    /// Add a chronological event timeline.
    #[must_use]
    pub fn timeline(self, events: impl IntoIterator<Item = TimelineEvent>) -> Self {
        self.block(Block::Timeline {
            events: events.into_iter().collect(),
        })
    }

    /// Add a node-and-edge graph (e.g. network map, call graph).
    #[must_use]
    pub fn graph(
        self,
        nodes: impl IntoIterator<Item = GraphNode>,
        edges: impl IntoIterator<Item = GraphEdge>,
    ) -> Self {
        self.block(Block::Graph {
            nodes: nodes.into_iter().collect(),
            edges: edges.into_iter().collect(),
        })
    }

    pub(crate) fn build(self) -> Section {
        self.section
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn builder_produces_minimal_report() {
        let r = ReportBuilder::new("yara", "1.0.0").build();
        assert_eq!(r.schema_version, SCHEMA_VERSION);
        assert_eq!(r.plugin.id, "yara");
        assert!(r.verdict.is_none());
        assert!(r.sections.is_empty());
    }

    #[test]
    fn builder_sets_verdict_and_labels() {
        let r = ReportBuilder::new("yara", "1.0.0")
            .verdict(Classification::Malicious, Some(87), Some(Confidence::High))
            .labels(["trojan", "stealer"])
            .build();
        let v = r.verdict.unwrap();
        assert_eq!(v.classification, Classification::Malicious);
        assert_eq!(v.score, Some(87));
        assert_eq!(v.labels, vec!["trojan", "stealer"]);
    }

    #[test]
    fn labels_before_verdict_still_works() {
        let r = ReportBuilder::new("p", "0")
            .labels(["tagA"])
            .verdict(Classification::Suspicious, None, None)
            .build();
        let v = r.verdict.unwrap();
        assert_eq!(v.classification, Classification::Suspicious);
        assert_eq!(v.labels, vec!["tagA"]);
    }

    #[test]
    fn section_builder_adds_blocks_in_order() {
        let r = ReportBuilder::new("yara", "1.0.0")
            .section("overview", "Overview", |s| {
                s.heading(2, "Rules")
                    .markdown("1 match")
                    .code("yara", "rule r { condition: true }")
                    .divider()
            })
            .build();

        let sec = &r.sections[0];
        assert_eq!(sec.id, "overview");
        assert_eq!(sec.blocks.len(), 4);
        assert!(matches!(sec.blocks[0], Block::Heading { .. }));
        assert!(matches!(sec.blocks[3], Block::Divider));
    }

    #[test]
    fn indicator_and_ttp_helpers_work() {
        let r = ReportBuilder::new("p", "0")
            .indicator(Indicator::new(IndicatorKind::HashSha256, "abc").context("sample"))
            .indicator(Indicator::new(IndicatorKind::NetworkIpv4, "1.2.3.4"))
            .ttp(Ttp::new("T1055", "Process Injection").evidence("memdump"))
            .artifact(ArtifactRef::new("cap.pcap", "pcap").description("Full capture"))
            .build();

        assert_eq!(r.indicators.len(), 2);
        assert_eq!(r.indicators[0].context.as_deref(), Some("sample"));
        assert_eq!(r.ttps[0].evidence.as_deref(), Some("memdump"));
        assert_eq!(r.artifacts[0].kind, "pcap");
    }

    /// `report-labels.json`, shared with the C++ and Python builder tests.
    const LABELS_GOLDEN: &str = include_str!("../../tests/fixtures/report-labels.json");

    #[test]
    fn labels_survive_verdict_replacement_in_order() {
        let r = ReportBuilder::new("p", "1")
            .labels(["first"])
            .verdict(Classification::Suspicious, Some(150), None)
            .labels(["second", "first"])
            .build();
        let golden = LABELS_GOLDEN
            .strip_suffix('\n')
            .expect("fixture ends in one LF");
        assert_eq!(serde_json::to_string(&r).unwrap(), golden);
    }

    #[test]
    fn empty_labels_alone_add_no_verdict() {
        let r = ReportBuilder::new("p", "1")
            .labels(Vec::<String>::new())
            .build();
        assert!(r.verdict.is_none());
    }

    #[test]
    fn labels_alone_make_an_unknown_verdict() {
        let r = ReportBuilder::new("p", "1").labels(["x"]).build();
        let v = r.verdict.unwrap();
        assert_eq!(v.classification, Classification::Unknown);
        assert_eq!(v.labels, ["x"]);
    }

    #[test]
    fn zero_score_is_kept_and_none_clears() {
        let r = ReportBuilder::new("p", "1")
            .verdict(Classification::Clean, Some(0), None)
            .build();
        assert_eq!(serde_json::to_value(&r).unwrap()["verdict"]["score"], 0);
        let r = ReportBuilder::new("p", "1")
            .verdict(Classification::Clean, Some(5), Some(Confidence::Low))
            .verdict(Classification::Clean, None, None)
            .build();
        let v = r.verdict.unwrap();
        assert_eq!((v.score, v.confidence), (None, None));
    }

    #[test]
    fn raw_escape_hatch_stores_json() {
        #[derive(serde::Serialize)]
        struct Native {
            hit: u32,
        }
        let r = ReportBuilder::new("p", "0").raw(Native { hit: 3 }).build();
        assert_eq!(r.raw.unwrap(), json!({"hit": 3}));
    }
}
