//! The `Report` envelope - a structured, frontend-renderable result.
//!
//! Plugins produce one JSON result named `report` per task containing a
//! [`Report`]. The scheduler tags that row with `role='report'`
//! in the `task_results` table and the API aggregates it into the task view.
//!
//! The envelope has two layers:
//!
//! * A **semantic layer** (`verdict`, `indicators`, `ttps`, `artifacts`) the
//!   platform understands and can query across tasks.
//! * A **presentation layer** (`sections` of typed [`Block`]s) the frontend
//!   renders generically. Unknown block types degrade to a JSON tree view on
//!   the client, so adding new variants is never a breaking change.
//!
//! See [`builder`] for the ergonomic [`ReportBuilder`] API.

use serde::{Deserialize, Serialize};

/// Declares a unit enum and its `ALL` list from one variant list, so the
/// generated SDK catalogues cannot miss a variant.
macro_rules! enum_with_all {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident,)+
        }
    ) => {
        $(#[$meta])*
        $vis enum $name {
            $($(#[$variant_meta])* $variant,)+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
        }
    };
}

pub mod builder;
mod enrichment;
mod indicator_kind;
#[cfg(feature = "report-reader")]
mod reader;

pub use builder::{ReportBuilder, SectionBuilder};
pub use enrichment::{Answer, AnswerRetry, Answers, Enrichment, IndicatorAnswer};
pub use indicator_kind::{CustomKind, IndicatorKind, IndicatorKindError};
#[cfg(feature = "report-reader")]
pub use reader::{ReportError, ReportReader};

/// Current schema version of the report envelope.
///
/// Covered by the plugin API version: bumping it is a plugin API change.
pub const SCHEMA_VERSION: u32 = 3;

/// Oldest report schema version the scheduler still ingests.
///
/// Every version in `MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION` must
/// deserialize into the current [`Report`], so changes inside that window are
/// additive (new optional fields). A breaking change raises this to match.
pub const MIN_SUPPORTED_SCHEMA_VERSION: u32 = 2;

/// A plugin's structured analysis result for a single task.
///
/// Reports are the primary way plugins communicate findings to the
/// frontend. Build one with [`ReportBuilder`] and send it as the plugin's
/// `report` result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// Schema version for forward-compatible deserialization.
    pub schema_version: u32,
    /// Identity of the plugin that produced this report.
    pub plugin: PluginInfo,

    /// Overall verdict (classification, score, confidence, labels).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,

    /// Indicators of compromise extracted during analysis.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indicators: Vec<Indicator>,

    /// MITRE ATT&CK techniques observed during analysis.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ttps: Vec<Ttp>,

    /// References to sibling plugin results (files, captures, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<ArtifactRef>,

    /// Short human-readable summary of the analysis findings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,

    /// Presentation sections rendered by the frontend.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<Section>,

    /// Sub-sources of a plugin that bundles several analyzers (e.g. one per
    /// tool), each with its own summary and verdict. [`Section::source`]
    /// refers to these by id. The plugin's own [`verdict`](Self::verdict)
    /// stays the aggregate the platform uses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<ReportSource>,

    /// Extra top-level views (page tabs) the plugin adds next to the
    /// built-in ones. Sections join one with [`Section::view`]; a view no
    /// section joins is not shown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<ReportView>,

    /// Escape hatch for plugin-native JSON that doesn't fit the typed schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<serde_json::Value>,
}

/// Identity of the plugin that produced a report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInfo {
    /// Unique plugin identifier (usually the crate name).
    pub id: String,
    /// `SemVer` version of the plugin binary.
    pub version: String,
    /// Optional human-friendly name shown in the frontend.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// One analyzer inside a plugin that bundles several (see
/// [`Report::sources`]), shown as its own row in the score breakdown and as
/// the origin of the sections that name it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSource {
    /// Identifier referenced by [`Section::source`], unique in the report.
    pub id: String,
    /// Human-friendly name; `id` is shown when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Version of the analyzer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Short summary of this analyzer's findings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// This analyzer's own verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    /// The analyzer failed; its findings are missing from the report.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failed: bool,
}

/// A top-level view (page tab) a plugin adds to the report page, holding the
/// sections whose [`Section::view`] names it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportView {
    /// Identifier referenced by [`Section::view`], unique in the report.
    pub id: String,
    /// Tab label.
    pub title: String,
    /// Name of a frontend icon (e.g. `"list"`, `"globe"`, `"shield"`); a
    /// generic icon is shown when absent or unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

/// The plugin's overall assessment of the analyzed sample.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    /// Threat classification (clean, suspicious, malicious, unknown).
    pub classification: Classification,
    /// Optional numeric score (0-100). Not all plugins produce a score.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u8>,
    /// How confident the plugin is in its classification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// Free-form tags describing the threat (e.g. `"trojan"`, `"ransomware"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
}

enum_with_all! {
    /// Threat classification assigned by a plugin's verdict.
    ///
    /// When multiple plugins produce verdicts, the daemon aggregates them
    /// using [`Classification::severity`] - worst wins.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[expect(
        clippy::exhaustive_enums,
        reason = "matched exhaustively by malbox-scheduler (DB mapping) and plugin examples"
    )]
    pub enum Classification {
        /// The sample appears safe.
        Clean,
        /// The sample shows potentially harmful behavior but is not conclusive.
        Suspicious,
        /// The sample is confirmed malicious.
        Malicious,
        /// The plugin could not determine a classification.
        Unknown,
    }
}

impl Classification {
    /// Precedence for aggregating plugin verdicts: worst wins.
    pub fn severity(self) -> u8 {
        match self {
            Classification::Clean => 0,
            Classification::Unknown => 1,
            Classification::Suspicious => 2,
            Classification::Malicious => 3,
        }
    }
}

enum_with_all! {
    /// How confident a plugin is in its [`Classification`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[expect(
        clippy::exhaustive_enums,
        reason = "matched exhaustively by malbox-scheduler (DB mapping)"
    )]
    pub enum Confidence {
        /// The classification is speculative or based on weak signals.
        Low,
        /// The classification is likely correct but not certain.
        Medium,
        /// The classification is highly reliable (strong signature match, etc.).
        High,
    }
}

/// An indicator of compromise. `kind` is a typed [`IndicatorKind`]
/// serialized as its dotted wire name (e.g. `hash.sha256`,
/// `network.domain`); plugin-specific kinds use `custom.<name>`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Indicator {
    /// IOC type (e.g. `hash.sha256`, `network.ipv4`, `host.mutex`).
    pub kind: IndicatorKind,
    /// The indicator value itself (a hash, IP, URL, etc.).
    pub value: String,
    /// Optional context describing where or how this IOC was observed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// Optional ISO-8601 timestamp of when the IOC was first seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
}

/// A MITRE ATT&CK technique observation. `id` uses the canonical `T####`
/// (or `T####.###` for sub-techniques) form.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ttp {
    /// Technique ID in `T####` or `T####.###` form.
    pub id: String,
    /// Human-readable technique name (e.g. `"Process Injection"`).
    pub name: String,
    /// Optional free-text evidence supporting this observation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// A reference to a sibling plugin result produced by the same plugin in
/// the same task - used by `Block::Image` / `Block::Download` to resolve
/// artifact URLs on the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRef {
    /// Name of the sibling plugin result this references.
    pub result_name: String,
    /// Artifact type (e.g. `"pcap"`, `"screenshot"`, `"memdump"`).
    pub kind: String,
    /// Optional human-readable description of the artifact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A named section in the report's presentation layer. Each section
/// has a title, a list of renderable [`Block`]s and optional nested
/// sub-sections.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    /// Machine-readable section identifier (used for anchoring/linking),
    /// unique in the report including nested sections.
    pub id: String,
    /// Human-readable section title shown in the frontend.
    pub title: String,
    /// Ordered list of content blocks rendered inside this section.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<Block>,
    /// Id of the [`ReportSource`] this section comes from; the frontend
    /// groups a plugin's sections by source. Read on top-level sections
    /// only: nested sections belong to their parent's source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Start the section collapsed (bulky detail such as full string or
    /// symbol listings); the viewer can expand it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collapsed: bool,
    /// Id of the [`ReportView`] that shows this section instead of the
    /// plugin's Static or Dynamic analysis tab. Read on top-level sections
    /// only: nested sections stay with their parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
    /// What the section is about (e.g. `"imports"`, `"strings"`,
    /// `"network"`): the frontend groups a tab's sections from every plugin
    /// by topic. Well-known topics have a fixed label and order; any other
    /// value is shown as its own topic. Read on top-level sections only:
    /// nested sections stay with their parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Sub-sections, rendered after this section's blocks and nested under
    /// it in the report's navigation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<Section>,
}

/// A renderable block. The frontend dispatches on `type`; unknown types
/// are rendered as a JSON tree so additions are non-breaking.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Block {
    /// Rendered markdown text.
    Markdown {
        /// Markdown source.
        text: String,
    },
    /// Highlighted message box (info, success, warning, or error).
    Callout {
        /// Severity controlling the box's color and icon.
        level: CalloutLevel,
        /// Message body.
        text: String,
    },
    /// Section heading. `level` maps to HTML heading levels (1-6).
    Heading {
        /// HTML heading level, 1 (largest) to 6.
        level: u8,
        /// Heading text.
        text: String,
    },
    /// Horizontal rule separating content.
    Divider,
    /// Key-value pairs displayed as a definition list.
    Kv {
        /// Pairs in display order.
        pairs: Vec<KvPair>,
    },
    /// Tabular data with typed columns and JSON rows.
    Table {
        /// Column definitions in display order.
        columns: Vec<Column>,
        /// Row objects keyed by [`Column::key`].
        rows: Vec<serde_json::Value>,
        /// Let the viewer sort rows by clicking column headers.
        #[serde(default)]
        sortable: bool,
        /// Show a filter box above the table.
        #[serde(default)]
        searchable: bool,
    },
    /// Syntax-highlighted source code.
    Code {
        /// Highlighter language name (e.g. `"python"`, `"yara"`).
        language: String,
        /// Source code to display.
        text: String,
    },
    /// Interactive JSON tree viewer.
    Json {
        /// JSON document to display.
        data: serde_json::Value,
        /// Start with the tree collapsed.
        #[serde(default)]
        collapsed: bool,
    },
    /// Hex dump of binary data. `bytes_b64` is base64-encoded.
    Hex {
        /// Base64-encoded bytes to dump.
        bytes_b64: String,
        /// Address shown for the first byte.
        #[serde(default)]
        offset: u64,
    },
    /// Inline image resolved from a sibling artifact result.
    Image {
        /// Name of the sibling result holding the image bytes.
        artifact: String,
        /// Optional caption rendered under the image.
        #[serde(skip_serializing_if = "Option::is_none")]
        caption: Option<String>,
    },
    /// Download link resolved from a sibling artifact result.
    Download {
        /// Name of the sibling result to download.
        artifact: String,
        /// Link text.
        label: String,
    },
    /// Formatted list of indicators of compromise.
    Iocs {
        /// Indicators in display order.
        items: Vec<Indicator>,
    },
    /// Formatted list of MITRE ATT&CK techniques.
    Ttps {
        /// Techniques in display order.
        items: Vec<Ttp>,
    },
    /// Collapsible tree structure (e.g. process trees, file hierarchies).
    Tree {
        /// Root nodes of the tree.
        nodes: Vec<TreeNode>,
        /// How nodes are drawn; process trees by default.
        #[serde(default, skip_serializing_if = "TreeStyle::is_process")]
        style: TreeStyle,
    },
    /// Chronological event timeline.
    Timeline {
        /// Events in display order.
        events: Vec<TimelineEvent>,
    },
    /// Node-and-edge graph (e.g. network connections, call graphs).
    Graph {
        /// Graph vertices.
        nodes: Vec<GraphNode>,
        /// Connections between nodes, referencing [`GraphNode::id`].
        edges: Vec<GraphEdge>,
    },
}

enum_with_all! {
    /// How a [`Block::Tree`] is drawn.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[non_exhaustive]
    pub enum TreeStyle {
        /// A process tree: `(PID n)` and `[tag]` in labels are parsed, leaf
        /// children are shown as activity chips of their parent.
        #[default]
        Process,
        /// A plain hierarchy: every node is a row, labels are shown as given.
        Plain,
    }
}

impl TreeStyle {
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde `skip_serializing_if` passes the field by reference"
    )]
    fn is_process(&self) -> bool {
        *self == Self::Process
    }
}

enum_with_all! {
    /// Severity level for a [`Block::Callout`], controlling its color and icon.
    ///
    /// The frontend lists `error`, `warn`, `info` and `success` callouts as the
    /// analysis's signals (`error` as malicious, `warn` as suspicious, the others
    /// as informational), so they should describe findings about the sample.
    /// Use `note` for remarks about the analysis itself.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[non_exhaustive]
    pub enum CalloutLevel {
        /// Neutral informational message.
        Info,
        /// Positive confirmation.
        Success,
        /// Something that deserves attention but is not an error.
        Warn,
        /// A problem that needs action.
        Error,
        /// A remark about the analysis rather than the sample (a tool failed,
        /// output was truncated, a check could not run). Never a signal.
        Note,
    }
}

/// A single key-value pair for [`Block::Kv`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvPair {
    /// Label shown on the left.
    pub key: String,
    /// Content shown on the right.
    pub value: String,
    /// Render the value in a monospace font (useful for hashes, paths, etc.).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mono: bool,
}

/// Column definition for a [`Block::Table`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Column {
    /// JSON key used to look up this column's value in each row object.
    pub key: String,
    /// Human-readable column header.
    pub label: String,
    /// Rendering type hint: `"string"`, `"number"` (quantities, shown with
    /// digit grouping), `"bool"`, `"datetime"` (ISO 8601, shown in UTC),
    /// `"mono"` (monospace text: hashes, paths, identifiers such as PIDs),
    /// `"hex"` (`0x…` values, sorted numerically) or `"link"` (an http(s)
    /// reference rendered as a link; never use it for indicators).
    #[serde(default = "default_column_type")]
    pub r#type: String,
}

fn default_column_type() -> String {
    "string".to_string()
}

/// A node in a [`Block::Tree`] (e.g. a process or directory entry).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeNode {
    /// Display text for this node.
    pub label: String,
    /// Child nodes rendered nested beneath this one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<TreeNode>,
    /// Arbitrary metadata shown in a tooltip or detail pane.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub meta: serde_json::Value,
}

/// A single event on a [`Block::Timeline`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEvent {
    /// Timestamp string (ISO-8601 or relative offset).
    pub ts: String,
    /// Short description of the event.
    pub label: String,
    /// Optional severity hint for color-coding (e.g. `"high"`, `"low"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Arbitrary metadata shown on click or hover.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub meta: serde_json::Value,
}

/// A node in a [`Block::Graph`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    /// Unique identifier referenced by [`GraphEdge::from`] and [`GraphEdge::to`].
    pub id: String,
    /// Display label for this node.
    pub label: String,
    /// Arbitrary metadata shown on click or hover.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub meta: serde_json::Value,
}

/// A directed edge in a [`Block::Graph`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    /// Source [`GraphNode::id`].
    pub from: String,
    /// Target [`GraphNode::id`].
    pub to: String,
    /// Optional label shown on the edge (e.g. `"connects to"`, `"spawns"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// A completed task as a task connector receives it.
///
/// Missing fields deserialize to their defaults, so a connector built
/// against a newer SDK still reads the summary of an older host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaskSummary {
    /// The task's id.
    pub task_id: i32,
    /// Name the sample was submitted under.
    pub target: String,
    /// SHA-256 of the submitted sample.
    pub sha256: String,
    /// Tags the task was submitted with.
    pub tags: Vec<String>,
    /// Worst classification any plugin gave.
    pub verdict: Option<Classification>,
    /// Highest score any plugin gave.
    pub score: Option<u8>,
    /// Labels of every report, deduplicated, in first-seen order.
    pub labels: Vec<String>,
    /// Indicators of every report, deduplicated by (kind, value).
    pub indicators: Vec<Indicator>,
    /// Techniques of every report, deduplicated by id.
    pub ttps: Vec<Ttp>,
}

/// One stored report of the current task, as a final-stage plugin sees it in
/// the report index; fetch its content by `id`.
///
/// Missing fields deserialize to their defaults, so a plugin built against a
/// newer SDK still reads the index of an older host. Build one from
/// [`ReportEntry::default`] and set its fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ReportEntry {
    /// Id of the stored report.
    pub id: i32,
    /// Name of the plugin that wrote it.
    pub plugin: String,
    /// Human-readable plugin name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Version of the plugin that wrote it.
    pub version: String,
    /// The artifact the report describes.
    pub artifact: ReportArtifact,
    /// Stage of the job that wrote it (`"static"`, ...); `None` when unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// Classification the report gave.
    pub classification: Option<Classification>,
    /// Score the report gave.
    pub score: Option<u8>,
    /// Labels of the report.
    pub labels: Vec<String>,
    /// One-line summary of the report.
    pub summary: Option<String>,
}

/// The artifact a [`ReportEntry`] describes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ReportArtifact {
    /// SHA-256 of the artifact.
    pub sha256: String,
    /// File-type taxonomy string.
    pub kind: String,
    /// Display name of the artifact.
    pub name: String,
    /// Depth in the task tree; 0 for the submitted sample.
    pub depth: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn minimal_report() -> Report {
        Report {
            schema_version: SCHEMA_VERSION,
            plugin: PluginInfo {
                id: "yara".into(),
                version: "1.0.0".into(),
                display_name: None,
            },
            verdict: None,
            indicators: vec![],
            ttps: vec![],
            artifacts: vec![],
            summary: None,
            sections: vec![],
            sources: vec![],
            views: vec![],
            raw: None,
        }
    }

    #[test]
    fn minimal_report_omits_optional_fields() {
        let v = serde_json::to_value(minimal_report()).unwrap();
        assert_eq!(v["schema_version"], SCHEMA_VERSION);
        assert_eq!(v["plugin"]["id"], "yara");
        // Nones and empty vecs must not appear in the output.
        assert!(v.get("verdict").is_none());
        assert!(v.get("summary").is_none());
        assert!(v.get("indicators").is_none());
        assert!(v.get("ttps").is_none());
        assert!(v.get("sections").is_none());
        assert!(v.get("views").is_none());
        assert!(v.get("raw").is_none());
        // display_name also absent.
        assert!(v["plugin"].get("display_name").is_none());
    }

    #[test]
    fn classification_serializes_snake_case() {
        let v = serde_json::to_value(Classification::Malicious).unwrap();
        assert_eq!(v, json!("malicious"));
    }

    #[test]
    fn classification_severity_orders_correctly() {
        assert!(Classification::Malicious.severity() > Classification::Suspicious.severity());
        assert!(Classification::Suspicious.severity() > Classification::Unknown.severity());
        assert!(Classification::Unknown.severity() > Classification::Clean.severity());
    }

    #[test]
    fn block_is_tagged_with_type() {
        let b = Block::Heading {
            level: 2,
            text: "Matches".into(),
        };
        let v = serde_json::to_value(&b).unwrap();
        assert_eq!(v["type"], "heading");
        assert_eq!(v["level"], 2);
        assert_eq!(v["text"], "Matches");
    }

    #[test]
    fn divider_block_has_no_extra_fields() {
        let v = serde_json::to_value(Block::Divider).unwrap();
        assert_eq!(v, json!({"type": "divider"}));
    }

    #[test]
    fn task_summary_tolerates_missing_fields() {
        let summary: TaskSummary =
            serde_json::from_value(json!({"task_id": 7, "verdict": "malicious"})).unwrap();
        assert_eq!(summary.task_id, 7);
        assert_eq!(summary.verdict, Some(Classification::Malicious));
        assert!(summary.indicators.is_empty() && summary.target.is_empty());
    }

    #[test]
    fn full_report_round_trips() {
        let r = Report {
            schema_version: SCHEMA_VERSION,
            plugin: PluginInfo {
                id: "yara".into(),
                version: "1.0.0".into(),
                display_name: Some("YARA Scanner".into()),
            },
            verdict: Some(Verdict {
                classification: Classification::Malicious,
                score: Some(87),
                confidence: Some(Confidence::High),
                labels: vec!["trojan".into()],
            }),
            indicators: vec![Indicator {
                kind: IndicatorKind::HashSha256,
                value: "deadbeef".into(),
                context: Some("sample".into()),
                first_seen: None,
            }],
            ttps: vec![Ttp {
                id: "T1055".into(),
                name: "Process Injection".into(),
                evidence: None,
            }],
            artifacts: vec![ArtifactRef {
                result_name: "details.json".into(),
                kind: "other".into(),
                description: None,
            }],
            summary: Some("Matched 1 rule".into()),
            sections: vec![Section {
                id: "matches".into(),
                title: "Matches".into(),
                blocks: vec![
                    Block::Markdown {
                        text: "Details".into(),
                    },
                    Block::Table {
                        columns: vec![Column {
                            key: "rule".into(),
                            label: "Rule".into(),
                            r#type: "string".into(),
                        }],
                        rows: vec![json!({"rule": "r1"})],
                        sortable: true,
                        searchable: false,
                    },
                ],
                source: Some("scanner".into()),
                collapsed: true,
                view: Some("extra".into()),
                topic: Some("signatures".into()),
                children: vec![Section {
                    id: "matches-detail".into(),
                    title: "Detail".into(),
                    blocks: vec![Block::Divider],
                    source: None,
                    collapsed: false,
                    view: None,
                    topic: None,
                    children: vec![],
                }],
            }],
            sources: vec![ReportSource {
                id: "scanner".into(),
                display_name: None,
                version: Some("4.5".into()),
                summary: None,
                verdict: None,
                failed: true,
            }],
            views: vec![ReportView {
                id: "extra".into(),
                title: "Extra".into(),
                icon: None,
            }],
            raw: Some(json!({"native": 1})),
        };

        let s = serde_json::to_string(&r).unwrap();
        let parsed: Report = serde_json::from_str(&s).unwrap();
        assert_eq!(parsed.schema_version, SCHEMA_VERSION);
        assert_eq!(
            parsed.verdict.as_ref().unwrap().classification,
            Classification::Malicious
        );
        assert_eq!(parsed.indicators.len(), 1);
        assert_eq!(parsed.ttps[0].id, "T1055");
        assert_eq!(parsed.sections[0].blocks.len(), 2);
        assert_eq!(parsed.sections[0].view.as_deref(), Some("extra"));
        assert_eq!(parsed.sections[0].children[0].id, "matches-detail");
        assert_eq!(parsed.views[0].id, "extra");
    }

    /// Parity golden `tests/fixtures/report.json`, shared with the C++
    /// `test_report.cpp`: if either SDK's serializer drifts, its test fails.
    const PARITY_GOLDEN: &str = include_str!("../../tests/fixtures/report.json");

    #[test]
    fn parity_golden_matches_rust_serialization() {
        // Build the equivalent report via the Rust builder and compare.
        let r = ReportBuilder::new("yara", "1.0.0")
            .display_name("YARA Scanner")
            .summary("Matched 1 rule")
            .verdict(Classification::Malicious, Some(87), Some(Confidence::High))
            .labels(["trojan"])
            .indicator(Indicator::new(IndicatorKind::HashSha256, "abc").context("sample"))
            .ttp(Ttp::new("T1055", "Process Injection"))
            .artifact(ArtifactRef::new("details.json", "other"))
            .section("overview", "Overview", |s| {
                s.heading(2, "Rules")
                    .markdown("1 match")
                    .divider()
                    .subsection("overview-rules", "Rules", |c| c.markdown("r1"))
            })
            .section("capa", "Capabilities", |s| {
                s.source("capa")
                    .collapsed()
                    .view("behavior")
                    .topic("capabilities")
                    .callout(CalloutLevel::Note, "output truncated")
                    .tree_styled(
                        TreeStyle::Plain,
                        [TreeNode {
                            label: "root".into(),
                            children: vec![TreeNode {
                                label: "leaf".into(),
                                children: vec![],
                                meta: serde_json::Value::Null,
                            }],
                            meta: serde_json::Value::Null,
                        }],
                    )
            })
            .source(
                ReportSource::new("capa")
                    .display_name("capa")
                    .version("7.0")
                    .verdict(Verdict {
                        classification: Classification::Suspicious,
                        score: None,
                        confidence: None,
                        labels: vec![],
                    })
                    .failed(),
            )
            .view(ReportView::new("behavior", "Behavior").icon("activity"))
            .build();

        let got = serde_json::to_string(&r).unwrap();
        let golden = PARITY_GOLDEN
            .strip_suffix('\n')
            .expect("fixture ends in one LF");
        assert_eq!(
            got, golden,
            "Rust Report serialization drifted from tests/fixtures/report.json, which the \
             C++ SDK test also checks"
        );
    }
}
