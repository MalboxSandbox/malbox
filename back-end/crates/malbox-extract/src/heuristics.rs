//! Extraction heuristics: a fixed catalog, hit collection, and rendering into
//! a report (labels, a "Heuristics" section and a self-reported score).

use malbox_plugin_sdk::report::{Classification, Column, Confidence, ReportBuilder};
use serde_json::json;
use std::fmt::Write;

/// One heuristic of the [`catalog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heuristic {
    /// Stable identifier (`ext.*`).
    pub id: &'static str,
    /// Verdict label added when the heuristic hits.
    pub label: &'static str,
    /// Human-readable name.
    pub name: &'static str,
    /// Score contribution (0-100); the report scores the maximum hit.
    pub score: u8,
}

/// Every heuristic extraction plugins report.
pub mod catalog {
    use super::Heuristic;

    const fn h(id: &'static str, label: &'static str, name: &'static str, score: u8) -> Heuristic {
        Heuristic {
            id,
            label,
            name,
            score,
        }
    }

    /// Content came out of a password-protected container.
    pub const PASSWORD_PROTECTED: Heuristic = h(
        "ext.password_protected",
        "password-protected",
        "Extracted from a password-protected container",
        10,
    );
    /// No candidate password opened protected content.
    pub const PASSWORD_FAILED: Heuristic = h(
        "ext.password_failed",
        "password-unknown",
        "Password-protected content could not be opened",
        20,
    );
    /// The container's file listing itself is encrypted.
    pub const ENCRYPTED_LISTING: Heuristic = h(
        "ext.encrypted_listing",
        "encrypted-listing",
        "File listing is encrypted",
        30,
    );
    /// The archive holds exactly one executable or script.
    pub const SINGLE_EXECUTABLE: Heuristic = h(
        "ext.single_executable",
        "single-executable",
        "Single executable inside an archive",
        40,
    );
    /// A small archive holds an executable plus libraries.
    pub const EXECUTABLE_COMBINATION: Heuristic = h(
        "ext.executable_combination",
        "executable-and-library",
        "Executable with libraries in a small archive",
        40,
    );
    /// An entry name hides an executable extension behind a document one.
    pub const DOUBLE_EXTENSION: Heuristic = h(
        "ext.double_extension",
        "double-extension",
        "Deceptive double extension",
        40,
    );
    /// Entries carry the hidden attribute.
    pub const HIDDEN_FILES: Heuristic = h(
        "ext.hidden_files",
        "hidden-files",
        "Hidden files inside the container",
        20,
    );
    /// Entries are symbolic or hard links.
    pub const SYMLINKS: Heuristic = h(
        "ext.symlinks",
        "symlinks",
        "Symbolic links inside the container",
        20,
    );
    /// An entry was padded to evade size limits.
    pub const BLOATED_FILE: Heuristic = h(
        "ext.bloated_file",
        "bloated",
        "Artificially inflated file",
        30,
    );
    /// A rarely used container format.
    pub const UNCOMMON_FORMAT: Heuristic = h(
        "ext.uncommon_format",
        "uncommon-format",
        "Uncommon container format",
        20,
    );
    /// Data hidden outside the ZIP central directory.
    pub const ZIP_SMUGGLING: Heuristic = h(
        "ext.zip_smuggling",
        "zip-smuggling",
        "Data hidden outside the ZIP structure",
        50,
    );
    /// A corrupted container was recovered.
    pub const REPAIRED: Heuristic = h(
        "ext.repaired",
        "repaired-archive",
        "Corrupted container recovered",
        20,
    );
    /// A document embeds an executable payload.
    pub const EXECUTABLE_IN_DOCUMENT: Heuristic = h(
        "ext.executable_in_document",
        "executable-in-document",
        "Executable embedded in a document",
        60,
    );
    /// An encoded script (VBE/JSE) was decoded.
    pub const ENCODED_SCRIPT: Heuristic = h(
        "ext.encoded_script",
        "encoded-script",
        "Encoded script decoded",
        40,
    );
    /// A WSF mixes several script languages.
    pub const MULTI_LANGUAGE_WSF: Heuristic = h(
        "ext.multi_language_wsf",
        "multi-language-wsf",
        "WSF with several script languages",
        20,
    );
    /// Files came out of an installer.
    pub const INSTALLER: Heuristic = h(
        "ext.installer",
        "installer",
        "Files extracted from an installer",
        0,
    );
    /// Extraction stopped at a limit.
    pub const TRUNCATED: Heuristic = h(
        "ext.extraction_truncated",
        "truncated",
        "Extraction stopped at a limit",
        0,
    );
}

/// Most details shown per heuristic row.
const MAX_DETAILS: usize = 10;
/// Score from which the report's verdict is `Suspicious`.
const SUSPICIOUS_SCORE: u8 = 30;

/// Heuristic hits collected during one job, in first-hit order.
#[derive(Debug, Default)]
pub struct Hits {
    hits: Vec<(Heuristic, Vec<String>)>,
}

impl Hits {
    /// Record a hit; details of the same heuristic are grouped.
    pub fn hit(&mut self, h: Heuristic, detail: impl Into<String>) {
        let detail = detail.into();
        if let Some((_, details)) = self.hits.iter_mut().find(|(k, _)| k.id == h.id) {
            details.push(detail);
        } else {
            self.hits.push((h, vec![detail]));
        }
    }

    /// Whether nothing hit.
    pub fn is_empty(&self) -> bool {
        self.hits.is_empty()
    }

    /// Whether `h` hit.
    pub fn contains(&self, h: Heuristic) -> bool {
        self.hits.iter().any(|(k, _)| k.id == h.id)
    }

    /// Add the "Heuristics" section, the hit labels and a verdict scored by
    /// the strongest hit (`Suspicious` from 30, else `Unknown`). Unchanged
    /// when nothing hit. Extraction alone never yields `Malicious`.
    pub fn apply(&self, r: ReportBuilder) -> ReportBuilder {
        let Some(max) = self.hits.iter().map(|(h, _)| h.score).max() else {
            return r;
        };
        let rows: Vec<_> = self
            .hits
            .iter()
            .map(|(h, details)| {
                json!({
                    "id": h.id,
                    "name": h.name,
                    "score": h.score,
                    "details": join_details(details),
                })
            })
            .collect();
        let class = if max >= SUSPICIOUS_SCORE {
            Classification::Suspicious
        } else {
            Classification::Unknown
        };
        r.section("heuristics", "Heuristics", |s| {
            s.table(
                [
                    column("id", "ID", "string"),
                    column("name", "Name", "string"),
                    column("score", "Score", "number"),
                    column("details", "Details", "string"),
                ],
                rows,
            )
        })
        .labels(self.hits.iter().map(|(h, _)| h.label))
        .verdict(class, Some(max), Some(Confidence::Medium))
    }
}

fn join_details(details: &[String]) -> String {
    let shown: Vec<&str> = details
        .iter()
        .map(String::as_str)
        .filter(|d| !d.is_empty())
        .collect();
    let mut out = shown
        .iter()
        .take(MAX_DETAILS)
        .copied()
        .collect::<Vec<_>>()
        .join("; ");
    if shown.len() > MAX_DETAILS {
        let _ = write!(out, "; …+{} more", shown.len() - MAX_DETAILS);
    }
    out
}

/// A report table column.
pub fn column(key: &str, label: &str, kind: &str) -> Column {
    Column {
        key: key.into(),
        label: label.into(),
        r#type: kind.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use catalog::{PASSWORD_PROTECTED, SINGLE_EXECUTABLE, TRUNCATED};

    fn build(hits: &Hits) -> malbox_plugin_sdk::report::Report {
        hits.apply(ReportBuilder::new("t", "0")).build()
    }

    #[test]
    fn strongest_hit_scores_the_verdict() {
        let mut hits = Hits::default();
        hits.hit(SINGLE_EXECUTABLE, "a.exe");
        hits.hit(PASSWORD_PROTECTED, "password: infected");
        let report = build(&hits);
        let verdict = report.verdict.expect("verdict set");
        assert_eq!(verdict.classification, Classification::Suspicious);
        assert_eq!(verdict.score, Some(40));
        for label in ["single-executable", "password-protected"] {
            assert!(verdict.labels.iter().any(|l| l == label), "{label}");
        }
        assert_eq!(report.sections[0].id, "heuristics");
    }

    #[test]
    fn zero_score_hits_stay_unknown() {
        let mut hits = Hits::default();
        hits.hit(TRUNCATED, "byte budget");
        let verdict = build(&hits).verdict.expect("verdict set");
        assert_eq!(verdict.classification, Classification::Unknown);
        assert_eq!(verdict.score, Some(0));
    }
}
