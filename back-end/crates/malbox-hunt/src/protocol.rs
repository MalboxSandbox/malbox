//! Messages between the daemon and a scan worker: one JSON value per line,
//! requests on the worker's stdin, replies on its stdout.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// What the daemon asks of a worker.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Request {
    /// Compile the rules. Sent exactly once, first.
    Load {
        sets: Vec<RuleSet>,
        scan_timeout_secs: u64,
    },
    /// Scan a file with these loaded sets.
    Scan { path: PathBuf, sets: Vec<i64> },
}

/// Rules compiled together, apart from every other set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RuleSet {
    pub(crate) id: i64,
    pub(crate) source: String,
}

/// What a worker answers.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Reply {
    /// To `Load`; one entry per set, in order. Sets with errors cannot scan.
    Loaded { sets: Vec<LoadedSet> },
    /// The only reply to a `Scan` whose file cannot be read.
    Unreadable { error: String },
    /// One per set of a `Scan`, in order.
    Scanned { set: i64, outcome: Outcome },
}

/// How a set compiled.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct LoadedSet {
    pub(crate) id: i64,
    pub(crate) check: RuleCheck,
}

/// What a scan with one set ended with.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Outcome {
    Done { matches: Vec<RuleMatch> },
    Timeout,
    Failed { error: String },
}

/// Result of compiling YARA rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RuleCheck {
    /// The rules that are not private; empty when there are errors.
    pub rules: Vec<RuleInfo>,
    /// Why the rules do not compile; at most 50.
    pub errors: Vec<Diagnostic>,
    /// Problems that do not keep the rules from running; at most 50.
    pub warnings: Vec<Diagnostic>,
}

/// A compiled rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RuleInfo {
    /// Rule name.
    pub name: String,
    /// Rule tags.
    pub tags: Vec<String>,
}

/// A compiler error or warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Diagnostic {
    /// Error or warning code, such as `E001` or `slow_pattern`.
    pub code: String,
    /// One-line summary.
    pub title: String,
    /// The full message with the source lines it is about.
    pub report: String,
}

/// A rule that matched a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RuleMatch {
    /// Rule name.
    pub rule: String,
    /// Rule tags.
    pub tags: Vec<String>,
    /// Some of the matching strings: at most 20, and 3 per pattern.
    pub strings: Vec<StringMatch>,
}

/// A place in a file where a pattern matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct StringMatch {
    /// Pattern identifier, such as `$a`.
    pub id: String,
    /// Offset of the match in the file.
    pub offset: u64,
    /// Length of the match in bytes.
    pub length: u64,
    /// The first 64 bytes of the match, in hexadecimal.
    pub preview_hex: String,
}
