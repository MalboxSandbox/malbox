//! Untyped query syntax tree.

use std::ops::Bound;

/// A parsed query, before field resolution.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    /// Matches every document (empty query or `*`).
    MatchAll,
    /// All sub-queries match.
    And(Vec<Query>),
    /// At least one sub-query matches.
    Or(Vec<Query>),
    /// The sub-query does not match.
    Not(Box<Query>),
    /// `field:value`.
    Field {
        /// Field name as written.
        field: String,
        /// Value predicate.
        pred: Predicate,
    },
    /// A value without a field; searched in the index's default fields.
    Bare(Predicate),
    /// `_exists_:field`.
    Exists(String),
}

/// A value predicate.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Predicate {
    /// A plain (unescaped) term.
    Term(String),
    /// A quoted phrase, optionally with proximity slop (`"a b"~2`).
    Phrase {
        /// Unescaped phrase text.
        text: String,
        /// Proximity slop.
        slop: Option<u32>,
    },
    /// A term with unescaped `*`/`?`; escaped ones are kept as `\*`/`\?`
    /// (and a literal backslash as `\\`).
    Wildcard(String),
    /// `/regex/`, body as written (only `\/` is unescaped).
    Regex(String),
    /// `[a TO b]`, `{a TO b}`, or a comparison (`>a`).
    Range {
        /// Lower bound.
        lower: Bound<String>,
        /// Upper bound.
        upper: Bound<String>,
    },
    /// `term~d`.
    Fuzzy {
        /// Unescaped term.
        term: String,
        /// Edit distance, 0..=2.
        distance: u8,
    },
}
