//! What became of a file for one rule set, shared by runs and livehunts.

use malbox_config::HuntsConfig;
use malbox_database::repositories::hunts::{HuntSkipReason, NewMatch, NewSkip};

use crate::process::WorkerFailure;
use crate::protocol::{Outcome, RuleMatch};

/// What became of a file for one rule set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// It was scanned; holds the rules that matched.
    Scanned(Vec<RuleMatch>),
    /// It was not.
    Skipped {
        reason: HuntSkipReason,
        detail: Option<String>,
    },
}

impl Verdict {
    /// The file is too large to be scanned.
    pub(crate) const TOO_LARGE: Self = Self::Skipped {
        reason: HuntSkipReason::TooLarge,
        detail: None,
    };

    /// The file is not in the blob store.
    pub(crate) const MISSING: Self = Self::Skipped {
        reason: HuntSkipReason::Missing,
        detail: None,
    };

    /// The worker could not read the file.
    pub(crate) fn unreadable(error: String) -> Self {
        Self::Skipped {
            reason: HuntSkipReason::Missing,
            detail: Some(error),
        }
    }

    /// The worker broke while scanning the file.
    pub(crate) fn broke_worker(failure: &WorkerFailure) -> Self {
        Self::Skipped {
            reason: HuntSkipReason::Failed,
            detail: Some(failure.to_string()),
        }
    }

    /// The problem, when the rules could not cope with the file.
    pub(crate) fn scan_problem(&self) -> Option<&str> {
        match self {
            Self::Skipped {
                reason: HuntSkipReason::Timeout,
                ..
            } => Some("timeout"),
            Self::Skipped {
                reason: HuntSkipReason::Failed,
                detail,
            } => Some(detail.as_deref().unwrap_or("failed")),
            _ => None,
        }
    }

    /// The rows that record this verdict about the file `sha256`.
    pub(crate) fn into_rows(self, sha256: &str) -> (Vec<NewMatch>, Option<NewSkip>) {
        match self {
            Self::Scanned(matches) => {
                let rows = matches
                    .into_iter()
                    .map(|m| NewMatch {
                        sha256: sha256.to_owned(),
                        rule: m.rule,
                        tags: m.tags,
                        strings: serde_json::to_value(m.strings)
                            .expect("strings and numbers serialize"),
                    })
                    .collect();
                (rows, None)
            }
            Self::Skipped { reason, detail } => (
                Vec::new(),
                Some(NewSkip {
                    sha256: sha256.to_owned(),
                    reason,
                    detail,
                }),
            ),
        }
    }
}

impl From<Outcome> for Verdict {
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Done { matches } => Self::Scanned(matches),
            Outcome::Timeout => Self::Skipped {
                reason: HuntSkipReason::Timeout,
                detail: None,
            },
            Outcome::Failed { error } => Self::Skipped {
                reason: HuntSkipReason::Failed,
                detail: Some(error),
            },
        }
    }
}

/// Whether a file of `size_bytes` is over the size limit.
pub(crate) fn is_too_large(size_bytes: i64, settings: &HuntsConfig) -> bool {
    u64::try_from(size_bytes).is_ok_and(|size| size > settings.max_file_bytes)
}
