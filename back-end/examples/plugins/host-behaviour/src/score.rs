//! Score, classification and confidence of a bundle's detections.

use crate::sequence::SeqHit;
use crate::sigma::SigmaHit;
use malbox::prelude::{Classification, Confidence};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Rule severity, shared by Sigma and sequence rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn points(self) -> u8 {
        match self {
            Self::Informational => 10,
            Self::Low => 30,
            Self::Medium => 50,
            Self::High => 70,
            Self::Critical => 90,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Points added per distinct rule at level medium or above beyond the first.
const EXTRA_RULE_POINTS: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Score {
    pub score: u8,
    /// `None`: no call is made. Never `Clean`: no detection is not evidence.
    pub classification: Option<Classification>,
    pub confidence: Confidence,
}

pub fn score<'a>(
    sigma: impl IntoIterator<Item = &'a SigmaHit>,
    sequence: &[SeqHit],
    fallback: bool,
) -> Score {
    if fallback {
        return Score {
            score: 0,
            classification: None,
            confidence: Confidence::Low,
        };
    }
    let rules = sigma
        .into_iter()
        .filter(|h| h.in_scope)
        .map(|h| (h.rule_id.as_str(), h.level))
        .chain(sequence.iter().map(|h| (h.rule_id.as_str(), h.level)));
    let mut top = 0u32;
    let mut serious = HashSet::new();
    for (rule, level) in rules {
        top = top.max(u32::from(level.points()));
        if level >= Level::Medium {
            serious.insert(rule);
        }
    }
    let extra = u32::try_from(serious.len().saturating_sub(1)).unwrap_or(u32::MAX);
    let total = top
        .saturating_add(extra.saturating_mul(EXTRA_RULE_POINTS))
        .min(100);
    let score = u8::try_from(total).unwrap_or(100);
    let classification = match score {
        70.. => Some(Classification::Malicious),
        40..=69 => Some(Classification::Suspicious),
        _ => None,
    };
    let confidence = if sequence.iter().any(|h| h.level >= Level::High) {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Score {
        score,
        classification,
        confidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sigma(rule: &str, level: Level, in_scope: bool) -> SigmaHit {
        SigmaHit {
            rule_id: rule.into(),
            title: rule.into(),
            level,
            tags: vec![],
            event_seq: 0,
            pid: None,
            ts_ms: 0,
            in_scope,
        }
    }

    fn sequence(rule: &str, level: Level) -> SeqHit {
        SeqHit {
            rule_id: rule.into(),
            title: rule.into(),
            level,
            tags: vec![],
            pids: vec![],
            first_ts: 0,
            last_ts: 0,
            seqs: vec![],
            count: 1,
        }
    }

    #[test]
    fn one_medium_sigma_hit_is_suspicious() {
        let s = score(&[sigma("a", Level::Medium, true)], &[], false);
        assert_eq!(s.score, 50);
        assert_eq!(s.classification, Some(Classification::Suspicious));
        assert_eq!(s.confidence, Confidence::Medium);
    }

    #[test]
    fn critical_sequence_hit_is_malicious_with_high_confidence() {
        let s = score(&[], &[sequence("mbx-seq-0002", Level::Critical)], false);
        assert_eq!(s.score, 90);
        assert_eq!(s.classification, Some(Classification::Malicious));
        assert_eq!(s.confidence, Confidence::High);
    }

    #[test]
    fn fallback_scope_has_low_confidence_and_ignores_all_hits() {
        let s = score(
            &[sigma("a", Level::High, false)],
            &[sequence("mbx-seq-0002", Level::Critical)],
            true,
        );
        assert_eq!(s.score, 0);
        assert_eq!(s.classification, None);
        assert_eq!(s.confidence, Confidence::Low);
    }

    #[test]
    fn extra_rules_add_points_up_to_100() {
        let hits: Vec<_> = (0..10)
            .map(|i| sigma(&format!("r{i}"), Level::High, true))
            .chain([
                sigma("low", Level::Low, true),
                sigma("r0", Level::High, true),
            ])
            .collect();
        assert_eq!(score(&hits, &[], false).score, 100);
        let hits = [
            sigma("a", Level::Medium, true),
            sigma("b", Level::Medium, true),
            sigma("c", Level::Low, true),
        ];
        assert_eq!(score(&hits, &[], false).score, 55);
    }

    #[test]
    fn nothing_found_makes_no_call() {
        let s = score(&[sigma("a", Level::Informational, true)], &[], false);
        assert_eq!(s.score, 10);
        assert_eq!(s.classification, None);
    }
}
