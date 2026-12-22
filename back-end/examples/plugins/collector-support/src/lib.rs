//! Transport budget shared by the Windows collectors. Analysis slots are
//! separate: even storage-only artifacts count towards these limits.

pub mod child;

use malbox_plugin_core::output_limits::{MAX_OUTPUT_BYTES, MAX_OUTPUTS, MAX_TASK_BYTES};
// The two non-artifact outputs (report and collector status) share this space.
const SUMMARY_BYTES: u64 = 16 << 20;

/// Artifact capacity left after reserving the collector's report and status.
#[derive(Debug)]
pub struct OutputBudget {
    bytes: u64,
    slots: usize,
}

impl OutputBudget {
    /// Combine the task's remaining artifact budget with the transport limit.
    #[must_use]
    pub fn new(remaining_bytes: Option<u64>) -> Self {
        let capacity = MAX_TASK_BYTES - SUMMARY_BYTES;
        Self {
            bytes: remaining_bytes.map_or(capacity, |n| n.min(capacity)),
            slots: MAX_OUTPUTS - 2,
        }
    }

    /// Most bytes allowed for the next individual artifact.
    #[must_use]
    pub fn remaining_bytes(&self) -> u64 {
        if self.slots == 0 {
            0
        } else {
            self.bytes.min(MAX_OUTPUT_BYTES)
        }
    }

    /// Charge one artifact. A rejected file does not prevent later, smaller files.
    #[must_use]
    pub fn take(&mut self, bytes: u64) -> bool {
        if self.slots == 0 || bytes > self.remaining_bytes() {
            return false;
        }
        self.slots -= 1;
        self.bytes -= bytes;
        true
    }

    /// Set aside a slot for a bundle produced after the individual artifacts.
    /// Returns its effective size limit or `None` if no space is available.
    #[must_use]
    pub fn reserve_bundle(&mut self, max_bytes: u64) -> Option<u64> {
        let bytes = max_bytes.min(self.remaining_bytes());
        (bytes != 0 && self.take(bytes)).then_some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_artifacts_do_not_starve_smaller_ones() {
        let mut budget = OutputBudget::new(None);
        assert!(!budget.take(MAX_OUTPUT_BYTES + 1));
        assert_eq!(budget.reserve_bundle(u64::MAX), Some(MAX_OUTPUT_BYTES));
        assert!(budget.take(MAX_OUTPUT_BYTES));
        assert!(budget.take(MAX_OUTPUT_BYTES));
        assert!(!budget.take(MAX_OUTPUT_BYTES));
        assert!(budget.take(MAX_OUTPUT_BYTES - SUMMARY_BYTES));
        assert!(!budget.take(1));
    }

    #[test]
    fn task_budget_and_slots_are_independent() {
        let mut budget = OutputBudget::new(Some(10));
        assert_eq!(budget.reserve_bundle(12), Some(10));
        assert!(!budget.take(1));
        assert_eq!(budget.reserve_bundle(1), None);
        for _ in 0..MAX_OUTPUTS - 3 {
            assert!(budget.take(0));
        }
        assert!(!budget.take(0));
    }
}
