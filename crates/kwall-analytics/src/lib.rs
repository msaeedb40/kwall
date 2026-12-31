//! Statistical and baseline deviation analytics using fixed-width integer arithmetic.

use serde::{Deserialize, Serialize};

/// Simple baseline tracker computing whether a sample exceeds a multiplier threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineWindow {
    pub samples: u64,
    pub sum: u64,
}

impl BaselineWindow {
    pub const fn new() -> Self {
        Self { samples: 0, sum: 0 }
    }

    pub fn record(&mut self, value: u64) {
        self.samples = self.samples.saturating_add(1);
        self.sum = self.sum.saturating_add(value);
    }

    pub fn mean(&self) -> u64 {
        self.sum.checked_div(self.samples).unwrap_or(0)
    }

    /// Returns `true` if `value` is at least `multiplier`× above the historical mean.
    pub fn is_anomaly(&self, value: u64, multiplier: u64) -> bool {
        if self.samples < 3 {
            return false;
        }
        let threshold = self.mean().saturating_mul(multiplier.max(1));
        value > threshold
    }
}

impl Default for BaselineWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_spike_above_baseline_multiplier() {
        let mut w = BaselineWindow::new();
        w.record(10);
        w.record(10);
        w.record(10);
        assert!(!w.is_anomaly(20, 3));
        assert!(w.is_anomaly(50, 3));
    }
}
