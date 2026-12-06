//! Latency histogram with percentile reporting.

use std::time::Duration;

use crate::error::BenchError;

/// Collects timing samples and reports percentiles.
///
/// Internally keeps a sorted `Vec<Duration>`.  Sorting happens lazily —
/// only when a percentile is requested after new samples arrived.
#[derive(Debug, Clone)]
pub struct LatencyHistogram {
    samples: Vec<Duration>,
    sorted: bool,
}

impl LatencyHistogram {
    /// An empty histogram.
    #[must_use]
    pub fn new() -> Self {
        Self {
            samples: Vec::new(),
            sorted: true,
        }
    }

    /// An empty histogram pre-allocated for `capacity` samples.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            samples: Vec::with_capacity(capacity),
            sorted: true,
        }
    }

    /// Records a latency sample.
    pub fn record(&mut self, duration: Duration) {
        self.samples.push(duration);
        self.sorted = false;
    }

    /// The number of recorded samples.
    #[must_use]
    pub fn count(&self) -> usize {
        self.samples.len()
    }

    /// Resets the histogram, discarding all samples.
    pub fn reset(&mut self) {
        self.samples.clear();
        self.sorted = true;
    }

    /// The mean latency.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError::NoSamples`] when empty.
    pub fn mean(&self) -> Result<Duration, BenchError> {
        if self.samples.is_empty() {
            return Err(BenchError::NoSamples);
        }
        let total: Duration = self.samples.iter().sum();
        let count = u32::try_from(self.samples.len()).unwrap_or(u32::MAX);
        Ok(total.checked_div(count).unwrap_or(Duration::ZERO))
    }

    /// The median (p50) latency.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError::NoSamples`] when empty.
    pub fn p50(&mut self) -> Result<Duration, BenchError> {
        self.percentile(50)
    }

    /// The 95th-percentile latency.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError::NoSamples`] when empty.
    pub fn p95(&mut self) -> Result<Duration, BenchError> {
        self.percentile(95)
    }

    /// The 99th-percentile latency.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError::NoSamples`] when empty.
    pub fn p99(&mut self) -> Result<Duration, BenchError> {
        self.percentile(99)
    }

    /// The maximum recorded latency.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError::NoSamples`] when empty.
    pub fn max(&mut self) -> Result<Duration, BenchError> {
        self.ensure_sorted();
        self.samples.last().copied().ok_or(BenchError::NoSamples)
    }

    /// Returns the latency at the given percentile (0–100).
    ///
    /// # Errors
    ///
    /// Returns [`BenchError::NoSamples`] when empty.
    pub fn percentile(&mut self, pct: u8) -> Result<Duration, BenchError> {
        self.ensure_sorted();
        let n = self.samples.len();
        if n == 0 {
            return Err(BenchError::NoSamples);
        }
        let clamped = u64::from(pct.min(100));
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        let max_idx = n.saturating_sub(1);
        let max_idx_u64 = u64::try_from(max_idx).unwrap_or(u64::MAX);
        let rank = clamped.saturating_mul(n_u64).saturating_add(99) / 100;
        let idx = usize::try_from(rank.saturating_sub(1).min(max_idx_u64))
            .unwrap_or(max_idx);
        self.samples.get(idx).copied().ok_or(BenchError::NoSamples)
    }

    fn ensure_sorted(&mut self) {
        if !self.sorted {
            self.samples.sort();
            self.sorted = true;
        }
    }
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn empty_histogram_errors() {
        let mut h = LatencyHistogram::new();
        assert!(h.p50().is_err());
        assert!(h.p95().is_err());
        assert!(h.p99().is_err());
        assert!(h.max().is_err());
        assert!(h.mean().is_err());
    }

    #[test]
    fn single_sample() {
        let mut h = LatencyHistogram::new();
        h.record(Duration::from_millis(42));
        assert_eq!(h.p50().unwrap(), Duration::from_millis(42));
        assert_eq!(h.p99().unwrap(), Duration::from_millis(42));
        assert_eq!(h.max().unwrap(), Duration::from_millis(42));
        assert_eq!(h.mean().unwrap(), Duration::from_millis(42));
        assert_eq!(h.count(), 1);
    }

    #[test]
    fn percentiles_with_100_samples() {
        let mut h = LatencyHistogram::with_capacity(100);
        for i in 1..=100u64 {
            h.record(Duration::from_millis(i));
        }
        assert_eq!(h.count(), 100);
        assert_eq!(h.p50().unwrap(), Duration::from_millis(50));
        assert_eq!(h.p95().unwrap(), Duration::from_millis(95));
        assert_eq!(h.p99().unwrap(), Duration::from_millis(99));
        assert_eq!(h.max().unwrap(), Duration::from_millis(100));
    }

    #[test]
    fn unsorted_input_produces_correct_percentiles() {
        let mut h = LatencyHistogram::new();
        for d in [50, 10, 90, 30, 70, 20, 80, 40, 60, 100u64] {
            h.record(Duration::from_millis(d));
        }
        assert_eq!(h.p50().unwrap(), Duration::from_millis(50));
        assert!(h.p99().unwrap() >= Duration::from_millis(90));
        assert_eq!(h.max().unwrap(), Duration::from_millis(100));
    }

    #[test]
    fn reset_clears_all() {
        let mut h = LatencyHistogram::new();
        h.record(Duration::from_millis(1));
        h.record(Duration::from_millis(2));
        assert_eq!(h.count(), 2);
        h.reset();
        assert_eq!(h.count(), 0);
        assert!(h.p50().is_err());
    }

    #[test]
    fn mean_calculation() {
        let mut h = LatencyHistogram::new();
        h.record(Duration::from_millis(10));
        h.record(Duration::from_millis(20));
        h.record(Duration::from_millis(30));
        assert_eq!(h.mean().unwrap(), Duration::from_millis(20));
    }
}
