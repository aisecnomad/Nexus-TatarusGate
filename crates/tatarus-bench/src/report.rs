//! Benchmark report and performance-gate evaluation.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::histogram::LatencyHistogram;

/// The 15 % performance gate numerator (115 %) and denominator (100 %).
const GATE_NUMERATOR: u64 = 115;
/// Gate denominator.
const GATE_DENOMINATOR: u64 = 100;

/// A completed benchmark report.
#[derive(Debug, Serialize, Deserialize)]
pub struct BenchReport {
    /// The scenario name.
    pub name: String,
    /// Number of measured iterations (excluding warmup).
    pub iterations: u64,
    /// p50 latency in microseconds.
    pub p50_us: u64,
    /// p95 latency in microseconds.
    pub p95_us: u64,
    /// p99 latency in microseconds.
    pub p99_us: u64,
    /// Max latency in microseconds.
    pub max_us: u64,
    /// Mean latency in microseconds.
    pub mean_us: u64,
    /// Throughput in operations per second.
    pub throughput_ops: f64,
}

impl BenchReport {
    /// Builds a report from a histogram and throughput measurement.
    ///
    /// # Errors
    ///
    /// Returns an error if the histogram is empty.
    pub fn from_histogram(
        name: &str,
        histogram: &mut LatencyHistogram,
        throughput_ops: f64,
    ) -> Result<Self, crate::error::BenchError> {
        Ok(Self {
            name: name.to_owned(),
            iterations: u64::try_from(histogram.count()).unwrap_or(u64::MAX),
            p50_us: u64::try_from(histogram.p50()?.as_micros()).unwrap_or(u64::MAX),
            p95_us: u64::try_from(histogram.p95()?.as_micros()).unwrap_or(u64::MAX),
            p99_us: u64::try_from(histogram.p99()?.as_micros()).unwrap_or(u64::MAX),
            max_us: u64::try_from(histogram.max()?.as_micros()).unwrap_or(u64::MAX),
            mean_us: u64::try_from(histogram.mean()?.as_micros()).unwrap_or(u64::MAX),
            throughput_ops,
        })
    }

    /// Whether our p99 passes the 15 % fork performance gate.
    ///
    /// Returns `true` when `self.p99` ≤ 115 % of `baseline_p99`.
    #[must_use]
    pub fn passes_gate(&self, baseline_p99: Duration) -> bool {
        let baseline_us = u64::try_from(baseline_p99.as_micros()).unwrap_or(u64::MAX);
        let threshold_us = baseline_us.saturating_mul(GATE_NUMERATOR) / GATE_DENOMINATOR;
        self.p99_us <= threshold_us
    }

    /// Serialises the report to JSON.
    ///
    /// # Errors
    ///
    /// Returns an error on serialisation failure.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn make_report(p99_us: u64) -> BenchReport {
        BenchReport {
            name: "test".to_owned(),
            iterations: 100,
            p50_us: 10,
            p95_us: 50,
            p99_us,
            max_us: p99_us.saturating_add(10),
            mean_us: 20,
            throughput_ops: 1000.0,
        }
    }

    #[test]
    fn passes_gate_under_threshold() {
        let report = make_report(100);
        assert!(report.passes_gate(Duration::from_micros(100)));
    }

    #[test]
    fn passes_gate_at_exactly_115_percent() {
        let report = make_report(115);
        assert!(report.passes_gate(Duration::from_micros(100)));
    }

    #[test]
    fn fails_gate_over_threshold() {
        let report = make_report(116);
        assert!(!report.passes_gate(Duration::from_micros(100)));
    }

    #[test]
    fn passes_gate_well_under() {
        let report = make_report(50);
        assert!(report.passes_gate(Duration::from_micros(100)));
    }

    #[test]
    fn from_histogram_builds_report() {
        let mut h = LatencyHistogram::new();
        for i in 1..=100u64 {
            h.record(Duration::from_micros(i));
        }
        let report = BenchReport::from_histogram("test-scenario", &mut h, 500.0).unwrap();
        assert_eq!(report.name, "test-scenario");
        assert_eq!(report.iterations, 100);
        assert!(report.p50_us > 0);
        assert!(report.p99_us >= report.p50_us);
        assert!(report.max_us >= report.p99_us);
    }

    #[test]
    fn report_serialises_to_json() {
        let report = make_report(100);
        let json = report.to_json().unwrap();
        assert!(json.contains("\"name\": \"test\""));
        assert!(json.contains("\"p99_us\": 100"));
    }
}
