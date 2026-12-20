//! Lightweight Prometheus-compatible decision metrics.
//!
//! Self-contained histogram and counter types for engine decision latency and
//! outcome tracking, with Prometheus text exposition (`RMP-062`). No external
//! metrics crate dependency.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;

use crate::engine::RecordedOutcome;

// ---------------------------------------------------------------------------
// Counter
// ---------------------------------------------------------------------------

/// Monotonically increasing unsigned counter.
#[derive(Debug, Clone)]
pub struct Counter(u64);

impl Counter {
    /// Creates a counter starting at zero.
    #[must_use]
    pub fn new() -> Self {
        Self(0)
    }

    /// Increments the counter by one.
    pub fn inc(&mut self) {
        self.0 = self.0.saturating_add(1);
    }

    /// Increments the counter by `n`.
    pub fn inc_by(&mut self, n: u64) {
        self.0 = self.0.saturating_add(n);
    }

    /// Returns the current value.
    #[must_use]
    pub fn get(&self) -> u64 {
        self.0
    }
}

impl Default for Counter {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Histogram
// ---------------------------------------------------------------------------

/// Fixed-bucket histogram compatible with Prometheus exposition format.
///
/// Buckets are upper-bound inclusive (`le`). An observation of exactly the
/// bucket boundary falls into that bucket.
#[derive(Debug, Clone)]
pub struct Histogram {
    /// Upper bounds of each bucket (sorted ascending, excluding +Inf).
    bounds: Vec<f64>,
    /// Per-bucket count: `counts[i]` is the number of observations `<= bounds[i]`.
    counts: Vec<u64>,
    /// Total number of observations (== the +Inf bucket).
    total_count: u64,
    /// Running sum of all observed values.
    sum: f64,
}

impl Histogram {
    /// Creates a histogram with the given bucket upper bounds.
    ///
    /// `buckets` must be sorted ascending. Duplicates are removed.
    #[must_use]
    pub fn new(buckets: &[f64]) -> Self {
        let mut bounds: Vec<f64> = Vec::with_capacity(buckets.len());
        for &b in buckets {
            if b.is_finite() && bounds.last().is_none_or(|&prev| b > prev) {
                bounds.push(b);
            }
        }
        let len = bounds.len();
        Self {
            bounds,
            counts: vec![0; len],
            total_count: 0,
            sum: 0.0,
        }
    }

    /// Records one observation.
    pub fn observe(&mut self, value: f64) {
        self.total_count = self.total_count.saturating_add(1);
        self.sum += value;
        for (i, &bound) in self.bounds.iter().enumerate() {
            if value <= bound
                && let Some(c) = self.counts.get_mut(i)
            {
                *c = c.saturating_add(1);
            }
        }
    }

    /// Total number of observations.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.total_count
    }

    /// Sum of all observed values.
    #[must_use]
    pub fn sum(&self) -> f64 {
        self.sum
    }

    /// Returns `(le_bound, cumulative_count)` pairs for each finite bucket.
    #[must_use]
    pub fn buckets(&self) -> Vec<(f64, u64)> {
        self.bounds
            .iter()
            .zip(self.counts.iter())
            .map(|(&b, &c)| (b, c))
            .collect()
    }

    /// Snapshot of bucket state for serialization.
    #[must_use]
    fn snapshot(&self) -> HistogramSnapshot {
        HistogramSnapshot {
            buckets: self.buckets(),
            count: self.total_count,
            sum: self.sum,
        }
    }
}

/// Frozen histogram state for consistent reads and serialization.
#[derive(Debug, Clone, Serialize)]
pub struct HistogramSnapshot {
    /// `(le_bound, cumulative_count)` for each finite bucket.
    pub buckets: Vec<(f64, u64)>,
    /// Total number of observations.
    pub count: u64,
    /// Sum of all observed values.
    pub sum: f64,
}

// ---------------------------------------------------------------------------
// DecisionMetrics
// ---------------------------------------------------------------------------

/// Standard latency histogram buckets in microseconds.
const ENGINE_BUCKETS_US: &[f64] = &[
    50.0, 100.0, 250.0, 500.0, 1_000.0, 2_500.0, 5_000.0, 10_000.0, 25_000.0, 50_000.0, 100_000.0,
];

/// Pre-configured metrics for [`crate::DecisionEngine`] evaluations.
///
/// Tracks total and per-Cedar evaluation latency histograms, per-outcome
/// counters, and a total evaluation counter.
#[derive(Debug, Clone)]
pub struct DecisionMetrics {
    evaluate_latency_us: Histogram,
    cedar_latency_us: Histogram,
    outcomes: BTreeMap<String, Counter>,
    total_evaluations: Counter,
}

impl DecisionMetrics {
    /// Creates a zeroed metrics set with standard engine histogram buckets.
    #[must_use]
    pub fn new() -> Self {
        let mut outcomes = BTreeMap::new();
        for label in ALL_OUTCOME_LABELS {
            outcomes.insert((*label).to_owned(), Counter::new());
        }
        Self {
            evaluate_latency_us: Histogram::new(ENGINE_BUCKETS_US),
            cedar_latency_us: Histogram::new(ENGINE_BUCKETS_US),
            outcomes,
            total_evaluations: Counter::new(),
        }
    }

    /// Records one engine evaluation.
    pub fn record_evaluation(&mut self, total_us: u64, cedar_us: u64, outcome: RecordedOutcome) {
        self.evaluate_latency_us.observe(total_us as f64);
        self.cedar_latency_us.observe(cedar_us as f64);
        self.total_evaluations.inc();
        let label = outcome_label(outcome);
        if let Some(counter) = self.outcomes.get_mut(label) {
            counter.inc();
        }
    }

    /// Total evaluation count.
    #[must_use]
    pub fn total_evaluations(&self) -> u64 {
        self.total_evaluations.get()
    }

    /// Count for a specific outcome.
    #[must_use]
    pub fn outcome_count(&self, outcome: RecordedOutcome) -> u64 {
        self.outcomes
            .get(outcome_label(outcome))
            .map_or(0, Counter::get)
    }

    /// Frozen snapshot of all metrics for consistent reads.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            evaluate_latency_us: self.evaluate_latency_us.snapshot(),
            cedar_latency_us: self.cedar_latency_us.snapshot(),
            outcomes: self
                .outcomes
                .iter()
                .map(|(k, v)| (k.clone(), v.get()))
                .collect(),
            total_evaluations: self.total_evaluations.get(),
        }
    }

    /// Renders all metrics in Prometheus text exposition format.
    #[must_use]
    pub fn expose_text(&self) -> String {
        let mut out = String::with_capacity(2048);

        write_histogram(
            &mut out,
            "tatarus_engine_evaluate_latency_microseconds",
            "Total engine evaluate_call latency in microseconds.",
            &self.evaluate_latency_us,
        );
        write_histogram(
            &mut out,
            "tatarus_engine_cedar_latency_microseconds",
            "Cedar policy evaluation latency in microseconds.",
            &self.cedar_latency_us,
        );

        writeln!(
            out,
            "# HELP tatarus_engine_evaluations_total Total engine evaluations."
        )
        .ok();
        writeln!(out, "# TYPE tatarus_engine_evaluations_total counter").ok();
        writeln!(
            out,
            "tatarus_engine_evaluations_total {}",
            self.total_evaluations.get()
        )
        .ok();
        writeln!(out).ok();

        writeln!(
            out,
            "# HELP tatarus_engine_outcome_total Engine evaluation outcomes by type."
        )
        .ok();
        writeln!(out, "# TYPE tatarus_engine_outcome_total counter").ok();
        for (label, counter) in &self.outcomes {
            writeln!(
                out,
                "tatarus_engine_outcome_total{{outcome=\"{label}\"}} {}",
                counter.get()
            )
            .ok();
        }

        out
    }
}

impl Default for DecisionMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Frozen snapshot of all decision metrics.
#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    /// Full evaluate_call latency histogram.
    pub evaluate_latency_us: HistogramSnapshot,
    /// Cedar-only evaluation latency histogram.
    pub cedar_latency_us: HistogramSnapshot,
    /// Per-outcome counts keyed by outcome label.
    pub outcomes: BTreeMap<String, u64>,
    /// Total evaluation count.
    pub total_evaluations: u64,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const ALL_OUTCOME_LABELS: &[&str] = &["allow", "budget_exhausted", "deny", "hold", "outage"];

fn outcome_label(outcome: RecordedOutcome) -> &'static str {
    match outcome {
        RecordedOutcome::Allow => "allow",
        RecordedOutcome::Deny => "deny",
        RecordedOutcome::Hold => "hold",
        RecordedOutcome::BudgetExhausted => "budget_exhausted",
        RecordedOutcome::Outage => "outage",
    }
}

fn write_histogram(out: &mut String, name: &str, help: &str, h: &Histogram) {
    writeln!(out, "# HELP {name} {help}").ok();
    writeln!(out, "# TYPE {name} histogram").ok();
    for (bound, cumulative) in h.buckets() {
        // 2^64 is exact in IEEE-754 f64; every strictly smaller non-negative
        // integer float is losslessly representable as u64.
        const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
        if bound.is_finite() && bound >= 0.0 && bound == bound.floor() && bound < TWO_POW_64 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let int_bound = bound as u64;
            writeln!(out, "{name}_bucket{{le=\"{int_bound}\"}} {cumulative}").ok();
        } else {
            writeln!(out, "{name}_bucket{{le=\"{bound}\"}} {cumulative}").ok();
        }
    }
    writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {}", h.count()).ok();
    writeln!(out, "{name}_sum {}", h.sum()).ok();
    writeln!(out, "{name}_count {}", h.count()).ok();
    writeln!(out).ok();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- Counter tests --

    #[test]
    fn counter_starts_at_zero() {
        let c = Counter::new();
        assert_eq!(c.get(), 0);
    }

    #[test]
    fn counter_inc() {
        let mut c = Counter::new();
        c.inc();
        c.inc();
        assert_eq!(c.get(), 2);
    }

    #[test]
    fn counter_inc_by() {
        let mut c = Counter::new();
        c.inc_by(42);
        c.inc_by(8);
        assert_eq!(c.get(), 50);
    }

    #[test]
    fn counter_saturates() {
        let mut c = Counter(u64::MAX - 1);
        c.inc();
        assert_eq!(c.get(), u64::MAX);
        c.inc();
        assert_eq!(c.get(), u64::MAX);
    }

    // -- Histogram tests --

    #[test]
    fn histogram_empty() {
        let h = Histogram::new(&[10.0, 50.0, 100.0]);
        assert_eq!(h.count(), 0);
        assert_eq!(h.sum(), 0.0);
        assert_eq!(h.buckets().len(), 3);
        for (_, count) in h.buckets() {
            assert_eq!(count, 0);
        }
    }

    #[test]
    fn histogram_single_observation() {
        let mut h = Histogram::new(&[10.0, 50.0, 100.0]);
        h.observe(25.0);
        assert_eq!(h.count(), 1);
        assert_eq!(h.sum(), 25.0);
        let b = h.buckets();
        assert_eq!(b[0], (10.0, 0)); // 25 > 10
        assert_eq!(b[1], (50.0, 1)); // 25 <= 50
        assert_eq!(b[2], (100.0, 1)); // 25 <= 100
    }

    #[test]
    fn histogram_multiple_buckets() {
        let mut h = Histogram::new(&[10.0, 50.0, 100.0]);
        h.observe(5.0);
        h.observe(25.0);
        h.observe(75.0);
        h.observe(150.0);
        assert_eq!(h.count(), 4);
        assert_eq!(h.sum(), 255.0);
        let b = h.buckets();
        assert_eq!(b[0], (10.0, 1)); // only 5
        assert_eq!(b[1], (50.0, 2)); // 5 and 25
        assert_eq!(b[2], (100.0, 3)); // 5, 25, and 75 (not 150)
    }

    #[test]
    fn histogram_boundary_value() {
        let mut h = Histogram::new(&[10.0, 50.0]);
        h.observe(10.0);
        let b = h.buckets();
        assert_eq!(b[0], (10.0, 1)); // exactly on boundary
        assert_eq!(b[1], (50.0, 1));
    }

    #[test]
    fn histogram_zero_observation() {
        let mut h = Histogram::new(&[10.0, 50.0]);
        h.observe(0.0);
        assert_eq!(h.count(), 1);
        assert_eq!(h.sum(), 0.0);
        let b = h.buckets();
        assert_eq!(b[0], (10.0, 1));
        assert_eq!(b[1], (50.0, 1));
    }

    #[test]
    fn histogram_deduplicates_bounds() {
        let h = Histogram::new(&[10.0, 10.0, 50.0]);
        assert_eq!(h.buckets().len(), 2);
    }

    #[test]
    fn histogram_snapshot_matches() {
        let mut h = Histogram::new(&[10.0, 50.0]);
        h.observe(5.0);
        h.observe(30.0);
        let snap = h.snapshot();
        assert_eq!(snap.count, 2);
        assert_eq!(snap.sum, 35.0);
        assert_eq!(snap.buckets, h.buckets());
    }

    // -- DecisionMetrics tests --

    #[test]
    fn decision_metrics_starts_zeroed() {
        let m = DecisionMetrics::new();
        assert_eq!(m.total_evaluations(), 0);
        assert_eq!(m.outcome_count(RecordedOutcome::Allow), 0);
        assert_eq!(m.outcome_count(RecordedOutcome::Deny), 0);
        assert_eq!(m.outcome_count(RecordedOutcome::Hold), 0);
        assert_eq!(m.outcome_count(RecordedOutcome::BudgetExhausted), 0);
        assert_eq!(m.outcome_count(RecordedOutcome::Outage), 0);
    }

    #[test]
    fn decision_metrics_record_single() {
        let mut m = DecisionMetrics::new();
        m.record_evaluation(500, 200, RecordedOutcome::Allow);
        assert_eq!(m.total_evaluations(), 1);
        assert_eq!(m.outcome_count(RecordedOutcome::Allow), 1);
        assert_eq!(m.outcome_count(RecordedOutcome::Deny), 0);
    }

    #[test]
    fn decision_metrics_record_multiple_outcomes() {
        let mut m = DecisionMetrics::new();
        m.record_evaluation(100, 50, RecordedOutcome::Allow);
        m.record_evaluation(200, 100, RecordedOutcome::Deny);
        m.record_evaluation(300, 150, RecordedOutcome::Deny);
        m.record_evaluation(400, 200, RecordedOutcome::Hold);
        m.record_evaluation(500, 250, RecordedOutcome::BudgetExhausted);
        m.record_evaluation(600, 300, RecordedOutcome::Outage);
        assert_eq!(m.total_evaluations(), 6);
        assert_eq!(m.outcome_count(RecordedOutcome::Allow), 1);
        assert_eq!(m.outcome_count(RecordedOutcome::Deny), 2);
        assert_eq!(m.outcome_count(RecordedOutcome::Hold), 1);
        assert_eq!(m.outcome_count(RecordedOutcome::BudgetExhausted), 1);
        assert_eq!(m.outcome_count(RecordedOutcome::Outage), 1);
    }

    #[test]
    fn decision_metrics_snapshot_consistency() {
        let mut m = DecisionMetrics::new();
        m.record_evaluation(1000, 500, RecordedOutcome::Allow);
        m.record_evaluation(2000, 1000, RecordedOutcome::Deny);
        let snap = m.snapshot();
        assert_eq!(snap.total_evaluations, 2);
        assert_eq!(snap.evaluate_latency_us.count, 2);
        assert_eq!(snap.evaluate_latency_us.sum, 3000.0);
        assert_eq!(snap.cedar_latency_us.count, 2);
        assert_eq!(snap.cedar_latency_us.sum, 1500.0);
        assert_eq!(snap.outcomes.get("allow"), Some(&1));
        assert_eq!(snap.outcomes.get("deny"), Some(&1));
    }

    // -- Prometheus exposition tests --

    #[test]
    fn expose_text_contains_expected_lines() {
        let mut m = DecisionMetrics::new();
        m.record_evaluation(500, 200, RecordedOutcome::Allow);
        let text = m.expose_text();
        assert!(text.contains("# TYPE tatarus_engine_evaluate_latency_microseconds histogram"));
        assert!(text.contains("# TYPE tatarus_engine_cedar_latency_microseconds histogram"));
        assert!(text.contains("# TYPE tatarus_engine_evaluations_total counter"));
        assert!(text.contains("# TYPE tatarus_engine_outcome_total counter"));
        assert!(text.contains("tatarus_engine_evaluations_total 1"));
        assert!(text.contains("tatarus_engine_outcome_total{outcome=\"allow\"} 1"));
    }

    #[test]
    fn expose_text_histogram_format() {
        let mut m = DecisionMetrics::new();
        m.record_evaluation(500, 200, RecordedOutcome::Deny);
        let text = m.expose_text();
        // 500us falls into the 500 bucket and all above
        assert!(text.contains("tatarus_engine_evaluate_latency_microseconds_bucket{le=\"500\"} 1"));
        assert!(text.contains("tatarus_engine_evaluate_latency_microseconds_bucket{le=\"250\"} 0"));
        assert!(
            text.contains("tatarus_engine_evaluate_latency_microseconds_bucket{le=\"+Inf\"} 1")
        );
        assert!(text.contains("tatarus_engine_evaluate_latency_microseconds_sum 500"));
        assert!(text.contains("tatarus_engine_evaluate_latency_microseconds_count 1"));
    }

    #[test]
    fn expose_text_all_outcomes_present() {
        let m = DecisionMetrics::new();
        let text = m.expose_text();
        for label in ALL_OUTCOME_LABELS {
            assert!(
                text.contains(&format!(
                    "tatarus_engine_outcome_total{{outcome=\"{label}\"}} 0"
                )),
                "missing outcome label: {label}"
            );
        }
    }

    #[test]
    fn expose_text_zero_latency() {
        let mut m = DecisionMetrics::new();
        m.record_evaluation(0, 0, RecordedOutcome::Allow);
        let text = m.expose_text();
        // 0 fits in all buckets
        assert!(text.contains("tatarus_engine_evaluate_latency_microseconds_bucket{le=\"50\"} 1"));
        assert!(text.contains("tatarus_engine_evaluate_latency_microseconds_sum 0"));
    }

    #[test]
    fn snapshot_serializes() {
        let mut m = DecisionMetrics::new();
        m.record_evaluation(100, 50, RecordedOutcome::Allow);
        let snap = m.snapshot();
        let json = serde_json::to_string(&snap);
        assert!(json.is_ok());
        let text = json.expect("serialization works in test");
        assert!(text.contains("\"total_evaluations\":1"));
    }

    #[test]
    fn histogram_rejects_non_finite_and_formats_large_bounds_without_saturation() {
        const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
        let mut h = Histogram::new(&[
            f64::NAN,
            f64::NEG_INFINITY,
            0.0,
            1.5,
            TWO_POW_64,
            f64::INFINITY,
        ]);
        h.observe(0.0);
        assert_eq!(h.buckets().len(), 3);
        let mut out = String::new();
        write_histogram(&mut out, "test_hist", "test", &h);
        assert!(out.contains("test_hist_bucket{le=\"0\"} 1"));
        assert!(out.contains("test_hist_bucket{le=\"1.5\"} 1"));
        let expected_large = format!("test_hist_bucket{{le=\"{TWO_POW_64}\"}} 1");
        assert!(out.contains(&expected_large), "unexpected output:\n{out}");
        assert!(
            !out.contains("18446744073709551615"),
            "saturated to u64::MAX:\n{out}"
        );
    }
}
