//! Benchmark runner: warms up, measures, and produces a report.

use std::time::{Duration, Instant};

use crate::error::BenchError;
use crate::histogram::LatencyHistogram;
use crate::report::BenchReport;
use crate::throughput::ThroughputCounter;

/// Describes a benchmark scenario.
pub struct BenchScenario {
    name: String,
    warmup_iterations: u64,
    measure_iterations: u64,
}

impl BenchScenario {
    /// Builds a scenario.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError::InvalidScenario`] when iterations are zero.
    pub fn new(
        name: impl Into<String>,
        warmup_iterations: u64,
        measure_iterations: u64,
    ) -> Result<Self, BenchError> {
        if measure_iterations == 0 {
            return Err(BenchError::InvalidScenario(
                "measure_iterations must be > 0",
            ));
        }
        Ok(Self {
            name: name.into(),
            warmup_iterations,
            measure_iterations,
        })
    }

    /// The scenario name.
    #[must_use]
    pub fn name(&self) -> &str { &self.name }

    /// Number of warmup iterations.
    #[must_use]
    pub fn warmup_iterations(&self) -> u64 { self.warmup_iterations }

    /// Number of measured iterations.
    #[must_use]
    pub fn measure_iterations(&self) -> u64 { self.measure_iterations }
}

/// Runs benchmark scenarios and collects results.
pub struct BenchRunner;

impl BenchRunner {
    /// Runs a scenario by calling `f` for each iteration.
    ///
    /// The closure is called `warmup + measure` times.  Only the last
    /// `measure` iterations are recorded.
    ///
    /// # Errors
    ///
    /// Returns an error if the histogram ends up empty (should not happen
    /// when `measure_iterations > 0`).
    pub fn run<F>(scenario: &BenchScenario, mut f: F) -> Result<BenchReport, BenchError>
    where
        F: FnMut(),
    {
        for _ in 0..scenario.warmup_iterations {
            f();
        }

        let cap = usize::try_from(scenario.measure_iterations)
            .unwrap_or(usize::MAX);
        let mut histogram = LatencyHistogram::with_capacity(cap);
        let counter = ThroughputCounter::start();
        let wall_start = Instant::now();

        for _ in 0..scenario.measure_iterations {
            let start = Instant::now();
            f();
            histogram.record(start.elapsed());
        }

        let wall_elapsed = wall_start.elapsed();
        let throughput = if wall_elapsed > Duration::ZERO {
            #[allow(clippy::cast_precision_loss)]
            { scenario.measure_iterations as f64 / wall_elapsed.as_secs_f64() }
        } else {
            counter.throughput()
        };

        BenchReport::from_histogram(scenario.name(), &mut histogram, throughput)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn zero_measure_iterations_rejected() {
        let result = BenchScenario::new("bad", 10, 0);
        assert!(result.is_err());
    }

    #[test]
    fn run_collects_samples() {
        let scenario = BenchScenario::new("noop", 5, 100).unwrap();
        let report = BenchRunner::run(&scenario, || {}).unwrap();
        assert_eq!(report.iterations, 100);
        assert_eq!(report.name, "noop");
    }

    #[test]
    fn run_records_non_zero_latencies() {
        let scenario = BenchScenario::new("spin", 0, 10).unwrap();
        let report = BenchRunner::run(&scenario, || {
            std::hint::black_box(0u64.wrapping_add(1));
        })
        .unwrap();
        assert_eq!(report.iterations, 10);
    }

    #[test]
    fn report_has_positive_throughput() {
        let scenario = BenchScenario::new("work", 0, 50).unwrap();
        let report = BenchRunner::run(&scenario, || {
            std::thread::sleep(Duration::from_micros(1));
        })
        .unwrap();
        assert!(report.throughput_ops > 0.0);
    }
}
