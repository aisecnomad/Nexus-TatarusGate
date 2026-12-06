//! Throughput measurement.

use std::time::{Duration, Instant};

/// Tracks requests per second over a measurement window.
#[derive(Debug)]
pub struct ThroughputCounter {
    start: Instant,
    count: u64,
}

impl ThroughputCounter {
    /// Starts a new counter at the current instant.
    #[must_use]
    pub fn start() -> Self {
        Self {
            start: Instant::now(),
            count: 0,
        }
    }

    /// Starts a counter at a given instant (for testing).
    #[must_use]
    pub fn start_at(instant: Instant) -> Self {
        Self {
            start: instant,
            count: 0,
        }
    }

    /// Records one completed operation.
    pub fn tick(&mut self) {
        self.count = self.count.saturating_add(1);
    }

    /// The number of completed operations.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Wall-clock time since the counter started.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    /// Throughput in operations per second, using the given elapsed duration.
    ///
    /// Returns 0.0 if the elapsed time is zero.
    #[must_use]
    pub fn throughput_at(&self, elapsed: Duration) -> f64 {
        let secs = elapsed.as_secs_f64();
        if secs <= f64::EPSILON {
            return 0.0;
        }
        #[allow(clippy::cast_precision_loss)]
        let ops = self.count as f64;
        ops / secs
    }

    /// Throughput in operations per second.
    #[must_use]
    pub fn throughput(&self) -> f64 {
        self.throughput_at(self.elapsed())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn zero_elapsed_returns_zero_throughput() {
        let c = ThroughputCounter {
            start: Instant::now(),
            count: 100,
        };
        assert_eq!(c.throughput_at(Duration::ZERO), 0.0);
    }

    #[test]
    fn tick_increments() {
        let mut c = ThroughputCounter::start();
        assert_eq!(c.count(), 0);
        c.tick();
        c.tick();
        c.tick();
        assert_eq!(c.count(), 3);
    }

    #[test]
    fn throughput_calculation() {
        let c = ThroughputCounter {
            start: Instant::now(),
            count: 1000,
        };
        let tp = c.throughput_at(Duration::from_secs(2));
        assert!((tp - 500.0).abs() < 0.01);
    }

    #[test]
    fn throughput_one_second() {
        let c = ThroughputCounter {
            start: Instant::now(),
            count: 42,
        };
        let tp = c.throughput_at(Duration::from_secs(1));
        assert!((tp - 42.0).abs() < 0.01);
    }
}
