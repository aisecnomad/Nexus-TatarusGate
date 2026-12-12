//! Automated 60-second cross-cluster kill drill and rolling 30-day percentile
//! reporting (`OPS-086`, `DEP-268`, `RMP-065`).

use std::collections::VecDeque;
use std::time::Duration;

use tatarus_core::UnixMillis;
use thiserror::Error;

use crate::tier::MAX_GLOBAL_KILL_PROPAGATION;

/// Scheduled interval between automated cross-cluster kill drills (`OPS-086`): 60 seconds.
pub const CROSS_CLUSTER_DRILL_INTERVAL: Duration = Duration::from_secs(60);

/// Rolling reporting window (`OPS-086`): 30 days.
pub const ROLLING_REPORT_WINDOW: Duration = Duration::from_secs(30 * 86_400);

/// How old the newest drill sample may be for a report to pass (`CCA-023`):
/// three drill intervals. A drill at `t` keeps the gate open until `t + 180 s`
/// inclusive, so the gate fails once the drills due at `t + 60 s`, `t + 120 s`
/// and `t + 180 s` have all been missed. The specification asks for one
/// result every 60 seconds and names no tolerance; this is the
/// implementation's choice. Gaps earlier in the window do not fail the gate;
/// [`KillDrillReport::largest_gap`] shows them.
pub const DRILL_STALENESS_LIMIT: Duration = Duration::from_secs(3 * 60);

/// Most samples kept (`CCA-023`): twice the number of 60-second drills in the
/// rolling window. Past this the oldest sample that met the 5-second gate is
/// dropped first, so a failure stays in the window until it ages out.
pub const MAX_DRILL_SAMPLES: usize = 86_400;

/// The latency recorded for a drill kill that some cluster never applied
/// (`CCA-023`). It is above every limit, so it fails the gate and shows in
/// the percentiles as a kill that never landed.
pub const NOT_APPLIED_LATENCY_MS: u64 = u64::MAX;

/// Single measured cross-cluster kill drill sample (`OPS-086`, `RMP-065`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillDrillSample {
    /// Timestamp when the drill kill was issued.
    pub issued_at: UnixMillis,
    /// Worst-case (last cluster to apply) propagation latency in
    /// milliseconds, or [`NOT_APPLIED_LATENCY_MS`] if some cluster never
    /// applied the kill.
    pub max_cluster_latency_ms: u64,
}

impl KillDrillSample {
    /// A drill kill that at least one cluster never applied (`CCA-023`).
    #[must_use]
    pub const fn not_applied(issued_at: UnixMillis) -> Self {
        Self {
            issued_at,
            max_cluster_latency_ms: NOT_APPLIED_LATENCY_MS,
        }
    }

    /// Whether every cluster applied this kill.
    #[must_use]
    pub const fn is_applied(self) -> bool {
        self.max_cluster_latency_ms != NOT_APPLIED_LATENCY_MS
    }

    /// Whether every cluster applied this kill within the 5-second ceiling (`DEP-268`, `RMP-065`).
    #[must_use]
    pub const fn meets_five_second_gate(self) -> bool {
        self.max_cluster_latency_ms <= 5_000
    }
}

/// Errors returned when recording a drill sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KillDrillError {
    /// The sample says it was issued after `now` (`CCA-023`). Taken, it would
    /// hold off the drill schedule until that time.
    #[error("kill drill sample is dated after the current time")]
    FutureSample,
}

/// Rolling 30-day percentile report produced by [`CrossClusterKillDrill`] (`OPS-086`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillDrillReport {
    /// Total samples inside the rolling 30-day window.
    pub sample_count: usize,
    /// Samples whose kill some cluster never applied (`CCA-023`).
    pub not_applied_count: usize,
    /// 50th percentile latency (ms).
    pub p50_ms: u64,
    /// 95th percentile latency (ms).
    pub p95_ms: u64,
    /// 99th percentile latency (ms).
    pub p99_ms: u64,
    /// Maximum observed latency (ms); [`NOT_APPLIED_LATENCY_MS`] if any kill
    /// was not applied.
    pub max_ms: u64,
    /// How long before the report the newest sample was issued, or `None` if
    /// the report's clock reads earlier than that sample (`CCA-023`).
    pub newest_sample_age: Option<Duration>,
    /// The longest time between two consecutive samples in the window, or
    /// `None` with fewer than two samples. Above
    /// [`CROSS_CLUSTER_DRILL_INTERVAL`] it shows drills that were missed.
    pub largest_gap: Option<Duration>,
    /// Whether the newest sample is at most [`DRILL_STALENESS_LIMIT`] old
    /// (`CCA-023`).
    pub is_current: bool,
    /// Whether the drill shows the 5-second target met now: `max_ms <=
    /// 5_000` (so every kill in the window was applied everywhere within 5
    /// seconds) and the report [`Self::is_current`] (`RMP-065`, `DEP-268`,
    /// `CCA-023`).
    pub passes_five_second_target: bool,
}

/// Rolling 30-day cross-cluster kill drill tracker (`OPS-086`, `RMP-065`).
///
/// Samples are kept in order of `issued_at`, whatever order they arrive in, so
/// the 30-day eviction drops the oldest, and the [`MAX_DRILL_SAMPLES`] bound
/// drops the oldest sample that met the gate (`CCA-023`).
///
/// The window is measured on the clock passed in. A clock that jumps forward
/// by 30 days evicts every sample, so the drill relies on the node's trusted
/// time source.
#[derive(Debug, Default)]
pub struct CrossClusterKillDrill {
    samples: VecDeque<KillDrillSample>,
    last_drill_at: Option<UnixMillis>,
}

impl CrossClusterKillDrill {
    /// Creates an empty [`CrossClusterKillDrill`] tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when the 60-second schedule requires another automated drill (`OPS-086`).
    ///
    /// A clock that reads earlier than the last drill cannot tell how long ago
    /// that was, so a drill is due (`CCA-023`).
    #[must_use]
    pub fn is_drill_due(&self, now: UnixMillis) -> bool {
        match self.last_drill_at {
            None => true,
            Some(prev) => now.0 < prev.0 || now.since(prev) >= CROSS_CLUSTER_DRILL_INTERVAL,
        }
    }

    /// Records a caller-supplied maximum and evicts entries older than 30 days.
    /// For evidence covering every drill and destination use [`crate::ClusterDrills`].
    /// An aggregate cannot establish which clusters contributed.
    ///
    /// # Errors
    /// Returns [`KillDrillError::FutureSample`] if the sample was issued after
    /// `now`. Nothing is recorded (`CCA-023`).
    pub fn record_sample(
        &mut self,
        sample: KillDrillSample,
        now: UnixMillis,
    ) -> Result<(), KillDrillError> {
        if sample.issued_at.0 > now.0 {
            return Err(KillDrillError::FutureSample);
        }
        let at = self
            .samples
            .partition_point(|kept| kept.issued_at.0 <= sample.issued_at.0);
        self.samples.insert(at, sample);
        self.last_drill_at = Some(
            self.last_drill_at
                .map_or(sample.issued_at, |prev| prev.max(sample.issued_at)),
        );
        self.evict_outside_window(now);
        while self.samples.len() > MAX_DRILL_SAMPLES {
            let drop_at = self
                .samples
                .iter()
                .position(|kept| kept.meets_five_second_gate())
                .unwrap_or(0);
            let _ = self.samples.remove(drop_at);
        }
        Ok(())
    }

    fn evict_outside_window(&mut self, now: UnixMillis) {
        let cutoff = now
            .0
            .saturating_sub(i64::try_from(ROLLING_REPORT_WINDOW.as_millis()).unwrap_or(i64::MAX));
        while let Some(front) = self.samples.front() {
            if front.issued_at.0 < cutoff {
                let _ = self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Computes exact rolling 30-day percentiles (`OPS-086`, `RMP-065`).
    #[must_use]
    pub fn rolling_report(&mut self, now: UnixMillis) -> Option<KillDrillReport> {
        self.evict_outside_window(now);
        let newest = self.samples.back()?.issued_at;
        let mut sorted: Vec<u64> = self
            .samples
            .iter()
            .map(|s| s.max_cluster_latency_ms)
            .collect();
        sorted.sort_unstable();
        let n = sorted.len();
        let p50_ms = percentile(&sorted, 50);
        let p95_ms = percentile(&sorted, 95);
        let p99_ms = percentile(&sorted, 99);
        let max_ms = sorted.last().copied().unwrap_or(0);
        let limit_ms = u64::try_from(MAX_GLOBAL_KILL_PROPAGATION.as_millis()).unwrap_or(5_000);
        let newest_sample_age = (now.0 >= newest.0).then(|| now.since(newest));
        let largest_gap = self
            .samples
            .iter()
            .zip(self.samples.iter().skip(1))
            .map(|(earlier, later)| later.issued_at.since(earlier.issued_at))
            .max();
        let is_current = newest_sample_age.is_some_and(|age| age <= DRILL_STALENESS_LIMIT);
        Some(KillDrillReport {
            sample_count: n,
            not_applied_count: self.samples.iter().filter(|s| !s.is_applied()).count(),
            p50_ms,
            p95_ms,
            p99_ms,
            max_ms,
            newest_sample_age,
            largest_gap,
            is_current,
            passes_five_second_target: max_ms <= limit_ms && is_current,
        })
    }
}

pub(crate) fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    // Nearest-rank ceiling index: ceil(pct / 100 * N) - 1.
    let num = sorted.len().saturating_mul(pct);
    let rank = num
        .saturating_add(99)
        .checked_div(100)
        .unwrap_or(1)
        .saturating_sub(1);
    let idx = rank.min(sorted.len().saturating_sub(1));
    sorted.get(idx).copied().unwrap_or(0)
}
