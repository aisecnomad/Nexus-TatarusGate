//! Automated 60-second cross-cluster kill drill and rolling 30-day percentile
//! reporting (`OPS-086`, `DEP-268`, `RMP-065`).

use std::collections::VecDeque;
use std::time::Duration;

use tatarus_core::UnixMillis;

use crate::tier::MAX_GLOBAL_KILL_PROPAGATION;

/// Scheduled interval between automated cross-cluster kill drills (`OPS-086`): 60 seconds.
pub const CROSS_CLUSTER_DRILL_INTERVAL: Duration = Duration::from_secs(60);

/// Rolling reporting window (`OPS-086`): 30 days.
pub const ROLLING_REPORT_WINDOW: Duration = Duration::from_secs(30 * 86_400);

/// Maximum age of the newest drill sample before the rolling report is marked stale
/// and fails the target (`3 * CROSS_CLUSTER_DRILL_INTERVAL`, `CCA-023`).
pub const MAX_DRILL_STALENESS: Duration = Duration::from_secs(180);

/// Maximum in-memory drill samples retained by [`CrossClusterKillDrill`] (`AG-AUD-036`).
/// 30 days at 1/minute is 43,200 samples; 50,000 allows burst headroom while bounding RAM.
pub const MAX_DRILL_SAMPLES: usize = 50_000;

/// Single measured cross-cluster kill drill sample (`OPS-086`, `RMP-065`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillDrillSample {
    /// Timestamp when the drill kill was issued.
    pub issued_at: UnixMillis,
    /// Worst-case (last cluster to apply) propagation latency in milliseconds.
    pub max_cluster_latency_ms: u64,
}

impl KillDrillSample {
    /// Whether every cluster applied this kill within the 5-second ceiling (`DEP-268`, `RMP-065`).
    #[must_use]
    pub const fn meets_five_second_gate(self) -> bool {
        self.max_cluster_latency_ms <= 5_000
    }
}

/// Outcome of one automated cross-cluster kill drill (`CCA-023`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillDrillOutcome {
    /// Every cluster applied the kill with the measured worst-case latency in milliseconds.
    Applied(u64),
    /// At least one cluster failed to apply the drill kill within the observation window.
    NotApplied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DrillEntry {
    issued_at: UnixMillis,
    outcome: KillDrillOutcome,
}

/// Rolling 30-day percentile report produced by [`CrossClusterKillDrill`] (`OPS-086`, `CCA-023`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillDrillReport {
    /// Total samples inside the rolling 30-day window.
    pub sample_count: usize,
    /// 50th percentile latency (ms) across applied samples.
    pub p50_ms: u64,
    /// 95th percentile latency (ms) across applied samples.
    pub p95_ms: u64,
    /// 99th percentile latency (ms) across applied samples.
    pub p99_ms: u64,
    /// Maximum observed latency (ms) across applied samples.
    pub max_ms: u64,
    /// Age in milliseconds of the newest retained drill sample (`CCA-023`).
    pub newest_sample_age_ms: u64,
    /// Count of retained drill runs where at least one cluster failed to apply (`CCA-023`).
    pub not_applied_count: usize,
    /// Whether the newest retained drill sample is older than [`MAX_DRILL_STALENESS`] (`CCA-023`).
    pub stale: bool,
    /// Whether `!stale && not_applied_count == 0 && max_ms <= 5_000` (`RMP-065`, `DEP-268`, `CCA-023`).
    pub passes_five_second_target: bool,
}

/// Rolling 30-day cross-cluster kill drill tracker (`OPS-086`, `RMP-065`, `CCA-023`).
#[derive(Debug, Default)]
pub struct CrossClusterKillDrill {
    samples: VecDeque<DrillEntry>,
    last_drill_at: Option<UnixMillis>,
}

impl CrossClusterKillDrill {
    /// Creates an empty [`CrossClusterKillDrill`] tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently retained drill samples (always `<= MAX_DRILL_SAMPLES`).
    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }

    /// Returns `true` when the 60-second schedule requires another automated drill (`OPS-086`).
    #[must_use]
    pub fn is_drill_due(&self, now: UnixMillis) -> bool {
        match self.last_drill_at {
            None => true,
            Some(prev) => now.0 < prev.0 || now.since(prev) >= CROSS_CLUSTER_DRILL_INTERVAL,
        }
    }

    /// Records an applied drill sample, ignoring future-dated timestamps (`issued_at > now`,
    /// `CCA-023`), evicting all entries older than 30 days, and capping retained samples at
    /// [`MAX_DRILL_SAMPLES`] (`OPS-086`, `AG-AUD-036`).
    pub fn record_sample(&mut self, sample: KillDrillSample, now: UnixMillis) {
        self.record_entry(
            DrillEntry {
                issued_at: sample.issued_at,
                outcome: KillDrillOutcome::Applied(sample.max_cluster_latency_ms),
            },
            now,
        );
    }

    /// Records a drill run where at least one cluster failed to apply the kill (`CCA-023`).
    ///
    /// Ignores future-dated timestamps (`issued_at > now`). Any retained `NotApplied` sample
    /// causes [`Self::rolling_report`] to set `passes_five_second_target = false`.
    pub fn record_not_applied(&mut self, issued_at: UnixMillis, now: UnixMillis) {
        self.record_entry(
            DrillEntry {
                issued_at,
                outcome: KillDrillOutcome::NotApplied,
            },
            now,
        );
    }

    fn record_entry(&mut self, entry: DrillEntry, now: UnixMillis) {
        // `CCA-023`: Reject future-dated samples so a bad timestamp cannot advance `last_drill_at`
        // into the future and suppress the 60-second drill schedule.
        if entry.issued_at.0 > now.0 {
            return;
        }
        self.last_drill_at = Some(
            self.last_drill_at
                .map_or(entry.issued_at, |prev| prev.max(entry.issued_at)),
        );
        self.evict_outside_window(now);
        let cutoff = window_cutoff(now);
        if entry.issued_at.0 < cutoff {
            return;
        }
        if self.samples.len() >= MAX_DRILL_SAMPLES {
            // Evict the oldest sample by `issued_at` (tie-breaking on queue position).
            if let Some((oldest_idx, _)) = self
                .samples
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.issued_at.0)
            {
                let _ = self.samples.remove(oldest_idx);
            }
        }
        self.samples.push_back(entry);
    }

    fn evict_outside_window(&mut self, now: UnixMillis) {
        let cutoff = window_cutoff(now);
        self.samples.retain(|s| s.issued_at.0 >= cutoff);
    }

    /// Computes exact rolling 30-day percentiles, freshness, and failure counts
    /// (`OPS-086`, `RMP-065`, `CCA-023`).
    #[must_use]
    pub fn rolling_report(&mut self, now: UnixMillis) -> Option<KillDrillReport> {
        self.evict_outside_window(now);
        if self.samples.is_empty() {
            return None;
        }
        let newest_issued_at = self
            .samples
            .iter()
            .map(|s| s.issued_at)
            .max()
            .unwrap_or(now);
        let newest_age = if now.0 >= newest_issued_at.0 {
            now.since(newest_issued_at)
        } else {
            Duration::ZERO
        };
        let newest_sample_age_ms = u64::try_from(newest_age.as_millis()).unwrap_or(u64::MAX);
        let stale = newest_age > MAX_DRILL_STALENESS;

        let mut sorted = Vec::with_capacity(self.samples.len());
        let mut not_applied_count = 0_usize;
        for entry in &self.samples {
            match entry.outcome {
                KillDrillOutcome::Applied(ms) => sorted.push(ms),
                KillDrillOutcome::NotApplied => {
                    not_applied_count = not_applied_count.saturating_add(1);
                }
            }
        }
        sorted.sort_unstable();
        let n = self.samples.len();
        let p50_ms = percentile(&sorted, 50);
        let p95_ms = percentile(&sorted, 95);
        let p99_ms = percentile(&sorted, 99);
        let max_ms = sorted.last().copied().unwrap_or(0);
        let limit_ms = u64::try_from(MAX_GLOBAL_KILL_PROPAGATION.as_millis()).unwrap_or(5_000);
        Some(KillDrillReport {
            sample_count: n,
            p50_ms,
            p95_ms,
            p99_ms,
            max_ms,
            newest_sample_age_ms,
            not_applied_count,
            stale,
            passes_five_second_target: !stale
                && not_applied_count == 0
                && !sorted.is_empty()
                && max_ms <= limit_ms,
        })
    }
}

fn window_cutoff(now: UnixMillis) -> i64 {
    now.0
        .saturating_sub(i64::try_from(ROLLING_REPORT_WINDOW.as_millis()).unwrap_or(i64::MAX))
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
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
