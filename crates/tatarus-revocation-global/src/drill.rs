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

/// Rolling 30-day percentile report produced by [`CrossClusterKillDrill`] (`OPS-086`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillDrillReport {
    /// Total samples inside the rolling 30-day window.
    pub sample_count: usize,
    /// 50th percentile latency (ms).
    pub p50_ms: u64,
    /// 95th percentile latency (ms).
    pub p95_ms: u64,
    /// 99th percentile latency (ms).
    pub p99_ms: u64,
    /// Maximum observed latency (ms).
    pub max_ms: u64,
    /// Whether `max_ms <= 5_000` (5 seconds, `RMP-065`, `DEP-268`).
    pub passes_five_second_target: bool,
}

/// Rolling 30-day cross-cluster kill drill tracker (`OPS-086`, `RMP-065`).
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
            Some(prev) => now.since(prev) >= CROSS_CLUSTER_DRILL_INTERVAL,
        }
    }

    /// Records a drill sample, evicting all entries older than 30 days (including
    /// out-of-order stale entries) and capping retained samples at [`MAX_DRILL_SAMPLES`]
    /// (`OPS-086`, `AG-AUD-036`).
    pub fn record_sample(&mut self, sample: KillDrillSample, now: UnixMillis) {
        self.last_drill_at = Some(
            self.last_drill_at
                .map_or(sample.issued_at, |prev| prev.max(sample.issued_at)),
        );
        self.evict_outside_window(now);
        let cutoff = window_cutoff(now);
        if sample.issued_at.0 < cutoff {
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
        self.samples.push_back(sample);
    }

    fn evict_outside_window(&mut self, now: UnixMillis) {
        let cutoff = window_cutoff(now);
        self.samples.retain(|s| s.issued_at.0 >= cutoff);
    }

    /// Computes exact rolling 30-day percentiles (`OPS-086`, `RMP-065`).
    #[must_use]
    pub fn rolling_report(&mut self, now: UnixMillis) -> Option<KillDrillReport> {
        self.evict_outside_window(now);
        if self.samples.is_empty() {
            return None;
        }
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
        Some(KillDrillReport {
            sample_count: n,
            p50_ms,
            p95_ms,
            p99_ms,
            max_ms,
            passes_five_second_target: max_ms <= limit_ms,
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
