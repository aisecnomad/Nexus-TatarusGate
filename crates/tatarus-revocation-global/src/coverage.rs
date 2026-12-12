//! Per-origin drill evidence. A signed sequence is measured against every
//! other configured cluster, even if it did not answer (RMP-065, OPS-086).

use std::collections::{BTreeMap, VecDeque};
use tatarus_core::{KeyId, Sha256Digest, UnixMillis};
use thiserror::Error;

use crate::drill::percentile;
use crate::{
    CROSS_CLUSTER_DRILL_INTERVAL, ClusterRevocationNode, DRILL_STALENESS_LIMIT,
    GlobalRevocationTier, MAX_DRILL_SAMPLES, MAX_GLOBAL_KILL_PROPAGATION, NOT_APPLIED_LATENCY_MS,
    ROLLING_REPORT_WINDOW, normalize_region_name,
};

/// Why a round could not be attributed to the configured fleet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ClusterDrillError {
    /// The roster must be unambiguous, fixed in advance, and span clusters.
    #[error("invalid or duplicate cluster identity")]
    Membership,
    /// No authoritative record, an unrelated authority or a replaced history.
    #[error("cannot establish a continuous signed drill history")]
    History,
    /// Issuance after collection, duplicate evidence or out-of-order delivery.
    #[error("drill sequence or time does not advance")]
    Chronology,
    /// Refuse to evict in-window failures under excessive input.
    #[error("drill history full")]
    Capacity,
}

#[derive(Debug)]
struct Round {
    issued: UnixMillis,
    latencies: Vec<u64>,
}

#[derive(Debug, Default)]
struct Origin {
    rounds: VecDeque<Round>,
    last: Option<(u64, UnixMillis)>,
}

impl Origin {
    fn expire(&mut self, now: UnixMillis) {
        while self
            .rounds
            .front()
            .is_some_and(|r| r.issued < now.minus(ROLLING_REPORT_WINDOW))
        {
            self.rounds.pop_front();
        }
    }
}

/// Nearest-rank percentiles over all (drill, other cluster) pairs, including
/// failures. Every missing observation contributes [`NOT_APPLIED_LATENCY_MS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterDrillReport {
    /// Number of signed kills in the window.
    pub drills: usize,
    /// Number of expected destination observations in the window.
    pub pairs: usize,
    /// Pairs without a matching application time.
    pub missing: usize,
    /// Median latency in milliseconds.
    pub p50_ms: u64,
    /// 95th percentile in milliseconds.
    pub p95_ms: u64,
    /// 99th percentile in milliseconds.
    pub p99_ms: u64,
    /// Worst pair in the entire window.
    pub max_ms: u64,
    /// Each origin has a recent round and no missed interval in its retained history.
    pub continuous: bool,
    /// Every destination observed in time, with current coverage at every origin.
    pub passes_five_second_target: bool,
}

/// In-process evidence from one global authority and an operator-supplied
/// roster. The timer starts at signed issuance, conservatively including
/// any outbox delay. This does not establish a deployed durable-commit time.
#[derive(Debug)]
pub struct ClusterDrills {
    origins: BTreeMap<String, Origin>,
    authority: KeyId,
    witness: Option<(u64, Sha256Digest)>,
    // Expiring evidence changes every future report, even when no samples remain.
    clock_floor: Option<UnixMillis>,
}

impl ClusterDrills {
    /// Pin the authority and canonical cluster names independently of the
    /// responding nodes. Start a new series after any membership change.
    pub fn new<'a>(
        tier: &GlobalRevocationTier,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, ClusterDrillError> {
        let mut origins = BTreeMap::new();
        for name in names {
            if normalize_region_name(name).as_deref() != Some(name)
                || origins.insert(name.to_owned(), Origin::default()).is_some()
            {
                return Err(ClusterDrillError::Membership);
            }
        }
        if origins.len() < 2 {
            return Err(ClusterDrillError::Membership);
        }
        Ok(Self {
            origins,
            authority: tier.authority_id(),
            clock_floor: None,
            witness: tier
                .prefix(tier.head_sequence())
                .map(|hash| (tier.head_sequence(), hash)),
        })
    }

    /// Close one round on a trusted clock. Supply all available destination
    /// nodes. Missing, inconsistent and impossible observations stay failures.
    /// A rejected round cannot replace an earlier result or refresh a series.
    pub fn record<'a>(
        &mut self,
        tier: &GlobalRevocationTier,
        sequence: u64,
        nodes: impl IntoIterator<Item = &'a ClusterRevocationNode>,
        now: UnixMillis,
    ) -> Result<(), ClusterDrillError> {
        if tier.authority_id() != self.authority
            || self
                .witness
                .is_some_and(|(seq, hash)| tier.prefix(seq) != Some(hash))
        {
            return Err(ClusterDrillError::History);
        }
        let kill = tier
            .drill_entry(sequence)
            .ok_or(ClusterDrillError::History)?;
        let digest = tier.prefix(sequence).ok_or(ClusterDrillError::History)?;
        let origin = self
            .origins
            .get(&kill.origin_cluster)
            .ok_or(ClusterDrillError::Membership)?;
        if self.clock_floor.is_some_and(|floor| now < floor)
            || kill.issued_at > now
            || origin
                .last
                .is_some_and(|(seq, issued)| sequence <= seq || kill.issued_at <= issued)
        {
            return Err(ClusterDrillError::Chronology);
        }

        let mut observed = BTreeMap::new();
        for node in nodes {
            let name = node.cluster_id();
            if !self.origins.contains_key(name) || observed.insert(name, node).is_some() {
                return Err(ClusterDrillError::Membership);
            }
        }
        let latencies = self
            .origins
            .keys()
            .filter(|name| **name != kill.origin_cluster)
            .map(|name| {
                observed
                    .get(name.as_str())
                    .filter(|n| n.matches_history(tier) && n.is_listed(&kill.target))
                    .and_then(|n| n.applied_at(sequence))
                    .filter(|at| *at >= kill.issued_at && *at <= now)
                    .map_or(NOT_APPLIED_LATENCY_MS, |at| at.0.abs_diff(kill.issued_at.0))
            })
            .collect();
        let origin = self
            .origins
            .get_mut(&kill.origin_cluster)
            .ok_or(ClusterDrillError::Membership)?;
        origin.expire(now);
        if origin.rounds.len() >= MAX_DRILL_SAMPLES {
            return Err(ClusterDrillError::Capacity);
        }
        origin.rounds.push_back(Round {
            issued: kill.issued_at,
            latencies,
        });
        origin.last = Some((sequence, kill.issued_at));
        self.clock_floor = Some(now);
        if self.witness.is_none_or(|(seq, _)| sequence > seq) {
            self.witness = Some((sequence, digest));
        }
        Ok(())
    }

    /// Report the full rolling window. A healthy origin cannot hide the
    /// absence of another. No data or a clock that predates a previous
    /// report or accepted collection yields no report.
    pub fn report(&mut self, now: UnixMillis) -> Option<ClusterDrillReport> {
        if self.clock_floor.is_some_and(|floor| now < floor) {
            return None;
        }
        self.clock_floor = Some(now);
        let mut continuous = true;
        let mut drills = 0usize;
        let mut values = Vec::new();
        for origin in self.origins.values_mut() {
            origin.expire(now);
            let rounds = &origin.rounds;
            continuous &= rounds
                .back()
                .is_some_and(|r| r.issued <= now && now.since(r.issued) <= DRILL_STALENESS_LIMIT)
                && rounds
                    .iter()
                    .zip(rounds.iter().skip(1))
                    .all(|(a, b)| b.issued.since(a.issued) <= CROSS_CLUSTER_DRILL_INTERVAL);
            drills = drills.saturating_add(rounds.len());
            for round in rounds {
                values.extend_from_slice(&round.latencies);
            }
        }
        values.sort_unstable();
        let max_ms = *values.last()?;
        Some(ClusterDrillReport {
            drills,
            pairs: values.len(),
            missing: values
                .iter()
                .filter(|v| **v == NOT_APPLIED_LATENCY_MS)
                .count(),
            p50_ms: percentile(&values, 50),
            p95_ms: percentile(&values, 95),
            p99_ms: percentile(&values, 99),
            max_ms,
            continuous,
            passes_five_second_target: continuous
                && u128::from(max_ms) <= MAX_GLOBAL_KILL_PROPAGATION.as_millis(),
        })
    }
}
