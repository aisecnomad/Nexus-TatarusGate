//! Valkey volatile replay cache failover cutoff and single-record erasable
//! subject-to-person directory (`DEP-092`, `DEP-093`, `DEP-153`, `CMP-067`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tatarus_core::freshness::FreshnessPolicy;
use tatarus_core::{PersonId, Sha256Digest, SpiffeId, Subject, UnixMillis};
use thiserror::Error;

/// Deadline for calls to the Valkey security/replay instance (`DEP-153`): 10 ms.
pub const VALKEY_DEADLINE: Duration = Duration::from_millis(10);

/// Maximum lifetime allowed between replay-proof creation and expiration (`NTG-SWARM-025`).
pub const MAX_REPLAY_PROOF_TTL: Duration = Duration::from_secs(300);

/// Maximum positive clock skew tolerated on replay-proof creation timestamps (`NTG-SWARM-025`):
/// the skew of [`REPLAY_PROOF_FRESHNESS`].
pub const MAX_REPLAY_CLOCK_SKEW: Duration = REPLAY_PROOF_FRESHNESS.max_skew_ahead();

/// The clock rule the cache judges a proof's creation and expiry by (CR-18):
/// one second ahead, the in-cluster default, and no leeway on expiry.
///
/// The cache is the backstop behind the proof's verifier, which holds a
/// workload's exchange proof to 500 ms (`tatarus_exchange_proof::PROOF_FRESHNESS`),
/// so one second never refuses a proof the verifier took. The skew is not
/// only a bound on how long an entry is held: a proof dated `skew` ahead can
/// be accepted `skew` before its creation time, so the failover guard must
/// refuse every proof created less than `skew` after a rebuild (see
/// [`VolatileReplayCache::check_and_record`]). The wider the skew, the longer
/// every new proof is refused after a failover; it was 30 s until a review
/// showed a forward-dated proof replayed across a rebuild.
pub const REPLAY_PROOF_FRESHNESS: FreshnessPolicy = FreshnessPolicy::DEFAULT;

/// Hard upper bound on live entries tracked by [`VolatileReplayCache`] (`NTG-SWARM-025`).
pub const MAX_REPLAY_CACHE_ENTRIES: usize = 65_536;

/// Live entries one enrolled workload may hold in [`VolatileReplayCache`] at a
/// time: a sixteenth of [`MAX_REPLAY_CACHE_ENTRIES`], 4,096 (`CCA-056`).
///
/// Proofs live up to [`MAX_REPLAY_PROOF_TTL`], so one workload presenting
/// distinct valid proofs at about 220 per second held the whole cache and every
/// other workload's exchange was refused with `503`. With this quota a workload
/// that floods the cache refuses only itself, with `429`; an honest workload
/// reaches it at about 14 distinct proofs per second sustained for a whole
/// proof lifetime.
pub const MAX_REPLAY_ENTRIES_PER_WORKLOAD: usize = MAX_REPLAY_CACHE_ENTRIES / 16;

/// Live entries a workload may hold and still count as light: a sixty-fourth of
/// [`MAX_REPLAY_CACHE_ENTRIES`], 1,024 (`CCA-056`). Once the cache is inside its
/// last [`REPLAY_RESERVED_ENTRIES`], a workload holding this many is refused
/// with `429` whatever its quota, so heavy workloads, honest or not, cannot take
/// the last slots from light ones however many of them there are.
pub const REPLAY_FAIR_SHARE_ENTRIES: usize = MAX_REPLAY_CACHE_ENTRIES / 64;

/// Entries at the top of [`MAX_REPLAY_CACHE_ENTRIES`] that only workloads under
/// [`REPLAY_FAIR_SHARE_ENTRIES`] may fill: a quarter of the cache, 16,384, room
/// for at least sixteen light workloads at their full share (`CCA-056`).
pub const REPLAY_RESERVED_ENTRIES: usize = MAX_REPLAY_CACHE_ENTRIES / 4;

/// Live entries at which the reserve begins.
const REPLAY_RESERVE_FLOOR: usize = MAX_REPLAY_CACHE_ENTRIES - REPLAY_RESERVED_ENTRIES;

const _: () = {
    assert!(MAX_REPLAY_ENTRIES_PER_WORKLOAD * 16 == MAX_REPLAY_CACHE_ENTRIES);
    assert!(REPLAY_FAIR_SHARE_ENTRIES * 64 == MAX_REPLAY_CACHE_ENTRIES);
    assert!(REPLAY_RESERVED_ENTRIES * 4 == MAX_REPLAY_CACHE_ENTRIES);
    assert!(REPLAY_FAIR_SHARE_ENTRIES < MAX_REPLAY_ENTRIES_PER_WORKLOAD);
    assert!(REPLAY_RESERVED_ENTRIES >= 16 * REPLAY_FAIR_SHARE_ENTRIES);
    assert!(REPLAY_RESERVE_FLOOR + REPLAY_RESERVED_ENTRIES == MAX_REPLAY_CACHE_ENTRIES);
};

/// Errors returned by [`VolatileReplayCache::check_and_record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ReplayCacheError {
    /// Replay cache is unreachable or exceeded its 10 ms deadline (`DEP-092`, `DEP-153` -> HTTP 503).
    #[error("replay cache unavailable or timed out (HTTP 503, DEP-092)")]
    Unavailable503,
    /// Proof was created BEFORE the last replay-cache failover/rebuild (`DEP-093`).
    #[error("proof predates replay-cache failover/rebuild cutoff (DEP-093)")]
    PredatesFailoverRebuild,
    /// Proof digest was already observed within its validity window.
    #[error("replay detected")]
    ReplayDetected,
    /// Proof is already expired (`proof_expires_at <= now`).
    #[error("proof is expired")]
    ExpiredProof,
    /// Proof timestamps are inverted, far in the future, or exceed [`MAX_REPLAY_PROOF_TTL`].
    #[error("proof validity window is malformed, skewed, or exceeds maximum TTL")]
    InvalidProofWindow,
    /// The presenting workload already holds [`MAX_REPLAY_ENTRIES_PER_WORKLOAD`]
    /// live entries, or holds [`REPLAY_FAIR_SHARE_ENTRIES`] while the cache is
    /// inside the [`REPLAY_RESERVED_ENTRIES`] kept for lighter workloads
    /// live entries; other workloads are unaffected (`CCA-056` -> HTTP 429).
    #[error("workload holds its share of live replay-cache entries (HTTP 429, CCA-056)")]
    WorkloadQuotaExhausted,
}

impl ReplayCacheError {
    /// HTTP status code associated with this error (`DEP-092` -> 503 on outage).
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Unavailable503 => 503,
            Self::WorkloadQuotaExhausted => 429,
            Self::PredatesFailoverRebuild
            | Self::ReplayDetected
            | Self::ExpiredProof
            | Self::InvalidProofWindow => 401,
        }
    }
}

/// Fail-closed volatile replay cache (`DEP-092`, `DEP-093`, `DEP-153`).
///
/// - When unreachable or slower than 10 ms, refuses every proof with HTTP `503`
///   and NEVER accepts unchecked (`DEP-092`, `DEP-153`).
/// - After any failover or rebuild (`rebuild_after_failover(now)`), clears volatile
///   entries and monotonically advances `rebuilt_at = max(rebuilt_at, now)` so ANY
///   proof created before `rebuilt_at` plus [`REPLAY_PROOF_FRESHNESS`]'s skew is
///   refused: such a proof could have been accepted before the rebuild (`DEP-093`).
/// - Bounds the entries one workload may hold at
///   [`MAX_REPLAY_ENTRIES_PER_WORKLOAD`] beside the global
///   [`MAX_REPLAY_CACHE_ENTRIES`], keeps the last [`REPLAY_RESERVED_ENTRIES`]
///   for workloads under [`REPLAY_FAIR_SHARE_ENTRIES`], and evicts expired
///   entries in expiry order, so flooding workloads are refused alone, light
///   ones keep exchanging beside them, and a call costs the eviction of what has
///   expired, not a scan of every live entry (`CCA-056`).
#[derive(Debug)]
pub struct VolatileReplayCache {
    reachable: bool,
    rebuilt_at: UnixMillis,
    /// Each live digest and the workload that presented it.
    seen: BTreeMap<Sha256Digest, SpiffeId>,
    /// The same digests ordered by expiry, so eviction pops from the front.
    by_expiry: BTreeSet<(UnixMillis, Sha256Digest)>,
    live_per_workload: BTreeMap<SpiffeId, usize>,
}

impl VolatileReplayCache {
    /// Creates a healthy replay cache initialized at `started_at`.
    #[must_use]
    pub const fn new(started_at: UnixMillis) -> Self {
        Self {
            reachable: true,
            rebuilt_at: started_at,
            seen: BTreeMap::new(),
            by_expiry: BTreeSet::new(),
            live_per_workload: BTreeMap::new(),
        }
    }

    /// Live entries across every workload, after the last eviction.
    #[must_use]
    pub fn live_entries(&self) -> usize {
        self.seen.len()
    }

    /// Live entries `workload` holds, after the last eviction.
    #[must_use]
    pub fn live_entries_for(&self, workload: &SpiffeId) -> usize {
        self.live_per_workload.get(workload).copied().unwrap_or(0)
    }

    /// Drops every entry whose `expires_at <= now`, oldest expiry first.
    fn evict_expired(&mut self, now: UnixMillis) {
        while let Some(&(expires_at, digest)) = self.by_expiry.first() {
            if expires_at.0 > now.0 {
                break;
            }
            self.by_expiry.pop_first();
            if let Some(workload) = self.seen.remove(&digest) {
                self.release_workload_slot(&workload);
            }
        }
    }

    fn release_workload_slot(&mut self, workload: &SpiffeId) {
        if let Some(count) = self.live_per_workload.get_mut(workload) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.live_per_workload.remove(workload);
            }
        }
    }

    /// Marks the volatile instance reachable or unreachable (`DEP-092`).
    pub fn set_reachable(&mut self, reachable: bool) {
        self.reachable = reachable;
    }

    /// Simulates a failover or rebuild of the volatile replay cache (`DEP-093`):
    /// clears prior volatile entries and monotonically advances `rebuilt_at`
    /// so clock rollback cannot reopen pre-rebuild proofs.
    ///
    /// A rebuild says nothing about whether the cache can be reached (`F111-6`). One
    /// that was unreachable stays so, and keeps refusing every proof with `503`, until
    /// [`Self::set_reachable`] is called after a health check has passed.
    pub fn rebuild_after_failover(&mut self, now: UnixMillis) {
        self.seen.clear();
        self.by_expiry.clear();
        self.live_per_workload.clear();
        if now.0 > self.rebuilt_at.0 {
            self.rebuilt_at = now;
        }
    }

    /// Timestamp of the last rebuild/failover cutoff (`DEP-093`).
    #[must_use]
    pub const fn rebuilt_at(&self) -> UnixMillis {
        self.rebuilt_at
    }

    /// Checks and records `proof_digest`, presented by the enrolled `workload`,
    /// fail-closed (`DEP-092`, `DEP-093`, `DEP-153`, `CCA-056`).
    ///
    /// `workload` is the authenticated SVID of the actor whose proof this is, as
    /// the exchange verified it, never a value the request carries.
    ///
    /// # Errors
    /// Returns [`ReplayCacheError`] if unreachable/late (`503`), created before
    /// `rebuilt_at`, malformed/oversized validity window, expired (`proof_expires_at <= now`),
    /// already seen, the workload at its quota or at its fair share inside the
    /// reserve (`429`), or the cache at its global bound (`503`).
    pub fn check_and_record(
        &mut self,
        workload: &SpiffeId,
        proof_digest: Sha256Digest,
        proof_created_at: UnixMillis,
        proof_expires_at: UnixMillis,
        observed_latency: Duration,
        now: UnixMillis,
    ) -> Result<(), ReplayCacheError> {
        if !self.reachable || observed_latency > VALKEY_DEADLINE {
            return Err(ReplayCacheError::Unavailable503);
        }
        if proof_expires_at.0 <= proof_created_at.0
            || REPLAY_PROOF_FRESHNESS.is_not_yet_valid(proof_created_at, now)
            || proof_expires_at.since(proof_created_at) > MAX_REPLAY_PROOF_TTL
        {
            return Err(ReplayCacheError::InvalidProofWindow);
        }
        // A proof is acceptable from `skew` before its creation time, so one
        // created less than `skew` after the rebuild may have been seen
        // before it, in the cache the rebuild cleared (`DEP-093`).
        if proof_created_at
            .minus(REPLAY_PROOF_FRESHNESS.max_skew_ahead())
            .0
            < self.rebuilt_at.0
        {
            return Err(ReplayCacheError::PredatesFailoverRebuild);
        }
        if REPLAY_PROOF_FRESHNESS.is_expired(proof_expires_at, now) {
            return Err(ReplayCacheError::ExpiredProof);
        }
        // Evict what has expired, in expiry order, before deciding.
        self.evict_expired(now);
        if self.seen.contains_key(&proof_digest) {
            return Err(ReplayCacheError::ReplayDetected);
        }
        let held = self.live_entries_for(workload);
        if held >= MAX_REPLAY_ENTRIES_PER_WORKLOAD
            || (held >= REPLAY_FAIR_SHARE_ENTRIES && self.seen.len() >= REPLAY_RESERVE_FLOOR)
        {
            return Err(ReplayCacheError::WorkloadQuotaExhausted);
        }
        if self.seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
            return Err(ReplayCacheError::Unavailable503);
        }
        self.seen.insert(proof_digest, workload.clone());
        self.by_expiry.insert((proof_expires_at, proof_digest));
        let held = self.live_per_workload.entry(workload.clone()).or_insert(0);
        *held = held.saturating_add(1);
        Ok(())
    }
}

/// Single-record erasable mapping from opaque [`Subject`] (`sub`) to [`PersonId`]
/// (`CMP-067`).
///
/// The link exists in exactly one entry; erasing it permanently severs
/// identification from every token, receipt, or telemetry item carrying `sub`.
#[derive(Debug, Default)]
pub struct ErasableSubjectDirectory {
    links: BTreeMap<Subject, PersonId>,
}

impl ErasableSubjectDirectory {
    /// Creates an empty directory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the single mapping `sub -> person` (`CMP-067`).
    pub fn bind(&mut self, sub: Subject, person: PersonId) {
        self.links.insert(sub, person);
    }

    /// Resolves `sub` to its [`PersonId`], returning `None` once erased (`CMP-067`).
    #[must_use]
    pub fn resolve(&self, sub: &Subject) -> Option<&PersonId> {
        self.links.get(sub)
    }

    /// Permanently erases the single record linking `sub` to a person (`CMP-067`).
    pub fn erase(&mut self, sub: &Subject) -> bool {
        self.links.remove(sub).is_some()
    }
}
