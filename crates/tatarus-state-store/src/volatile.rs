//! Valkey volatile replay cache failover cutoff and single-record erasable
//! subject-to-person directory (`DEP-092`, `DEP-093`, `DEP-153`, `CMP-067`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tatarus_core::{PersonId, Sha256Digest, Subject, UnixMillis};
use thiserror::Error;

/// Deadline for calls to the Valkey security/replay instance (`DEP-153`): 10 ms.
pub const VALKEY_DEADLINE: Duration = Duration::from_millis(10);

/// Maximum lifetime allowed between replay-proof creation and expiration (`NTG-SWARM-025`).
pub const MAX_REPLAY_PROOF_TTL: Duration = Duration::from_secs(300);

/// Maximum positive clock skew tolerated on replay-proof creation timestamps (`NTG-SWARM-025`).
pub const MAX_REPLAY_CLOCK_SKEW: Duration = Duration::from_secs(30);

/// Hard upper bound on live entries tracked by [`VolatileReplayCache`] (`NTG-SWARM-025`).
pub const MAX_REPLAY_CACHE_ENTRIES: usize = 65_536;

/// Default maximum live replay entries any single subject/workload may hold so one
/// principal cannot exhaust global cache capacity and fail-close other workloads (`CCA-056`).
pub const MAX_REPLAY_ENTRIES_PER_SUBJECT: usize = 1_024;

/// Errors returned by [`VolatileReplayCache::check_and_record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ReplayCacheError {
    /// Replay cache is unreachable or exceeded its 10 ms deadline (`DEP-092`, `DEP-153` -> HTTP 503).
    #[error("replay cache unavailable or timed out (HTTP 503, DEP-092)")]
    Unavailable503,
    /// Calling subject/workload exhausted its per-subject live proof quota (`CCA-056` -> HTTP 429).
    #[error("per-subject replay cache quota exhausted (HTTP 429, CCA-056)")]
    SubjectQuotaExceeded,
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
}

impl ReplayCacheError {
    /// HTTP status code associated with this error (`DEP-092` -> 503 on outage, `CCA-056` -> 429 on quota).
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Unavailable503 => 503,
            Self::SubjectQuotaExceeded => 429,
            Self::PredatesFailoverRebuild
            | Self::ReplayDetected
            | Self::ExpiredProof
            | Self::InvalidProofWindow => 401,
        }
    }
}

/// Fail-closed volatile replay cache (`DEP-092`, `DEP-093`, `DEP-153`, `CCA-056`).
///
/// - When unreachable or slower than 10 ms, refuses every proof with HTTP `503`
///   and NEVER accepts unchecked (`DEP-092`, `DEP-153`).
/// - After any failover or rebuild (`rebuild_after_failover(now)`), clears volatile
///   entries and monotonically advances `rebuilt_at = max(rebuilt_at, now)` so ANY
///   proof created before `rebuilt_at` is refused (`DEP-093`).
/// - Expires entries in amortized `O(log n)` time via an expiry-ordered index and
///   enforces a per-subject quota so one noisy workload cannot fail-close peers (`CCA-056`).
#[derive(Debug)]
pub struct VolatileReplayCache {
    reachable: bool,
    rebuilt_at: UnixMillis,
    max_entries: usize,
    per_subject_quota: usize,
    seen: BTreeMap<Sha256Digest, (UnixMillis, Option<Subject>)>,
    expiry_index: BTreeSet<(UnixMillis, Sha256Digest)>,
    subject_counts: BTreeMap<Subject, usize>,
}

impl VolatileReplayCache {
    /// Creates a healthy replay cache initialized at `started_at` with default global and
    /// per-subject limits.
    #[must_use]
    pub const fn new(started_at: UnixMillis) -> Self {
        Self::with_quotas(
            started_at,
            MAX_REPLAY_CACHE_ENTRIES,
            MAX_REPLAY_ENTRIES_PER_SUBJECT,
        )
    }

    /// Creates a healthy replay cache with explicit global and per-subject quotas (`CCA-056`).
    #[must_use]
    pub const fn with_quotas(
        started_at: UnixMillis,
        max_entries: usize,
        per_subject_quota: usize,
    ) -> Self {
        Self {
            reachable: true,
            rebuilt_at: started_at,
            max_entries,
            per_subject_quota,
            seen: BTreeMap::new(),
            expiry_index: BTreeSet::new(),
            subject_counts: BTreeMap::new(),
        }
    }

    /// Marks the volatile instance reachable or unreachable (`DEP-092`).
    pub fn set_reachable(&mut self, reachable: bool) {
        self.reachable = reachable;
    }

    /// Simulates a failover or rebuild of the volatile replay cache (`DEP-093`):
    /// clears prior volatile entries and monotonically advances `rebuilt_at`
    /// so clock rollback cannot reopen pre-rebuild proofs.
    pub fn rebuild_after_failover(&mut self, now: UnixMillis) {
        self.seen.clear();
        self.expiry_index.clear();
        self.subject_counts.clear();
        if now.0 > self.rebuilt_at.0 {
            self.rebuilt_at = now;
        }
        self.reachable = true;
    }

    /// Timestamp of the last rebuild/failover cutoff (`DEP-093`).
    #[must_use]
    pub const fn rebuilt_at(&self) -> UnixMillis {
        self.rebuilt_at
    }

    /// Number of currently tracked live entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether the replay cache currently tracks zero entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    fn evict_expired(&mut self, now: UnixMillis) {
        while let Some(&(exp, digest)) = self.expiry_index.first() {
            if exp.0 > now.0 {
                break;
            }
            let _ = self.expiry_index.pop_first();
            if let Some((_, maybe_subject)) = self.seen.remove(&digest)
                && let Some(subject) = maybe_subject
                && let Some(count) = self.subject_counts.get_mut(&subject)
            {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.subject_counts.remove(&subject);
                }
            }
        }
    }

    /// Checks and records `proof_digest` fail-closed without subject attribution
    /// (`DEP-092`, `DEP-093`, `DEP-153`).
    ///
    /// Prefer [`Self::check_and_record_for_subject`] when the authenticated principal is known
    /// so per-subject quotas isolate noisy workloads (`CCA-056`).
    ///
    /// # Errors
    /// Returns [`ReplayCacheError`] if unreachable/late (`503`), created before
    /// `rebuilt_at`, malformed/oversized validity window, expired (`proof_expires_at <= now`),
    /// capacity-exhausted (`503`), or already seen.
    pub fn check_and_record(
        &mut self,
        proof_digest: Sha256Digest,
        proof_created_at: UnixMillis,
        proof_expires_at: UnixMillis,
        observed_latency: Duration,
        now: UnixMillis,
    ) -> Result<(), ReplayCacheError> {
        self.check_and_record_inner(
            None,
            proof_digest,
            proof_created_at,
            proof_expires_at,
            observed_latency,
            now,
        )
    }

    /// Checks and records `proof_digest` under an explicit per-subject quota (`CCA-056`)
    /// so one enrolled workload cannot fill the global cache and cause `503` for other peers.
    ///
    /// # Errors
    /// Returns [`ReplayCacheError::SubjectQuotaExceeded`] (`429`) when `subject` reaches its
    /// per-subject cap, or [`ReplayCacheError`] on outage, replay, expiry, or global exhaustion.
    pub fn check_and_record_for_subject(
        &mut self,
        subject: &Subject,
        proof_digest: Sha256Digest,
        proof_created_at: UnixMillis,
        proof_expires_at: UnixMillis,
        observed_latency: Duration,
        now: UnixMillis,
    ) -> Result<(), ReplayCacheError> {
        self.check_and_record_inner(
            Some(subject),
            proof_digest,
            proof_created_at,
            proof_expires_at,
            observed_latency,
            now,
        )
    }

    fn check_and_record_inner(
        &mut self,
        subject: Option<&Subject>,
        proof_digest: Sha256Digest,
        proof_created_at: UnixMillis,
        proof_expires_at: UnixMillis,
        observed_latency: Duration,
        now: UnixMillis,
    ) -> Result<(), ReplayCacheError> {
        if !self.reachable || observed_latency > VALKEY_DEADLINE {
            return Err(ReplayCacheError::Unavailable503);
        }
        if proof_created_at.0 < self.rebuilt_at.0 {
            return Err(ReplayCacheError::PredatesFailoverRebuild);
        }
        if proof_expires_at.0 <= proof_created_at.0
            || proof_created_at > now.plus(MAX_REPLAY_CLOCK_SKEW)
            || proof_expires_at.since(proof_created_at) > MAX_REPLAY_PROOF_TTL
        {
            return Err(ReplayCacheError::InvalidProofWindow);
        }
        if proof_expires_at.0 <= now.0 {
            return Err(ReplayCacheError::ExpiredProof);
        }
        self.evict_expired(now);
        if self.seen.contains_key(&proof_digest) {
            return Err(ReplayCacheError::ReplayDetected);
        }
        if let Some(sub) = subject {
            let used = self.subject_counts.get(sub).copied().unwrap_or(0);
            if used >= self.per_subject_quota {
                return Err(ReplayCacheError::SubjectQuotaExceeded);
            }
        }
        if self.seen.len() >= self.max_entries {
            return Err(ReplayCacheError::Unavailable503);
        }
        self.seen
            .insert(proof_digest, (proof_expires_at, subject.cloned()));
        self.expiry_index.insert((proof_expires_at, proof_digest));
        if let Some(sub) = subject {
            let count = self.subject_counts.entry(sub.clone()).or_insert(0);
            *count = count.saturating_add(1);
        }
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
