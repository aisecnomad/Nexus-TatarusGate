//! Valkey volatile replay cache failover cutoff and single-record erasable
//! subject-to-person directory (`DEP-092`, `DEP-093`, `DEP-153`, `CMP-067`).

use std::collections::BTreeMap;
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
}

impl ReplayCacheError {
    /// HTTP status code associated with this error (`DEP-092` -> 503 on outage).
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Unavailable503 => 503,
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
///   proof created before `rebuilt_at` is refused (`DEP-093`).
#[derive(Debug)]
pub struct VolatileReplayCache {
    reachable: bool,
    rebuilt_at: UnixMillis,
    seen: BTreeMap<Sha256Digest, UnixMillis>,
}

impl VolatileReplayCache {
    /// Creates a healthy replay cache initialized at `started_at`.
    #[must_use]
    pub const fn new(started_at: UnixMillis) -> Self {
        Self {
            reachable: true,
            rebuilt_at: started_at,
            seen: BTreeMap::new(),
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

    /// Checks and records `proof_digest` fail-closed (`DEP-092`, `DEP-093`, `DEP-153`).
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
        // Evict expired entries lazily before inserting.
        self.seen.retain(|_, exp| exp.0 > now.0);
        if self.seen.contains_key(&proof_digest) {
            return Err(ReplayCacheError::ReplayDetected);
        }
        if self.seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
            return Err(ReplayCacheError::Unavailable503);
        }
        self.seen.insert(proof_digest, proof_expires_at);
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
