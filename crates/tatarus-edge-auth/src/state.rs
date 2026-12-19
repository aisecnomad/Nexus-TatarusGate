//! What the edge remembers between requests: the DPoP proofs it has seen,
//! and the sessions that have presented one.
//!
//! Both are ports with an in-memory implementation. A deployment with
//! several edge replicas shares them, or a proof replayed at another replica
//! is not seen. While either cannot answer, the gate answers `503` and
//! admits nothing: it does not guess.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use tatarus_core::{KeyId, Sha256Digest, UnixMillis};
use tatarus_crypto::{frame_fields, sha256};

/// The default capacity of the in-memory stores.
pub const DEFAULT_CAPACITY: usize = 1_000_000;

/// The store cannot answer. The gate answers `503` and admits nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the edge's replay or session store cannot answer")]
pub struct StoreUnavailable;

/// The default number of live proofs one key may hold in the in-memory
/// store: about 140 requests a second, sustained, for one client key.
pub const DEFAULT_PROOFS_PER_KEY: usize = 10_000;

/// The most live proofs one authenticated `(issuer, subject)` principal may
/// hold across all of its DPoP keys combined (`CC-SWARM-030`), so that one
/// user minting fresh DPoP keys cannot use up the store. [`MemoryProofReplay::new`]
/// takes this or [`fair_share_per_principal`] of the capacity, whichever is
/// smaller: 10,000 proofs is one principal's share only of a store that holds
/// at least 2,560,000.
pub const DEFAULT_PROOFS_PER_PRINCIPAL: usize = 10_000;

/// How many principals the default per-principal share lets fill the store
/// together before it refuses every proof with `503`, once the capacity is at
/// least `PRINCIPALS_SHARING_CAPACITY * MIN_PROOFS_PER_PRINCIPAL` (16,384).
/// Below that capacity the [`MIN_PROOFS_PER_PRINCIPAL`] floor applies, so
/// fewer principals can fill the store (for example, 16 at capacity 1,000).
/// Below this share, each principal is held to its own limit and answered
/// `429` instead, and the rest are served.
pub const PRINCIPALS_SHARING_CAPACITY: usize = 256;

/// The smallest default per-principal share, so that a tiny store, as tests
/// and a single-user deployment use, still lets a principal send a burst.
pub const MIN_PROOFS_PER_PRINCIPAL: usize = 64;

/// The default per-principal share of a store of `capacity` live proofs:
/// [`DEFAULT_PROOFS_PER_PRINCIPAL`], or [`capacity`](MemoryProofReplay::new)
/// divided by [`PRINCIPALS_SHARING_CAPACITY`] and no less than
/// [`MIN_PROOFS_PER_PRINCIPAL`], whichever is smaller. With the default
/// capacity it is 3,906, about 55 requests a second sustained for one user
/// across all of their keys; a deployment that needs more sets
/// [`MemoryProofReplay::with_per_principal_limit`] and sizes the capacity
/// with it.
#[must_use]
pub const fn fair_share_per_principal(capacity: usize) -> usize {
    let share = capacity / PRINCIPALS_SHARING_CAPACITY;
    let share = if share < MIN_PROOFS_PER_PRINCIPAL {
        MIN_PROOFS_PER_PRINCIPAL
    } else {
        share
    };
    if share < DEFAULT_PROOFS_PER_PRINCIPAL {
        share
    } else {
        DEFAULT_PROOFS_PER_PRINCIPAL
    }
}

/// The default number of live held sessions one key may hold in the in-memory
/// session store, preventing a single key from exhausting global capacity.
pub const DEFAULT_SESSIONS_PER_KEY: usize = 10_000;

/// Why a batch session hold could not be validated or recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionHoldError {
    /// The key already holds as many live sessions as the store allows one key.
    #[error("the key holds the most live sessions the edge store allows")]
    OverQuota,
    /// The session store cannot answer or is globally full of live holds.
    #[error("the edge's session store cannot answer")]
    Unavailable,
}

/// A proof to record: the key that made it, its `jti`, and the span of
/// clock time in which a gate could accept it.
#[derive(Debug, Clone, Copy)]
pub struct SeenProof<'a> {
    /// The RFC 7638 thumbprint of the proof's key.
    pub key: &'a KeyId,
    /// The proof's `jti`.
    pub jti: &'a str,
    /// Optional authenticated `(issuer, subject)` principal owning the access
    /// token bound to this proof (`CC-SWARM-030`).
    pub principal: Option<(&'a str, &'a str)>,
    /// The first moment a gate could accept the proof: its `iat` less the
    /// most a proof may be dated ahead. A store must refuse the proof as
    /// [`ProofUse::PredatesMemory`] if this is before its memory begins,
    /// because a gate may have accepted it then.
    pub accepted_from: UnixMillis,
    /// The last moment a gate could accept the proof; it need not be
    /// remembered after this.
    pub until: UnixMillis,
}

/// What the replay store says about a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofUse {
    /// First use: it is now recorded.
    First,
    /// Seen before inside its window.
    Replayed,
    /// Acceptable before the store's memory begins (a restart, a failover
    /// or a rebuild), so a lost copy may have seen it. The specification
    /// refuses such a proof; the client makes a fresh one.
    PredatesMemory,
    /// The proof's key already holds as many live proofs as the store
    /// allows one key, so that one client cannot fill the store for
    /// everyone. The gate answers `429`.
    OverQuota,
}

/// Remembers DPoP proofs until their window closes.
pub trait ProofReplayStore: Send + Sync {
    /// Non-mutating pre-check of `proof` before mutating or validating
    /// downstream session state. Default implementations return
    /// [`ProofUse::First`] and enforce checks in [`ProofReplayStore::use_proof`].
    ///
    /// # Errors
    /// [`StoreUnavailable`] when the store cannot answer or is full of live
    /// proofs.
    fn check_proof(
        &self,
        _proof: &SeenProof<'_>,
        _now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        Ok(ProofUse::First)
    }

    /// Records `proof` and says whether it was new. Must be atomic: two
    /// concurrent uses of one proof get one [`ProofUse::First`].
    ///
    /// # Errors
    /// [`StoreUnavailable`] when the store cannot answer or is full of live
    /// proofs; the gate then admits nothing.
    fn use_proof(
        &self,
        proof: &SeenProof<'_>,
        now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable>;

    /// Rolls back a proof just recorded by [`ProofReplayStore::use_proof`] if a
    /// subsequent atomic session hold fails concurrently, so a transient `503`
    /// or `429` does not burn the client's valid proof.
    fn release_proof(&self, _proof: &SeenProof<'_>, _now: UnixMillis) {}
}

/// The sessions that have presented a DPoP proof, which may not fall back
/// to a bearer token (IDN-018).
pub trait DpopSessions: Send + Sync {
    /// Records that `session` presented a valid DPoP proof, so that it is
    /// held to DPoP until at least `until`.
    ///
    /// # Errors
    /// [`StoreUnavailable`] when the store cannot answer or is full.
    fn hold(
        &self,
        session: &SessionId,
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), StoreUnavailable>;

    /// Whether `session` is held to DPoP at `now`.
    ///
    /// # Errors
    /// [`StoreUnavailable`] when the store cannot answer.
    fn is_held(&self, session: &SessionId, now: UnixMillis) -> Result<bool, StoreUnavailable>;

    /// Non-mutating validation that `sessions` can be held atomically for
    /// `key` at `now`, checked before mutating the proof replay store.
    ///
    /// # Errors
    /// [`SessionHoldError`] when the store cannot answer, is full, or `key`
    /// has exhausted its per-key quota.
    fn validate_sessions_hold(
        &self,
        _key: &KeyId,
        sessions: &[SessionId],
        now: UnixMillis,
    ) -> Result<(), SessionHoldError> {
        for session in sessions {
            self.is_held(session, now)
                .map_err(|_| SessionHoldError::Unavailable)?;
        }
        Ok(())
    }

    /// Atomically holds every session in `sessions` for `key` until at least
    /// `until`. Either all sessions are held or none are modified.
    ///
    /// # Errors
    /// [`SessionHoldError`] when the store cannot answer, is full, or `key`
    /// exceeds its per-key quota.
    fn hold_sessions(
        &self,
        _key: &KeyId,
        sessions: &[SessionId],
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), SessionHoldError> {
        for session in sessions {
            self.hold(session, until, now)
                .map_err(|_| SessionHoldError::Unavailable)?;
        }
        Ok(())
    }
}

/// A session at the edge: the identity provider's session if the token names
/// one (`sid`), else the person and the client. Stored as a digest of those
/// fields, framed, so the store holds no personal data.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(Sha256Digest);

impl SessionId {
    /// The session of a token with this issuer and `sid`.
    #[must_use]
    pub fn of_sid(issuer: &str, sid: &str) -> Self {
        Self(sha256(&frame_fields(&[
            b"tatarusgate/edge/session/sid/v1",
            issuer.as_bytes(),
            sid.as_bytes(),
        ])))
    }

    /// The session of a token without `sid`: its issuer, subject and client.
    #[must_use]
    pub fn of_subject(issuer: &str, subject: &str, client_id: &str) -> Self {
        Self(sha256(&frame_fields(&[
            b"tatarusgate/edge/session/subject/v1",
            issuer.as_bytes(),
            subject.as_bytes(),
            client_id.as_bytes(),
        ])))
    }

    /// The digest that identifies the session.
    #[must_use]
    pub fn digest(&self) -> &Sha256Digest {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The digest is not printed: without `sid` it is an unkeyed hash of
        // the subject, which a guess of the subject would confirm.
        f.write_str("SessionId(..)")
    }
}

impl<T: ProofReplayStore + ?Sized> ProofReplayStore for &T {
    fn check_proof(
        &self,
        proof: &SeenProof<'_>,
        now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        (**self).check_proof(proof, now)
    }

    fn use_proof(
        &self,
        proof: &SeenProof<'_>,
        now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        (**self).use_proof(proof, now)
    }

    fn release_proof(&self, proof: &SeenProof<'_>, now: UnixMillis) {
        (**self).release_proof(proof, now);
    }
}

impl<T: ProofReplayStore + ?Sized> ProofReplayStore for Arc<T> {
    fn check_proof(
        &self,
        proof: &SeenProof<'_>,
        now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        (**self).check_proof(proof, now)
    }

    fn use_proof(
        &self,
        proof: &SeenProof<'_>,
        now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        (**self).use_proof(proof, now)
    }

    fn release_proof(&self, proof: &SeenProof<'_>, now: UnixMillis) {
        (**self).release_proof(proof, now);
    }
}

impl<T: DpopSessions + ?Sized> DpopSessions for &T {
    fn hold(
        &self,
        session: &SessionId,
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), StoreUnavailable> {
        (**self).hold(session, until, now)
    }

    fn is_held(&self, session: &SessionId, now: UnixMillis) -> Result<bool, StoreUnavailable> {
        (**self).is_held(session, now)
    }

    fn validate_sessions_hold(
        &self,
        key: &KeyId,
        sessions: &[SessionId],
        now: UnixMillis,
    ) -> Result<(), SessionHoldError> {
        (**self).validate_sessions_hold(key, sessions, now)
    }

    fn hold_sessions(
        &self,
        key: &KeyId,
        sessions: &[SessionId],
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), SessionHoldError> {
        (**self).hold_sessions(key, sessions, until, now)
    }
}

impl<T: DpopSessions + ?Sized> DpopSessions for Arc<T> {
    fn hold(
        &self,
        session: &SessionId,
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), StoreUnavailable> {
        (**self).hold(session, until, now)
    }

    fn is_held(&self, session: &SessionId, now: UnixMillis) -> Result<bool, StoreUnavailable> {
        (**self).is_held(session, now)
    }

    fn validate_sessions_hold(
        &self,
        key: &KeyId,
        sessions: &[SessionId],
        now: UnixMillis,
    ) -> Result<(), SessionHoldError> {
        (**self).validate_sessions_hold(key, sessions, now)
    }

    fn hold_sessions(
        &self,
        key: &KeyId,
        sessions: &[SessionId],
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), SessionHoldError> {
        (**self).hold_sessions(key, sessions, until, now)
    }
}

/// Proofs in memory, bounded in all, per key, and per authenticated principal.
/// Its memory begins when it is made: a proof acceptable earlier is [`ProofUse::PredatesMemory`].
pub struct MemoryProofReplay {
    state: Mutex<ReplayState>,
    capacity: usize,
    per_key: usize,
    per_principal: usize,
    memory_since: UnixMillis,
}

#[derive(Clone, Copy)]
struct SeenProofEntry {
    until: UnixMillis,
    key: Sha256Digest,
    principal: Option<Sha256Digest>,
}

#[derive(Default)]
struct ReplayState {
    /// Each proof, by the digest of its key and `jti`.
    seen: HashMap<Sha256Digest, SeenProofEntry>,
    /// How many remembered proofs each key holds.
    per_key: HashMap<Sha256Digest, usize>,
    /// How many remembered proofs each authenticated `(issuer, subject)` holds (`CC-SWARM-030`).
    per_principal: HashMap<Sha256Digest, usize>,
    /// When expired proofs were last swept out.
    last_sweep: Option<UnixMillis>,
}

/// How often a store that is full may sweep, so that requests against a
/// full store do not each walk every entry under the lock.
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

impl ReplayState {
    fn sweep(&mut self, now: UnixMillis) {
        if self
            .last_sweep
            .is_some_and(|last| now < last.plus(SWEEP_INTERVAL))
        {
            return;
        }
        self.last_sweep = Some(now);
        let per_key = &mut self.per_key;
        let per_principal = &mut self.per_principal;
        self.seen.retain(|_, entry| {
            let live = entry.until >= now;
            if !live {
                if let Some(count) = per_key.get_mut(&entry.key) {
                    *count = count.saturating_sub(1);
                }
                if let Some(principal) = &entry.principal
                    && let Some(count) = per_principal.get_mut(principal)
                {
                    *count = count.saturating_sub(1);
                }
            }
            live
        });
        per_key.retain(|_, count| *count > 0);
        per_principal.retain(|_, count| *count > 0);
    }

    /// Forgets the proof `id` together with its share of its key's and its
    /// principal's quotas, in one step, so that no count is left naming a
    /// proof the store no longer holds.
    fn forget(&mut self, id: &Sha256Digest) {
        let Some(entry) = self.seen.remove(id) else {
            return;
        };
        release_one(&mut self.per_key, &entry.key);
        if let Some(principal) = &entry.principal {
            release_one(&mut self.per_principal, principal);
        }
    }
}

/// Takes one proof off `owner`'s count, and the count away when it reaches
/// zero.
fn release_one(counts: &mut HashMap<Sha256Digest, usize>, owner: &Sha256Digest) {
    if let Some(count) = counts.get_mut(owner) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(owner);
        }
    }
}

impl MemoryProofReplay {
    /// A store that holds at most `capacity` live proofs, at most
    /// [`DEFAULT_PROOFS_PER_KEY`] of them from one key, at most
    /// [`fair_share_per_principal`]`(capacity)` from one principal, and
    /// remembers every proof acceptable from `memory_since` on, the moment it
    /// is made.
    ///
    /// The per-principal share follows the capacity so that for any store of
    /// at least `PRINCIPALS_SHARING_CAPACITY * MIN_PROOFS_PER_PRINCIPAL`
    /// (16,384) entries, fewer than [`PRINCIPALS_SHARING_CAPACITY`] principals
    /// at their share cannot fill the store and turn every other principal's
    /// proof into `503`: a principal at its share is answered `429` and the
    /// store keeps serving the rest. Smaller stores keep the
    /// [`MIN_PROOFS_PER_PRINCIPAL`] burst floor.
    #[must_use]
    pub fn new(capacity: usize, memory_since: UnixMillis) -> Self {
        Self {
            state: Mutex::new(ReplayState::default()),
            capacity,
            per_key: DEFAULT_PROOFS_PER_KEY,
            per_principal: fair_share_per_principal(capacity),
            memory_since,
        }
    }

    /// The same store with at most `per_key` live proofs from one key.
    #[must_use]
    pub fn with_per_key_limit(mut self, per_key: usize) -> Self {
        self.per_key = per_key;
        self
    }

    /// The same store with at most `per_principal` live proofs from one
    /// `(issuer, subject)` principal across all keys (`CC-SWARM-030`).
    #[must_use]
    pub fn with_per_principal_limit(mut self, per_principal: usize) -> Self {
        self.per_principal = per_principal;
        self
    }

    /// How many proofs are held, expired ones included until the next sweep.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .seen
            .len()
    }

    /// Whether no proof is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for MemoryProofReplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The proofs themselves are not printed, and the lock is not taken.
        f.debug_struct("MemoryProofReplay")
            .field("capacity", &self.capacity)
            .field("per_key", &self.per_key)
            .field("per_principal", &self.per_principal)
            .field("memory_since", &self.memory_since)
            .finish_non_exhaustive()
    }
}

fn proof_digests(proof: &SeenProof<'_>) -> (Sha256Digest, Sha256Digest, Option<Sha256Digest>) {
    let key = sha256(&frame_fields(&[
        b"tatarusgate/edge/dpop-replay/key/v1",
        proof.key.as_str().as_bytes(),
    ]));
    let id = sha256(&frame_fields(&[
        b"tatarusgate/edge/dpop-replay/v1",
        proof.key.as_str().as_bytes(),
        proof.jti.as_bytes(),
    ]));
    let principal = proof.principal.map(|(issuer, subject)| {
        sha256(&frame_fields(&[
            b"tatarusgate/edge/dpop-replay/principal/v1",
            issuer.as_bytes(),
            subject.as_bytes(),
        ]))
    });
    (key, id, principal)
}

impl ProofReplayStore for MemoryProofReplay {
    fn check_proof(
        &self,
        proof: &SeenProof<'_>,
        now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        if proof.accepted_from < self.memory_since {
            return Ok(ProofUse::PredatesMemory);
        }
        let (key, id, principal) = proof_digests(proof);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match state.seen.get(&id).copied() {
            Some(existing) if existing.until >= now => return Ok(ProofUse::Replayed),
            // Its window has closed, so it refuses nothing: it is dropped, as
            // a sweep would drop it, and the proof is weighed below as new,
            // against the quotas of whoever presents it now.
            Some(_) => state.forget(&id),
            None => {}
        }
        if self.per_key == 0 || (principal.is_some() && self.per_principal == 0) {
            return Ok(ProofUse::OverQuota);
        }
        let key_held = |s: &ReplayState| s.per_key.get(&key).copied().unwrap_or(0);
        let principal_over = |s: &ReplayState| {
            principal.is_some_and(|p| {
                s.per_principal.get(&p).copied().unwrap_or(0) >= self.per_principal
            })
        };
        if state.seen.len() >= self.capacity
            || key_held(&state) >= self.per_key
            || principal_over(&state)
        {
            state.sweep(now);
        }
        if key_held(&state) >= self.per_key || principal_over(&state) {
            return Ok(ProofUse::OverQuota);
        }
        if state.seen.len() >= self.capacity {
            return Err(StoreUnavailable);
        }
        Ok(ProofUse::First)
    }

    fn use_proof(
        &self,
        proof: &SeenProof<'_>,
        now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        if proof.accepted_from < self.memory_since {
            return Ok(ProofUse::PredatesMemory);
        }
        let (key, id, principal) = proof_digests(proof);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = state.seen.get(&id).copied() {
            if existing.until >= now {
                return Ok(ProofUse::Replayed);
            }
            // Its window has closed, so it refuses nothing. It is forgotten,
            // with its share of its key's and its principal's quotas, before
            // the proof is weighed below as new against whoever presents it
            // now. Replacing it in place under another principal, and then
            // refusing that principal, would leave the entry naming the
            // first principal after its count had been taken down once: the
            // next sweep would take it down again, and that principal could
            // then hold more live proofs than its share.
            state.forget(&id);
        }
        if self.per_key == 0 || (principal.is_some() && self.per_principal == 0) {
            return Ok(ProofUse::OverQuota);
        }
        let key_held = |s: &ReplayState| s.per_key.get(&key).copied().unwrap_or(0);
        let principal_over = |s: &ReplayState| {
            principal.is_some_and(|p| {
                s.per_principal.get(&p).copied().unwrap_or(0) >= self.per_principal
            })
        };
        if state.seen.len() >= self.capacity
            || key_held(&state) >= self.per_key
            || principal_over(&state)
        {
            state.sweep(now);
        }
        if key_held(&state) >= self.per_key || principal_over(&state) {
            return Ok(ProofUse::OverQuota);
        }
        if state.seen.len() >= self.capacity {
            // Full of live proofs: refusing is the only answer that does
            // not let a replay through.
            return Err(StoreUnavailable);
        }
        state.seen.insert(
            id,
            SeenProofEntry {
                until: proof.until,
                key,
                principal,
            },
        );
        let count = state.per_key.entry(key).or_insert(0);
        *count = count.saturating_add(1);
        if let Some(p) = principal {
            let p_count = state.per_principal.entry(p).or_insert(0);
            *p_count = p_count.saturating_add(1);
        }
        Ok(ProofUse::First)
    }

    fn release_proof(&self, proof: &SeenProof<'_>, _now: UnixMillis) {
        let (_key, id, _principal) = proof_digests(proof);
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .forget(&id);
    }
}

/// Session holds in memory, bounded globally and per key, with throttled
/// expired-entry sweeps and optional post-restart fail-closed guard (`CCA-028`).
pub struct MemoryDpopSessions {
    state: Mutex<SessionsState>,
    capacity: usize,
    per_key: usize,
    restart_guard: Option<(UnixMillis, std::time::Duration)>,
}

#[derive(Default)]
struct SessionsState {
    held: HashMap<SessionId, (UnixMillis, Option<Sha256Digest>)>,
    per_key: HashMap<Sha256Digest, usize>,
    unkeyed_count: usize,
    last_sweep: Option<UnixMillis>,
}

fn session_key_digest(key: &KeyId) -> Sha256Digest {
    sha256(&frame_fields(&[
        b"tatarusgate/edge/dpop-sessions/key/v1",
        key.as_str().as_bytes(),
    ]))
}

fn dedup_sessions(sessions: &[SessionId]) -> Vec<SessionId> {
    let mut unique = Vec::with_capacity(sessions.len());
    for session in sessions {
        if !unique.contains(session) {
            unique.push(*session);
        }
    }
    unique
}

impl SessionsState {
    fn sweep(&mut self, now: UnixMillis) {
        if self
            .last_sweep
            .is_some_and(|last| now < last.plus(SWEEP_INTERVAL))
        {
            return;
        }
        self.last_sweep = Some(now);
        let per_key = &mut self.per_key;
        let unkeyed_count = &mut self.unkeyed_count;
        self.held.retain(|_, (until, owner)| {
            let live = *until >= now;
            if !live {
                match owner {
                    Some(key) => {
                        if let Some(count) = per_key.get_mut(key) {
                            *count = count.saturating_sub(1);
                        }
                    }
                    None => {
                        *unkeyed_count = unkeyed_count.saturating_sub(1);
                    }
                }
            }
            live
        });
        per_key.retain(|_, count| *count > 0);
    }

    fn decrement_owner(&mut self, owner: Option<Sha256Digest>) {
        match owner {
            Some(key) => {
                if let Some(count) = self.per_key.get_mut(&key) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.per_key.remove(&key);
                    }
                }
            }
            None => {
                self.unkeyed_count = self.unkeyed_count.saturating_sub(1);
            }
        }
    }

    fn increment_owner(&mut self, owner: Option<Sha256Digest>) {
        match owner {
            Some(key) => {
                let count = self.per_key.entry(key).or_insert(0);
                *count = count.saturating_add(1);
            }
            None => {
                self.unkeyed_count = self.unkeyed_count.saturating_add(1);
            }
        }
    }

    fn needed_slots(
        &self,
        owner: Option<Sha256Digest>,
        unique: &[SessionId],
        now: UnixMillis,
    ) -> (usize, usize) {
        let mut needed_global = 0_usize;
        let mut needed_owner = 0_usize;
        for session in unique {
            match self.held.get(session) {
                None => {
                    needed_global = needed_global.saturating_add(1);
                    if owner.is_some() {
                        needed_owner = needed_owner.saturating_add(1);
                    }
                }
                Some((existing_until, old_owner)) => {
                    if *existing_until < now && owner.is_some() && *old_owner != owner {
                        needed_owner = needed_owner.saturating_add(1);
                    }
                }
            }
        }
        (needed_global, needed_owner)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_holds(
        &mut self,
        owner: Option<Sha256Digest>,
        unique: &[SessionId],
        until: UnixMillis,
        now: UnixMillis,
        capacity: usize,
        per_key: usize,
        mutate: bool,
    ) -> Result<(), SessionHoldError> {
        if owner.is_some() && per_key == 0 {
            return Err(SessionHoldError::OverQuota);
        }
        let (mut needed_global, mut needed_owner) = self.needed_slots(owner, unique, now);
        let mut current_owner = owner
            .as_ref()
            .map_or(0, |key| self.per_key.get(key).copied().unwrap_or(0));
        let over_quota = owner.is_some() && current_owner.saturating_add(needed_owner) > per_key;
        let over_capacity = self.held.len().saturating_add(needed_global) > capacity;
        if over_quota || over_capacity {
            self.sweep(now);
            (needed_global, needed_owner) = self.needed_slots(owner, unique, now);
            current_owner = owner
                .as_ref()
                .map_or(0, |key| self.per_key.get(key).copied().unwrap_or(0));
            if owner.is_some() && current_owner.saturating_add(needed_owner) > per_key {
                return Err(SessionHoldError::OverQuota);
            }
            if self.held.len().saturating_add(needed_global) > capacity {
                return Err(SessionHoldError::Unavailable);
            }
        }
        if !mutate {
            return Ok(());
        }
        for session in unique {
            match self.held.get_mut(session) {
                Some((existing_until, _)) if *existing_until >= now => {
                    // A live hold only ever lengthens.
                    *existing_until = (*existing_until).max(until);
                }
                Some((existing_until, old_owner)) => {
                    let prev = *old_owner;
                    *existing_until = until;
                    *old_owner = owner;
                    if prev != owner {
                        self.decrement_owner(prev);
                        self.increment_owner(owner);
                    }
                }
                None => {
                    self.held.insert(*session, (until, owner));
                    self.increment_owner(owner);
                }
            }
        }
        Ok(())
    }
}

impl MemoryDpopSessions {
    /// A store that holds at most `capacity` live sessions, and at most
    /// [`DEFAULT_SESSIONS_PER_KEY`] attributed to any one key.
    ///
    /// Production deployments running an in-memory session store should prefer
    /// [`Self::with_restart_guard`] seeded with startup time and
    /// `EdgeConfig::session_hold()` so unknown bearer requests fail closed after
    /// restart (`CCA-028`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(SessionsState::default()),
            capacity,
            per_key: DEFAULT_SESSIONS_PER_KEY,
            restart_guard: None,
        }
    }

    /// A store with a fail-closed restart guard (`CCA-028`): for any session not yet
    /// observed since `memory_since`, [`DpopSessions::is_held`] returns
    /// `Err(StoreUnavailable)` (HTTP `503`) until `now >= memory_since + hold_window`,
    /// preventing bearer downgrade after an in-memory restart.
    ///
    /// A zero `hold_window` is clamped to 1 second so the guard can never silently
    /// behave as a no-op.
    #[must_use]
    pub fn with_restart_guard(
        capacity: usize,
        memory_since: UnixMillis,
        hold_window: std::time::Duration,
    ) -> Self {
        let effective_window = if hold_window.is_zero() {
            std::time::Duration::from_secs(1)
        } else {
            hold_window
        };
        Self {
            state: Mutex::new(SessionsState::default()),
            capacity,
            per_key: DEFAULT_SESSIONS_PER_KEY,
            restart_guard: Some((memory_since, effective_window)),
        }
    }

    /// The same store with at most `per_key` live held sessions attributed
    /// to any one key.
    #[must_use]
    pub fn with_per_key_limit(mut self, per_key: usize) -> Self {
        self.per_key = per_key;
        self
    }

    /// How many sessions are held, expired ones included until the next
    /// sweep.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .held
            .len()
    }

    /// Whether no session is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for MemoryDpopSessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The sessions themselves are not printed, and the lock is not taken.
        f.debug_struct("MemoryDpopSessions")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl Default for MemoryDpopSessions {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl DpopSessions for MemoryDpopSessions {
    fn hold(
        &self,
        session: &SessionId,
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), StoreUnavailable> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .apply_holds(
                None,
                &[*session],
                until,
                now,
                self.capacity,
                self.per_key,
                true,
            )
            .map_err(|_| StoreUnavailable)
    }

    fn is_held(&self, session: &SessionId, now: UnixMillis) -> Result<bool, StoreUnavailable> {
        let held = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .held
            .get(session)
            .is_some_and(|(until, _)| *until >= now);
        if held {
            return Ok(true);
        }
        if let Some((memory_since, hold_window)) = self.restart_guard
            && now < memory_since.plus(hold_window)
        {
            return Err(StoreUnavailable);
        }
        Ok(false)
    }

    fn validate_sessions_hold(
        &self,
        key: &KeyId,
        sessions: &[SessionId],
        now: UnixMillis,
    ) -> Result<(), SessionHoldError> {
        let unique = dedup_sessions(sessions);
        let owner = Some(session_key_digest(key));
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.apply_holds(owner, &unique, now, now, self.capacity, self.per_key, false)
    }

    fn hold_sessions(
        &self,
        key: &KeyId,
        sessions: &[SessionId],
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), SessionHoldError> {
        let unique = dedup_sessions(sessions);
        let owner = Some(session_key_digest(key));
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.apply_holds(
            owner,
            &unique,
            until,
            now,
            self.capacity,
            self.per_key,
            true,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn key(n: u8) -> KeyId {
        KeyId::parse(&format!("{n:0>43}")).unwrap()
    }

    fn at(secs: i64) -> UnixMillis {
        UnixMillis::from_secs(secs)
    }

    /// A proof made at `issued`, acceptable from 10 s before it to 60 s
    /// after it.
    fn proof<'a>(key: &'a KeyId, jti: &'a str, issued: i64) -> SeenProof<'a> {
        SeenProof {
            key,
            jti,
            principal: None,
            accepted_from: at(issued).minus(Duration::from_secs(10)),
            until: at(issued).plus(Duration::from_secs(60)),
        }
    }

    #[test]
    fn a_proof_is_new_once_per_key_and_jti_until_its_window_closes() {
        let store = MemoryProofReplay::new(8, at(990));
        let (a, b) = (key(1), key(2));
        assert!(store.is_empty());
        assert_eq!(
            store.use_proof(&proof(&a, "j", 1000), at(1000)),
            Ok(ProofUse::First)
        );
        assert!(!store.is_empty());
        assert_eq!(
            store.use_proof(&proof(&a, "j", 1000), at(1060)),
            Ok(ProofUse::Replayed)
        );
        assert_eq!(
            store.use_proof(&proof(&b, "j", 1000), at(1000)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&proof(&a, "k", 1000), at(1000)),
            Ok(ProofUse::First)
        );
        // Past its window the entry no longer refuses; the gate's own window
        // check refuses such a proof first.
        assert_eq!(
            store.use_proof(&proof(&a, "j", 1000), at(1061)),
            Ok(ProofUse::First)
        );
        assert_eq!(store.len(), 3);
    }

    #[test]
    fn a_proof_acceptable_before_the_memory_began_is_refused() {
        let store = MemoryProofReplay::new(8, at(1000));
        let a = key(1);
        // Made at 1009: a gate could have accepted it from 999 on.
        assert_eq!(
            store.use_proof(&proof(&a, "j", 1009), at(1009)),
            Ok(ProofUse::PredatesMemory)
        );
        assert!(store.is_empty());
        assert_eq!(
            store.use_proof(&proof(&a, "j", 1010), at(1010)),
            Ok(ProofUse::First)
        );
    }

    #[test]
    fn a_full_replay_store_sweeps_then_refuses() {
        let store = MemoryProofReplay::new(2, at(-100));
        let a = key(1);
        assert_eq!(
            store.use_proof(&proof(&a, "1", 0), at(0)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&proof(&a, "2", 0), at(0)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&proof(&a, "3", 0), at(0)),
            Err(StoreUnavailable)
        );
        assert_eq!(store.len(), 2);
        // The sweep at 0 has just run; at 61 the first two have expired and a
        // sweep makes room.
        assert_eq!(
            store.use_proof(&proof(&a, "3", 61), at(61)),
            Ok(ProofUse::First)
        );
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn a_full_store_sweeps_at_most_once_a_second() {
        let store = MemoryProofReplay::new(1, at(-100));
        let a = key(1);
        let ms = UnixMillis;
        let short = SeenProof {
            key: &a,
            jti: "short",
            principal: None,
            accepted_from: ms(0),
            until: ms(5_200),
        };
        assert_eq!(store.use_proof(&short, ms(0)), Ok(ProofUse::First));
        let next = |jti| SeenProof {
            key: &a,
            jti,
            principal: None,
            accepted_from: ms(0),
            until: ms(60_000),
        };
        // Full at 5.0 s: the sweep runs and finds the entry live.
        assert_eq!(
            store.use_proof(&next("b"), ms(5_000)),
            Err(StoreUnavailable)
        );
        // At 5.5 s the entry has expired, but no sweep runs within the second.
        assert_eq!(
            store.use_proof(&next("b"), ms(5_500)),
            Err(StoreUnavailable)
        );
        // At 6.0 s the sweep runs and makes room.
        assert_eq!(store.use_proof(&next("b"), ms(6_000)), Ok(ProofUse::First));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn one_principal_across_many_keys_cannot_take_more_than_its_share() {
        let store = MemoryProofReplay::new(100, at(-100))
            .with_per_key_limit(10)
            .with_per_principal_limit(2);
        let (k1, k2, k3, k_bob) = (key(11), key(12), key(13), key(20));
        let mk = |k, jti, user| SeenProof {
            key: k,
            jti,
            principal: Some(("https://idp.example", user)),
            accepted_from: at(0).minus(Duration::from_secs(10)),
            until: at(0).plus(Duration::from_secs(60)),
        };
        assert_eq!(
            store.use_proof(&mk(&k1, "1", "alice"), at(0)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&mk(&k2, "2", "alice"), at(0)),
            Ok(ProofUse::First)
        );
        // Third fresh key for the same authenticated principal hits OverQuota (429), not 503.
        assert_eq!(
            store.check_proof(&mk(&k3, "3", "alice"), at(0)),
            Ok(ProofUse::OverQuota)
        );
        assert_eq!(
            store.use_proof(&mk(&k3, "3", "alice"), at(0)),
            Ok(ProofUse::OverQuota)
        );
        // Another principal is unaffected.
        assert_eq!(
            store.use_proof(&mk(&k_bob, "1", "bob"), at(0)),
            Ok(ProofUse::First)
        );
    }

    #[test]
    fn the_default_per_principal_share_cannot_fill_the_store_with_few_principals() {
        // Default shares: capped, scaled, and floored.
        assert_eq!(
            fair_share_per_principal(DEFAULT_CAPACITY),
            DEFAULT_CAPACITY / PRINCIPALS_SHARING_CAPACITY
        );
        assert_eq!(
            fair_share_per_principal(PRINCIPALS_SHARING_CAPACITY * DEFAULT_PROOFS_PER_PRINCIPAL),
            DEFAULT_PROOFS_PER_PRINCIPAL
        );
        assert_eq!(
            fair_share_per_principal(usize::MAX),
            DEFAULT_PROOFS_PER_PRINCIPAL
        );
        assert_eq!(fair_share_per_principal(100), MIN_PROOFS_PER_PRINCIPAL);
        assert_eq!(fair_share_per_principal(0), MIN_PROOFS_PER_PRINCIPAL);

        // A store for 256 x 100 proofs: one principal at its default share
        // of 100 is told 429, and the store still has room for everyone
        // else. Before, the default share was 10,000 whatever the capacity,
        // so three principals could fill such a store and every later proof,
        // from anyone, was 503.
        let capacity = PRINCIPALS_SHARING_CAPACITY * 100;
        let store = MemoryProofReplay::new(capacity, at(-100)).with_per_key_limit(usize::MAX);
        assert_eq!(store.per_principal, 100);
        let (k_alice, k_bob) = (key(1), key(2));
        let jtis: Vec<String> = (0..=100).map(|n| format!("jti-{n}")).collect();
        let mk = |k, n: usize, user| SeenProof {
            key: k,
            jti: &jtis[n],
            principal: Some(("https://idp.example", user)),
            accepted_from: at(0).minus(Duration::from_secs(10)),
            until: at(0).plus(Duration::from_secs(60)),
        };
        for n in 0..100 {
            assert_eq!(
                store.use_proof(&mk(&k_alice, n, "alice"), at(0)),
                Ok(ProofUse::First)
            );
        }
        assert_eq!(
            store.use_proof(&mk(&k_alice, 100, "alice"), at(0)),
            Ok(ProofUse::OverQuota)
        );
        assert_eq!(
            store.use_proof(&mk(&k_bob, 0, "bob"), at(0)),
            Ok(ProofUse::First)
        );
        assert_eq!(store.len(), 101);
    }

    #[test]
    fn an_expired_proof_refused_to_another_principal_leaves_every_count_exact() {
        // Review of PR 166: an expired entry presented again under a second
        // principal who is at its share was refused, but kept naming the
        // first principal after that principal's count had been taken down;
        // the next sweep took it down again.
        let store = MemoryProofReplay::new(100, UnixMillis(-100_000))
            .with_per_key_limit(10)
            .with_per_principal_limit(2);
        let (k1, k2, k3, k4) = (key(31), key(32), key(33), key(34));
        let mk = |key, jti, user, until| SeenProof {
            key,
            jti,
            principal: Some(("https://idp.example", user)),
            accepted_from: UnixMillis(0),
            until: UnixMillis(until),
        };
        let ms = UnixMillis;
        // Alice holds a proof that closes at 1.5 s and one that stays live.
        assert_eq!(
            store.use_proof(&mk(&k1, "short", "alice", 1_500), ms(0)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&mk(&k2, "live", "alice", 60_000), ms(0)),
            Ok(ProofUse::First)
        );
        // Bob takes his share; his third proof at 1.0 s sweeps, and nothing
        // has expired yet.
        assert_eq!(
            store.use_proof(&mk(&k3, "1", "bob", 60_000), ms(0)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&mk(&k3, "2", "bob", 60_000), ms(0)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&mk(&k3, "3", "bob", 60_000), ms(1_000)),
            Ok(ProofUse::OverQuota)
        );
        // At 1.6 s Alice's short proof has closed and comes back under Bob,
        // inside the second in which no sweep runs. Bob is at his share.
        let again = mk(&k1, "short", "bob", 60_000);
        assert_eq!(
            store.check_proof(&again, ms(1_600)),
            Ok(ProofUse::OverQuota)
        );
        assert_eq!(store.use_proof(&again, ms(1_600)), Ok(ProofUse::OverQuota));
        assert_eq!(store.len(), 3);
        // Alice now holds one live proof, so she may hold exactly one more,
        // and the sweep her refused proof runs finds nothing to take down.
        assert_eq!(
            store.use_proof(&mk(&k4, "a", "alice", 60_000), ms(2_000)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&mk(&k4, "b", "alice", 60_000), ms(2_000)),
            Ok(ProofUse::OverQuota)
        );
    }

    #[test]
    fn an_expired_proof_presented_again_is_counted_once_against_its_new_holder() {
        let store = MemoryProofReplay::new(100, UnixMillis(-100_000))
            .with_per_key_limit(10)
            .with_per_principal_limit(1);
        let k = key(41);
        let mk = |user, until| SeenProof {
            key: &k,
            jti: "j",
            principal: Some(("https://idp.example", user)),
            accepted_from: UnixMillis(0),
            until: UnixMillis(until),
        };
        assert_eq!(
            store.use_proof(&mk("alice", 1_000), UnixMillis(0)),
            Ok(ProofUse::First)
        );
        // Closed at 1 s; at 2 s it comes back under Bob, who holds nothing.
        assert_eq!(
            store.use_proof(&mk("bob", 60_000), UnixMillis(2_000)),
            Ok(ProofUse::First)
        );
        assert_eq!(store.len(), 1);
        // Alice's share is free again; Bob's is taken.
        let other = |jti, user| SeenProof {
            key: &k,
            jti,
            principal: Some(("https://idp.example", user)),
            accepted_from: UnixMillis(0),
            until: UnixMillis(60_000),
        };
        assert_eq!(
            store.use_proof(&other("x", "alice"), UnixMillis(2_000)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&other("y", "bob"), UnixMillis(2_000)),
            Ok(ProofUse::OverQuota)
        );
    }

    #[test]
    fn one_key_cannot_take_more_than_its_share() {
        let store = MemoryProofReplay::new(100, at(-100)).with_per_key_limit(2);
        let (a, b) = (key(1), key(2));
        assert_eq!(
            store.use_proof(&proof(&a, "1", 0), at(0)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&proof(&a, "2", 0), at(0)),
            Ok(ProofUse::First)
        );
        assert_eq!(
            store.use_proof(&proof(&a, "3", 0), at(0)),
            Ok(ProofUse::OverQuota)
        );
        // Another key is unaffected.
        assert_eq!(
            store.use_proof(&proof(&b, "1", 0), at(0)),
            Ok(ProofUse::First)
        );
        // A replay is still a replay, not a quota refusal.
        assert_eq!(
            store.use_proof(&proof(&a, "1", 0), at(1)),
            Ok(ProofUse::Replayed)
        );
        // Once the key's proofs expire, its share is free again.
        assert_eq!(
            store.use_proof(&proof(&a, "3", 61), at(61)),
            Ok(ProofUse::First)
        );
        assert_eq!(store.len(), 1);
        assert_eq!(DEFAULT_PROOFS_PER_KEY, 10_000);
        let debug = format!("{store:?}");
        assert!(debug.starts_with("MemoryProofReplay") && debug.contains("per_key: 2"));
    }

    #[test]
    fn a_session_hold_lengthens_expires_and_is_bounded() {
        let sessions = MemoryDpopSessions::new(1);
        let s = SessionId::of_sid("iss", "sid");
        let t = SessionId::of_sid("iss", "other");
        assert_eq!(sessions.is_held(&s, at(0)), Ok(false));
        assert!(sessions.is_empty());
        assert_eq!(sessions.hold(&s, at(100), at(0)), Ok(()));
        assert!(!sessions.is_empty());
        assert_eq!(sessions.is_held(&s, at(100)), Ok(true));
        assert_eq!(sessions.is_held(&s, at(101)), Ok(false));
        // A shorter hold does not shorten it.
        assert_eq!(sessions.hold(&s, at(50), at(0)), Ok(()));
        assert_eq!(sessions.is_held(&s, at(100)), Ok(true));
        assert_eq!(sessions.hold(&s, at(200), at(0)), Ok(()));
        assert_eq!(sessions.is_held(&s, at(200)), Ok(true));
        // Full of live holds: refused, not dropped.
        assert_eq!(sessions.hold(&t, at(300), at(150)), Err(StoreUnavailable));
        assert_eq!(sessions.is_held(&t, at(150)), Ok(false));
        // Once the first has lapsed, the sweep makes room.
        assert_eq!(sessions.hold(&t, at(300), at(201)), Ok(()));
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions.is_held(&t, at(201)), Ok(true));
        assert_eq!(
            format!("{sessions:?}"),
            "MemoryDpopSessions { capacity: 1, .. }"
        );
    }

    #[test]
    fn sessions_by_sid_and_by_subject_are_distinct_and_framed() {
        assert_ne!(
            SessionId::of_sid("iss", "a"),
            SessionId::of_subject("iss", "a", "")
        );
        assert_ne!(
            SessionId::of_subject("iss", "ab", "c"),
            SessionId::of_subject("iss", "a", "bc")
        );
        assert_ne!(
            SessionId::of_sid("iss", "a"),
            SessionId::of_sid("iss2", "a")
        );
        assert_eq!(SessionId::of_sid("iss", "a"), SessionId::of_sid("iss", "a"));
        assert_eq!(
            format!("{:?}", SessionId::of_sid("iss", "secret")),
            "SessionId(..)"
        );
    }

    #[test]
    fn a_full_session_store_sweeps_at_most_once_a_second() {
        let sessions = MemoryDpopSessions::new(1);
        let first = SessionId::of_sid("iss", "first");
        let next = SessionId::of_sid("iss", "next");
        let ms = UnixMillis;
        assert_eq!(sessions.hold(&first, ms(5_200), ms(0)), Ok(()));
        // At 5.0 s the entry is still live; sweep runs and sets last_sweep = 5.0 s.
        assert_eq!(
            sessions.hold(&next, ms(60_000), ms(5_000)),
            Err(StoreUnavailable)
        );
        // At 5.5 s the entry expired, but SWEEP_INTERVAL (1 s) throttles the sweep.
        assert_eq!(
            sessions.hold(&next, ms(60_000), ms(5_500)),
            Err(StoreUnavailable)
        );
        // At 6.0 s the sweep runs and makes room.
        assert_eq!(sessions.hold(&next, ms(60_000), ms(6_000)), Ok(()));
        assert_eq!(sessions.len(), 1);
    }

    #[test]
    fn one_key_cannot_exhaust_session_holds_and_batch_holds_are_atomic() {
        let sessions = MemoryDpopSessions::new(100).with_per_key_limit(2);
        let (a, b) = (key(1), key(2));
        let s1 = SessionId::of_sid("iss", "s1");
        let s2 = SessionId::of_sid("iss", "s2");
        let s3 = SessionId::of_sid("iss", "s3");
        let s4 = SessionId::of_sid("iss", "s4");

        // Key A holds 1 session.
        assert_eq!(sessions.hold_sessions(&a, &[s1], at(100), at(0)), Ok(()));
        // Batch of 2 more for Key A exceeds per-key limit (1 + 2 > 2); neither s2 nor s3 may land.
        assert_eq!(
            sessions.hold_sessions(&a, &[s2, s3], at(100), at(0)),
            Err(SessionHoldError::OverQuota)
        );
        assert_eq!(sessions.is_held(&s2, at(0)), Ok(false));
        assert_eq!(sessions.is_held(&s3, at(0)), Ok(false));

        // Key B is completely unaffected by Key A's quota exhaustion.
        assert_eq!(
            sessions.hold_sessions(&b, &[s2, s3], at(100), at(0)),
            Ok(())
        );
        assert_eq!(sessions.is_held(&s2, at(0)), Ok(true));
        assert_eq!(sessions.is_held(&s3, at(0)), Ok(true));

        // Global capacity exhaustion is also atomic across a 2-session batch.
        let tight = MemoryDpopSessions::new(2);
        assert_eq!(tight.hold_sessions(&a, &[s1], at(100), at(0)), Ok(()));
        assert_eq!(
            tight.hold_sessions(&b, &[s3, s4], at(100), at(0)),
            Err(SessionHoldError::Unavailable)
        );
        assert_eq!(tight.is_held(&s3, at(0)), Ok(false));
        assert_eq!(tight.is_held(&s4, at(0)), Ok(false));
        assert_eq!(tight.len(), 1);
    }

    #[test]
    fn restart_guard_fails_closed_until_hold_window_elapses() {
        // `CCA-028`: After restart, MemoryDpopSessions::with_restart_guard fails closed (503)
        // for unknown sessions until a full hold_window has elapsed, preventing bearer downgrade.
        let restarted =
            MemoryDpopSessions::with_restart_guard(16, at(1_000), Duration::from_secs(3_600));
        let sess = SessionId::of_sid("https://idp.example", "held-before-restart");
        assert_eq!(restarted.is_held(&sess, at(1_005)), Err(StoreUnavailable));
        // Once the session presents a DPoP proof after restart, `is_held` answers Ok(true).
        restarted.hold(&sess, at(4_605), at(1_005)).unwrap();
        assert_eq!(restarted.is_held(&sess, at(1_010)), Ok(true));
        // Another unknown session fails closed until restart_guard window passes, then returns Ok(false).
        let other = SessionId::of_sid("https://idp.example", "other-session");
        assert_eq!(restarted.is_held(&other, at(4_599)), Err(StoreUnavailable));
        assert_eq!(restarted.is_held(&other, at(4_600)), Ok(false));
    }

    #[test]
    fn fair_share_per_principal_bounds_floor_and_ceiling() {
        assert_eq!(fair_share_per_principal(1_000), MIN_PROOFS_PER_PRINCIPAL);
        assert_eq!(fair_share_per_principal(16_384), 64);
        assert_eq!(fair_share_per_principal(25_600), 100);
        assert_eq!(
            fair_share_per_principal(10_000_000),
            DEFAULT_PROOFS_PER_PRINCIPAL
        );
    }
}
