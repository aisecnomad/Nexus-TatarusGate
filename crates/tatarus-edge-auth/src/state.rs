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

/// The default number of live proofs one authenticated principal `(issuer, sub)`
/// may hold across all of its DPoP keys so generating fresh keys cannot exhaust
/// the global replay cache (`CC-SWARM-030`).
pub const DEFAULT_PROOFS_PER_PRINCIPAL: usize = 20_000;

/// The default number of live proofs one issuer may hold across all of its
/// principals (`CC-SWARM-030`).
pub const DEFAULT_PROOFS_PER_ISSUER: usize = 200_000;

/// Opaque domain-separated digest of an authenticated principal `(issuer, sub)`
/// used for per-principal replay quotas without storing PII (`CC-SWARM-030`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrincipalId(Sha256Digest);

impl PrincipalId {
    /// Derives the opaque principal quota key for `(issuer, subject)`.
    #[must_use]
    pub fn of(issuer: &str, subject: &str) -> Self {
        Self(sha256(&frame_fields(&[
            b"tatarusgate/edge/dpop-replay/principal/v1",
            issuer.as_bytes(),
            subject.as_bytes(),
        ])))
    }
}

impl fmt::Debug for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrincipalId(..)")
    }
}

/// Opaque domain-separated digest of an issuer used for per-issuer replay quotas (`CC-SWARM-030`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IssuerId(Sha256Digest);

impl IssuerId {
    /// Derives the opaque issuer quota key for `issuer`.
    #[must_use]
    pub fn of(issuer: &str) -> Self {
        Self(sha256(&frame_fields(&[
            b"tatarusgate/edge/dpop-replay/issuer/v1",
            issuer.as_bytes(),
        ])))
    }
}

impl fmt::Debug for IssuerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuerId(..)")
    }
}

/// A proof to record: the key that made it, its `jti`, optional authenticated
/// principal/issuer quota keys (`CC-SWARM-030`), and the span of clock time in
/// which a gate could accept it.
#[derive(Debug, Clone, Copy)]
pub struct SeenProof<'a> {
    /// The RFC 7638 thumbprint of the proof's key.
    pub key: &'a KeyId,
    /// The proof's `jti`.
    pub jti: &'a str,
    /// Authenticated `(issuer, sub)` principal owning the access token (`CC-SWARM-030`).
    pub principal: Option<PrincipalId>,
    /// Authenticated issuer of the access token (`CC-SWARM-030`).
    pub issuer: Option<IssuerId>,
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
    /// The proof's key, principal, or issuer already holds as many live proofs
    /// as the store allows, so that one client cannot fill the store for
    /// everyone. The gate answers `429`.
    OverQuota,
}

/// Remembers DPoP proofs until their window closes.
pub trait ProofReplayStore: Send + Sync {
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
    fn use_proof(
        &self,
        proof: &SeenProof<'_>,
        now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        (**self).use_proof(proof, now)
    }
}

impl<T: ProofReplayStore + ?Sized> ProofReplayStore for Arc<T> {
    fn use_proof(
        &self,
        proof: &SeenProof<'_>,
        now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        (**self).use_proof(proof, now)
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
}

/// Proofs in memory, bounded in all, per key, per principal, and per issuer (`CC-SWARM-030`).
/// Its memory begins when it is made: a proof acceptable earlier is [`ProofUse::PredatesMemory`].
pub struct MemoryProofReplay {
    state: Mutex<ReplayState>,
    capacity: usize,
    per_key: usize,
    per_principal: usize,
    per_issuer: usize,
    memory_since: UnixMillis,
}

struct SeenEntry {
    until: UnixMillis,
    key: Sha256Digest,
    principal: Option<PrincipalId>,
    issuer: Option<IssuerId>,
}

#[derive(Default)]
struct ReplayState {
    /// Each proof, by the digest of its key and `jti`.
    seen: HashMap<Sha256Digest, SeenEntry>,
    /// How many remembered proofs each key holds.
    per_key: HashMap<Sha256Digest, usize>,
    /// How many remembered proofs each authenticated principal `(issuer, sub)` holds (`CC-SWARM-030`).
    per_principal: HashMap<PrincipalId, usize>,
    /// How many remembered proofs each issuer holds (`CC-SWARM-030`).
    per_issuer: HashMap<IssuerId, usize>,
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
        let per_issuer = &mut self.per_issuer;
        self.seen.retain(|_, entry| {
            let live = entry.until >= now;
            if !live {
                if let Some(count) = per_key.get_mut(&entry.key) {
                    *count = count.saturating_sub(1);
                }
                if let Some(p) = entry.principal
                    && let Some(count) = per_principal.get_mut(&p)
                {
                    *count = count.saturating_sub(1);
                }
                if let Some(i) = entry.issuer
                    && let Some(count) = per_issuer.get_mut(&i)
                {
                    *count = count.saturating_sub(1);
                }
            }
            live
        });
        per_key.retain(|_, count| *count > 0);
        per_principal.retain(|_, count| *count > 0);
        per_issuer.retain(|_, count| *count > 0);
    }
}

impl MemoryProofReplay {
    /// A store that holds at most `capacity` live proofs, at most
    /// [`DEFAULT_PROOFS_PER_KEY`] per key, [`DEFAULT_PROOFS_PER_PRINCIPAL`] per
    /// principal, and [`DEFAULT_PROOFS_PER_ISSUER`] per issuer, and remembers every
    /// proof acceptable from `memory_since` on, the moment it is made.
    #[must_use]
    pub fn new(capacity: usize, memory_since: UnixMillis) -> Self {
        Self {
            state: Mutex::new(ReplayState::default()),
            capacity,
            per_key: DEFAULT_PROOFS_PER_KEY,
            per_principal: DEFAULT_PROOFS_PER_PRINCIPAL,
            per_issuer: DEFAULT_PROOFS_PER_ISSUER,
            memory_since,
        }
    }

    /// The same store with at most `per_key` live proofs from one key.
    #[must_use]
    pub fn with_per_key_limit(mut self, per_key: usize) -> Self {
        self.per_key = per_key;
        self
    }

    /// The same store with at most `per_principal` live proofs from one authenticated
    /// principal across all keys (`CC-SWARM-030`).
    #[must_use]
    pub fn with_per_principal_limit(mut self, per_principal: usize) -> Self {
        self.per_principal = per_principal;
        self
    }

    /// The same store with at most `per_issuer` live proofs from one issuer (`CC-SWARM-030`).
    #[must_use]
    pub fn with_per_issuer_limit(mut self, per_issuer: usize) -> Self {
        self.per_issuer = per_issuer;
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
            .field("per_issuer", &self.per_issuer)
            .field("memory_since", &self.memory_since)
            .finish_non_exhaustive()
    }
}

impl ProofReplayStore for MemoryProofReplay {
    fn use_proof(
        &self,
        proof: &SeenProof<'_>,
        now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        if proof.accepted_from < self.memory_since {
            return Ok(ProofUse::PredatesMemory);
        }
        let key = sha256(&frame_fields(&[
            b"tatarusgate/edge/dpop-replay/key/v1",
            proof.key.as_str().as_bytes(),
        ]));
        let id = sha256(&frame_fields(&[
            b"tatarusgate/edge/dpop-replay/v1",
            proof.key.as_str().as_bytes(),
            proof.jti.as_bytes(),
        ]));
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match state.seen.get(&id) {
            Some(entry) if entry.until >= now => return Ok(ProofUse::Replayed),
            // An expired entry for the same proof: overwrite it in place.
            Some(old) => {
                let old_principal = old.principal;
                let old_issuer = old.issuer;
                if old_principal != proof.principal {
                    if let Some(p) = old_principal
                        && let Some(c) = state.per_principal.get_mut(&p)
                    {
                        *c = c.saturating_sub(1);
                    }
                    if let Some(p) = proof.principal {
                        let c = state.per_principal.entry(p).or_insert(0);
                        *c = c.saturating_add(1);
                    }
                }
                if old_issuer != proof.issuer {
                    if let Some(i) = old_issuer
                        && let Some(c) = state.per_issuer.get_mut(&i)
                    {
                        *c = c.saturating_sub(1);
                    }
                    if let Some(i) = proof.issuer {
                        let c = state.per_issuer.entry(i).or_insert(0);
                        *c = c.saturating_add(1);
                    }
                }
                state.seen.insert(
                    id,
                    SeenEntry {
                        until: proof.until,
                        key,
                        principal: proof.principal,
                        issuer: proof.issuer,
                    },
                );
                return Ok(ProofUse::First);
            }
            None => {}
        }
        let over_quota = |state: &ReplayState| -> bool {
            let key_used = state.per_key.get(&key).copied().unwrap_or(0);
            if key_used >= self.per_key {
                return true;
            }
            if let Some(p) = proof.principal
                && state.per_principal.get(&p).copied().unwrap_or(0) >= self.per_principal
            {
                return true;
            }
            if let Some(i) = proof.issuer
                && state.per_issuer.get(&i).copied().unwrap_or(0) >= self.per_issuer
            {
                return true;
            }
            false
        };
        if state.seen.len() >= self.capacity || over_quota(&state) {
            state.sweep(now);
        }
        if over_quota(&state) {
            return Ok(ProofUse::OverQuota);
        }
        if state.seen.len() >= self.capacity {
            // Full of live proofs: refusing is the only answer that does
            // not let a replay through.
            return Err(StoreUnavailable);
        }
        state.seen.insert(
            id,
            SeenEntry {
                until: proof.until,
                key,
                principal: proof.principal,
                issuer: proof.issuer,
            },
        );
        let count = state.per_key.entry(key).or_insert(0);
        *count = count.saturating_add(1);
        if let Some(p) = proof.principal {
            let count = state.per_principal.entry(p).or_insert(0);
            *count = count.saturating_add(1);
        }
        if let Some(i) = proof.issuer {
            let count = state.per_issuer.entry(i).or_insert(0);
            *count = count.saturating_add(1);
        }
        Ok(ProofUse::First)
    }
}

#[derive(Default)]
struct SessionHoldState {
    held: HashMap<SessionId, UnixMillis>,
    last_sweep: Option<UnixMillis>,
}

/// Session holds in memory, bounded, with throttled expiry sweeps (`CC-SWARM-030`)
/// and optional post-restart fail-closed guard (`CCA-028`).
///
/// Production deployments must either use a durable/shared [`DpopSessions`] backend
/// or construct with [`Self::with_restart_guard`] so a process restart cannot forget
/// active DPoP holds and allow bearer downgrade on routes where DPoP is optional.
pub struct MemoryDpopSessions {
    state: Mutex<SessionHoldState>,
    capacity: usize,
    restart_guard: Option<(UnixMillis, std::time::Duration)>,
}

impl MemoryDpopSessions {
    /// A store that holds at most `capacity` live sessions (without a restart guard).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(SessionHoldState::default()),
            capacity,
            restart_guard: None,
        }
    }

    /// A store with a fail-closed restart guard (`CCA-028`): for any session not yet
    /// observed since `memory_since`, [`DpopSessions::is_held`] returns
    /// `Err(StoreUnavailable)` (HTTP `503`) until `now >= memory_since + hold_window`,
    /// preventing bearer downgrade after an in-memory restart.
    #[must_use]
    pub fn with_restart_guard(
        capacity: usize,
        memory_since: UnixMillis,
        hold_window: std::time::Duration,
    ) -> Self {
        Self {
            state: Mutex::new(SessionHoldState::default()),
            capacity,
            restart_guard: Some((memory_since, hold_window)),
        }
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
        if let Some(existing) = state.held.get_mut(session) {
            // A hold only ever lengthens.
            *existing = (*existing).max(until);
            return Ok(());
        }
        if state.held.len() >= self.capacity {
            let may_sweep = state
                .last_sweep
                .is_none_or(|last| now >= last.plus(SWEEP_INTERVAL));
            if may_sweep {
                state.last_sweep = Some(now);
                state.held.retain(|_, held_until| *held_until >= now);
            }
            if state.held.len() >= self.capacity {
                return Err(StoreUnavailable);
            }
        }
        state.held.insert(*session, until);
        Ok(())
    }

    fn is_held(&self, session: &SessionId, now: UnixMillis) -> Result<bool, StoreUnavailable> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.held.get(session).is_some_and(|until| *until >= now) {
            return Ok(true);
        }
        if let Some((since, window)) = self.restart_guard
            && (now < since || now < since.plus(window))
        {
            return Err(StoreUnavailable);
        }
        Ok(false)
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
            issuer: None,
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
            issuer: None,
            accepted_from: ms(0),
            until: ms(5_200),
        };
        assert_eq!(store.use_proof(&short, ms(0)), Ok(ProofUse::First));
        let next = |jti| SeenProof {
            key: &a,
            jti,
            principal: None,
            issuer: None,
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
    fn one_principal_cannot_bypass_quota_with_fresh_keys_and_restart_guard_fails_closed() {
        // 1. `CC-SWARM-030`: One attacker principal minting fresh DPoP keys hits its
        // per-principal quota (OverQuota / 429) without exhausting global capacity (503) for peers.
        let store = MemoryProofReplay::new(10, at(-100))
            .with_per_key_limit(2)
            .with_per_principal_limit(3)
            .with_per_issuer_limit(8);
        let iss = IssuerId::of("https://idp.example");
        let attacker = PrincipalId::of("https://idp.example", "attacker");
        let victim = PrincipalId::of("https://idp.example", "victim");
        let keys = [key(1), key(2), key(3), key(4), key(5)];

        for (idx, k) in keys.iter().take(3).enumerate() {
            let p = SeenProof {
                key: k,
                jti: &format!("j-{idx}"),
                principal: Some(attacker),
                issuer: Some(iss),
                accepted_from: at(0),
                until: at(60),
            };
            assert_eq!(store.use_proof(&p, at(10)), Ok(ProofUse::First));
        }
        // 4th fresh key for the SAME principal is refused with OverQuota (429)!
        let fourth = SeenProof {
            key: &keys[3],
            jti: "j-3",
            principal: Some(attacker),
            issuer: Some(iss),
            accepted_from: at(0),
            until: at(60),
        };
        assert_eq!(store.use_proof(&fourth, at(10)), Ok(ProofUse::OverQuota));

        // Victim principal is unaffected and admitted cleanly.
        let victim_proof = SeenProof {
            key: &keys[4],
            jti: "v-1",
            principal: Some(victim),
            issuer: Some(iss),
            accepted_from: at(0),
            until: at(60),
        };
        assert_eq!(store.use_proof(&victim_proof, at(10)), Ok(ProofUse::First));
        assert_eq!(format!("{attacker:?}"), "PrincipalId(..)");
        assert_eq!(format!("{iss:?}"), "IssuerId(..)");

        // 2. `CCA-028`: After restart, MemoryDpopSessions::with_restart_guard fails closed (503)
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
}
