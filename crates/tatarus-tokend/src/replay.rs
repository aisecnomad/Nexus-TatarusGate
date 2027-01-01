//! Replay admission for gateway-forwarded proofs and federated credentials. Production deployments can
//! select the shared PostgreSQL writer. The in-memory store is local to one
//! process and forgets all proofs on restart.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Result, ensure};
use serde::Deserialize;
use tatarus_core::limits::deadline::POSTGRES;
use tatarus_core::{Clock, Jti, ResourceUri, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_exchange_proof::{
    AsyncReplayStore, ExchangeRequest as ProofRequest, ProofError, ReplayError, ReplayStore,
    verify_and_consume_async,
};
use tatarus_net::IdentitySource;
use tatarus_postgres_replay::{LimitedMint, MintReservationError, PostgresReplay};
use tatarus_token_service::{ExchangeCaller, ExchangeRequest};
use tokio::sync::Mutex as AsyncMutex;

/// Pinned server identity and routing data. Client authentication uses the
/// service's rotating workload identity. No password or arbitrary DSN.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Database {
    address: SocketAddr,
    identity: SpiffeId,
    database: String,
    writer: String,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Requirements {
    pub(crate) federation: bool,
    pub(crate) cumulative: bool,
}

impl Database {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.address.port() != 0
                && !self.address.ip().is_unspecified()
                && !self.address.ip().is_multicast(),
            "replay.postgres requires a concrete writer address and port"
        );
        for name in [&self.database, &self.writer] {
            ensure!(
                (1..=63).contains(&name.len())
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
                "invalid replay.postgres database or writer name"
            );
        }
        Ok(())
    }

    pub(crate) fn shares_writer_with(&self, writer: &str) -> bool {
        // PostgreSQL unquoted roles fold to lowercase and are cluster-wide.
        // Other databases and alternate addresses may still reach the same cluster.
        self.writer.eq_ignore_ascii_case(writer)
    }

    async fn connect(
        &self,
        source: &Arc<IdentitySource>,
        required: Requirements,
    ) -> Result<PostgresReplay, ReplayError> {
        let session = PostgresReplay::connect(
            source.clone(),
            self.identity.clone(),
            self.address,
            &self.database,
            &self.writer,
        )
        .await?;
        let session = if required.federation {
            session.with_federation().await?
        } else {
            session
        };
        if required.cumulative {
            session.with_cumulative_limits().await
        } else {
            Ok(session)
        }
    }

    pub(crate) async fn open(
        self,
        source: Arc<IdentitySource>,
        required: Requirements,
    ) -> Result<Writer, ReplayError> {
        let session = self.connect(&source, required).await?;
        Ok(Writer {
            config: self,
            required,
            source,
            slot: AsyncMutex::new(Some(session)),
        })
    }
}

pub(crate) struct Writer {
    config: Database,
    required: Requirements,
    source: Arc<IdentitySource>,
    slot: AsyncMutex<Option<PostgresReplay>>,
}

impl AsyncReplayStore for Writer {
    async fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        self.reserve(Reservation::Proof(actor, nonce), expires_at)
            .await
            .map_err(replay_error)
    }
}

enum Reservation<'a> {
    Proof(&'a SpiffeId, &'a Jti),
    Federated(&'a Sha256Digest),
    Mint(&'a LimitedMint),
}

fn replay_error(error: MintReservationError) -> ReplayError {
    match error {
        MintReservationError::Duplicate => ReplayError::AlreadyUsed,
        MintReservationError::OverLimit | MintReservationError::Unavailable => {
            ReplayError::Unavailable
        }
    }
}

impl Writer {
    pub(crate) async fn reserve_mint(
        &self,
        mint: &LimitedMint,
    ) -> Result<(), MintReservationError> {
        self.reserve(Reservation::Mint(mint), mint.expires_at).await
    }

    async fn reserve(
        &self,
        reservation: Reservation<'_>,
        expires_at: UnixMillis,
    ) -> Result<(), MintReservationError> {
        // One physical session per instance. Waiting and reconnecting both
        // spend the same database deadline. Cancellation leaves the slot
        // empty. Never retry an uncertain transaction or switch to memory.
        let started = std::time::Instant::now();
        tokio::time::timeout(POSTGRES, async {
            let mut slot = self.slot.lock().await;
            let session = match slot.take() {
                Some(session) => session,
                None => self.config.connect(&self.source, self.required).await?,
            };
            if started.elapsed() >= POSTGRES {
                return Err(MintReservationError::Unavailable);
            }
            let result = match reservation {
                Reservation::Mint(mint) => session.reserve_mint(mint).await,
                Reservation::Proof(actor, nonce) => session
                    .consume(actor, nonce, expires_at)
                    .await
                    .map_err(Into::into),
                Reservation::Federated(key) => session
                    .consume_federated(key, expires_at)
                    .await
                    .map_err(Into::into),
            };
            // A ready future can win the timeout poll after a scheduler stall.
            if started.elapsed() >= POSTGRES {
                return Err(MintReservationError::Unavailable);
            }
            if result != Err(MintReservationError::Unavailable) {
                *slot = Some(session);
            }
            result
        })
        .await
        .map_err(|_| MintReservationError::Unavailable)?
    }
}

pub(crate) enum Authority {
    Memory(Arc<MemoryReplayStore>),
    Postgres(Box<Writer>),
}

type Nonce = (SpiffeId, Jti, UnixMillis);

/// One verification owns one admission. The private receipt exists only
/// after the store committed and the proof verifier rechecked time and trust.
struct Admission<'a> {
    authority: &'a Authority,
    consumed: OnceLock<Nonce>,
}

impl AsyncReplayStore for Admission<'_> {
    async fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        match self.authority {
            Authority::Memory(store) => store.consume(actor, nonce, expires_at)?,
            Authority::Postgres(store) => store.consume(actor, nonce, expires_at).await?,
        }
        self.consumed
            .set((actor.clone(), nonce.clone(), expires_at))
            .map_err(|_| ReplayError::Unavailable)
    }
}

/// The normal synchronous mint path verifies the entire proof again under
/// its lock. Its store call can spend just this proof's prior commit once.
pub(crate) struct Receipt(Mutex<Option<Nonce>>);

impl ReplayStore for Receipt {
    fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        let consumed = self.0.lock().map_err(|_| ReplayError::Unavailable)?.take();
        match consumed {
            Some((id, jti, expiry)) if &id == actor && &jti == nonce && expiry == expires_at => {
                Ok(())
            }
            _ => Err(ReplayError::AlreadyUsed),
        }
    }
}

impl Authority {
    pub(crate) async fn admit_federated(
        &self,
        key: Sha256Digest,
        expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        match self {
            Self::Postgres(writer) => writer
                .reserve(Reservation::Federated(&key), expires_at)
                .await
                .map_err(replay_error),
            Self::Memory(store) => {
                let mut ledger = store
                    .federation
                    .lock()
                    .map_err(|_| ReplayError::Unavailable)?;
                let now = store.clock.now();
                if now < ledger.latest || now >= expires_at {
                    return Err(ReplayError::Unavailable);
                }
                ledger.latest = now;
                ledger.live.retain(|_, expiry| *expiry > now);
                if ledger.live.contains_key(&key) {
                    return Err(ReplayError::AlreadyUsed);
                }
                if ledger.live.len() >= store.capacity {
                    return Err(ReplayError::Unavailable);
                }
                ledger.live.insert(key, expires_at);
                Ok(())
            }
        }
    }

    pub(crate) async fn admit(
        &self,
        source: &IdentitySource,
        request: &ExchangeRequest,
        target: &ResourceUri,
    ) -> Result<Receipt, ProofError> {
        let (ExchangeCaller::GatewayWithProof { actor, proof, .. }
        | ExchangeCaller::GatewayForEgressWithProof { actor, proof, .. }) = &request.caller
        else {
            return Err(ProofError::Invalid);
        };
        let binding =
            ProofRequest::new(target, &proof.method, &proof.body, &request.subject_token)?;
        let admission = Admission {
            authority: self,
            consumed: OnceLock::new(),
        };
        verify_and_consume_async(
            source,
            actor.spiffe_id(),
            actor.pod_uid(),
            &proof.chain,
            &proof.compact_proof,
            &binding,
            &admission,
        )
        .await?;
        let nonce = admission
            .consumed
            .into_inner()
            .ok_or(ReplayError::Unavailable)?;
        Ok(Receipt(Mutex::new(Some(nonce))))
    }
}

/// How many live nonces the store holds. A proof lives for minutes and an agent signs one for
/// each high-impact exchange, so this is far above any rate the service admits.
pub const MEMORY_REPLAY_CAPACITY: usize = 100_000;

struct ProviderLedger {
    latest: UnixMillis,
    live: BTreeMap<Sha256Digest, UnixMillis>,
}

struct NonceLedger {
    latest: UnixMillis,
    live: BTreeMap<(SpiffeId, Jti), UnixMillis>,
}

/// A single-replica nonce store. Provider credentials and proof nonces have
/// independent capacity limits, so one cannot crowd out the other.
pub struct MemoryReplayStore {
    federation: Mutex<ProviderLedger>,
    live: Mutex<NonceLedger>,
    clock: Arc<dyn Clock>,
    capacity: usize,
}

impl std::fmt::Debug for MemoryReplayStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryReplayStore")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl MemoryReplayStore {
    /// An empty store of [`MEMORY_REPLAY_CAPACITY`] nonces judged by `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_capacity(clock, MEMORY_REPLAY_CAPACITY)
    }

    /// An empty store of `capacity` nonces.
    #[must_use]
    pub fn with_capacity(clock: Arc<dyn Clock>, capacity: usize) -> Self {
        let now = clock.now();
        Self {
            federation: Mutex::new(ProviderLedger {
                latest: now,
                live: BTreeMap::new(),
            }),
            live: Mutex::new(NonceLedger {
                latest: now,
                live: BTreeMap::new(),
            }),
            clock,
            capacity,
        }
    }
}

impl ReplayStore for MemoryReplayStore {
    fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        let mut ledger = self.live.lock().map_err(|_| ReplayError::Unavailable)?;
        // Sample the clock while holding the ledger lock (matching
        // `admit_federated`) so concurrent threads cannot be descheduled
        // between sampling and locking and trigger a false backward-clock step.
        let now = self.clock.now();
        // Never prune or admit after a backward clock step or at/past expiry:
        // a step back after eviction could otherwise reopen a consumed nonce.
        if now < ledger.latest || now >= expires_at {
            return Err(ReplayError::Unavailable);
        }
        ledger.latest = now;
        ledger.live.retain(|_, until| *until > now);
        let key = (actor.clone(), nonce.clone());
        if ledger.live.contains_key(&key) {
            return Err(ReplayError::AlreadyUsed);
        }
        if ledger.live.len() >= self.capacity {
            return Err(ReplayError::Unavailable);
        }
        ledger.live.insert(key, expires_at);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use tatarus_core::ManualClock;

    use super::*;

    fn actor() -> SpiffeId {
        SpiffeId::parse("spiffe://dev.example/ns/finance/sa/agent").unwrap()
    }

    fn jti(n: u8) -> Jti {
        Jti::from_random([n; 16])
    }

    #[test]
    fn an_acknowledgement_is_bound_to_one_exact_nonce_and_consumed_on_mismatch() {
        let at = UnixMillis(60_000);
        let new = || Receipt(Mutex::new(Some((actor(), jti(1), at))));
        for (who, nonce, expiry) in [
            (
                SpiffeId::parse("spiffe://dev.example/ns/other/sa/agent").unwrap(),
                jti(1),
                at,
            ),
            (actor(), jti(2), at),
            (actor(), jti(1), UnixMillis(60_001)),
        ] {
            let receipt = new();
            assert_eq!(
                receipt.consume(&who, &nonce, expiry),
                Err(ReplayError::AlreadyUsed)
            );
            assert_eq!(
                receipt.consume(&actor(), &jti(1), at),
                Err(ReplayError::AlreadyUsed)
            );
        }
        let receipt = new();
        assert_eq!(receipt.consume(&actor(), &jti(1), at), Ok(()));
        assert_eq!(
            receipt.consume(&actor(), &jti(1), at),
            Err(ReplayError::AlreadyUsed)
        );
    }

    #[test]
    fn a_nonce_is_used_once() {
        let clock = Arc::new(ManualClock::new(UnixMillis(1_000)));
        let store = MemoryReplayStore::new(clock);
        assert_eq!(store.consume(&actor(), &jti(1), UnixMillis(60_000)), Ok(()));
        assert_eq!(
            store.consume(&actor(), &jti(1), UnixMillis(60_000)),
            Err(ReplayError::AlreadyUsed)
        );
        assert_eq!(store.consume(&actor(), &jti(2), UnixMillis(60_000)), Ok(()));
    }

    #[test]
    fn a_live_nonce_is_never_evicted_to_make_room() {
        let clock = Arc::new(ManualClock::new(UnixMillis(1_000)));
        let store = MemoryReplayStore::with_capacity(clock, 2);
        store
            .consume(&actor(), &jti(1), UnixMillis(60_000))
            .unwrap();
        store
            .consume(&actor(), &jti(2), UnixMillis(60_000))
            .unwrap();
        assert_eq!(
            store.consume(&actor(), &jti(3), UnixMillis(60_000)),
            Err(ReplayError::Unavailable)
        );
        // The first is still refused: it was not pushed out.
        assert_eq!(
            store.consume(&actor(), &jti(1), UnixMillis(60_000)),
            Err(ReplayError::AlreadyUsed)
        );
    }

    #[test]
    fn an_expired_nonce_makes_room() {
        let clock = Arc::new(ManualClock::new(UnixMillis(1_000)));
        let store = MemoryReplayStore::with_capacity(clock.clone(), 1);
        store.consume(&actor(), &jti(1), UnixMillis(2_000)).unwrap();
        clock.set(UnixMillis(3_000));
        assert_eq!(store.consume(&actor(), &jti(2), UnixMillis(9_000)), Ok(()));
    }

    #[test]
    fn backward_clock_and_expired_nonces_are_refused() {
        let clock = Arc::new(ManualClock::new(UnixMillis(1_000)));
        let store = MemoryReplayStore::new(clock.clone());
        // Already expired (`now >= expires_at`) is refused without admitting.
        assert_eq!(
            store.consume(&actor(), &jti(1), UnixMillis(1_000)),
            Err(ReplayError::Unavailable)
        );
        assert_eq!(
            store.consume(&actor(), &jti(1), UnixMillis(999)),
            Err(ReplayError::Unavailable)
        );
        // Consume, advance past expiry so eviction runs, then step clock backward.
        assert_eq!(store.consume(&actor(), &jti(1), UnixMillis(2_000)), Ok(()));
        clock.set(UnixMillis(3_000));
        assert_eq!(store.consume(&actor(), &jti(2), UnixMillis(9_000)), Ok(()));
        clock.set(UnixMillis(1_500));
        assert_eq!(
            store.consume(&actor(), &jti(1), UnixMillis(2_000)),
            Err(ReplayError::Unavailable)
        );
    }

    #[test]
    fn shares_writer_with_folds_ascii_case() {
        let db = Database {
            address: "127.0.0.1:5432".parse().unwrap(),
            identity: SpiffeId::parse("spiffe://dev.example/ns/db/sa/pg").unwrap(),
            database: "tatarus_replay".to_owned(),
            writer: "Replay_Writer".to_owned(),
        };
        assert!(db.shares_writer_with("replay_writer"));
        assert!(db.shares_writer_with("REPLAY_WRITER"));
        assert!(!db.shares_writer_with("approval_writer"));
    }
}

#[cfg(all(test, unix))]
mod replicated;

#[cfg(all(test, unix))]
mod limited;
