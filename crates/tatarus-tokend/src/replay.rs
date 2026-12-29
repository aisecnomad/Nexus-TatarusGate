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

    pub(crate) fn shares_writer_with(
        &self,
        address: SocketAddr,
        database: &str,
        writer: &str,
    ) -> bool {
        self.address == address && self.database == database && self.writer == writer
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
        let ExchangeCaller::GatewayWithProof { actor, proof, .. } = &request.caller else {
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

/// A single-replica nonce store. Provider credentials and proof nonces have
/// independent capacity limits, so one cannot crowd out the other.
pub struct MemoryReplayStore {
    federation: Mutex<ProviderLedger>,
    live: Mutex<BTreeMap<(SpiffeId, Jti), UnixMillis>>,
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
        Self {
            federation: Mutex::new(ProviderLedger {
                latest: clock.now(),
                live: BTreeMap::new(),
            }),
            live: Mutex::new(BTreeMap::new()),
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
        let now = self.clock.now();
        let mut live = self.live.lock().map_err(|_| ReplayError::Unavailable)?;
        // An entry past its expiry is one the proof's own freshness check would refuse anyway,
        // so collecting it cannot reopen a nonce.
        live.retain(|_, until| *until > now);
        let key = (actor.clone(), nonce.clone());
        if live.contains_key(&key) {
            return Err(ReplayError::AlreadyUsed);
        }
        if live.len() >= self.capacity {
            return Err(ReplayError::Unavailable);
        }
        live.insert(key, expires_at);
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
}

#[cfg(all(test, unix))]
mod replicated;

#[cfg(all(test, unix))]
mod limited;
