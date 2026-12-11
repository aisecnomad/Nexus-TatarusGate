//! A replay store for the high-assurance exchange that lives in this process.
//!
//! The proof an upstream agent signs for one exchange carries a nonce that may be used once
//! (ADR 0006). The authority that enforces that has to be shared by every replica of the service,
//! durable, and atomic: a nonce that one replica accepted must be refused by all the others, and
//! must stay refused after a restart. That store is the PostgreSQL one
//! (`tatarus-postgres-replay`). This one is neither shared nor durable, so it is correct for
//! exactly one replica that is never restarted inside the life of a proof, and the process takes
//! it only when told so in its configuration.
//!
//! It never evicts a live nonce to make room for another: at capacity it refuses, which refuses
//! the exchange.

use std::collections::BTreeMap;
use std::sync::Mutex;

use tatarus_core::{Clock, Jti, SpiffeId, UnixMillis};
use tatarus_exchange_proof::{ReplayError, ReplayStore};

use std::sync::Arc;

/// How many live nonces the store holds. A proof lives for minutes and an agent signs one for
/// each high-impact exchange, so this is far above any rate the service admits.
pub const MEMORY_REPLAY_CAPACITY: usize = 100_000;

/// A single-replica nonce store.
pub struct MemoryReplayStore {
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
