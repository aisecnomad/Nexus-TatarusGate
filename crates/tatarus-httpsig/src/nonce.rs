//! Nonce storage for replay detection.

use std::collections::VecDeque;

/// A store that tracks whether a nonce has been seen before.
///
/// Implementations must keep nonces at least until the signature's
/// expiry window passes. The enforcement point calls
/// [`seen`](NonceStore::seen) during verification; returning `true`
/// rejects the signature as a replay.
pub trait NonceStore {
    /// Returns `true` if `nonce` was already seen; inserts it otherwise.
    fn seen(&mut self, nonce: &str) -> bool;
}

/// A bounded in-memory nonce store that keeps the most recent entries.
///
/// Once the store reaches its capacity, the oldest nonce is evicted.
/// Suitable for tests and single-node deployments; a distributed
/// deployment needs a shared store with TTL.
#[derive(Debug)]
pub struct InMemoryNonceStore {
    nonces: VecDeque<String>,
    capacity: usize,
}

impl InMemoryNonceStore {
    /// A new store that keeps at most `capacity` nonces.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            nonces: VecDeque::with_capacity(capacity.min(1024)),
            capacity,
        }
    }
}

impl NonceStore for InMemoryNonceStore {
    fn seen(&mut self, nonce: &str) -> bool {
        if self.nonces.iter().any(|n| n == nonce) {
            return true;
        }
        if self.nonces.len() >= self.capacity {
            self.nonces.pop_front();
        }
        self.nonces.push_back(nonce.to_owned());
        false
    }
}

/// A no-op nonce store that never detects replays.
///
/// Used when nonce checking is handled by a different layer.
#[derive(Debug, Default)]
pub struct NoopNonceStore;

impl NonceStore for NoopNonceStore {
    fn seen(&mut self, _nonce: &str) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_detects_replay() {
        let mut store = InMemoryNonceStore::new(100);
        assert!(!store.seen("abc"));
        assert!(store.seen("abc"));
    }

    #[test]
    fn in_memory_different_nonces_are_distinct() {
        let mut store = InMemoryNonceStore::new(100);
        assert!(!store.seen("a"));
        assert!(!store.seen("b"));
        assert!(store.seen("a"));
        assert!(store.seen("b"));
    }

    #[test]
    fn in_memory_evicts_oldest() {
        let mut store = InMemoryNonceStore::new(2);
        store.seen("first");
        store.seen("second");
        // Full at ["first", "second"]. Adding "third" evicts "first".
        store.seen("third");
        // "second" and "third" are still present.
        assert!(store.seen("second"));
        assert!(store.seen("third"));
    }

    #[test]
    fn evicted_nonce_is_not_seen() {
        let mut store = InMemoryNonceStore::new(2);
        store.seen("a");
        store.seen("b");
        store.seen("c"); // evicts "a"
        // "a" was evicted — not found (returned false and re-inserted).
        assert!(!store.seen("a"));
    }

    #[test]
    fn noop_never_replays() {
        let mut store = NoopNonceStore;
        assert!(!store.seen("x"));
        assert!(!store.seen("x"));
    }
}
