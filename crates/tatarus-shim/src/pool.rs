//! Connection pool state tracking and flush enforcement.
//!
//! The shim must flush its outbound connection pool at call boundaries
//! so that a connection carrying one caller's injected credentials
//! cannot be reused by the next caller. This module tracks pool state
//! and records flush events for audit.

use serde::{Deserialize, Serialize};
use tatarus_core::UnixMillis;

/// Snapshot of the connection pool at a point in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolState {
    /// Number of connections currently open.
    open_connections: u32,
    /// Total connections opened since shim start.
    total_opened: u64,
    /// Total flush operations since shim start.
    total_flushes: u64,
}

impl PoolState {
    /// Creates a fresh pool with no connections.
    #[must_use]
    pub fn new() -> Self {
        Self {
            open_connections: 0,
            total_opened: 0,
            total_flushes: 0,
        }
    }

    /// Records that a new connection was opened.
    pub fn connection_opened(&mut self) {
        self.open_connections = self.open_connections.saturating_add(1);
        self.total_opened = self.total_opened.saturating_add(1);
    }

    /// Records that a connection was closed (not part of a flush).
    pub fn connection_closed(&mut self) {
        self.open_connections = self.open_connections.saturating_sub(1);
    }

    /// Flushes all open connections and returns a record of the flush.
    ///
    /// Every connection is closed. The caller must actually close the
    /// underlying sockets; this method only updates the accounting.
    pub fn flush(&mut self, now: UnixMillis) -> PoolFlushRecord {
        let drained = self.open_connections;
        self.open_connections = 0;
        self.total_flushes = self.total_flushes.saturating_add(1);
        PoolFlushRecord {
            flushed_at: now,
            connections_drained: drained,
            flush_sequence: self.total_flushes,
        }
    }

    /// Number of connections currently open.
    #[must_use]
    pub fn open_connections(&self) -> u32 {
        self.open_connections
    }

    /// Total connections opened since shim start.
    #[must_use]
    pub fn total_opened(&self) -> u64 {
        self.total_opened
    }

    /// Total flush operations since shim start.
    #[must_use]
    pub fn total_flushes(&self) -> u64 {
        self.total_flushes
    }
}

impl Default for PoolState {
    fn default() -> Self {
        Self::new()
    }
}

/// Record of a single pool flush operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolFlushRecord {
    /// When the flush occurred.
    pub flushed_at: UnixMillis,
    /// How many connections were drained.
    pub connections_drained: u32,
    /// Monotonic flush sequence number.
    pub flush_sequence: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_pool_is_empty() {
        let pool = PoolState::new();
        assert_eq!(pool.open_connections(), 0);
        assert_eq!(pool.total_opened(), 0);
        assert_eq!(pool.total_flushes(), 0);
    }

    #[test]
    fn connections_track_open_and_close() {
        let mut pool = PoolState::new();
        pool.connection_opened();
        pool.connection_opened();
        assert_eq!(pool.open_connections(), 2);
        assert_eq!(pool.total_opened(), 2);

        pool.connection_closed();
        assert_eq!(pool.open_connections(), 1);
        assert_eq!(pool.total_opened(), 2);
    }

    #[test]
    fn flush_drains_all_and_records() {
        let mut pool = PoolState::new();
        pool.connection_opened();
        pool.connection_opened();
        pool.connection_opened();

        let record = pool.flush(UnixMillis(5000));
        assert_eq!(pool.open_connections(), 0);
        assert_eq!(record.connections_drained, 3);
        assert_eq!(record.flush_sequence, 1);
        assert_eq!(record.flushed_at, UnixMillis(5000));
    }

    #[test]
    fn flush_on_empty_pool_is_a_noop_record() {
        let mut pool = PoolState::new();
        let record = pool.flush(UnixMillis(1000));
        assert_eq!(record.connections_drained, 0);
        assert_eq!(record.flush_sequence, 1);
    }

    #[test]
    fn sequential_flushes_increment_sequence() {
        let mut pool = PoolState::new();
        pool.connection_opened();
        let r1 = pool.flush(UnixMillis(1000));
        pool.connection_opened();
        let r2 = pool.flush(UnixMillis(2000));
        assert_eq!(r1.flush_sequence, 1);
        assert_eq!(r2.flush_sequence, 2);
        assert_eq!(pool.total_flushes(), 2);
    }

    #[test]
    fn close_does_not_underflow() {
        let mut pool = PoolState::new();
        pool.connection_closed();
        assert_eq!(pool.open_connections(), 0);
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn flush_always_drains_to_zero(
            opens in 0u32..100,
            closes in 0u32..50,
        ) {
            let mut pool = PoolState::new();
            for _ in 0..opens {
                pool.connection_opened();
            }
            for _ in 0..closes.min(opens) {
                pool.connection_closed();
            }
            let _ = pool.flush(UnixMillis(1000));
            prop_assert_eq!(pool.open_connections(), 0);
        }

        #[test]
        fn total_opened_never_decreases(
            ops in proptest::collection::vec(prop::bool::ANY, 0..100),
        ) {
            let mut pool = PoolState::new();
            let mut prev_total = 0u64;
            for open in ops {
                if open {
                    pool.connection_opened();
                } else {
                    pool.connection_closed();
                }
                prop_assert!(pool.total_opened() >= prev_total);
                prev_total = pool.total_opened();
            }
        }

        #[test]
        fn flush_sequence_is_monotonic(
            flush_count in 1u32..50,
        ) {
            let mut pool = PoolState::new();
            let mut prev_seq = 0u64;
            for i in 0..flush_count {
                pool.connection_opened();
                let record = pool.flush(UnixMillis(i64::from(i).saturating_mul(1000)));
                prop_assert!(record.flush_sequence > prev_seq);
                prev_seq = record.flush_sequence;
            }
        }
    }
}
