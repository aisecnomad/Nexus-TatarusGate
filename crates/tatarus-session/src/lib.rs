//! Session termination and authoritative transaction state for
//! Nexus TatarusGate.
//!
//! A *session* binds a [`Subject`](tatarus_core::Subject) to a delegation tree
//! ([`Txn`](tatarus_core::Txn)). When a session is terminated, every token in
//! that tree becomes invalid — enforcement points check the session state before
//! accepting a delegation token.
//!
//! *Transaction state* tracks the full lifecycle of a delegation tree:
//! monotonic hop and action counters, budget spending against a ceiling, and
//! the tree's lifecycle state (active → suspended → terminated / expired).
//!
//! Both abstractions are trait-based: the crate defines [`SessionStore`] and
//! [`TransactionStore`] traits and provides in-memory implementations for
//! tests. No I/O happens in library code.

pub mod error;
pub mod session;
pub mod store;
pub mod transaction;

pub use error::{SessionError, SessionId};
pub use session::{SessionRecord, SessionState, SessionStore, TerminationReason};
pub use store::{MemorySessionStore, MemoryTransactionStore};
pub use transaction::{TransactionState, TransactionStore, TreeState};
