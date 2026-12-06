//! Relationship store adapter for TatarusGate policy evaluation.
//!
//! This crate provides a trait-based adapter for external relationship stores
//! (Google Zanzibar / SpiceDB / OpenFGA style). The policy engine queries
//! relationships like "agent A is a member of team T" or "user U owns
//! resource R" during evaluation, and the adapter translates those queries
//! into the store's native protocol.
//!
//! # Design rules
//!
//! * **No I/O.** The [`RelationshipStore`] trait is synchronous and returns
//!   a snapshot. Callers prefetch the tuples they need before evaluation.
//! * **Fail closed.** A missing or errored lookup is treated as "no
//!   relationship" — the caller never assumes a relationship exists.
//! * **Consistency tokens.** Every query result carries a [`Zookie`] so
//!   that the caller can prove it evaluated against a consistent snapshot.

mod error;
mod query;
mod store;
mod tuple;
mod zookie;

pub use error::RelationshipError;
pub use query::{CheckRequest, CheckResult, LookupRequest, LookupResult};
pub use store::{InMemoryStore, RelationshipStore};
pub use tuple::{ObjectRef, Relation, RelationshipTuple, SubjectRef};
pub use zookie::Zookie;
