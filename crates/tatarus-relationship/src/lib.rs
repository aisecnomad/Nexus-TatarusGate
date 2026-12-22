//! OpenFGA/ReBAC relationship and task-scope adapter for Nexus TatarusGate
//! (`relationship-store`).
//!
//! Implements Gate 5 record-level authorization and task-scope verification
//! (`ARCH-181..183`, `LIFE-051`, `POL-010`, `POL-015`, `POL-018`, `POL-128`,
//! `POL-129`, `DEP-126..129`, `RMP-057`):
//!
//! - [`types`]: injection-safe [`RecordRef`], [`Relation`], [`TaskId`], and
//!   monotonically narrowing [`TaskScope`] (`POL-128`).
//! - [`adapter`]: [`RelationshipAdapter`] enforcing the strict 50 ms deadline
//!   (`DEP-126`), fail-closed HTTP `503` + `Retry-After` on outage (`DEP-127`),
//!   bounded `<= 5 s` cache fallback strictly for `Effect::ReadOnly` tools
//!   (`DEP-128`, `DEP-129`), optional per-route / record-present gating
//!   (`ARCH-183`, `LIFE-051`), and the conjunction of BOTH user relationship
//!   AND task-scope membership (`POL-010`, `POL-129`).
//! - [`shared`]: [`SharedRelationshipAdapter`], the same check for calls that
//!   share one adapter, which wait for the store side by side.
//! - [`evaluator`]: cycle-safe, depth- and node-bounded [`InMemoryOpenFga`]
//!   tuple evaluator for local conformance testing.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod evaluator;
pub mod shared;
pub mod types;

pub use adapter::{
    DEFAULT_RETRY_AFTER_SECS, MAX_CACHE_ENTRIES, MAX_CACHE_TTL, RELATIONSHIP_DEADLINE,
    RelationshipAdapter, RelationshipDenyReason, RelationshipOutage, RelationshipOutcome,
    RelationshipQuery, RelationshipStoreHandles, RelationshipStorePort, StoreCheckReply,
    StoreError,
};
pub use evaluator::{InMemoryOpenFga, MAX_TRAVERSAL_DEPTH, MAX_VISITED_NODES, Principal};
pub use shared::SharedRelationshipAdapter;
pub use types::{
    GroupId, MAX_IDENT_LEN, MAX_TASK_RECORDS, RecordRef, Relation, StoreId, TaskId, TaskScope,
    TypeError,
};
