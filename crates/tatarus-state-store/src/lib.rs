//! Phase 1 durable state store contracts (`state-store` component):
//!
//! - **Fenced-failover Token Service database** ([`FencedTokenDatabase`]):
//!   atomic mint transactions for high-impact running totals, single-use
//!   approval consumption, and monotonic taint watermarks; monotonic
//!   [`FencingEpoch`] rejecting stale-primary writes; 50 ms deadline; live-tree
//!   replica reads during failover; trees caught by a total primary loss end,
//!   by record rather than by clock, and a later failover does not undo it
//!   (`RMP-037`, `RMP-038`, `DEP-076..078`,
//!   `DEP-086..087`, `DEP-097`, `DEP-155`, `DEP-165..172`, `CCA-019`). Zone
//!   names are counted after [`normalize_zone_name`] (`CCA-024`).
//! - **Three-zone & encryption-from-day-0 deployment guard**
//!   ([`StoreDeploymentConfig`]): refuses any store with encryption at rest or
//!   TLS in transit off, enforces >= 3 distinct PostgreSQL availability zones,
//!   and enforces Valkey security-vs-volatile instance separation (`RMP-041`,
//!   `RMP-042`, `DEP-063`).
//! - **Fail-closed volatile replay cache & erasable subject directory**
//!   ([`VolatileReplayCache`], [`ErasableSubjectDirectory`]): refuses proofs
//!   with HTTP `503` when unreachable or > 10 ms, refuses pre-rebuild proofs
//!   after failover, bounds each workload's live entries beside the global cap
//!   and keeps a reserve for light workloads (`CCA-056`), and holds
//!   `sub -> PersonId` in one erasable record
//!   (`DEP-092`, `DEP-093`, `DEP-153`, `CMP-067`).
//! - **Read leases** ([`ReadLeaseTable`]): a read registers a lease on its
//!   tree for its call deadline plus 5 seconds, a sink decision waits at most
//!   2 seconds for open leases and then treats the tree as tainted, and a
//!   lease ends only after gate 8's write is confirmed (`DAT-125..130`).

pub mod fenced_db;
pub mod leases;
pub mod topology;
pub mod volatile;

pub use fenced_db::{
    ClusterDbState, FencedTokenDatabase, FencingEpoch, MintCommitReceipt, MintTransaction,
    PRIMARY_DB_DEADLINE, PRIMARY_LOSS_TREE_SURVIVAL, PrimaryLease, StateStoreError, TxnRecord,
};
pub use leases::{
    DEFAULT_READ_CALL_DEADLINE, LeaseError, MAX_READ_LEASES, MAX_READ_LEASES_PER_TREE, NotWritten,
    READ_LEASE_GRACE, ReadLease, ReadLeaseTable, SINK_LEASE_WAIT, SinkLeaseCheck,
};
pub use topology::{
    MAX_ZONE_NAME_LEN, MIN_POSTGRES_ZONES, StoreDeploymentConfig, StoreEncryptionConfig,
    TopologyError, normalize_zone_name,
};
pub use volatile::{
    ErasableSubjectDirectory, MAX_REPLAY_CACHE_ENTRIES, MAX_REPLAY_CLOCK_SKEW,
    MAX_REPLAY_ENTRIES_PER_WORKLOAD, MAX_REPLAY_PROOF_TTL, REPLAY_FAIR_SHARE_ENTRIES,
    REPLAY_RESERVED_ENTRIES, ReplayCacheError, VALKEY_DEADLINE, VolatileReplayCache,
};
