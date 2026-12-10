//! Memory guard for Nexus TatarusGate.
//!
//! The memory guard protects against persistent prompt injection through
//! stored memory entries. A poisoned memory entry or indexed document is
//! a stored prompt injection: it activates every session that retrieves
//! it, turning a one-shot attack into a persistent foothold.
//!
//! # Design principles
//!
//! 1. **Provenance on every write.** Each memory entry records the
//!    identity that wrote it, the trust zone of the content that
//!    produced it, and when it was written. Entries without provenance
//!    are refused at read time.
//! 2. **Per-user and per-tenant scope.** A memory entry is scoped to
//!    exactly one owner. Cross-user reads require an explicit grant.
//!    Retrieval enforces document permissions at query time.
//! 3. **Taint-aware partitioning.** Curated entries (human-reviewed)
//!    and scratchpad entries (agent-written) live in separate partitions.
//!    A scratchpad entry never promotes itself to curated.
//! 4. **Expiry and tombstones.** Every entry has a TTL. Erasure creates
//!    a tombstone that persists until all replicas confirm deletion.

mod entry;
mod guard;
mod partition;
mod scope;
mod tombstone;

pub use entry::{MemoryEntry, MemoryEntryError, Provenance};
pub use guard::{
    check_read, check_write, ReadContext, ReadDeny, ReadVerdict, WriteContext, WriteDeny,
    WriteVerdict, DEFAULT_SCRATCHPAD_TTL_MS, MIN_TTL_MS,
};
pub use partition::{Partition, PartitionPolicy, CURATED_POLICY, SCRATCHPAD_POLICY};
pub use scope::{check_read_access, MemoryScope, ReadGrant};
pub use tombstone::{ErasureRecord, ErasureState, Tombstone};
