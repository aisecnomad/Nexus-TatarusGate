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
//! 4. **Expiry and tombstones.** Scratchpad entries require a TTL. Erasure
//!    creates a tombstone that persists until all replicas confirm deletion.
//!
//! # Migrating stored tenant scopes and tombstones
//!
//! Every serialized [`MemoryScope`], [`ReadGrant`] and [`Tombstone`] must include
//! `tenant_id`, including tombstones in [`ErasureRecord`]. Recover missing
//! tenant IDs from the original ownership, grant or erasure records. Use
//! explicit `null` only for confirmed unscoped entries or grants. If the
//! scope is unknown, keep affected reads blocked until the record can be
//! reconciled. Apply the same migration on restore.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

mod entry;
mod guard;
mod partition;
mod scope;
mod tombstone;

pub use entry::{MemoryEntry, MemoryEntryError, Provenance};
pub use guard::{
    DEFAULT_SCRATCHPAD_TTL_MS, MAX_SCRATCHPAD_TTL_MS, MIN_TTL_MS, ReadContext, ReadDeny,
    ReadVerdict, WriteContext, WriteDeny, WriteVerdict, check_read, check_write,
};
pub use partition::{CURATED_POLICY, Partition, PartitionPolicy, SCRATCHPAD_POLICY};
pub use scope::{MemoryScope, ReadGrant, check_read_access};
pub use tombstone::{ErasureRecord, ErasureState, Tombstone};
