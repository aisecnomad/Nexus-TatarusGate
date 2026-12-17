//! Memory guard for byte-preserving text stores.
//!
//! The caller supplies its authenticated delegation, group membership, live
//! taint and processing domain. Request data supplies the text and entry to
//! access. Partition checks and the policy decision precede any storage call.
//! The reader records raised taint before any Zone 3 content leaves the guard.
//!
//! The PostgreSQL store itself is crate-private: it decrypts without scope,
//! screening or taint checks, so the only public entry point is
//! [`GuardedMemory`], which owns it and exposes only guard operations. The
//! raw store cannot be named, constructed or read from outside this crate:
//!
//! ```compile_fail
//! use tatarus_memory::PostgresStore;
//! ```

pub mod erasure;
mod facade;
mod guard;
mod live;
mod postgres;
#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod postgres_tests;
mod promotion;

use std::collections::BTreeSet;
use std::future::Future;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{
    BackendName, DataZone, EnforcementMode, GroupName, Namespace, OperationId, Sha256Digest,
    SpiffeId, Subject, TaintFlags, TaintView, ToolName, Txn, UnixMillis, UserHandle,
};
use tatarus_inspection::SpotlightingSeed;
use zeroize::Zeroizing;

pub use facade::{GuardedMemory, GuardedMemoryConfig, MemoryConnection};
pub use guard::{Guard, GuardConfig, ReadEntry, ReadResult};
pub use live::{EntryPolicy, LiveEnforcement};
pub use postgres::{MemoryKeys, POSTGRES_SCHEMA};
pub use promotion::{
    PromotionBinding, PromotionCommit, PromotionProvenance, PromotionRequest as PersonalPromotion,
    PromotionRequest,
};

/// Largest text accepted per entry, on either path.
pub const MAX_ENTRY_BYTES: usize = 32 * 1024;
/// Maximum entries validated per search response, including missing entries.
pub const MAX_SEARCH_ENTRIES: usize = 32;
/// Lifetime of a scratchpad entry.
pub const SCRATCHPAD_LIFETIME: Duration = Duration::from_secs(604_800);

/// Owner of a persistent memory partition.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Owner {
    /// One authenticated human subject.
    Personal(UserHandle),
    /// A named group in the partition's tenant.
    Team(GroupName),
}

/// The trust boundary applied independently of owner scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionTrust {
    /// Reviewed or clean memory, with a Zone 2 ceiling.
    Curated,
    /// Untrusted memory with a short retention period.
    Scratchpad,
}

/// A partition resolved by a trusted route adapter from the approved store.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Partition {
    /// Namespace the store belongs to.
    pub tenant: Namespace,
    /// Processing domain configured for the store.
    pub domain: BackendName,
    /// Exact Registry memory store receiving the call.
    pub store: BackendName,
    /// User or group allowed to reach the partition.
    pub owner: Owner,
    /// Whether the partition holds curated or scratchpad data.
    pub trust: PartitionTrust,
}

/// Exact database and authorization key for a memory entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryKey {
    /// Store partition for the record.
    pub partition: Partition,
    /// Stable operation identifier minted by the enforcement point.
    pub id: OperationId,
}

/// Registry classification of the access path, independent of the entry key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryPath {
    /// MCP/REST memory server or managed memory API.
    Remote,
    /// In-process saves, checkpointing and file memory.
    InProcess,
    /// Framework-mediated native driver.
    NativeDriver,
}

/// Resolved by the trusted route adapter, never deserialized from a request.
/// Refuse the session when the current mode or store binding is unavailable.
#[derive(Clone, Copy, Debug)]
pub struct MemoryRoute<'a> {
    /// Current enforcement point, after any sidecar demotion.
    pub mode: EnforcementMode,
    /// Path used to reach this specific store.
    pub path: MemoryPath,
    /// Approved store from the authenticated route.
    pub store: &'a BackendName,
}

impl MemoryRoute<'_> {
    fn covers(self, store: &BackendName) -> bool {
        self.store == store
            && match self.path {
                MemoryPath::Remote => self.mode.is_boundary(),
                MemoryPath::InProcess | MemoryPath::NativeDriver => {
                    self.mode == EnforcementMode::Middleware
                }
            }
    }
}

/// Authenticated facts supplied by the enforcement point for this call.
pub struct Session<'a> {
    /// Trusted deployment and store binding for all operations in the session.
    pub route: MemoryRoute<'a>,
    /// Namespace from verified workload identity and the route.
    pub tenant: &'a Namespace,
    /// Verified processing domain of the route.
    pub domain: &'a BackendName,
    /// Original subject of the verified delegation.
    pub subject: &'a Subject,
    /// Verified group membership in `tenant`.
    pub groups: &'a BTreeSet<GroupName>,
    /// Authenticated workload making the call.
    pub actor: &'a SpiffeId,
    /// Active delegation tree.
    pub tree: &'a Txn,
    /// Authoritative taint reading for the call.
    pub taint: TaintView,
    /// Classification from the route or verified data class.
    pub sensitive_route: bool,
    /// Explicit security policy opt-in for memory on this sensitive route.
    pub sensitive_memory_enabled: bool,
    /// This call is retrieving context automatically.
    pub automatic_read: bool,
    /// Per-tree spotlighting seed held by the enforcement point.
    pub spotlight: &'a SpotlightingSeed,
    /// Verified turn number, used to make markers distinct across turns.
    pub turn: u32,
}

/// Inputs describing where memory content came from, taken from the route.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Registry name of the tool that produced the content.
    pub tool: ToolName,
    /// Registered model producing the text, if available.
    pub model: Option<BackendName>,
    /// Zone already assigned to the source by the enforcement point.
    pub zone: DataZone,
    /// True for text generated by the writer's own delegation tree.
    pub agent_output: bool,
}

/// Metadata authenticated by the configured store. It contains no plaintext.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Key that must match the request, including tenant, domain and owner.
    pub key: EntryKey,
    /// Original human or scheduled workload subject.
    pub writer: Subject,
    /// Workload that submitted the write.
    pub actor: SpiffeId,
    /// Delegation responsible for the write.
    pub tree: Txn,
    /// Verified or policy-selected origin of the bytes.
    pub source: Source,
    /// Time the guard accepted the write.
    pub written_at: UnixMillis,
    /// Exclusive expiry time.
    pub expires_at: UnixMillis,
    /// Data zone at which this record was stored.
    pub zone: DataZone,
    /// Digest of the exact text the store must return.
    pub digest: Sha256Digest,
    /// Verified owner and source revision for a promotion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promotion: Option<PromotionProvenance>,
}

impl Provenance {
    fn same_operation(&self, other: &Self) -> bool {
        self.key == other.key
            && self.writer == other.writer
            && self.actor == other.actor
            && self.tree == other.tree
            && self.source == other.source
            && self.zone == other.zone
            && self.digest == other.digest
            && self.promotion == other.promotion
    }
}

/// Stored text and metadata. This type deliberately has no `Debug` output.
pub struct Record {
    /// Provenance stored with the text.
    pub provenance: Provenance,
    /// Text owned by the store adapter and cleared on drop.
    pub text: Zeroizing<String>,
}

/// Result of an insert-if-absent operation.
pub enum Insert {
    /// The new record was committed.
    Written,
    /// The key already referred to this metadata. The original content was preserved.
    Existing(Box<Provenance>),
}

/// Operations evaluated by the configured memory policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Retrieve a single entry, including each chunk of a search.
    Read,
    /// Write a new immutable entry.
    Write,
}

/// Safe dependency error without any content, credential or upstream diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("memory dependency unavailable")]
pub struct Unavailable;

/// A byte-preserving store with immutable records and atomic key insertion.
///
/// This is a trusted port for the guard, not a public read path: an
/// implementor already holds its own records. The shipped PostgreSQL store
/// is crate-private and reachable only through [`GuardedMemory`].
pub trait Store: Sync {
    /// Loads a record from the exact key. Erased keys and unverifiable records
    /// are returned as absent. Dependency failures remain errors.
    fn get(
        &self,
        key: &EntryKey,
    ) -> impl Future<Output = Result<Option<Record>, Unavailable>> + Send;

    /// Persists text with its provenance or returns the original metadata without mutation.
    /// An erased key must stay erased.
    fn insert(&self, record: &Record) -> impl Future<Output = Result<Insert, Unavailable>> + Send;

    /// Atomically checks the original revision and its tombstone, then commits
    /// the approved copy within its authority lifetime.
    fn promote(
        &self,
        _commit: PromotionCommit<'_>,
    ) -> impl Future<Output = Result<Insert, Unavailable>> + Send {
        async { Err(Unavailable) }
    }
}

/// Policy and taint effects provided by the enforcement point.
pub trait Enforcement: Sync {
    /// Re-read the authenticated tree at the write decision, after the exact
    /// candidate is frozen. Return Unknown for any unresolved read, rollback
    /// or uncertain authority. The session snapshot is only a floor.
    /// Adapters without a live authority cannot persist data in any partition.
    fn current_taint(
        &self,
        _session: &Session<'_>,
    ) -> impl Future<Output = Result<TaintView, Unavailable>> + Send {
        async { Err(Unavailable) }
    }

    /// Verifies the requested verb on the exact memory entry. Absence of a permit is a deny.
    fn permits(
        &self,
        session: &Session<'_>,
        key: &EntryKey,
        action: Action,
    ) -> Result<bool, Unavailable>;

    /// Mediate the complete storage read. The future is unpolled until
    /// authorization succeeds. Live adapters reserve a lease before polling.
    fn mediate_read<T: Send>(
        &self,
        session: &Session<'_>,
        _key: &EntryKey,
        read: impl Future<Output = Result<(T, TaintFlags), Error>> + Send,
    ) -> impl Future<Output = Result<T, Error>> + Send {
        async {
            let (entry, flags) = read.await?;
            if flags.is_tainted() {
                self.raise_taint(session.tree, flags).await?;
            }
            Ok(entry)
        }
    }

    /// Commits a monotonic taint update to the live tree before releasing read content.
    fn raise_taint(
        &self,
        tree: &Txn,
        flags: TaintFlags,
    ) -> impl Future<Output = Result<(), Unavailable>> + Send;
}

/// Fail-closed memory decisions. `Hidden` should map to a uniform missing response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A missing, expired, inaccessible or unverifiable entry.
    #[error("memory entry unavailable to this caller")]
    Hidden,
    /// The write would cross an ownership, data or trust boundary.
    #[error("memory write refused")]
    Denied,
    /// The content failed a screening step or requires an upstream review.
    #[error("memory content refused")]
    Screened,
    /// This identifier was already used for different content or authority.
    #[error("memory operation conflicts with the existing record")]
    Conflict,
    /// The allowed text or search size was exceeded.
    #[error("memory request exceeds a size limit")]
    Limit,
    /// A required dependency did not provide an authoritative result.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
}
