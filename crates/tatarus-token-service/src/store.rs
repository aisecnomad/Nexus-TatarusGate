//! The tree store: where the Token Service keeps every delegation tree, the lineage record of
//! every token, every dispatch intent on record, every pod binding and every reservation, and
//! how that state outlives the process (ADR 0017).
//!
//! [`TreeStore`] is the port. It has two implementations:
//!
//! - [`EphemeralStore`] keeps the state in memory and nowhere else. A restart loses every tree,
//!   so every token then fails with `TreeExpiredOrExhausted`. It is for tests and evaluation,
//!   and [`TokenService::new`](crate::TokenService::new) builds one because it is given no
//!   directory; a deployment opens a [`JournaledStore`] and builds the service with
//!   [`TokenService::with_store`](crate::TokenService::with_store).
//! - [`JournaledStore`] appends every state transition to a [`FramedLog`] and applies it to
//!   the in-memory indexes only once the log has acknowledged it, which the log does only after
//!   `fdatasync` has returned. At open it replays the journal and rebuilds the indexes.
//!
//! Both apply the same transitions through the same reducer, `StoreState::apply`, so what the
//! journaled store holds after a replay is what the ephemeral store would hold after the same
//! calls. A transition is one of the records below; each is one state change the rules need,
//! and a mint is exactly one of them, so a mint costs one append and one synchronisation.
//!
//! # The journal
//!
//! Each record of the log is one journal record in canonical JSON (`tatarus-canon`): the
//! format version, the record's sequence number, the SHA-256 of the previous record's bytes and
//! the transition. The log's own frame carries a CRC-32 over the bytes. The record set:
//!
//! | record | what changed |
//! |---|---|
//! | `tree_opened` | a root was minted: the tree's record, what it was opened with, its root token's lineage record, and the pod bound to it. Every tree that had ended by the mint's time is dropped first, with its lineage records and the pod bindings its tokens held, so a root mint compacts in the same record and costs one append |
//! | `token_issued` | an exchange or a renewal: the token's lineage record and metadata, the token it replaces where it is a renewal, the intent it consumes where it is minted for an operation (one operation, one token), the call charged to the tree, the actor's proof where it gave one, the state isolation merged into the tree, the pod the token binds, and the reservation it made |
//! | `intent_held` | a dispatch intent was taken onto the record; intents due to go off the record at that time go first |
//! | `intent_contradicted` | a second record was read for an operation, and until when the operation is kept |
//! | `trees_revoked` | a revocation that ends trees was applied (`TokenService::apply_revocation`): the trees it names are marked revoked, with the selector kind that revoked them, and mint nothing until they end |
//! | `compacted` | `drop_ended_trees` was called: every tree that had ended by the time named goes, with its lineage records, and the pod bindings its tokens held are released |
//! | `intents_forgotten` | an intent was offered that changed nothing, while intents were due off the record: those go. With `intent_held` and `intent_contradicted`, which drop them first, every registration leaves no intent past its time on record |
//! | `key_activated` | the service began signing under a working key, named by its RFC 7638 thumbprint: it was built over the store with a fresh key, resumed over a store that named no key yet, or activated a prepared key. The key it replaces is superseded on record |
//! | `keys_retired` | superseded working keys were retired before their grace ended (`TokenService::retire_superseded_working_keys`), by thumbprint |
//! | `snapshot` | the whole state, as [`JournaledStore::write_snapshot`] writes it in place of the log it compacts; it is the first record of a log or the log is refused |
//!
//! **Replay rule.** Records are applied in the order the log acknowledged them. Each must carry
//! the sequence number the log gives it and the digest of the record before it; a record that
//! does not parse, names a format or a transition kind this build does not know, is out of
//! order, breaks the chain, or cannot be applied (a token for a tree that was never opened, a
//! snapshot after the first record, a key activated twice, a key retired that is not superseded
//! on record) refuses the open with [`JournalError::Record`]. Nothing is
//! skipped, repaired or guessed: the log's own recovery cuts a torn tail, which is the one
//! unacknowledged write a crash can leave, and anything else is damage the operator sees.
//!
//! **Which key the journal belongs to.** The journal names the working key last activated and the
//! keys it superseded, by thumbprint, never the key itself: it is state and not a key store.
//! [`TokenService::resume`](crate::TokenService::resume) refuses any key but the one last
//! activated on record, so a key that was rotated away from, or retired because it leaked, does
//! not come back by being handed to a restart. A superseded key is kept on record for
//! [`WORKING_KEY_TTL`] past its supersession, after which no certificate of it can be in force.
//!
//! **What a replayed tree is.** The exchange rules read a tree through
//! [`tatarus_token::TreeRecord`], which this crate cannot build in an arbitrary state. The
//! record the rules read is therefore derived from the journaled [`TxnRecord`] on every
//! change, live and at replay alike: a record opened at the tree's last actor proof, for the rest
//! of the tree's lifetime, with the calls left in its budget. The rules read only what that
//! preserves: whether the tree is live, its end, its ceilings, its hop budget, its remaining calls
//! and whether its renewal window is open. Its `opened_at` and `calls_made` are not those of
//! the original and nothing reads them; [`TxnRecord::started_at`] and
//! [`TxnRecord::calls_minted`] are the tree's. A revoked tree's record is suspended, so the
//! rules refuse it whatever the service asked before them.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::limits::delegation::CALLS_PER_TREE;
use tatarus_core::limits::keys::WORKING_KEY_TTL;
use tatarus_core::{
    BackendName, Jti, KeyId, OperationId, PodUid, ResourceUri, Sha256Digest, SpiffeId, Subject,
    ToolName, Txn, UnixMillis,
};
use tatarus_crypto::sha256;
use tatarus_registry::StateIsolation;
use tatarus_token::{
    Holder, Intent, LimitId, Lineage, Reservation, Scope, Standing, TotalKey, TreeRecord, TreeSpec,
    Version,
};
use tatarus_wal::framed::{
    FramedLog, FramedLogOptions, LogError, OsSegments, SegmentOpener, TornTail,
};
use tatarus_wal::server::MAX_STATEMENT_SKEW;

use crate::service::{
    IntentRefused, IntentRegistration, MAX_INTENT_CALL_WINDOW, RevocationSelector, TxnRecord,
    contradiction_kept_until,
};

/// The format of a journal record. A record of another format refuses the open.
const JOURNAL_FORMAT: u32 = 1;

/// The largest journal record: a snapshot of the whole state must fit in one.
const MAX_JOURNAL_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// The size at which the journal starts a new segment file.
const MAX_JOURNAL_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;

/// How deep a journal record may nest: a snapshot is the deepest, at about ten levels.
const MAX_JOURNAL_DEPTH: usize = 32;

/// The digest that stands before the first record of a log.
const CHAIN_START: Sha256Digest = Sha256Digest::from_bytes([0; 32]);

// ---- What the store holds -------------------------------------------------------------------

/// What the service keeps about a token it minted, kept under the token's `jti` with its
/// lineage record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IssuedTokenMeta {
    /// The workload the token was minted for.
    pub(crate) actor_spiffe: SpiffeId,
    /// The Registry entry the token is toward.
    pub(crate) target_backend: BackendName,
    /// The tool the token's call is for, where the request named one.
    pub(crate) target_tool: Option<ToolName>,
    /// The gateway that forwarded the request and holds the token, where one did.
    pub(crate) forwarder: Option<(SpiffeId, PodUid)>,
    /// The operation and request digest the token was minted for, for a high-impact call.
    pub(crate) operation_binding: Option<(OperationId, Sha256Digest)>,
    /// When this branch of the tree last had the actor's own proof: the time of the mint for a
    /// token the actor proved itself for, and the parent's anchor for one a gateway vouched for.
    /// The tree's own window ([`TxnRecord::last_actor_pop_at`]) is the latest of these.
    pub(crate) window_anchor: UnixMillis,
    /// Whether the token was renewed. A renewal replaces its token, so it happens once.
    pub(crate) renewed: bool,
}

/// What a pod is bound to under its agent's state isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PodBindingState {
    /// `PerTxnPod`: the pod serves one tree.
    PerTxn(Txn),
    /// `SingleUser`: the pod serves one user.
    SingleUser(Subject),
}

/// A pod's binding, as a mint records that its token uses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PodUse {
    /// The agent whose pod it is.
    pub(crate) agent: SpiffeId,
    /// The pod.
    pub(crate) pod: PodUid,
    /// What it is bound to.
    pub(crate) state: PodBindingState,
}

/// A pod binding as held: what it is bound to, and the trees whose tokens use it. The binding
/// goes when the last of them has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PodHold {
    state: PodBindingState,
    holders: BTreeSet<Txn>,
}

/// A dispatch intent as it is offered to the store: what a mint is held to, and what decides
/// whether the store takes it.
pub(crate) struct OfferedIntent {
    pub(crate) intent: Intent,
    /// The Registry entry the call is for.
    pub(crate) backend: BackendName,
    /// The tool the call is for.
    pub(crate) tool: ToolName,
    /// The digest of the record that carried the intent. Two intents are the same intent
    /// when they are the same record, as they are for a Receipt WAL replica.
    pub(crate) record: Sha256Digest,
    /// When the record says it was written.
    pub(crate) written_at: UnixMillis,
}

/// The first dispatch intent the service read for an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeldIntent {
    /// What a mint for the operation is checked against.
    pub(crate) intent: Intent,
    /// The Registry entry the call is for. The exchange names the same one.
    pub(crate) backend: BackendName,
    /// The tool the call is for. The exchange names the same one, so the tool checked
    /// against the revocation list is the tool the enforcement point decided on.
    pub(crate) tool: ToolName,
    /// The digest of the record that carried it.
    pub(crate) record: Sha256Digest,
    /// Whether another record was read for the operation. An enforcement point writes one
    /// intent for a call, so once two have been read neither is given to a mint.
    pub(crate) contradicted: bool,
    /// Whether a token was minted for the operation. One operation has one token.
    pub(crate) minted: bool,
    /// When the intent goes off the record.
    pub(crate) forgotten_at: UnixMillis,
}

/// A dispatch intent as the journal carries it: [`Intent`] has no serialisation of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IntentRecord {
    operation: OperationId,
    txn: Txn,
    sub: Subject,
    actor: SpiffeId,
    target: ResourceUri,
    request: Sha256Digest,
    high_impact: bool,
    call_deadline: UnixMillis,
}

impl From<&Intent> for IntentRecord {
    fn from(intent: &Intent) -> Self {
        Self {
            operation: intent.operation.clone(),
            txn: intent.txn.clone(),
            sub: intent.sub.clone(),
            actor: intent.actor.clone(),
            target: intent.target.clone(),
            request: intent.request,
            high_impact: intent.high_impact,
            call_deadline: intent.call_deadline,
        }
    }
}

impl From<IntentRecord> for Intent {
    fn from(record: IntentRecord) -> Self {
        Self {
            operation: record.operation,
            txn: record.txn,
            sub: record.sub,
            actor: record.actor,
            target: record.target,
            request: record.request,
            high_impact: record.high_impact,
            call_deadline: record.call_deadline,
        }
    }
}

/// A held intent as the journal carries it, in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeldIntentRecord {
    intent: IntentRecord,
    backend: BackendName,
    tool: ToolName,
    record: Sha256Digest,
    contradicted: bool,
    minted: bool,
    forgotten_at: UnixMillis,
}

impl From<&HeldIntent> for HeldIntentRecord {
    fn from(held: &HeldIntent) -> Self {
        Self {
            intent: IntentRecord::from(&held.intent),
            backend: held.backend.clone(),
            tool: held.tool.clone(),
            record: held.record,
            contradicted: held.contradicted,
            minted: held.minted,
            forgotten_at: held.forgotten_at,
        }
    }
}

impl From<HeldIntentRecord> for HeldIntent {
    fn from(record: HeldIntentRecord) -> Self {
        Self {
            intent: record.intent.into(),
            backend: record.backend,
            tool: record.tool,
            record: record.record,
            contradicted: record.contradicted,
            minted: record.minted,
            forgotten_at: record.forgotten_at,
        }
    }
}

/// What a tree was opened with, beyond its [`TxnRecord`]: what is needed to derive the record
/// the exchange rules read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TreeOpening {
    /// When the tree's own lifetime ends. [`TxnRecord::expires_at`] is the earlier of this and
    /// the session's end.
    pub(crate) lifetime_ends_at: UnixMillis,
    /// When the user's session ends, for a user's tree.
    pub(crate) session_ends_at: Option<UnixMillis>,
    /// The targets the tree may reach, with the most scope at each, as scope claims.
    pub(crate) targets: BTreeMap<ResourceUri, String>,
}

/// Which kind of revocation ended a tree: the selectors that name trees rather than the
/// actors, pods or targets a tree may still be served by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TreeRevocation {
    /// The tree itself was revoked by its `txn` (`REV-015`).
    Txn,
    /// The tree's subject was revoked (`REV-018`).
    Subject,
    /// The user's session ended, at or after the session the tree was started in (`RMP-033`).
    SessionCutoff,
}

impl TreeRevocation {
    /// The kind a refusal names, as the revocation set names the same selector.
    pub(crate) fn kind(self) -> &'static str {
        match self {
            Self::Txn => "txn",
            Self::Subject => "sub",
            Self::SessionCutoff => "idp_session_cutoff",
        }
    }
}

/// A token as the journal carries it: its lineage record and metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IssuedToken {
    pub(crate) jti: Jti,
    /// The audiences the lineage reached, each with the scope its nearest token held there.
    pub(crate) lineage: BTreeMap<ResourceUri, String>,
    pub(crate) meta: IssuedTokenMeta,
}

impl IssuedToken {
    pub(crate) fn new(lineage: &Lineage, meta: IssuedTokenMeta) -> Self {
        Self {
            jti: lineage.jti().clone(),
            lineage: scope_claims(lineage.entries()),
            meta,
        }
    }

    fn lineage(&self) -> Result<Lineage, Fault> {
        let entries = self
            .lineage
            .iter()
            .map(|(audience, claim)| Ok((audience.clone(), parse_scope(claim)?)))
            .collect::<Result<Vec<_>, Fault>>()?;
        Lineage::new(self.jti.clone(), entries).map_err(|_| Fault::BadLineage)
    }
}

/// Scopes as claims, for storage.
pub(crate) fn scope_claims<'a>(
    entries: impl Iterator<Item = (&'a ResourceUri, &'a Scope)>,
) -> BTreeMap<ResourceUri, String> {
    entries
        .map(|(audience, scope)| (audience.clone(), scope.to_claim()))
        .collect()
}

fn parse_scope(claim: &str) -> Result<Scope, Fault> {
    Scope::parse(claim).map_err(|_| Fault::BadScope)
}

/// Whose running total a reservation is under, as the journal carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HolderRecord {
    User(Subject),
    Agent(BackendName),
    Overall,
}

/// The key of a running total, as the journal carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TotalKeyRecord {
    limit: String,
    holder: HolderRecord,
}

impl From<&TotalKey> for TotalKeyRecord {
    fn from(key: &TotalKey) -> Self {
        Self {
            limit: key.limit.as_str().to_owned(),
            holder: match &key.holder {
                Holder::User(sub) => HolderRecord::User(sub.clone()),
                Holder::Agent(agent) => HolderRecord::Agent(agent.clone()),
                Holder::Overall => HolderRecord::Overall,
            },
        }
    }
}

impl TryFrom<&TotalKeyRecord> for TotalKey {
    type Error = Fault;

    fn try_from(record: &TotalKeyRecord) -> Result<Self, Fault> {
        Ok(Self {
            limit: LimitId::parse(&record.limit).map_err(|_| Fault::BadLimit)?,
            holder: match &record.holder {
                HolderRecord::User(sub) => Holder::User(sub.clone()),
                HolderRecord::Agent(agent) => Holder::Agent(agent.clone()),
                HolderRecord::Overall => Holder::Overall,
            },
        })
    }
}

/// Where a reservation stands, as the journal carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StandingRecord {
    Reserved,
    Unknown,
    Committed,
    Released,
}

impl From<Standing> for StandingRecord {
    fn from(standing: Standing) -> Self {
        match standing {
            Standing::Reserved => Self::Reserved,
            Standing::Unknown => Self::Unknown,
            Standing::Committed => Self::Committed,
            Standing::Released => Self::Released,
        }
    }
}

impl From<StandingRecord> for Standing {
    fn from(record: StandingRecord) -> Self {
        match record {
            StandingRecord::Reserved => Self::Reserved,
            StandingRecord::Unknown => Self::Unknown,
            StandingRecord::Committed => Self::Committed,
            StandingRecord::Released => Self::Released,
        }
    }
}

/// One reservation, as the journal carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReservationRecord {
    operation: OperationId,
    amount: u64,
    at: UnixMillis,
    standing: StandingRecord,
}

impl From<&Reservation> for ReservationRecord {
    fn from(reservation: &Reservation) -> Self {
        Self {
            operation: reservation.operation.clone(),
            amount: reservation.amount,
            at: reservation.at,
            standing: reservation.standing.into(),
        }
    }
}

impl From<ReservationRecord> for Reservation {
    fn from(record: ReservationRecord) -> Self {
        Self {
            operation: record.operation,
            amount: record.amount,
            at: record.at,
            standing: record.standing.into(),
        }
    }
}

/// What a mint reserved against cumulative limits: one reservation under each of its totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReservationMade {
    operation: OperationId,
    amount: u64,
    at: UnixMillis,
    totals: Vec<TotalKeyRecord>,
}

impl ReservationMade {
    pub(crate) fn new<'a>(
        operation: &OperationId,
        amount: u64,
        at: UnixMillis,
        totals: impl Iterator<Item = &'a TotalKey>,
    ) -> Self {
        Self {
            operation: operation.clone(),
            amount,
            at,
            totals: totals.map(TotalKeyRecord::from).collect(),
        }
    }
}

/// One tree in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeSnapshot {
    record: TxnRecord,
    opening: TreeOpening,
    version: u64,
    /// How the tree was revoked, if it was.
    revoked: Option<TreeRevocation>,
    /// The tree's tokens in the order they were minted.
    tokens: Vec<IssuedToken>,
}

/// One running total in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TotalSnapshot {
    key: TotalKeyRecord,
    version: u64,
    reservations: Vec<ReservationRecord>,
}

/// One pod binding in a snapshot, with the trees that hold it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PodSnapshot {
    binding: PodUse,
    holders: Vec<Txn>,
}

/// One superseded working key in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SupersededSnapshot {
    key: KeyId,
    superseded_at: UnixMillis,
    retired_at: Option<UnixMillis>,
}

/// The working keys on record in a snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysSnapshot {
    working: Option<KeyId>,
    superseded: Vec<SupersededSnapshot>,
}

/// The whole state, as a snapshot record carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SnapshotState {
    trees: Vec<TreeSnapshot>,
    intents: Vec<HeldIntentRecord>,
    totals: Vec<TotalSnapshot>,
    reserved_ops: Vec<OperationId>,
    pods: Vec<PodSnapshot>,
    /// Absent from a snapshot written before keys were journaled, which names none.
    #[serde(default)]
    keys: KeysSnapshot,
}

/// One state transition: what a record of the journal carries, and what the reducer applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Change {
    /// A root was minted and its tree opened. Trees that have ended by `at` are dropped first.
    TreeOpened {
        at: UnixMillis,
        record: TxnRecord,
        opening: TreeOpening,
        root: IssuedToken,
        pod: Option<PodUse>,
    },
    /// A token was minted in `txn` by exchange or renewal.
    TokenIssued {
        at: UnixMillis,
        txn: Txn,
        token: IssuedToken,
        /// The token this one replaces, for a renewal.
        renews: Option<Jti>,
        /// Whether the actor proved possession itself, which reopens the tree's window.
        agent_proven: bool,
        /// The caller's state isolation, merged into the tree's.
        isolation: StateIsolation,
        pod: Option<PodUse>,
        reservation: Option<ReservationMade>,
    },
    /// A dispatch intent was taken onto the record. Intents due off the record by `at` go
    /// first.
    IntentHeld {
        at: UnixMillis,
        intent: IntentRecord,
        backend: BackendName,
        tool: ToolName,
        record: Sha256Digest,
        forgotten_at: UnixMillis,
    },
    /// A second record was read for `operation`. Intents due off the record by `at` go first.
    IntentContradicted {
        at: UnixMillis,
        operation: OperationId,
        kept_until: UnixMillis,
    },
    /// A revocation that ends trees was applied: each of `txns`, held and not yet revoked, is
    /// revoked as `revocation` says.
    TreesRevoked {
        at: UnixMillis,
        txns: Vec<Txn>,
        revocation: TreeRevocation,
    },
    /// Every tree that has ended by `at` is dropped.
    Compacted { at: UnixMillis },
    /// Every intent due off the record by `at` is dropped.
    IntentsForgotten { at: UnixMillis },
    /// The service signs under `key` from `at`; the key it signed under before, if any, is
    /// superseded. Superseded keys whose certificates cannot be in force any more go first.
    KeyActivated { at: UnixMillis, key: KeyId },
    /// Each of `keys`, superseded and not yet retired, is retired.
    KeysRetired { at: UnixMillis, keys: Vec<KeyId> },
    /// The whole state, in place of the records that built it.
    Snapshot {
        at: UnixMillis,
        state: SnapshotState,
    },
}

/// A state transition, as the service hands it to a [`TreeStore`].
pub struct Transition(pub(crate) Change);

impl std::fmt::Debug for Transition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Transition").field(&self.0).finish()
    }
}

/// One record of the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalRecord {
    /// The record format, [`JOURNAL_FORMAT`].
    v: u32,
    /// The sequence number the log gives the record.
    seq: u64,
    /// The SHA-256 of the previous record's bytes, or [`CHAIN_START`] for the first.
    prev: Sha256Digest,
    change: Change,
}

/// Why a transition could not be applied to the state. Live, every transition the service
/// builds applies, so a fault is a damaged or foreign journal; at replay it refuses the open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// The record is not a journal record this build reads: it does not parse, or names a
    /// format or a transition this build does not know.
    #[error("the record is not a journal record this build reads")]
    Unreadable,
    /// The record's sequence number is not the one the log gives it.
    #[error("the record is out of order")]
    OutOfOrder,
    /// The record does not name the digest of the record before it.
    #[error("the record breaks the chain")]
    ChainBroken,
    /// A snapshot that is not the first record of the log.
    #[error("a snapshot record is not the first record")]
    SnapshotNotFirst,
    /// A tree was opened under a `txn` already held.
    #[error("the tree is already held")]
    TreeExists,
    /// A revocation names a tree that is already revoked.
    #[error("the tree is already revoked")]
    TreeRevoked,
    /// A token was issued in, or a binding holds, a tree that is not held.
    #[error("the tree is not held")]
    UnknownTree,
    /// A renewal names a token that is not held.
    #[error("the renewed token is not held")]
    UnknownToken,
    /// A token was issued under a `jti` already held.
    #[error("the token's jti is already held")]
    JtiTaken,
    /// An intent was held for an operation already on record, or contradicted for one that is
    /// not.
    #[error("the intent record does not fit the intents on record")]
    IntentMismatch,
    /// A pod is bound to something else than the record says.
    #[error("the pod is bound to something else")]
    PodBound,
    /// A scope claim does not parse.
    #[error("a scope claim does not parse")]
    BadScope,
    /// A lineage record is not one the rules store.
    #[error("a lineage record is not one the rules store")]
    BadLineage,
    /// A limit name does not parse.
    #[error("a limit name does not parse")]
    BadLimit,
    /// A tree's record cannot be derived from what was journaled.
    #[error("a tree's record cannot be derived")]
    BadTree,
    /// A working key was activated that is already on record, a key was retired that is not
    /// superseded on record or is retired already, or a retirement names no key.
    #[error("a working key record does not fit the keys on record")]
    KeyRecord,
}

/// A tree as held: its record, what it was opened with, and the record the rules read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeEntry {
    pub(crate) record: TxnRecord,
    pub(crate) opening: TreeOpening,
    pub(crate) version: Version,
    /// How the tree was revoked, if it was. A revoked tree mints nothing until it ends.
    pub(crate) revoked: Option<TreeRevocation>,
    /// The tree as [`tatarus_token::exchange`] reads it, derived from `record` and `opening`
    /// (module documentation, "What a replayed tree is"). `None` once the call budget is spent,
    /// since a record with no calls left cannot be built; the service refuses such a tree
    /// before the rules read it.
    pub(crate) tree: Option<TreeRecord>,
}

impl TreeEntry {
    fn new(
        record: TxnRecord,
        opening: TreeOpening,
        version: Version,
        revoked: Option<TreeRevocation>,
    ) -> Result<Self, Fault> {
        let mut entry = Self {
            record,
            opening,
            version,
            revoked,
            tree: None,
        };
        entry.derive_tree()?;
        Ok(entry)
    }

    /// Derives the record the rules read from the journaled state.
    fn derive_tree(&mut self) -> Result<(), Fault> {
        let remaining = CALLS_PER_TREE.saturating_sub(self.record.calls_minted);
        let anchor = self.record.last_actor_pop_at;
        let lifetime = self.opening.lifetime_ends_at.since(anchor);
        if remaining == 0 || lifetime.is_zero() {
            self.tree = None;
            return Ok(());
        }
        let targets = self
            .opening
            .targets
            .iter()
            .map(|(uri, claim)| Ok((uri.clone(), parse_scope(claim)?)))
            .collect::<Result<BTreeMap<_, _>, Fault>>()?;
        let spec = TreeSpec {
            txn: self.record.txn.clone(),
            sub: self.record.sub.clone(),
            session_ends_at: self.opening.session_ends_at,
            lifetime: Some(lifetime),
            targets,
            hop_budget: Some(self.record.initial_hops),
            call_budget: Some(remaining),
        };
        let mut tree = TreeRecord::open(spec, anchor).map_err(|_| Fault::BadTree)?;
        if self.revoked.is_some() {
            tree.suspend();
        }
        self.tree = Some(tree);
        Ok(())
    }
}

/// The in-memory indexes every store holds and every rule reads.
#[derive(Debug, Default)]
pub struct StoreState {
    pub(crate) trees: BTreeMap<Txn, TreeEntry>,
    pub(crate) lineages: BTreeMap<Jti, (Lineage, IssuedTokenMeta)>,
    /// The tokens of each tree, so that their lineage records go when the tree does.
    tokens: BTreeMap<Txn, Vec<Jti>>,
    /// The trees by the time they end, so that the ended ones are found without reading every
    /// tree.
    ends: BTreeSet<(UnixMillis, Txn)>,
    pub(crate) intents: BTreeMap<OperationId, HeldIntent>,
    /// The intents by the time they go off the record, so that those are found without
    /// reading every intent.
    pub(crate) intents_forgotten_at: BTreeSet<(UnixMillis, OperationId)>,
    pub(crate) totals: BTreeMap<TotalKey, (Vec<Reservation>, Version)>,
    pub(crate) reserved_ops: BTreeSet<OperationId>,
    pod_isolation: BTreeMap<(SpiffeId, PodUid), PodHold>,
    /// The bindings each tree's tokens use, so that they are released when the tree ends.
    tree_pods: BTreeMap<Txn, BTreeSet<(SpiffeId, PodUid)>>,
    /// The working key last activated, by thumbprint.
    working_key: Option<KeyId>,
    /// The keys superseded on record: when each was, and when it was retired if it was.
    superseded_keys: BTreeMap<KeyId, SupersededKey>,
}

/// A working key superseded on record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SupersededKey {
    superseded_at: UnixMillis,
    retired_at: Option<UnixMillis>,
}

/// What the record says of a working key ([`StoreState::key_standing`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyStanding {
    /// The record names no working key: a store that has never been given one.
    NoneOnRecord,
    /// The key is the one last activated.
    Working,
    /// The key was superseded on record and not retired.
    Superseded,
    /// The key was retired on record.
    Retired,
    /// The record names another working key and does not know this one.
    Unknown,
}

impl StoreState {
    /// The tree held under `txn`.
    pub(crate) fn tree(&self, txn: &Txn) -> Option<&TreeEntry> {
        self.trees.get(txn)
    }

    /// The intent a mint for `operation` is checked against: the one on record, unless a
    /// second record was read for the operation. "When two different ones are written for
    /// `operation`, the reader gives neither" ([`tatarus_token::MintPorts::read_intent`]).
    pub(crate) fn intent_for(&self, operation: &OperationId) -> Option<&HeldIntent> {
        self.intents
            .get(operation)
            .filter(|held| !held.contradicted)
    }

    /// What `pod` of `agent` is bound to, if anything.
    ///
    /// With `released_by`, a binding every holder of which has ended by then is not one: the
    /// transition a root mint makes drops those trees, and releases the binding, before it
    /// binds the pod again ([`Change::TreeOpened`]).
    pub(crate) fn pod_binding(
        &self,
        agent: &SpiffeId,
        pod: &PodUid,
        released_by: Option<UnixMillis>,
    ) -> Option<&PodBindingState> {
        let hold = self.pod_isolation.get(&(agent.clone(), pod.clone()))?;
        let released = released_by.is_some_and(|now| {
            hold.holders.iter().all(|txn| {
                self.trees
                    .get(txn)
                    .is_none_or(|entry| entry.record.expires_at <= now)
            })
        });
        (!released).then_some(&hold.state)
    }

    /// The held trees `selector` ends that are not revoked already, in `txn` order, with the
    /// kind of revocation that ends them; `None` for a selector that names no tree (a workload,
    /// a pod, a backend, a tool, a tenant or a label), which a tree may still be served without.
    pub(crate) fn trees_revoked_by(
        &self,
        selector: &RevocationSelector,
    ) -> Option<(TreeRevocation, Vec<Txn>)> {
        let revocation = match selector {
            RevocationSelector::Txn(_) => TreeRevocation::Txn,
            RevocationSelector::Subject(_) => TreeRevocation::Subject,
            RevocationSelector::SessionCutoff { .. } => TreeRevocation::SessionCutoff,
            RevocationSelector::Workload(_)
            | RevocationSelector::PodInstance(_)
            | RevocationSelector::Backend(_)
            | RevocationSelector::Tool { .. }
            | RevocationSelector::TenantNamespace(_)
            | RevocationSelector::AdvisoryAgentLabel(_) => return None,
        };
        let ends = |txn: &Txn, record: &TxnRecord| match selector {
            RevocationSelector::Txn(revoked) => txn == revoked,
            RevocationSelector::Subject(sub) => record.sub == *sub,
            // As the revocation set refuses a mint: a tree of the user with no session start,
            // or one started at or before the cutoff.
            RevocationSelector::SessionCutoff { sub, cutoff } => {
                record.sub == *sub
                    && record
                        .session_started_at
                        .is_none_or(|started| started <= *cutoff)
            }
            RevocationSelector::Workload(_)
            | RevocationSelector::PodInstance(_)
            | RevocationSelector::Backend(_)
            | RevocationSelector::Tool { .. }
            | RevocationSelector::TenantNamespace(_)
            | RevocationSelector::AdvisoryAgentLabel(_) => false,
        };
        let txns = self
            .trees
            .iter()
            .filter(|(txn, entry)| entry.revoked.is_none() && ends(txn, &entry.record))
            .map(|(txn, _)| txn.clone())
            .collect();
        Some((revocation, txns))
    }

    /// How many pods are bound.
    pub(crate) fn pod_bindings(&self) -> usize {
        self.pod_isolation.len()
    }

    /// How many trees have ended by `now` and are still held.
    pub(crate) fn ended_trees(&self, now: UnixMillis) -> usize {
        self.ends
            .iter()
            .take_while(|(ends_at, _)| *ends_at <= now)
            .count()
    }

    /// How many intents are on record at `now`: those not due off the record by then.
    pub(crate) fn live_intents(&self, now: UnixMillis) -> usize {
        let aged = self
            .intents_forgotten_at
            .iter()
            .take_while(|(forgotten_at, _)| *forgotten_at <= now)
            .count();
        self.intents.len().saturating_sub(aged)
    }

    /// What the record says of the working key `key`.
    pub(crate) fn key_standing(&self, key: &KeyId) -> KeyStanding {
        match (&self.working_key, self.superseded_keys.get(key)) {
            (None, _) => KeyStanding::NoneOnRecord,
            (Some(working), _) if working == key => KeyStanding::Working,
            (Some(_), Some(superseded)) if superseded.retired_at.is_some() => KeyStanding::Retired,
            (Some(_), Some(_)) => KeyStanding::Superseded,
            (Some(_), None) => KeyStanding::Unknown,
        }
    }

    fn is_empty(&self) -> bool {
        self.trees.is_empty()
            && self.lineages.is_empty()
            && self.intents.is_empty()
            && self.totals.is_empty()
            && self.reserved_ops.is_empty()
            && self.pod_isolation.is_empty()
            && self.working_key.is_none()
            && self.superseded_keys.is_empty()
    }

    /// Applies one transition. The reducer every store runs, live and at replay.
    ///
    /// # Errors
    /// [`Fault`] when the transition does not fit the state. The state may then be partly
    /// changed, and the store that applied it stops serving.
    fn apply(&mut self, change: &Change) -> Result<(), Fault> {
        match change {
            Change::TreeOpened {
                at,
                record,
                opening,
                root,
                pod,
            } => {
                self.drop_ended_trees(*at);
                let txn = record.txn.clone();
                if self.trees.contains_key(&txn) {
                    return Err(Fault::TreeExists);
                }
                if self.lineages.contains_key(&root.jti) {
                    return Err(Fault::JtiTaken);
                }
                let entry = TreeEntry::new(record.clone(), opening.clone(), Version(1), None)?;
                let lineage = root.lineage()?;
                self.ends.insert((entry.record.expires_at, txn.clone()));
                self.tokens.insert(txn.clone(), vec![root.jti.clone()]);
                self.trees.insert(txn.clone(), entry);
                self.lineages
                    .insert(root.jti.clone(), (lineage, root.meta.clone()));
                if let Some(pod) = pod {
                    self.use_pod(&txn, pod)?;
                }
                Ok(())
            }
            Change::TokenIssued {
                at,
                txn,
                token,
                renews,
                agent_proven,
                isolation,
                pod,
                reservation,
            } => {
                if self.lineages.contains_key(&token.jti) {
                    return Err(Fault::JtiTaken);
                }
                let lineage = token.lineage()?;
                let entry = self.trees.get_mut(txn).ok_or(Fault::UnknownTree)?;
                entry.record.calls_minted = entry.record.calls_minted.saturating_add(1);
                entry.record.state_isolation = entry.record.state_isolation.max(*isolation);
                if *agent_proven {
                    entry.record.last_actor_pop_at = entry.record.last_actor_pop_at.max(*at);
                }
                entry.version = Version(entry.version.0.saturating_add(1));
                entry.derive_tree()?;
                if let Some(prev) = renews {
                    let (_, meta) = self.lineages.get_mut(prev).ok_or(Fault::UnknownToken)?;
                    meta.renewed = true;
                }
                if let Some((operation, _)) = &token.meta.operation_binding
                    && let Some(held) = self.intents.get_mut(operation)
                {
                    held.minted = true;
                }
                if let Some(made) = reservation {
                    self.reserve(made)?;
                }
                self.tokens
                    .entry(txn.clone())
                    .or_default()
                    .push(token.jti.clone());
                self.lineages
                    .insert(token.jti.clone(), (lineage, token.meta.clone()));
                if let Some(pod) = pod {
                    self.use_pod(txn, pod)?;
                }
                Ok(())
            }
            Change::IntentHeld {
                at,
                intent,
                backend,
                tool,
                record,
                forgotten_at,
            } => {
                self.drop_aged_intents(*at);
                let operation = intent.operation.clone();
                if self.intents.contains_key(&operation) {
                    return Err(Fault::IntentMismatch);
                }
                self.intents_forgotten_at
                    .insert((*forgotten_at, operation.clone()));
                self.intents.insert(
                    operation,
                    HeldIntent {
                        intent: intent.clone().into(),
                        backend: backend.clone(),
                        tool: tool.clone(),
                        record: *record,
                        contradicted: false,
                        minted: false,
                        forgotten_at: *forgotten_at,
                    },
                );
                Ok(())
            }
            Change::IntentContradicted {
                at,
                operation,
                kept_until,
            } => {
                self.drop_aged_intents(*at);
                let held = self
                    .intents
                    .get_mut(operation)
                    .ok_or(Fault::IntentMismatch)?;
                held.contradicted = true;
                if *kept_until > held.forgotten_at {
                    self.intents_forgotten_at
                        .remove(&(held.forgotten_at, operation.clone()));
                    self.intents_forgotten_at
                        .insert((*kept_until, operation.clone()));
                    held.forgotten_at = *kept_until;
                }
                Ok(())
            }
            Change::TreesRevoked {
                at: _,
                txns,
                revocation,
            } => {
                for txn in txns {
                    let entry = self.trees.get_mut(txn).ok_or(Fault::UnknownTree)?;
                    if entry.revoked.is_some() {
                        return Err(Fault::TreeRevoked);
                    }
                    entry.revoked = Some(*revocation);
                    entry.version = Version(entry.version.0.saturating_add(1));
                    entry.derive_tree()?;
                }
                Ok(())
            }
            Change::Compacted { at } => {
                self.drop_ended_trees(*at);
                Ok(())
            }
            Change::IntentsForgotten { at } => {
                self.drop_aged_intents(*at);
                Ok(())
            }
            Change::KeyActivated { at, key } => {
                self.drop_aged_keys(*at);
                if self.working_key.as_ref() == Some(key) || self.superseded_keys.contains_key(key)
                {
                    return Err(Fault::KeyRecord);
                }
                if let Some(previous) = self.working_key.replace(key.clone()) {
                    self.superseded_keys.insert(
                        previous,
                        SupersededKey {
                            superseded_at: *at,
                            retired_at: None,
                        },
                    );
                }
                Ok(())
            }
            Change::KeysRetired { at, keys } => {
                self.drop_aged_keys(*at);
                if keys.is_empty() {
                    return Err(Fault::KeyRecord);
                }
                for key in keys {
                    let superseded = self.superseded_keys.get_mut(key).ok_or(Fault::KeyRecord)?;
                    if superseded.retired_at.is_some() {
                        return Err(Fault::KeyRecord);
                    }
                    superseded.retired_at = Some(*at);
                }
                Ok(())
            }
            Change::Snapshot { at: _, state } => self.load(state),
        }
    }

    /// Drops the superseded keys whose certificates cannot be in force at `now`: a key's
    /// certificate was issued before the key was activated, so it ends at most
    /// [`WORKING_KEY_TTL`] after the key was superseded.
    fn drop_aged_keys(&mut self, now: UnixMillis) {
        self.superseded_keys
            .retain(|_, superseded| superseded.superseded_at.plus(WORKING_KEY_TTL) > now);
    }

    /// Records that a token of `txn` uses the pod binding `pod` describes, binding the pod
    /// where it was not bound.
    fn use_pod(&mut self, txn: &Txn, pod: &PodUse) -> Result<(), Fault> {
        if !self.trees.contains_key(txn) {
            return Err(Fault::UnknownTree);
        }
        let key = (pod.agent.clone(), pod.pod.clone());
        let hold = self
            .pod_isolation
            .entry(key.clone())
            .or_insert_with(|| PodHold {
                state: pod.state.clone(),
                holders: BTreeSet::new(),
            });
        if hold.state != pod.state {
            return Err(Fault::PodBound);
        }
        hold.holders.insert(txn.clone());
        self.tree_pods.entry(txn.clone()).or_default().insert(key);
        Ok(())
    }

    fn reserve(&mut self, made: &ReservationMade) -> Result<(), Fault> {
        self.reserved_ops.insert(made.operation.clone());
        for key in &made.totals {
            let key = TotalKey::try_from(key)?;
            let entry = self
                .totals
                .entry(key)
                .or_insert_with(|| (Vec::new(), Version(1)));
            entry.0.push(Reservation {
                operation: made.operation.clone(),
                amount: made.amount,
                at: made.at,
                standing: Standing::Reserved,
            });
            entry.1 = Version(entry.1.0.saturating_add(1));
        }
        Ok(())
    }

    /// Drops every tree that has ended by `now`, with the lineage records of its tokens, and
    /// releases the pod bindings its tokens held once no live tree holds them. Says how many
    /// trees went.
    ///
    /// A tree's end is fixed when it is opened and no token outlives it, so nothing can be
    /// minted from what is dropped: a parent whose tree is gone is refused as one whose tree
    /// has ended is. Each tree mints at most [`CALLS_PER_TREE`] tokens, so the records held are
    /// bounded by the trees that are live.
    ///
    /// Reservations against cumulative limits are kept, with the operations that made them:
    /// their windows outlast a tree, and an operation that reserved once must not reserve again.
    fn drop_ended_trees(&mut self, now: UnixMillis) -> usize {
        let mut dropped = 0_usize;
        while self
            .ends
            .first()
            .is_some_and(|(ends_at, _)| *ends_at <= now)
        {
            let Some((_, txn)) = self.ends.pop_first() else {
                break;
            };
            self.trees.remove(&txn);
            for jti in self.tokens.remove(&txn).unwrap_or_default() {
                self.lineages.remove(&jti);
            }
            for key in self.tree_pods.remove(&txn).unwrap_or_default() {
                let released = self.pod_isolation.get_mut(&key).is_some_and(|hold| {
                    hold.holders.remove(&txn);
                    hold.holders.is_empty()
                });
                if released {
                    self.pod_isolation.remove(&key);
                }
            }
            dropped = dropped.saturating_add(1);
        }
        dropped
    }

    /// Drops every intent that is due to go off the record by `now`.
    fn drop_aged_intents(&mut self, now: UnixMillis) {
        while self
            .intents_forgotten_at
            .first()
            .is_some_and(|(forgotten_at, _)| *forgotten_at <= now)
        {
            if let Some((_, operation)) = self.intents_forgotten_at.pop_first() {
                self.intents.remove(&operation);
            }
        }
    }

    /// The whole state, for a snapshot.
    fn snapshot(&self) -> SnapshotState {
        let trees = self
            .trees
            .iter()
            .map(|(txn, entry)| TreeSnapshot {
                record: entry.record.clone(),
                opening: entry.opening.clone(),
                version: entry.version.0,
                revoked: entry.revoked,
                tokens: self
                    .tokens
                    .get(txn)
                    .into_iter()
                    .flatten()
                    .filter_map(|jti| {
                        self.lineages.get(jti).map(|(lineage, meta)| IssuedToken {
                            jti: jti.clone(),
                            lineage: scope_claims(lineage.entries()),
                            meta: meta.clone(),
                        })
                    })
                    .collect(),
            })
            .collect();
        let intents = self.intents.values().map(HeldIntentRecord::from).collect();
        let totals = self
            .totals
            .iter()
            .map(|(key, (reservations, version))| TotalSnapshot {
                key: TotalKeyRecord::from(key),
                version: version.0,
                reservations: reservations.iter().map(ReservationRecord::from).collect(),
            })
            .collect();
        let pods = self
            .pod_isolation
            .iter()
            .map(|((agent, pod), hold)| PodSnapshot {
                binding: PodUse {
                    agent: agent.clone(),
                    pod: pod.clone(),
                    state: hold.state.clone(),
                },
                holders: hold.holders.iter().cloned().collect(),
            })
            .collect();
        let keys = KeysSnapshot {
            working: self.working_key.clone(),
            superseded: self
                .superseded_keys
                .iter()
                .map(|(key, superseded)| SupersededSnapshot {
                    key: key.clone(),
                    superseded_at: superseded.superseded_at,
                    retired_at: superseded.retired_at,
                })
                .collect(),
        };
        SnapshotState {
            trees,
            intents,
            totals,
            reserved_ops: self.reserved_ops.iter().cloned().collect(),
            pods,
            keys,
        }
    }

    /// Loads a snapshot into an empty state.
    fn load(&mut self, snapshot: &SnapshotState) -> Result<(), Fault> {
        if !self.is_empty() {
            return Err(Fault::SnapshotNotFirst);
        }
        for tree in &snapshot.trees {
            let txn = tree.record.txn.clone();
            if self.trees.contains_key(&txn) {
                return Err(Fault::TreeExists);
            }
            let entry = TreeEntry::new(
                tree.record.clone(),
                tree.opening.clone(),
                Version(tree.version),
                tree.revoked,
            )?;
            let mut jtis = Vec::with_capacity(tree.tokens.len());
            for token in &tree.tokens {
                if self.lineages.contains_key(&token.jti) {
                    return Err(Fault::JtiTaken);
                }
                self.lineages
                    .insert(token.jti.clone(), (token.lineage()?, token.meta.clone()));
                jtis.push(token.jti.clone());
            }
            self.ends.insert((entry.record.expires_at, txn.clone()));
            self.tokens.insert(txn.clone(), jtis);
            self.trees.insert(txn, entry);
        }
        for held in &snapshot.intents {
            let operation = held.intent.operation.clone();
            if self.intents.contains_key(&operation) {
                return Err(Fault::IntentMismatch);
            }
            self.intents_forgotten_at
                .insert((held.forgotten_at, operation.clone()));
            self.intents.insert(operation, held.clone().into());
        }
        for total in &snapshot.totals {
            let key = TotalKey::try_from(&total.key)?;
            let reservations = total
                .reservations
                .iter()
                .cloned()
                .map(Reservation::from)
                .collect();
            self.totals
                .insert(key, (reservations, Version(total.version)));
        }
        self.reserved_ops
            .extend(snapshot.reserved_ops.iter().cloned());
        for pod in &snapshot.pods {
            for txn in &pod.holders {
                self.use_pod(txn, &pod.binding)?;
            }
        }
        // A key is superseded only by another, and on record once.
        self.working_key.clone_from(&snapshot.keys.working);
        for superseded in &snapshot.keys.superseded {
            let duplicate = self.working_key.as_ref() == Some(&superseded.key)
                || self.superseded_keys.contains_key(&superseded.key);
            if duplicate || self.working_key.is_none() {
                return Err(Fault::KeyRecord);
            }
            self.superseded_keys.insert(
                superseded.key.clone(),
                SupersededKey {
                    superseded_at: superseded.superseded_at,
                    retired_at: superseded.retired_at,
                },
            );
        }
        Ok(())
    }
}

// ---- The port -------------------------------------------------------------------------------

/// The store did not take the transition. Nothing was acknowledged; whether anything reached
/// the disk is unknown, and a store that failed this way serves nothing more
/// ([`StoreHealth::Poisoned`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the tree store did not make the change durable")]
pub struct StoreUnavailable;

/// Whether a store is serving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreHealth {
    /// Every transition since the store was opened was made durable and applied.
    Serving,
    /// A transition failed. The store refuses every transition since, so that nothing is
    /// acknowledged that is not on disk; the service is to be restarted, which replays the
    /// journal as it really is.
    Poisoned,
}

mod sealed {
    pub trait Sealed {}
}

/// Where the service keeps its trees, lineage records, intents, pod bindings and reservations
/// (ADR 0017). Reads go through [`TreeStore::state`]; every change goes through
/// [`TreeStore::commit`], which returns `Ok` only once the change is as durable as the store
/// makes anything.
///
/// The trait is sealed: its two implementations are [`EphemeralStore`] and [`JournaledStore`].
pub trait TreeStore: Send + sealed::Sealed {
    /// The state as the last acknowledged transition left it.
    fn state(&self) -> &StoreState;

    /// Applies one transition, making it durable first where the store is durable.
    ///
    /// # Errors
    /// [`StoreUnavailable`] when the transition was not made durable or could not be applied.
    /// Nothing is acknowledged, the store is poisoned, and every later call fails the same way.
    fn commit(&mut self, transition: Transition) -> Result<(), StoreUnavailable>;

    /// Compacts what the store holds at `now`: the trees that have ended by then are dropped,
    /// with their lineage records and the pod bindings they held, and a durable store replaces
    /// its journal with one snapshot of the state, so that a restart replays one record.
    ///
    /// # Errors
    /// [`StoreUnavailable`] when the snapshot could not be written. A snapshot too large for one
    /// record leaves the store serving over its journal, with the ended trees dropped by a
    /// compaction record of their own; a write that failed poisons it.
    fn checkpoint(&mut self, now: UnixMillis) -> Result<(), StoreUnavailable>;

    /// Whether the store is serving.
    fn health(&self) -> StoreHealth;
}

/// The store that holds everything in memory and nothing on disk.
///
/// For tests and evaluation. A restart loses every tree, lineage record, intent and pod
/// binding: every token minted before it is refused with `TreeExpiredOrExhausted`, and every
/// intent on record must be read again. [`TokenService::new`](crate::TokenService::new) builds
/// one.
#[derive(Debug, Default)]
pub struct EphemeralStore {
    state: StoreState,
    poisoned: bool,
}

impl EphemeralStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl sealed::Sealed for EphemeralStore {}

impl TreeStore for EphemeralStore {
    fn state(&self) -> &StoreState {
        &self.state
    }

    fn commit(&mut self, transition: Transition) -> Result<(), StoreUnavailable> {
        if self.poisoned {
            return Err(StoreUnavailable);
        }
        if self.state.apply(&transition.0).is_err() {
            self.poisoned = true;
            return Err(StoreUnavailable);
        }
        Ok(())
    }

    fn checkpoint(&mut self, now: UnixMillis) -> Result<(), StoreUnavailable> {
        if self.poisoned {
            return Err(StoreUnavailable);
        }
        self.state.drop_ended_trees(now);
        Ok(())
    }

    fn health(&self) -> StoreHealth {
        if self.poisoned {
            StoreHealth::Poisoned
        } else {
            StoreHealth::Serving
        }
    }
}

/// Why a journal could not be opened.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    /// The log refused: the directory is in use or readable by others, a segment is damaged
    /// before its last frame, a segment is missing, or the operating system refused.
    #[error("the journal's log could not be opened: {0}")]
    Log(#[from] LogError),
    /// Record `seq` of the log is not one this build applies (module documentation, "Replay
    /// rule"). The log is left as it was.
    #[error("journal record {seq} was refused: {fault}")]
    Record {
        /// The sequence number of the record.
        seq: u64,
        /// What was wrong with it.
        fault: Fault,
    },
}

/// What opening a journal found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalReport {
    /// How many records were replayed.
    pub records: u64,
    /// The torn tail the log cut from its last segment, if there was one: the one write a crash
    /// can leave unacknowledged.
    pub torn_tail: Option<TornTail>,
    /// How many trees are held after the replay, ended ones not yet dropped included.
    pub trees: usize,
    /// How many lineage records are held after the replay.
    pub lineages: usize,
    /// How many intents are on record after the replay.
    pub intents: usize,
}

/// The store that appends every transition to a [`FramedLog`] before applying it.
///
/// `commit` returns `Ok` only once the log has acknowledged the record, which it does only
/// after `fdatasync` on the segment file has returned. A record that is not acknowledged is
/// not applied, and the store is poisoned: every later commit is refused until the service is
/// restarted and the journal replayed as it is on disk. The log may then hold the record whose
/// acknowledgement failed; it is replayed like any other, and the token it was for was never
/// released, so the tree has one `jti` and one call charged that no one holds.
pub struct JournaledStore {
    state: StoreState,
    log: FramedLog,
    /// The sequence number of the last record applied.
    seq: u64,
    /// The digest of the last record's bytes.
    prev: Sha256Digest,
    limits: Limits,
    poisoned: bool,
}

impl std::fmt::Debug for JournaledStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournaledStore")
            .field("log", &self.log)
            .field("seq", &self.seq)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl JournaledStore {
    /// Opens the journal in `dir`, creating it when the directory does not exist, and rebuilds
    /// the state by replaying every record. Blocks on the disk: call it before serving.
    ///
    /// The directory is locked while the store is open, so a second opener in this process or
    /// another is refused with [`LogError::InUse`]; the lock goes when the store is dropped.
    ///
    /// # Errors
    /// [`JournalError::Log`] when the log cannot be opened or is damaged beyond a torn tail,
    /// and [`JournalError::Record`] when a record is not one this build applies. In either case
    /// nothing on disk is changed, except the torn tail the log cuts.
    pub fn open(dir: &Path) -> Result<(Self, JournalReport), JournalError> {
        Self::open_with(dir, Arc::new(OsSegments))
    }

    /// As [`JournaledStore::open`], with segment files made by `opener`: for a test that makes
    /// a write or a synchronisation fail and watches the store refuse.
    ///
    /// # Errors
    /// As [`JournaledStore::open`].
    pub fn open_with(
        dir: &Path,
        opener: Arc<dyn SegmentOpener>,
    ) -> Result<(Self, JournalReport), JournalError> {
        let options = FramedLogOptions {
            max_segment_bytes: MAX_JOURNAL_SEGMENT_BYTES,
            max_record_bytes: MAX_JOURNAL_RECORD_BYTES,
        };
        let limits = Limits::new(
            MAX_JOURNAL_RECORD_BYTES,
            MAX_JOURNAL_DEPTH,
            MAX_JOURNAL_RECORD_BYTES,
        );
        let mut state = StoreState::default();
        let mut seq = 0_u64;
        let mut prev = CHAIN_START;
        let mut refused: Option<JournalError> = None;
        let (log, report) = FramedLog::open_with(dir, options, opener, &mut |log_seq, bytes| {
            if refused.is_some() {
                return;
            }
            if let Err(fault) = replay_record(&mut state, &limits, log_seq, bytes, seq, &prev) {
                refused = Some(JournalError::Record {
                    seq: log_seq,
                    fault,
                });
                return;
            }
            seq = log_seq;
            prev = sha256(bytes);
        })?;
        if let Some(error) = refused {
            drop(log);
            return Err(error);
        }
        let report = JournalReport {
            records: report.records,
            torn_tail: report.torn_tail,
            trees: state.trees.len(),
            lineages: state.lineages.len(),
            intents: state.intents.len(),
        };
        Ok((
            Self {
                state,
                log,
                seq,
                prev,
                limits,
                poisoned: false,
            },
            report,
        ))
    }

    /// The sequence number of the last record applied: how long the journal is.
    #[must_use]
    pub fn journal_length(&self) -> u64 {
        self.seq
    }

    /// Replaces the journal with one snapshot record of the state as it stands, so that a
    /// restart replays one record instead of every mint since the last checkpoint. The
    /// replacement is atomic: a crash leaves the old journal or the new one. This is what
    /// [`TreeStore::checkpoint`] does for this store.
    ///
    /// Trees that have ended by `now` are dropped first, as a `compacted` record appended to
    /// the journal as it stands, so the snapshot holds the live trees only and the memory never
    /// holds less than the journal replays to, whether or not the snapshot is then written.
    ///
    /// # Errors
    /// [`StoreUnavailable`] when the snapshot is larger than one record may be, in which case
    /// the snapshot is not written and the store goes on serving over its journal, or when
    /// writing the compaction or the snapshot failed, in which case the store is poisoned.
    pub fn write_snapshot(&mut self, now: UnixMillis) -> Result<(), StoreUnavailable> {
        if self.poisoned {
            return Err(StoreUnavailable);
        }
        if self.state.ended_trees(now) > 0 {
            self.commit(Transition(Change::Compacted { at: now }))?;
        }
        let record = JournalRecord {
            v: JOURNAL_FORMAT,
            seq: 1,
            prev: CHAIN_START,
            change: Change::Snapshot {
                at: now,
                state: self.state.snapshot(),
            },
        };
        let bytes = canonical_bytes_of(&record).map_err(|_| StoreUnavailable)?;
        if bytes.len() > MAX_JOURNAL_RECORD_BYTES {
            return Err(StoreUnavailable);
        }
        let digest = sha256(&bytes);
        match block_on(self.log.replace_with(vec![bytes])) {
            Ok(()) => {
                self.seq = 1;
                self.prev = digest;
                Ok(())
            }
            Err(LogError::RecordTooLarge { .. }) => Err(StoreUnavailable),
            Err(_) => {
                self.poisoned = true;
                Err(StoreUnavailable)
            }
        }
    }
}

impl sealed::Sealed for JournaledStore {}

impl TreeStore for JournaledStore {
    fn state(&self) -> &StoreState {
        &self.state
    }

    fn commit(&mut self, transition: Transition) -> Result<(), StoreUnavailable> {
        if self.poisoned {
            return Err(StoreUnavailable);
        }
        let record = JournalRecord {
            v: JOURNAL_FORMAT,
            seq: self.seq.saturating_add(1),
            prev: self.prev,
            change: transition.0,
        };
        // A record that cannot be encoded was never offered to the log: nothing is on disk, and
        // the store goes on serving.
        let bytes = canonical_bytes_of(&record).map_err(|_| StoreUnavailable)?;
        if bytes.len() > self.limits.max_bytes {
            return Err(StoreUnavailable);
        }
        let digest = sha256(&bytes);
        if block_on(self.log.append(bytes)).is_err() {
            self.poisoned = true;
            return Err(StoreUnavailable);
        }
        // The record is durable. A transition that cannot be applied after that is a defect:
        // the journal would replay into a state this one is not, so the store stops serving.
        if self.state.apply(&record.change).is_err() {
            self.poisoned = true;
            return Err(StoreUnavailable);
        }
        self.seq = record.seq;
        self.prev = digest;
        Ok(())
    }

    fn checkpoint(&mut self, now: UnixMillis) -> Result<(), StoreUnavailable> {
        self.write_snapshot(now)
    }

    fn health(&self) -> StoreHealth {
        if self.poisoned || self.log.is_poisoned() {
            StoreHealth::Poisoned
        } else {
            StoreHealth::Serving
        }
    }
}

/// Checks and applies one record of the log at replay (module documentation, "Replay rule").
fn replay_record(
    state: &mut StoreState,
    limits: &Limits,
    log_seq: u64,
    bytes: &[u8],
    last_seq: u64,
    prev: &Sha256Digest,
) -> Result<(), Fault> {
    let record: JournalRecord = parse_as(bytes, limits).map_err(|_| Fault::Unreadable)?;
    if record.v != JOURNAL_FORMAT {
        return Err(Fault::Unreadable);
    }
    if record.seq != log_seq || log_seq != last_seq.saturating_add(1) {
        return Err(Fault::OutOfOrder);
    }
    if record.prev != *prev {
        return Err(Fault::ChainBroken);
    }
    if matches!(record.change, Change::Snapshot { .. }) && log_seq != 1 {
        return Err(Fault::SnapshotNotFirst);
    }
    state.apply(&record.change)
}

// ---- Holding an intent ----------------------------------------------------------------------

/// Takes `offered` for its operation into `store`, after dropping every intent that is due to
/// go off the record. At most `capacity` are on record.
///
/// The questions are asked in this order, and the first that applies is the answer:
///
/// 1. **Is a record held for the operation?** Another record contradicts it, whatever
///    the other record says and whether or not it could have been taken alone: the
///    operation is marked, and from then on every record offered for it is refused, the
///    first one too.
/// 2. **Could an enforcement point have written it?** A call deadline that is not after
///    the record's own time, or more than `MAX_INTENT_CALL_WINDOW` after it, or a time
///    further ahead of `now` than a Receipt WAL replica allows, is refused.
/// 3. **Is there still something to keep it for?** An intent is on record until one call
///    window past its call deadline. One first read later than that is not kept.
/// 4. **Is there room?**
///
/// **Why an intent is kept past its deadline.** So that another intent for the operation
/// written before that deadline is refused whenever it is read: such an intent's own
/// deadline is at most one call window later, so by the time the first is dropped the
/// other has expired. A mint is refused once its intent's deadline has passed, so nothing
/// can be minted against an intent that is on record only for this.
///
/// **Why a contradicted operation is kept longer.** A record that was refused once must
/// not be taken later. One that an enforcement point could have written by now has a
/// deadline at most a call window and the allowed skew ahead, and would itself stay on
/// record a call window past that. The operation is kept that long from the moment the
/// other record is read ([`contradiction_kept_until`]), so the refused record has aged
/// out before the operation has.
///
/// The decision is taken on the state as it stands; what it changes is one transition, which
/// the store makes durable before the answer is given. An answer that changes nothing (the same
/// record again, a refusal) writes nothing, unless intents are due off the record: then they go
/// as one [`Change::IntentsForgotten`] compaction, so that every registration leaves no intent
/// past its time on record, whatever its answer.
pub(crate) fn hold_intent(
    store: &mut dyn TreeStore,
    offered: OfferedIntent,
    now: UnixMillis,
    capacity: usize,
) -> Result<IntentRegistration, IntentRefused> {
    let answer = decide_intent(store, offered, now, capacity);
    let aged = store.state().live_intents(now) < store.state().intents.len();
    if aged {
        store
            .commit(Transition(Change::IntentsForgotten { at: now }))
            .map_err(|StoreUnavailable| IntentRefused::Unavailable)?;
    }
    answer
}

/// The decision of [`hold_intent`], with the one transition it makes where it makes one.
fn decide_intent(
    store: &mut dyn TreeStore,
    offered: OfferedIntent,
    now: UnixMillis,
    capacity: usize,
) -> Result<IntentRegistration, IntentRefused> {
    let state = store.state();
    let OfferedIntent {
        intent,
        backend,
        tool,
        record,
        written_at,
    } = offered;
    let expired = intent.call_deadline <= now;
    let live = |held: &&HeldIntent| held.forgotten_at > now;
    if let Some(held) = state.intents.get(&intent.operation).filter(live) {
        let contradicted = held.contradicted || held.record != record;
        if held.record != record {
            store
                .commit(Transition(Change::IntentContradicted {
                    at: now,
                    operation: intent.operation.clone(),
                    kept_until: contradiction_kept_until(now),
                }))
                .map_err(|StoreUnavailable| IntentRefused::Unavailable)?;
        }
        return if contradicted {
            Err(IntentRefused::Conflicting)
        } else if expired {
            Ok(IntentRegistration::Expired)
        } else {
            Ok(IntentRegistration::AlreadyHeld)
        };
    }
    let no_such_window = intent.call_deadline <= written_at
        || intent.call_deadline > written_at.plus(MAX_INTENT_CALL_WINDOW)
        || written_at > now.plus(MAX_STATEMENT_SKEW);
    if no_such_window {
        return Err(IntentRefused::OutsideCallWindow);
    }
    let forgotten_at = intent.call_deadline.plus(MAX_INTENT_CALL_WINDOW);
    if forgotten_at <= now {
        return Ok(IntentRegistration::Expired);
    }
    if state.live_intents(now) >= capacity {
        return Err(IntentRefused::Full);
    }
    store
        .commit(Transition(Change::IntentHeld {
            at: now,
            intent: IntentRecord::from(&intent),
            backend,
            tool,
            record,
            forgotten_at,
        }))
        .map_err(|StoreUnavailable| IntentRefused::Unavailable)?;
    Ok(if expired {
        IntentRegistration::Expired
    } else {
        IntentRegistration::Stored
    })
}

// ---- Waiting for the log --------------------------------------------------------------------

/// Wakes the thread that is waiting on a future.
struct Unparker(Thread);

impl Wake for Unparker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs `future` to completion on the calling thread.
///
/// The log's `append` and `replace_with` hand their work to the log's own writer thread and
/// wait on a channel, so they need no executor: the calling thread parks until the writer
/// answers. A spurious unpark polls again and parks again.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(Unparker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}
