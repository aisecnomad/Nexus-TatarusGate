//! The Receipt WAL of Nexus TatarusGate: the replicated log that makes "no
//! record, no action" true.
//!
//! For a high-impact call, an approved action and a token mint, a record
//! must be durable before the action runs (Architecture specification, "No
//! record, no action"). A writer signs a statement with its node audit key,
//! sends it to every replica, and proceeds only when a quorum has made it
//! durable inside the deadline. If it cannot, the caller gets `503` and
//! nothing runs unrecorded.
//!
//! The crate has four layers, from the disk up.
//!
//! - [`framed`]: [`FramedLog`], an append-only directory of segment files
//!   for opaque byte records, with the fsync-before-acknowledge rule, group
//!   commit, rotation and torn-tail recovery. It knows nothing of statements
//!   and is the base of the state journals of other services.
//! - [`statement`], [`record`] and [`store`]: the five signed statements, the
//!   record that carries one, what it takes to trust a record, and the
//!   replica's store with its indexes.
//! - [`server`], [`wire`] and [`client`]: the replica's three endpoints on
//!   mutual TLS and the quorum client that writes to them. [`access`] is
//!   the grant of each kind of statement to the workload that may write it,
//!   which the replica applies to a caller and a reader to a signer.
//! - [`reconcile()`]: the pure function that finds an intent with no outcome,
//!   a token with no request, and the other things the records say about
//!   each other.
//!
//! Every verified value has its own type with private fields:
//! [`VerifiedRecord`] can be made only by checking a signature under a
//! certified key, [`reconcile::Attested`] only from a [`VerifiedRecord`]
//! whose signer [`WalAccess`] grants that kind of statement, and [`Durable`]
//! only by [`WalClient::append`] counting a quorum.

pub mod access;
pub mod client;
mod crc32;
pub mod framed;
pub mod outbox;
pub mod reconcile;
pub mod record;
pub mod server;
pub mod statement;
pub mod store;
mod union;
pub mod wire;

pub use access::{
    ACCESS_PAYLOAD_TYPE, AccessDocumentError, SignedAccess, WalAccess, sign_access_document,
};
pub use client::{
    Durable, MtlsTransport, QuorumSet, ReplicaAck, ReplicaSpec, Replication, ReplicationError,
    ReplicationMode, Transport, TransportError, WalClient, WalError,
};
pub use framed::{FramedLog, FramedLogOptions, LogError};
pub use reconcile::{Finding, FindingKind, ReceiptSummary, UnverifiedRecord, reconcile};
pub use record::{
    NodeSigner, RecordError, SignerError, VerifiedRecord, WalProfile, WalRecord, Writer,
};
pub use server::{PublishedAccess, ReplicaConfig, serve};
pub use statement::{Statement, StatementKind};
pub use store::{CompactionReport, IndexStats, StoreError, StoredRecord, WalStore};
pub use union::{
    ReplicaCheckpoint, ReplicaUnion, SCAN_ALLOCATION_FACTOR, SCAN_FIXED_BYTES, UnionError,
    UnionReader,
};
