//! The Token Service as a process.
//!
//! [`tatarus_token_service`] is the service as a library: it mints, exchanges and renews tokens
//! under the rules of `tatarus-token`, and holds the tree state those rules need. This crate puts
//! it on the network as ADR 0015 describes: JSON over HTTP on mutual TLS 1.3 with SPIFFE
//! identities, each endpoint authorised by the caller's SPIFFE ID against an allowlist taken from
//! the signed entry catalog, bodies read by `tatarus-canon` into types that deny unknown members,
//! errors that are a [`Refusal`](tatarus_core::Refusal) and nothing more.
//!
//! What the process adds around the library, each of which fails closed:
//!
//! - [`admission`]: each caller has an allowance for the mints it asks for, and a request over it
//!   is refused before its body is read and before it takes a turn at the service's lock;
//! - [`revocation`]: the set the mint path consults is built from the verified revocation list,
//!   and a mint is refused when the evidence that the list is current is too old for its kind;
//! - [`mintlog`]: a mint record is durable on the Receipt WAL quorum before the token leaves;
//! - [`feed`]: dispatch intents are read from every configured Receipt WAL replica, verified, and
//!   offered to the service only after a quorum holds the same digest, so that an exchange for a
//!   high-impact call is held to the intent on record;
//! - [`replay`]: the nonce store of the high-assurance exchange, backed by PostgreSQL or single-process memory.
//!
//! The wire messages are in [`wire`], which is `tatarus-token-api`'s, so that a caller needs the
//! messages and a client without this crate; the endpoints are in [`server`]; [`config`] reads the
//! process's signed and pinned inputs.

// Reuse the ordinary loopback integration harness for native writer tests.
#[cfg(all(test, unix))]
extern crate self as tatarus_tokend;

pub mod admission;
pub(crate) mod approval_desk;
pub mod bindings;
pub mod config;
pub mod feed;
pub mod log;
pub mod mintlog;
pub(crate) mod refusal;
pub mod refusals;
pub mod replay;
pub mod revocation;
pub mod server;
pub use tatarus_token_api::wire;

pub use admission::{AdmissionLimits, Allowance, InvalidAllowance};
pub use bindings::{
    POD_BINDINGS_DIR, PodBindingJournal, PodBindingJournalError, PodBindingUnwritable,
};
pub use mintlog::{MintLog, MintLogUnavailable, WalMintLog};
pub use refusals::{REFUSAL_LINES_PER_WINDOW, REFUSAL_WINDOW_SECS};
pub use replay::MemoryReplayStore;
pub use revocation::{ReplicaView, RevocationSource, StaleRevocation};
pub use server::{
    EndpointParts, MIN_KEY_LIFE_FOR_HEALTH, ROTATE_AFTER, Rotation, RotationError, SessionChecks,
    TokenEndpoint, rotate_working_keys, serve,
};
