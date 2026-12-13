//! The first-party connector of Release 1a.
//!
//! [ADR 0027](https://github.com/aisecnomad/Nexus-TatarusGate/blob/main/docs/adr/0027-release-1a-is-one-qualified-path.md)
//! fixes Release 1a as one path: stock Envoy in front, buffered MCP
//! `tools/call`, and "a first-party connector that offers one internal read
//! and one reversible write. The connector alone holds the backend
//! credential, narrowly scoped, and the backend is not reachable from the
//! agent or from the proxy."
//!
//! This crate is that connector. It is an MCP tool server and an OAuth 2.1
//! resource server at once:
//!
//! - It listens on mutual TLS and serves only peers in its trust domain
//!   ([`tatarus_net::serve`]).
//! - A `tools/call` is acted on only with a credential the Token Service
//!   minted for this connector (`aud`), bound to the certificate the peer
//!   proved on the connection (`cnf`), presented by the pod it was minted for,
//!   and carrying the scope the tool needs ([`Authorizer`]). Each credential
//!   is spent on one request: a second request under the same `jti` with a
//!   different body is refused, and a repeat of the same body is the one
//!   retry the gateway may make after an unknown outcome.
//! - It offers exactly two tools ([`tools`]): `get_record`, the internal read,
//!   and `annotate_record`, the reversible write. The write is idempotent on a
//!   key the caller supplies and reversible by the operator, who can retract
//!   the note; nothing the agent can call undoes or widens anything.
//! - The backend ([`BackendPort`]) is reached over a Unix socket whose peer
//!   process the kernel vouches for ([`uds`]), with a credential that only
//!   this process holds and that never enters a token, a tool result or a
//!   log. The agent and the proxy have no route to that socket.
//!
//! What this crate does not do is decide. Policy, approval, taint and the
//! intent record are the gateway's; the connector's checks are the ones a
//! resource server owes its own resource, so that a credential captured from
//! the path, or a request that bypasses the gateway, buys nothing here.
//!
//! The release contract's RC-1 ("there is no way round") and RC-3
//! ("authority only narrows") are the claims this crate exists for; see
//! `docs/release-contract.md`.

mod auth;
mod backend;
mod connector;
mod record;
pub mod tools;
pub mod uds;

pub use auth::{AuthFailure, Authorized, Authorizer, TokenTrust};
pub use backend::{BackendError, BackendFuture, BackendPort, JournalEntry, MemoryBackend};
pub use connector::{
    CommitGuard, Connector, ConnectorLimits, MCP_PATH, OPERATION_ENVELOPE_HEADER,
    record_preview_digest,
};
pub use record::{
    Annotation, IdempotencyKey, MAX_IDEMPOTENCY_KEY_BYTES, MAX_NOTE_BYTES, MAX_NOTES_PER_RECORD,
    MAX_RECORD_BODY_BYTES, MAX_RECORD_ID_BYTES, Note, NoteId, NoteText, Record, RecordError,
    RecordId,
};
