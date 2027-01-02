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
//!   and carrying the scope the tool needs ([`Authorizer`]). A signed operation
//!   binds the exact bytes, pinned tool, decision versions and durable intent.
//!   Even the first presentation must match. Reads consume the credential.
//!   Repeating a write can only resolve its existing commit. The connector
//!   remembers this in memory; the backend keeps the lasting list of used
//!   operations, so a restart does not free a credential.
//! - The binary requires a signed annotation task for any write. Without
//!   `--annotation-task` the connector serves reads only. Embeddings can
//!   select the same policy with [`Connector::with_annotation_task`].
//! - The resource checks the approved version and consumes the operation
//!   and approval atomically with the write. Operators can retract a note.
//! - The backend ([`BackendPort`]) is reached over a Unix socket whose peer
//!   process the kernel vouches for ([`uds`]), with a credential that only
//!   this process holds and that never enters a token, a tool result or a
//!   log. The agent and the proxy have no route to that socket.
//!
//! The Token Service verifies approval and the signed dispatch intent. The
//! connector verifies the resulting operation against its own deployment and
//! the request it receives. Proxy headers cannot supply missing evidence.
//!
//! Deploy `serve` with `--decision-versions` pointing to a local JSON file.
//! For example, a gateway enforcing Registry 3, platform 4 and finance 1 uses
//! `{"registry_version":3,"policy_bundle_versions":{"platform":4,"finance":1}}`.
//! This is the complete set for a decision. Deploy it with the signed entry
//! catalog and reload both together on `SIGHUP`. A difference from the token
//! blocks the call. The Registry and entry catalog have separate versions.
//!
//! The release contract's RC-1 ("there is no way round") and RC-3
//! ("authority only narrows") are the claims this crate exists for; see
//! `docs/release-contract.md`.

mod auth;
mod backend;
mod connector;
pub mod log;
mod record;
pub mod tools;
pub mod uds;

pub use auth::{
    AuthFailure, Authorized, Authorizer, DecisionVersions, TokenTrust, TrustReloadError,
};
pub use backend::{
    ARRIVAL_LOG_FILE, ArrivalAttribution, ArrivalKind, ArrivalRecord, BackendError, BackendFuture,
    BackendPort, ChainedArrival, CommitEvidence, DEFAULT_MAX_ARRIVAL_BYTES, JournalEntry,
    MAX_ARRIVAL_BYTES_CEILING, MemoryBackend, WriteContext, verify_arrival_log,
};
pub use connector::{
    CommitGuard, Connector, ConnectorLimits, MCP_PATH, OPERATION_ENVELOPE_HEADER,
    record_preview_digest,
};
pub use record::{
    Annotation, IdempotencyKey, MAX_IDEMPOTENCY_KEY_BYTES, MAX_NOTE_BYTES, MAX_NOTES_PER_RECORD,
    MAX_RECORD_BODY_BYTES, MAX_RECORD_ID_BYTES, Note, NoteId, NoteText, Record, RecordError,
    RecordId,
};
