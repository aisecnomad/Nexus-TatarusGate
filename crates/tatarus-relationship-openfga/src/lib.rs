//! The relationship store, asked over a real OpenFGA (`RMP-057`, `ARCH-182`).
//!
//! Gate 5 asks two questions about a call that names a record: does the user
//! have the required relationship to the record, and is the record in the
//! record set of the task (`POL-129`). [`tatarus_relationship`] decides what
//! the answers mean. This crate is the adapter between its port
//! ([`RelationshipStorePort`](tatarus_relationship::RelationshipStorePort))
//! and the HTTP API of an OpenFGA server. There is no relationship evaluator
//! here.
//!
//! # The contract
//!
//! [`contract`] fixes both directions.
//!
//! One consultation is one `POST /stores/<store>/batch-check` that carries
//! both questions, the pinned authorization model and
//! `HIGHER_CONSISTENCY`, so that a relationship that was removed is not
//! answered from a cache inside OpenFGA. The answer is used only if it is
//! `200`, names the pinned model in its `Openfga-Authorization-Model-Id`
//! header, and holds exactly one boolean for each of the two questions.
//!
//! # What each failure becomes
//!
//! | What happened | The port's answer |
//! | --- | --- |
//! | No answer inside the deadline (50 ms at most) | `Timeout` |
//! | No listener, a failed handshake, a server that proves another SPIFFE ID, a connection that ends early | `Unavailable` |
//! | `429` or any `5xx`, or internal errors with no negative or invalid result | `Unavailable` |
//! | A negative answer alongside an internal error | `MalformedReply` |
//! | A question hits the model resolution limit | `TraversalLimitExceeded` |
//! | Any other status, an answer under another model, a body that is not the contract's, a question OpenFGA calls invalid | `MalformedReply` |
//!
//! [`RelationshipAdapter`](tatarus_relationship::RelationshipAdapter) turns
//! every one of them into `503`, and falls back to an answer it cached at
//! most five seconds ago only for `Unavailable` and `Timeout` and only for a
//! read-only tool. A malformed answer or traversal failure invalidates the
//! cached decision for that query, even if the next call encounters an outage.
//!
//! # Who answers
//!
//! The adapter speaks through the mutual TLS client of [`tatarus_net`] and
//! sends a request only to a server that proved the configured SPIFFE ID.
//! OpenFGA does not verify client certificates itself, so the listener the
//! adapter reaches is expected to be a mesh sidecar in front of OpenFGA that
//! does. Who may *write* relationships is decided there, and not by this
//! crate.

pub mod contract;
pub mod store;

pub use contract::{
    Contract, InvalidModelId, InvalidTypeName, MAX_REPLY_BYTES, Mapping, ModelId, TypeName,
    read_reply,
};
pub use store::{
    BearerToken, MAX_BEARER_TOKEN_BYTES, MAX_IN_FLIGHT, MAX_PROBE_TIMEOUT, OpenFgaConfig,
    OpenFgaError, OpenFgaStore,
};
