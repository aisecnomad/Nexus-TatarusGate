//! Agent2Agent (A2A) mediation in Nexus TatarusGate: the protocol knowledge
//! that the A2A gates need, with no I/O.
//!
//! This crate reads what an A2A client sends and decides nothing about
//! whether it is allowed. It opens no socket, reads no clock and draws no
//! random number: the caller owns all of that. Every function is a pure
//! function of its arguments, and every input it reads is untrusted and
//! bounded.
//!
//! # Two forms, one set of operations
//!
//! A2A has two forms on the wire that the gateway serves, and it serves both
//! as the same eleven operations:
//!
//! | | Current ([`Form::Current`]) | Legacy ([`Form::Legacy`]) |
//! |---|---|---|
//! | Revision | 1.0 | 0.3 |
//! | Method names | `SendMessage`, `GetTask`, ... | `message/send`, `tasks/get`, ... |
//! | `A2A-Version` | `1.0` | `0.3`, or none |
//! | Message role | `ROLE_USER` | `user` |
//! | Parts | one of `text`, `url`, `data` | `kind` and the member it names |
//!
//! A request in the legacy form is passed through, not refused for its
//! version (MED-106), and it is authorised as the operation its method name
//! maps to (MED-107). A method that maps to none of the operations is
//! refused (MED-108). Each operation is authorised and rate-limited on its
//! own (MED-109, MED-110): [`Operation`] is the key for both. The two forms
//! are never translated into each other.
//!
//! # The path of a request
//!
//! 1. [`classify`] reads the body (strict JSON, one object, no batch, at most
//!    2 MiB), the envelope, the method, the `A2A-Version` header against the
//!    method, and the parameters against the member list of the operation.
//! 2. The caller takes [`Request::operation`], [`Request::task_id`],
//!    [`Request::context_id`], [`Request::reference_task_ids`] and
//!    [`Request::push_registration`] to the places that decide.
//! 3. [`Request::canonical_bytes`] is what is forwarded: the request as one
//!    canonical document, so that what the agent reads is what was
//!    authorised.
//!
//! # Why the reader is stricter than the agent behind it
//!
//! The reference implementation reads parameters with a protobuf JSON parser
//! that accepts `task_id` as well as `taskId` and ignores any member it does
//! not know, and with pydantic models that do the same for the 0.3 form. A
//! gateway that read only `taskId` would see no task in
//! `{"task_id": "someone else's"}` and decide that the call starts a new
//! one, while the agent continued the other. So there is exactly one way to
//! write each member, and a request with any other member is refused. The
//! same goes for `null`, an empty identifier, a part with two contents and a
//! file with both `bytes` and `uri`. The cost is that a client that sends a
//! member the specification does not give it is refused. `tests/
//! properties.rs` checks what this crate reads against what an independent
//! JSON parser reads from the same bodies. The reference implementation
//! itself has been read, not run: ADR 0026 says what that leaves open.
//!
//! # Ownership, cards and push notifications
//!
//! * [`Directory`] issues the gateway's own task and context keys, remembers
//!   who owns each, and refuses every identifier a request names that is not
//!   the caller's, with one answer for "unknown" and "not yours" (MED-111 to
//!   MED-113).
//! * [`AgentCard`] reads a card strictly, pins it by the digest of its
//!   canonical bytes, verifies its signatures under pinned keys only and
//!   never follows a key URL, builds the card the gateway serves in its place
//!   and says which payload types the card declares (MED-115 to MED-123,
//!   MED-125, MED-127, MED-147).
//! * [`PushPolicy`] keeps webhooks off unless enabled, accepts only a webhook
//!   the Registry recorded, and describes each delivery as a send to an
//!   external sink that is decided again when it is made (MED-128 to
//!   MED-131).
//!
//! None of them is wired into a gate yet: this crate is the part of the
//! mediation that has no I/O, and ADR 0026 says what is and is not shown.
//!
//! # What a caller is never told
//!
//! Every error type here has fixed messages and holds no text from the input
//! it describes. [`Rejected::reply`] writes the same JSON-RPC refusal that
//! the MCP crate writes.
//!
//! # Example
//!
//! ```
//! use http::{HeaderMap, HeaderValue};
//! use tatarus_a2a::{Form, Operation, classify};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut headers = HeaderMap::new();
//! headers.insert("a2a-version", HeaderValue::from_static("1.0"));
//! let body = br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"task-1"}}"#;
//!
//! let request = classify(&headers, body)?;
//! assert_eq!(request.operation(), Operation::GetTask);
//! assert_eq!(request.form(), Form::Current);
//! assert_eq!(request.task_id(), Some("task-1"));
//!
//! // The protobuf spelling of a member is not an alias for the JSON one: a
//! // request that uses it is refused rather than read two ways.
//! let body = br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"a","task_id":"b"}}"#;
//! assert!(classify(&headers, body).is_err());
//! # Ok(())
//! # }
//! ```

mod card;
mod directory;
mod error;
mod keys;
pub mod limits;
mod members;
mod message;
mod operation;
mod push;
mod request;
mod rewrite;
mod version;
mod webhook;

pub use card::{
    AgentCard, CARD_PATH, CardError, CardPin, DeclaredTypes, MAX_CARD_BYTES, Origin, PinnedKeys,
    Signing, UndeclaredType,
};
pub use directory::{
    Authorised, DenialKind, Denied, Directory, DirectoryLimits, Entry, KillTarget,
    MAX_BACKEND_ID_BYTES, Owner, Placement, RegisterError,
};
pub use error::{Rejected, RequestError};
pub use keys::{ContextKey, KeyError, KeySource, SystemKeys, TaskKey};
pub use message::{Message, Part};
pub use operation::{Form, Operation, TaskAccess};
pub use push::{PushRegistration, Secret, WebhookAuthentication};
pub use request::{Request, classify};
pub use rewrite::{Identifiers, RewriteError};
pub use version::VERSION_HEADER;
pub use webhook::{Delivery, PushPolicy, PushRefusal, WebhookRegistry};
