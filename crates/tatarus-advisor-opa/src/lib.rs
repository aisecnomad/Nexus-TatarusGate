//! The external policy advisor, asked over a local Open Policy Agent
//! (`RMP-048`, `POL-028` to `POL-031`).
//!
//! A team that keeps rules in Rego runs its own OPA beside the Engine. The
//! Engine asks it about a call that Cedar would let through, and the advisor
//! can deny the call or hold it for approval. It cannot permit one:
//! [`AdvisorVerdict`](tatarus_engine::AdvisorVerdict) has no such value, and
//! the Engine consults the advisor only after Cedar has decided.
//!
//! This crate is the adapter between the Engine's port
//! ([`PolicyAdvisorPort`](tatarus_engine::PolicyAdvisorPort)) and OPA's Data
//! API. There is no Rego evaluator here (`POL-028`).
//!
//! # The contract
//!
//! [`contract`] fixes both directions.
//!
//! The Engine sends `POST <decision path>?strict-builtin-errors=true` with
//! the body `{"input":<document>}`. The document is
//! [`DecisionInput::canonical_document`](tatarus_policy::DecisionInput::canonical_document):
//! the bytes whose SHA-256 is the permit's input digest, in the layout
//! `tatarus-policy/decision-input/1`. The advisor is sent what the Engine
//! evaluated, and nothing else (`POL-029`).
//!
//! The advisor answers `allow`, `deny` or `require_approval` (`POL-030`), as
//! the value of the rule the path names. See [`contract`] for the members.
//!
//! # What each failure becomes
//!
//! | What happened | The port's answer | The caller is told |
//! | --- | --- | --- |
//! | No answer inside the deadline | `Timeout` | `503` |
//! | No socket, nothing listening, or a listener that runs as another account | `Unavailable` | `503` |
//! | OPA says it is overloaded or not ready (`429`, `502`, `503`, `504`) | `Unavailable` | `503` |
//! | An answer that cannot be used: any other status (a policy that failed to evaluate is `500`), bytes that are not HTTP, a body that is not the contract's, an undefined decision | `Malformed` | deny, `policy_error` |
//! | A decision input whose document is over the configured limit, or that has no canonical form | `Malformed`, and nothing is sent | deny, `policy_error` |
//!
//! Nothing here turns a failure into "no objection". An OPA that is asked for
//! a rule it does not define answers `200` with no result, and that is an
//! answer that cannot be used: a path that is misspelt denies every call on
//! the routes that consult the advisor, and does not silently stop asking.
//!
//! # Who is on the socket
//!
//! A path is only a name. A process that could bind the advisor's path would
//! answer `allow` to everything and switch the team's restrictions off, so
//! the adapter talks only to a listener that runs as the configured account
//! ([`PeerCredPolicy`](tatarus_net::PeerCredPolicy)), checked against the
//! kernel's record before a byte is sent.

pub mod advisor;
pub mod contract;

pub use advisor::{OpaAdvisor, OpaAdvisorError, OpaConfig};
pub use contract::{
    DEFAULT_DEADLINE, DEFAULT_MAX_INPUT_BYTES, DecisionPath, InvalidDecisionPath, MAX_ANSWER_BYTES,
    MAX_DEADLINE, MAX_INPUT_BYTES, UNNAMED_DENY, read_answer, request_body,
};
