//! Shared vocabulary of Nexus TatarusGate.
//!
//! Every other crate in the workspace speaks in the types defined here: who is
//! calling ([`SpiffeId`], [`Subject`]), which delegation tree a call belongs to
//! ([`Txn`]), what kind of action a tool performs ([`ActionClass`], [`Effect`]),
//! how far content may be trusted ([`DataZone`], [`TaintFlags`]) and why a call
//! was refused ([`Reason`]).
//!
//! Three rules shape the crate.
//!
//! 1. **Parse, don't validate.** A value of one of these types has already been
//!    checked. A [`Namespace`] is a valid namespace, a [`SpiffeId`] is a
//!    well-formed SPIFFE ID, and no later code needs to look again.
//! 2. **Unknown means dangerous.** Where a value can be absent, the type says
//!    what absence means, and it is always the restrictive reading: a tool with
//!    no action class is in every high-impact class, an agent with no autonomy
//!    level has the lowest, and a taint record that cannot be read is tainted.
//! 3. **No ambient authority.** Nothing here reads a clock, a random source, a
//!    file or the network. Callers pass those in, which keeps every decision a
//!    function of its inputs and makes it testable.
//!
//! The crate has no cryptography and no I/O, and depends only on `serde` and
//! `thiserror`.
//!
//! # Examples
//!
//! Parse a SPIFFE identity and inspect its trust domain:
//!
//! ```
//! use tatarus_core::SpiffeId;
//!
//! let id = SpiffeId::parse("spiffe://prod.example/ns/agents/sa/recon")?;
//! assert_eq!(id.trust_domain(), "prod.example");
//! assert_eq!(id.path(), "/ns/agents/sa/recon");
//! # Ok::<(), tatarus_core::SpiffeIdError>(())
//! ```
//!
//! Track taint across a delegation tree:
//!
//! ```
//! use tatarus_core::TaintFlags;
//!
//! let after_web_scrape = TaintFlags { untrusted_content: true, ..TaintFlags::CLEAN };
//! let after_pii_read   = TaintFlags { sensitive_data: true,    ..TaintFlags::CLEAN };
//!
//! let combined = after_web_scrape.join(after_pii_read);
//! assert!(combined.is_exfiltration_risk());
//! ```
//!
//! Data zones decide whether content may instruct an agent:
//!
//! ```
//! use tatarus_core::DataZone;
//!
//! assert!(DataZone::Zone1.may_instruct());   // pinned system prompt
//! assert!(!DataZone::Zone3.may_instruct());  // web page — data only
//!
//! // Combining zones takes the less trusted one.
//! assert_eq!(DataZone::Zone1.combine(DataZone::Zone3), DataZone::Zone3);
//! ```

mod action;
mod custody;
mod digest;
mod grant;
mod ids;
pub mod kill_switch;
pub mod limits;
mod mode;
mod outcome;
mod reason;
mod refusal;
mod spiffe;
mod taint;
mod time;
mod zone;

pub use action::{
    ActionClass, ActionClasses, AutonomyLevel, Effect, PostKillExecution, RevocationCheck,
    TrustTier,
};
pub use custody::KeyCustody;
pub use digest::{DigestParseError, Sha256Digest};
pub use grant::{
    FieldOrigin, GrantBound, GrantClause, GrantIssuer, GrantProof, GrantSelector, GrantSource,
    SignedTaskGrant, TaskGrant,
};
pub use ids::{
    BackendName, GroupName, IdError, Jti, KeyId, Namespace, OperationId, PersonId, PodUid,
    ResourceUri, RouteId, RuleId, ScopeName, Subject, TicketId, ToolName, TraceId, Txn, UserHandle,
};
pub use mode::{Assurance, EnforcementMode};
pub use outcome::Outcome;
pub use reason::{
    JSONRPC_HEADER_BODY_MISMATCH, JSONRPC_REFUSAL, JSONRPC_URL_ELICITATION_REQUIRED, Reason,
    ReasonKind, Stage,
};
pub use refusal::Refusal;
pub use spiffe::{SpiffeId, SpiffeIdError, TrustDomain};
pub use taint::{
    Declassification, DeclassificationRule, ScopedTaint, TaintCategory, TaintFlags, TaintLabel,
    TaintView,
};
pub use time::{Clock, ManualClock, SystemClock, UnixMillis};
pub use zone::DataZone;
