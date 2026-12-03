//! Revocation and kill switch (spec: *Revocation and kill switch*, *Key
//! management*, and the staleness budgets under *Enforcement modes*).
//!
//! Three pieces, all deterministic and clock-injected (every function that
//! cares about time takes `now_ms`, Unix milliseconds):
//!
//! * [`entry`]: what can be revoked, who may lift it, and the canonical,
//!   signed wire form of a list entry.
//! * [`list`]: the signed, numbered list as an enforcement point holds it in
//!   memory ([`RevocationSet`]). Gate 2 asks it whether any identity behind a
//!   request is revoked. Kills always win: a validly signed kill is applied
//!   even when it arrives out of order, while anything permissive (a lift)
//!   needs the list to be in sequence and two people's signatures.
//! * [`freshness`]: the signed one-second heartbeat and the degradation
//!   ladder. A node that cannot prove it holds a recent list stops high-impact
//!   calls and new delegations first, and contains itself after 15 minutes.
//!
//! The Revocation *service* (durable store, push stream, global tier,
//! partition-mode declaration by two admins, break-glass) is not in this
//! crate; this crate is what every enforcement point and the Token Service
//! embed to verify and apply what that service publishes.

pub mod entry;
pub mod freshness;
pub mod list;

mod wire;

pub use entry::{
    EntryAction, ListSigner, PersonApproval, RevocationEntry, SignedEntry, TargetKind,
};
pub use freshness::{
    ActionClass, EnforcementPointKind, FreshnessBudget, FreshnessLevel, FreshnessMonitor,
    Heartbeat, HeartbeatSigner, HeartbeatVerdict, HeldVersions, SignedHeartbeat, permits,
};
pub use list::{
    ApplyOutcome, MergeReport, RequestIdentities, RevocationSet, Revoked, SignedSnapshot, Verifier,
};

/// Why a revocation artefact was refused. Every variant means "do not act on
/// this artefact"; none of them lifts anything.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RevocationError {
    /// The signature did not verify, or the signing key is not pinned.
    #[error("signature not valid for a pinned key")]
    BadSignature,
    /// The entry belongs to another list.
    #[error("entry belongs to another list")]
    WrongList,
    /// The entry targets an identity a kill entry may not revoke (gateway,
    /// controller, Token Service, SPIRE). Those need break-glass, which is
    /// a separate, two-admin, receipted procedure outside this crate.
    #[error("target is a protected platform identity")]
    ProtectedIdentity,
    /// A lift without two distinct authorised people's signatures.
    #[error("lift needs two distinct authorised signers")]
    LiftNeedsTwoSigners,
    /// A lift of a transaction entry; those expire with the record instead.
    #[error("transaction revocations cannot be lifted")]
    UnliftableTxn,
    /// A required field is missing or a value is out of range.
    #[error("invalid entry: {0}")]
    Invalid(&'static str),
    /// The wire form could not be parsed.
    #[error("malformed revocation document: {0}")]
    Malformed(&'static str),
}
