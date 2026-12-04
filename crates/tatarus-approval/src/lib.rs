//! Human approval for held calls (spec: *Human approval*).
//!
//! What a person approves is the digest `H` of the exact request that will
//! run; nothing else. This crate holds the deterministic parts of that
//! contract, shared by the Engine (which computes `H` before accepting an
//! approval fact), the Token Service (which recomputes it at mint) and the
//! Token Vault (which recomputes it at credential release):
//!
//! * [`digest`]: the canonical subject and `H = SHA-256(JCS(subject))`.
//! * [`code`]: the 8-character keyed entry code (a MAC over `H` under a key
//!   only the Token Service holds) that entry mode makes the approver type.
//! * [`ticket`]: the ticket state machine, its clocks, single use, per-rule
//!   approvals and approver eligibility.
//! * [`throughput`]: pending and hourly limits, lanes and duplicate
//!   suppression, which keep approvers from being flooded into rubber-stamping.
//! * [`webauthn`]: the Token Service's check of an approver's WebAuthn
//!   assertion. It is the only way to build the [`ticket::VerifiedAssertion`]
//!   that a ticket records.
//!
//! Out of scope here: the Approval Verifier page, enrolment of approvers'
//! credentials in the Registry, and the Approval Broker's routing, rota,
//! reminders and notices.

pub mod code;
pub mod digest;
pub mod throughput;
pub mod ticket;
pub mod webauthn;

pub use code::{EntryCode, EntryCodeKey};
pub use digest::{ApprovalSubject, shape_digest};
pub use throughput::{
    Admission, ApprovalRequest, Lane, Refusal, Resolution, ThroughputGovernor, ThroughputLimits,
};
pub use ticket::{
    ActionClass, ApprovalProgress, ApproverSpec, ApproverStanding, HoldingRule, MintRequest,
    PrincipalKind, Redemption, Ticket, TicketSpec, TicketState, VerifiedAssertion, VoidReason,
};

/// Why an approval operation was refused. None of these unlocks anything.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ApprovalError {
    /// An input violates the contract (empty field, bad shape).
    #[error("invalid approval input: {0}")]
    Invalid(&'static str),
    /// The ticket's clock ran out.
    #[error("ticket expired")]
    Expired,
    /// The ticket is not waiting for approvals.
    #[error("ticket is not pending")]
    NotPending,
    /// The ticket has not collected every holding rule's approvals.
    #[error("ticket is not approved")]
    NotApproved,
    /// The ticket was already redeemed: approvals are single use.
    #[error("approval already used")]
    AlreadyUsed,
    /// The ticket was voided (digest or preview changed, revocation).
    #[error("ticket voided")]
    Voided,
    /// The assertion signed a different `H` than the ticket holds.
    #[error("assertion is for a different request")]
    DigestMismatch,
    /// The WebAuthn challenge is unknown, already used, or older than 5 min.
    #[error("challenge unknown, used or expired")]
    ChallengeInvalid,
    /// The approver is not allowed to approve this rule.
    #[error("approver not eligible: {0}")]
    NotEligible(&'static str),
    /// Entry mode applies and no valid entry code was typed.
    #[error("entry code missing or wrong")]
    EntryCode,
    /// An approval no longer counts (approver revoked or left the group).
    #[error("an approval was withdrawn; ticket back to pending")]
    ApprovalWithdrawn,
    /// A primitive failed.
    #[error("cryptographic failure")]
    Crypto,
}
