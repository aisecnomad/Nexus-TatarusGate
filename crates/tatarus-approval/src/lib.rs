//! Human approval security kernel for Nexus TatarusGate (`ADR 0012`).
//!
//! When policy holds a high-impact or sensitive call for human approval, the
//! agent that initiated the request is treated as untrusted: it may try to show
//! an approver one request and execute another, replay a past approval, collude
//! across linked delegation trees, flood approver queues into rubber-stamping,
//! or smuggle control and bidirectional-override characters onto a signing page.
//!
//! This crate implements the deterministic cryptographic, state-machine,
//! rendering, and capacity invariants that bind a human approver's hardware-
//! backed WebAuthn signature to **one exact canonical request**:
//!
//! - [`digest`]: the canonical approval subject and `H = SHA-256(JCS(subject))`,
//!   recomputed independently by the Engine, the Token Service, and the Token
//!   Vault (`ADR 0012`), plus `request_key` for duplicate suppression and
//!   `shape_digest` for dispatch-intent argument binding.
//! - [`code`]: domain-separated 8-character Crockford Base32 confirmation codes:
//!   keyed [`EntryCode`]s (HMAC-SHA-256 over `H` under a per-tenant, per-day
//!   Token Service secret, never shown on the signing page) and public
//!   [`CompareCode`]s, plus mandatory platform-floor escalation to entry mode.
//! - [`webauthn`]: strict WebAuthn Level 2 assertion verification (`webauthn.get`,
//!   exact HTTPS origin, no cross-origin framing, RP-ID hash, `UP` and `UV`
//!   flags, backup-flag consistency, strict minimal DER ES256 and Ed25519
//!   verification against [`tatarus_registry::Registry`] credentials, and
//!   post-signature monotonic `signCount` clone detection).
//! - [`ticket`]: single-use ticket lifecycle (`Pending -> Approved -> Redeemed`,
//!   plus terminal `Denied`, `Expired`, `Void`), brute-force wrong-code voiding,
//!   separation-of-duties and transitive linked-tree eligibility, rota on-duty
//!   checks, challenges bound server-side to the holding rule they were issued
//!   for, distinct people across a ticket's group rules (unless the ticket opts
//!   out with `distinct_person_across_rules`), re-checking at mint and on Engine
//!   retry that the signing credential still binds to the same person and key,
//!   mid-flight user
//!   deactivation, Engine `VerifiedApprovals` emission,
//!   and Token Service single-use mint redemption emitting
//!   [`tatarus_wal::statement::ApprovalUse`], plus protocol pause signals.
//! - [`display`]: deterministic signing-page and independent-notice rendering
//!   from one stored ticket representation, neutralizing control, zero-width,
//!   and Unicode bidirectional-override characters, structurally excluding
//!   [`EntryCode`] from the signing page, and emitting fixed static labels only
//!   for deep-path auditor findings.
//! - [`throughput`]: approval capacity governance across priority lanes,
//!   per-tree/agent/user/team limits, repeated-denial tree suspension,
//!   duplicate suppression, 15-minute denial memory, fast-decision flagging,
//!   and approval-pressure security alerts.
//!
//! # Security invariants
//!
//! 1. **No ambient authority.** Nothing in this crate reads the system clock,
//!    environment variables, files, or network sockets. Time enters as
//!    [`UnixMillis`](tatarus_core::UnixMillis), randomness comes exclusively
//!    from `tatarus-crypto`, and credentials come from a verified
//!    [`Registry`](tatarus_registry::Registry).
//! 2. **Verification witnesses.** Only [`webauthn::verify_assertion`] and
//!    [`payment::verify_payment_assertion`], which share one verification, can
//!    construct a [`VerifiedAssertion`]; its fields are private. The
//!    [`VerifiedApprovals`] this crate makes come only from
//!    [`Ticket::verify_for_engine`] and [`Ticket::redeem_at_mint`], but that
//!    type belongs to `tatarus-policy`, which gives it a public constructor
//!    (`from_verified_assertions`) because it carries an obligation on its
//!    caller and not a proof, so a value of it is evidence only if it came from
//!    those two. [`Ticket::redeem_at_mint`] transitions the ticket to
//!    `Redeemed` before returning [`Redemption`], making double redemption
//!    impossible.
//! 3. **Refusal vs outage separation.** Capacity exhaustion on an approver
//!    group queue maps to [`Reason::ApprovalCapacity`] (HTTP 503 with
//!    `Retry-After`), whereas policy holds, denials, expirations, voids, and
//!    requester rate caps map to non-503 [`Reason`] codes.
//! 4. **The signing page does not choose what is required.** Whether an
//!    approval must be a payment confirmation is fixed when the ticket is
//!    registered ([`TicketSpec::payment`]) and enforced by
//!    [`Ticket::record_assertion`], not by the script the page runs. A ticket
//!    that is not registered with [`PaymentPolicy::Required`] accepts the
//!    standard ceremony, so for it a lying page can skip the payment dialog:
//!    see [`payment`] for what protects such a ticket instead.
//!
//! # Known limits, open
//!
//! Found by an independent review of the payment confirmation, the Verifier
//! page and the drill tickets, and not fixed here:
//!
//! - **The wire format of a payment confirmation is unverified** against a
//!   response captured from a browser (the member naming the relying party may
//!   be `rp`, not `rpId`). Until it is, a [`PaymentPolicy::Required`] ticket
//!   may be impossible to approve in a real browser, and the failure is a
//!   refusal, never an approval.
//! - **Whether the browser fetches the instrument icon under the page's
//!   policy** is unknown, and the route table has no static file to serve one
//!   (see [`page`]).
//! - **The drill ledger trusts its caller.** [`DrillLedger::record_unanswered`]
//!   takes any ticket id and group with no proof the drill went unanswered, so
//!   invented ids pad the unanswered count. (An answer that does arrive
//!   replaces a silence recorded before it, so silence cannot hide a false
//!   accept.) Three wrong codes void a drill with no outcome of its own, so an
//!   approver who signed three times and typed the wrong code is recorded
//!   nowhere. A rejection comes in with an unauthenticated person, and the
//!   Verifier has no route that carries one. The time to decide is measured
//!   from creation and not from delivery, the false-accept rate is floored to
//!   basis points, and the responder digest is unkeyed, so guessable person ids
//!   can be tested against it (it is kept out of `Debug` output). A drill whose
//!   shown value differs from the page's only by the quotes JSON puts around a
//!   string registers, and the approver cannot tell it from the request.
//! - **A drill cannot present the payment dialog**, so a drill is
//!   distinguishable from a real payment approval and the false-accept rate it
//!   measures need not carry over to one.
//! - **`Ticket::register` does not check** the subject, the action classes or
//!   the effect against the Registry; they are the caller's. `ApprovalSubject`
//!   has no tenant, and `redeem_at_mint` takes none.
//! - **The page does not show** `sub`, the actor chain, the expiry, the tool
//!   pin or the holding rules.
//! - **A payee is the agent's text.** The plain-name profile ([`payment`])
//!   removes blank, invisible and look-alike scripts but not free text such as
//!   a name that reads like an instruction. Showing a label looked up from
//!   registry data keyed by the account is the structural fix.

pub mod code;
pub mod digest;
pub mod display;
pub mod drill;
pub mod page;
pub mod payment;
pub mod semantic;
pub mod throughput;
pub mod ticket;
pub mod webauthn;

pub use code::{
    CompareCode, DEFAULT_CROSS_MIDNIGHT_GRACE, EntryCode, EntryCodeKey,
    duration_since_utc_midnight, effective_code_mode, utc_day_for,
};
pub use digest::{ApprovalSubject, PreviewBinding, shape_digest};
pub use display::{
    ArgumentDisplay, ArgumentMetadata, AuditorVerdict, CumulativeSpendSummary, DisplayInput,
    IndependentNoticeView, MAX_DISPLAY_ARGUMENTS, MAX_DISPLAY_FIELD_CHARS, NoticeCode,
    PreviewBanner, SanitizedText, SigningPageCode, SigningPageView, render_views,
    sanitize_display_text,
};
pub use drill::{
    DrillError, DrillLedger, DrillMismatch, DrillOutcome, DrillResponse, DrillTicket, DrillViews,
    GroupReport, LedgerError, RateReport,
};
pub use page::{
    AssertionSubmission, CeremonyKind, CeremonyRequest, PageError, PageResponse, PaymentCeremony,
    RouteRefusal, SECURITY_HEADERS, SubmissionError, VerifierRoute, content_security_policy,
    escape_html, parse_submission, refusal_response, render_signing_page, result_response, route,
};
pub use payment::{
    AmountMember, CurrencyExponents, PaymentAmount, PaymentInstrument, PaymentMembers,
    PaymentPolicy, PaymentTerms, PaymentTermsError, verify_payment_assertion,
};
pub use tatarus_policy::{ApproverCount, Approvers, CodeMode, Hold, VerifiedApprovals};
pub use throughput::{
    AdmissionOutcome, ApprovalPressureAlert, ApprovalRequest, GovernorMapSizes, GroupMetrics, Lane,
    MAX_PENDING_TICKETS, MAX_TRACKED_KEYS, PressureKind, ResolutionKind, SWEEP_INTERVAL,
    TREE_STATE_TTL, ThroughputGovernor, ThroughputLimits, ThroughputRefusal,
};
pub use ticket::{
    CHALLENGE_TTL, ChallengeId, DEFAULT_DISTINCT_PERSON_ACROSS_RULES, DEFAULT_MIN_READ_DURATION,
    DEFAULT_POLL_AFTER_MS, ExclusionContext, HoldingRule, MAX_ASYNC_TTL, MAX_WRONG_CODE_ATTEMPTS,
    PauseSignal, ProtocolSurface, RecordedApproval, Redemption, RetryCaller, SINGLE_APPROVER_TTL,
    TWO_APPROVER_TTL, Ticket, TicketProgress, TicketSpec, TicketState, VoidReason,
    check_on_duty_availability, pause_signal_for_ticket,
};
pub use webauthn::{
    AssertionError, AssertionResponse, Ceremony, RelyingParty, VerifiedAssertion,
    der_signature_to_fixed, derive_webauthn_challenge, encoded_webauthn_challenge,
    verify_assertion,
};

use tatarus_core::Reason;

/// Errors returned by human-approval operations.
///
/// Error messages never embed caller argument payloads, entry codes, or policy
/// rule source text. Every variant maps deterministically to a caller-safe
/// [`Reason`] via [`ApprovalError::reason`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ApprovalError {
    /// A subject or ticket parameter violates structural bounds or invariants.
    #[error("invalid approval input: {0}")]
    Invalid(&'static str),
    /// A `SelfUser` hold was requested on a tree whose `sub` is a workload service.
    #[error("a service workload cannot approve a call as a human user")]
    WorkloadCannotSelfApprove,
    /// An agent in the actor chain or a linked tree is absent from the Registry,
    /// so its accountable owner cannot be checked for separation of duties.
    #[error("actor chain names an unregistered workload")]
    UnknownActorInChain,
    /// Nobody eligible to approve a group hold is currently on duty in its rota.
    #[error("no eligible approver is currently on duty")]
    ApproverUnavailable,
    /// The ticket expired before all required approvals were collected or redeemed.
    #[error("approval ticket has expired")]
    Expired,
    /// An operation requiring a pending ticket encountered another state.
    #[error("approval ticket is not pending")]
    NotPending,
    /// An operation requiring a fully approved ticket encountered another state.
    #[error("approval ticket does not yet hold all required approvals")]
    NotApproved,
    /// An approver explicitly rejected the held call.
    #[error("approval request was denied by an approver")]
    Denied,
    /// The ticket was already redeemed for an operation; approvals are single-use.
    #[error("approval ticket has already been redeemed")]
    AlreadyRedeemed,
    /// The ticket is permanently void (`PreviewChanged`, `TooManyWrongCodes`, etc.).
    #[error("approval ticket is void: {0:?}")]
    Void(VoidReason),
    /// Recomputed `H` or assertion `H` does not match the ticket's pinned `H`.
    #[error("recomputed request digest H does not match the ticket")]
    DigestMismatch,
    /// Retry caller `sub`, `actor`, or `txn` does not match the ticket's owner.
    #[error("retry caller identity or delegation tree does not match the ticket")]
    CallerMismatch,
    /// The WebAuthn challenge is unknown to this ticket, expired, or already used.
    #[error("approval challenge is unknown, expired, or already used")]
    ChallengeInvalid,
    /// The assertion's rule is not one of the rules holding this ticket.
    #[error("assertion names a rule that does not hold this ticket")]
    UnknownHoldingRule,
    /// The approver is ineligible for this rule (self-approval, owner conflict,
    /// linked-tree conflict, revoked, or outside the group).
    #[error("approver is not eligible for this holding rule: {0}")]
    NotEligible(&'static str),
    /// The same person already recorded an approval for this holding rule.
    #[error("approver has already signed for this holding rule")]
    DuplicateApproverForRule,
    /// The same person already approved another holding rule of this ticket, and the
    /// ticket requires distinct people across rules.
    #[error("approver has already signed for another holding rule of this ticket")]
    DuplicateApproverAcrossRules,
    /// Entry mode is required, and the typed code is missing or wrong, or no key was supplied.
    #[error("entry confirmation code is missing or invalid")]
    EntryCodeInvalid,
    /// The ticket requires a payment confirmation and the assertion is not one that checked
    /// the ticket's own payment terms.
    #[error("the ticket requires a payment confirmation that shows its own terms")]
    PaymentConfirmationRequired,
    /// A ticket that requires a payment confirmation has arguments its payment terms cannot
    /// be read from.
    #[error("the ticket's payment terms cannot be read from its arguments: {0}")]
    PaymentTerms(PaymentTermsError),
    /// Cryptographic key derivation or random number generation failed.
    #[error("cryptographic operation failed")]
    Crypto,
}

impl ApprovalError {
    /// Maps this error to the closed [`Reason`] vocabulary returned to callers.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        match self {
            Self::ApproverUnavailable => Reason::ApproverUnavailable,
            Self::Expired => Reason::ApprovalExpired,
            Self::Denied => Reason::ApprovalDenied,
            Self::AlreadyRedeemed
            | Self::Void(_)
            | Self::DigestMismatch
            | Self::CallerMismatch
            | Self::ChallengeInvalid
            | Self::EntryCodeInvalid => Reason::ApprovalVoid,
            Self::NotPending | Self::NotApproved | Self::PaymentConfirmationRequired => {
                Reason::ApprovalRequired
            }
            Self::Invalid(_)
            | Self::PaymentTerms(_)
            | Self::WorkloadCannotSelfApprove
            | Self::UnknownActorInChain
            | Self::UnknownHoldingRule
            | Self::NotEligible(_)
            | Self::DuplicateApproverForRule
            | Self::DuplicateApproverAcrossRules => Reason::PolicyError,
            Self::Crypto => Reason::DependencyUnavailable,
        }
    }
}
