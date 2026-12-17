//! The JSON documents the desk API, the intake API and the signing page
//! exchange.
//!
//! Every document is plain data: strings, numbers, booleans and lists of
//! those, with `deny_unknown_fields` so that a field nobody reads cannot be
//! smuggled in. Identifiers travel as text and are parsed by the receiver with
//! the validating constructors of `tatarus-core`; a document that does not
//! parse is refused as malformed, never partly applied.

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::{
    ActionClass, DataZone, Effect, ResourceUri, RuleId, ScopeName, Sha256Digest, SpiffeId, Subject,
    TaintFlags, UnixMillis,
};

/// The page asks for a challenge for one holding rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    /// The policy rule the approver signs for.
    pub rule: String,
    /// What the approver is about to sign for. The desk derives a different
    /// challenge for each decision, so the choice is made before the
    /// authenticator signs and is covered by the signature. It is required:
    /// a request that does not say gets no challenge.
    pub decision: Decision,
}

/// A fresh challenge the browser hands to the authenticator (`APR-032`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedChallenge {
    /// The desk's identifier of this challenge, base64url, returned with the
    /// assertion so the desk can find the ceremony it issued.
    pub challenge_id: String,
    /// The WebAuthn challenge, base64url: `SHA-256(domain || 0 || id || H)`.
    pub challenge: String,
    /// The relying-party ID the authenticator must scope the assertion to.
    pub rp_id: String,
    /// The rule the challenge was issued for; an assertion for another rule is
    /// refused.
    pub rule: String,
    /// The decision the challenge was issued for; an assertion submitted with
    /// the other decision does not verify.
    pub decision: Decision,
    /// How long the challenge may be used, in milliseconds.
    pub expires_in_ms: u64,
}

/// What the approver decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Sign in favour of the request.
    Approve,
    /// Reject the request; the ticket ends.
    Deny,
}

impl From<Decision> for tatarus_approval::SignedDecision {
    fn from(decision: Decision) -> Self {
        match decision {
            Decision::Approve => Self::Approve,
            Decision::Deny => Self::Deny,
        }
    }
}

/// A WebAuthn assertion as the signing page submits it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionSubmission {
    /// The rule the assertion is for.
    pub rule: String,
    /// Approve or deny. This field only selects which challenge the desk
    /// verifies the signature against: the decision that takes effect is the
    /// one the signed challenge was derived for, and a submission whose
    /// decision differs from it is refused as a challenge mismatch.
    pub decision: Decision,
    /// The `challenge_id` of the [`IssuedChallenge`] that was signed.
    pub challenge_id: String,
    /// The credential ID the authenticator presented (`rawId`), base64url.
    pub credential_id: String,
    /// `authenticatorData`, base64url.
    pub authenticator_data: String,
    /// `clientDataJSON`, base64url.
    pub client_data_json: String,
    /// The signature, base64url.
    pub signature: String,
    /// The code typed from the independent notice, in entry mode (`APR-033`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_code: Option<String>,
    /// Whether the page obtained the assertion through the browser's own
    /// payment confirmation (Secure Payment Confirmation, `APR-077`). The
    /// desk does not believe this flag: it verifies the client data's type
    /// and payment fields itself, and uses the flag only to name the refusal
    /// precisely when a payment ticket gets a plain assertion.
    #[serde(default)]
    pub spc_used: bool,
}

impl fmt::Debug for AssertionSubmission {
    /// The entry code is a secret; it is never written out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionSubmission")
            .field("rule", &self.rule)
            .field("decision", &self.decision)
            .field("challenge_id", &self.challenge_id)
            .field("credential_id", &self.credential_id)
            .field(
                "entry_code",
                &self.entry_code.as_ref().map(|_| "<redacted>"),
            )
            .field("spc_used", &self.spc_used)
            .finish_non_exhaustive()
    }
}

/// What one accepted assertion did to the ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    /// Counted toward its rule; other rules or approvers are still needed.
    Recorded,
    /// Every holding rule is satisfied; the caller may retry with the ticket.
    Approved,
    /// An eligible approver rejected the request; the ticket is denied.
    Denied,
}

/// The desk's answer to an accepted assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionOutcome {
    /// What happened.
    pub outcome: OutcomeKind,
    /// How many holding rules still lack approvals.
    pub unsatisfied_rules: usize,
    /// Whether any approver of this ticket decided faster than the minimum
    /// reading time (`APR-118`).
    pub fast_decision: bool,
    /// Whether the assertion was verified as the browser's own payment
    /// confirmation: its client data is of type `payment.get` and carries
    /// the ticket's payee, amount and instrument (`APR-069`, `APR-077`).
    #[serde(default)]
    pub spc_used: bool,
}

/// A ticket's lifecycle state, as the page and the status API show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateWire {
    /// Waiting for assertions.
    Pending,
    /// Every rule is satisfied; not yet redeemed.
    Approved,
    /// Consumed at the mint.
    Redeemed,
    /// Rejected by an approver.
    Denied,
    /// The ticket clock ran out.
    Expired,
    /// Permanently invalidated.
    Void,
}

/// One argument row of the signing page (`APR-026`, `APR-027`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgumentWire {
    /// Parameter name, sanitised.
    pub name: String,
    /// Canonical JSON value, sanitised and bounded.
    pub value: String,
    /// The name of the record the value refers to, if a trusted store knew it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_name: Option<String>,
    /// Where the value came from.
    pub source: String,
    /// Every data zone the value was found in.
    pub zones: Vec<DataZone>,
    /// Whether the value arrived as pasted or unattested input.
    pub pasted_or_unattested: bool,
}

/// Cumulative-limit context (`APR-028`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendWire {
    /// Reserved and spent before this call, in minor units.
    pub running_total_minor: u64,
    /// What this call adds.
    pub call_amount_minor: u64,
    /// What approving brings the total to.
    pub projected_total_minor: u64,
    /// The window's ceiling.
    pub ceiling_minor: u64,
}

/// The preview banner (`APR-029`, `APR-083`, `APR-084`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum PreviewWire {
    /// The preview ran and the backend enforces its digest at commit.
    EnforcedAtCommit {
        /// The bound digest.
        digest: String,
        /// The sanitised summary.
        summary: String,
    },
    /// The preview ran, and a change made after dispatch is not caught.
    UnenforcedAfterDispatch {
        /// The bound digest.
        digest: String,
        /// The sanitised summary.
        summary: String,
        /// The fixed disclosure.
        warning: String,
    },
    /// The backend offers no preview.
    NoLivePreview {
        /// The fixed disclosure.
        disclosure: String,
    },
    /// The action class needs none.
    NotApplicable,
}

/// The code widget. Has no variant that could carry an entry code
/// (`APR-067`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum CodeWire {
    /// Compare mode: the page shows the public code for the approver to
    /// compare with the notice.
    Compare {
        /// The public code derived from `H`.
        code: String,
    },
    /// Entry mode: the page shows an input box and nothing else.
    Entry,
}

/// One holding rule as the page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldWire {
    /// The rule.
    pub rule: String,
    /// Who may approve, in words.
    pub approvers: String,
    /// Distinct people required.
    pub required: u8,
    /// Approvals recorded so far.
    pub recorded: usize,
}

/// What the browser's own payment confirmation shows and signs (`APR-069`,
/// `APR-077`). Every field is the Token Service's: it is derived from the
/// ticket's canonical arguments and the route's instrument, never from the
/// page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentWire {
    /// The payee, as the browser's dialog names it (`payeeName`).
    pub payee: String,
    /// The amount in major units with two decimals, as the dialog shows it.
    pub amount: String,
    /// The ISO 4217 currency.
    pub currency: String,
    /// The operator's label of the funding instrument.
    pub instrument: String,
    /// The instrument icon the dialog fetches, on this origin.
    pub instrument_icon: String,
    /// The credentials the browser may use, base64url: the enrolled payment
    /// credentials of the route's approvers.
    pub credential_ids: Vec<String>,
}

/// Everything the signing page shows, and nothing it must not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageModel {
    /// The ticket.
    pub ticket_id: String,
    /// The request digest, `sha256:<hex>`.
    pub h: String,
    /// The relying-party ID the authenticator must scope the assertion to.
    pub rp_id: String,
    /// The ticket's state.
    pub state: StateWire,
    /// The registered backend.
    pub backend: String,
    /// The raw tool name.
    pub tool: String,
    /// The target resource.
    pub target: String,
    /// The exact scope set the approval authorises minting, sorted. The page
    /// shows this set and nothing else may mint from the signature (ADR 0012).
    pub scopes: Vec<String>,
    /// The arguments, in canonical order.
    pub arguments: Vec<ArgumentWire>,
    /// The delegation tree's taint flags.
    pub taint: TaintFlags,
    /// Cumulative-limit context, where a limit applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cumulative_spend: Option<SpendWire>,
    /// The preview banner.
    pub preview: PreviewWire,
    /// A fixed deep-path label, only when the verdict is neither aligned nor
    /// unsure (`APR-030`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auditor_finding: Option<String>,
    /// The code widget.
    pub code: CodeWire,
    /// The holding rules.
    pub holds: Vec<HoldWire>,
    /// The minimum reading time before a decision counts as considered.
    pub min_read_ms: u64,
    /// How long a challenge lives.
    pub challenge_ttl_ms: u64,
    /// Dangerous characters the sanitiser replaced.
    pub sanitized_chars: usize,
    /// Fields the sanitiser truncated.
    pub truncated_fields: usize,
    /// The payment the browser's own confirmation shows and signs, when the
    /// ticket requires it. Absent for every other ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment: Option<PaymentWire>,
}

/// How the preview is bound into `H` (`APR-050`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum PreviewBindingWire {
    /// A preview ran.
    Digest {
        /// Its digest.
        digest: Sha256Digest,
        /// Whether the backend enforces it at commit.
        enforced_at_commit: bool,
    },
    /// The backend declares `previewSupported: false`.
    NotSupported,
    /// The action class needs no preview.
    NotRequired,
}

/// The canonical request the approver signs for, as the intake caller sends
/// it (`ADR 0012`, "What the approver signs").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectWire {
    /// The registered backend.
    pub backend: String,
    /// The registered tool.
    pub tool: String,
    /// The tool definition pin.
    pub tool_pin: Sha256Digest,
    /// The final canonical arguments object.
    pub arguments: serde_json::Value,
    /// The idempotency key, where the call carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// The target resource (`aud`).
    pub target: ResourceUri,
    /// The originating principal (`sub`).
    pub sub: Subject,
    /// The verified workload actors, outermost first.
    pub actor_chain: Vec<SpiffeId>,
    /// The delegation tree (`txn`).
    pub txn: String,
    /// The policy version that produced the hold.
    pub policy_version: String,
    /// The holding rules, as policy named them.
    pub holding_rules: Vec<RuleId>,
    /// The exact scope set the approval authorises minting (schema v2).
    /// Required: a v1 intake without it is refused, never dual-accepted.
    pub scopes: Vec<ScopeName>,
    /// The ticket nonce, 64 hex characters.
    pub ticket_nonce: String,
    /// When the ticket expires; must equal `created_at` plus the effective TTL.
    pub expires_at: UnixMillis,
    /// The preview binding.
    pub preview: PreviewBindingWire,
}

/// Who may approve a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum ApproversWire {
    /// The user in `sub`.
    SelfUser,
    /// A member of a group who is on duty in a rota.
    Group {
        /// The group.
        group: String,
        /// The rota.
        rota: String,
    },
}

/// The code mode policy asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeModeWire {
    /// Compare the page's code with the notice's.
    Compare,
    /// Type the notice's code.
    Entry,
}

/// One holding rule at intake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldIntake {
    /// The rule.
    pub rule: String,
    /// Who may approve.
    pub approvers: ApproversWire,
    /// Distinct people required: 1 or 2.
    pub approver_count: u8,
    /// The code mode requested.
    pub code_mode: CodeModeWire,
}

/// Provenance of one argument at intake (`APR-026`, `APR-027`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgumentMetadataWire {
    /// Parameter name.
    pub name: String,
    /// The referenced record's name, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referenced_record_name: Option<String>,
    /// The verified source label.
    pub source_label: String,
    /// Every zone the value was observed in.
    #[serde(default)]
    pub zones: Vec<DataZone>,
    /// Whether the value arrived pasted or unattested.
    #[serde(default)]
    pub pasted_or_unattested: bool,
}

/// Cumulative-limit context at intake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendIntake {
    /// Reserved and spent before this call.
    pub running_total_minor: u64,
    /// What this call adds.
    pub call_amount_minor: u64,
    /// The ceiling.
    pub ceiling_minor: u64,
}

/// The deep-path verdict, as a closed set (`APR-030`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditorVerdictWire {
    /// Aligned with the goal and policy.
    Aligned,
    /// The auditor was unsure.
    Unsure,
    /// Conflicts with enterprise policy.
    PolicyConflict,
    /// Drifts from the user's goal.
    GoalDrift,
    /// Untrusted input appears to steer the call.
    PromptInjectionSuspected,
    /// Sensitive data appears bound for the wrong sink.
    DataExfiltrationRisk,
}

/// What the page shows beyond the ticket itself.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayWire {
    /// Per-argument provenance.
    #[serde(default)]
    pub argument_metadata: Vec<ArgumentMetadataWire>,
    /// The tree's taint flags; clean when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_taint: Option<TaintFlags>,
    /// Cumulative-limit context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cumulative_spend: Option<SpendIntake>,
    /// The canonical preview summary, where a preview ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_summary: Option<String>,
    /// The deep-path verdict, where the deep path ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auditor_verdict: Option<AuditorVerdictWire>,
}

/// Dynamic exclusions and live standing at intake (`APR-092`..`APR-097`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExclusionsWire {
    /// `sub` users of linked delegation trees.
    #[serde(default)]
    pub linked_subjects: Vec<String>,
    /// Actors of linked trees; their owners are excluded.
    #[serde(default)]
    pub linked_actor_chains: Vec<SpiffeId>,
    /// People excluded for other reasons.
    #[serde(default)]
    pub extra_excluded_people: Vec<String>,
    /// People revoked by the live feed.
    #[serde(default)]
    pub live_revoked_people: Vec<String>,
}

/// A ticket as the Engine or Token Service registers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketIntake {
    /// The ticket identifier the caller allocated.
    pub ticket_id: String,
    /// The tenant namespace.
    pub tenant: String,
    /// The subject the approver signs for.
    pub subject: SubjectWire,
    /// The tool's action classes.
    pub action_classes: Vec<ActionClass>,
    /// The tool's effect.
    pub effect: Effect,
    /// The holding rules.
    pub holds: Vec<HoldIntake>,
    /// When the ticket was created.
    pub created_at: UnixMillis,
    /// The asynchronous-route TTL, where the route has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub async_ttl_ms: Option<u64>,
    /// Wrong entry codes before the ticket is void; the library default when
    /// absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wrong_code_attempts: Option<u8>,
    /// The minimum reading time; the library default when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_read_ms: Option<u64>,
    /// Whether one person may satisfy at most one rule; the library default
    /// when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct_person_across_rules: Option<bool>,
    /// What the page shows beyond the ticket.
    #[serde(default)]
    pub display: DisplayWire,
    /// Dynamic exclusions.
    #[serde(default)]
    pub exclusions: ExclusionsWire,
}

/// The payment route of a ticket that requires the browser's own confirmation
/// (`APR-069`, `APR-077`, `THR-088`).
///
/// The desk builds a [`tatarus_approval::payment::PaymentRoute`] from this
/// and the ticket's subject, so the payee and the amount come from the
/// canonical arguments the approver signs for, and the instrument and the
/// credentials from the authenticated intake caller. A page can change none
/// of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentIntake {
    /// The operator's label of the funding instrument, as the browser's
    /// dialog shows it: 1 to 48 printable ASCII characters.
    pub instrument: String,
    /// The enrolled payment credentials that may confirm, base64url: 1 to 64.
    pub credential_ids: Vec<String>,
}

/// A ticket that requires the browser's own payment confirmation on every
/// assertion. The library binds the ceremony at registration
/// (`Ticket::register_payment`), so such a ticket never accepts a plain
/// assertion: a browser without Secure Payment Confirmation is refused with
/// `payment_confirmation_required`, and a route that must work in such a
/// browser is registered as an ordinary [`TicketIntake`] instead, whose page
/// shows the payee and the amount itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentTicketIntake {
    /// The ticket.
    pub ticket: TicketIntake,
    /// The payment route.
    pub payment: PaymentIntake,
}

/// The independent notice (`APR-025`, `APR-065`): what the Token Service sends
/// each approver through a channel this service does not control.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoticeWire {
    /// The ticket.
    pub ticket_id: String,
    /// The request digest.
    pub h: String,
    /// The tool.
    pub tool: String,
    /// The target.
    pub target: String,
    /// The exact scope set the approval authorises minting, sorted. The
    /// independent notice shows this set, the same one the signing page shows
    /// (ADR 0012).
    pub scopes: Vec<String>,
    /// Key arguments, `name=value`.
    pub key_arguments: Vec<String>,
    /// The code mode.
    pub code_mode: CodeModeWire,
    /// The eight-character code: public in compare mode, the keyed secret in
    /// entry mode.
    pub code: String,
}

impl fmt::Debug for NoticeWire {
    /// The code may be the keyed secret; it is never written out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoticeWire")
            .field("ticket_id", &self.ticket_id)
            .field("h", &self.h)
            .field("tool", &self.tool)
            .field("target", &self.target)
            .field("scopes", &self.scopes)
            .field("key_arguments", &self.key_arguments)
            .field("code_mode", &self.code_mode)
            .field("code", &"<redacted>")
            .finish()
    }
}

/// What the intake caller gets back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntakeReceipt {
    /// The ticket.
    pub ticket_id: String,
    /// The request digest the approvers will sign.
    pub h: String,
    /// The effective code mode after the platform floor.
    pub code_mode: CodeModeWire,
    /// When the ticket expires.
    pub expires_at: UnixMillis,
    /// The people the notice is for.
    pub recipients: Vec<String>,
    /// The notice, for the caller to send through its own channel.
    pub notice: NoticeWire,
    /// Whether the desk's own notifier delivered the notice too.
    pub notified: bool,
}

/// One recorded approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalWire {
    /// The rule.
    pub rule: String,
    /// The approver.
    pub person: String,
    /// The credential that signed.
    pub credential_id: String,
    /// When.
    pub approved_at: UnixMillis,
    /// Whether the decision was faster than the minimum reading time.
    pub fast_decision: bool,
}

/// A ticket's state for the intake caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketStatus {
    /// The ticket.
    pub ticket_id: String,
    /// Its state.
    pub state: StateWire,
    /// The request digest.
    pub h: String,
    /// The approvals recorded so far.
    pub approvals: Vec<ApprovalWire>,
    /// Wrong entry codes so far.
    pub wrong_code_attempts: u8,
    /// Whether the ticket requires the browser's own payment confirmation,
    /// so that every approval recorded on it was confirmed that way.
    #[serde(default)]
    pub spc_used: bool,
}

/// An error document: a short code, never a message with internals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorWire {
    /// The code.
    pub error: String,
}
