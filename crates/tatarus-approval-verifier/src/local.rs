//! The desk itself: the tickets, their challenges and the verification of the
//! assertions offered for them.
//!
//! This is the part the specification places in the Token Service (`APR-007`,
//! `APR-009`). It is a library type so that the Token Service can embed it;
//! [`crate::DeskApi`] serves it behind mutual TLS for a Verifier that runs
//! elsewhere, and the `serve` command can co-locate it with the page for a
//! single-process deployment.
//!
//! Everything that decides is `tatarus_approval`: [`Ticket::register`] checks
//! the holds, the eligibility and the rota; [`Ticket::issue_challenge`] mints
//! the challenge; [`verify_assertion`] checks the signature, the origin, the
//! relying-party ID, user verification and the sign count; and
//! [`Ticket::record_assertion`] applies single use, freshness, the entry code,
//! separation of duties and the two-person rule. This module holds state,
//! bounds it, and turns each library refusal into a [`DeskError`].
//!
//! A payment ticket ([`LocalDesk::intake_payment`]) is registered with
//! [`Ticket::register_payment`], which binds the browser's own confirmation
//! (Secure Payment Confirmation, `APR-069`, `APR-077`) into the ticket: its
//! assertions are verified by [`PaymentConfirmation::verify`], which demands
//! client data of type `payment.get` carrying the ticket's payee, amount and
//! instrument, and a plain assertion is refused with
//! [`DeskError::PaymentConfirmationRequired`] before any signature is looked
//! at. The library allows no downgrade at recording, so a ticket either
//! requires the browser's confirmation on every assertion or takes none.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use http::StatusCode;
use tatarus_approval::payment::{PaymentConfirmation, PaymentRoute};
use tatarus_approval::{
    ApprovalError, ApprovalSubject, ApproverCount, Approvers, ArgumentMetadata, AssertionError,
    AssertionResponse, AuditorVerdict, CHALLENGE_TTL, Ceremony, ChallengeId, CodeMode,
    CumulativeSpendSummary, DEFAULT_CROSS_MIDNIGHT_GRACE, DEFAULT_DISTINCT_PERSON_ACROSS_RULES,
    DEFAULT_MIN_READ_DURATION, DisplayInput, EntryCodeKey, ExclusionContext, HoldingRule,
    MAX_WRONG_CODE_ATTEMPTS, NoticeCode, PreviewBanner, PreviewBinding, RelyingParty,
    SigningPageCode, SigningPageView, Ticket, TicketProgress, TicketSpec, TicketState,
    VerifiedAssertion, VerifiedDenial, VoidReason, render_views, verify_assertion, verify_denial,
};
use tatarus_canon::{Value, from_serde_json};
use tatarus_core::{
    ActionClasses, BackendName, Clock, GroupName, Namespace, PersonId, RuleId, Sha256Digest,
    SpiffeId, TaintFlags, TicketId, ToolName, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::{Secret, b64url_decode_strict, b64url_encode};
use tatarus_registry::{Credential, CredentialId, Registry};

use crate::counter::{AuthenticatorCounterStore, CounterError};
use crate::desk::{BoxFuture, DeskError, TicketDesk};
use crate::desk_api::ApprovalHandoff;
use crate::notify::Notice;
use crate::wire::{
    ApprovalWire, ApproversWire, ArgumentWire, AssertionOutcome, AssertionSubmission,
    AuditorVerdictWire, CodeModeWire, CodeWire, Decision, HoldWire, IntakeReceipt, IssuedChallenge,
    NoticeWire, OutcomeKind, PageModel, PaymentIntake, PaymentWire, PreviewBindingWire,
    PreviewWire, SpendWire, StateWire, TicketIntake, TicketStatus,
};

/// A verified signature and the decision it was made for. Which variant it is
/// follows from the challenge the signature covers, never from the request.
enum Signed {
    Approval(VerifiedAssertion),
    Denial(VerifiedDenial),
}

impl Signed {
    fn person(&self) -> &PersonId {
        match self {
            Self::Approval(verified) => verified.person(),
            Self::Denial(verified) => verified.person(),
        }
    }

    fn sign_count(&self) -> u32 {
        match self {
            Self::Approval(verified) => verified.sign_count(),
            Self::Denial(verified) => verified.sign_count(),
        }
    }

    fn issued_at(
        &self,
        ticket: &Ticket,
        rule: &RuleId,
        now: UnixMillis,
    ) -> Result<UnixMillis, ApprovalError> {
        match self {
            Self::Approval(proof) => ticket.challenge_issued_at(proof.challenge_id(), rule, now),
            Self::Denial(proof) => {
                ticket.denial_challenge_issued_at(proof.challenge_id(), rule, now)
            }
        }
    }
}

/// The path on the origin where the instrument icon of the browser's payment
/// dialog is served; the library binds `<origin>/spc-instrument.png` into the
/// signed payment data.
pub const SPC_INSTRUMENT_ICON_PATH: &str = "/spc-instrument.png";

/// The longest base64url field the desk decodes. The library bounds the
/// decoded `clientDataJSON` and `authenticatorData` at 4 KiB each; this bounds
/// the text before decoding, so an oversized field is refused without
/// allocating for it.
const MAX_FIELD_CHARS: usize = 8 * 1024;

/// What the desk keeps bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeskLimits {
    /// How many tickets are held at once. A ticket in a terminal state is
    /// dropped to make room; a pending one is kept, so a caller that registers
    /// tickets nobody decides fills the desk and intake then refuses.
    /// IDs transferred to the Token Service occupy a slot until expiry.
    pub max_tickets: usize,
    /// How many assertions may be refused on one ticket before it is voided.
    /// A wrong entry code is counted by the ticket itself
    /// (`max_wrong_code_attempts`); this counts signatures that did not
    /// verify, so that a ticket cannot be used to try credentials.
    pub max_refused_assertions: u8,
    /// How long after UTC midnight a ticket created on the previous UTC day may
    /// still verify against that previous day's entry-code key (`AG-AUD-058`),
    /// clamped at [`DEFAULT_CROSS_MIDNIGHT_GRACE`].
    pub cross_midnight_grace: Duration,
}

impl Default for DeskLimits {
    fn default() -> Self {
        Self {
            max_tickets: 65_536,
            max_refused_assertions: 16,
            cross_midnight_grace: DEFAULT_CROSS_MIDNIGHT_GRACE,
        }
    }
}

/// Why a ticket was not taken in.
#[derive(Debug, thiserror::Error)]
pub enum IntakeError {
    /// The document could not be turned into a ticket.
    #[error("the intake is malformed: {0}")]
    Malformed(String),
    /// The library refused to register the ticket.
    #[error("the ticket was refused: {0}")]
    Refused(ApprovalError),
    /// A ticket with this identifier is already held.
    #[error("a ticket with this identifier is already held")]
    Duplicate,
    /// The desk holds as many tickets as it keeps.
    #[error("the desk holds as many tickets as it keeps")]
    Full,
    /// Nobody could be sent the notice, so nobody could approve.
    #[error("no approver could be notified: {0}")]
    NoRecipient(&'static str),
}

impl IntakeError {
    /// The HTTP status this refusal is reported with.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Malformed(_) => StatusCode::BAD_REQUEST,
            Self::Refused(_) | Self::NoRecipient(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Duplicate => StatusCode::CONFLICT,
            Self::Full => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The short code the caller is given.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "malformed",
            Self::Refused(_) => "ticket_refused",
            Self::Duplicate => "duplicate_ticket",
            Self::Full => "desk_full",
            Self::NoRecipient(_) => "no_recipient",
        }
    }
}

/// Why an intake caller's request to void a pending ticket was refused.
///
/// Voiding is restricted strictly to tickets still in [`TicketState::Pending`]
/// (or already [`TicketState::Void`], which succeeds idempotently). Completed,
/// denied, expired, or handed-off tickets are never altered so audit state and
/// Token Service custody remain immutable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VoidTicketError {
    /// No ticket with this identifier is held by the desk.
    #[error("no ticket with this identifier is held")]
    Unknown,
    /// The ticket is no longer pending (approved, redeemed, denied, expired, or
    /// already handed off to the Token Service).
    #[error("the ticket is no longer pending and cannot be voided")]
    NotPending,
}

impl VoidTicketError {
    /// The HTTP status this refusal is reported with.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::Unknown => StatusCode::NOT_FOUND,
            Self::NotPending => StatusCode::CONFLICT,
        }
    }

    /// The short machine code the caller is given.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unknown => "unknown_ticket",
            Self::NotPending => "ticket_not_pending",
        }
    }
}

/// One held ticket with what the page and the ceremony need around it.
struct Held {
    ticket: Ticket,
    creator: Option<SpiffeId>,
    display: DisplayInput,
    exclusions: ExclusionContext,
    recipients: BTreeMap<RuleId, BTreeSet<PersonId>>,
    min_read_duration: Duration,
    refused_assertions: u8,
}

enum ReservationKind {
    Intake,
    Handoff { creator: Option<SpiffeId> },
}

struct HandedOff {
    expires: UnixMillis,
    creator: Option<SpiffeId>,
    status: Option<TicketStatus>,
}

struct Inner {
    registry: Registry,
    tickets: BTreeMap<TicketId, Held>,
    reserved: BTreeMap<TicketId, ReservationKind>,
    // A transferred ID cannot be reused before expiry. Only an acknowledged
    // handoff has an approved status visible to the intake caller.
    handed_off: BTreeMap<TicketId, HandedOff>,
    // A counter belongs to a credential across every ticket on this desk.
    sign_counts: BTreeMap<CredentialId, u32>,
}

impl Inner {
    // Read and void use the same creator check while holding the desk lock.
    // An embedded ticket has no network creator. Undelivered intake is private
    // even to its creator until the notice has been delivered successfully.
    fn visible_to(&self, ticket: &TicketId, caller: Option<&SpiffeId>) -> bool {
        let creator = match self.reserved.get(ticket) {
            Some(ReservationKind::Intake) => return false,
            Some(ReservationKind::Handoff { creator }) => creator.as_ref(),
            None => {
                if let Some(sent) = self.handed_off.get(ticket) {
                    sent.creator.as_ref()
                } else if let Some(held) = self.tickets.get(ticket) {
                    held.creator.as_ref()
                } else {
                    return false;
                }
            }
        };
        !matches!((creator, caller), (Some(owner), Some(peer)) if owner != peer)
    }

    fn full(&self, max_tickets: usize) -> bool {
        self.tickets
            .len()
            .saturating_add(self.reserved.len())
            .saturating_add(self.handed_off.len())
            >= max_tickets
    }
}

struct Reservation<'a> {
    desk: &'a LocalDesk,
    id: TicketId,
    active: bool,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.active {
            self.desk.lock().reserved.remove(&self.id);
        }
    }
}

/// Keep the ticket out of every read and decision path while awaiting delivery.
/// Cancelling the handler releases its ID and capacity through the reservation.
pub(crate) struct PendingIntake<'a> {
    reservation: Reservation<'a>,
    held: Held,
    receipt: IntakeReceipt,
    pub(crate) notices: Vec<Notice>,
}

impl PendingIntake<'_> {
    pub(crate) fn set_creator(&mut self, creator: SpiffeId) {
        self.held.creator = Some(creator);
    }

    pub(crate) fn publish(mut self) -> Result<(IntakeReceipt, Vec<Notice>), IntakeError> {
        let desk = self.reservation.desk;
        let mut inner = desk.lock();
        let now = desk.clock.now();
        if now >= self.receipt.expires_at {
            return Err(IntakeError::Refused(ApprovalError::Expired));
        }
        inner.reserved.remove(&self.reservation.id);
        self.reservation.active = false;
        inner.tickets.insert(self.reservation.id.clone(), self.held);
        Ok((self.receipt, self.notices))
    }
}

/// The ticket desk: holds tickets, mints challenges and verifies assertions.
///
/// The entry-code master secret lives here and nowhere else in the process;
/// the per-tenant, per-day key is derived when a notice is rendered or an
/// assertion is checked and dropped at once. No method returns it.
pub struct LocalDesk {
    inner: Mutex<Inner>,
    rp: RelyingParty,
    clock: Arc<dyn Clock>,
    code_master: Secret<32>,
    limits: DeskLimits,
    counters: Option<Arc<dyn AuthenticatorCounterStore>>,
    handoff: OnceLock<Arc<dyn ApprovalHandoff>>,
}

impl std::fmt::Debug for LocalDesk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalDesk")
            .field("rp_id", &self.rp.rp_id())
            .field("limits", &self.limits)
            .field("shared_counters", &self.counters.is_some())
            .field("handoff", &self.handoff.get().is_some())
            .finish_non_exhaustive()
    }
}

impl LocalDesk {
    /// A desk over `registry`, for the relying party `rp`, with `code_master`
    /// as the entry-code master secret (`APR-066`).
    #[must_use]
    pub fn new(
        registry: Registry,
        rp: RelyingParty,
        code_master: Secret<32>,
        clock: Arc<dyn Clock>,
        limits: DeskLimits,
    ) -> Self {
        Self {
            inner: Mutex::new(Inner {
                registry,
                tickets: BTreeMap::new(),
                reserved: BTreeMap::new(),
                handed_off: BTreeMap::new(),
                sign_counts: BTreeMap::new(),
            }),
            rp,
            clock,
            code_master,
            limits,
            counters: None,
            handoff: OnceLock::new(),
        }
    }

    /// Attaches a shared durable [`AuthenticatorCounterStore`] checked before
    /// any verified WebAuthn assertion or denial is recorded onto a ticket.
    #[must_use]
    pub fn with_authenticator_counter(
        mut self,
        counters: Arc<dyn AuthenticatorCounterStore>,
    ) -> Self {
        self.counters = Some(counters);
        self
    }

    /// The relying party this desk verifies for.
    #[must_use]
    pub fn relying_party(&self) -> &RelyingParty {
        &self.rp
    }

    /// The resource bounds this desk enforces.
    #[must_use]
    pub const fn limits(&self) -> &DeskLimits {
        &self.limits
    }

    pub(crate) fn attach_handoff(&self, handoff: Arc<dyn ApprovalHandoff>) -> bool {
        self.handoff.set(handoff).is_ok()
    }

    /// Replaces the Registry. An assertion on a ticket already held is checked
    /// against the new one, so a credential that is no longer in it, or an
    /// approver who lost standing, is refused from then on. Approvals a held
    /// ticket has already recorded stay on it: whoever redeems the ticket
    /// withdraws a revoked approver's approval against the Registry it holds.
    pub fn replace_registry(&self, registry: Registry) {
        let mut inner = self.lock();
        inner
            .sign_counts
            .retain(|id, _| registry.approver_by_credential_id(id).is_some());
        inner.registry = registry;
    }

    /// How many tickets are held.
    #[must_use]
    pub fn held(&self) -> usize {
        self.lock().tickets.len()
    }

    /// Takes a ticket out of the desk, for a Token Service that embeds the
    /// desk and moves an approved ticket to its redemption desk. The page
    /// then answers `unknown_ticket` for it.
    #[must_use]
    pub fn take(&self, ticket: &TicketId) -> Option<Ticket> {
        self.lock().tickets.remove(ticket).map(|held| held.ticket)
    }

    /// Runs `f` on a held ticket.
    pub fn with_ticket<R>(&self, ticket: &TicketId, f: impl FnOnce(&Ticket) -> R) -> Option<R> {
        let inner = self.lock();
        inner.tickets.get(ticket).map(|held| f(&held.ticket))
    }

    /// A ticket's state for the intake caller.
    #[must_use]
    pub fn status(&self, ticket: &TicketId) -> Option<TicketStatus> {
        self.intake_status(ticket, None).ok().flatten()
    }

    /// Distinguish a transient reservation from an unknown ID under the
    /// same lock. A terminal 404 would discard a pending write at the caller.
    pub(crate) fn intake_status(
        &self,
        ticket: &TicketId,
        caller: Option<&SpiffeId>,
    ) -> Result<Option<TicketStatus>, DeskError> {
        let now = self.clock.now();
        let cached = {
            let inner = self.lock();
            if !inner.visible_to(ticket, caller) {
                return Ok(None);
            }
            if matches!(
                inner.reserved.get(ticket),
                Some(ReservationKind::Handoff { .. })
            ) {
                return Err(DeskError::Unavailable);
            }
            if let Some(handed_off) = inner.handed_off.get(ticket) {
                handed_off
                    .status
                    .as_ref()
                    .filter(|_| now < handed_off.expires)
                    .cloned()
            } else {
                return Ok(inner
                    .tickets
                    .get(ticket)
                    .map(|held| Self::ticket_status(held, now)));
            }
        };
        let Some(mut status) = cached else {
            return Ok(None);
        };
        if let Some(handoff) = self.handoff.get() {
            match handoff.handed_off_state(ticket, now) {
                crate::desk_api::HandoffTicketState::Unsupported => {}
                crate::desk_api::HandoffTicketState::Known(live_state) => {
                    status.state = live_state;
                }
                crate::desk_api::HandoffTicketState::EvictedOrUnavailable => {
                    return Ok(None);
                }
            }
        }
        Ok(Some(status))
    }

    /// Explicitly voids a ticket that is still [`TicketState::Pending`] before
    /// its expiry, preventing approvers from signing an abandoned or superseded
    /// request (for example after a concurrent Registry reload, policy update,
    /// or revocation).
    ///
    /// Idempotent for a ticket already in [`TicketState::Void`]. Never alters
    /// an approved, redeemed, denied, expired, or handed-off ticket.
    ///
    /// # Errors
    /// Returns [`VoidTicketError::Unknown`] when no live committed ticket with
    /// this ID exists (including undelivered intake reservations) and
    /// [`VoidTicketError::NotPending`] when the ticket is already in another
    /// non-pending state or being handed off.
    pub fn void_pending(&self, ticket: &TicketId) -> Result<TicketStatus, VoidTicketError> {
        self.void_pending_for(ticket, None)
    }

    /// Variant of [`Self::void_pending`] that enforces creator SPIFFE ID
    /// ownership when `caller` is provided and the ticket recorded an intake
    /// creator (hiding foreign pending, in-flight-handoff, and handed-off
    /// tickets as [`VoidTicketError::Unknown`]).
    ///
    /// # Errors
    /// Returns [`VoidTicketError::Unknown`] when no live committed ticket owned
    /// by `caller` exists (including undelivered intake reservations) and
    /// [`VoidTicketError::NotPending`] when the caller's ticket is being handed
    /// off or no longer pending.
    pub fn void_pending_for(
        &self,
        ticket: &TicketId,
        caller: Option<&SpiffeId>,
    ) -> Result<TicketStatus, VoidTicketError> {
        let mut inner = self.lock();
        let now = self.clock.now();
        if !inner.visible_to(ticket, caller) {
            return Err(VoidTicketError::Unknown);
        }
        if let Some(handed_off) = inner.handed_off.get(ticket) {
            return if now < handed_off.expires && handed_off.status.is_some() {
                Err(VoidTicketError::NotPending)
            } else {
                Err(VoidTicketError::Unknown)
            };
        }
        if inner.reserved.contains_key(ticket) {
            return Err(VoidTicketError::NotPending);
        }
        let Some(held) = inner.tickets.get_mut(ticket) else {
            return Err(VoidTicketError::Unknown);
        };
        match held.ticket.state() {
            TicketState::Void(_) => Ok(Self::ticket_status(held, now)),
            TicketState::Pending if now < held.ticket.subject().expires_at => {
                held.ticket
                    .void_with_reason(VoidReason::ExplicitlyVoided)
                    .map_err(|_| VoidTicketError::NotPending)?;
                Ok(Self::ticket_status(held, now))
            }
            TicketState::Pending
            | TicketState::Approved
            | TicketState::Redeemed { .. }
            | TicketState::Denied { .. }
            | TicketState::Expired => Err(VoidTicketError::NotPending),
        }
    }

    fn ticket_status(held: &Held, now: UnixMillis) -> TicketStatus {
        let mut approvals = Vec::new();
        for (rule, by_person) in held.ticket.approvals_by_rule() {
            for approval in by_person.values() {
                approvals.push(ApprovalWire {
                    rule: rule.as_str().to_owned(),
                    person: approval.person.as_str().to_owned(),
                    credential_id: approval.credential_id.as_str().to_owned(),
                    approved_at: approval.approved_at,
                    fast_decision: approval.fast_decision,
                });
            }
        }
        TicketStatus {
            ticket_id: held.ticket.ticket_id().as_str().to_owned(),
            state: state_wire(&held.ticket, now),
            h: held.ticket.h().to_prefixed(),
            approvals,
            wrong_code_attempts: held.ticket.wrong_code_attempts(),
            spc_used: held.ticket.payment().is_some(),
        }
    }

    /// Registers a ticket and renders the notice for its approvers.
    ///
    /// Returns the receipt for the caller and one [`Notice`] per recipient.
    /// Synchronous use only. The embedding Token Service must keep the desk
    /// isolated until it delivers all notices and remove the ticket on failure.
    /// Network services should use [`crate::DeskApi`], which enforces this
    /// across concurrent requests and cancellation.
    ///
    /// # Errors
    /// [`IntakeError`] when the document is malformed, the library refuses the
    /// ticket, the identifier is already held, the desk is full, or nobody
    /// could be notified.
    pub fn intake(
        &self,
        intake: TicketIntake,
    ) -> Result<(IntakeReceipt, Vec<Notice>), IntakeError> {
        self.prepare(intake)?.publish()
    }

    /// Registers a ticket that requires the browser's own payment confirmation
    /// on every assertion (`APR-069`, `APR-077`, `THR-088`), and renders the
    /// notice as [`LocalDesk::intake`] does.
    ///
    /// The payment route is built from the ticket's own subject (tenant,
    /// backend, tool, pin and target) and from `payment` (instrument and
    /// credentials), so the payee and the amount the browser shows are the
    /// canonical arguments the approver signs for. The library refuses a
    /// subject that is not a USD transfer of its pinned shape, a credential
    /// that is not enrolled, and a tool that is not a financial transaction.
    ///
    /// Only an approver who holds one of the route's credentials can approve
    /// the ticket, so only those are notified, and each rule needs as many of
    /// them, eligible for it, as it has approvers to give.
    ///
    /// # Errors
    /// [`IntakeError`] as for [`LocalDesk::intake`], [`IntakeError::Refused`]
    /// when the library refuses the payment binding, and
    /// [`IntakeError::NoRecipient`] when a rule has fewer eligible approvers
    /// holding a route credential than it needs.
    pub fn intake_payment(
        &self,
        intake: TicketIntake,
        payment: PaymentIntake,
    ) -> Result<(IntakeReceipt, Vec<Notice>), IntakeError> {
        self.prepare_payment(intake, payment)?.publish()
    }

    pub(crate) fn prepare(&self, intake: TicketIntake) -> Result<PendingIntake<'_>, IntakeError> {
        self.prepare_inner(intake, None)
    }

    pub(crate) fn prepare_payment(
        &self,
        intake: TicketIntake,
        payment: PaymentIntake,
    ) -> Result<PendingIntake<'_>, IntakeError> {
        self.prepare_inner(intake, Some(payment))
    }

    fn prepare_inner(
        &self,
        intake: TicketIntake,
        payment: Option<PaymentIntake>,
    ) -> Result<PendingIntake<'_>, IntakeError> {
        let ticket_id = TicketId::parse(&intake.ticket_id).map_err(malformed("ticket_id"))?;
        let (spec, display, exclusions) = parse_intake(intake)?;
        let route = payment
            .map(|payment| payment_route(&spec, payment, &self.rp))
            .transpose()?;

        let mut inner = self.lock();
        let now = self.clock.now();
        if spec.created_at > now || now >= spec.subject.expires_at {
            return Err(IntakeError::Refused(ApprovalError::Invalid(
                "ticket outside its lifetime",
            )));
        }
        if self
            .rp
            .origin()
            .strip_prefix("https://")
            .and_then(|s| s.split(':').next())
            != Some(self.rp.rp_id())
        {
            return Err(IntakeError::Refused(ApprovalError::Invalid(
                "RP ID must equal the origin host",
            )));
        }
        if inner.tickets.contains_key(&ticket_id)
            || inner.reserved.contains_key(&ticket_id)
            || inner
                .handed_off
                .get(&ticket_id)
                .is_some_and(|handed_off| now < handed_off.expires)
        {
            return Err(IntakeError::Duplicate);
        }
        inner.handed_off.remove(&ticket_id);
        if inner.full(self.limits.max_tickets) {
            inner
                .handed_off
                .retain(|_, handed_off| now < handed_off.expires);
            let terminal: Vec<TicketId> = inner
                .tickets
                .iter()
                .filter(|(_, held)| is_terminal(&held.ticket, now))
                .map(|(id, _)| id.clone())
                .collect();
            for id in terminal {
                inner.tickets.remove(&id);
            }
            if inner.full(self.limits.max_tickets) {
                return Err(IntakeError::Full);
            }
        }

        let min_read_duration = spec.min_read_duration;
        let distinct_people = spec.distinct_person_across_rules;
        let ticket = match &route {
            Some(route) => Ticket::register_payment(spec, route, &inner.registry, &exclusions),
            None => Ticket::register(spec, &inner.registry, &exclusions),
        }
        .map_err(IntakeError::Refused)?;
        let key = self.code_key(&ticket)?;
        let (_, notice) =
            render_views(&ticket, &display, Some(&key)).map_err(IntakeError::Refused)?;
        // A payment ticket takes the browser's confirmation under the route's
        // credentials and no others (`APR-077`). Only a person who holds one
        // of them can approve it, so only those are told, and enough of
        // them must be eligible for every rule: otherwise the notices go
        // out, the other approvers' assertions fail as unknown credentials
        // and are counted against the ticket, and the quorum is out of reach.
        let on_route: Option<BTreeSet<&CredentialId>> = ticket
            .payment()
            .map(|payment| payment.credential_ids().collect());
        let mut by_rule = BTreeMap::new();
        for (rule, hold) in ticket.holds() {
            let mut eligible = ticket
                .eligible_recipients(rule, &inner.registry, &exclusions, now)
                .map_err(IntakeError::Refused)?;
            eligible.retain(|person| {
                inner
                    .registry
                    .approver_by_person(person)
                    .is_some_and(|approver| {
                        approver.credentials.iter().any(|credential| {
                            credential.rp_id == self.rp.rp_id()
                                && credential.enrolled_at <= now
                                && on_route
                                    .as_ref()
                                    .is_none_or(|ids| ids.contains(&credential.credential_id))
                        })
                    })
            });
            if eligible.len() < usize::from(hold.approver_count.get()) {
                return Err(IntakeError::NoRecipient(if on_route.is_some() {
                    "not enough eligible approvers hold a credential on the payment route"
                } else {
                    "not enough eligible approvers with an enrolled authenticator"
                }));
            }
            by_rule.insert(rule.clone(), eligible);
        }
        // Registration checked the full rota. A payment instrument can
        // leave each rule individually staffed but unable to fill all seats
        // with distinct people. Reuse the library's matching check on the
        // actual notice recipients without changing live submission checks.
        if route.is_some() && distinct_people && by_rule.len() > 1 {
            let mut groups = BTreeMap::<GroupName, BTreeSet<PersonId>>::new();
            for (rule, hold) in ticket.holds() {
                if let Approvers::Group { group, .. } = &hold.approvers
                    && let Some(people) = by_rule.get(rule)
                {
                    groups
                        .entry(group.clone())
                        .or_default()
                        .extend(people.iter().cloned());
                }
            }
            let mut available = exclusions.clone();
            available.live_group_members = Some(groups);
            tatarus_approval::check_on_duty_availability(
                &inner.registry,
                &ticket.holds().values().cloned().collect::<Vec<_>>(),
                ticket.subject(),
                &available,
                distinct_people,
                now,
            )
            .map_err(IntakeError::Refused)?;
        }
        let recipients: BTreeSet<_> = by_rule.values().flatten().cloned().collect();
        let code_mode = match ticket.code_mode() {
            CodeMode::Compare => CodeModeWire::Compare,
            CodeMode::Entry => CodeModeWire::Entry,
        };
        let notice_wire = NoticeWire {
            ticket_id: notice.ticket_id.clone(),
            h: notice.h_prefixed.clone(),
            tool: notice.tool.as_str().to_owned(),
            target: notice.target.as_str().to_owned(),
            scopes: notice
                .scopes
                .iter()
                .map(|scope| scope.as_str().to_owned())
                .collect(),
            key_arguments: notice
                .key_arguments
                .iter()
                .map(|argument| argument.as_str().to_owned())
                .collect(),
            code_mode,
            code: match &notice.code {
                NoticeCode::Compare(code) => code.as_str().to_owned(),
                NoticeCode::Entry(code) => code.expose().to_owned(),
            },
        };
        let receipt = IntakeReceipt {
            ticket_id: ticket.ticket_id().as_str().to_owned(),
            h: ticket.h().to_prefixed(),
            code_mode,
            expires_at: ticket.subject().expires_at,
            recipients: recipients
                .iter()
                .map(|person| person.as_str().to_owned())
                .collect(),
            notice: notice_wire.clone(),
            notified: false,
        };
        let notices = recipients
            .into_iter()
            .map(|recipient| Notice {
                recipient,
                notice: notice_wire.clone(),
            })
            .collect();
        inner
            .reserved
            .insert(ticket_id.clone(), ReservationKind::Intake);
        Ok(PendingIntake {
            reservation: Reservation {
                desk: self,
                id: ticket_id,
                active: true,
            },
            held: Held {
                ticket,
                creator: None,
                display,
                exclusions,
                recipients: by_rule,
                min_read_duration,
                refused_assertions: 0,
            },
            receipt,
            notices,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock would poison it; the state is still
        // consistent because every mutation is a single library call, so the
        // desk keeps serving rather than refusing everything.
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// The entry-code key for the tenant and UTC day of `ticket`'s creation,
    /// which is the key the notice was rendered with.
    fn code_key(&self, ticket: &Ticket) -> Result<EntryCodeKey, IntakeError> {
        EntryCodeKey::derive(&self.code_master, ticket.tenant(), ticket.created_utc_day())
            .map_err(IntakeError::Refused)
    }

    fn page_now(&self, ticket: &TicketId) -> Result<PageModel, DeskError> {
        let inner = self.lock();
        let held = inner.tickets.get(ticket).ok_or(DeskError::UnknownTicket)?;
        let key = self
            .code_key(&held.ticket)
            .map_err(|_| DeskError::Ticket(ApprovalError::Crypto))?;
        let (view, _) =
            render_views(&held.ticket, &held.display, Some(&key)).map_err(DeskError::Ticket)?;
        let now = self.clock.now();
        let payment = held
            .ticket
            .payment()
            .map(|confirmation| payment_wire(confirmation, &inner.registry, &held.recipients, now));
        Ok(page_model(
            &held.ticket,
            view,
            self.rp.rp_id(),
            now,
            held.min_read_duration,
            payment,
        ))
    }

    fn challenge_now(
        &self,
        ticket: &TicketId,
        rule: &RuleId,
        decision: Decision,
    ) -> Result<IssuedChallenge, DeskError> {
        let mut inner = self.lock();
        let now = self.clock.now();
        let held = inner
            .tickets
            .get_mut(ticket)
            .ok_or(DeskError::UnknownTicket)?;
        // The decision picks the challenge. The two differ in their signed
        // bytes, so what the approver chose is fixed before they sign.
        let (id, encoded) = match decision {
            Decision::Approve => held.ticket.issue_challenge(rule, now),
            Decision::Deny => held.ticket.issue_denial_challenge(rule, now),
        }
        .map_err(DeskError::Ticket)?;
        Ok(IssuedChallenge {
            challenge_id: b64url_encode(id.as_bytes()),
            challenge: encoded,
            rp_id: self.rp.rp_id().to_owned(),
            rule: rule.as_str().to_owned(),
            decision,
            expires_in_ms: millis(CHALLENGE_TTL),
        })
    }

    fn prepare_submission(
        &self,
        ticket: &TicketId,
        submission: AssertionSubmission,
    ) -> Result<PreparedSubmission, DeskError> {
        let rule = RuleId::parse(&submission.rule).map_err(|_| DeskError::Malformed("rule"))?;
        let challenge_id = decode_field(&submission.challenge_id, "challenge_id")?;
        let challenge_id: [u8; 32] = challenge_id
            .try_into()
            .map_err(|_| DeskError::Malformed("challenge_id"))?;
        let challenge_id = ChallengeId::from_bytes(challenge_id);
        if submission.credential_id.len() > MAX_FIELD_CHARS {
            return Err(DeskError::Malformed("credential_id"));
        }
        let authenticator_data =
            decode_field(&submission.authenticator_data, "authenticator_data")?;
        let client_data_json = decode_field(&submission.client_data_json, "client_data_json")?;
        let signature = decode_field(&submission.signature, "signature")?;
        if let Some(code) = &submission.entry_code
            && code.len() > 32
        {
            return Err(DeskError::Malformed("entry_code"));
        }

        let mut inner = self.lock();
        let Inner {
            registry,
            tickets,
            sign_counts,
            ..
        } = &mut *inner;
        let held = tickets.get_mut(ticket).ok_or(DeskError::UnknownTicket)?;
        if held.refused_assertions >= self.limits.max_refused_assertions {
            return Err(DeskError::Exhausted);
        }

        // Whose authenticator signed. A credential the Registry does not know
        // is refused like a bad signature but is not counted against the
        // ticket: anyone holding the ticket link can send one, and counting it
        // would let them void the ticket without ever holding a key. Entry
        // codes can only be guessed by a caller whose credential resolves, and
        // those refusals are counted.
        let resolved = CredentialId::parse(&submission.credential_id)
            .ok()
            .and_then(|credential_id| registry.approver_by_credential_id(&credential_id));
        let Some((approver, credential)) = resolved else {
            return Err(DeskError::Assertion(AssertionError::UnknownCredential));
        };
        // A payment ticket takes the browser's own confirmation and nothing
        // else (`APR-077`). The page says which path it took; a plain
        // assertion is refused by name, before any signature is examined and
        // without counting as a guessed credential.
        let spc_used = held.ticket.payment().is_some();
        if spc_used && !submission.spc_used {
            return Err(DeskError::PaymentConfirmationRequired);
        }
        let stored_sign_count = sign_counts
            .get(&credential.credential_id)
            .copied()
            .unwrap_or(0);
        let ceremony = Ceremony {
            challenge_id,
            h: held.ticket.h(),
            rule_id: &rule,
        };
        let response = AssertionResponse {
            credential_id: &submission.credential_id,
            authenticator_data: &authenticator_data,
            client_data_json: &client_data_json,
            signature: &signature,
        };
        // The submitted decision only selects the challenge the signature is
        // checked against. A signature made for the other decision covers
        // other bytes and is refused here, so the decision that takes effect
        // below is the one the approver's authenticator signed.
        let outcome = match (submission.decision, held.ticket.payment()) {
            (Decision::Approve, Some(payment)) => payment
                .verify(registry, stored_sign_count, &ceremony, &response)
                .map(Signed::Approval),
            (Decision::Approve, None) => verify_assertion(
                &self.rp,
                approver,
                credential,
                stored_sign_count,
                &ceremony,
                &response,
            )
            .map(Signed::Approval),
            (Decision::Deny, Some(payment)) => payment
                .verify_denial(registry, stored_sign_count, &ceremony, &response)
                .map(Signed::Denial),
            (Decision::Deny, None) => verify_denial(
                &self.rp,
                approver,
                credential,
                stored_sign_count,
                &ceremony,
                &response,
            )
            .map(Signed::Denial),
        };
        let verified = match outcome {
            Ok(verified) => verified,
            Err(error) => {
                return Err(refuse(held, self.limits.max_refused_assertions, error));
            }
        };
        let now = self.clock.now();
        let issued = verified
            .issued_at(&held.ticket, &rule, now)
            .map_err(DeskError::Ticket)?;
        // The signing page expires at its exclusive deadline. Both decisions
        // require the original challenge, a notified approver and a live rota.
        if now >= issued.plus(CHALLENGE_TTL) || credential.enrolled_at > issued {
            return Err(DeskError::Ticket(ApprovalError::ChallengeInvalid));
        }
        if !held
            .recipients
            .get(&rule)
            .is_some_and(|people| people.contains(verified.person()))
            || !held
                .ticket
                .eligible_recipients(&rule, registry, &held.exclusions, now)
                .map_err(DeskError::Ticket)?
                .contains(verified.person())
        {
            return Err(DeskError::Ticket(ApprovalError::NotEligible(
                "no current notice and eligibility for this rule",
            )));
        }
        held.ticket
            .precheck_assertion(
                &rule,
                verified.person(),
                matches!(verified, Signed::Approval(_)),
                now,
            )
            .map_err(DeskError::Ticket)?;
        Ok(PreparedSubmission {
            rule,
            issued,
            credential: credential.clone(),
            verified,
            spc_used,
            entry_code: submission.entry_code,
        })
    }

    fn record_counter_rollback(
        &self,
        ticket: &TicketId,
        prepared: &PreparedSubmission,
    ) -> DeskError {
        let mut inner = self.lock();
        // The original ticket can disappear during the counter call. Never
        // spend the refusal budget of a replacement with the same public ID.
        if let Some(held) = inner.tickets.get_mut(ticket)
            && prepared
                .verified
                .issued_at(&held.ticket, &prepared.rule, self.clock.now())
                .is_ok()
        {
            refuse(
                held,
                self.limits.max_refused_assertions,
                AssertionError::ClonedAuthenticator,
            )
        } else {
            DeskError::Assertion(AssertionError::ClonedAuthenticator)
        }
    }

    fn commit_submission(
        &self,
        ticket: &TicketId,
        prepared: PreparedSubmission,
    ) -> Result<AssertionOutcome, DeskError> {
        let mut inner = self.lock();
        let Inner {
            registry,
            tickets,
            sign_counts,
            ..
        } = &mut *inner;
        let held = tickets.get_mut(ticket).ok_or(DeskError::UnknownTicket)?;
        if held.refused_assertions >= self.limits.max_refused_assertions {
            return Err(DeskError::Exhausted);
        }
        let now = self.clock.now();
        if now >= prepared.issued.plus(CHALLENGE_TTL)
            || prepared
                .verified
                .issued_at(&held.ticket, &prepared.rule, now)
                .is_err()
        {
            return Err(DeskError::Ticket(ApprovalError::ChallengeInvalid));
        }
        // Re-check current Registry standing and eligibility after any async
        // counter round-trip so a SIGHUP Registry reload cannot be bypassed.
        let Some((approver, credential)) =
            registry.approver_by_credential_id(&prepared.credential.credential_id)
        else {
            return Err(DeskError::Assertion(AssertionError::UnknownCredential));
        };
        if approver.person != *prepared.verified.person() || credential != &prepared.credential {
            return Err(DeskError::Ticket(ApprovalError::ChallengeInvalid));
        }
        if !held
            .recipients
            .get(&prepared.rule)
            .is_some_and(|people| people.contains(prepared.verified.person()))
            || !held
                .ticket
                .eligible_recipients(&prepared.rule, registry, &held.exclusions, now)
                .map_err(DeskError::Ticket)?
                .contains(prepared.verified.person())
        {
            return Err(DeskError::Ticket(ApprovalError::NotEligible(
                "no current notice and eligibility for this rule",
            )));
        }

        // Concurrent requests can verify against the same prior count and
        // finish out of order, including when the desk has no shared store.
        let credential_id = prepared.credential.credential_id.clone();
        let challenge_id = match &prepared.verified {
            Signed::Approval(verified) => verified.challenge_id(),
            Signed::Denial(verified) => verified.challenge_id(),
        };
        let stored_count = sign_counts.get(&credential_id).copied().unwrap_or(0);
        let next = prepared.verified.sign_count();
        if stored_count != 0 && next <= stored_count {
            return Err(refuse(
                held,
                self.limits.max_refused_assertions,
                AssertionError::ClonedAuthenticator,
            ));
        }

        let outcome = match prepared.verified {
            Signed::Approval(verified) => {
                let grace = self
                    .limits
                    .cross_midnight_grace
                    .min(DEFAULT_CROSS_MIDNIGHT_GRACE);
                let key = match EntryCodeKey::derive_for_timestamp_with_grace(
                    &self.code_master,
                    held.ticket.tenant(),
                    now,
                    grace,
                ) {
                    Ok(key) => key,
                    Err(err) => return Err(DeskError::Ticket(err)),
                };
                match held.ticket.record_assertion(
                    verified,
                    prepared.entry_code.as_deref(),
                    Some(&key),
                    registry,
                    &held.exclusions,
                    now,
                ) {
                    Ok(progress) => {
                        sign_counts.insert(credential_id, next);
                        let (outcome, unsatisfied_rules) = match progress {
                            TicketProgress::StillPending { unsatisfied_rules } => {
                                (OutcomeKind::Recorded, unsatisfied_rules)
                            }
                            TicketProgress::AllRulesApproved => (OutcomeKind::Approved, 0),
                        };
                        AssertionOutcome {
                            outcome,
                            unsatisfied_rules,
                            fast_decision: held.ticket.fast_decision_flagged(),
                            spc_used: prepared.spc_used,
                        }
                    }
                    Err(err) => {
                        if held.ticket.is_challenge_used(challenge_id) {
                            sign_counts.insert(credential_id, next);
                        }
                        return Err(DeskError::Ticket(err));
                    }
                }
            }
            Signed::Denial(verified) => {
                match held
                    .ticket
                    .deny_signed(&verified, registry, &held.exclusions, now)
                {
                    Ok(()) => {
                        sign_counts.insert(credential_id, next);
                        AssertionOutcome {
                            outcome: OutcomeKind::Denied,
                            unsatisfied_rules: held.ticket.holds().len(),
                            fast_decision: held.ticket.fast_decision_flagged(),
                            spc_used: prepared.spc_used,
                        }
                    }
                    Err(err) => {
                        if held.ticket.is_challenge_used(challenge_id) {
                            sign_counts.insert(credential_id, next);
                        }
                        return Err(DeskError::Ticket(err));
                    }
                }
            }
        };
        if outcome.outcome == OutcomeKind::Approved
            && let Some(handoff) = self.handoff.get()
        {
            // Move the exact ticket while still holding the decision lock.
            // Keep its ID reserved until the callback returns, but release
            // the lock before entering the Token Service.
            let approved = tickets.remove(ticket).ok_or(DeskError::Unavailable)?;
            let expires = approved.ticket.subject().expires_at;
            let creator = approved.creator.clone();
            let status = Self::ticket_status(&approved, now);
            inner.reserved.insert(
                ticket.clone(),
                ReservationKind::Handoff {
                    creator: creator.clone(),
                },
            );
            let mut reservation = Reservation {
                desk: self,
                id: ticket.clone(),
                active: true,
            };
            drop(inner);
            let result = handoff.accept(approved.ticket);
            let mut inner = self.lock();
            inner.reserved.remove(ticket);
            reservation.active = false;
            inner.handed_off.insert(
                ticket.clone(),
                HandedOff {
                    expires,
                    creator,
                    status: result.is_ok().then_some(status),
                },
            );
            result.map_err(|_| DeskError::Unavailable)?;
        }
        Ok(outcome)
    }
}

struct PreparedSubmission {
    rule: RuleId,
    issued: UnixMillis,
    credential: Credential,
    verified: Signed,
    spc_used: bool,
    entry_code: Option<String>,
}

impl TicketDesk for LocalDesk {
    fn page(&self, ticket: &TicketId) -> BoxFuture<'_, Result<PageModel, DeskError>> {
        let ticket = ticket.clone();
        Box::pin(async move { self.page_now(&ticket) })
    }

    fn challenge(
        &self,
        ticket: &TicketId,
        rule: &RuleId,
        decision: Decision,
    ) -> BoxFuture<'_, Result<IssuedChallenge, DeskError>> {
        let ticket = ticket.clone();
        let rule = rule.clone();
        Box::pin(async move { self.challenge_now(&ticket, &rule, decision) })
    }

    fn submit(
        &self,
        ticket: &TicketId,
        submission: AssertionSubmission,
    ) -> BoxFuture<'_, Result<AssertionOutcome, DeskError>> {
        let ticket = ticket.clone();
        Box::pin(async move {
            let prepared = self.prepare_submission(&ticket, submission)?;
            if let Some(counters) = &self.counters {
                match counters
                    .advance(
                        self.rp.rp_id(),
                        &prepared.credential.credential_id,
                        prepared.verified.sign_count(),
                    )
                    .await
                {
                    Ok(()) => {}
                    Err(CounterError::Rollback) => {
                        return Err(self.record_counter_rollback(&ticket, &prepared));
                    }
                    Err(CounterError::Unavailable) => {
                        return Err(DeskError::Unavailable);
                    }
                }
            }
            self.commit_submission(&ticket, prepared)
        })
    }
}

/// Counts a refused assertion and voids the ticket at the limit. A ticket
/// that is no longer pending (already approved, say) is not counted and is
/// never voided by a refusal: a refused signature must not undo an approval.
fn refuse(held: &mut Held, limit: u8, error: AssertionError) -> DeskError {
    if !matches!(held.ticket.state(), TicketState::Pending) {
        return DeskError::Assertion(error);
    }
    held.refused_assertions = held.refused_assertions.saturating_add(1);
    if held.refused_assertions >= limit {
        // Already terminal is fine: the ticket stays as it was.
        drop(held.ticket.void_with_reason(VoidReason::ExplicitlyVoided));
        return DeskError::Exhausted;
    }
    DeskError::Assertion(error)
}

fn decode_field(text: &str, name: &'static str) -> Result<Vec<u8>, DeskError> {
    if text.is_empty() || text.len() > MAX_FIELD_CHARS {
        return Err(DeskError::Malformed(name));
    }
    b64url_decode_strict(text).map_err(|_| DeskError::Malformed(name))
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn malformed<E: std::fmt::Display>(field: &'static str) -> impl FnOnce(E) -> IntakeError {
    move |error| IntakeError::Malformed(format!("{field}: {error}"))
}

fn is_terminal(ticket: &Ticket, now: UnixMillis) -> bool {
    match ticket.state() {
        TicketState::Pending | TicketState::Approved => now >= ticket.subject().expires_at,
        TicketState::Redeemed { .. }
        | TicketState::Denied { .. }
        | TicketState::Expired
        | TicketState::Void(_) => true,
    }
}

fn state_wire(ticket: &Ticket, now: UnixMillis) -> StateWire {
    match ticket.state() {
        TicketState::Pending | TicketState::Approved if now >= ticket.subject().expires_at => {
            StateWire::Expired
        }
        TicketState::Pending => StateWire::Pending,
        TicketState::Approved => StateWire::Approved,
        TicketState::Redeemed { .. } => StateWire::Redeemed,
        TicketState::Denied { .. } => StateWire::Denied,
        TicketState::Expired => StateWire::Expired,
        TicketState::Void(_) => StateWire::Void,
    }
}

fn page_model(
    ticket: &Ticket,
    view: SigningPageView,
    rp_id: &str,
    now: UnixMillis,
    min_read_duration: Duration,
    payment: Option<PaymentWire>,
) -> PageModel {
    let holds = ticket
        .holds()
        .values()
        .map(|hold| HoldWire {
            rule: hold.rule.as_str().to_owned(),
            approvers: match &hold.approvers {
                Approvers::SelfUser => "the user who made the request".to_owned(),
                Approvers::Group { group, rota } => {
                    format!(
                        "a member of {} on duty in {}",
                        group.as_str(),
                        rota.as_str()
                    )
                }
            },
            required: hold.approver_count.get(),
            recorded: ticket
                .approvals_by_rule()
                .get(&hold.rule)
                .map_or(0, BTreeMap::len),
        })
        .collect();
    PageModel {
        ticket_id: view.ticket_id,
        h: view.h_prefixed,
        rp_id: rp_id.to_owned(),
        state: state_wire(ticket, now),
        backend: view.backend.as_str().to_owned(),
        tool: view.tool.as_str().to_owned(),
        target: view.target.as_str().to_owned(),
        scopes: view
            .scopes
            .iter()
            .map(|scope| scope.as_str().to_owned())
            .collect(),
        arguments: view
            .arguments
            .into_iter()
            .map(|argument| ArgumentWire {
                name: argument.name.as_str().to_owned(),
                value: argument.canonical_value.as_str().to_owned(),
                record_name: argument
                    .referenced_record_name
                    .map(|name| name.as_str().to_owned()),
                source: argument.source_label.as_str().to_owned(),
                zones: argument.zones,
                pasted_or_unattested: argument.pasted_or_unattested,
            })
            .collect(),
        taint: view.tree_taint,
        cumulative_spend: view.cumulative_spend.map(|spend| SpendWire {
            running_total_minor: spend.running_total_minor,
            call_amount_minor: spend.call_amount_minor,
            projected_total_minor: spend.projected_total_minor(),
            ceiling_minor: spend.ceiling_minor,
        }),
        preview: match view.preview {
            PreviewBanner::EnforcedAtCommit { digest, summary } => PreviewWire::EnforcedAtCommit {
                digest: digest.to_prefixed(),
                summary: summary.as_str().to_owned(),
            },
            PreviewBanner::UnenforcedAfterDispatchWarning {
                digest,
                summary,
                warning,
            } => PreviewWire::UnenforcedAfterDispatch {
                digest: digest.to_prefixed(),
                summary: summary.as_str().to_owned(),
                warning: warning.to_owned(),
            },
            PreviewBanner::NoLivePreviewExists { disclosure } => PreviewWire::NoLivePreview {
                disclosure: disclosure.to_owned(),
            },
            PreviewBanner::NotApplicable => PreviewWire::NotApplicable,
        },
        auditor_finding: view.auditor_finding_label.map(str::to_owned),
        code: match view.code_widget {
            SigningPageCode::CompareOnly(code) => CodeWire::Compare {
                code: code.as_str().to_owned(),
            },
            SigningPageCode::PromptForEntryCode => CodeWire::Entry,
        },
        holds,
        min_read_ms: millis(min_read_duration),
        challenge_ttl_ms: millis(CHALLENGE_TTL),
        sanitized_chars: view.total_sanitized_chars,
        truncated_fields: view.total_truncated_fields,
        payment,
    }
}

/// What the browser's dialog shows, read back from the exact payment data the
/// library requires in the signed client data, so the page and the desk
/// cannot disagree about it.
fn payment_wire(
    payment: &PaymentConfirmation,
    registry: &Registry,
    recipients: &BTreeMap<RuleId, BTreeSet<PersonId>>,
    now: UnixMillis,
) -> PaymentWire {
    let display = payment.display();
    let text = |path: &[&str]| -> String {
        let mut value: Option<&Value> = Some(display);
        for name in path {
            value = value.and_then(|value| value.get(name));
        }
        value.and_then(Value::as_str).unwrap_or("").to_owned()
    };
    PaymentWire {
        payee: text(&["payeeName"]),
        amount: text(&["total", "value"]),
        currency: text(&["total", "currency"]),
        instrument: text(&["instrument", "displayName"]),
        instrument_icon: text(&["instrument", "icon"]),
        credential_ids: payment
            .credential_ids()
            .filter(|id| {
                registry
                    .approver_by_credential_id(id)
                    .is_some_and(|(person, credential)| {
                        !person.revoked
                            && credential.enrolled_at <= now
                            && recipients
                                .values()
                                .any(|people| people.contains(&person.person))
                    })
            })
            .map(|id| id.as_str().to_owned())
            .collect(),
    }
}

/// The payment route for `spec`: the subject's own pins and the intake
/// caller's instrument and credentials.
fn payment_route(
    spec: &TicketSpec,
    payment: PaymentIntake,
    rp: &RelyingParty,
) -> Result<PaymentRoute, IntakeError> {
    let mut credential_ids = BTreeSet::new();
    for id in &payment.credential_ids {
        credential_ids
            .insert(CredentialId::parse(id).map_err(malformed("payment.credential_ids"))?);
    }
    Ok(PaymentRoute {
        tenant: spec.tenant.clone(),
        backend: spec.subject.backend.clone(),
        tool: spec.subject.tool.clone(),
        tool_pin: spec.subject.tool_pin,
        target: spec.subject.target.clone(),
        rp: rp.clone(),
        instrument: payment.instrument,
        credential_ids,
    })
}

/// Turns the intake document into what the library registers.
fn parse_intake(
    intake: TicketIntake,
) -> Result<(TicketSpec, DisplayInput, ExclusionContext), IntakeError> {
    let tenant = Namespace::parse(&intake.tenant).map_err(malformed("tenant"))?;
    let subject = intake.subject;
    let arguments = from_serde_json(&subject.arguments)
        .map_err(|error| IntakeError::Malformed(format!("subject.arguments: {error}")))?;
    if !matches!(arguments, tatarus_canon::Value::Object(_)) {
        return Err(IntakeError::Malformed(
            "subject.arguments: must be an object".to_owned(),
        ));
    }
    let ticket_nonce = *Sha256Digest::from_hex(&subject.ticket_nonce)
        .map_err(malformed("subject.ticket_nonce"))?
        .as_bytes();
    let approval_subject = ApprovalSubject {
        backend: BackendName::parse(&subject.backend).map_err(malformed("subject.backend"))?,
        tool: ToolName::parse(&subject.tool).map_err(malformed("subject.tool"))?,
        tool_pin: subject.tool_pin,
        arguments,
        idempotency_key: subject.idempotency_key,
        target: subject.target,
        sub: subject.sub,
        actor_chain: subject.actor_chain,
        txn: Txn::parse(&subject.txn).map_err(malformed("subject.txn"))?,
        policy_version: subject.policy_version,
        holding_rules: subject.holding_rules.into_iter().collect(),
        scopes: subject.scopes.into_iter().collect(),
        ticket_nonce,
        expires_at: subject.expires_at,
        preview: match subject.preview {
            PreviewBindingWire::Digest {
                digest,
                enforced_at_commit,
            } => PreviewBinding::Digest {
                digest,
                enforced_at_commit,
            },
            PreviewBindingWire::NotSupported => PreviewBinding::NotSupported,
            PreviewBindingWire::NotRequired => PreviewBinding::NotRequired,
        },
    };
    let mut holds = Vec::with_capacity(intake.holds.len());
    for hold in intake.holds {
        holds.push(HoldingRule {
            rule: RuleId::parse(&hold.rule).map_err(malformed("holds.rule"))?,
            approvers: match hold.approvers {
                ApproversWire::SelfUser => Approvers::SelfUser,
                ApproversWire::Group { group, rota } => Approvers::Group {
                    group: GroupName::parse(&group).map_err(malformed("holds.group"))?,
                    rota: GroupName::parse(&rota).map_err(malformed("holds.rota"))?,
                },
            },
            approver_count: match hold.approver_count {
                1 => ApproverCount::One,
                2 => ApproverCount::Two,
                _ => {
                    return Err(IntakeError::Malformed(
                        "holds.approver_count: must be 1 or 2".to_owned(),
                    ));
                }
            },
            code_mode: match hold.code_mode {
                CodeModeWire::Compare => CodeMode::Compare,
                CodeModeWire::Entry => CodeMode::Entry,
            },
        });
    }
    let action_classes = ActionClasses::try_from(intake.action_classes)
        .map_err(|error| IntakeError::Malformed(format!("action_classes: {error}")))?;
    let spec = TicketSpec {
        ticket_id: TicketId::parse(&intake.ticket_id).map_err(malformed("ticket_id"))?,
        tenant,
        subject: approval_subject,
        action_classes,
        effect: intake.effect,
        holds,
        created_at: intake.created_at,
        async_ttl: intake.async_ttl_ms.map(Duration::from_millis),
        max_wrong_code_attempts: intake
            .max_wrong_code_attempts
            .unwrap_or(MAX_WRONG_CODE_ATTEMPTS),
        min_read_duration: intake
            .min_read_ms
            .map_or(DEFAULT_MIN_READ_DURATION, Duration::from_millis),
        distinct_person_across_rules: intake
            .distinct_person_across_rules
            .unwrap_or(DEFAULT_DISTINCT_PERSON_ACROSS_RULES),
    };
    let display = DisplayInput {
        argument_metadata: intake
            .display
            .argument_metadata
            .into_iter()
            .map(|argument| ArgumentMetadata {
                name: argument.name,
                referenced_record_name: argument.referenced_record_name,
                source_label: argument.source_label,
                zones: argument.zones,
                pasted_or_unattested: argument.pasted_or_unattested,
            })
            .collect(),
        tree_taint: intake.display.tree_taint.unwrap_or(TaintFlags::CLEAN),
        cumulative_spend: intake
            .display
            .cumulative_spend
            .map(|spend| CumulativeSpendSummary {
                running_total_minor: spend.running_total_minor,
                call_amount_minor: spend.call_amount_minor,
                ceiling_minor: spend.ceiling_minor,
            }),
        preview_summary: intake.display.preview_summary,
        auditor_verdict: intake.display.auditor_verdict.map(|verdict| match verdict {
            AuditorVerdictWire::Aligned => AuditorVerdict::Aligned,
            AuditorVerdictWire::Unsure => AuditorVerdict::Unsure,
            AuditorVerdictWire::PolicyConflict => AuditorVerdict::PolicyConflict,
            AuditorVerdictWire::GoalDrift => AuditorVerdict::GoalDrift,
            AuditorVerdictWire::PromptInjectionSuspected => {
                AuditorVerdict::PromptInjectionSuspected
            }
            AuditorVerdictWire::DataExfiltrationRisk => AuditorVerdict::DataExfiltrationRisk,
        }),
    };
    let mut exclusions = ExclusionContext {
        linked_actor_chains: intake.exclusions.linked_actor_chains,
        ..ExclusionContext::default()
    };
    for user in intake.exclusions.linked_subjects {
        exclusions
            .linked_subjects
            .insert(UserHandle::parse(&user).map_err(malformed("exclusions.linked_subjects"))?);
    }
    for person in intake.exclusions.extra_excluded_people {
        exclusions.extra_excluded_people.insert(
            PersonId::parse(&person).map_err(malformed("exclusions.extra_excluded_people"))?,
        );
    }
    for person in intake.exclusions.live_revoked_people {
        exclusions
            .live_revoked_people
            .insert(PersonId::parse(&person).map_err(malformed("exclusions.live_revoked_people"))?);
    }
    Ok((spec, display, exclusions))
}
