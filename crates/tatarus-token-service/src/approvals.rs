//! The approvals a mint redeems (`ADR 0012`, `DEL-069`, `THR-125`, issue 245).
//!
//! Policy holds a call for approval. With a pinned approval origin the service owns the
//! ceremony from ticket registration through independent notice and WebAuthn verification.
//! The exchange can name the ticket explicitly or use the attested intent to locate it.
//! The service checks the final request against the subject and computes `H` itself,
//! [`Ticket::redeem_at_mint`] compares it with the ticket's `H` and re-checks every approver's
//! standing in the Registry the service loaded, and the ticket is marked redeemed in the same
//! step as the mint of the token that carries `H`. Nothing here takes a digest from a request,
//! and no ticket is redeemed twice: the ticket's own state machine refuses the second time.
//!
//! The compatibility path accepts pre-collected tickets only on a service without a
//! configured signing origin. A configured service cannot import any ticket.

mod ceremony;
pub use ceremony::SigningRequest;

use std::collections::{BTreeMap, BTreeSet};

use tatarus_approval::{
    ApprovalError, ApprovalSubject, ExclusionContext, PreviewBinding, Redemption, RetryCaller,
    Ticket, TicketState, payment::PaymentRoute,
};
use tatarus_canon::{canonical_bytes_of, to_canonical_bytes};
use tatarus_core::{
    ActionClass, OperationId, ScopeName, Sha256Digest, SpiffeId, TicketId, UnixMillis,
};
use tatarus_crypto::sha256;
use tatarus_registry::Registry;
use tatarus_token::OperationEnvelope;

/// How many approval tickets the service holds at once. A ticket in a terminal state
/// (redeemed, denied, expired, void) is dropped to make room when the limit is reached.
/// Service-owned ceremonies and timed handoffs also drop tickets whose lifetime has elapsed. The desk
/// refuses new tickets if pending and approved tickets still occupy every slot.
/// A refusal to hold is a refusal of that ticket only; nothing else stops.
pub const MAX_TICKETS_HELD: usize = 65_536;

/// What an exchange carries for a call that policy held for approval.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalEvidence {
    /// The ticket the approvers signed, held by this service.
    pub ticket_id: TicketId,
    /// The approval subject as the enforcement point recomputed it. The service computes `H`
    /// from it and the ticket compares with the `H` the approvers signed; a digest in its place
    /// would be the node's word, which the service does not take.
    pub subject: ApprovalSubject,
}

impl std::fmt::Debug for ApprovalEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalEvidence")
            .field("ticket_id", &self.ticket_id)
            .finish_non_exhaustive()
    }
}

/// Why an approval was not redeemed. Each is a decision about the request, never an outage.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalRefusal {
    /// Service-owned ceremonies and imported tickets cannot be mixed.
    #[error("incompatible approval ceremony configuration")]
    CeremonyMode,
    /// This backend requires its pinned Secure Payment Confirmation ceremony.
    #[error("matching payment confirmation required")]
    PaymentRequired,
    /// The service was given no Registry to check approvers against, so it redeems nothing.
    #[error("the service holds no Registry to check approvers against")]
    NoRegistry,
    /// The exchange names a ticket this service does not hold.
    #[error("the approval ticket is not held by this service")]
    UnknownTicket,
    /// A ticket with this identifier is already held.
    #[error("an approval ticket with this identifier is already held")]
    DuplicateTicket,
    /// The service holds [`MAX_TICKETS_HELD`] tickets that may still be redeemed.
    #[error("the service holds as many approval tickets as it keeps")]
    TooManyTickets,
    /// The subject names another tree, user, caller, target or tool than the call minted for,
    /// or the ticket redeemed is not the one the subject digests to.
    #[error("the approval names another call than the one minted for")]
    OtherCall,
    /// An approved call is one call: the exchange must name its operation.
    #[error("an exchange that carries an approval must name the approved operation")]
    NoOperation,
    /// The ticket refused the redemption: not approved, expired, void, already redeemed, a
    /// subject that does not digest to its `H`, or an approver who lost standing.
    #[error("the approval ticket refused redemption: {0}")]
    Ticket(ApprovalError),
}

/// The tickets the service holds, and what it checks their approvers against.
pub(crate) struct ApprovalDesk {
    origin: Option<tatarus_approval::RelyingParty>,
    pending: BTreeMap<TicketId, tatarus_approval::verifier::Handler>,
    registry: Option<Registry>,
    exclusions: ExclusionContext,
    tickets: BTreeMap<TicketId, Ticket>,
    // A distinct ticket ID cannot resurrect an already spent subject. Keep
    // this proof until expiry even when the terminal ticket was evicted.
    spent: BTreeMap<Sha256Digest, UnixMillis>,
}

impl ApprovalDesk {
    pub(crate) fn new() -> Self {
        Self {
            origin: None,
            pending: BTreeMap::new(),
            registry: None,
            exclusions: ExclusionContext::default(),
            tickets: BTreeMap::new(),
            spent: BTreeMap::new(),
        }
    }

    /// The Registry whose approver entries, groups and rotas say who may approve and which
    /// credential is whose. Without one, nothing is redeemed.
    pub(crate) fn set_registry(&mut self, registry: Registry) {
        self.registry = Some(registry);
    }

    /// The exclusions and live standing read at redemption: linked trees' users and actors,
    /// people revoked since the Registry was signed, and a live group snapshot.
    pub(crate) fn set_exclusions(&mut self, exclusions: ExclusionContext) {
        self.exclusions = exclusions;
    }

    pub(crate) fn held(&self) -> usize {
        self.tickets.len().saturating_add(self.pending.len())
    }

    pub(crate) fn ticket_state(&self, id: &TicketId) -> Option<&TicketState> {
        self.tickets.get(id).map(Ticket::state)
    }

    /// Check the service's own route, the current signed Registry and the
    /// immutable ceremony before consuming an intent, ticket or call budget.
    pub(crate) fn check_payment(
        &self,
        route: &PaymentRoute,
        scope: &ScopeName,
        workload: &SpiffeId,
        evidence: Option<&ApprovalEvidence>,
        now: UnixMillis,
    ) -> Result<(), ApprovalRefusal> {
        let evidence = evidence.ok_or(ApprovalRefusal::PaymentRequired)?;
        let registry = self.registry.as_ref().ok_or(ApprovalRefusal::NoRegistry)?;
        let ticket = self
            .tickets
            .get(&evidence.ticket_id)
            .ok_or(ApprovalRefusal::UnknownTicket)?;
        let backend = registry
            .backend_by_name(&route.backend)
            .ok_or(ApprovalRefusal::PaymentRequired)?;
        let tool = registry
            .tool_at(&route.backend, &route.tool, now)
            .ok_or(ApprovalRefusal::PaymentRequired)?;
        if backend.namespace != route.tenant
            || backend.resource != route.target
            || &backend.spiffe_id != workload
            || !tool.pin.has_current_scheme()
            || tool.pin.digest != route.tool_pin
            || !tool
                .action_classes()
                .contains(ActionClass::FinancialTransaction)
            || &tool.scope != scope
            || registry.tools_in_scope(&route.backend, scope).len() != 1
            || !route.matches_ticket(ticket, registry)
        {
            return Err(ApprovalRefusal::PaymentRequired);
        }
        Ok(())
    }

    /// Holds `ticket` for redemption.
    ///
    /// # Errors
    /// [`ApprovalRefusal::DuplicateTicket`] when a ticket with its identifier is held, and
    /// [`ApprovalRefusal::TooManyTickets`] when [`MAX_TICKETS_HELD`] tickets that may still be
    /// redeemed are held. A timed handoff also refuses an already expired ticket.
    pub(crate) fn hold(
        &mut self,
        ticket: Ticket,
        now: Option<UnixMillis>,
    ) -> Result<(), ApprovalRefusal> {
        if self.origin.is_some() {
            return Err(ApprovalRefusal::CeremonyMode);
        }
        if let Some(now) = now {
            if ticket.subject().expires_at <= now {
                return Err(ApprovalRefusal::Ticket(ApprovalError::Expired));
            }
            // A ticket that was never redeemed can remain Approved past expiry.
            // Reclaim its ID without scanning the entire desk on every handoff.
            let id = ticket.ticket_id();
            if self
                .tickets
                .get(id)
                .is_some_and(|old| old.subject().expires_at <= now)
            {
                self.tickets.remove(id);
            }
        }
        self.reserve(ticket.ticket_id(), now)?;
        self.tickets.insert(ticket.ticket_id().clone(), ticket);
        Ok(())
    }

    fn reserve(&mut self, id: &TicketId, now: Option<UnixMillis>) -> Result<(), ApprovalRefusal> {
        if self.tickets.contains_key(id) || self.pending.contains_key(id) {
            return Err(ApprovalRefusal::DuplicateTicket);
        }
        if self.held() >= MAX_TICKETS_HELD {
            self.tickets.retain(|_, held| {
                matches!(held.state(), TicketState::Pending | TicketState::Approved)
            });
            if let Some(now) = now {
                self.tickets.retain(|_, t| t.subject().expires_at > now);
                self.pending.retain(|_, h| {
                    h.ticket().state() == &TicketState::Pending
                        && h.ticket().subject().expires_at > now
                });
            }
            if self.held() >= MAX_TICKETS_HELD {
                return Err(ApprovalRefusal::TooManyTickets);
            }
        }
        Ok(())
    }

    /// `H` of `subject`, computed here. The one digest the mint compares an intent with.
    ///
    /// # Errors
    /// [`ApprovalRefusal::Ticket`] when the subject is outside the bounds `H` is defined on.
    pub(crate) fn digest(subject: &ApprovalSubject) -> Result<Sha256Digest, ApprovalRefusal> {
        subject.digest().map_err(ApprovalRefusal::Ticket)
    }

    /// A digest from the verified intent locates a candidate, never evidence
    /// in its own right. An ambiguous lookup fails closed.
    pub(crate) fn evidence_for(&self, h: Sha256Digest) -> Option<ApprovalEvidence> {
        let mut matches = self
            .tickets
            .values()
            .filter(|ticket| *ticket.h() == h && matches!(ticket.state(), TicketState::Approved));
        let ticket = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(ApprovalEvidence {
            ticket_id: ticket.ticket_id().clone(),
            subject: ticket.subject().clone(),
        })
    }

    /// Verifying H against a ticket alone would allow a proxy to pair that
    /// ticket with the digest of an unrelated request. Check the actual MCP
    /// request and the independent Registry before spending the approval.
    pub(crate) fn check_request(
        &self,
        subject: &ApprovalSubject,
        envelope: &OperationEnvelope,
        idempotency_digest: Option<Sha256Digest>,
        scopes: &BTreeSet<ScopeName>,
        bytes: &[u8],
        now: UnixMillis,
    ) -> Result<(), ApprovalRefusal> {
        let registry = self.registry.as_ref().ok_or(ApprovalRefusal::NoRegistry)?;
        let backend = registry
            .backend_by_name(&subject.backend)
            .ok_or(ApprovalRefusal::OtherCall)?;
        let tool = registry
            .tool_at(&subject.backend, &subject.tool, now)
            .ok_or(ApprovalRefusal::OtherCall)?;
        let versions = canonical_bytes_of(&envelope.policy_bundle_versions)
            .map_err(|_| ApprovalRefusal::OtherCall)?;
        if registry.version() != envelope.registry_version
            || backend.resource != subject.target
            || !tool.pin.has_current_scheme()
            || tool.pin.digest != subject.tool_pin
            || envelope.tool_pin != subject.tool_pin
            || subject.policy_version != sha256(&versions).to_prefixed()
            // B1: the approval binds the exact scope set it authorises.
            // Requesting a superset, a subset, or a different granted scope
            // is another call than the one approved. The registry singleton
            // check stays as the independent source of the tool's scope.
            || scopes != &subject.scopes
            || scopes.len() != 1
            || !scopes.contains(&tool.scope)
        {
            return Err(ApprovalRefusal::OtherCall);
        }
        if tool.effect().is_write()
            && (!tool.backend_enforces_preview_digest
                || !(tool.preview_tool.is_some() || tool.preview_supported == Some(true))
                || !matches!(
                    subject.preview,
                    PreviewBinding::Digest {
                        enforced_at_commit: true,
                        ..
                    }
                ))
        {
            return Err(ApprovalRefusal::OtherCall);
        }
        if !tatarus_mcp::matches_forwarded_tools_call(bytes, &subject.tool, &subject.arguments) {
            return Err(ApprovalRefusal::OtherCall);
        }
        let key = tool
            .idempotency_key_argument
            .as_ref()
            .map(|argument| {
                subject
                    .arguments
                    .get(argument)
                    .ok_or(ApprovalRefusal::OtherCall)
            })
            .transpose()?;
        if key.map(|value| sha256(&to_canonical_bytes(value))) != idempotency_digest
            || key
                .map(|value| value.as_str().ok_or(ApprovalRefusal::OtherCall))
                .transpose()?
                != subject.idempotency_key.as_deref()
        {
            return Err(ApprovalRefusal::OtherCall);
        }
        Ok(())
    }

    /// Establish the digest before signing, but leave the ticket approved
    /// until the store commits. A refused mint spends no approval.
    pub(crate) fn prepare(
        &mut self,
        evidence: &ApprovalEvidence,
        caller: RetryCaller<'_>,
        now: UnixMillis,
    ) -> Result<Sha256Digest, ApprovalRefusal> {
        let registry = self.registry.as_ref().ok_or(ApprovalRefusal::NoRegistry)?;
        let ticket = self
            .tickets
            .get_mut(&evidence.ticket_id)
            .ok_or(ApprovalRefusal::UnknownTicket)?;
        if self.spent.contains_key(ticket.h()) {
            return Err(ApprovalRefusal::Ticket(ApprovalError::AlreadyRedeemed));
        }
        if self.spent.len() >= MAX_TICKETS_HELD {
            self.spent.retain(|_, expiry| *expiry > now);
            if self.spent.len() >= MAX_TICKETS_HELD {
                return Err(ApprovalRefusal::TooManyTickets);
            }
        }
        ticket
            .verify_for_engine(&evidence.subject, caller, registry, &self.exclusions, now)
            .map_err(ApprovalRefusal::Ticket)?;
        Ok(*ticket.h())
    }

    /// Redeems the ticket for `operation`: the ticket recomputes `H` from `subject`, re-checks
    /// every approver's standing in the Registry under the exclusions, and moves to redeemed.
    /// Irreversible when it succeeds.
    ///
    /// # Errors
    /// [`ApprovalRefusal::NoRegistry`], [`ApprovalRefusal::UnknownTicket`], or the ticket's own
    /// refusal as [`ApprovalRefusal::Ticket`].
    pub(crate) fn redeem(
        &mut self,
        ticket_id: &TicketId,
        subject: &ApprovalSubject,
        operation: OperationId,
        now: UnixMillis,
    ) -> Result<Redemption, ApprovalRefusal> {
        let registry = self.registry.as_ref().ok_or(ApprovalRefusal::NoRegistry)?;
        let ticket = self
            .tickets
            .get_mut(ticket_id)
            .ok_or(ApprovalRefusal::UnknownTicket)?;
        if self.origin.is_some() {
            ceremony::check_route(registry, ticket.tenant(), ticket.subject(), now)?;
        }
        let redemption = ticket
            .redeem_at_mint(subject, operation, registry, &self.exclusions, now)
            .map_err(ApprovalRefusal::Ticket)?;
        self.spent.insert(redemption.h, subject.expires_at);
        Ok(redemption)
    }
}
