//! The approvals a mint redeems (`ADR 0012`, `DEL-069`, `THR-125`, issue 245).
//!
//! Policy holds a call for approval. With a pinned approval origin the service owns the
//! ceremony from ticket registration through independent notice and WebAuthn verification.
//! The exchange for the approved call then names the ticket and carries the approval subject as
//! the enforcement point recomputed it. The service computes `H` from that subject itself,
//! [`Ticket::redeem_at_mint`] compares it with the ticket's `H` and re-checks every approver's
//! standing in the Registry the service loaded, and the ticket is marked redeemed in the same
//! step as the mint of the token that carries `H`. Nothing here takes a digest from a request,
//! and no ticket is redeemed twice: the ticket's own state machine refuses the second time.
//!
//! The compatibility path accepts pre-collected tickets only on a service without a
//! configured signing origin. A configured service cannot import any ticket.

mod ceremony;
pub use ceremony::SigningRequest;

use std::collections::BTreeMap;

use tatarus_approval::{
    ApprovalError, ApprovalSubject, ExclusionContext, Redemption, Ticket, TicketState,
    payment::PaymentRoute,
};
use tatarus_core::{
    ActionClass, OperationId, ScopeName, Sha256Digest, SpiffeId, TicketId, UnixMillis,
};
use tatarus_registry::Registry;

/// How many approval tickets the service holds at once. A ticket in a terminal state
/// (redeemed, denied, expired, void) is dropped to make room when the limit is reached.
/// Service-owned ceremonies also drop tickets whose lifetime has elapsed. The desk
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
}

impl ApprovalDesk {
    pub(crate) fn new() -> Self {
        Self {
            origin: None,
            pending: BTreeMap::new(),
            registry: None,
            exclusions: ExclusionContext::default(),
            tickets: BTreeMap::new(),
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
    /// redeemed are held. Tickets in a terminal state are dropped only to make room.
    pub(crate) fn hold(&mut self, ticket: Ticket) -> Result<(), ApprovalRefusal> {
        if self.origin.is_some() {
            return Err(ApprovalRefusal::CeremonyMode);
        }
        self.reserve(ticket.ticket_id(), None)?;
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
        ticket
            .redeem_at_mint(subject, operation, registry, &self.exclusions, now)
            .map_err(ApprovalRefusal::Ticket)
    }
}
