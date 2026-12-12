//! The service retains the handler, its Registry and its exclusion checks.
//! The signing origin receives only a page and the resulting progress.

use std::collections::{
    BTreeMap,
    btree_map::{Entry, OccupiedEntry},
};

use tatarus_approval::{
    ApprovalError, ApprovalSubject, AssertionResponse, ChallengeId, DisplayInput, EntryCodeKey,
    RelyingParty, Ticket, TicketProgress, TicketSpec,
    payment::PaymentRoute,
    verifier::{Context, Counters, Handler, Login, Notifier, Page},
};
use tatarus_core::{Clock, Namespace, RuleId, TicketId, UnixMillis};
use tatarus_crypto::random::random_array;
use tatarus_registry::{Registry, ToolEntry};

use super::{ApprovalDesk, ApprovalEvidence, ApprovalRefusal};

pub(super) fn check_route<'a>(
    registry: &'a Registry,
    tenant: &Namespace,
    subject: &ApprovalSubject,
    now: UnixMillis,
) -> Result<&'a ToolEntry, ApprovalRefusal> {
    registry
        .backend_by_name(&subject.backend)
        .filter(|b| b.namespace == *tenant && b.resource == subject.target)
        .and_then(|_| registry.tool_at(&subject.backend, &subject.tool, now))
        .filter(|t| t.pin.has_current_scheme() && t.pin.digest == subject.tool_pin)
        .ok_or(ApprovalRefusal::OtherCall)
}

impl ApprovalDesk {
    pub(crate) fn configure(&mut self, rp: RelyingParty) -> Result<(), ApprovalRefusal> {
        if self.origin.is_some() || self.held() != 0 {
            return Err(ApprovalRefusal::CeremonyMode);
        }
        self.origin = Some(rp);
        Ok(())
    }

    pub(crate) fn register(
        &mut self,
        mut spec: TicketSpec,
        display: DisplayInput,
        payment: Option<&PaymentRoute>,
        now: UnixMillis,
    ) -> Result<ApprovalEvidence, ApprovalRefusal> {
        let rp = self.origin.clone().ok_or(ApprovalRefusal::CeremonyMode)?;
        self.reserve(&spec.ticket_id, Some(now))?;
        let registry = self.registry.as_ref().ok_or(ApprovalRefusal::NoRegistry)?;
        let tool = check_route(registry, &spec.tenant, &spec.subject, now)?;
        if spec.effect != tool.effect() || spec.action_classes != tool.action_classes() {
            return Err(ApprovalRefusal::OtherCall);
        }
        spec.subject.ticket_nonce =
            random_array().map_err(|_| ApprovalRefusal::Ticket(ApprovalError::Crypto))?;
        let ticket = match payment {
            Some(route) => Ticket::register_payment(spec, route, registry, &self.exclusions),
            None => Ticket::register(spec, registry, &self.exclusions),
        }
        .map_err(ApprovalRefusal::Ticket)?;
        let evidence = ApprovalEvidence {
            ticket_id: ticket.ticket_id().clone(),
            subject: ticket.subject().clone(),
        };
        let handler = Handler::new(ticket, display, rp).map_err(ApprovalRefusal::Ticket)?;
        self.pending.insert(evidence.ticket_id.clone(), handler);
        Ok(evidence)
    }

    pub(crate) fn signing_request<'a>(
        &'a mut self,
        id: &'a TicketId,
        login: Login<'a>,
        clock: &'a dyn Clock,
        entry_key: Option<&'a EntryCodeKey>,
    ) -> Result<SigningRequest<'a>, ApprovalRefusal> {
        let registry = self.registry.as_ref().ok_or(ApprovalRefusal::NoRegistry)?;
        let Entry::Occupied(pending) = self.pending.entry(id.clone()) else {
            return Err(ApprovalRefusal::UnknownTicket);
        };
        let ticket = pending.get().ticket();
        if login.tenant != ticket.tenant() {
            return Err(ApprovalRefusal::UnknownTicket);
        }
        check_route(registry, ticket.tenant(), ticket.subject(), clock.now())?;
        Ok(SigningRequest {
            pending,
            approved: &mut self.tickets,
            context: Context {
                login,
                registry,
                exclusions: &self.exclusions,
                clock,
                entry_key,
            },
        })
    }
}

/// One request from the isolated signing origin. Reauthenticate each POST.
/// The verifier cannot supply the request, holding rules or Registry.
pub struct SigningRequest<'a> {
    pending: OccupiedEntry<'a, TicketId, Handler>,
    approved: &'a mut BTreeMap<TicketId, Ticket>,
    context: Context<'a>,
}

impl SigningRequest<'_> {
    /// Issue a challenge after confirmed independent notice delivery.
    ///
    /// # Errors
    /// Missing or mismatched delivery, invalid login or ineligible signer.
    pub fn open(
        mut self,
        rule: &RuleId,
        notifier: &mut impl Notifier,
    ) -> Result<Page, ApprovalRefusal> {
        self.pending
            .get_mut()
            .open(&self.context, rule, notifier)
            .map_err(ApprovalRefusal::Ticket)
    }

    /// Reject the ticket and invalidate every signing page.
    ///
    /// # Errors
    /// Refuses a stale challenge or a different login.
    pub fn deny(mut self, challenge: ChallengeId) -> Result<(), ApprovalRefusal> {
        self.pending
            .get_mut()
            .deny(&self.context, challenge)
            .map_err(ApprovalRefusal::Ticket)
    }

    /// Verify one assertion and admit the ticket to mint only once all rules pass.
    ///
    /// # Errors
    /// Invalid session, assertion, entry code or failure to advance the counter.
    pub fn submit(
        mut self,
        challenge: ChallengeId,
        response: &AssertionResponse<'_>,
        code: Option<&str>,
        counters: &mut impl Counters,
    ) -> Result<TicketProgress, ApprovalRefusal> {
        let progress = self
            .pending
            .get_mut()
            .submit(&self.context, challenge, response, code, counters)
            .map_err(ApprovalRefusal::Ticket)?;
        if progress == TicketProgress::AllRulesApproved {
            // The pending handler already reserved this ID and slot. Keep the
            // service exclusively borrowed through the state transition.
            let (id, handler) = self.pending.remove_entry();
            let ticket = handler.into_approved().map_err(ApprovalRefusal::Ticket)?;
            self.approved.insert(id, ticket);
        }
        Ok(progress)
    }
}
