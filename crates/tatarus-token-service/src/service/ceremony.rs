//! In-process boundary between authenticated application adapters and the
//! Token Service. Ticket registration is a trusted policy operation.

use tatarus_approval::{DisplayInput, EntryCodeKey, RelyingParty, TicketSpec, verifier::Login};
use tatarus_core::{Clock, TicketId, UnixMillis};

use super::TokenService;
use crate::approvals::{ApprovalEvidence, ApprovalRefusal, SigningRequest};

impl TokenService {
    /// Pin the signing origin before accepting any tickets. This permanently
    /// disables externally supplied tickets on this service instance.
    ///
    /// # Errors
    /// Refuses to reconfigure an origin or import an existing ticket desk.
    pub fn with_approval_origin(mut self, rp: RelyingParty) -> Result<Self, ApprovalRefusal> {
        self.approvals.configure(rp)?;
        Ok(self)
    }

    /// Register a policy hold using the signed catalog, current Registry and
    /// service-owned payment policy. Only the trusted policy path may call
    /// this operation. The service replaces the supplied nonce. Retain the
    /// resulting subject on that path to recompute the digest on retry.
    ///
    /// # Errors
    /// Refuses missing authority, expired or mismatched calls, reused IDs,
    /// invalid holding rules, and admission beyond the desk capacity.
    pub fn register_approval(
        &mut self,
        spec: TicketSpec,
        display: DisplayInput,
        now: UnixMillis,
    ) -> Result<ApprovalEvidence, ApprovalRefusal> {
        let subject = &spec.subject;
        let tree = self
            .txn_record(&subject.txn)
            .ok_or(ApprovalRefusal::OtherCall)?;
        let backend = self
            .catalog
            .backend_by_name(&subject.backend)
            .ok_or(ApprovalRefusal::OtherCall)?;
        if tree.sub != subject.sub
            || tree.started_at > spec.created_at
            || spec.created_at > now
            || now >= tree.expires_at
            || now >= subject.expires_at
            || backend.namespace != spec.tenant
            || backend.resource_uri != subject.target
        {
            return Err(ApprovalRefusal::OtherCall);
        }
        let payment = self
            .required_payments
            .get(&subject.backend)
            .map(|p| &p.route);
        self.approvals.register(spec, display, payment, now)
    }

    /// Bind a single verifier POST to the service's current standing checks.
    /// The trusted adapter supplies a fresh authenticated login, clock and
    /// tenant entry key. Never deserialize those from the browser request.
    ///
    /// # Errors
    /// Refuses a different tenant, missing ticket, missing Registry or stale tool pin.
    pub fn signing_request<'a>(
        &'a mut self,
        id: &'a TicketId,
        login: Login<'a>,
        clock: &'a dyn Clock,
        entry_key: Option<&'a EntryCodeKey>,
    ) -> Result<SigningRequest<'a>, ApprovalRefusal> {
        self.approvals.signing_request(id, login, clock, entry_key)
    }
}
