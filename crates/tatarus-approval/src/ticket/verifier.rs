//! Token Service application handler for the isolated signing origin.
//! The HTTP adapter authenticates a login on each POST and supplies only
//! trusted session facts. The signing origin never receives the notice.

use std::collections::BTreeMap;

use tatarus_core::{Clock, Namespace, PersonId, RuleId, Sha256Digest, TicketId, UnixMillis};
use tatarus_crypto::random::random_array;
use tatarus_registry::{CredentialId, Registry};

use super::{CHALLENGE_TTL, MAX_CHALLENGES_PER_TICKET};
use crate::{
    ApprovalError, Approvers, AssertionResponse, Ceremony, ChallengeId, DisplayInput, EntryCodeKey,
    ExclusionContext, IndependentNoticeView, RelyingParty, SigningPageView, Ticket, TicketProgress,
    TicketState, render_views, verify_assertion,
};

/// A fresh IdP session supplied by trusted middleware, never by the broker or browser body.
pub struct Login<'a> {
    /// Exact single HTTPS Origin header of a same-origin POST.
    pub origin: &'a str,
    /// Authenticated tenant.
    pub tenant: &'a Namespace,
    /// Live directory identity.
    pub person: &'a PersonId,
    /// Server-side binding to this authenticated login.
    pub session: Sha256Digest,
    /// Exclusive IdP session expiry.
    pub expires: UnixMillis,
}

/// Service facts resolved independently of the browser on each request.
pub struct Context<'a> {
    /// Authenticated session.
    pub login: Login<'a>,
    /// Active Registry.
    pub registry: &'a Registry,
    /// Current policy and revocation facts.
    pub exclusions: &'a ExclusionContext,
    /// Trusted time, including time spent delivering a notice.
    pub clock: &'a dyn Clock,
    /// Token Service entry key for this tenant, when required.
    pub entry_key: Option<&'a EntryCodeKey>,
}

/// Delivery identity. The transport must verify the independent service's
/// authenticated response before returning it to the Token Service.
#[derive(Clone, PartialEq, Eq)]
pub struct Delivery {
    /// Tenant for recipient resolution.
    pub tenant: Namespace,
    /// Directory person, never a browser-selected destination address.
    pub recipient: PersonId,
    /// Immutable request.
    pub ticket: TicketId,
    /// Exact request commitment.
    pub h: Sha256Digest,
    /// Holding rule.
    pub rule: RuleId,
    /// Unique dispatch identifier, independent of the WebAuthn challenge.
    pub nonce: [u8; 32],
}

/// Separate delivery service. No broker or verifier callbacks belong here.
pub trait Notifier {
    /// Return the confirmed delivery identity and authenticated delivery time.
    /// A queue acknowledgement, timeout or unverifiable response returns None.
    fn deliver(
        &mut self,
        expected: &Delivery,
        notice: &IndependentNoticeView,
    ) -> Option<(Delivery, UnixMillis)>;
}

/// Live authenticator counter store, shared by every ticket shard.
pub trait Counters {
    /// None means missing authority. Enroll a new authenticator at zero.
    fn current(&self, id: &CredentialId) -> Option<u32>;
    /// Atomically compare and persist the verified counter, or return false.
    fn advance(&mut self, id: &CredentialId, previous: u32, next: u32) -> bool;
}

/// The only response returned to the signing page. No keyed entry code.
pub struct Page {
    /// Stored, sanitized display.
    pub view: SigningPageView,
    /// Opaque handle for the submission.
    pub challenge_id: ChallengeId,
    /// WebAuthn challenge, bound to H.
    pub challenge: String,
    /// Pinned Secure Payment Confirmation display when required.
    pub payment: Option<tatarus_canon::Value>,
    /// Allow only this recipient's active RP credentials, restricted to
    /// the pinned instrument for protected payments.
    pub credentials: Vec<CredentialId>,
}

struct Pending {
    session: Sha256Digest,
    person: PersonId,
    rule: RuleId,
    credentials: Vec<CredentialId>,
    issued: UnixMillis,
    expires: UnixMillis,
}

/// Serialized application state for one ticket on the Token Service.
/// No mutable raw ticket is exposed while the approval is pending.
pub struct Handler {
    ticket: Ticket,
    display: DisplayInput,
    rp: RelyingParty,
    last_seen: UnixMillis,
    pending: BTreeMap<ChallengeId, Pending>,
}

impl Handler {
    /// Take ownership before any challenges have been issued.
    ///
    /// # Errors
    /// Rejects previously opened tickets, shared parent-domain RP IDs and
    /// payment routes using a different relying party.
    pub fn new(
        ticket: Ticket,
        display: DisplayInput,
        rp: RelyingParty,
    ) -> Result<Self, ApprovalError> {
        let host = rp
            .origin()
            .strip_prefix("https://")
            .and_then(|s| s.split(':').next());
        if host != Some(rp.rp_id())
            || ticket.state != TicketState::Pending
            || !ticket.challenges.is_empty()
            || ticket.payment().is_some_and(|p| p.relying_party() != &rp)
        {
            return Err(ApprovalError::ChallengeInvalid);
        }
        Ok(Self {
            last_seen: ticket.created_at,
            ticket,
            display,
            rp,
            pending: BTreeMap::new(),
        })
    }

    /// Current state for the authenticated service, including wrong-code voids.
    #[must_use]
    pub const fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    /// Transfer a fully approved ticket to the normal mint and retry checks.
    ///
    /// # Errors
    /// Pending and unsuccessful tickets stay unavailable to dispatch.
    pub fn into_approved(self) -> Result<Ticket, ApprovalError> {
        if self.ticket.state != TicketState::Approved {
            return Err(ApprovalError::NotApproved);
        }
        Ok(self.ticket)
    }

    fn check(&mut self, ctx: &Context<'_>, rule: &RuleId) -> Result<UnixMillis, ApprovalError> {
        let now = ctx.clock.now();
        if now < self.last_seen {
            return Err(ApprovalError::ChallengeInvalid);
        }
        self.last_seen = now;
        let login = &ctx.login;
        if login.origin != self.rp.origin()
            || login.tenant != self.ticket.tenant()
            || now >= login.expires
        {
            return Err(ApprovalError::CallerMismatch);
        }
        self.ticket.refresh_expiry(now)?;
        if self.ticket.state != TicketState::Pending {
            return Err(ApprovalError::NotPending);
        }
        if self.ticket.code_mode() == crate::CodeMode::Entry
            && !ctx.entry_key.is_some_and(|key| {
                key.tenant() == Some(login.tenant) && key.utc_day() == Some(crate::utc_day_for(now))
            })
        {
            return Err(ApprovalError::EntryCodeInvalid);
        }
        let hold = self
            .ticket
            .holds
            .get(rule)
            .ok_or(ApprovalError::UnknownHoldingRule)?;
        let owners = ctx
            .exclusions
            .chain_owners(self.ticket.subject(), ctx.registry)?;
        ctx.exclusions
            .check_person_eligible_for_rule(
                login.person,
                &self.ticket.subject.sub,
                &owners,
                hold,
                ctx.registry,
            )
            .map_err(ApprovalError::NotEligible)?;
        if let Approvers::Group { rota, .. } = &hold.approvers
            && !ctx
                .registry
                .on_duty(rota, now)
                .into_iter()
                .any(|p| p.as_str().eq_ignore_ascii_case(login.person.as_str()))
        {
            return Err(ApprovalError::ApproverUnavailable);
        }
        if self
            .ticket
            .approvals_by_rule
            .get(rule)
            .is_some_and(|people| {
                people.keys().any(|existing| {
                    existing
                        .as_str()
                        .eq_ignore_ascii_case(login.person.as_str())
                })
            })
        {
            return Err(ApprovalError::DuplicateApproverForRule);
        }
        if self.ticket.distinct_person_across_rules
            && matches!(hold.approvers, Approvers::Group { .. })
            && self.ticket.approvals_by_rule.values().any(|people| {
                people.keys().any(|existing| {
                    existing
                        .as_str()
                        .eq_ignore_ascii_case(login.person.as_str())
                })
            })
        {
            return Err(ApprovalError::DuplicateApproverAcrossRules);
        }
        Ok(now)
    }

    /// Open a signing page after independent delivery. No caller-supplied
    /// arguments, destinations, code modes or notice confirmations are used.
    ///
    /// # Errors
    /// Any missing, delayed or mismatched delivery blocks the page.
    pub fn open(
        &mut self,
        ctx: &Context<'_>,
        rule: &RuleId,
        notifier: &mut impl Notifier,
    ) -> Result<Page, ApprovalError> {
        let start = self.check(ctx, rule)?;
        self.pending.retain(|_, p| start < p.expires);
        self.ticket
            .challenges
            .retain(|id, challenge| challenge.used || self.pending.contains_key(id));
        if self.pending.len() >= MAX_CHALLENGES_PER_TICKET
            || self.pending.values().any(|p| {
                p.rule == *rule
                    && p.person
                        .as_str()
                        .eq_ignore_ascii_case(ctx.login.person.as_str())
            })
        {
            return Err(ApprovalError::ChallengeInvalid);
        }
        let approver = ctx
            .registry
            .approver_by_person(ctx.login.person)
            .ok_or(ApprovalError::ApproverUnavailable)?;
        let credentials: Vec<_> = approver
            .credentials
            .iter()
            .filter(|credential| {
                credential.rp_id == self.rp.rp_id()
                    && credential.enrolled_at <= start
                    && self.ticket.payment().is_none_or(|p| {
                        p.credential_ids().any(|id| id == &credential.credential_id)
                    })
            })
            .map(|credential| credential.credential_id.clone())
            .collect();
        if credentials.is_empty() {
            return Err(ApprovalError::ApproverUnavailable);
        }
        let (view, notice) = render_views(&self.ticket, &self.display, ctx.entry_key)?;
        if let crate::NoticeCode::Entry(code) = &notice.code
            && !ctx.entry_key.is_some_and(|key| {
                key.verify_at(
                    self.ticket.h(),
                    code.expose(),
                    self.ticket.created_utc_day(),
                    start,
                )
            })
        {
            return Err(ApprovalError::EntryCodeInvalid);
        }
        let expected = Delivery {
            tenant: self.ticket.tenant.clone(),
            recipient: ctx.login.person.clone(),
            ticket: self.ticket.ticket_id.clone(),
            h: self.ticket.h,
            rule: rule.clone(),
            nonce: random_array().map_err(|_| ApprovalError::Crypto)?,
        };
        let (actual, delivered) = notifier
            .deliver(&expected, &notice)
            .ok_or(ApprovalError::ApproverUnavailable)?;
        let now = self.check(ctx, rule)?;
        if actual != expected
            || delivered < start
            || delivered > now
            || now >= start.plus(CHALLENGE_TTL)
        {
            return Err(ApprovalError::ApproverUnavailable);
        }
        let (challenge_id, challenge) = self.ticket.issue_challenge(rule, now)?;
        self.pending.insert(
            challenge_id,
            Pending {
                person: ctx.login.person.clone(),
                session: ctx.login.session,
                rule: rule.clone(),
                credentials: credentials.clone(),
                issued: now,
                expires: ctx.login.expires.min(now.plus(CHALLENGE_TTL)),
            },
        );
        Ok(Page {
            credentials,
            view,
            challenge_id,
            challenge,
            payment: self.ticket.payment().map(|p| p.display().clone()),
        })
    }

    fn active(
        &mut self,
        ctx: &Context<'_>,
        id: ChallengeId,
    ) -> Result<(RuleId, UnixMillis), ApprovalError> {
        let pending = self
            .pending
            .get(&id)
            .ok_or(ApprovalError::ChallengeInvalid)?;
        if pending.session != ctx.login.session
            || !pending
                .person
                .as_str()
                .eq_ignore_ascii_case(ctx.login.person.as_str())
        {
            return Err(ApprovalError::CallerMismatch);
        }
        let rule = pending.rule.clone();
        let issued = pending.issued;
        let expires = pending.expires;
        let now = self.check(ctx, &rule)?;
        if now < issued || now >= expires {
            return Err(ApprovalError::ChallengeInvalid);
        }
        Ok((rule, now))
    }

    /// Reject the entire ticket from an active page and close all pages.
    ///
    /// # Errors
    /// Rejects an expired page, changed login or ineligible person.
    pub fn deny(&mut self, ctx: &Context<'_>, id: ChallengeId) -> Result<(), ApprovalError> {
        let (rule, now) = self.active(ctx, id)?;
        self.ticket
            .deny(ctx.login.person, &rule, ctx.registry, ctx.exclusions, now)?;
        self.pending.clear();
        Ok(())
    }

    /// Complete the exact signed page. Verify the signature with live
    /// Registry material before attempting a counter update or entry code.
    ///
    /// # Errors
    /// Rejects a different login, expired challenge, credential substitution,
    /// a lost counter update or any failure of normal ticket checks.
    pub fn submit(
        &mut self,
        ctx: &Context<'_>,
        id: ChallengeId,
        response: &AssertionResponse<'_>,
        code: Option<&str>,
        counters: &mut impl Counters,
    ) -> Result<TicketProgress, ApprovalError> {
        let (rule, now) = self.active(ctx, id)?;
        let credential_id = CredentialId::parse(response.credential_id)
            .map_err(|_| ApprovalError::ChallengeInvalid)?;
        let pending = self
            .pending
            .get(&id)
            .ok_or(ApprovalError::ChallengeInvalid)?;
        let issued = pending.issued;
        let expires = pending.expires;
        if !pending.credentials.contains(&credential_id) {
            return Err(ApprovalError::ChallengeInvalid);
        }
        let (approver, credential) = ctx
            .registry
            .approver_by_credential_id(&credential_id)
            .ok_or(ApprovalError::ChallengeInvalid)?;
        if !approver
            .person
            .as_str()
            .eq_ignore_ascii_case(ctx.login.person.as_str())
            || credential.enrolled_at > issued
        {
            return Err(ApprovalError::CallerMismatch);
        }
        let prior = counters
            .current(&credential_id)
            .ok_or(ApprovalError::ApproverUnavailable)?;
        let ceremony = Ceremony {
            challenge_id: id,
            h: self.ticket.h(),
            rule_id: &rule,
        };
        let verified = match self.ticket.payment() {
            Some(payment) => payment.verify(ctx.registry, prior, &ceremony, response),
            None => verify_assertion(&self.rp, approver, credential, prior, &ceremony, response),
        }
        .map_err(|_| ApprovalError::ChallengeInvalid)?;
        self.pending.remove(&id);
        if !counters.advance(&credential_id, prior, verified.sign_count()) {
            return Err(ApprovalError::ApproverUnavailable);
        }
        let finished = self.check(ctx, &rule)?;
        if finished < now || finished >= expires {
            return Err(ApprovalError::ChallengeInvalid);
        }
        self.ticket.record_assertion(
            verified,
            code,
            ctx.entry_key,
            ctx.registry,
            ctx.exclusions,
            finished,
        )
    }
}
