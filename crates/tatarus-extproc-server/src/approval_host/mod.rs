//! Trusted approval adapters for a host embedding the processor and Token
//! Service together. This module never interprets MCP headers as authority.
//!
//! The application authenticates a fresh human login on every call, supplies
//! live exclusion facts and a separate authenticated delivery adapter, and
//! keeps registration inaccessible to the signing page. WebAuthn challenges,
//! assertions, exact request bindings and durable counters are checked here
//! using the existing approval kernel. Only a fully approved opaque ticket
//! crosses into the processor and Token Service; it is never serialized.
//!
//! Configure the Engine with a real [`tatarus_engine::RecordCheck`] and a
//! durable [`tatarus_engine::GrantCounter`] before constructing the deployment.
//! A single-host pilot can use [`tatarus_engine::GrantJournal`]; multiple hosts
//! require a shared transactional counter. This adapter does not authenticate
//! browser logins or implement an independent notification service by itself.

pub mod adapters;
pub mod counters;

use std::collections::BTreeMap;
use std::sync::Arc;

use tatarus_approval::{
    ApprovalError, ApprovalSubject, AssertionResponse, ChallengeId, DisplayInput, EntryCodeKey,
    ExclusionContext, GrantError, RelyingParty, Ticket, TicketProgress, TicketSpec,
    VerifiedTaskGrant,
    verifier::{Context, Handler, Login, Notifier, Page},
};
use tatarus_canon::{Limits, Value, parse, to_canonical_bytes};
use tatarus_core::{Clock, Sha256Digest, SignedTaskGrant, TicketId};
use tatarus_crypto::random::random_array;
use tatarus_tokend::TokenEndpoint;

use crate::deployment::{Deployment, ExchangeSource};
pub use counters::DurableCounters;

const MAX_PENDING: usize = 128;
const MAX_BODY: usize = 64 * 1024;
const MAX_PROOF: usize = 16 * 1024;

/// Registration facts returned only to the trusted application. The subject
/// contains the host-generated nonce used by the independent human ceremony.
#[derive(Debug, Clone)]
pub struct RegisteredApproval {
    /// The registered opaque ticket identifier.
    pub ticket_id: TicketId,
    /// Exact subject bound into the signing challenge.
    pub subject: ApprovalSubject,
}

/// No error includes request arguments, assertion bytes, codes or secrets.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// The approval kernel refused the operation.
    #[error("approval refused: {0}")]
    Approval(#[from] ApprovalError),
    /// The task authority did not verify against the active Registry.
    #[error("task authority refused: {0}")]
    Grant(#[from] GrantError),
    /// The proposed call was not the exact additive, preview-bound request.
    #[error("approval request binding is invalid")]
    Binding,
    /// No current pending ceremony exists, or its Registry changed.
    #[error("approval ceremony is unavailable or stale")]
    Unavailable,
    /// The bounded desk cannot admit another ceremony.
    #[error("approval ceremony capacity exhausted")]
    Capacity,
    /// The independently configured Token Service refused the approved ticket.
    #[error("token service refused the approved ticket")]
    TokenService,
}

struct Pending {
    handler: Handler,
    grant: VerifiedTaskGrant,
    registry: Sha256Digest,
    body: Vec<u8>,
    proof: String,
}

/// A process-local capability for an authenticated approval application.
/// Keep this object out of the agent and signing-page handlers. Those handlers
/// should receive only adapter methods with server-derived [`Login`] facts.
/// On restart every pending ceremony is lost and must begin again; the durable
/// authenticator counters and backend spent approvals must be retained.
pub struct ApprovalHost<X: ExchangeSource> {
    deployment: Arc<Deployment<X>>,
    endpoint: Arc<TokenEndpoint>,
    rp: RelyingParty,
    clock: Arc<dyn Clock>,
    counters: DurableCounters,
    pending: BTreeMap<TicketId, Pending>,
}

impl<X: ExchangeSource> ApprovalHost<X> {
    /// Assemble trusted adapters around an independently configured processor
    /// and Token Service. The Token Service must have its current signed
    /// approver Registry and live exclusions configured. The relying party
    /// is an isolated HTTPS origin pinned by the operator, not browser input.
    #[must_use]
    pub fn new(
        deployment: Arc<Deployment<X>>,
        endpoint: Arc<TokenEndpoint>,
        rp: RelyingParty,
        clock: Arc<dyn Clock>,
        counters: DurableCounters,
    ) -> Self {
        Self {
            deployment,
            endpoint,
            rp,
            clock,
            counters,
            pending: BTreeMap::new(),
        }
    }

    /// Register a trusted policy hold over the exact canonical MCP body and
    /// an independently issued task grant. No ticket or approved-rule booleans
    /// are accepted. A new nonce is always generated inside this process.
    ///
    /// # Errors
    /// Refuses stale or mismatched authority, unsupported writes, reused pending
    /// IDs, noncanonical bytes and capacity exhaustion.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &mut self,
        mut spec: TicketSpec,
        display: DisplayInput,
        grant: SignedTaskGrant,
        body: Vec<u8>,
        proof: String,
        exclusions: &ExclusionContext,
    ) -> Result<RegisteredApproval, HostError> {
        let now = self.clock.now();
        let trust = self.deployment.trust();
        self.pending.retain(|_, pending| {
            pending.handler.ticket().subject().expires_at > now
                && pending.registry == *trust.registry.digest()
        });
        if self.pending.len() >= MAX_PENDING {
            return Err(HostError::Capacity);
        }
        if self.pending.contains_key(&spec.ticket_id) {
            return Err(HostError::Unavailable);
        }
        if body.len() > MAX_BODY || proof.is_empty() || proof.len() > MAX_PROOF {
            return Err(HostError::Binding);
        }
        let parsed = parse(&body, &Limits::DEFAULT).map_err(|_| HostError::Binding)?;
        let tool = trust
            .registry
            .tool_at(&spec.subject.backend, &spec.subject.tool, now)
            .ok_or(HostError::Binding)?;
        let backend = trust
            .registry
            .backend_by_name(&spec.subject.backend)
            .ok_or(HostError::Binding)?;
        if to_canonical_bytes(&parsed) != body
            || parsed.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || parsed.get("method").and_then(Value::as_str) != Some("tools/call")
            || parsed.pointer("/params/name").and_then(Value::as_str) != Some(tool.name.as_str())
            || parsed.pointer("/params/arguments") != Some(&spec.subject.arguments)
            || tool.effect() != tatarus_core::Effect::Additive
            || tool.action_classes().is_high_impact()
            || spec.effect != tool.effect()
            || spec.action_classes != tool.action_classes()
            || spec.subject.tool_pin != tool.pin.digest
            || spec.subject.target != backend.resource
            || spec.tenant != backend.namespace
            || spec.created_at > now
            || spec.subject.expires_at <= now
            || spec.async_ttl.is_some()
            || !spec.distinct_person_across_rules
            || spec.max_wrong_code_attempts > tatarus_approval::MAX_WRONG_CODE_ATTEMPTS
            || !tool.backend_enforces_preview_digest
            || !(tool.preview_supported == Some(true) || tool.preview_tool.is_some())
            || !matches!(
                spec.subject.preview,
                tatarus_approval::PreviewBinding::Digest {
                    enforced_at_commit: true,
                    ..
                }
            )
        {
            return Err(HostError::Binding);
        }
        let grant = VerifiedTaskGrant::verify(grant, &trust.registry, &self.rp, now)?;
        let actor = spec.subject.actor_chain.last().ok_or(HostError::Binding)?;
        if !grant.applies_to(&spec.subject.txn, &spec.subject.sub, actor, now) {
            return Err(HostError::Binding);
        }
        spec.min_read_duration = spec
            .min_read_duration
            .max(tatarus_approval::DEFAULT_MIN_READ_DURATION);
        spec.subject.ticket_nonce = random_array().map_err(|_| HostError::Binding)?;
        let ticket = Ticket::register(spec, &trust.registry, exclusions)?;
        let registered = RegisteredApproval {
            ticket_id: ticket.ticket_id().clone(),
            subject: ticket.subject().clone(),
        };
        let handler = Handler::new(ticket, display, self.rp.clone())?;
        self.pending.insert(
            registered.ticket_id.clone(),
            Pending {
                handler,
                grant,
                registry: *trust.registry.digest(),
                body,
                proof,
            },
        );
        Ok(registered)
    }

    /// Open the signing page only after confirmed independent delivery.
    /// `login` and `exclusions` must be rederived by the trusted application
    /// for this request, never deserialized from the browser's body.
    ///
    /// # Errors
    /// Refuses stale Registry, missing login authority, ineligible people and
    /// missing or mismatched delivery through the normal approval kernel.
    pub fn open(
        &mut self,
        id: &TicketId,
        login: Login<'_>,
        exclusions: &ExclusionContext,
        rule: &tatarus_core::RuleId,
        entry_key: Option<&EntryCodeKey>,
        notifier: &mut impl Notifier,
    ) -> Result<Page, HostError> {
        let trust = self.deployment.trust();
        let pending = self
            .pending
            .get_mut(id)
            .filter(|pending| pending.registry == *trust.registry.digest())
            .ok_or(HostError::Unavailable)?;
        let context = Context {
            login,
            registry: &trust.registry,
            exclusions,
            clock: self.clock.as_ref(),
            entry_key,
        };
        Ok(pending.handler.open(&context, rule, notifier)?)
    }

    /// Verify one real WebAuthn assertion and durably advance its counter.
    /// Only a completed ceremony installs the grant, stages the exact request
    /// and transfers the same opaque ticket to the Token Service.
    ///
    /// # Errors
    /// Refuses a different login, stale Registry, invalid signature, failed
    /// durable counter update, changed call or Token Service refusal. An error
    /// never supplies an alternate authority or retries the business effect.
    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        &mut self,
        id: &TicketId,
        login: Login<'_>,
        exclusions: &ExclusionContext,
        challenge: ChallengeId,
        assertion: &AssertionResponse<'_>,
        code: Option<&str>,
        entry_key: Option<&EntryCodeKey>,
    ) -> Result<TicketProgress, HostError> {
        let trust = self.deployment.trust();
        let pending = self
            .pending
            .get_mut(id)
            .filter(|pending| pending.registry == *trust.registry.digest())
            .ok_or(HostError::Unavailable)?;
        let context = Context {
            login,
            registry: &trust.registry,
            exclusions,
            clock: self.clock.as_ref(),
            entry_key,
        };
        let progress =
            pending
                .handler
                .submit(&context, challenge, assertion, code, &mut self.counters)?;
        if progress == TicketProgress::AllRulesApproved {
            let pending = self.pending.remove(id).ok_or(HostError::Unavailable)?;
            let mut ticket = pending.handler.into_approved()?;
            if self
                .deployment
                .check_task_grant_installable(&pending.grant)
                .is_none()
            {
                return Err(HostError::Unavailable);
            }
            let prepared = self
                .deployment
                .prepare_approved_write(&mut ticket, exclusions, &pending.body, pending.proof)
                .map_err(HostError::Approval)?;
            let grant_txn = pending.grant.txn().clone();
            let grant_actor = pending.grant.subject().actor.clone();
            let grant_digest = pending.grant.digest();
            let write_key = prepared.key().clone();
            let write_h = prepared.h();
            // Publish locally before the Token Service holds the ticket. A
            // hold that then fails can roll the publication back. Holding
            // first and failing the local commit would leave a ticket the
            // service will not accept again and no grant the engine can use.
            let inserted = self
                .deployment
                .commit_prepared_approval(pending.grant, prepared)
                .map_err(HostError::Approval)?;
            if self.endpoint.hold_approval_ticket(ticket).is_err() {
                self.deployment.rollback_prepared_approval(
                    &grant_txn,
                    &grant_actor,
                    grant_digest,
                    inserted,
                    &write_key,
                    write_h,
                );
                return Err(HostError::TokenService);
            }
        }
        Ok(progress)
    }

    /// Deny and drop the complete pending ceremony through an active signing
    /// page. A new attempt requires a new registration and signatures.
    ///
    /// # Errors
    /// Refuses stale or different authenticated logins and unknown challenges.
    pub fn deny(
        &mut self,
        id: &TicketId,
        login: Login<'_>,
        exclusions: &ExclusionContext,
        challenge: ChallengeId,
        entry_key: Option<&EntryCodeKey>,
    ) -> Result<(), HostError> {
        let trust = self.deployment.trust();
        let pending = self
            .pending
            .get_mut(id)
            .filter(|pending| pending.registry == *trust.registry.digest())
            .ok_or(HostError::Unavailable)?;
        pending.handler.deny(
            &Context {
                login,
                registry: &trust.registry,
                exclusions,
                clock: self.clock.as_ref(),
                entry_key,
            },
            challenge,
        )?;
        self.pending.remove(id);
        Ok(())
    }
}
