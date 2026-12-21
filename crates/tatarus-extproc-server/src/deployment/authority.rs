//! Out-of-band task authorities. An MCP request can select a previously
//! authorized task through its authenticated identity, never supply authority.

use std::collections::BTreeMap;
use std::sync::Mutex;

use tatarus_approval::{
    ApprovalError, ApprovalSubject, ExclusionContext, PreviewBinding, RetryCaller, Ticket,
    VerifiedTaskGrant,
};
use tatarus_canon::{Limits, Value, parse, to_canonical_bytes};
use tatarus_core::{BackendName, Sha256Digest};
use tatarus_core::{SpiffeId, Txn, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_policy::VerifiedApprovals;
use tatarus_registry::Registry;
use tatarus_token::DelegationClaims;

use super::{Deployment, ExchangeSource};
use crate::approval_host::HostError;

const CAPACITY: usize = 4096;

type WriteKey = (Txn, SpiffeId, Sha256Digest);

#[derive(Default)]
pub(super) struct Authority {
    grants: Mutex<BTreeMap<(Txn, SpiffeId), VerifiedTaskGrant>>,
    writes: Mutex<BTreeMap<WriteKey, ApprovedWrite>>,
}

pub(super) struct ApprovedWrite {
    registry: Sha256Digest,
    subject: ApprovalSubject,
    pub(super) rules: VerifiedApprovals,
    pub(super) h: Sha256Digest,
    pub(super) preview: Sha256Digest,
    pub(super) proof: String,
}

impl ApprovedWrite {
    pub(super) const fn expires_at(&self) -> UnixMillis {
        self.subject.expires_at
    }

    pub(super) fn matches_policy(&self, version: Sha256Digest) -> bool {
        self.subject.policy_version == version.to_prefixed()
    }
}

impl Authority {
    /// Select evidence at most once. Reinstalling evidence cannot spend the
    /// approval twice as only the Token Service holds the redeemable ticket.
    pub(super) fn take_write(
        &self,
        claims: &DelegationClaims,
        actor: &SpiffeId,
        backend: &BackendName,
        body: &[u8],
        registry: &Registry,
        now: UnixMillis,
    ) -> Option<ApprovedWrite> {
        let approval =
            self.writes
                .lock()
                .ok()?
                .remove(&(claims.txn.clone(), actor.clone(), sha256(body)))?;
        (approval.registry == *registry.digest()
            && approval.subject.sub == claims.sub
            && approval.subject.backend == *backend
            && approval.subject.expires_at > now)
            .then_some(approval)
    }

    pub(super) fn grant(
        &self,
        claims: &DelegationClaims,
        actor: &SpiffeId,
        registry: &Registry,
        now: UnixMillis,
    ) -> Option<VerifiedTaskGrant> {
        let grants = self.grants.lock().ok()?;
        let grant = grants.get(&(claims.txn.clone(), actor.clone()))?;
        (grant.registry_digest() == *registry.digest()
            && grant.applies_to(&claims.txn, &claims.sub, actor, now))
        .then(|| grant.clone())
    }
}

impl<X: ExchangeSource> Deployment<X> {
    /// Install a grant from the owner ceremony or the registered workflow
    /// verifier. A grant covers only its signed tree, workload and Registry.
    /// Refuse replacement while live, so replay cannot restore earlier bounds.
    /// Returns false on a conflicting, stale or full store.
    #[must_use]
    pub fn install_task_grant(&self, grant: VerifiedTaskGrant) -> bool {
        self.install_task_grant_checked(grant).is_some()
    }

    /// Like [`Self::install_task_grant`], returning `Some(true)` if a new grant
    /// was inserted, `Some(false)` if an identical grant was already present,
    /// and `None` if refused.
    pub(crate) fn install_task_grant_checked(&self, grant: VerifiedTaskGrant) -> Option<bool> {
        let trust = self.shared.trust.read().ok()?;
        let registry = &trust.registry;
        let mut grants = self.shared.authority.grants.lock().ok()?;
        let now = self.shared.now();
        if grant.registry_digest() != *registry.digest()
            || grant.issued_at() > now
            || grant.expires_at() <= now
        {
            return None;
        }
        grants
            .retain(|_, old| old.expires_at() > now && old.registry_digest() == *registry.digest());
        let key = (grant.txn().clone(), grant.subject().actor.clone());
        if let Some(existing) = grants.get(&key) {
            return (existing.digest() == grant.digest()).then_some(false);
        }
        if grants.len() >= CAPACITY {
            return None;
        }
        grants.insert(key, grant);
        Some(true)
    }

    /// Reserve the two local slots under the same locks used by readers.
    /// Neither slot may be visible until the in-process Token Service accepts
    /// the ticket. Its synchronous hold takes only the service lock and does
    /// not call back into the deployment. No fallible local step follows it.
    pub(crate) fn commit_prepared_approval(
        &self,
        grant: VerifiedTaskGrant,
        prepared: PreparedWrite,
        ticket: Ticket,
        endpoint: &tatarus_tokend::TokenEndpoint,
    ) -> Result<(), HostError> {
        // Lock order: trust, grants, writes, Token Service.
        let trust = self
            .shared
            .trust
            .read()
            .map_err(|_| HostError::Unavailable)?;
        let registry = &trust.registry;
        let mut grants = self
            .shared
            .authority
            .grants
            .lock()
            .map_err(|_| HostError::Unavailable)?;
        let mut writes = self
            .shared
            .authority
            .writes
            .lock()
            .map_err(|_| HostError::Unavailable)?;
        let now = self.shared.now();
        if grant.registry_digest() != *registry.digest()
            || !grant.applies_to(
                &prepared.key.0,
                &prepared.write.subject.sub,
                &prepared.key.1,
                now,
            )
            || prepared.write.registry != *registry.digest()
            || prepared.write.subject.expires_at <= now
            || prepared.write.h != *ticket.h()
        {
            return Err(HostError::Unavailable);
        }
        grants
            .retain(|_, old| old.expires_at() > now && old.registry_digest() == *registry.digest());
        writes.retain(|_, w| w.subject.expires_at > now && w.registry == *registry.digest());

        let grant_key = (grant.txn().clone(), grant.subject().actor.clone());
        if let Some(existing) = grants.get(&grant_key) {
            if existing.digest() != grant.digest() {
                return Err(HostError::Unavailable);
            }
        } else if grants.len() >= CAPACITY {
            return Err(HostError::Unavailable);
        }
        if writes.len() >= CAPACITY || writes.contains_key(&prepared.key) {
            return Err(HostError::Unavailable);
        }
        endpoint
            .hold_approval_ticket(ticket)
            .map_err(|_| HostError::TokenService)?;
        grants.entry(grant_key).or_insert(grant);
        writes.insert(prepared.key, prepared.write);
        Ok(())
    }
}

/// The verified write remains private until its matching ticket is held.
pub(crate) struct PreparedWrite {
    key: WriteKey,
    write: ApprovedWrite,
}

impl PreparedWrite {
    /// Keep the transaction and preview binding for the Token Service, but
    /// leave every actual policy hold outstanding for the Engine.
    pub(crate) fn withhold_policy_approvals(&mut self) {
        self.write.rules = VerifiedApprovals::none();
    }
}

impl<X: ExchangeSource> Deployment<X> {
    /// Validates an approved write against the exact canonical MCP message and
    /// Registry without publishing it into [`Authority`].
    pub(crate) fn prepare_approved_write(
        &self,
        ticket: &mut Ticket,
        exclusions: &ExclusionContext,
        body: &[u8],
        proof: String,
    ) -> Result<PreparedWrite, ApprovalError> {
        let invalid = || ApprovalError::Invalid("unbound write approval");
        let now = self.shared.now();
        let trust = self.trust();
        let registry = &trust.registry;
        let mut subject = ticket.subject().clone();
        let tool = registry
            .tool_at(&subject.backend, &subject.tool, now)
            .ok_or_else(invalid)?;
        let backend = registry
            .backend_by_name(&subject.backend)
            .ok_or_else(invalid)?;
        let request = parse(body, &Limits::DEFAULT).map_err(|_| invalid())?;
        if proof.is_empty()
            || proof.len() > 16 * 1024
            || request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || request.get("method").and_then(Value::as_str) != Some("tools/call")
            || request.pointer("/params/name").and_then(Value::as_str) != Some(tool.name.as_str())
            || to_canonical_bytes(&request) != body
            || tool.effect() != tatarus_core::Effect::Additive
            || tool.action_classes().is_high_impact()
            || !tool.backend_enforces_preview_digest
            || !(tool.preview_supported == Some(true) || tool.preview_tool.is_some())
        {
            return Err(invalid());
        }
        let PreviewBinding::Digest {
            digest: preview,
            enforced_at_commit: true,
        } = subject.preview
        else {
            return Err(invalid());
        };

        subject.arguments = request
            .pointer("/params/arguments")
            .cloned()
            .ok_or_else(invalid)?;
        let key = tool
            .idempotency_key_argument
            .as_deref()
            .ok_or_else(invalid)?;
        subject.idempotency_key = Some(
            subject
                .arguments
                .get(key)
                .and_then(Value::as_str)
                .ok_or_else(invalid)?
                .to_owned(),
        );
        subject.tool_pin = tool.pin.digest;
        subject.target = backend.resource.clone();
        let actor = subject.actor_chain.last().ok_or_else(invalid)?;
        let caller = RetryCaller {
            sub: &subject.sub,
            actor,
            txn: &subject.txn,
        };
        let rules = ticket.verify_for_engine(&subject, caller, registry, exclusions, now)?;
        let key = (subject.txn.clone(), actor.clone(), sha256(body));
        Ok(PreparedWrite {
            key,
            write: ApprovedWrite {
                registry: *registry.digest(),
                subject,
                rules,
                h: *ticket.h(),
                preview,
                proof,
            },
        })
    }

    /// Check the approved retry against the exact canonical MCP message.
    /// The verifier then hands the same ticket to the Token Service. The
    /// agent's proof is checked there against these bytes and its own SVID.
    ///
    /// # Errors
    /// Refuses stale or mismatched evidence, an unsupported write, a second
    /// outstanding approval for this call, or an unavailable store.
    pub fn stage_approved_write(
        &self,
        ticket: &mut Ticket,
        exclusions: &ExclusionContext,
        body: &[u8],
        proof: String,
    ) -> Result<(), ApprovalError> {
        let invalid = || ApprovalError::Invalid("unbound write approval");
        let prepared = self.prepare_approved_write(ticket, exclusions, body, proof)?;
        let trust = self.shared.trust.read().map_err(|_| invalid())?;
        let registry = &trust.registry;
        let mut writes = self.shared.authority.writes.lock().map_err(|_| invalid())?;
        let now = self.shared.now();
        if prepared.write.registry != *registry.digest() || prepared.write.subject.expires_at <= now
        {
            return Err(invalid());
        }
        writes.retain(|_, w| w.subject.expires_at > now && w.registry == *registry.digest());
        if writes.len() >= CAPACITY || writes.contains_key(&prepared.key) {
            return Err(invalid());
        }
        writes.insert(prepared.key, prepared.write);
        Ok(())
    }
}
