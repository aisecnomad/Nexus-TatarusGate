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

const CAPACITY: usize = 4096;

#[derive(Default)]
pub(super) struct Authority {
    grants: Mutex<BTreeMap<(Txn, SpiffeId), VerifiedTaskGrant>>,
    writes: Mutex<BTreeMap<(Txn, SpiffeId, Sha256Digest), ApprovedWrite>>,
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
        let now = self.shared.now();
        let registry = &self.trust().registry;
        if grant.registry_digest() != *registry.digest()
            || grant.issued_at() > now
            || grant.expires_at() <= now
        {
            return None;
        }
        let Ok(mut grants) = self.shared.authority.grants.lock() else {
            return None;
        };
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

    /// Removes a newly installed task grant when a subsequent atomic ceremony
    /// commit step fails, leaving any pre-existing grant untouched.
    pub(crate) fn remove_task_grant_if_digest(
        &self,
        txn: &Txn,
        actor: &SpiffeId,
        expected_digest: Sha256Digest,
    ) {
        if let Ok(mut grants) = self.shared.authority.grants.lock() {
            let key = (txn.clone(), actor.clone());
            if grants
                .get(&key)
                .is_some_and(|existing| existing.digest() == expected_digest)
            {
                grants.remove(&key);
            }
        }
    }

    /// Removes a staged approved write when subsequent Token Service handoff
    /// fails, matching the exact ticket digest `h`.
    pub(crate) fn remove_staged_write_if_h(
        &self,
        txn: &Txn,
        actor: &SpiffeId,
        body: &[u8],
        expected_h: Sha256Digest,
    ) {
        if let Ok(mut writes) = self.shared.authority.writes.lock() {
            let key = (txn.clone(), actor.clone(), sha256(body));
            if writes
                .get(&key)
                .is_some_and(|existing| existing.h == expected_h)
            {
                writes.remove(&key);
            }
        }
    }
}

impl<X: ExchangeSource> Deployment<X> {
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
        let mut writes = self.shared.authority.writes.lock().map_err(|_| invalid())?;
        writes.retain(|_, w| w.subject.expires_at > now && w.registry == *registry.digest());
        if writes.len() >= CAPACITY || writes.contains_key(&key) {
            return Err(invalid());
        }
        writes.insert(
            key,
            ApprovedWrite {
                registry: *registry.digest(),
                subject,
                rules,
                h: *ticket.h(),
                preview,
                proof,
            },
        );
        Ok(())
    }
}
