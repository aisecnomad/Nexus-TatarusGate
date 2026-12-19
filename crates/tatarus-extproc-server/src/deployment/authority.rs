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

pub(crate) type WriteKey = (Txn, SpiffeId, Sha256Digest);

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

    /// Validates a grant against the active Registry, lifetime, and table
    /// capacity without publishing it.
    pub(crate) fn check_task_grant_installable(&self, grant: &VerifiedTaskGrant) -> Option<()> {
        let now = self.shared.now();
        let registry = &self.trust().registry;
        if grant.registry_digest() != *registry.digest()
            || grant.issued_at() > now
            || grant.expires_at() <= now
        {
            return None;
        }
        let mut grants = self.shared.authority.grants.lock().ok()?;
        grants
            .retain(|_, old| old.expires_at() > now && old.registry_digest() == *registry.digest());
        let key = (grant.txn().clone(), grant.subject().actor.clone());
        if let Some(existing) = grants.get(&key) {
            return (existing.digest() == grant.digest()).then_some(());
        }
        (grants.len() < CAPACITY).then_some(())
    }

    /// Atomically publishes both a task grant and a prepared one-shot write
    /// approval under a fixed `grants -> writes` lock order.
    ///
    /// Returns whether this call inserted the grant. The caller publishes
    /// before handing the ticket to the Token Service, and rolls the
    /// publication back if that handoff fails, so a refused handoff cannot
    /// leave a held ticket with no local approval.
    pub(crate) fn commit_prepared_approval(
        &self,
        grant: VerifiedTaskGrant,
        prepared: PreparedWrite,
    ) -> Result<bool, ApprovalError> {
        let invalid = || ApprovalError::Invalid("unbound write approval");
        let now = self.shared.now();
        let registry = &self.trust().registry;
        if grant.registry_digest() != *registry.digest()
            || grant.issued_at() > now
            || grant.expires_at() <= now
            || prepared.write.registry != *registry.digest()
            || prepared.write.subject.expires_at <= now
        {
            return Err(invalid());
        }
        let mut grants = self.shared.authority.grants.lock().map_err(|_| invalid())?;
        let mut writes = self.shared.authority.writes.lock().map_err(|_| invalid())?;
        grants
            .retain(|_, old| old.expires_at() > now && old.registry_digest() == *registry.digest());
        writes.retain(|_, w| w.subject.expires_at > now && w.registry == *registry.digest());

        let grant_key = (grant.txn().clone(), grant.subject().actor.clone());
        if let Some(existing) = grants.get(&grant_key) {
            if existing.digest() != grant.digest() {
                return Err(invalid());
            }
        } else if grants.len() >= CAPACITY {
            return Err(invalid());
        }
        if writes.len() >= CAPACITY || writes.contains_key(&prepared.key) {
            return Err(invalid());
        }
        let inserted = !grants.contains_key(&grant_key);
        grants.entry(grant_key).or_insert(grant);
        writes.insert(prepared.key, prepared.write);
        Ok(inserted)
    }

    /// Removes a grant and write this ceremony published when the Token
    /// Service then refuses the ticket. A grant that was already present is
    /// left in place.
    pub(crate) fn rollback_prepared_approval(
        &self,
        txn: &Txn,
        actor: &SpiffeId,
        grant_digest: Sha256Digest,
        inserted_grant: bool,
        write_key: &WriteKey,
        expected_h: Sha256Digest,
    ) {
        if inserted_grant && let Ok(mut grants) = self.shared.authority.grants.lock() {
            let key = (txn.clone(), actor.clone());
            if grants
                .get(&key)
                .is_some_and(|existing| existing.digest() == grant_digest)
            {
                grants.remove(&key);
            }
        }
        if let Ok(mut writes) = self.shared.authority.writes.lock()
            && writes
                .get(write_key)
                .is_some_and(|existing| existing.h == expected_h)
        {
            writes.remove(write_key);
        }
    }
}

/// Validated one-shot approved write waiting for Token Service confirmation
/// before publication into [`Authority`].
pub(crate) struct PreparedWrite {
    key: WriteKey,
    write: ApprovedWrite,
}

impl PreparedWrite {
    pub(crate) fn key(&self) -> &WriteKey {
        &self.key
    }

    pub(crate) const fn h(&self) -> Sha256Digest {
        self.write.h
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
        let writes = self.shared.authority.writes.lock().map_err(|_| invalid())?;
        let live_count = writes
            .values()
            .filter(|w| w.subject.expires_at > now && w.registry == *registry.digest())
            .count();
        if live_count >= CAPACITY
            || writes
                .get(&key)
                .is_some_and(|w| w.subject.expires_at > now && w.registry == *registry.digest())
        {
            return Err(invalid());
        }
        drop(writes);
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
        let now = self.shared.now();
        let registry = &self.trust().registry;
        let mut writes = self.shared.authority.writes.lock().map_err(|_| invalid())?;
        writes.retain(|_, w| w.subject.expires_at > now && w.registry == *registry.digest());
        if writes.len() >= CAPACITY || writes.contains_key(&prepared.key) {
            return Err(invalid());
        }
        writes.insert(prepared.key, prepared.write);
        Ok(())
    }
}
