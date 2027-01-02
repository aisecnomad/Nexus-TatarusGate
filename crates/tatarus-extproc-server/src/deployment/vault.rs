//! Gate 7 external-vault credential brokering (`VH1`, `RMP-058`, `ARCH-071`, `DEP-120..122`).
//!
//! Wraps any [`ExchangeSource`] so backends configured with a [`VaultRouteBinding`]
//! fetch short-lived third-party credentials through [`VaultBroker`] and an
//! [`ExternalVaultPort`] (such as `tatarus-vault-hashicorp::HashiCorpVaultAdapter`)
//! strictly at the egress boundary. Brokered credentials are injected only into
//! Envoy's outbound `Authorization` header mutation, never returned to the agent,
//! and fail closed (`503`) on vault outage or timeout (`DEP-121`).
//!
//! Each release must satisfy **both** proofs:
//! 1. The call's own acknowledged intent ([`AcknowledgedIntent`]): the Engine
//!    allowed the operation, Gate 5 bound the decision to the exact bytes, and
//!    a WAL quorum acknowledged the signed intent before this port is asked.
//!    The port draws that intent once and refuses when it is absent, names
//!    another operation, tree, user, backend, destination or payload than the
//!    exchange request, or has passed its sealed deadline. No field of the
//!    proof is invented here.
//! 2. The deployment's [`GatewayReleaseAuthority`] HMAC grant: after acquiring
//!    the external-vault lock (`G2-04`), the authority checks the live local
//!    signed revocation replica against all authenticated selectors and consumes
//!    the single-use grant, ensuring a kill published while waiting prevents
//!    credential release. The shared [`VaultBroker`] lock is held only for
//!    in-memory validation and completion, never across external vault I/O.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use tatarus_core::{BackendName, Clock, EnforcementMode, Sha256Digest};
use tatarus_envoy::{ExchangedCredential, TokenExchangePort, TokenExchangeRequest};
use tatarus_extproc::{AcknowledgedIntent, FactsSlot};
use tatarus_pep::{Caller, Port, PortFailure, TokenFacts};
use tatarus_registry::Registry;
use tatarus_vault::{
    CallerRole, ExternalVaultPort, ReleaseOutcome, ReleaseProof, ReleaseProofVerifier, RouteKind,
    VaultBroker, VaultError, VaultSecretRef, VerifiedCredentialReleaseRequest,
    VerifiedReleaseProof,
};

use super::exchange::{CallExchange, ExchangeSource};
use super::release::{GatewayReleaseAuthority, ReleaseContext};

/// Per-backend binding naming the external vault secret and route kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultRouteBinding {
    route_kind: RouteKind,
    secret_ref: VaultSecretRef,
}

impl VaultRouteBinding {
    /// Creates a route binding pinning `secret_ref` to `backend` (`TG-AUD-017`).
    #[must_use]
    pub fn new(backend: &BackendName, route_kind: RouteKind, secret_ref: VaultSecretRef) -> Self {
        Self {
            route_kind,
            secret_ref: secret_ref.with_bound_backend(backend.clone()),
        }
    }

    /// Tool backend vs model provider outage policy (`DEP-121`, `DEP-122`).
    #[must_use]
    pub const fn route_kind(&self) -> RouteKind {
        self.route_kind
    }

    /// Path-traversal-safe secret reference pinned to the backend.
    #[must_use]
    pub const fn secret_ref(&self) -> &VaultSecretRef {
        &self.secret_ref
    }
}

/// [`ExchangeSource`] decorator that brokers short-lived third-party
/// credentials through [`VaultBroker`] for configured backends and delegates
/// all other backends to `fallback`.
pub struct VaultBrokerExchange<X: ExchangeSource> {
    fallback: X,
    broker: Arc<Mutex<VaultBroker>>,
    vault: Arc<Mutex<Box<dyn ExternalVaultPort + Send>>>,
    routes: Arc<BTreeMap<BackendName, VaultRouteBinding>>,
    releases: Arc<GatewayReleaseAuthority>,
    tenant: Arc<str>,
    clock: Arc<dyn Clock>,
}

impl<X: ExchangeSource> fmt::Debug for VaultBrokerExchange<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultBrokerExchange")
            .field("tenant", &self.tenant)
            .field("vault_backends", &self.routes.len())
            .finish_non_exhaustive()
    }
}

impl<X: ExchangeSource> VaultBrokerExchange<X> {
    /// Wraps `fallback` with a [`VaultBroker`], [`ExternalVaultPort`], and
    /// [`GatewayReleaseAuthority`] for the named backends.
    ///
    /// # Errors
    /// Returns [`super::DeploymentError::InvalidVaultTenant`] if `tenant` is
    /// not a valid RFC 1123 namespace, or
    /// [`super::DeploymentError::Randomness`] if the release proof key cannot
    /// be drawn.
    pub fn new(
        fallback: X,
        broker: VaultBroker,
        vault: Box<dyn ExternalVaultPort + Send>,
        routes: BTreeMap<BackendName, VaultRouteBinding>,
        tenant: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, super::DeploymentError> {
        let tenant = tenant.into();
        tatarus_core::Namespace::parse(&tenant)
            .map_err(|_| super::DeploymentError::InvalidVaultTenant)?;
        let tenant = Arc::<str>::from(tenant);
        let backends: BTreeSet<BackendName> = routes.keys().cloned().collect();
        Ok(Self {
            fallback,
            broker: Arc::new(Mutex::new(broker)),
            vault: Arc::new(Mutex::new(vault)),
            routes: Arc::new(routes),
            releases: Arc::new(GatewayReleaseAuthority::new(
                Arc::clone(&clock),
                tenant.as_ref(),
                backends,
            )?),
            tenant,
            clock,
        })
    }

    /// The authority that binds release proofs to Engine allows.
    #[must_use]
    pub fn release_authority(&self) -> Arc<GatewayReleaseAuthority> {
        Arc::clone(&self.releases)
    }
}

impl<X: ExchangeSource> ExchangeSource for VaultBrokerExchange<X> {
    type Port = VaultExchangePort<X::Port>;

    fn sender_key(&self) -> Sha256Digest {
        self.fallback.sender_key()
    }

    fn release_authority(&self) -> Option<Arc<GatewayReleaseAuthority>> {
        Some(Arc::clone(&self.releases))
    }

    fn carries_annotation_task(&self) -> bool {
        self.fallback.carries_annotation_task()
    }

    fn check_registry(&self, registry: &Registry) -> Result<(), BackendName> {
        for backend in self.routes.keys() {
            let Some(entry) = registry.backend_by_name(backend) else {
                return Err(backend.clone());
            };
            if !tenant_matches_backend(self.tenant.as_ref(), entry) {
                return Err(backend.clone());
            }
        }
        Ok(())
    }

    fn port(&self, call: CallExchange<'_>) -> Self::Port {
        VaultExchangePort {
            fallback: self.fallback.port(call),
            facts: call.facts.clone(),
            registry: call.trust.registry.clone(),
            broker: self.broker.clone(),
            vault: self.vault.clone(),
            routes: self.routes.clone(),
            tenant: self.tenant.clone(),
            clock: self.clock.clone(),
            releases: Arc::clone(&self.releases),
        }
    }
}

/// Checks whether a vault broker's validated RFC 1123 namespace `tenant`
/// authorizes `backend` (`R2-H6`). Never widens to trust-domain scope.
fn tenant_matches_backend(tenant: &str, backend: &tatarus_registry::BackendEntry) -> bool {
    backend.namespace.as_str() == tenant
}

/// Per-call Gate 7 exchange port backed by [`VaultBrokerExchange`].
pub struct VaultExchangePort<P: TokenExchangePort> {
    fallback: P,
    facts: FactsSlot,
    registry: Arc<Registry>,
    broker: Arc<Mutex<VaultBroker>>,
    vault: Arc<Mutex<Box<dyn ExternalVaultPort + Send>>>,
    routes: Arc<BTreeMap<BackendName, VaultRouteBinding>>,
    tenant: Arc<str>,
    clock: Arc<dyn Clock>,
    releases: Arc<GatewayReleaseAuthority>,
}

impl<P: TokenExchangePort> fmt::Debug for VaultExchangePort<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultExchangePort")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

struct GatewayProofVerifier<'a> {
    authority: &'a GatewayReleaseAuthority,
    intent: &'a AcknowledgedIntent,
    request: &'a TokenExchangeRequest<'a>,
    token: &'a TokenFacts,
    tenant_id: &'a str,
    backend: &'a BackendName,
    fault: Cell<Option<super::release::ReleaseFault>>,
}

impl GatewayProofVerifier<'_> {
    /// Whether the intent is the one this exchange is for: the same
    /// operation, tree, user and actor as the verified token and caller, the
    /// same backend and destination as the route, and the same bytes and
    /// resolved target as the Engine allowed.
    fn intent_matches(&self) -> bool {
        let intent = self.intent;
        let request = self.request;
        let caller_matches = match request.caller {
            Some(Caller::Workload { id, .. }) => *id == intent.actor,
            Some(Caller::EdgeUser { .. }) | None => false,
        };
        let token_actor_matches = self
            .token
            .actor
            .as_ref()
            .is_some_and(|actor| *actor == intent.actor);
        intent.operation == *request.operation
            && intent.txn == self.token.txn
            && intent.subject == self.token.subject
            && caller_matches
            && token_actor_matches
            && intent.backend == *self.backend
            && intent.target == *request.audience
            && intent.request_digest == *request.request_digest
            && intent.resolved == *request.target
            && intent.registry_version == request.registry_version
            && intent.policy_version == Some(request.policy_version)
    }
}

impl ReleaseProofVerifier for GatewayProofVerifier<'_> {
    fn verify_proof(&self, raw_proof: &str, now: tatarus_core::UnixMillis) -> Option<ReleaseProof> {
        if !self.intent_matches() {
            return None;
        }
        if now.0 >= self.intent.call_deadline.0 {
            self.fault.set(Some(super::release::ReleaseFault::Expired));
            return None;
        }
        match self.authority.verify_release(
            raw_proof,
            ReleaseContext {
                operation: &self.intent.operation,
                subject: &self.intent.subject,
                tenant_id: self.tenant_id,
                backend: self.backend,
                request_digest: &self.intent.request_digest,
            },
            now,
        ) {
            Ok(ReleaseProof::DelegationToken(mut token)) => {
                // The grant and the sealed call must both still be valid.
                token.expires_at = token.expires_at.min(self.intent.call_deadline);
                token.approval_digest = self.intent.approval_h;
                Some(ReleaseProof::DelegationToken(token))
            }
            Ok(ReleaseProof::CallHandle(_)) => None,
            Err(fault) => {
                self.fault.set(Some(fault));
                None
            }
        }
    }
}

impl<P: TokenExchangePort> TokenExchangePort for VaultExchangePort<P> {
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        let mut matching = self
            .registry
            .backends()
            .iter()
            .filter(|b| &b.resource == request.audience);
        let Some(backend) = matching.next() else {
            return self.fallback.exchange(request);
        };
        if matching.next().is_some() {
            return Err(PortFailure::Malformed);
        }
        let Some(binding) = self.routes.get(&backend.name) else {
            return self.fallback.exchange(request);
        };
        // Vault-brokered egress does not yet forward staged approval proofs to
        // the Token Service for atomic redemption. Fail closed on write calls
        // so approved writes can never bypass live approval verification or
        // leave a single-use approval ticket unredeemed.
        if request.target.effect.is_write() {
            return Err(PortFailure::Malformed);
        }

        let token = request.token.ok_or(PortFailure::Malformed)?;
        // Consume the acknowledged intent even when a later check refuses release.
        let intent = self
            .facts
            .take_acknowledged_for(request.operation)
            .ok_or(PortFailure::Malformed)?;
        if !tenant_matches_backend(self.tenant.as_ref(), backend) {
            return Err(PortFailure::Malformed);
        }
        // Also fail closed on any approval-bearing read so an approval ticket
        // can never be bypassed or left unredeemed by the vault broker path.
        if intent.approval_h.is_some() {
            return Err(PortFailure::Malformed);
        }
        // Wait for the external-vault lock before the final replica check so a
        // kill published while waiting prevents credential release (`G2-04`).
        // The shared broker lock is never held across external vault I/O.
        let mut vault = self.vault.lock().map_err(|_| PortFailure::Unavailable)?;
        let now = self.clock.now();
        if now >= intent.call_deadline {
            return Err(PortFailure::DeadlineExceeded);
        }
        let raw_proof = self
            .releases
            .proof_status(request.operation, now)
            .map_err(super::release::exchange_failure)?;
        let verifier = GatewayProofVerifier {
            authority: &self.releases,
            intent: &intent,
            request,
            token,
            tenant_id: &self.tenant,
            backend: &backend.name,
            fault: Cell::new(None),
        };
        let verified = VerifiedReleaseProof::verify(&verifier, &raw_proof, now);
        if let Some(fault) = verifier.fault.get() {
            return Err(super::release::exchange_failure(fault));
        }
        let verified_proof = verified.ok_or(PortFailure::Malformed)?;

        let release_request = VerifiedCredentialReleaseRequest {
            caller_role: CallerRole::from_authenticated_egress(Some(EnforcementMode::Gateway)),
            route_kind: binding.route_kind(),
            target_backend: &backend.name,
            requires_brokered_credential: true,
            secret_ref: Some(binding.secret_ref()),
            proof: Some(&verified_proof),
            required_approval_digest: intent.approval_h,
            action_digest: Some(*request.request_digest),
        };

        // The replica may have been busy. An expired proof is a timeout,
        // not a permanent policy denial from the broker.
        let release_at = self.clock.now();
        if release_at >= verified_proof.as_proof().expires_at() {
            return Err(PortFailure::DeadlineExceeded);
        }
        let pending = {
            let mut broker = self.broker.lock().map_err(|_| PortFailure::Unavailable)?;
            broker.begin_release_verified(&release_request, release_at)
        };
        let pending = match pending {
            Ok(pending) => pending,
            Err(outcome) => {
                return map_release_outcome(outcome, request, token);
            }
        };
        let fetch_at = self.clock.now();
        let remaining_ms = pending.proof_expires_at().0.saturating_sub(fetch_at.0);
        let Ok(remaining_ms) = u64::try_from(remaining_ms) else {
            if let Ok(mut broker) = self.broker.lock() {
                broker.abort_release(pending);
            }
            return Err(PortFailure::DeadlineExceeded);
        };
        if remaining_ms == 0 {
            if let Ok(mut broker) = self.broker.lock() {
                broker.abort_release(pending);
            }
            return Err(PortFailure::DeadlineExceeded);
        }
        let fetch_deadline =
            std::time::Duration::from_millis(remaining_ms).min(tatarus_vault::VAULT_DEADLINE);
        let raw_reply = vault.fetch_short_lived_credential(pending.secret_ref(), fetch_deadline);
        drop(vault);
        let finish_now = self.clock.now();
        let mut broker = self.broker.lock().map_err(|_| PortFailure::Unavailable)?;
        finalize_vault_reply(&mut broker, pending, raw_reply, finish_now, request, token)
    }
}

fn finalize_vault_reply(
    broker: &mut VaultBroker,
    pending: tatarus_vault::PendingVaultRelease,
    raw_reply: std::result::Result<tatarus_vault::RawVaultReply, tatarus_vault::VaultError>,
    finish_now: tatarus_core::UnixMillis,
    request: &TokenExchangeRequest<'_>,
    token: &TokenFacts,
) -> Port<ExchangedCredential> {
    let expired = finish_now >= pending.proof_expires_at();
    let outcome = broker.finish_release(pending, raw_reply, finish_now);
    let mapped = map_release_outcome(outcome, request, token);
    if expired && matches!(mapped, Err(PortFailure::Unavailable)) {
        return Err(PortFailure::DeadlineExceeded);
    }
    mapped
}

fn map_release_outcome(
    outcome: ReleaseOutcome,
    request: &TokenExchangeRequest<'_>,
    token: &TokenFacts,
) -> Port<ExchangedCredential> {
    match outcome {
        ReleaseOutcome::Released { credential, .. } => {
            if !credential
                .header_name()
                .eq_ignore_ascii_case("authorization")
            {
                return Err(PortFailure::Malformed);
            }
            let header_value = credential.format_zeroizing_header_value();
            let raw_token = header_value
                .strip_prefix("Bearer ")
                .ok_or(PortFailure::Malformed)?;
            ExchangedCredential::bound(
                raw_token,
                request.audience.clone(),
                Some(token.txn.clone()),
                *request.sender_cnf_thumbprint,
            )
            .map_err(|_| PortFailure::Malformed)
        }
        ReleaseOutcome::Outage(outage) => match outage.detail {
            VaultError::Timeout => Err(PortFailure::DeadlineExceeded),
            VaultError::Unavailable
            | VaultError::SecretNotFound
            | VaultError::NonCompliantCredential(_)
            | VaultError::CallHandleTrackerFull
            | VaultError::TenantTrackerShareFull => Err(PortFailure::Unavailable),
        },
        ReleaseOutcome::Denied { .. } | ReleaseOutcome::NotRequired => Err(PortFailure::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment::{ReleaseFault, ReleaseGrant};
    use tatarus_core::{
        ActionClasses, Effect, ManualClock, OperationId, ResourceUri, SpiffeId, Subject, ToolName,
        TraceId, Txn, UnixMillis,
    };
    use tatarus_pep::{Target, TargetKind};

    #[test]
    fn vault_release_matches_the_acknowledged_call_and_ends_at_its_deadline() {
        let now = UnixMillis::from_secs(1_800_000_000);
        let audience = ResourceUri::parse("https://billing.acme.internal/mcp").unwrap();
        let intent = AcknowledgedIntent {
            operation: OperationId::parse("op-00000000-0000-4000-8000-000000000001").unwrap(),
            backend: BackendName::parse("billing").unwrap(),
            tool: ToolName::parse("get_record").unwrap(),
            target: audience.clone(),
            actor: SpiffeId::parse("spiffe://acme.internal/ns/agents/sa/billing-agent").unwrap(),
            txn: Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap(),
            subject: Subject::parse("usr_0123456789abcdef").unwrap(),
            resolved: Target {
                audience: Some(audience.clone()),
                kind: TargetKind::Tool,
                classes: ActionClasses::from_recorded(Some(&[])),
                effect: Effect::ReadOnly,
            },
            request_digest: Sha256Digest::from_bytes([7; 32]),
            registry_version: 3,
            policy_version: Some(Sha256Digest::from_bytes([8; 32])),
            intent_digest: Sha256Digest::from_bytes([9; 32]),
            approval_h: None,
            call_deadline: UnixMillis::from_secs(1_800_000_001),
        };
        let authority = GatewayReleaseAuthority::new(
            Arc::new(ManualClock::new(now)),
            "acme",
            [intent.backend.clone()],
        )
        .unwrap();
        authority.set_oracle(|_, _| Ok(false)).unwrap();
        let grant = authority
            .authorize(ReleaseGrant {
                operation: intent.operation.clone(),
                subject: intent.subject.clone(),
                backend: intent.backend.clone(),
                request_digest: intent.request_digest,
            })
            .unwrap();
        let token = TokenFacts::new(intent.txn.clone(), intent.subject.clone())
            .with_actor(intent.actor.clone());
        let caller = Caller::Workload {
            id: intent.actor.clone(),
            instance: None,
        };
        let request = TokenExchangeRequest {
            operation: &intent.operation,
            request_digest: &intent.request_digest,
            policy_version: intent.policy_version.unwrap(),
            registry_version: 3,
            target: &intent.resolved,
            audience: &audience,
            caller: Some(&caller),
            subject_token: None,
            token: Some(&token),
            sender_cnf_thumbprint: &Sha256Digest::from_bytes([10; 32]),
            hops_left: 1,
            trace_id: &TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
        };
        let check = |evidence: &AcknowledgedIntent, at| {
            let verifier = GatewayProofVerifier {
                authority: &authority,
                intent: evidence,
                request: &request,
                token: &token,
                tenant_id: "acme",
                backend: &intent.backend,
                fault: Cell::new(None),
            };
            (verifier.verify_proof(&grant, at), verifier.fault.get())
        };

        // Every field checked by `intent_matches` (including caller/token actor)
        // must reject a mismatched acknowledged intent without spending the single-use grant.
        let mut wrong_op = intent.clone();
        wrong_op.operation = OperationId::parse("op-00000000-0000-4000-8000-000000000002").unwrap();
        let mut wrong_txn = intent.clone();
        wrong_txn.txn = Txn::parse("del-00000000-0000-4000-8000-000000000002").unwrap();
        let mut wrong_sub = intent.clone();
        wrong_sub.subject = Subject::parse("usr_fedcba9876543210").unwrap();
        let mut wrong_actor = intent.clone();
        wrong_actor.actor =
            SpiffeId::parse("spiffe://acme.internal/ns/agents/sa/different-agent").unwrap();
        let mut wrong_backend = intent.clone();
        wrong_backend.backend = BackendName::parse("shipping").unwrap();
        let mut wrong_target = intent.clone();
        wrong_target.target = ResourceUri::parse("https://shipping.acme.internal/mcp").unwrap();
        let mut wrong_digest = intent.clone();
        wrong_digest.request_digest = Sha256Digest::from_bytes([99; 32]);
        let mut wrong_resolved = intent.clone();
        wrong_resolved.resolved.effect = Effect::Additive;
        let mut wrong_registry = intent.clone();
        wrong_registry.registry_version = 4;
        let mut wrong_policy = intent.clone();
        wrong_policy.policy_version = Some(Sha256Digest::from_bytes([88; 32]));
        let mut missing_policy = intent.clone();
        missing_policy.policy_version = None;

        for (label, mismatched) in [
            ("operation", &wrong_op),
            ("txn", &wrong_txn),
            ("subject", &wrong_sub),
            ("actor", &wrong_actor),
            ("backend", &wrong_backend),
            ("target", &wrong_target),
            ("request_digest", &wrong_digest),
            ("resolved", &wrong_resolved),
            ("registry_version", &wrong_registry),
            ("policy_version_mismatch", &wrong_policy),
            ("policy_version_none", &missing_policy),
        ] {
            assert_eq!(
                check(mismatched, now),
                (None, None),
                "mismatched {label} must fail intent_matches before touching the grant"
            );
        }

        // Missing caller or missing token.actor must fail closed without spending the grant (`R2-L2`).
        let mut no_caller_req = request.clone();
        no_caller_req.caller = None;
        let verifier_no_caller = GatewayProofVerifier {
            authority: &authority,
            intent: &intent,
            request: &no_caller_req,
            token: &token,
            tenant_id: "acme",
            backend: &intent.backend,
            fault: Cell::new(None),
        };
        assert_eq!(verifier_no_caller.verify_proof(&grant, now), None);
        assert_eq!(verifier_no_caller.fault.get(), None);

        let no_actor_token = TokenFacts::new(intent.txn.clone(), intent.subject.clone());
        let verifier_no_actor = GatewayProofVerifier {
            authority: &authority,
            intent: &intent,
            request: &request,
            token: &no_actor_token,
            tenant_id: "acme",
            backend: &intent.backend,
            fault: Cell::new(None),
        };
        assert_eq!(verifier_no_actor.verify_proof(&grant, now), None);
        assert_eq!(verifier_no_actor.fault.get(), None);

        assert_eq!(
            check(&intent, intent.call_deadline),
            (None, Some(ReleaseFault::Expired))
        );
        let (proof, fault) = check(&intent, now);
        assert_eq!(fault, None);
        assert_eq!(
            proof.expect("matching call").expires_at(),
            intent.call_deadline
        );
        assert_eq!(check(&intent, now), (None, Some(ReleaseFault::Consumed)));
    }

    #[test]
    fn expired_release_denies_without_lease_fallback_and_preserves_refusal_invalidation() {
        use std::time::Duration;
        use tatarus_vault::{CredentialError, CredentialKind, ExternalVaultKind, RawVaultReply};

        let now = UnixMillis::from_secs(1_800_000_000);
        let backend = BackendName::parse("model-provider").unwrap();
        let audience = ResourceUri::parse("https://model.acme.internal/v1/chat").unwrap();
        let secret_ref =
            VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "acme", "models/api-key")
                .unwrap()
                .with_bound_backend(backend.clone());
        let resolved = Target {
            audience: Some(audience.clone()),
            kind: TargetKind::Model,
            classes: ActionClasses::from_recorded(Some(&[])),
            effect: Effect::ReadOnly,
        };
        let operation = OperationId::parse("op-00000000-0000-4000-8000-000000000099").unwrap();
        let txn = Txn::parse("del-00000000-0000-4000-8000-000000000099").unwrap();
        let subject = Subject::parse("usr_0123456789abcdef").unwrap();
        let token = TokenFacts::new(txn, subject.clone())
            .with_actor(SpiffeId::parse("spiffe://acme.internal/ns/agents/sa/caller").unwrap());
        let request = TokenExchangeRequest {
            operation: &operation,
            request_digest: &Sha256Digest::from_bytes([1; 32]),
            policy_version: Sha256Digest::from_bytes([2; 32]),
            registry_version: 1,
            target: &resolved,
            audience: &audience,
            caller: None,
            subject_token: None,
            token: Some(&token),
            sender_cnf_thumbprint: &Sha256Digest::from_bytes([3; 32]),
            hops_left: 1,
            trace_id: &TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
        };
        let mut broker = VaultBroker::default();
        let intent_for = |id: &str| AcknowledgedIntent {
            operation: OperationId::parse(id).unwrap(),
            backend: backend.clone(),
            tool: ToolName::parse("chat").unwrap(),
            target: audience.clone(),
            actor: SpiffeId::parse("spiffe://acme.internal/ns/agents/sa/caller").unwrap(),
            txn: token.txn.clone(),
            subject: subject.clone(),
            resolved: resolved.clone(),
            request_digest: Sha256Digest::from_bytes([1; 32]),
            registry_version: 1,
            policy_version: Some(Sha256Digest::from_bytes([2; 32])),
            intent_digest: Sha256Digest::from_bytes([4; 32]),
            approval_h: None,
            call_deadline: now.plus(Duration::from_secs(30)),
        };
        let authority = GatewayReleaseAuthority::new(
            Arc::new(ManualClock::new(now)),
            "acme",
            [backend.clone()],
        )
        .unwrap();
        authority.set_oracle(|_, _| Ok(false)).unwrap();
        let mut seq = 0u64;
        let mut begin = |broker: &mut VaultBroker| {
            seq += 1;
            let op_id = format!("op-00000000-0000-4000-8000-{seq:012x}");
            let intent = intent_for(&op_id);
            let grant = authority
                .authorize(ReleaseGrant {
                    operation: intent.operation.clone(),
                    subject: intent.subject.clone(),
                    backend: intent.backend.clone(),
                    request_digest: intent.request_digest,
                })
                .unwrap();
            let caller = Caller::Workload {
                id: intent.actor.clone(),
                instance: None,
            };
            let req = TokenExchangeRequest {
                operation: &intent.operation,
                caller: Some(&caller),
                ..request
            };
            let verifier = GatewayProofVerifier {
                authority: &authority,
                intent: &intent,
                request: &req,
                token: &token,
                tenant_id: "acme",
                backend: &backend,
                fault: Cell::new(None),
            };
            let verified =
                VerifiedReleaseProof::verify(&verifier, &grant, now).expect("valid proof");
            let release_req = VerifiedCredentialReleaseRequest {
                caller_role: CallerRole::from_authenticated_egress(Some(EnforcementMode::Gateway)),
                route_kind: RouteKind::ModelProvider,
                target_backend: &backend,
                requires_brokered_credential: true,
                secret_ref: Some(&secret_ref),
                proof: Some(&verified),
                required_approval_digest: None,
                action_digest: None,
            };
            broker.begin_release_verified(&release_req, now).unwrap()
        };
        let ok_reply = || {
            Ok(RawVaultReply {
                header_name: "authorization".to_owned(),
                header_prefix: "Bearer".to_owned(),
                secret: "model-ephemeral-token".to_owned(),
                kind: CredentialKind::ShortLivedAccessToken,
                expires_at: now.plus(Duration::from_secs(120)),
                elapsed: Duration::from_millis(5),
            })
        };

        let expired_now = now.plus(Duration::from_secs(30));

        // 1. Seed a valid cached model lease.
        let p = begin(&mut broker);
        assert!(finalize_vault_reply(&mut broker, p, ok_reply(), now, &request, &token).is_ok());

        // 2. Confirm cached lease serves unexpired transient outage.
        let p = begin(&mut broker);
        assert!(
            finalize_vault_reply(
                &mut broker,
                p,
                Err(VaultError::Unavailable),
                now,
                &request,
                &token,
            )
            .is_ok()
        );

        // 3. Proof expiry MUST return DeadlineExceeded without serving the cached lease.
        let p = begin(&mut broker);
        assert!(matches!(
            finalize_vault_reply(&mut broker, p, ok_reply(), expired_now, &request, &token),
            Err(PortFailure::DeadlineExceeded)
        ));

        // 4. Expired SecretNotFound MUST return DeadlineExceeded AND invalidate the cached lease.
        let p = begin(&mut broker);
        assert!(matches!(
            finalize_vault_reply(
                &mut broker,
                p,
                Err(VaultError::SecretNotFound),
                expired_now,
                &request,
                &token,
            ),
            Err(PortFailure::DeadlineExceeded)
        ));
        let p = begin(&mut broker);
        assert!(matches!(
            finalize_vault_reply(
                &mut broker,
                p,
                Err(VaultError::Unavailable),
                now,
                &request,
                &token,
            ),
            Err(PortFailure::Unavailable)
        ));

        // 5. Re-seed lease, then expired NonCompliantCredential MUST also invalidate it.
        let p = begin(&mut broker);
        assert!(finalize_vault_reply(&mut broker, p, ok_reply(), now, &request, &token).is_ok());
        let p = begin(&mut broker);
        assert!(matches!(
            finalize_vault_reply(
                &mut broker,
                p,
                Err(VaultError::NonCompliantCredential(
                    CredentialError::ForbiddenCredentialKind
                )),
                expired_now,
                &request,
                &token,
            ),
            Err(PortFailure::DeadlineExceeded)
        ));
        let p = begin(&mut broker);
        assert!(matches!(
            finalize_vault_reply(
                &mut broker,
                p,
                Err(VaultError::Unavailable),
                now,
                &request,
                &token,
            ),
            Err(PortFailure::Unavailable)
        ));

        // 6. Re-seed lease, then expired Ok(non-compliant RefreshToken) MUST return
        //    DeadlineExceeded AND still invalidate the cached lease.
        let p = begin(&mut broker);
        assert!(finalize_vault_reply(&mut broker, p, ok_reply(), now, &request, &token).is_ok());
        let p = begin(&mut broker);
        let refresh_reply = Ok(RawVaultReply {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "model-refresh-token".to_owned(),
            kind: CredentialKind::RefreshToken,
            expires_at: now.plus(Duration::from_secs(120)),
            elapsed: Duration::from_millis(5),
        });
        assert!(matches!(
            finalize_vault_reply(&mut broker, p, refresh_reply, expired_now, &request, &token),
            Err(PortFailure::DeadlineExceeded)
        ));
        let p = begin(&mut broker);
        assert!(matches!(
            finalize_vault_reply(
                &mut broker,
                p,
                Err(VaultError::Unavailable),
                now,
                &request,
                &token,
            ),
            Err(PortFailure::Unavailable)
        ));
    }
}
