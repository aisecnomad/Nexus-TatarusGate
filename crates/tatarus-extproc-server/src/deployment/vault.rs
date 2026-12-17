//! Gate 7 external-vault credential brokering (`VH1`, `RMP-058`, `ARCH-071`, `DEP-120..122`).
//!
//! Wraps any [`ExchangeSource`] so backends configured with a [`VaultRouteBinding`]
//! fetch short-lived third-party credentials through [`VaultBroker`] and an
//! [`ExternalVaultPort`] (such as `tatarus-vault-hashicorp::HashiCorpVaultAdapter`)
//! strictly at the egress boundary. Brokered credentials are injected only into
//! Envoy's outbound `Authorization` header mutation, never returned to the agent,
//! and fail closed (`503`) on vault outage or timeout (`DEP-121`).
//!
//! The proof a release is checked against is the call's own acknowledged
//! intent ([`AcknowledgedIntent`]): the Engine allowed the operation, Gate 5
//! bound the decision to the exact bytes, and a WAL quorum acknowledged the
//! signed intent before this port is asked. The port draws that intent once
//! and refuses when it is absent, names another operation, tree, user,
//! backend, destination or payload than the exchange request, or has passed
//! its sealed deadline. No field of the proof is invented here.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_core::{BackendName, Clock, EnforcementMode, Sha256Digest, UnixMillis};
use tatarus_envoy::{ExchangedCredential, TokenExchangePort, TokenExchangeRequest};
use tatarus_extproc::{AcknowledgedIntent, FactsSlot};
use tatarus_pep::{Port, PortFailure, TokenFacts};
use tatarus_registry::Registry;
use tatarus_vault::{
    CallerRole, DelegationTokenProof, ExternalVaultPort, ReleaseOutcome, ReleaseProof,
    ReleaseProofVerifier, RouteKind, VaultBroker, VaultError, VaultSecretRef,
    VerifiedCredentialReleaseRequest, VerifiedReleaseProof,
};

use super::exchange::{CallExchange, ExchangeSource};

/// The longest a release proof lives past the moment it is checked. The
/// proof ends at the call's sealed deadline or after this, whichever is
/// first, so a release can never outlive the dispatch it is for.
const PROOF_TTL: Duration = Duration::from_secs(30);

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
    /// Wraps `fallback` with a [`VaultBroker`] and [`ExternalVaultPort`] for
    /// the named backends.
    #[must_use]
    pub fn new(
        fallback: X,
        broker: VaultBroker,
        vault: Box<dyn ExternalVaultPort + Send>,
        routes: BTreeMap<BackendName, VaultRouteBinding>,
        tenant: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            fallback,
            broker: Arc::new(Mutex::new(broker)),
            vault: Arc::new(Mutex::new(vault)),
            routes: Arc::new(routes),
            tenant: Arc::from(tenant.into()),
            clock,
        }
    }
}

impl<X: ExchangeSource> ExchangeSource for VaultBrokerExchange<X> {
    type Port = VaultExchangePort<X::Port>;

    fn sender_key(&self) -> Sha256Digest {
        self.fallback.sender_key()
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
        }
    }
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
}

impl<P: TokenExchangePort> fmt::Debug for VaultExchangePort<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultExchangePort")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

/// The release proof of one Gate 7 call: the call's acknowledged intent,
/// checked against the exchange request it is asked for.
///
/// The broker's [`ReleaseProofVerifier`] contract names the proof by a
/// string. Here that string is the operation's identifier, and the proof
/// behind it is what the slot gave out for that operation and nothing
/// else. Every field of the resulting [`DelegationTokenProof`] is read from
/// the intent or the request; none is assumed.
struct GatewayProofVerifier<'a> {
    intent: &'a AcknowledgedIntent,
    request: &'a TokenExchangeRequest<'a>,
    token: &'a TokenFacts,
    tenant_id: &'a str,
    backend: &'a BackendName,
}

impl GatewayProofVerifier<'_> {
    /// Whether the intent is the one this exchange is for: the same
    /// operation, tree and user as the verified token, the same backend
    /// and destination as the route, and the same bytes and resolved target
    /// as the Engine allowed.
    fn intent_matches(&self) -> bool {
        let intent = self.intent;
        let request = self.request;
        intent.operation == *request.operation
            && intent.txn == self.token.txn
            && intent.subject == self.token.subject
            && intent.backend == *self.backend
            && intent.target == *request.audience
            && intent.request_digest == *request.request_digest
            && intent.resolved == *request.target
            && intent.registry_version == request.registry_version
            && intent.policy_version == Some(request.policy_version)
    }
}

impl ReleaseProofVerifier for GatewayProofVerifier<'_> {
    fn verify_proof(&self, raw_proof: &str, now: UnixMillis) -> Option<ReleaseProof> {
        if raw_proof != self.intent.operation.to_string() || !self.intent_matches() {
            return None;
        }
        // The sealed deadline bounds the dispatch; a release for a call
        // that may no longer be sent proves nothing.
        if now.0 >= self.intent.call_deadline.0 {
            return None;
        }
        let expires_at = UnixMillis(now.plus(PROOF_TTL).0.min(self.intent.call_deadline.0));
        Some(ReleaseProof::DelegationToken(DelegationTokenProof {
            // One intent, one release: the broker's single-use tracking
            // keys an approved release by this identifier.
            token_id: self.intent.operation.to_string(),
            subject: self.intent.subject.clone(),
            tenant_id: self.tenant_id.to_owned(),
            audience: self.intent.backend.clone(),
            expires_at,
            // The slot is ready only after the pipeline's revocation gate
            // cleared the tree and the WAL acknowledged the intent, and the
            // pipeline reads revocation again before dispatch. The port has
            // no fresher view, so it attests to the one it was reached under.
            revoked: false,
            approval_digest: self.intent.approval_h,
        }))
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
        // The intent is drawn once, whatever follows: a release that is
        // refused here leaves nothing for a second attempt to draw on.
        let intent = self
            .facts
            .take_acknowledged_for(request.operation)
            .ok_or(PortFailure::Malformed)?;
        let now = self.clock.now();
        let operation_str = request.operation.to_string();
        let verifier = GatewayProofVerifier {
            intent: &intent,
            request,
            token,
            tenant_id: &self.tenant,
            backend: &backend.name,
        };
        let verified_proof = VerifiedReleaseProof::verify(&verifier, &operation_str, now)
            .ok_or(PortFailure::Malformed)?;

        let release_request = VerifiedCredentialReleaseRequest {
            caller_role: CallerRole::from_authenticated_egress(Some(EnforcementMode::Gateway)),
            route_kind: binding.route_kind(),
            target_backend: &backend.name,
            requires_brokered_credential: true,
            secret_ref: Some(binding.secret_ref()),
            proof: Some(&verified_proof),
            // What the Engine required of the call, the broker requires of
            // the proof: an approved call releases only against its H.
            required_approval_digest: intent.approval_h,
            action_digest: Some(*request.request_digest),
        };

        // Fixed lock ordering: broker first, vault adapter second.
        let mut broker = self.broker.lock().map_err(|_| PortFailure::Unavailable)?;
        let mut vault = self.vault.lock().map_err(|_| PortFailure::Unavailable)?;
        match broker.release_for_egress_verified(&release_request, &mut **vault, now) {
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
            ReleaseOutcome::Denied { .. } | ReleaseOutcome::NotRequired => {
                Err(PortFailure::Malformed)
            }
        }
    }
}
