//! Gate 7 external-vault credential brokering (`VH1`, `RMP-058`, `ARCH-071`, `DEP-120..122`).
//!
//! Wraps any [`ExchangeSource`] so backends configured with a [`VaultRouteBinding`]
//! fetch short-lived third-party credentials through [`VaultBroker`] and an
//! [`ExternalVaultPort`] (such as `tatarus-vault-hashicorp::HashiCorpVaultAdapter`)
//! strictly at the egress boundary. Brokered credentials are injected only into
//! Envoy's outbound `Authorization` header mutation, never returned to the agent,
//! and fail closed (`503`) on vault outage or timeout (`DEP-121`).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use tatarus_core::{BackendName, Clock, EnforcementMode, Sha256Digest, Subject};
use tatarus_envoy::{ExchangedCredential, TokenExchangePort, TokenExchangeRequest};
use tatarus_pep::{Port, PortFailure};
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
    tenant: Arc<str>,
    clock: Arc<dyn Clock>,
    releases: Arc<GatewayReleaseAuthority>,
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
    ///
    /// # Errors
    /// Returns [`super::DeploymentError::Randomness`] when the release-proof
    /// key cannot be drawn.
    pub fn new(
        fallback: X,
        broker: VaultBroker,
        vault: Box<dyn ExternalVaultPort + Send>,
        routes: BTreeMap<BackendName, VaultRouteBinding>,
        tenant: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, super::DeploymentError> {
        let tenant = Arc::<str>::from(tenant.into());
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

    fn port(&self, call: CallExchange<'_>) -> Self::Port {
        VaultExchangePort {
            fallback: self.fallback.port(call),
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

/// Per-call Gate 7 exchange port backed by [`VaultBrokerExchange`].
pub struct VaultExchangePort<P: TokenExchangePort> {
    fallback: P,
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
    operation: &'a tatarus_core::OperationId,
    subject: &'a Subject,
    tenant_id: &'a str,
    backend: &'a BackendName,
    request_digest: &'a Sha256Digest,
    fault: Cell<Option<super::release::ReleaseFault>>,
}

impl ReleaseProofVerifier for GatewayProofVerifier<'_> {
    fn verify_proof(&self, raw_proof: &str, now: tatarus_core::UnixMillis) -> Option<ReleaseProof> {
        match self.authority.verify_release(
            raw_proof,
            ReleaseContext {
                operation: self.operation,
                subject: self.subject,
                tenant_id: self.tenant_id,
                backend: self.backend,
                request_digest: self.request_digest,
            },
            now,
        ) {
            Ok(proof) => Some(proof),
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
        let now = self.clock.now();
        let raw_proof = self
            .releases
            .proof_status(request.operation, now)
            .map_err(super::release::exchange_failure)?;
        let verifier = GatewayProofVerifier {
            authority: &self.releases,
            operation: request.operation,
            subject: &token.subject,
            tenant_id: &self.tenant,
            backend: &backend.name,
            request_digest: request.request_digest,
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
            required_approval_digest: None,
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
