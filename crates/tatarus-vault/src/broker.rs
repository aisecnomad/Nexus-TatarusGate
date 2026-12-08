//! External vault credential broker enforcing egress-only release
//! (`PRIN-133`, `ARCH-071`, `ARCH-072`, `ARCH-176..179`, `RMP-058`),
//! strict 250 ms call-path deadline (`DEP-120`), fail-closed HTTP `503` +
//! `Retry-After` on tool-route outages (`DEP-121`), and a single 60-second
//! provider lease continuation for model routes only (`DEP-122`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, Instant};

use tatarus_core::{BackendName, Reason, Sha256Digest, UnixMillis};
use thiserror::Error;
use zeroize::Zeroize;

use crate::auth::{
    CallerRole, ReleaseProof, VaultSecretRef, VerifiedReleaseProof, compute_call_approval_digest,
    is_valid_proof_id,
};
use crate::credential::{
    CredentialError, CredentialKind, DEFAULT_MAX_CREDENTIAL_TTL, EgressCredential,
    MAX_SHORT_LIVED_CREDENTIAL_TTL,
};

/// Fixed call-path deadline for any external vault adapter or Token Vault
/// credential release (`DEP-120`): 250 ms.
pub const VAULT_DEADLINE: Duration = Duration::from_millis(250);

/// Maximum provider credential lease duration a model route may continue using
/// while the vault is down (`DEP-122`): one lease of 60 seconds, and no longer.
pub const MODEL_ROUTE_OUTAGE_LEASE: Duration = Duration::from_secs(60);

/// Default `Retry-After` delay (seconds) returned with HTTP 503 when the vault
/// is unreachable or misses its 250 ms deadline (`DEP-121`, `DEP-122`).
pub const DEFAULT_VAULT_RETRY_AFTER_SECS: u32 = 5;

/// Maximum number of model-route leases held in memory (bounded-memory guard).
pub const MAX_MODEL_LEASES: usize = 4_096;

/// Maximum number of redeemed single-use call handles tracked in memory (`NTG-SWARM-002`).
pub const MAX_TRACKED_CALL_HANDLES: usize = 16_384;

/// Whether the governed egress route targets a tool backend or an LLM provider
/// (`DEP-121`, `DEP-122`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    /// Tool backend: ALWAYS fails closed with 503 during vault outage (`DEP-121`).
    ToolBackend,
    /// Model provider: may continue on one existing 60-second lease during
    /// vault outage (`DEP-122`), and fails closed with 503 once it ends.
    ModelProvider,
}

/// Request sent by the egress boundary to [`VaultBroker::release_for_egress`].
#[derive(Debug, Clone)]
pub struct CredentialReleaseRequest<'a> {
    /// Role of caller (`AgentWorkload` is ALWAYS refused — `PRIN-133`, `ARCH-072`).
    pub caller_role: CallerRole,
    /// Tool backend vs model provider route (`DEP-121`, `DEP-122`).
    pub route_kind: RouteKind,
    /// Target backend receiving the outbound call.
    pub target_backend: &'a BackendName,
    /// Whether this target needs a brokered third-party credential (`ARCH-179`).
    pub requires_brokered_credential: bool,
    /// External vault secret reference (present when `requires_brokered_credential`).
    pub secret_ref: Option<&'a VaultSecretRef>,
    /// Delegation token or call handle authorizing release (`ARCH-176`).
    pub proof: Option<&'a ReleaseProof>,
    /// When the route requires human approval, the expected verified approval
    /// digest `H` that the delegation token or call handle must carry.
    pub required_approval_digest: Option<Sha256Digest>,
    /// Canonical SHA-256 digest of the outbound action/request payload so the
    /// broker can independently recompute per-call approval digest `H` (`CCA-005`).
    pub action_digest: Option<Sha256Digest>,
}

/// Cryptographically sealed release request accepting ONLY a [`VerifiedReleaseProof`]
/// (`F101-3`, `TG-AUD-019`) so production egress paths cannot pass unverified structs.
#[derive(Debug, Clone)]
pub struct VerifiedCredentialReleaseRequest<'a> {
    /// Role of caller (`AgentWorkload` is ALWAYS refused — `PRIN-133`, `ARCH-072`).
    pub caller_role: CallerRole,
    /// Tool backend vs model provider route (`DEP-121`, `DEP-122`).
    pub route_kind: RouteKind,
    /// Target backend receiving the outbound call.
    pub target_backend: &'a BackendName,
    /// Whether this target needs a brokered third-party credential (`ARCH-179`).
    pub requires_brokered_credential: bool,
    /// External vault secret reference (present when `requires_brokered_credential`).
    pub secret_ref: Option<&'a VaultSecretRef>,
    /// Cryptographically authenticated proof produced by [`VerifiedReleaseProof::verify`].
    pub proof: Option<&'a VerifiedReleaseProof>,
    /// When the route requires human approval, the expected verified approval
    /// digest `H` that the delegation token or call handle must carry.
    pub required_approval_digest: Option<Sha256Digest>,
    /// Canonical SHA-256 digest of the outbound action/request payload so the
    /// broker can independently recompute per-call approval digest `H` (`CCA-005`).
    pub action_digest: Option<Sha256Digest>,
}

/// Raw credential response returned by an [`ExternalVaultPort`] adapter before
/// [`VaultBroker`] validates its kind, characters and short-lived ceiling.
pub struct RawVaultReply {
    /// Outbound HTTP header name (e.g. `"authorization"` or `"x-api-key"`).
    pub header_name: String,
    /// Outbound HTTP header prefix (e.g. `"Bearer"` or `""`).
    pub header_prefix: String,
    /// Secret value returned by the external vault.
    pub secret: String,
    /// Kind of credential returned (`RefreshToken` / `LongLivedStaticSecret` are rejected!).
    pub kind: CredentialKind,
    /// Credential expiration timestamp.
    pub expires_at: UnixMillis,
    /// Measured adapter call latency (`DEP-120`: must be `<= 250 ms`).
    pub elapsed: Duration,
}

impl Drop for RawVaultReply {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for RawVaultReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawVaultReply")
            .field("header_name", &self.header_name)
            .field("header_prefix", &self.header_prefix)
            .field("secret", &"<redacted>")
            .field("kind", &self.kind)
            .field("expires_at", &self.expires_at)
            .field("elapsed", &self.elapsed)
            .finish()
    }
}

/// Transport/adapter failures from an external vault (`DEP-120`, `DEP-121`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VaultError {
    /// External vault unreachable or returned 5xx.
    #[error("external vault unavailable")]
    Unavailable,
    /// External vault missed the 250 ms deadline (`DEP-120`).
    #[error("external vault exceeded 250 ms deadline")]
    Timeout,
    /// Requested secret was not found or unreadable in the external vault.
    #[error("secret not found in external vault")]
    SecretNotFound,
    /// External vault returned a forbidden, malformed, expired or over-long credential (`ARCH-177`).
    #[error("external vault returned non-compliant credential: {0}")]
    NonCompliantCredential(#[from] CredentialError),
    /// Single-use call-handle replay cache is full with unexpired entries (`NTG-SWARM-002`);
    /// failing closed with 503 rather than evicting live replay protection.
    #[error("call-handle replay cache at capacity")]
    ReplayCacheFull,
}

/// Pluggable port for external vault adapters (HashiCorp Vault, AWS Secrets
/// Manager, GCP Secret Manager, Azure Key Vault — `RMP-058`, `ARCH-071`, `ARCH-178`).
pub trait ExternalVaultPort {
    /// Fetches a short-lived credential for `secret_ref` within `deadline`
    /// (`DEP-120`).
    ///
    /// # Errors
    /// Returns [`VaultError`] if the external vault is unreachable, slow, or
    /// missing the secret.
    fn fetch_short_lived_credential(
        &mut self,
        secret_ref: &VaultSecretRef,
        deadline: Duration,
    ) -> Result<RawVaultReply, VaultError>;
}

/// Why a credential release request was refused before contacting the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultDenyReason {
    /// Direct agent request for raw third-party credentials is forbidden (`PRIN-133`, `ARCH-072`).
    DirectAgentReadForbidden,
    /// No delegation token or call handle was presented (`ARCH-176`).
    MissingProof,
    /// Proof identifier (`handle_id` or `token_id`) is empty, oversize, or contains invalid characters (`CCA-015`).
    InvalidProofId,
    /// Presented delegation token or call handle is expired (`ARCH-176`).
    ExpiredProof,
    /// Presented delegation token or call handle is revoked (`ARCH-176`).
    RevokedProof,
    /// Single-use call handle was already redeemed (`ARCH-176`).
    ConsumedCallHandle,
    /// Single-use / approved delegation token `jti` was already redeemed (`CCA-005`).
    ConsumedDelegationToken,
    /// Proof's target backend/audience does not match the outbound call (`ARCH-176`).
    AudienceMismatch,
    /// Proof's tenant does not match the requested secret's tenant.
    TenantMismatch,
    /// Requested secret is bound to a different backend (`TG-AUD-017`).
    SecretBackendMismatch,
    /// Required verified approval digest `H` is missing or mismatched.
    MissingOrMismatchedApprovalDigest,
    /// Route declared `requires_brokered_credential` without naming a `VaultSecretRef`.
    MissingSecretRef,
}

/// Kind of single-use proof identifier tracked in [`ProofReplayStore`] (`CCA-005`, `CCA-015`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProofReplayKind {
    /// Single-use sandbox call handle (`CallHandleProof::handle_id`).
    CallHandle,
    /// Single-use or approval-bound delegation token (`DelegationTokenProof::token_id`).
    DelegationToken,
}

/// Outcome of checking whether a single-use proof identifier can be redeemed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayCheck {
    /// Proof identifier has not been redeemed and capacity exists to record it.
    Fresh,
    /// Proof identifier was already redeemed and has not yet expired.
    AlreadyConsumed,
    /// Replay store is at capacity with live entries or unreachable; caller must fail closed (503).
    Unavailable,
}

/// Pluggable replay-tracking store for single-use call handles and approved
/// delegation tokens (`ARCH-176`, `CCA-005`, `CCA-015`).
///
/// Production multi-replica deployments supply a durable or shared store
/// (backed by WAL or the Token Service) via [`VaultBroker::with_replay_store`]
/// so consumption survives process restarts and replica failover.
pub trait ProofReplayStore {
    /// Checks whether `(kind, tenant_id, proof_id)` is fresh at `now` and can be
    /// recorded without evicting unexpired replay entries.
    fn check_fresh(
        &mut self,
        kind: ProofReplayKind,
        tenant_id: &str,
        proof_id: &str,
        now: UnixMillis,
    ) -> ReplayCheck;

    /// Durably records `(kind, tenant_id, proof_id)` as consumed until `expires_at`.
    ///
    /// # Errors
    /// Returns [`VaultError::ReplayCacheFull`] or [`VaultError::Unavailable`] if
    /// consumption cannot be recorded without evicting live unexpired entries.
    fn record_consumed(
        &mut self,
        kind: ProofReplayKind,
        tenant_id: &str,
        proof_id: &str,
        expires_at: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), VaultError>;
}

/// Bounded in-memory [`ProofReplayStore`] that evicts ONLY expired entries and
/// fails closed with [`VaultError::ReplayCacheFull`] rather than evicting live
/// replay protection (`NTG-SWARM-002`, `CCA-015`).
#[derive(Debug, Clone)]
pub struct InMemoryProofReplayStore {
    capacity: usize,
    entries: BTreeMap<(ProofReplayKind, String, String), UnixMillis>,
}

impl Default for InMemoryProofReplayStore {
    fn default() -> Self {
        Self::new(MAX_TRACKED_CALL_HANDLES)
    }
}

impl InMemoryProofReplayStore {
    /// Creates an in-memory replay store bounded to `capacity` live entries.
    #[must_use]
    pub const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: BTreeMap::new(),
        }
    }

    /// Number of currently tracked live entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn evict_expired(&mut self, now: UnixMillis) {
        self.entries.retain(|_, exp| exp.0 > now.0);
    }
}

impl ProofReplayStore for InMemoryProofReplayStore {
    fn check_fresh(
        &mut self,
        kind: ProofReplayKind,
        tenant_id: &str,
        proof_id: &str,
        now: UnixMillis,
    ) -> ReplayCheck {
        self.evict_expired(now);
        let key = (kind, tenant_id.to_owned(), proof_id.to_owned());
        if self.entries.get(&key).is_some_and(|exp| exp.0 > now.0) {
            return ReplayCheck::AlreadyConsumed;
        }
        if self.entries.len() >= self.capacity {
            return ReplayCheck::Unavailable;
        }
        ReplayCheck::Fresh
    }

    fn record_consumed(
        &mut self,
        kind: ProofReplayKind,
        tenant_id: &str,
        proof_id: &str,
        expires_at: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), VaultError> {
        self.evict_expired(now);
        let key = (kind, tenant_id.to_owned(), proof_id.to_owned());
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            return Err(VaultError::ReplayCacheFull);
        }
        self.entries.insert(key, expires_at);
        Ok(())
    }
}

/// Structured HTTP 503 outage returned when the vault is down/late and no
/// valid model-route lease may be used (`DEP-120`, `DEP-121`, `DEP-122`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultOutage {
    /// Always HTTP `503`.
    pub http_status: u16,
    /// `Retry-After` header value in seconds (`>= 1`).
    pub retry_after_secs: u32,
    /// Standard refusal reason (`Reason::DependencyUnavailable`).
    pub reason: Reason,
    /// Underlying failure.
    pub detail: VaultError,
}

/// Outcome of [`VaultBroker::release_for_egress`].
#[derive(Debug)]
pub enum ReleaseOutcome {
    /// Target route does not need a brokered credential (`ARCH-179`); zero
    /// vault calls were made.
    NotRequired,
    /// Short-lived credential released strictly for egress injection (`ARCH-071`,
    /// `ARCH-176`, `ARCH-177`).
    Released {
        /// Short-lived egress credential (redacted in `Debug`, zeroized on drop).
        credential: EgressCredential,
        /// `true` iff served from an existing 60-second model-route lease
        /// during a vault outage (`DEP-122`). Always `false` for tool routes!
        served_from_model_lease: bool,
    },
    /// Request refused (`401` or `403`); zero credentials released.
    Denied {
        /// HTTP status (`401` for missing/expired/revoked proof, `403` for forbidden/mismatch).
        http_status: u16,
        /// Standard refusal reason.
        reason: Reason,
        /// Specific refusal cause.
        detail: VaultDenyReason,
    },
    /// Vault unavailable/late (`503 DependencyUnavailable` + `Retry-After`);
    /// backend must receive NO request (`DEP-121`, `DEP-122`).
    Outage(VaultOutage),
}

struct ModelLeaseEntry {
    issued_at: UnixMillis,
    credential: EgressCredential,
    lease_expires_at: UnixMillis,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SecretBindingKey {
    vault_kind: crate::auth::ExternalVaultKind,
    tenant_id: String,
    secret_path: String,
}

impl SecretBindingKey {
    fn of(sref: &VaultSecretRef) -> Self {
        Self {
            vault_kind: sref.vault_kind(),
            tenant_id: sref.tenant_id().to_owned(),
            secret_path: sref.secret_path().to_owned(),
        }
    }
}

/// Egress credential broker coordinating external vault adapters (`PRIN-133`,
/// `ARCH-071`, `ARCH-072`, `ARCH-176..179`, `DEP-120..122`, `RMP-058`).
pub struct VaultBroker {
    max_credential_ttl: Duration,
    model_leases: BTreeMap<VaultSecretRef, ModelLeaseEntry>,
    secret_backend_bindings: BTreeMap<SecretBindingKey, BackendName>,
    strict_backend_binding: bool,
    approval_required_routes: BTreeSet<(BackendName, SecretBindingKey)>,
    route_approval_digests: BTreeMap<(BackendName, SecretBindingKey), Sha256Digest>,
    route_approval_actions: BTreeMap<(BackendName, SecretBindingKey), Sha256Digest>,
    approval_hasher: Option<fn(&[u8]) -> Sha256Digest>,
    single_use_delegation_tokens: bool,
    replay_store: Box<dyn ProofReplayStore>,
}

impl Default for VaultBroker {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CREDENTIAL_TTL)
    }
}

impl VaultBroker {
    /// Creates a broker enforcing `max_credential_ttl.min(MAX_SHORT_LIVED_CREDENTIAL_TTL)`
    /// (`ARCH-177`).
    #[must_use]
    pub fn new(max_credential_ttl: Duration) -> Self {
        Self {
            max_credential_ttl: max_credential_ttl.min(MAX_SHORT_LIVED_CREDENTIAL_TTL),
            model_leases: BTreeMap::new(),
            secret_backend_bindings: BTreeMap::new(),
            strict_backend_binding: false,
            approval_required_routes: BTreeSet::new(),
            route_approval_digests: BTreeMap::new(),
            route_approval_actions: BTreeMap::new(),
            approval_hasher: None,
            single_use_delegation_tokens: false,
            replay_store: Box::new(InMemoryProofReplayStore::default()),
        }
    }

    /// Installs a custom (durable or shared across replicas) [`ProofReplayStore`]
    /// for single-use call handles and approved delegation tokens (`CCA-015`).
    #[must_use]
    pub fn with_replay_store(mut self, store: Box<dyn ProofReplayStore>) -> Self {
        self.replay_store = store;
        self
    }

    /// Configures the vetted SHA-256 digest function used by the broker to
    /// independently recompute per-call approval digest `H` from
    /// `request.action_digest` (`CCA-005`).
    #[must_use]
    pub fn with_approval_hasher(mut self, sha256_fn: fn(&[u8]) -> Sha256Digest) -> Self {
        self.approval_hasher = Some(sha256_fn);
        self
    }

    /// Enforces single-use `jti` tracking for ALL [`crate::DelegationTokenProof`]
    /// releases (approved delegation tokens are ALWAYS single-use regardless of
    /// this setting — `CCA-005`).
    #[must_use]
    pub const fn with_single_use_delegation_tokens(mut self, enabled: bool) -> Self {
        self.single_use_delegation_tokens = enabled;
        self
    }

    /// Requires every released [`VaultSecretRef`] to have an explicit backend
    /// binding registered via [`Self::bind_secret_to_backend`] or
    /// [`VaultSecretRef::with_bound_backend`] (`TG-AUD-017`).
    #[must_use]
    pub const fn with_strict_backend_binding(mut self, strict: bool) -> Self {
        self.strict_backend_binding = strict;
        self
    }

    /// Pins `secret_ref` exclusively to `allowed_backend` so a delegation token
    /// or call handle issued for any other backend cannot release this secret
    /// (`TG-AUD-017`).
    pub fn bind_secret_to_backend(
        &mut self,
        secret_ref: &VaultSecretRef,
        allowed_backend: BackendName,
    ) {
        self.secret_backend_bindings
            .insert(SecretBindingKey::of(secret_ref), allowed_backend);
    }

    /// Marks `(backend, secret_ref)` as requiring a verified human-approval
    /// digest `H` on every release (`NTG-SWARM-002`, `CCA-005`).
    ///
    /// In require-only mode (without a pinned digest or server-side
    /// [`Self::with_approval_hasher`] recomputation from `action_digest`),
    /// releases fail closed rather than echoing a caller-supplied digest.
    pub fn require_approval_for_route(
        &mut self,
        backend: BackendName,
        secret_ref: &VaultSecretRef,
    ) {
        self.approval_required_routes
            .insert((backend, SecretBindingKey::of(secret_ref)));
    }

    /// Pins a server-derived expected approval digest `H` for `(backend, secret_ref)`
    /// (`NTG-SWARM-002`).
    pub fn bind_route_approval_digest(
        &mut self,
        backend: BackendName,
        secret_ref: &VaultSecretRef,
        expected_digest: Sha256Digest,
    ) {
        let key = SecretBindingKey::of(secret_ref);
        self.approval_required_routes
            .insert((backend.clone(), key.clone()));
        self.route_approval_digests
            .insert((backend, key), expected_digest);
    }

    /// Derives and pins the server-side expected approval digest `H` for
    /// `(backend, secret_ref)` from `action_digest` via
    /// [`compute_call_approval_digest`] and the caller's vetted SHA-256 function
    /// (`NTG-SWARM-002`, `CCA-005`).
    pub fn bind_route_approval_action_with<F>(
        &mut self,
        backend: BackendName,
        secret_ref: &VaultSecretRef,
        action_digest: &Sha256Digest,
        sha256_fn: F,
    ) -> Sha256Digest
    where
        F: FnOnce(&[u8]) -> Sha256Digest,
    {
        let expected = compute_call_approval_digest(
            secret_ref.tenant_id(),
            &backend,
            secret_ref,
            action_digest,
            sha256_fn,
        );
        let key = SecretBindingKey::of(secret_ref);
        self.route_approval_actions
            .insert((backend.clone(), key), *action_digest);
        self.bind_route_approval_digest(backend, secret_ref, expected);
        expected
    }

    /// Configured short-lived credential ceiling (`<= 15 minutes`).
    #[must_use]
    pub const fn max_credential_ttl(&self) -> Duration {
        self.max_credential_ttl
    }

    /// Evaluates authorization proofs and releases a short-lived third-party
    /// credential strictly for egress injection at explicit timestamp `now`.
    #[allow(clippy::too_many_lines)]
    pub fn release_for_egress(
        &mut self,
        request: &CredentialReleaseRequest<'_>,
        vault: &mut dyn ExternalVaultPort,
        now: UnixMillis,
    ) -> ReleaseOutcome {
        // 1. Direct agent read is ALWAYS forbidden (`PRIN-133`, `ARCH-072`).
        if request.caller_role != CallerRole::EgressGateway {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::DirectAgentReadForbidden,
            };
        }

        // 2. Uncredentialed route makes zero vault calls (`ARCH-179`).
        if !request.requires_brokered_credential {
            return ReleaseOutcome::NotRequired;
        }

        let Some(secret_ref) = request.secret_ref else {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyError,
                detail: VaultDenyReason::MissingSecretRef,
            };
        };

        // 3. Validate delegation token or call handle (`ARCH-176`, `CCA-015`).
        let Some(proof) = request.proof else {
            return ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: VaultDenyReason::MissingProof,
            };
        };
        let proof_id = match proof {
            ReleaseProof::CallHandle(h) => h.handle_id.as_str(),
            ReleaseProof::DelegationToken(t) => t.token_id.as_str(),
        };
        if !is_valid_proof_id(proof_id) {
            return ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: VaultDenyReason::InvalidProofId,
            };
        }
        if proof.is_revoked() {
            return ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::Revoked,
                detail: VaultDenyReason::RevokedProof,
            };
        }
        if now.0 >= proof.expires_at().0 {
            return ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: VaultDenyReason::ExpiredProof,
            };
        }
        if let ReleaseProof::CallHandle(handle) = proof {
            if handle.already_consumed {
                return ReleaseOutcome::Denied {
                    http_status: 401,
                    reason: Reason::InvalidToken,
                    detail: VaultDenyReason::ConsumedCallHandle,
                };
            }
            match self.replay_store.check_fresh(
                ProofReplayKind::CallHandle,
                &handle.tenant_id,
                &handle.handle_id,
                now,
            ) {
                ReplayCheck::Fresh => {}
                ReplayCheck::AlreadyConsumed => {
                    return ReleaseOutcome::Denied {
                        http_status: 401,
                        reason: Reason::InvalidToken,
                        detail: VaultDenyReason::ConsumedCallHandle,
                    };
                }
                ReplayCheck::Unavailable => {
                    return ReleaseOutcome::Outage(VaultOutage {
                        http_status: 503,
                        retry_after_secs: DEFAULT_VAULT_RETRY_AFTER_SECS,
                        reason: Reason::DependencyUnavailable,
                        detail: VaultError::ReplayCacheFull,
                    });
                }
            }
        }
        if proof.target_backend() != request.target_backend {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::AudienceMismatch,
            };
        }
        if proof.tenant_id() != secret_ref.tenant_id() {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::TenantMismatch,
            };
        }

        // 3b. Enforce `VaultSecretRef` -> `BackendName` binding (`TG-AUD-017`).
        let binding_key = SecretBindingKey::of(secret_ref);
        let registered_backend = self.secret_backend_bindings.get(&binding_key);
        let ref_bound_backend = secret_ref.bound_backend();
        if let Some(bound) = ref_bound_backend
            && bound != request.target_backend
        {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::SecretBackendMismatch,
            };
        }
        if let Some(bound) = registered_backend
            && bound != request.target_backend
        {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::SecretBackendMismatch,
            };
        }
        if self.strict_backend_binding
            && ref_bound_backend.is_none()
            && registered_backend.is_none()
        {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::SecretBackendMismatch,
            };
        }

        // 3c. Enforce per-call server-derived approval digest `H` and fail-closed
        //     require-only approval routes (`NTG-SWARM-002`, `CCA-005`).
        let route_key = (request.target_backend.clone(), binding_key);
        let pinned_digest = self.route_approval_digests.get(&route_key).copied();
        let pinned_action = self.route_approval_actions.get(&route_key).copied();

        // If the route was bound to a specific action digest and the call carries
        // a different action digest, refuse immediately (`CCA-005`).
        if let (Some(expected_action), Some(req_action)) = (pinned_action, request.action_digest)
            && req_action != expected_action
        {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
            };
        }

        let recomputed_digest = match (request.action_digest, self.approval_hasher) {
            (Some(action_digest), Some(hasher)) => Some(compute_call_approval_digest(
                secret_ref.tenant_id(),
                request.target_backend,
                secret_ref,
                &action_digest,
                hasher,
            )),
            _ => None,
        };

        // If both a route pin and a per-call recomputation exist, they MUST agree.
        if let (Some(pinned), Some(recomputed)) = (pinned_digest, recomputed_digest)
            && pinned != recomputed
        {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
            };
        }

        let server_derived_digest = recomputed_digest.or(pinned_digest);
        let effective_expected_digest = if let Some(server_digest) = server_derived_digest {
            if let Some(caller_digest) = request.required_approval_digest
                && caller_digest != server_digest
            {
                return ReleaseOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
                };
            }
            Some(server_digest)
        } else if self.approval_required_routes.contains(&route_key) {
            // Require-only route with neither a pinned digest nor server-side
            // per-call recomputation MUST fail closed rather than echoing a
            // caller-supplied `required_approval_digest` (`CCA-005`).
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
            };
        } else {
            request.required_approval_digest
        };

        if let Some(expected_digest) = effective_expected_digest
            && proof.approval_digest() != Some(expected_digest)
        {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
            };
        }

        // 3d. Track single-use consumption of approved delegation tokens (and all
        //     delegation tokens when `single_use_delegation_tokens` is enabled)
        //     before contacting the external vault (`CCA-005`).
        let consume_delegation_token = match proof {
            ReleaseProof::DelegationToken(tok) => {
                tok.approval_digest.is_some()
                    || effective_expected_digest.is_some()
                    || self.single_use_delegation_tokens
            }
            ReleaseProof::CallHandle(_) => false,
        };
        if consume_delegation_token && let ReleaseProof::DelegationToken(tok) = proof {
            match self.replay_store.check_fresh(
                ProofReplayKind::DelegationToken,
                &tok.tenant_id,
                &tok.token_id,
                now,
            ) {
                ReplayCheck::Fresh => {}
                ReplayCheck::AlreadyConsumed => {
                    return ReleaseOutcome::Denied {
                        http_status: 401,
                        reason: Reason::InvalidToken,
                        detail: VaultDenyReason::ConsumedDelegationToken,
                    };
                }
                ReplayCheck::Unavailable => {
                    return ReleaseOutcome::Outage(VaultOutage {
                        http_status: 503,
                        retry_after_secs: DEFAULT_VAULT_RETRY_AFTER_SECS,
                        reason: Reason::DependencyUnavailable,
                        detail: VaultError::ReplayCacheFull,
                    });
                }
            }
        }

        // 4. Call external vault with strict 250 ms monotonic deadline (`DEP-120`, `TG-AUD-057`).
        let started = Instant::now();
        let live_res = match vault.fetch_short_lived_credential(secret_ref, VAULT_DEADLINE) {
            Ok(mut raw) if raw.elapsed.max(started.elapsed()) <= VAULT_DEADLINE => {
                EgressCredential::new(
                    &raw.header_name,
                    &raw.header_prefix,
                    std::mem::take(&mut raw.secret),
                    raw.kind,
                    raw.expires_at,
                    now,
                    self.max_credential_ttl,
                )
                .map(|mut cred| {
                    if request.route_kind == RouteKind::ToolBackend {
                        cred.clamp_expiry(proof.expires_at());
                    }
                    cred
                })
                .map_err(VaultError::NonCompliantCredential)
            }
            Ok(_) => Err(VaultError::Timeout),
            Err(err) => Err(err),
        };

        match live_res {
            Ok(cred) => {
                if let Err(err) = self.record_proof_consumed(proof, consume_delegation_token, now) {
                    return ReleaseOutcome::Outage(VaultOutage {
                        http_status: 503,
                        retry_after_secs: DEFAULT_VAULT_RETRY_AFTER_SECS,
                        reason: Reason::DependencyUnavailable,
                        detail: err,
                    });
                }
                // Only model routes record a single 60-second outage lease (`DEP-122`).
                if request.route_kind == RouteKind::ModelProvider {
                    let max_lease_end = now.plus(MODEL_ROUTE_OUTAGE_LEASE);
                    let lease_expires_at = UnixMillis(cred.expires_at().0.min(max_lease_end.0));
                    let lease_cred = cred.clone_for_model_lease(cred.expires_at());
                    self.store_model_lease(
                        secret_ref.clone(),
                        ModelLeaseEntry {
                            issued_at: now,
                            credential: lease_cred,
                            lease_expires_at,
                        },
                    );
                }
                ReleaseOutcome::Released {
                    credential: cred,
                    served_from_model_lease: false,
                }
            }
            Err(err) => {
                // 5. Outage handling:
                //    - Tool routes ALWAYS fail closed 503 (`DEP-121`).
                //    - Model routes continue on ONE existing 60-second lease
                //      ONLY while `now <= lease_expires_at` (`DEP-122`).
                if matches!(
                    err,
                    VaultError::SecretNotFound | VaultError::NonCompliantCredential(_)
                ) {
                    self.model_leases.remove(secret_ref);
                }
                if request.route_kind == RouteKind::ModelProvider
                    && matches!(err, VaultError::Unavailable | VaultError::Timeout)
                {
                    let lease_hit = self.model_leases.get(secret_ref).and_then(|entry| {
                        if entry.issued_at <= now
                            && now <= entry.lease_expires_at
                            && now < entry.credential.expires_at()
                        {
                            Some(
                                entry
                                    .credential
                                    .clone_for_model_lease(entry.lease_expires_at),
                            )
                        } else {
                            None
                        }
                    });
                    if let Some(cred) = lease_hit {
                        if let Err(record_err) =
                            self.record_proof_consumed(proof, consume_delegation_token, now)
                        {
                            return ReleaseOutcome::Outage(VaultOutage {
                                http_status: 503,
                                retry_after_secs: DEFAULT_VAULT_RETRY_AFTER_SECS,
                                reason: Reason::DependencyUnavailable,
                                detail: record_err,
                            });
                        }
                        return ReleaseOutcome::Released {
                            credential: cred,
                            served_from_model_lease: true,
                        };
                    }
                    // Discard the lease after a rollback or expiration.
                    self.model_leases.remove(secret_ref);
                }

                ReleaseOutcome::Outage(VaultOutage {
                    http_status: 503,
                    retry_after_secs: DEFAULT_VAULT_RETRY_AFTER_SECS,
                    reason: Reason::DependencyUnavailable,
                    detail: err,
                })
            }
        }
    }

    /// Releases a credential ONLY when presented with a cryptographically sealed
    /// [`VerifiedReleaseProof`] (`F101-3`, `TG-AUD-019`).
    pub fn release_for_egress_verified(
        &mut self,
        request: &VerifiedCredentialReleaseRequest<'_>,
        vault: &mut dyn ExternalVaultPort,
        now: UnixMillis,
    ) -> ReleaseOutcome {
        let raw_req = CredentialReleaseRequest {
            caller_role: request.caller_role,
            route_kind: request.route_kind,
            target_backend: request.target_backend,
            requires_brokered_credential: request.requires_brokered_credential,
            secret_ref: request.secret_ref,
            proof: request.proof.map(VerifiedReleaseProof::as_proof),
            required_approval_digest: request.required_approval_digest,
            action_digest: request.action_digest,
        };
        self.release_for_egress(&raw_req, vault, now)
    }

    fn record_proof_consumed(
        &mut self,
        proof: &ReleaseProof,
        consume_delegation_token: bool,
        now: UnixMillis,
    ) -> Result<(), VaultError> {
        match proof {
            ReleaseProof::CallHandle(handle) => self.replay_store.record_consumed(
                ProofReplayKind::CallHandle,
                &handle.tenant_id,
                &handle.handle_id,
                handle.expires_at,
                now,
            ),
            ReleaseProof::DelegationToken(tok) if consume_delegation_token => {
                self.replay_store.record_consumed(
                    ProofReplayKind::DelegationToken,
                    &tok.tenant_id,
                    &tok.token_id,
                    tok.expires_at,
                    now,
                )
            }
            ReleaseProof::DelegationToken(_) => Ok(()),
        }
    }

    fn store_model_lease(&mut self, key: VaultSecretRef, entry: ModelLeaseEntry) {
        if self.model_leases.len() >= MAX_MODEL_LEASES
            && !self.model_leases.contains_key(&key)
            && let Some(oldest) = self
                .model_leases
                .iter()
                .min_by_key(|(_, v)| v.lease_expires_at)
                .map(|(k, _)| k.clone())
        {
            self.model_leases.remove(&oldest);
        }
        self.model_leases.insert(key, entry);
    }
}

/// Stored entry inside [`InMemoryExternalVault`] for deterministic testing.
#[derive(Clone)]
pub struct StoredVaultSecret {
    /// Outbound HTTP header name.
    pub header_name: String,
    /// Outbound HTTP header prefix.
    pub header_prefix: String,
    /// Secret value to release.
    pub secret: String,
    /// Credential kind.
    pub kind: CredentialKind,
    /// Expiration timestamp.
    pub expires_at: UnixMillis,
}

impl Drop for StoredVaultSecret {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for StoredVaultSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredVaultSecret")
            .field("header_name", &self.header_name)
            .field("header_prefix", &self.header_prefix)
            .field("secret", &"<redacted>")
            .field("kind", &self.kind)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Deterministic in-memory external vault adapter for testing HashiCorp Vault,
/// AWS Secrets Manager, and GCP Secret Manager integration contracts (`RMP-058`).
#[derive(Debug, Clone, Default)]
pub struct InMemoryExternalVault {
    secrets: BTreeMap<VaultSecretRef, StoredVaultSecret>,
    /// Simulated call latency (`DEP-120`).
    pub simulated_latency: Duration,
    /// Forced failure to simulate vault outage (`DEP-121`, `DEP-122`).
    pub forced_error: Option<VaultError>,
    /// Total live calls received (verifies uncredentialed / denied calls never hit the vault).
    pub fetch_count: usize,
}

impl InMemoryExternalVault {
    /// Creates an empty test vault with 10 ms simulated latency.
    #[must_use]
    pub fn new() -> Self {
        Self {
            secrets: BTreeMap::new(),
            simulated_latency: Duration::from_millis(10),
            forced_error: None,
            fetch_count: 0,
        }
    }

    /// Inserts a secret under `secret_ref`.
    pub fn insert(&mut self, secret_ref: VaultSecretRef, entry: StoredVaultSecret) {
        self.secrets.insert(secret_ref, entry);
    }
}

impl ExternalVaultPort for InMemoryExternalVault {
    fn fetch_short_lived_credential(
        &mut self,
        secret_ref: &VaultSecretRef,
        _deadline: Duration,
    ) -> Result<RawVaultReply, VaultError> {
        self.fetch_count = self.fetch_count.saturating_add(1);
        if let Some(err) = self.forced_error.clone() {
            return Err(err);
        }
        let Some(entry) = self.secrets.get(secret_ref) else {
            return Err(VaultError::SecretNotFound);
        };
        Ok(RawVaultReply {
            header_name: entry.header_name.clone(),
            header_prefix: entry.header_prefix.clone(),
            secret: entry.secret.clone(),
            kind: entry.kind,
            expires_at: entry.expires_at,
            elapsed: self.simulated_latency,
        })
    }
}
