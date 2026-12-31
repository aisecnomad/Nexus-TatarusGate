//! External vault credential broker enforcing egress-only release
//! (`PRIN-133`, `ARCH-071`, `ARCH-072`, `ARCH-176..179`, `RMP-058`),
//! strict 250 ms call-path deadline (`DEP-120`), fail-closed HTTP `503` +
//! `Retry-After` on tool-route outages (`DEP-121`), and a single 60-second
//! provider lease continuation for model routes only (`DEP-122`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, Instant};

use tatarus_core::limits::{delegation::TOKEN_MAX_TTL, freshness::MAX_CLOCK_SKEW};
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

/// Maximum number of model-route leases held in memory across all caller roles.
pub const MAX_MODEL_LEASES: usize = 4_096;

/// Maximum number of redeemed single-use proofs (call handles and approval-bound
/// delegation tokens) tracked in memory (`NTG-SWARM-002`).
///
/// A live entry is never evicted to make room: once this many unexpired
/// proofs are tracked, redemptions of new proofs fail closed with a retryable
/// `503` until an entry expires (`CCA-005`, `CCA-015`). The tracker is
/// per-process; persistence across restarts and replicas is a `TG-AUD-019` limit.
pub const MAX_TRACKED_CALL_HANDLES: usize = 16_384;

/// Maximum number of tracked single-use proofs that belong to one tenant: half
/// of [`MAX_TRACKED_CALL_HANDLES`], so that one tenant's redemptions cannot fill
/// the tracker every tenant's redemptions share. A tenant at its share gets the
/// same retryable `503` as a full tracker (`CCA-015`).
pub const MAX_TRACKED_PER_TENANT: usize = MAX_TRACKED_CALL_HANDLES / 2;

/// Longest remaining life a single-use proof may claim when it is redeemed: the
/// mint bound of every token the Token Service issues ([`TOKEN_MAX_TTL`], 60 s)
/// plus the cluster's clock-skew allowance. The tracker holds a redeemed proof
/// until it expires, so a proof claiming a longer life would hold a tracker
/// entry that long; it is refused instead (`CCA-015`).
pub const MAX_SINGLE_USE_PROOF_LIFETIME: Duration = TOKEN_MAX_TTL.saturating_add(MAX_CLOCK_SKEW);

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
    /// Derive from the authenticated peer via [`CallerRole::from_authenticated_egress`].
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
    /// Optional caller assertion of the approval digest `H` the proof must
    /// carry. It can only tighten a release: on a route registered through
    /// [`VaultBroker::require_approval_for_route`] or
    /// [`VaultBroker::bind_route_approval_digest`] it is never the expected
    /// value and must equal the digest the broker recomputes (`CCA-005`).
    pub required_approval_digest: Option<Sha256Digest>,
    /// Digest of the concrete action (method, resource and arguments) this
    /// release serves. On a route that requires approval the broker recomputes
    /// `H` per call from this value with [`compute_call_approval_digest`] and
    /// refuses the release when it is absent (`CCA-005`, `NTG-SWARM-002`).
    ///
    /// The egress gateway must compute this digest from the outbound request
    /// it is about to forward and never copy it from caller or agent input:
    /// the broker can recompute `H` from the value it is given but cannot
    /// check that the value describes the request actually sent.
    pub action_digest: Option<Sha256Digest>,
}

/// Request sent by the egress boundary to [`VaultBroker::release_for_egress_verified`]
/// using a sealed [`VerifiedReleaseProof`] (`F101-3`, `TG-AUD-019`).
#[derive(Debug, Clone)]
pub struct VerifiedCredentialReleaseRequest<'a> {
    /// Derive from the authenticated peer via [`CallerRole::from_authenticated_egress`].
    pub caller_role: CallerRole,
    /// Tool backend vs model provider route (`DEP-121`, `DEP-122`).
    pub route_kind: RouteKind,
    /// Target backend receiving the outbound call.
    pub target_backend: &'a BackendName,
    /// Whether this target needs a brokered third-party credential (`ARCH-179`).
    pub requires_brokered_credential: bool,
    /// External vault secret reference (present when `requires_brokered_credential`).
    pub secret_ref: Option<&'a VaultSecretRef>,
    /// Sealed authorization proof produced by a [`crate::ReleaseProofVerifier`].
    pub proof: Option<&'a VerifiedReleaseProof>,
    /// Optional caller assertion of the approval digest `H` the proof must carry.
    pub required_approval_digest: Option<Sha256Digest>,
    /// Digest of the concrete action this release serves (`CCA-005`, `NTG-SWARM-002`).
    pub action_digest: Option<Sha256Digest>,
}

/// SHA-256 provider the broker uses to recompute approval digests `H` per call
/// (e.g. `tatarus_crypto::sha256`). Not configuring one makes every route that
/// requires approval fail closed (`CCA-005`).
pub type ApprovalHasher = fn(&[u8]) -> Sha256Digest;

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
    /// The single-use proof tracker (call handles and approval-bound delegation
    /// tokens) holds its maximum number of live entries, so a new proof cannot
    /// be redeemed without forgetting one that is still valid (`NTG-SWARM-002`,
    /// `TG-AUD-019`). Fails closed; retry after an entry expires.
    #[error("consumed single-use proof tracker is full")]
    CallHandleTrackerFull,
    /// The proof's tenant already holds [`MAX_TRACKED_PER_TENANT`] live entries in
    /// the single-use proof tracker. Fails closed; retry after an entry expires
    /// (`CCA-015`).
    #[error("tenant's share of the consumed single-use proof tracker is full")]
    TenantTrackerShareFull,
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
    /// Presented delegation token or call handle is expired (`ARCH-176`).
    ExpiredProof,
    /// Presented delegation token or call handle is revoked (`ARCH-176`).
    RevokedProof,
    /// Single-use call handle was already redeemed (`ARCH-176`).
    ConsumedCallHandle,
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
    /// Presented proof is structurally invalid, e.g. a call-handle or
    /// delegation-token identifier that is empty or longer than [`crate::MAX_REF_LEN`]
    /// (`CCA-015`).
    MalformedProof,
    /// Approval-bound delegation token was already redeemed (`CCA-005`).
    ConsumedDelegationToken,
    /// A single-use proof claims a remaining life longer than
    /// [`MAX_SINGLE_USE_PROOF_LIFETIME`], which no proof the Token Service mints
    /// has (`CCA-015`).
    ProofOutlivesMintBound,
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

/// Which single-use proof family a tracker entry belongs to, so a handle
/// identifier and a token identifier can never shadow one another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SingleUseKind {
    CallHandle,
    DelegationToken,
}

type SingleUseKey = (SingleUseKind, String, String);

/// Tracker key, identifier and expiry for a proof that may be redeemed once:
/// every call handle, and every delegation token carrying an approval digest
/// (`CCA-005`, `CCA-015`).
fn single_use_entry(proof: &ReleaseProof) -> Option<(SingleUseKey, UnixMillis)> {
    match proof {
        ReleaseProof::CallHandle(h) => Some((
            (
                SingleUseKind::CallHandle,
                h.tenant_id.clone(),
                h.handle_id.clone(),
            ),
            h.expires_at,
        )),
        ReleaseProof::DelegationToken(t) if t.approval_digest.is_some() => Some((
            (
                SingleUseKind::DelegationToken,
                t.tenant_id.clone(),
                t.token_id.clone(),
            ),
            t.expires_at,
        )),
        ReleaseProof::DelegationToken(_) => None,
    }
}

/// Gives one tracker entry back to `tenant`'s share, forgetting a tenant that
/// holds none.
fn release_tenant_entry(per_tenant: &mut BTreeMap<String, usize>, tenant: &str) {
    if let Some(held) = per_tenant.get_mut(tenant) {
        *held = held.saturating_sub(1);
        if *held == 0 {
            per_tenant.remove(tenant);
        }
    }
}

struct ModelLeaseEntry {
    issued_at: UnixMillis,
    credential: EgressCredential,
    lease_expires_at: UnixMillis,
}

/// Each boundary role holds its own lease for a backend and grant. A successful
/// gateway refresh must not replace a sidecar's credential or extend its lease.
/// Different backends stay separate even when they name the same secret (`TG-AUD-017`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ModelLeaseKey {
    backend: BackendName,
    secret: VaultSecretRef,
    caller_role: CallerRole,
}

impl ModelLeaseKey {
    fn new(request: &CredentialReleaseRequest<'_>, secret: &VaultSecretRef) -> Self {
        Self {
            backend: request.target_backend.clone(),
            secret: secret.clone(),
            caller_role: request.caller_role,
        }
    }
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

/// Reservation returned by [`VaultBroker::begin_release_verified`] so the
/// caller can release any broker lock before calling [`ExternalVaultPort`],
/// then finalize via [`VaultBroker::finish_release`] or release the slot via
/// [`VaultBroker::abort_release`].
#[derive(Debug)]
pub struct PendingVaultRelease {
    single_use: Option<(SingleUseKey, UnixMillis)>,
    route_kind: RouteKind,
    target_backend: BackendName,
    secret_ref: VaultSecretRef,
    lease_key: ModelLeaseKey,
    proof_expires_at: UnixMillis,
    now: UnixMillis,
    tracker_now: UnixMillis,
    allow_model_lease: bool,
    started: Instant,
}

impl PendingVaultRelease {
    /// Returns the validated secret reference to fetch from the external vault.
    #[must_use]
    pub const fn secret_ref(&self) -> &VaultSecretRef {
        &self.secret_ref
    }

    /// Returns the proof expiry timestamp bounding tool-route credential TTLs.
    #[must_use]
    pub const fn proof_expires_at(&self) -> UnixMillis {
        self.proof_expires_at
    }
}

/// Egress credential broker coordinating external vault adapters (`PRIN-133`,
/// `ARCH-071`, `ARCH-072`, `ARCH-176..179`, `DEP-120..122`, `RMP-058`).
pub struct VaultBroker {
    max_credential_ttl: Duration,
    model_leases: BTreeMap<ModelLeaseKey, ModelLeaseEntry>,
    secret_backend_bindings: BTreeMap<SecretBindingKey, BackendName>,
    strict_backend_binding: bool,
    approval_required_routes: BTreeSet<(BackendName, SecretBindingKey)>,
    route_approval_digests: BTreeMap<(BackendName, SecretBindingKey), Sha256Digest>,
    consumed_single_use: BTreeMap<SingleUseKey, UnixMillis>,
    /// Single-use proofs currently reserved while an external vault fetch is
    /// running without holding the broker lock. Counts toward total and
    /// per-tenant capacity and blocks concurrent replay until finished,
    /// aborted, or expired.
    in_flight_single_use: BTreeMap<SingleUseKey, UnixMillis>,
    tracked_per_tenant: BTreeMap<String, usize>,
    /// The latest `now` of any release that reached the single-use tracker. The
    /// tracker reads time through it, so a caller whose clock reads earlier than
    /// a previous call's cannot bring back an evicted proof, and an entry is
    /// evicted only once this clock has passed its expiry (`CCA-015`).
    tracker_clock: UnixMillis,
    approval_hasher: Option<ApprovalHasher>,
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
            strict_backend_binding: true,
            approval_required_routes: BTreeSet::new(),
            route_approval_digests: BTreeMap::new(),
            consumed_single_use: BTreeMap::new(),
            in_flight_single_use: BTreeMap::new(),
            tracked_per_tenant: BTreeMap::new(),
            tracker_clock: UnixMillis::EPOCH,
            approval_hasher: None,
        }
    }

    /// Installs the SHA-256 provider used to recompute the approval digest `H`
    /// on every release over a route that requires approval. Without one such
    /// routes deny every release (`CCA-005`, `NTG-SWARM-002`).
    #[must_use]
    pub const fn with_approval_hasher(mut self, hasher: ApprovalHasher) -> Self {
        self.approval_hasher = Some(hasher);
        self
    }

    /// Requires every released [`VaultSecretRef`] to have an explicit backend
    /// binding registered via [`Self::bind_secret_to_backend`] or
    /// [`VaultSecretRef::with_bound_backend`] (`TG-AUD-017`).
    ///
    /// This is the default. `false` is the explicit opt-out for a caller that
    /// has not registered bindings yet and accepts the confused-deputy risk.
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
    /// digest `H` on every release (`NTG-SWARM-002`). The broker recomputes `H`
    /// from [`CredentialReleaseRequest::action_digest`] per call, so a caller
    /// can neither omit nor echo the expected value (`CCA-005`).
    pub fn require_approval_for_route(
        &mut self,
        backend: BackendName,
        secret_ref: &VaultSecretRef,
    ) {
        self.approval_required_routes
            .insert((backend, SecretBindingKey::of(secret_ref)));
    }

    /// Pins a server-derived approval digest `H` for `(backend, secret_ref)`
    /// (`NTG-SWARM-002`). The pin restricts the route to the one action it was
    /// derived from: every release must also recompute `H` from its own action
    /// digest and match the pin (`CCA-005`).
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
    /// (`NTG-SWARM-002`).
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
        self.bind_route_approval_digest(backend, secret_ref, expected);
        expected
    }

    /// Configured short-lived credential ceiling (`<= 15 minutes`).
    #[must_use]
    pub const fn max_credential_ttl(&self) -> Duration {
        self.max_credential_ttl
    }

    /// Evaluates a sealed [`VerifiedCredentialReleaseRequest`] (requiring a
    /// [`VerifiedReleaseProof`] minted by a [`crate::ReleaseProofVerifier`]) and
    /// releases a short-lived third-party credential strictly for egress injection
    /// at explicit timestamp `now` (`F101-3`, `TG-AUD-019`).
    pub fn release_for_egress_verified(
        &mut self,
        request: &VerifiedCredentialReleaseRequest<'_>,
        vault: &mut dyn ExternalVaultPort,
        now: UnixMillis,
    ) -> ReleaseOutcome {
        self.release_verified_with_model_lease(request, vault, now, true)
    }

    pub(crate) fn release_verified_with_model_lease(
        &mut self,
        request: &VerifiedCredentialReleaseRequest<'_>,
        vault: &mut dyn ExternalVaultPort,
        now: UnixMillis,
        allow_model_lease: bool,
    ) -> ReleaseOutcome {
        let inner_request = CredentialReleaseRequest {
            caller_role: request.caller_role,
            route_kind: request.route_kind,
            target_backend: request.target_backend,
            requires_brokered_credential: request.requires_brokered_credential,
            secret_ref: request.secret_ref,
            proof: request.proof.map(VerifiedReleaseProof::as_proof),
            required_approval_digest: request.required_approval_digest,
            action_digest: request.action_digest,
        };
        self.release_with_model_lease(&inner_request, vault, now, allow_model_lease)
    }

    /// Evaluates authorization proofs and releases a short-lived third-party
    /// credential strictly for egress injection at explicit timestamp `now`.
    pub fn release_for_egress(
        &mut self,
        request: &CredentialReleaseRequest<'_>,
        vault: &mut dyn ExternalVaultPort,
        now: UnixMillis,
    ) -> ReleaseOutcome {
        self.release_with_model_lease(request, vault, now, true)
    }

    /// Validates all authorization, binding, approval, and single-use tracker
    /// invariants without performing external vault I/O. Returns a
    /// [`PendingVaultRelease`] reservation so callers may drop any broker lock
    /// before calling [`ExternalVaultPort::fetch_short_lived_credential`], then
    /// complete via [`Self::finish_release`] or cancel via
    /// [`Self::abort_release`].
    ///
    /// # Errors
    /// Returns [`ReleaseOutcome::Denied`], [`ReleaseOutcome::Outage`], or
    /// [`ReleaseOutcome::NotRequired`] when release cannot proceed.
    pub fn begin_release_verified(
        &mut self,
        request: &VerifiedCredentialReleaseRequest<'_>,
        now: UnixMillis,
    ) -> Result<PendingVaultRelease, ReleaseOutcome> {
        let inner_request = CredentialReleaseRequest {
            caller_role: request.caller_role,
            route_kind: request.route_kind,
            target_backend: request.target_backend,
            requires_brokered_credential: request.requires_brokered_credential,
            secret_ref: request.secret_ref,
            proof: request.proof.map(VerifiedReleaseProof::as_proof),
            required_approval_digest: request.required_approval_digest,
            action_digest: request.action_digest,
        };
        self.begin_release_internal(&inner_request, now, true)
    }

    fn begin_release_internal(
        &mut self,
        request: &CredentialReleaseRequest<'_>,
        now: UnixMillis,
        allow_model_lease: bool,
    ) -> Result<PendingVaultRelease, ReleaseOutcome> {
        // 1. Direct agent read is ALWAYS forbidden (`PRIN-133`, `ARCH-072`).
        if !request.caller_role.may_release() {
            return Err(ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::DirectAgentReadForbidden,
            });
        }

        // 2. Uncredentialed route makes zero vault calls (`ARCH-179`).
        if !request.requires_brokered_credential {
            return Err(ReleaseOutcome::NotRequired);
        }

        let Some(secret_ref) = request.secret_ref else {
            return Err(ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyError,
                detail: VaultDenyReason::MissingSecretRef,
            });
        };

        // 3. Validate delegation token or call handle (`ARCH-176`).
        let Some(proof) = request.proof else {
            return Err(ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: VaultDenyReason::MissingProof,
            });
        };
        if proof.is_revoked() {
            return Err(ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::Revoked,
                detail: VaultDenyReason::RevokedProof,
            });
        }
        if now.0 >= proof.expires_at().0 {
            return Err(ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: VaultDenyReason::ExpiredProof,
            });
        }
        let proof_id = match proof {
            ReleaseProof::CallHandle(handle) => handle.handle_id.as_str(),
            ReleaseProof::DelegationToken(token) => token.token_id.as_str(),
        };
        if !is_valid_proof_id(proof_id) {
            return Err(ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyError,
                detail: VaultDenyReason::MalformedProof,
            });
        }
        let single_use = single_use_entry(proof);
        // The tracker's time never runs backwards: an entry evicted at a later
        // `now` must not be redeemable again at an earlier one (`CCA-015`).
        self.tracker_clock = UnixMillis(self.tracker_clock.0.max(now.0));
        let tracker_now = self.tracker_clock;
        if let Some((_, expires_at)) = &single_use {
            if tracker_now.0 >= expires_at.0 {
                return Err(ReleaseOutcome::Denied {
                    http_status: 401,
                    reason: Reason::InvalidToken,
                    detail: VaultDenyReason::ExpiredProof,
                });
            }
            if expires_at.0 > tracker_now.plus(MAX_SINGLE_USE_PROOF_LIFETIME).0 {
                return Err(ReleaseOutcome::Denied {
                    http_status: 401,
                    reason: Reason::InvalidToken,
                    detail: VaultDenyReason::ProofOutlivesMintBound,
                });
            }
        }
        self.evict_expired_single_use(tracker_now);
        if let Some((key, _)) = &single_use {
            let handle_flagged = matches!(
                proof,
                ReleaseProof::CallHandle(handle) if handle.already_consumed
            );
            let already_consumed = self
                .consumed_single_use
                .get(key)
                .is_some_and(|exp| exp.0 > tracker_now.0);
            let already_in_flight = self
                .in_flight_single_use
                .get(key)
                .is_some_and(|exp| exp.0 > tracker_now.0);
            if handle_flagged || already_consumed || already_in_flight {
                return Err(ReleaseOutcome::Denied {
                    http_status: 401,
                    reason: Reason::InvalidToken,
                    detail: match key.0 {
                        SingleUseKind::CallHandle => VaultDenyReason::ConsumedCallHandle,
                        SingleUseKind::DelegationToken => VaultDenyReason::ConsumedDelegationToken,
                    },
                });
            }
        }
        if proof.target_backend() != request.target_backend {
            return Err(ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::AudienceMismatch,
            });
        }
        if proof.tenant_id() != secret_ref.tenant_id() {
            return Err(ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::TenantMismatch,
            });
        }

        // 3b. Enforce `VaultSecretRef` -> `BackendName` binding (`TG-AUD-017`).
        let binding_key = SecretBindingKey::of(secret_ref);
        let registered_backend = self.secret_backend_bindings.get(&binding_key);
        let ref_bound_backend = secret_ref.bound_backend();
        if let Some(bound) = ref_bound_backend
            && bound != request.target_backend
        {
            return Err(ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::SecretBackendMismatch,
            });
        }
        if let Some(bound) = registered_backend
            && bound != request.target_backend
        {
            return Err(ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::SecretBackendMismatch,
            });
        }
        if self.strict_backend_binding
            && ref_bound_backend.is_none()
            && registered_backend.is_none()
        {
            return Err(ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::SecretBackendMismatch,
            });
        }

        // 3c. Enforce server-side approval policy (`NTG-SWARM-002`, `CCA-005`).
        //     On an approval-required route the broker recomputes `H` from this
        //     call's own action digest: a caller echo is never the expected
        //     value, and a pinned digest only admits the action it was derived from.
        let route_key = (request.target_backend.clone(), binding_key);
        let pinned_digest = self.route_approval_digests.get(&route_key).copied();
        let approval_required =
            pinned_digest.is_some() || self.approval_required_routes.contains(&route_key);
        let expected_digest = if approval_required {
            let (Some(hasher), Some(action_digest)) =
                (self.approval_hasher, request.action_digest.as_ref())
            else {
                return Err(ReleaseOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
                });
            };
            let recomputed = compute_call_approval_digest(
                secret_ref.tenant_id(),
                request.target_backend,
                secret_ref,
                action_digest,
                hasher,
            );
            if pinned_digest.is_some_and(|pinned| pinned != recomputed)
                || request
                    .required_approval_digest
                    .is_some_and(|echo| echo != recomputed)
            {
                return Err(ReleaseOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
                });
            }
            Some(recomputed)
        } else {
            request.required_approval_digest
        };

        if let Some(expected_digest) = expected_digest
            && proof.approval_digest() != Some(expected_digest)
        {
            return Err(ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
            });
        }

        // 3d. A new single-use proof cannot be tracked once the tracker, or its
        //     tenant's share of it, is full of live entries: fail closed rather
        //     than forget a redeemed proof (`CCA-015`).
        if let Some((key, _)) = &single_use
            && let Some(full) = self.single_use_tracker_refusal_for(key)
        {
            return Err(ReleaseOutcome::Outage(VaultOutage {
                http_status: 503,
                retry_after_secs: DEFAULT_VAULT_RETRY_AFTER_SECS,
                reason: Reason::DependencyUnavailable,
                detail: full,
            }));
        }

        if let Some((key, expires_at)) = &single_use {
            let tenant = key.1.clone();
            if self
                .in_flight_single_use
                .insert(key.clone(), *expires_at)
                .is_none()
            {
                let held = self.tracked_per_tenant.entry(tenant).or_insert(0);
                *held = held.saturating_add(1);
            }
        }

        Ok(PendingVaultRelease {
            single_use,
            route_kind: request.route_kind,
            target_backend: request.target_backend.clone(),
            secret_ref: secret_ref.clone(),
            lease_key: ModelLeaseKey::new(request, secret_ref),
            proof_expires_at: proof.expires_at(),
            now,
            tracker_now,
            allow_model_lease,
            started: Instant::now(),
        })
    }

    /// Completes a [`PendingVaultRelease`] after the caller finishes
    /// [`ExternalVaultPort::fetch_short_lived_credential`] without holding the
    /// broker lock.
    pub fn finish_release(
        &mut self,
        pending: PendingVaultRelease,
        raw_reply: Result<RawVaultReply, VaultError>,
        finish_now: UnixMillis,
    ) -> ReleaseOutcome {
        let PendingVaultRelease {
            single_use,
            route_kind,
            target_backend,
            secret_ref,
            lease_key,
            proof_expires_at,
            now,
            tracker_now,
            allow_model_lease,
            started,
        } = pending;
        let effective_now = UnixMillis(finish_now.0.max(now.0));
        let proof_expired = effective_now >= proof_expires_at;
        // 4. Enforce strict 250 ms monotonic deadline and credential compliance
        //    (`DEP-120`, `TG-AUD-057`, `ARCH-177`).
        let live_res = match raw_reply {
            Ok(mut raw) if raw.elapsed.max(started.elapsed()) <= VAULT_DEADLINE => {
                EgressCredential::new(
                    &raw.header_name,
                    &raw.header_prefix,
                    std::mem::take(&mut raw.secret),
                    raw.kind,
                    raw.expires_at,
                    effective_now,
                    self.max_credential_ttl,
                )
                .map(|mut cred| {
                    if route_kind == RouteKind::ToolBackend || !allow_model_lease {
                        cred.clamp_expiry(proof_expires_at);
                    }
                    cred
                })
                .map_err(VaultError::NonCompliantCredential)
            }
            Ok(_) => Err(VaultError::Timeout),
            Err(err) => Err(err),
        };

        self.tracker_clock =
            UnixMillis(self.tracker_clock.0.max(tracker_now.0).max(effective_now.0));
        let finalize_now = self.tracker_clock;

        if let Err(ref err) = live_res
            && matches!(
                err,
                VaultError::SecretNotFound | VaultError::NonCompliantCredential(_)
            )
        {
            // A missing or invalid grant invalidates every role's lease even if the proof expired.
            self.model_leases
                .retain(|key, _| key.backend != target_backend || key.secret != secret_ref);
        }

        if proof_expired {
            self.release_in_flight_proof(single_use);
            let detail = match live_res {
                Err(err @ (VaultError::SecretNotFound | VaultError::NonCompliantCredential(_))) => {
                    err
                }
                _ => VaultError::Timeout,
            };
            return ReleaseOutcome::Outage(VaultOutage {
                http_status: 503,
                retry_after_secs: DEFAULT_VAULT_RETRY_AFTER_SECS,
                reason: Reason::DependencyUnavailable,
                detail,
            });
        }

        match live_res {
            Ok(cred) => {
                self.promote_in_flight_proof(single_use, finalize_now);
                // Only model routes record a single 60-second outage lease (`DEP-122`).
                // Anchor `issued_at` and the 60-second ceiling at fetch start (`now`)
                // so slow fetches never extend the lease and concurrent requests never
                // see an `issued_at` in the future, while expiry checks below use
                // post-fetch `effective_now`.
                if allow_model_lease && route_kind == RouteKind::ModelProvider {
                    let max_lease_end = now.plus(MODEL_ROUTE_OUTAGE_LEASE);
                    let lease_expires_at = UnixMillis(cred.expires_at().0.min(max_lease_end.0));
                    let lease_cred = cred.clone_for_model_lease(cred.expires_at());
                    self.store_model_lease(
                        lease_key,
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
                //      ONLY while `effective_now <= lease_expires_at` (`DEP-122`)
                //      and the call proof has not expired.
                if allow_model_lease
                    && route_kind == RouteKind::ModelProvider
                    && effective_now < proof_expires_at
                    && matches!(err, VaultError::Unavailable | VaultError::Timeout)
                    && let Some(entry) = self.model_leases.get(&lease_key)
                {
                    if effective_now < entry.issued_at
                        || effective_now > entry.lease_expires_at
                        || effective_now >= entry.credential.expires_at()
                    {
                        self.model_leases.remove(&lease_key);
                    } else {
                        let credential = entry
                            .credential
                            .clone_for_model_lease(entry.lease_expires_at);
                        self.promote_in_flight_proof(single_use, finalize_now);
                        return ReleaseOutcome::Released {
                            credential,
                            served_from_model_lease: true,
                        };
                    }
                }
                self.release_in_flight_proof(single_use);
                ReleaseOutcome::Outage(VaultOutage {
                    http_status: 503,
                    retry_after_secs: DEFAULT_VAULT_RETRY_AFTER_SECS,
                    reason: Reason::DependencyUnavailable,
                    detail: err,
                })
            }
        }
    }

    /// Cancels a [`PendingVaultRelease`] before calling [`ExternalVaultPort`],
    /// immediately freeing its single-use reservation.
    pub fn abort_release(&mut self, pending: PendingVaultRelease) {
        self.release_in_flight_proof(pending.single_use);
    }

    fn release_with_model_lease(
        &mut self,
        request: &CredentialReleaseRequest<'_>,
        vault: &mut dyn ExternalVaultPort,
        now: UnixMillis,
        allow_model_lease: bool,
    ) -> ReleaseOutcome {
        let pending = match self.begin_release_internal(request, now, allow_model_lease) {
            Ok(pending) => pending,
            Err(outcome) => return outcome,
        };
        let raw = vault.fetch_short_lived_credential(pending.secret_ref(), VAULT_DEADLINE);
        self.finish_release(pending, raw, now)
    }

    /// Drops the entries that expired by `now`, the tracker's own clock, and
    /// gives each one back to its tenant's share.
    fn evict_expired_single_use(&mut self, now: UnixMillis) {
        let per_tenant = &mut self.tracked_per_tenant;
        self.consumed_single_use.retain(|(_, tenant, _), exp| {
            let live = exp.0 > now.0;
            if !live {
                release_tenant_entry(per_tenant, tenant);
            }
            live
        });
        self.in_flight_single_use.retain(|(_, tenant, _), exp| {
            let live = exp.0 > now.0;
            if !live {
                release_tenant_entry(per_tenant, tenant);
            }
            live
        });
    }

    /// Why recording `key` would be refused: the tracker holds
    /// [`MAX_TRACKED_CALL_HANDLES`] entries (consumed plus in-flight), or the
    /// key's tenant holds [`MAX_TRACKED_PER_TENANT`]. Callers must have run
    /// [`Self::evict_expired_single_use`] first.
    fn single_use_tracker_refusal_for(&self, key: &SingleUseKey) -> Option<VaultError> {
        if self.consumed_single_use.contains_key(key) || self.in_flight_single_use.contains_key(key)
        {
            return None;
        }
        if self
            .consumed_single_use
            .len()
            .saturating_add(self.in_flight_single_use.len())
            >= MAX_TRACKED_CALL_HANDLES
        {
            return Some(VaultError::CallHandleTrackerFull);
        }
        let (_, tenant, _) = key;
        if self.tracked_per_tenant.get(tenant).copied().unwrap_or(0) >= MAX_TRACKED_PER_TENANT {
            return Some(VaultError::TenantTrackerShareFull);
        }
        None
    }

    /// Moves a reserved single-use proof from `in_flight_single_use` to
    /// `consumed_single_use` without leaking or double-counting tenant share.
    fn promote_in_flight_proof(
        &mut self,
        single_use: Option<(SingleUseKey, UnixMillis)>,
        now: UnixMillis,
    ) {
        if let Some((key, expires_at)) = single_use {
            self.evict_expired_single_use(now);
            let tenant = key.1.clone();
            if self.in_flight_single_use.remove(&key).is_some() {
                release_tenant_entry(&mut self.tracked_per_tenant, &tenant);
            }
            if expires_at.0 > now.0 && self.consumed_single_use.insert(key, expires_at).is_none() {
                let held = self.tracked_per_tenant.entry(tenant).or_insert(0);
                *held = held.saturating_add(1);
            }
        }
    }

    fn release_in_flight_proof(&mut self, single_use: Option<(SingleUseKey, UnixMillis)>) {
        if let Some((key, _)) = single_use {
            let tenant = key.1.clone();
            if self.in_flight_single_use.remove(&key).is_some() {
                release_tenant_entry(&mut self.tracked_per_tenant, &tenant);
            }
        }
    }

    fn store_model_lease(&mut self, key: ModelLeaseKey, entry: ModelLeaseEntry) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{CallHandleProof, ExternalVaultKind};
    use tatarus_core::{EnforcementMode, Subject};

    fn test_backend() -> BackendName {
        BackendName::parse("stripe-api").unwrap()
    }

    fn test_ref() -> VaultSecretRef {
        VaultSecretRef::new(
            ExternalVaultKind::HashiCorpVault,
            "tenant-a",
            "prod/stripe/api-key",
        )
        .unwrap()
        .with_bound_backend(test_backend())
    }

    fn test_handle(id: &str, expires_at: UnixMillis) -> ReleaseProof {
        ReleaseProof::CallHandle(CallHandleProof {
            handle_id: id.to_owned(),
            subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
            tenant_id: "tenant-a".to_owned(),
            target_backend: test_backend(),
            expires_at,
            revoked: false,
            already_consumed: false,
            approval_digest: None,
        })
    }

    fn make_req<'a>(
        backend: &'a BackendName,
        sref: &'a VaultSecretRef,
        proof: &'a ReleaseProof,
    ) -> CredentialReleaseRequest<'a> {
        CredentialReleaseRequest {
            caller_role: CallerRole::from_authenticated_egress(Some(EnforcementMode::Gateway)),
            route_kind: RouteKind::ToolBackend,
            target_backend: backend,
            requires_brokered_credential: true,
            secret_ref: Some(sref),
            proof: Some(proof),
            required_approval_digest: None,
            action_digest: None,
        }
    }

    fn ok_reply(expires_at: UnixMillis) -> Result<RawVaultReply, VaultError> {
        Ok(RawVaultReply {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "ephemeral-secret-value".to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at,
            elapsed: Duration::from_millis(5),
        })
    }

    #[test]
    fn in_flight_reservation_blocks_concurrent_replay_and_frees_on_abort_or_outage() {
        let t0 = UnixMillis(1_800_000_000_000);
        let exp = t0.plus(Duration::from_secs(30));
        let backend = test_backend();
        let sref = test_ref();
        let proof = test_handle("hdl-inflight-001", exp);
        let req = make_req(&backend, &sref, &proof);
        let mut broker = VaultBroker::default();

        // First caller reserves the handle while fetching without holding the broker lock.
        let pending = broker
            .begin_release_internal(&req, t0, true)
            .expect("first begin should reserve");
        assert_eq!(broker.in_flight_single_use.len(), 1);
        assert_eq!(broker.tracked_per_tenant.get("tenant-a").copied(), Some(1));

        // Concurrent replay while in flight must be rejected.
        let replay = broker.begin_release_internal(&req, t0, true);
        assert!(matches!(
            replay,
            Err(ReleaseOutcome::Denied {
                detail: VaultDenyReason::ConsumedCallHandle,
                ..
            })
        ));

        // Abort frees the slot immediately without leaking tenant share.
        broker.abort_release(pending);
        assert!(broker.in_flight_single_use.is_empty());
        assert!(!broker.tracked_per_tenant.contains_key("tenant-a"));

        // Transient outage also frees the slot for retry.
        let pending = broker
            .begin_release_internal(&req, t0, true)
            .expect("retry after abort");
        let outage = broker.finish_release(pending, Err(VaultError::Unavailable), t0);
        assert!(matches!(outage, ReleaseOutcome::Outage(_)));
        assert!(broker.in_flight_single_use.is_empty());
        assert!(!broker.tracked_per_tenant.contains_key("tenant-a"));

        // Success promotes in-flight -> consumed with tenant count staying 1 (no double-count).
        let pending = broker
            .begin_release_internal(&req, t0, true)
            .expect("retry after outage");
        let released =
            broker.finish_release(pending, ok_reply(t0.plus(Duration::from_secs(60))), t0);
        assert!(matches!(released, ReleaseOutcome::Released { .. }));
        assert!(broker.in_flight_single_use.is_empty());
        assert_eq!(broker.consumed_single_use.len(), 1);
        assert_eq!(broker.tracked_per_tenant.get("tenant-a").copied(), Some(1));

        // Replay after completion remains denied.
        assert!(matches!(
            broker.begin_release_internal(&req, t0, true),
            Err(ReleaseOutcome::Denied {
                detail: VaultDenyReason::ConsumedCallHandle,
                ..
            })
        ));
    }

    #[test]
    fn post_fetch_lease_expiry_prevents_stale_model_lease_fallback() {
        let t0 = UnixMillis(1_800_000_000_000);
        let backend = test_backend();
        let sref = test_ref();
        let mut broker = VaultBroker::default();

        // 1. Seed a 60-second model-route outage lease at t0.
        let seed_proof = test_handle("hdl-seed-lease", t0.plus(Duration::from_secs(60)));
        let mut seed_req = make_req(&backend, &sref, &seed_proof);
        seed_req.route_kind = RouteKind::ModelProvider;
        let pending = broker
            .begin_release_internal(&seed_req, t0, true)
            .expect("seed begin");
        let seeded =
            broker.finish_release(pending, ok_reply(t0.plus(Duration::from_secs(120))), t0);
        assert!(matches!(
            seeded,
            ReleaseOutcome::Released {
                served_from_model_lease: false,
                ..
            }
        ));

        // 2. If the proof itself expires during a slow vault fetch while the
        //    model lease is still live, finish_release must fail closed rather
        //    than serving the lease for an expired authorization proof.
        let short_proof = test_handle("hdl-short-proof", t0.plus(Duration::from_secs(10)));
        let mut short_req = make_req(&backend, &sref, &short_proof);
        short_req.route_kind = RouteKind::ModelProvider;
        let pending = broker
            .begin_release_internal(&short_req, t0.plus(Duration::from_millis(9_900)), true)
            .expect("short proof begin");
        let outcome = broker.finish_release(
            pending,
            Err(VaultError::Timeout),
            t0.plus(Duration::from_millis(10_100)),
        );
        assert!(matches!(outcome, ReleaseOutcome::Outage(_)));

        // 3. Begin a third release 100ms before lease expiry (t0 + 59.9s) with
        //    a still-valid proof, then finish after lease expiry (t0 + 60.2s)
        //    with Timeout. The broker must evaluate lease expiry against
        //    post-fetch finished_at and fail closed instead of serving the
        //    expired model lease.
        let before_expiry = t0.plus(Duration::from_millis(59_900));
        let after_expiry = t0.plus(Duration::from_millis(60_200));
        let slow_proof = test_handle(
            "hdl-slow-lease",
            before_expiry.plus(Duration::from_secs(30)),
        );
        let mut slow_req = make_req(&backend, &sref, &slow_proof);
        slow_req.route_kind = RouteKind::ModelProvider;
        let pending = broker
            .begin_release_internal(&slow_req, before_expiry, true)
            .expect("slow begin");
        let outcome = broker.finish_release(pending, Err(VaultError::Timeout), after_expiry);
        assert!(matches!(outcome, ReleaseOutcome::Outage(_)));
    }

    #[test]
    fn dropped_in_flight_reservation_evicts_after_expiry() {
        let t0 = UnixMillis(1_800_000_000_000);
        let exp = t0.plus(Duration::from_secs(10));
        let backend = test_backend();
        let sref = test_ref();
        let proof = test_handle("hdl-dropped-001", exp);
        let req = make_req(&backend, &sref, &proof);
        let mut broker = VaultBroker::default();

        // Simulate caller panic/drop without calling finish_release or abort_release.
        let dropped = broker
            .begin_release_internal(&req, t0, true)
            .expect("reserve");
        drop(dropped);
        assert_eq!(broker.in_flight_single_use.len(), 1);
        assert_eq!(broker.tracked_per_tenant.get("tenant-a").copied(), Some(1));

        // Once the tracker clock reaches expiry, eviction frees both map and tenant share.
        let other = test_handle("hdl-other-002", exp.plus(Duration::from_secs(20)));
        let other_req = make_req(&backend, &sref, &other);
        let pending = broker
            .begin_release_internal(&other_req, exp.plus(Duration::from_secs(1)), true)
            .expect("expired in-flight entry must not block new proof");
        broker.abort_release(pending);
        assert!(broker.in_flight_single_use.is_empty());
        assert!(!broker.tracked_per_tenant.contains_key("tenant-a"));
    }
}
