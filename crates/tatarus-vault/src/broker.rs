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
    CallerRole, ReleaseProof, ReleaseProofVerifier, VaultSecretRef, compute_call_approval_digest,
    is_valid_proof_id,
};
use crate::credential::{
    CredentialError, CredentialKind, EgressCredential, MAX_SHORT_LIVED_CREDENTIAL_TTL,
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
    /// vault outage (`DEP-122`), and fails closed with 503 once it ends. Only
    /// for a route registered through [`VaultBroker::register_model_route`].
    ModelProvider,
}

/// Request sent by the egress boundary to
/// [`VaultBroker::release_for_egress_verified`], the only way to ask for a
/// credential (`F101-3`, `TG-AUD-019`, `EM-05`).
///
/// It carries the proof as the text that was presented. The broker asks the
/// verifier it was built with about that text inside the release, so a request
/// has no field for claims, for a verification result or for a verifier, and
/// no request type that had one exists. (Error codes on `compile_fail`
/// examples in this crate are documentary: stable rustdoc does not check
/// them. Each of these two is a single `use`, so it can fail for one reason
/// only.)
///
/// ```compile_fail,E0432
/// use tatarus_vault::CredentialReleaseRequest;
/// ```
///
/// ```compile_fail,E0432
/// use tatarus_vault::VerifiedReleaseProof;
/// ```
#[derive(Clone)]
pub struct VerifiedCredentialReleaseRequest<'a> {
    /// Role of caller (`AgentWorkload` is ALWAYS refused — `PRIN-133`, `ARCH-072`).
    ///
    /// The broker cannot authenticate its caller. The host sets this from the
    /// peer it authenticated on the transport, never from request content.
    pub caller_role: CallerRole,
    /// Tool backend vs model provider route (`DEP-121`, `DEP-122`).
    ///
    /// It can only tighten a release. [`RouteKind::ModelProvider`] takes
    /// effect only on a route registered through
    /// [`VaultBroker::register_model_route`]; on any other route, and whenever
    /// this says [`RouteKind::ToolBackend`], the release is a tool backend's
    /// (`EM-05`).
    pub route_kind: RouteKind,
    /// Target backend receiving the outbound call.
    pub target_backend: &'a BackendName,
    /// Whether this target needs a brokered third-party credential (`ARCH-179`).
    pub requires_brokered_credential: bool,
    /// External vault secret reference (present when `requires_brokered_credential`).
    pub secret_ref: Option<&'a VaultSecretRef>,
    /// The delegation token or call handle exactly as it was presented
    /// (`ARCH-176`), or `None` when nothing was. The broker's verifier
    /// authenticates it at the release's `now` (`EM-05`). `Debug` redacts it.
    pub presented_proof: Option<&'a str>,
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

impl fmt::Debug for VerifiedCredentialReleaseRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCredentialReleaseRequest")
            .field("caller_role", &self.caller_role)
            .field("route_kind", &self.route_kind)
            .field("target_backend", &self.target_backend)
            .field(
                "requires_brokered_credential",
                &self.requires_brokered_credential,
            )
            .field("secret_ref", &self.secret_ref)
            .field(
                "presented_proof",
                &self.presented_proof.map(|_| "<redacted>"),
            )
            .field("required_approval_digest", &self.required_approval_digest)
            .field("action_digest", &self.action_digest)
            .finish()
    }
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
    /// A proof was presented and the broker's verifier did not authenticate it
    /// (`ARCH-176`, `EM-05`). For the audit record only: the status and the
    /// public reason are those of [`Self::MissingProof`], so the presenter
    /// cannot tell the two apart.
    UnauthenticatedProof,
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

/// Outcome of [`VaultBroker::release_for_egress_verified`].
#[derive(Debug)]
#[must_use = "a release outcome that is not read forwards a call nobody authorized or drops a refusal"]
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

/// A route: the backend a call targets and the secret it is served with.
type RouteKey = (BackendName, SecretBindingKey);

/// Egress credential broker coordinating external vault adapters (`PRIN-133`,
/// `ARCH-071`, `ARCH-072`, `ARCH-176..179`, `DEP-120..122`, `RMP-058`).
///
/// A broker is built with the one [`ReleaseProofVerifier`] it will ever ask
/// (`EM-05`), so there is no broker without one and no `Default`:
///
/// ```
/// use tatarus_vault::{DEFAULT_MAX_CREDENTIAL_TTL, ReleaseProofVerifier, VaultBroker};
///
/// fn build(verifier: Box<dyn ReleaseProofVerifier + Send + Sync>) -> VaultBroker {
///     VaultBroker::new(DEFAULT_MAX_CREDENTIAL_TTL, verifier)
/// }
/// ```
///
/// The same code without a verifier does not compile (error code documentary
/// on stable; the example above differs by that one call):
///
/// ```compile_fail,E0599
/// use tatarus_vault::{DEFAULT_MAX_CREDENTIAL_TTL, ReleaseProofVerifier, VaultBroker};
///
/// fn build(verifier: Box<dyn ReleaseProofVerifier + Send + Sync>) -> VaultBroker {
///     VaultBroker::default()
/// }
/// ```
pub struct VaultBroker {
    verifier: Box<dyn ReleaseProofVerifier + Send + Sync>,
    max_credential_ttl: Duration,
    model_leases: BTreeMap<RouteKey, ModelLeaseEntry>,
    secret_backend_bindings: BTreeMap<SecretBindingKey, BackendName>,
    strict_backend_binding: bool,
    approval_required_routes: BTreeSet<RouteKey>,
    route_approval_digests: BTreeMap<RouteKey, Sha256Digest>,
    model_routes: BTreeSet<RouteKey>,
    consumed_single_use: BTreeMap<SingleUseKey, UnixMillis>,
    tracked_per_tenant: BTreeMap<String, usize>,
    /// The latest `now` of any release that reached the single-use tracker. The
    /// tracker reads time through it, so a caller whose clock reads earlier than
    /// a previous call's cannot bring back an evicted proof, and an entry is
    /// evicted only once this clock has passed its expiry (`CCA-015`).
    tracker_clock: UnixMillis,
    approval_hasher: Option<ApprovalHasher>,
}

impl VaultBroker {
    /// Creates a broker enforcing `max_credential_ttl.min(MAX_SHORT_LIVED_CREDENTIAL_TTL)`
    /// (`ARCH-177`), which asks `verifier`, and only `verifier`, about every
    /// proof presented to it (`EM-05`).
    ///
    /// The verifier is fixed here for the life of the broker: no release
    /// request can name another. See [`ReleaseProofVerifier`] for what the
    /// implementation is trusted for; this call is where a host places that
    /// trust.
    #[must_use]
    pub fn new(
        max_credential_ttl: Duration,
        verifier: Box<dyn ReleaseProofVerifier + Send + Sync>,
    ) -> Self {
        Self {
            verifier,
            max_credential_ttl: max_credential_ttl.min(MAX_SHORT_LIVED_CREDENTIAL_TTL),
            model_leases: BTreeMap::new(),
            secret_backend_bindings: BTreeMap::new(),
            strict_backend_binding: false,
            approval_required_routes: BTreeSet::new(),
            route_approval_digests: BTreeMap::new(),
            model_routes: BTreeSet::new(),
            consumed_single_use: BTreeMap::new(),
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
    /// from [`VerifiedCredentialReleaseRequest::action_digest`] per call, so a
    /// caller can neither omit nor echo the expected value (`CCA-005`).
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

    /// Records that `(backend, secret_ref)` is a model-provider route, as the
    /// Registry has it (`DEP-122`).
    ///
    /// Only a registered route is ever served as [`RouteKind::ModelProvider`].
    /// On any other route a request that declares a model provider is handled
    /// as a tool backend, so what a request says cannot lift the `DEP-121`
    /// outage refusal or the clamp of the credential's expiry to the proof's
    /// (`TG-AUD-057`, `EM-05`).
    pub fn register_model_route(&mut self, backend: BackendName, secret_ref: &VaultSecretRef) {
        self.model_routes
            .insert((backend, SecretBindingKey::of(secret_ref)));
    }

    /// Withdraws a [`Self::register_model_route`] registration and drops the
    /// route's outage lease, so the route is a tool backend from the next
    /// release on and a later registration starts without a lease.
    pub fn unregister_model_route(&mut self, backend: BackendName, secret_ref: &VaultSecretRef) {
        let route_key = (backend, SecretBindingKey::of(secret_ref));
        self.model_routes.remove(&route_key);
        self.model_leases.remove(&route_key);
    }

    /// Configured short-lived credential ceiling (`<= 15 minutes`).
    #[must_use]
    pub const fn max_credential_ttl(&self) -> Duration {
        self.max_credential_ttl
    }

    /// Evaluates `request` at explicit timestamp `now` and releases a
    /// short-lived third-party credential strictly for egress injection
    /// (`F101-3`, `TG-AUD-019`, `EM-05`).
    ///
    /// This is the only release path. The broker itself asks the verifier it
    /// was built with about the presented text, on every call and at this
    /// call's `now`: whether it is authentic, whether it is revoked and, for a
    /// single-use proof, whether it was already redeemed. No answer is carried
    /// from an earlier call and none is taken from the caller.
    ///
    /// ```
    /// use tatarus_vault::{
    ///     InMemoryExternalVault, ReleaseOutcome, VaultBroker, VerifiedCredentialReleaseRequest,
    /// };
    ///
    /// fn release(
    ///     broker: &mut VaultBroker,
    ///     request: VerifiedCredentialReleaseRequest<'_>,
    ///     vault: &mut InMemoryExternalVault,
    ///     now: tatarus_core::UnixMillis,
    /// ) -> ReleaseOutcome {
    ///     broker.release_for_egress_verified(request, vault, now)
    /// }
    /// ```
    ///
    /// The path that took claims no longer exists. (The error code is
    /// documentary on stable; the example above differs by the method name
    /// alone.)
    ///
    /// ```compile_fail,E0599
    /// use tatarus_vault::{
    ///     InMemoryExternalVault, ReleaseOutcome, VaultBroker, VerifiedCredentialReleaseRequest,
    /// };
    ///
    /// fn release(
    ///     broker: &mut VaultBroker,
    ///     request: VerifiedCredentialReleaseRequest<'_>,
    ///     vault: &mut InMemoryExternalVault,
    ///     now: tatarus_core::UnixMillis,
    /// ) -> ReleaseOutcome {
    ///     broker.release_for_egress(request, vault, now)
    /// }
    /// ```
    ///
    /// So claims that nobody verified, with the favourable answers written in
    /// by hand, release nothing. This compiled before `EM-05` was closed; it
    /// now fails for several reasons at once (the raw request type, the
    /// `revoked` field and the raw method are all gone), each of which has
    /// its own single-reason example in this crate.
    ///
    /// ```compile_fail
    /// use tatarus_core::{BackendName, Subject, UnixMillis};
    /// use tatarus_vault::{
    ///     CallerRole, CredentialReleaseRequest, DelegationTokenProof, InMemoryExternalVault,
    ///     ReleaseOutcome, ReleaseProof, RouteKind, VaultBroker, VaultSecretRef,
    /// };
    ///
    /// fn release_without_verification(
    ///     broker: &mut VaultBroker,
    ///     vault: &mut InMemoryExternalVault,
    ///     target: &BackendName,
    ///     secret_ref: &VaultSecretRef,
    ///     subject: Subject,
    ///     now: UnixMillis,
    /// ) -> ReleaseOutcome {
    ///     let forged = ReleaseProof::DelegationToken(DelegationTokenProof {
    ///         token_id: "jti-forged".to_owned(),
    ///         subject,
    ///         tenant_id: secret_ref.tenant_id().to_owned(),
    ///         audience: target.clone(),
    ///         expires_at: UnixMillis(now.0 + 60_000),
    ///         revoked: false,
    ///         approval_digest: None,
    ///     });
    ///     broker.release_for_egress(
    ///         &CredentialReleaseRequest {
    ///             caller_role: CallerRole::EgressGateway,
    ///             route_kind: RouteKind::ToolBackend,
    ///             target_backend: target,
    ///             requires_brokered_credential: true,
    ///             secret_ref: Some(secret_ref),
    ///             proof: Some(&forged),
    ///             required_approval_digest: None,
    ///             action_digest: None,
    ///         },
    ///         vault,
    ///         now,
    ///     )
    /// }
    /// ```
    ///
    /// Nor can claims be put where the presented text goes: the field is a
    /// `&str`. (The error code is documentary on stable; the example after
    /// this one differs by the type of that one argument and compiles.)
    ///
    /// ```compile_fail,E0308
    /// fn smuggle<'a>(
    ///     mut request: tatarus_vault::VerifiedCredentialReleaseRequest<'a>,
    ///     claims: &'a tatarus_vault::ReleaseProof,
    /// ) -> tatarus_vault::VerifiedCredentialReleaseRequest<'a> {
    ///     request.presented_proof = Some(claims);
    ///     request
    /// }
    /// ```
    ///
    /// ```
    /// fn present<'a>(
    ///     mut request: tatarus_vault::VerifiedCredentialReleaseRequest<'a>,
    ///     text: &'a str,
    /// ) -> tatarus_vault::VerifiedCredentialReleaseRequest<'a> {
    ///     request.presented_proof = Some(text);
    ///     request
    /// }
    /// ```
    #[must_use = "a release outcome that is not read forwards a call nobody authorized or drops a refusal"]
    pub fn release_for_egress_verified(
        &mut self,
        request: VerifiedCredentialReleaseRequest<'_>,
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

        // 3. Validate delegation token or call handle (`ARCH-176`). The broker
        //    asks its own verifier, now, on every call (`EM-05`).
        let Some(presented) = request.presented_proof else {
            return ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: VaultDenyReason::MissingProof,
            };
        };
        let Some(claims) = self.verifier.verify_proof(presented, now) else {
            return ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: VaultDenyReason::UnauthenticatedProof,
            };
        };
        let proof = &claims;
        if self.verifier.is_revoked(proof, now) {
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
        let proof_id = match proof {
            ReleaseProof::CallHandle(handle) => handle.handle_id.as_str(),
            ReleaseProof::DelegationToken(token) => token.token_id.as_str(),
        };
        if !is_valid_proof_id(proof_id) {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyError,
                detail: VaultDenyReason::MalformedProof,
            };
        }
        let single_use = single_use_entry(proof);
        // The tracker's time never runs backwards: an entry evicted at a later
        // `now` must not be redeemable again at an earlier one (`CCA-015`).
        self.tracker_clock = UnixMillis(self.tracker_clock.0.max(now.0));
        let tracker_now = self.tracker_clock;
        if let Some((_, expires_at)) = &single_use {
            if tracker_now.0 >= expires_at.0 {
                return ReleaseOutcome::Denied {
                    http_status: 401,
                    reason: Reason::InvalidToken,
                    detail: VaultDenyReason::ExpiredProof,
                };
            }
            if expires_at.0 > tracker_now.plus(MAX_SINGLE_USE_PROOF_LIFETIME).0 {
                return ReleaseOutcome::Denied {
                    http_status: 401,
                    reason: Reason::InvalidToken,
                    detail: VaultDenyReason::ProofOutlivesMintBound,
                };
            }
        }
        self.evict_expired_single_use(tracker_now);
        if let Some((key, _)) = &single_use
            && (self.verifier.is_consumed(proof, now)
                || self
                    .consumed_single_use
                    .get(key)
                    .is_some_and(|exp| exp.0 > tracker_now.0))
        {
            return ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: match key.0 {
                    SingleUseKind::CallHandle => VaultDenyReason::ConsumedCallHandle,
                    SingleUseKind::DelegationToken => VaultDenyReason::ConsumedDelegationToken,
                },
            };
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
                return ReleaseOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
                };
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
                return ReleaseOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
                };
            }
            Some(recomputed)
        } else {
            request.required_approval_digest
        };

        if let Some(expected_digest) = expected_digest
            && proof.approval_digest() != Some(expected_digest)
        {
            return ReleaseOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
            };
        }

        // 3d. A new single-use proof cannot be tracked once the tracker, or its
        //     tenant's share of it, is full of live entries: fail closed rather
        //     than forget a redeemed proof (`CCA-015`).
        if let Some((key, _)) = &single_use
            && let Some(full) = self.single_use_tracker_refusal_for(key)
        {
            return ReleaseOutcome::Outage(VaultOutage {
                http_status: 503,
                retry_after_secs: DEFAULT_VAULT_RETRY_AFTER_SECS,
                reason: Reason::DependencyUnavailable,
                detail: full,
            });
        }

        // 3e. The route kind is the registered one (`DEP-121`, `DEP-122`). What
        //     the request declares can make a model route a tool route and
        //     never the reverse (`EM-05`).
        let route_kind = if request.route_kind == RouteKind::ModelProvider
            && self.model_routes.contains(&route_key)
        {
            RouteKind::ModelProvider
        } else {
            RouteKind::ToolBackend
        };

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
                    if route_kind == RouteKind::ToolBackend {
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
                self.record_consumed_proof(single_use, tracker_now);
                // Only model routes record a single 60-second outage lease (`DEP-122`).
                if route_kind == RouteKind::ModelProvider {
                    let max_lease_end = now.plus(MODEL_ROUTE_OUTAGE_LEASE);
                    let lease_expires_at = UnixMillis(cred.expires_at().0.min(max_lease_end.0));
                    let lease_cred = cred.clone_for_model_lease(cred.expires_at());
                    self.store_model_lease(
                        route_key,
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
                    // The secret itself is bad: no route keeps a lease on it.
                    self.model_leases
                        .retain(|(_, secret), _| *secret != route_key.1);
                }
                if route_kind == RouteKind::ModelProvider
                    && matches!(err, VaultError::Unavailable | VaultError::Timeout)
                {
                    let lease_hit = self.model_leases.get(&route_key).and_then(|entry| {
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
                        self.record_consumed_proof(single_use, tracker_now);
                        return ReleaseOutcome::Released {
                            credential: cred,
                            served_from_model_lease: true,
                        };
                    }
                    // Discard the lease after a rollback or expiration.
                    self.model_leases.remove(&route_key);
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
    }

    /// Why recording `key` would be refused: the tracker holds
    /// [`MAX_TRACKED_CALL_HANDLES`] entries, or the key's tenant holds
    /// [`MAX_TRACKED_PER_TENANT`]. Callers must have run
    /// [`Self::evict_expired_single_use`] first.
    fn single_use_tracker_refusal_for(&self, key: &SingleUseKey) -> Option<VaultError> {
        if self.consumed_single_use.contains_key(key) {
            return None;
        }
        if self.consumed_single_use.len() >= MAX_TRACKED_CALL_HANDLES {
            return Some(VaultError::CallHandleTrackerFull);
        }
        let (_, tenant, _) = key;
        if self.tracked_per_tenant.get(tenant).copied().unwrap_or(0) >= MAX_TRACKED_PER_TENANT {
            return Some(VaultError::TenantTrackerShareFull);
        }
        None
    }

    /// Records a redeemed single-use proof. Never evicts a live entry: capacity
    /// is guaranteed by [`Self::single_use_tracker_refusal_for`], checked before
    /// the credential was released (`CCA-005`, `CCA-015`).
    fn record_consumed_proof(
        &mut self,
        single_use: Option<(SingleUseKey, UnixMillis)>,
        now: UnixMillis,
    ) {
        if let Some((key, expires_at)) = single_use {
            self.evict_expired_single_use(now);
            let tenant = key.1.clone();
            if self.consumed_single_use.insert(key, expires_at).is_none() {
                let held = self.tracked_per_tenant.entry(tenant).or_insert(0);
                *held = held.saturating_add(1);
            }
        }
    }

    fn store_model_lease(&mut self, key: RouteKey, entry: ModelLeaseEntry) {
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
