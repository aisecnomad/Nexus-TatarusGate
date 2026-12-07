//! External vault credential broker enforcing egress-only release
//! (`PRIN-133`, `ARCH-071`, `ARCH-072`, `ARCH-176..179`, `RMP-058`),
//! strict 250 ms call-path deadline (`DEP-120`), fail-closed HTTP `503` +
//! `Retry-After` on tool-route outages (`DEP-121`), and a single 60-second
//! provider lease continuation for model routes only (`DEP-122`).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use tatarus_core::{BackendName, Reason, Sha256Digest, UnixMillis};
use thiserror::Error;
use zeroize::Zeroize;

use crate::auth::{CallerRole, ReleaseProof, VaultSecretRef};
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
    /// digest `H` that the delegation token must carry.
    pub required_approval_digest: Option<Sha256Digest>,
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
    /// Required verified approval digest `H` is missing or mismatched.
    MissingOrMismatchedApprovalDigest,
    /// Route declared `requires_brokered_credential` without naming a `VaultSecretRef`.
    MissingSecretRef,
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

/// Egress credential broker coordinating external vault adapters (`PRIN-133`,
/// `ARCH-071`, `ARCH-072`, `ARCH-176..179`, `DEP-120..122`, `RMP-058`).
pub struct VaultBroker {
    max_credential_ttl: Duration,
    model_leases: BTreeMap<VaultSecretRef, ModelLeaseEntry>,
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
        }
    }

    /// Configured short-lived credential ceiling (`<= 15 minutes`).
    #[must_use]
    pub const fn max_credential_ttl(&self) -> Duration {
        self.max_credential_ttl
    }

    /// Evaluates authorization proofs and releases a short-lived third-party
    /// credential strictly for egress injection at explicit timestamp `now`.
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

        // 3. Validate delegation token or call handle (`ARCH-176`).
        let Some(proof) = request.proof else {
            return ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: VaultDenyReason::MissingProof,
            };
        };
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
        if let ReleaseProof::CallHandle(handle) = proof
            && handle.already_consumed
        {
            return ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: VaultDenyReason::ConsumedCallHandle,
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
        if let Some(expected_digest) = request.required_approval_digest {
            let matches = match proof {
                ReleaseProof::DelegationToken(tok) => tok.approval_digest == Some(expected_digest),
                ReleaseProof::CallHandle(_) => false,
            };
            if !matches {
                return ReleaseOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
                };
            }
        }

        // 4. Call external vault with strict 250 ms deadline (`DEP-120`).
        let live_res = match vault.fetch_short_lived_credential(secret_ref, VAULT_DEADLINE) {
            Ok(mut raw) if raw.elapsed <= VAULT_DEADLINE => EgressCredential::new(
                &raw.header_name,
                &raw.header_prefix,
                std::mem::take(&mut raw.secret),
                raw.kind,
                raw.expires_at,
                now,
                self.max_credential_ttl,
            )
            .map_err(VaultError::NonCompliantCredential),
            Ok(_) => Err(VaultError::Timeout),
            Err(err) => Err(err),
        };

        match live_res {
            Ok(cred) => {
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
                    && let Some(entry) = self.model_leases.get(secret_ref)
                {
                    if entry.issued_at <= now
                        && now <= entry.lease_expires_at
                        && now < entry.credential.expires_at()
                    {
                        let cred = entry
                            .credential
                            .clone_for_model_lease(entry.lease_expires_at);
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
