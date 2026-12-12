//! Authorization proofs and path-traversal-safe secret references for
//! external vault credential release (`PRIN-133`, `ARCH-071`, `ARCH-072`,
//! `ARCH-176`, `RMP-058`).

use serde::{Deserialize, Serialize};
use tatarus_core::{BackendName, EnforcementMode, Sha256Digest, Subject, UnixMillis};
use thiserror::Error;

/// Maximum byte length of a tenant ID or secret path segment.
pub const MAX_REF_LEN: usize = 256;

/// Supported external vault backend families (`RMP-058`, `ARCH-071`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalVaultKind {
    /// HashiCorp Vault / OpenBao (`KVv2`, dynamic secrets, OAuth/OIDC mounts).
    HashiCorpVault,
    /// AWS Secrets Manager.
    AwsSecretsManager,
    /// Google Cloud Secret Manager.
    GcpSecretManager,
    /// Azure Key Vault.
    AzureKeyVault,
    /// Custom customer-operated external vault behind [`crate::ExternalVaultPort`].
    CustomExternal,
}

/// Error returned when validating a [`VaultSecretRef`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SecretRefError {
    /// Tenant ID was empty, too long, or contained unsafe characters.
    #[error("invalid vault tenant_id")]
    InvalidTenantId,
    /// Secret path was empty, too long, contained path traversal (`..`),
    /// leading/trailing slash, backslash, whitespace or control characters.
    #[error("invalid or unsafe vault secret path")]
    InvalidSecretPath,
}

/// Strict, path-traversal-safe reference to a credential stored in an external
/// vault (`ARCH-071`, `RMP-058`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "RawVaultSecretRef")]
pub struct VaultSecretRef {
    vault_kind: ExternalVaultKind,
    tenant_id: String,
    secret_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_backend: Option<BackendName>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVaultSecretRef {
    vault_kind: ExternalVaultKind,
    tenant_id: String,
    secret_path: String,
    #[serde(default)]
    bound_backend: Option<BackendName>,
}

impl TryFrom<RawVaultSecretRef> for VaultSecretRef {
    type Error = SecretRefError;

    fn try_from(raw: RawVaultSecretRef) -> Result<Self, Self::Error> {
        let mut sref = Self::new(raw.vault_kind, &raw.tenant_id, &raw.secret_path)?;
        sref.bound_backend = raw.bound_backend;
        Ok(sref)
    }
}

impl VaultSecretRef {
    /// External vault family.
    #[must_use]
    pub const fn vault_kind(&self) -> ExternalVaultKind {
        self.vault_kind
    }

    /// Tenant owning this secret.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Logical secret path inside the tenant's vault.
    #[must_use]
    pub fn secret_path(&self) -> &str {
        &self.secret_path
    }

    /// Optional backend pinned directly on this secret reference (`TG-AUD-017`).
    #[must_use]
    pub const fn bound_backend(&self) -> Option<&BackendName> {
        self.bound_backend.as_ref()
    }

    /// Returns a copy of this [`VaultSecretRef`] cryptographically/logically
    /// pinned to `backend` so no other backend's proof can release it (`TG-AUD-017`).
    #[must_use]
    pub fn with_bound_backend(mut self, backend: BackendName) -> Self {
        self.bound_backend = Some(backend);
        self
    }

    /// Constructs a validated [`VaultSecretRef`], rejecting path traversal,
    /// control characters and empty segments.
    ///
    /// # Errors
    /// Returns [`SecretRefError`] if `tenant_id` or `secret_path` is invalid.
    pub fn new(
        vault_kind: ExternalVaultKind,
        tenant_id: &str,
        secret_path: &str,
    ) -> Result<Self, SecretRefError> {
        if tenant_id.is_empty()
            || tenant_id.len() > MAX_REF_LEN
            || tenant_id == "."
            || tenant_id.contains("..")
            || !tenant_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(SecretRefError::InvalidTenantId);
        }

        if secret_path.is_empty()
            || secret_path.len() > MAX_REF_LEN
            || secret_path.starts_with('/')
            || secret_path.ends_with('/')
            || secret_path.contains("//")
            || secret_path.contains('\\')
            || secret_path
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            || !secret_path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        {
            return Err(SecretRefError::InvalidSecretPath);
        }

        Ok(Self {
            vault_kind,
            tenant_id: tenant_id.to_owned(),
            secret_path: secret_path.to_owned(),
            bound_backend: None,
        })
    }
}

/// Encodes the canonical domain-separated transcript for deriving an approval
/// binding digest `H` over `(tenant_id, target_backend, secret_ref, action_digest)`
/// (`NTG-SWARM-002`).
#[must_use]
pub fn encode_call_approval_transcript(
    tenant_id: &str,
    target_backend: &BackendName,
    secret_ref: &VaultSecretRef,
    action_digest: &Sha256Digest,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"tatarusgate.vault.approval.v1\0");
    let push_len_prefixed = |out: &mut Vec<u8>, bytes: &[u8]| {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    };
    push_len_prefixed(&mut buf, tenant_id.as_bytes());
    push_len_prefixed(&mut buf, target_backend.as_str().as_bytes());
    let kind_tag: &[u8] = match secret_ref.vault_kind() {
        ExternalVaultKind::HashiCorpVault => b"hashicorp_vault",
        ExternalVaultKind::AwsSecretsManager => b"aws_secrets_manager",
        ExternalVaultKind::GcpSecretManager => b"gcp_secret_manager",
        ExternalVaultKind::AzureKeyVault => b"azure_key_vault",
        ExternalVaultKind::CustomExternal => b"custom_external",
    };
    push_len_prefixed(&mut buf, kind_tag);
    push_len_prefixed(&mut buf, secret_ref.tenant_id().as_bytes());
    push_len_prefixed(&mut buf, secret_ref.secret_path().as_bytes());
    push_len_prefixed(&mut buf, action_digest.as_bytes());
    buf
}

/// Computes a domain-separated SHA-256 approval binding digest `H` over
/// `(tenant_id, target_backend, secret_ref, action_digest)` using the caller's
/// vetted cryptographic SHA-256 provider (e.g. `tatarus_crypto::sha256`) so
/// [`crate::VaultBroker`] enforces server-derived approval digests (`NTG-SWARM-002`).
#[must_use]
pub fn compute_call_approval_digest<F>(
    tenant_id: &str,
    target_backend: &BackendName,
    secret_ref: &VaultSecretRef,
    action_digest: &Sha256Digest,
    sha256_fn: F,
) -> Sha256Digest
where
    F: FnOnce(&[u8]) -> Sha256Digest,
{
    let transcript =
        encode_call_approval_transcript(tenant_id, target_backend, secret_ref, action_digest);
    sha256_fn(&transcript)
}

/// Validates a `CallHandleProof::handle_id` or `DelegationTokenProof::token_id`
/// against length (`1..=MAX_REF_LEN`) and visible ASCII characters (`CCA-015`).
#[must_use]
pub fn is_valid_proof_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_REF_LEN && id.bytes().all(|b| b.is_ascii_graphic())
}

/// Who is requesting the credential release (`PRIN-133`, `ARCH-072`, `ARCH-178`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CallerRole {
    /// Authorized egress gateway / PEP trust boundary (`ARCH-176`, `ARCH-178`).
    EgressGateway,
    /// Independently authenticated, registered boundary sidecar at egress.
    EgressBoundarySidecar,
    /// An agent workload: MUST NEVER receive raw third-party credentials
    /// (`PRIN-133`, `ARCH-072`).
    AgentWorkload,
}

impl CallerRole {
    /// Map the authenticated egress peer's current deployment mode to a role.
    /// Supply `None` for an unverified peer, stale Registry status or outage.
    /// Never use a mode claimed by the agent or the originating hook.
    #[must_use]
    pub const fn from_authenticated_egress(mode: Option<EnforcementMode>) -> Self {
        match mode {
            Some(EnforcementMode::Gateway) => Self::EgressGateway,
            Some(EnforcementMode::BoundarySidecar) => Self::EgressBoundarySidecar,
            _ => Self::AgentWorkload,
        }
    }

    pub(crate) const fn may_release(self) -> bool {
        matches!(self, Self::EgressGateway | Self::EgressBoundarySidecar)
    }
}

/// Verified delegation token proof presented at egress (`ARCH-176`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationTokenProof {
    /// Unique token identifier (`jti`).
    pub token_id: String,
    /// Authenticated delegation subject.
    pub subject: Subject,
    /// Tenant owning the token.
    pub tenant_id: String,
    /// Audience backend this token was minted for.
    pub audience: BackendName,
    /// Token expiration timestamp (`exp`).
    pub expires_at: UnixMillis,
    /// Whether the token or its delegation tree has been revoked.
    pub revoked: bool,
    /// Optional verified approval digest `H` when the target call required approval.
    pub approval_digest: Option<Sha256Digest>,
}

/// Verified sandbox call-handle proof presented at egress (`ARCH-176`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallHandleProof {
    /// Opaque handle identifier.
    pub handle_id: String,
    /// Authenticated delegation subject.
    pub subject: Subject,
    /// Tenant owning the handle.
    pub tenant_id: String,
    /// Target backend bound to this call handle.
    pub target_backend: BackendName,
    /// Handle expiration timestamp.
    pub expires_at: UnixMillis,
    /// Whether this call handle has been revoked.
    pub revoked: bool,
    /// Whether this single-use call handle has already been redeemed.
    pub already_consumed: bool,
    /// Optional verified approval digest `H` when the sandboxed call required approval (`NTG-SWARM-002`).
    pub approval_digest: Option<Sha256Digest>,
}

/// Proof authorizing a credential release at egress (`ARCH-176`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseProof {
    /// Valid delegation token verified by the gateway.
    DelegationToken(DelegationTokenProof),
    /// Valid call handle issued for a sandboxed call.
    CallHandle(CallHandleProof),
}

impl ReleaseProof {
    /// Subject bound to this proof.
    #[must_use]
    pub fn subject(&self) -> &Subject {
        match self {
            Self::DelegationToken(t) => &t.subject,
            Self::CallHandle(h) => &h.subject,
        }
    }

    /// Tenant bound to this proof.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        match self {
            Self::DelegationToken(t) => &t.tenant_id,
            Self::CallHandle(h) => &h.tenant_id,
        }
    }

    /// Backend audience bound to this proof.
    #[must_use]
    pub fn target_backend(&self) -> &BackendName {
        match self {
            Self::DelegationToken(t) => &t.audience,
            Self::CallHandle(h) => &h.target_backend,
        }
    }

    /// Expiration timestamp of this proof.
    #[must_use]
    pub const fn expires_at(&self) -> UnixMillis {
        match self {
            Self::DelegationToken(t) => t.expires_at,
            Self::CallHandle(h) => h.expires_at,
        }
    }

    /// Whether this proof is revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        match self {
            Self::DelegationToken(t) => t.revoked,
            Self::CallHandle(h) => h.revoked,
        }
    }

    /// Verified approval digest `H` bound to this proof, if present (`NTG-SWARM-002`).
    #[must_use]
    pub const fn approval_digest(&self) -> Option<Sha256Digest> {
        match self {
            Self::DelegationToken(t) => t.approval_digest,
            Self::CallHandle(h) => h.approval_digest,
        }
    }
}

/// Cryptographic verifier boundary producing a sealed [`VerifiedReleaseProof`]
/// (`F101-3`, `TG-AUD-019`).
///
/// Production adapters implement this trait using signature-verified delegation
/// tokens (`tatarus-token::verify`) and server-side authenticated dispatch-record
/// call handles so raw callers cannot fabricate mutable [`ReleaseProof`] structs.
pub trait ReleaseProofVerifier {
    /// Verifies `raw_proof` at `now` and returns the authenticated [`ReleaseProof`]
    /// if valid, or `None` if signature, key binding, revocation, or handle lookup fails.
    fn verify_proof(&self, raw_proof: &str, now: UnixMillis) -> Option<ReleaseProof>;
}

/// Cryptographically authenticated [`ReleaseProof`] sealed against external
/// struct fabrication (`F101-3`, `TG-AUD-019`).
///
/// Outside `tatarus-vault`, a `VerifiedReleaseProof` can ONLY be produced by
/// [`VerifiedReleaseProof::verify`] through a [`ReleaseProofVerifier`]:
///
/// ```compile_fail,E0451
/// fn forge(inner: tatarus_vault::ReleaseProof) -> tatarus_vault::VerifiedReleaseProof {
///     tatarus_vault::VerifiedReleaseProof { inner }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReleaseProof {
    inner: ReleaseProof,
}

impl VerifiedReleaseProof {
    /// Verifies `raw_proof` through `verifier` at `now`, returning a sealed
    /// [`VerifiedReleaseProof`] on success.
    #[must_use]
    pub fn verify(
        verifier: &dyn ReleaseProofVerifier,
        raw_proof: &str,
        now: UnixMillis,
    ) -> Option<Self> {
        verifier
            .verify_proof(raw_proof, now)
            .map(|inner| Self { inner })
    }

    /// Read-only view of the authenticated [`ReleaseProof`].
    #[must_use]
    pub const fn as_proof(&self) -> &ReleaseProof {
        &self.inner
    }
}
