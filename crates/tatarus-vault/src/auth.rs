//! Authorization proofs and path-traversal-safe secret references for
//! external vault credential release (`PRIN-133`, `ARCH-071`, `ARCH-072`,
//! `ARCH-176`, `RMP-058`).

use serde::{Deserialize, Serialize};
use tatarus_core::{BackendName, Sha256Digest, Subject, UnixMillis};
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

/// Validates a call handle identifier or a delegation token identifier ([`ReleaseProof::id`])
/// against length (`1..=MAX_REF_LEN`) and visible ASCII characters (`CCA-015`).
#[must_use]
pub fn is_valid_proof_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_REF_LEN && id.bytes().all(|b| b.is_ascii_graphic())
}

/// Who is requesting the credential release (`PRIN-133`, `ARCH-072`, `ARCH-178`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerRole {
    /// Authorized egress gateway / PEP trust boundary (`ARCH-176`, `ARCH-178`).
    EgressGateway,
    /// An agent workload: MUST NEVER receive raw third-party credentials
    /// (`PRIN-133`, `ARCH-072`).
    AgentWorkload,
}

/// What a verifier states about a delegation token it has verified: the
/// claims a [`DelegationTokenProof`] is sealed from (`ARCH-176`).
///
/// This is the one shape with public fields, and it authorises nothing: the
/// broker takes only a [`VerifiedReleaseProof`], which is made from claims
/// solely by [`VerifiedReleaseProof::verify`], after a
/// [`ReleaseProofVerifier`] has produced them for a presented proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationTokenClaims {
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

/// What a verifier states about a sandbox call handle it has verified: the
/// claims a [`CallHandleProof`] is sealed from (`ARCH-176`). See
/// [`DelegationTokenClaims`] for what claims are and are not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallHandleClaims {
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

/// The claims a [`ReleaseProofVerifier`] states for a presented proof
/// (`ARCH-176`). Sealed into a [`VerifiedReleaseProof`] by
/// [`VerifiedReleaseProof::verify`] and accepted by the broker in no other
/// form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofClaims {
    /// A delegation token the verifier checked.
    DelegationToken(DelegationTokenClaims),
    /// A call handle the verifier checked.
    CallHandle(CallHandleClaims),
}

/// Verified delegation token proof presented at egress (`ARCH-176`).
///
/// Opaque: its fields are read through methods and written by nobody. It is
/// made only inside this crate, from [`DelegationTokenClaims`] a
/// [`ReleaseProofVerifier`] produced, so a proof the broker reads is the
/// proof that verified. Neither of these compiles outside the crate:
///
/// ```compile_fail,E0451
/// fn forge(subject: tatarus_core::Subject) -> tatarus_vault::DelegationTokenProof {
///     tatarus_vault::DelegationTokenProof {
///         token_id: "jti".to_owned(),
///         subject,
///         tenant_id: "t".to_owned(),
///         audience: tatarus_core::BackendName::parse("b").unwrap(),
///         expires_at: tatarus_core::UnixMillis(0),
///         revoked: false,
///         approval_digest: None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0616
/// fn unrevoke(proof: &mut tatarus_vault::DelegationTokenProof) {
///     proof.revoked = false;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationTokenProof {
    token_id: String,
    subject: Subject,
    tenant_id: String,
    audience: BackendName,
    expires_at: UnixMillis,
    revoked: bool,
    approval_digest: Option<Sha256Digest>,
}

impl DelegationTokenProof {
    /// Unique token identifier (`jti`).
    #[must_use]
    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    /// Authenticated delegation subject.
    #[must_use]
    pub const fn subject(&self) -> &Subject {
        &self.subject
    }

    /// Tenant owning the token.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Audience backend this token was minted for.
    #[must_use]
    pub const fn audience(&self) -> &BackendName {
        &self.audience
    }

    /// Token expiration timestamp (`exp`).
    #[must_use]
    pub const fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }

    /// Whether the token or its delegation tree has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Verified approval digest `H`, when the target call required approval.
    #[must_use]
    pub const fn approval_digest(&self) -> Option<Sha256Digest> {
        self.approval_digest
    }
}

/// Verified sandbox call-handle proof presented at egress (`ARCH-176`).
///
/// Opaque, like [`DelegationTokenProof`]: made only inside this crate from
/// [`CallHandleClaims`] a verifier produced, read through methods, and
/// altered by nobody. A handle that was redeemed cannot be made fresh again:
///
/// ```compile_fail,E0616
/// fn replay(proof: &mut tatarus_vault::CallHandleProof) {
///     proof.already_consumed = false;
/// }
/// ```
///
/// ```compile_fail,E0451
/// fn forge(subject: tatarus_core::Subject) -> tatarus_vault::CallHandleProof {
///     tatarus_vault::CallHandleProof {
///         handle_id: "ch".to_owned(),
///         subject,
///         tenant_id: "t".to_owned(),
///         target_backend: tatarus_core::BackendName::parse("b").unwrap(),
///         expires_at: tatarus_core::UnixMillis(0),
///         revoked: false,
///         already_consumed: false,
///         approval_digest: None,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallHandleProof {
    handle_id: String,
    subject: Subject,
    tenant_id: String,
    target_backend: BackendName,
    expires_at: UnixMillis,
    revoked: bool,
    already_consumed: bool,
    approval_digest: Option<Sha256Digest>,
}

impl CallHandleProof {
    /// Opaque handle identifier.
    #[must_use]
    pub fn handle_id(&self) -> &str {
        &self.handle_id
    }

    /// Authenticated delegation subject.
    #[must_use]
    pub const fn subject(&self) -> &Subject {
        &self.subject
    }

    /// Tenant owning the handle.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Target backend bound to this call handle.
    #[must_use]
    pub const fn target_backend(&self) -> &BackendName {
        &self.target_backend
    }

    /// Handle expiration timestamp.
    #[must_use]
    pub const fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }

    /// Whether this call handle has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Whether this single-use call handle has already been redeemed.
    #[must_use]
    pub const fn already_consumed(&self) -> bool {
        self.already_consumed
    }

    /// Verified approval digest `H`, when the sandboxed call required approval (`NTG-SWARM-002`).
    #[must_use]
    pub const fn approval_digest(&self) -> Option<Sha256Digest> {
        self.approval_digest
    }
}

/// Proof authorizing a credential release at egress (`ARCH-176`).
///
/// A read-only view: both variants hold an opaque proof that only this crate
/// makes, from claims a [`ReleaseProofVerifier`] produced, so no code outside
/// the crate can build or alter one. The broker accepts it only inside a
/// [`VerifiedReleaseProof`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseProof {
    /// Valid delegation token verified by the gateway.
    DelegationToken(DelegationTokenProof),
    /// Valid call handle issued for a sandboxed call.
    CallHandle(CallHandleProof),
}

impl ReleaseProof {
    /// Seals the claims a verifier stated. The only constructor, and it is
    /// the crate's: [`VerifiedReleaseProof::verify`] is the one caller.
    pub(crate) fn from_claims(claims: ProofClaims) -> Self {
        match claims {
            ProofClaims::DelegationToken(c) => Self::DelegationToken(DelegationTokenProof {
                token_id: c.token_id,
                subject: c.subject,
                tenant_id: c.tenant_id,
                audience: c.audience,
                expires_at: c.expires_at,
                revoked: c.revoked,
                approval_digest: c.approval_digest,
            }),
            ProofClaims::CallHandle(c) => Self::CallHandle(CallHandleProof {
                handle_id: c.handle_id,
                subject: c.subject,
                tenant_id: c.tenant_id,
                target_backend: c.target_backend,
                expires_at: c.expires_at,
                revoked: c.revoked,
                already_consumed: c.already_consumed,
                approval_digest: c.approval_digest,
            }),
        }
    }

    /// The identifier of the proof: the token's `jti` or the handle's id.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::DelegationToken(t) => &t.token_id,
            Self::CallHandle(h) => &h.handle_id,
        }
    }

    /// Subject bound to this proof.
    #[must_use]
    pub const fn subject(&self) -> &Subject {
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
    pub const fn target_backend(&self) -> &BackendName {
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

/// Cryptographic verifier boundary producing the claims a
/// [`VerifiedReleaseProof`] is sealed from (`F101-3`, `TG-AUD-019`).
///
/// Production adapters implement this trait using signature-verified delegation
/// tokens (`tatarus-token::verify`) and server-side authenticated dispatch-record
/// call handles. The verifier is the trust anchor: what it states is what the
/// broker enforces. Everything after it is sealed, so a caller can neither
/// fabricate a proof the verifier did not state nor alter one it did.
pub trait ReleaseProofVerifier {
    /// Verifies `raw_proof` at `now` and returns what it says, or `None` if
    /// signature, key binding, revocation, or handle lookup fails.
    fn verify_proof(&self, raw_proof: &str, now: UnixMillis) -> Option<ProofClaims>;
}

/// Cryptographically authenticated [`ReleaseProof`] sealed against external
/// struct fabrication and alteration (`F101-3`, `TG-AUD-019`).
///
/// Outside `tatarus-vault`, a `VerifiedReleaseProof` can ONLY be produced by
/// [`VerifiedReleaseProof::verify`] through a [`ReleaseProofVerifier`], and
/// the proof inside it can only be read:
///
/// ```compile_fail,E0451
/// fn forge(inner: tatarus_vault::ReleaseProof) -> tatarus_vault::VerifiedReleaseProof {
///     tatarus_vault::VerifiedReleaseProof { inner }
/// }
/// ```
///
/// ```compile_fail,E0616
/// fn swap(verified: &mut tatarus_vault::VerifiedReleaseProof, other: tatarus_vault::ReleaseProof) {
///     verified.inner = other;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReleaseProof {
    inner: ReleaseProof,
}

impl VerifiedReleaseProof {
    /// Verifies `raw_proof` through `verifier` at `now`, returning a sealed
    /// [`VerifiedReleaseProof`] of the claims it stated on success.
    #[must_use]
    pub fn verify(
        verifier: &dyn ReleaseProofVerifier,
        raw_proof: &str,
        now: UnixMillis,
    ) -> Option<Self> {
        verifier.verify_proof(raw_proof, now).map(|claims| Self {
            inner: ReleaseProof::from_claims(claims),
        })
    }

    /// Read-only view of the authenticated [`ReleaseProof`].
    #[must_use]
    pub const fn as_proof(&self) -> &ReleaseProof {
        &self.inner
    }
}
