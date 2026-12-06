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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVaultSecretRef {
    vault_kind: ExternalVaultKind,
    tenant_id: String,
    secret_path: String,
}

impl TryFrom<RawVaultSecretRef> for VaultSecretRef {
    type Error = SecretRefError;

    fn try_from(raw: RawVaultSecretRef) -> Result<Self, Self::Error> {
        Self::new(raw.vault_kind, &raw.tenant_id, &raw.secret_path)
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
        })
    }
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
}
