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

/// Validates a `CallHandleProof::handle_id` or `DelegationTokenProof::token_id`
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

/// What a presented delegation token says, as a [`ReleaseProofVerifier`]
/// reports it once it has authenticated the token (`ARCH-176`).
///
/// This is the verifier's answer, not an authorization. The fields are public
/// because the adapter behind the port has to fill them in, and nothing in
/// this crate takes one from a caller: a release request carries the presented
/// text, and the broker asks its own verifier about it. Whether the token is
/// revoked is not a field. The port answers that through
/// [`ReleaseProofVerifier::is_revoked`], which refuses by default (`EM-05`).
///
/// The claims without a status field compile:
///
/// ```
/// fn claims(
///     subject: tatarus_core::Subject,
///     audience: tatarus_core::BackendName,
///     expires_at: tatarus_core::UnixMillis,
/// ) -> tatarus_vault::DelegationTokenProof {
///     tatarus_vault::DelegationTokenProof {
///         token_id: "jti".to_owned(),
///         subject,
///         tenant_id: "tenant-a".to_owned(),
///         audience,
///         expires_at,
///         approval_digest: None,
///     }
/// }
/// ```
///
/// The same code with `revoked: false` added does not. (The error code is
/// documentary: stable rustdoc does not check it. The example above differs
/// by that one line, which is what holds the failure to this one reason.)
///
/// ```compile_fail,E0560
/// fn unrevoked_by_assertion(
///     subject: tatarus_core::Subject,
///     audience: tatarus_core::BackendName,
///     expires_at: tatarus_core::UnixMillis,
/// ) -> tatarus_vault::DelegationTokenProof {
///     tatarus_vault::DelegationTokenProof {
///         token_id: "jti".to_owned(),
///         subject,
///         tenant_id: "tenant-a".to_owned(),
///         audience,
///         expires_at,
///         revoked: false,
///         approval_digest: None,
///     }
/// }
/// ```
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
    /// Approval digest `H` the token carries when the target call required approval.
    pub approval_digest: Option<Sha256Digest>,
}

/// What a presented sandbox call handle stands for, as a
/// [`ReleaseProofVerifier`] reports it once it has found the handle in the
/// server-side dispatch record (`ARCH-176`).
///
/// As with [`DelegationTokenProof`], this is the verifier's answer and not an
/// authorization. Whether the handle is revoked or was already redeemed are
/// not fields: the port answers them through
/// [`ReleaseProofVerifier::is_revoked`] and
/// [`ReleaseProofVerifier::is_consumed`], which both refuse by default
/// (`EM-05`).
///
/// The claims without a status field compile:
///
/// ```
/// fn claims(
///     subject: tatarus_core::Subject,
///     target_backend: tatarus_core::BackendName,
///     expires_at: tatarus_core::UnixMillis,
/// ) -> tatarus_vault::CallHandleProof {
///     tatarus_vault::CallHandleProof {
///         handle_id: "ch".to_owned(),
///         subject,
///         tenant_id: "tenant-a".to_owned(),
///         target_backend,
///         expires_at,
///         approval_digest: None,
///     }
/// }
/// ```
///
/// The same code with `already_consumed: false` added does not (error code
/// documentary, as on [`DelegationTokenProof`]):
///
/// ```compile_fail,E0560
/// fn unredeemed_by_assertion(
///     subject: tatarus_core::Subject,
///     target_backend: tatarus_core::BackendName,
///     expires_at: tatarus_core::UnixMillis,
/// ) -> tatarus_vault::CallHandleProof {
///     tatarus_vault::CallHandleProof {
///         handle_id: "ch".to_owned(),
///         subject,
///         tenant_id: "tenant-a".to_owned(),
///         target_backend,
///         expires_at,
///         already_consumed: false,
///         approval_digest: None,
///     }
/// }
/// ```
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
    /// Approval digest `H` the handle carries when the sandboxed call required approval (`NTG-SWARM-002`).
    pub approval_digest: Option<Sha256Digest>,
}

/// The claims of a presented delegation token or call handle, as a
/// [`ReleaseProofVerifier`] reports them (`ARCH-176`).
///
/// It authorizes nothing. No function of this crate takes one from a caller:
/// the broker obtains it from its own verifier inside a release, together
/// with that verifier's answers about revocation and redemption (`EM-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseProof {
    /// Claims of a delegation token.
    DelegationToken(DelegationTokenProof),
    /// Claims of a call handle issued for a sandboxed call.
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

    /// Approval digest `H` bound to this proof, if present (`NTG-SWARM-002`).
    #[must_use]
    pub const fn approval_digest(&self) -> Option<Sha256Digest> {
        match self {
            Self::DelegationToken(t) => t.approval_digest,
            Self::CallHandle(h) => h.approval_digest,
        }
    }
}

/// The port that authenticates a presented proof before it can release a
/// credential (`F101-3`, `TG-AUD-019`, `EM-05`).
///
/// A host installs exactly one implementation when it builds the broker
/// ([`crate::VaultBroker::new`]). The broker asks it inside every release, at
/// that release's `now`, and no caller of a release can supply another.
///
/// # Trust assumption
///
/// This crate links no cryptography and holds neither the revocation list nor
/// the dispatch record. It cannot check a signature, a key binding, a
/// revocation or a redemption itself, so whoever implements this trait is
/// trusted for all four and a release is exactly as sound as that
/// implementation. One that answers without checking brings back the hole
/// `EM-05` closed. Implement it once, in the trust service that hosts the
/// broker (`ARCH-178`), over `tatarus-token`'s `verify`, the node's revocation
/// copy and the server-side dispatch record, and review every
/// `impl ReleaseProofVerifier` and every call of [`crate::VaultBroker::new`]
/// as part of the trust boundary.
///
/// The port answers three questions and decides nothing. Expiry, identifier
/// shape, single use within this process, audience, tenant, the secret's
/// backend binding and the approval digest `H` are the broker's own checks.
///
/// The two status questions refuse by default, so an implementation that only
/// authenticates releases nothing. An implementation whose own dependency is
/// down or stale must refuse as well: answer `None`, or leave the status
/// answers at `true`.
pub trait ReleaseProofVerifier {
    /// Authenticates `raw_proof`, the text the caller presented, at `now`.
    ///
    /// Returns what the proof says only if it is authentic: for a delegation
    /// token, the signature under a pinned issuer key, the token type, the
    /// single audience and the key binding to the presenter; for a call
    /// handle, a record of that handle in the server-side dispatch record.
    /// Every field of the answer comes from what was authenticated or from the
    /// route the call arrived on, never from request content. Anything else is
    /// `None`, and the cases are not told apart.
    fn verify_proof(&self, raw_proof: &str, now: UnixMillis) -> Option<ReleaseProof>;

    /// Whether `proof`, or the token, delegation tree, subject or handle it
    /// names, is revoked at `now`.
    ///
    /// The default answers `true`: an implementation that does not consult a
    /// revocation list releases nothing (`EM-05`).
    fn is_revoked(&self, _proof: &ReleaseProof, _now: UnixMillis) -> bool {
        true
    }

    /// Whether the dispatch record shows that `proof`, which is good for one
    /// call, was already redeemed at `now`. Asked for every proof the broker
    /// treats as single-use: a call handle, and a delegation token that
    /// carries an approval digest. Not asked for a reusable delegation token.
    ///
    /// The default answers `true`: an implementation with no dispatch record
    /// releases nothing against a single-use proof (`EM-05`).
    fn is_consumed(&self, _proof: &ReleaseProof, _now: UnixMillis) -> bool {
        true
    }
}
