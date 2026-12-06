//! Normalized federation types, pinned issuer key sets, and fail-closed errors.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::{KeyId, Namespace, ResourceUri, ScopeName, Sha256Digest, UnixMillis};
use tatarus_crypto::sig::{PublicKey, SignatureAlgorithm};

/// Maximum compact credential size accepted at the federation boundary (16 KiB).
pub const MAX_CREDENTIAL_BYTES: usize = 16 * 1024;

/// Maximum accepted federated credential lifetime (1 hour, 3600 s).
pub const MAX_FEDERATED_LIFETIME_SECS: i64 = 3600;

/// Supported federation providers (`RMP-032`, `RMP-034`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProviderKind {
    /// Keycloak OIDC/OAuth 2.1 realm.
    Keycloak,
    /// Microsoft Entra ID / Entra Agent ID & OBO.
    Entra,
    /// Okta or PingFederate OIDC/OAuth 2.1 authorization server.
    Okta,
    /// AWS Security Token Service (`AssumeRoleWithWebIdentity` / verified STS attestation).
    AwsSts,
    /// Google Cloud Security Token Service / Workload Identity Federation.
    GcpSts,
}

/// Whether the credential represents an autonomous workload/agent (`TwoLegged`)
/// or a human-delegated OAuth 2.1/OIDC session (`ThreeLegged`) (`RMP-032`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthFlow {
    /// Client credentials, workload identity, or Agent ID without a human user.
    TwoLegged,
    /// Human-delegated OIDC/OAuth 2.1 session carrying user subject and session binding.
    ThreeLegged,
}

/// Pinned public keys for one federation provider, keyed by exact `kid`.
#[derive(Debug, Clone, Default)]
pub struct PinnedKeySet {
    keys: BTreeMap<String, PublicKey>,
}

impl PinnedKeySet {
    /// Creates an empty key set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a pinned public key under `kid`.
    ///
    /// # Errors
    /// Refuses empty `kid` values or unsupported algorithms (only `ES256` and `Ed25519` are accepted).
    pub fn insert(
        &mut self,
        kid: impl Into<String>,
        key: PublicKey,
    ) -> Result<(), FederationError> {
        let kid = kid.into();
        if kid.is_empty() || kid.len() > 128 {
            return Err(FederationError::MalformedCredential);
        }
        match key.algorithm() {
            SignatureAlgorithm::Es256 | SignatureAlgorithm::Ed25519 => {}
        }
        self.keys.insert(kid, key);
        Ok(())
    }

    /// Looks up a pinned key by exact `kid`.
    #[must_use]
    pub fn get(&self, kid: &str) -> Option<&PublicKey> {
        self.keys.get(kid)
    }

    /// Number of pinned keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the key set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Normalized, verified identity produced by a federation adapter (`RMP-032`, `RMP-034`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedIdentity {
    /// Originating federation provider.
    pub provider: ProviderKind,
    /// Verified authentication flow (two-legged vs three-legged).
    pub flow: AuthFlow,
    /// Verified issuer identifier.
    pub issuer: String,
    /// Verified TatarusGate tenant namespace bound to the provider/tenant config.
    pub tenant: Namespace,
    /// Principal identifier (user OID/sub on 3-legged; app/workload/ARN/principal on 2-legged).
    pub principal: String,
    /// Optional client/agent application identifier (`azp`, `cid`, `client_id`, role name).
    pub client_id: Option<String>,
    /// Optional IdP session identifier (`sid`, mandatory for 3-legged flows).
    pub session_id: Option<String>,
    /// Expiry of the upstream federated credential / session.
    pub expires_at: UnixMillis,
    /// Validated scopes granted by the upstream credential.
    pub scopes: BTreeSet<ScopeName>,
    /// Key ID of the pinned provider key that verified this credential.
    pub verified_key_id: KeyId,
    /// SHA-256 digest of the raw presented credential (never store raw tokens in logs/receipts).
    pub credential_digest: Sha256Digest,
}

/// Token Service RFC 8693 exchange bootstrap produced after verifying a federated credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeBootstrap {
    /// Verified federated identity.
    pub identity: FederatedIdentity,
    /// Target audience URI for the initial TatarusGate delegation token.
    pub target_audience: ResourceUri,
    /// Upper bound on the minted delegation tree lifetime (never exceeds `identity.expires_at`).
    pub max_tree_ends_at: UnixMillis,
}

/// Fail-closed federation verification errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FederationError {
    /// No adapter is registered for the requested provider.
    #[error("federation provider is not configured")]
    ProviderNotConfigured,
    /// Credential is empty, oversized, or not valid compact JWS/JSON.
    #[error("federated credential is malformed")]
    MalformedCredential,
    /// Key or header algorithm is outside the allowed profile.
    #[error("unsupported signature algorithm")]
    UnsupportedAlgorithm,
    /// `kid` is missing or not in the provider's pinned key set.
    #[error("signing key is not pinned for this provider")]
    UnknownKey,
    /// Cryptographic signature verification failed.
    #[error("federated credential signature verification failed")]
    InvalidSignature,
    /// `iss` does not exactly match the configured pinned issuer.
    #[error("issuer mismatch")]
    IssuerMismatch,
    /// `aud` does not match the configured audience.
    #[error("audience mismatch")]
    AudienceMismatch,
    /// Tenant / AWS account / GCP project / role allowlist mismatch.
    #[error("tenant or account scope mismatch")]
    TenantMismatch,
    /// Credential does not match the expected two-legged or three-legged flow.
    #[error("credential flow does not match requested flow")]
    FlowMismatch,
    /// Required identity claim (`sub`, `sid`, `tid`, `arn`, `principal`, etc.) is missing or invalid.
    #[error("required identity claim missing or invalid")]
    MissingClaim,
    /// Credential is expired, not yet valid, or exceeds the maximum accepted lifetime.
    #[error("federated credential is outside its validity window")]
    TimeWindow,
}
