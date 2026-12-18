//! Normalized federation types, pinned issuer key sets, and fail-closed errors.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::{KeyId, Namespace, ResourceUri, ScopeName, Sha256Digest, UnixMillis};
use tatarus_crypto::pinned::IssuerKey;
use tatarus_crypto::rsa::RsaPublicKey;
use tatarus_crypto::sig::{PublicKey, SignatureAlgorithm};

/// Maximum compact credential size accepted at the federation boundary (16 KiB).
pub const MAX_CREDENTIAL_BYTES: usize = 16 * 1024;

/// Maximum accepted federated credential lifetime (1 hour, 3600 s).
pub const MAX_FEDERATED_LIFETIME_SECS: i64 = 3600;

/// Default maximum number of active `jti` / credential digests retained in an
/// adapter's bounded replay guard.
pub const MAX_REPLAY_ENTRIES: usize = 16_384;

/// Maximum active replay entries attributable to one `(namespace, issuer, principal)`
/// so a single principal holding valid IdP tokens cannot exhaust the shared
/// adapter replay store for other users or workloads.
pub const MAX_REPLAY_ENTRIES_PER_SUBJECT: usize = 256;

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

#[derive(Debug, Clone)]
enum PinnedKeyEntry {
    EcOrEd(PublicKey),
    Rs256(RsaPublicKey),
}

/// Pinned public keys for one federation provider, keyed by exact `kid`.
#[derive(Debug, Clone, Default)]
pub struct PinnedKeySet {
    keys: BTreeMap<String, PinnedKeyEntry>,
}

fn valid_kid(kid: &str) -> bool {
    !kid.is_empty() && kid.len() <= 128 && !kid.chars().any(|c| c.is_control() || c.is_whitespace())
}

impl PinnedKeySet {
    /// Creates an empty key set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a pinned `ES256` or `Ed25519` public key under `kid`.
    ///
    /// # Errors
    /// Refuses empty, oversized, or whitespace/control-bearing `kid` values.
    pub fn insert(
        &mut self,
        kid: impl Into<String>,
        key: PublicKey,
    ) -> Result<(), FederationError> {
        let kid = kid.into();
        if !valid_kid(&kid) {
            return Err(FederationError::MalformedCredential);
        }
        match key.algorithm() {
            SignatureAlgorithm::Es256 | SignatureAlgorithm::Ed25519 => {}
        }
        self.keys.insert(kid, PinnedKeyEntry::EcOrEd(key));
        Ok(())
    }

    /// Inserts a pinned `RS256` public key under `kid` (standard OIDC IdPs such as
    /// Microsoft Entra ID, Okta, and Keycloak).
    ///
    /// # Errors
    /// Refuses empty, oversized, or whitespace/control-bearing `kid` values.
    pub fn insert_rsa(
        &mut self,
        kid: impl Into<String>,
        key: RsaPublicKey,
    ) -> Result<(), FederationError> {
        let kid = kid.into();
        if !valid_kid(&kid) {
            return Err(FederationError::MalformedCredential);
        }
        self.keys.insert(kid, PinnedKeyEntry::Rs256(key));
        Ok(())
    }

    /// Inserts a validated [`IssuerKey`] (`RS256` or `ES256`) under `kid`.
    ///
    /// # Errors
    /// Refuses invalid `kid` values or non-admissible keys.
    pub fn insert_issuer_key(
        &mut self,
        kid: impl Into<String>,
        key: IssuerKey,
    ) -> Result<(), FederationError> {
        if !key.is_admissible() {
            return Err(FederationError::UnsupportedAlgorithm);
        }
        match key {
            IssuerKey::Rs256(rsa) => self.insert_rsa(kid, rsa),
            IssuerKey::Es256(ec) => self.insert(kid, ec),
        }
    }

    /// Looks up a pinned `ES256`/`Ed25519` public key by exact `kid`.
    #[must_use]
    pub fn get(&self, kid: &str) -> Option<&PublicKey> {
        match self.keys.get(kid) {
            Some(PinnedKeyEntry::EcOrEd(key)) => Some(key),
            Some(PinnedKeyEntry::Rs256(_)) | None => None,
        }
    }

    /// Looks up a pinned `RS256` public key by exact `kid`.
    #[must_use]
    pub fn get_rsa(&self, kid: &str) -> Option<&RsaPublicKey> {
        match self.keys.get(kid) {
            Some(PinnedKeyEntry::Rs256(key)) => Some(key),
            Some(PinnedKeyEntry::EcOrEd(_)) | None => None,
        }
    }

    /// Whether any pinned key (`ES256`, `Ed25519`, or `RS256`) is registered under `kid`.
    #[must_use]
    pub fn contains_kid(&self, kid: &str) -> bool {
        self.keys.contains_key(kid)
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
    /// The subject as the provider wrote it (`sub`, or the ARN of an AWS STS credential):
    /// what the provider's introspection endpoint reports for the credential's session, and
    /// what the Token Service derives the person's handle from.
    pub subject: String,
    /// When the provider issued the credential (`iat`). A session started no later than this.
    pub issued_at: UnixMillis,
    /// When the user authenticated (`auth_time`), if attested on a three-legged credential.
    /// Always `None` on two-legged credentials or when the provider omitted `auth_time`.
    pub auth_time: Option<UnixMillis>,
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
    /// The adapter's replay identity, derived only from verified claims. For OIDC
    /// with a required jti this binds the namespace, exact issuer and token ID.
    /// Signing the same ID again must not create another replay slot.
    pub replay_key: Sha256Digest,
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
    /// JWS `typ` header is missing, disallowed, or mismatches the provider profile.
    #[error("unexpected or missing token type")]
    InvalidTokenType,
    /// `iss` does not exactly match the configured pinned issuer.
    #[error("issuer mismatch")]
    IssuerMismatch,
    /// `aud` does not match the configured audience allowlist.
    #[error("audience mismatch")]
    AudienceMismatch,
    /// Tenant / AWS account / GCP project / role / client allowlist mismatch.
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
    /// Credential `jti` or signed input was already accepted within its validity window.
    #[error("federated credential replay detected")]
    ReplayDetected,
    /// Replay guard capacity is saturated with unexpired tokens (fail closed).
    #[error("federation replay guard capacity exceeded")]
    ReplayStoreFull,
    /// An adapter is already registered for this `(tenant, provider)` pair.
    #[error("federation adapter already registered for this tenant and provider")]
    DuplicateRegistration,
}
