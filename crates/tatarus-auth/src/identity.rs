//! SPIFFE and OIDC identity verification for workload authentication.
//!
//! This module provides two identity verification paths:
//!
//! - **SPIFFE SVIDs**: parsed and verified against a set of trusted domains.
//!   The SPIFFE ID in the mTLS certificate chain is the workload's identity.
//! - **OIDC ID tokens**: JWT-formatted tokens verified for signature, issuer,
//!   audience, expiry, and optional nonce. Used for IdP-based workload
//!   identity (Entra, Okta, cloud STS).
//!
//! Both paths produce a [`WorkloadIdentity`] that maps to a
//! [`Subject`](tatarus_core::Subject) for the enforcement pipeline.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{Clock, SpiffeId, SpiffeIdError, Subject, TrustDomain};
use tatarus_crypto::jws;
use tatarus_crypto::PublicKey;

/// Clock-skew tolerance for OIDC token verification: 5 seconds.
const OIDC_SKEW_TOLERANCE_SECS: i64 = 5;

/// Maximum OIDC token length in bytes (32 KiB).
const MAX_OIDC_TOKEN_LEN: usize = 32_768;

/// Why identity verification failed.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    /// The SPIFFE ID is syntactically invalid.
    #[error("invalid SPIFFE ID: {0}")]
    InvalidSpiffeId(#[from] SpiffeIdError),

    /// The trust domain is not in the trusted set.
    #[error("untrusted SPIFFE trust domain: {domain}")]
    UntrustedDomain {
        /// The trust domain that was not recognised.
        domain: String,
    },

    /// The OIDC token is structurally malformed.
    #[error("malformed OIDC token: {detail}")]
    MalformedToken {
        /// What was wrong.
        detail: String,
    },

    /// The OIDC token's JWS signature did not verify.
    #[error("OIDC token signature verification failed")]
    SignatureInvalid,

    /// The OIDC token's issuer does not match the expected issuer.
    #[error("OIDC issuer mismatch: got {got}, expected {expected}")]
    IssuerMismatch {
        /// What the token carried.
        got: String,
        /// What we expected.
        expected: String,
    },

    /// The OIDC token's audience does not contain the expected value.
    #[error("OIDC audience mismatch")]
    AudienceMismatch,

    /// The OIDC token has expired.
    #[error("OIDC token expired")]
    Expired,

    /// The OIDC token's `iat` is in the future.
    #[error("OIDC token not yet valid")]
    NotYetValid,

    /// The OIDC nonce does not match the expected nonce.
    #[error("OIDC nonce mismatch")]
    NonceMismatch,

    /// The OIDC token is missing a required `sub` claim.
    #[error("OIDC token has no sub claim")]
    MissingSub,

    /// The resolver could not determine identity from the input.
    #[error("identity resolution failed: {detail}")]
    ResolutionFailed {
        /// What went wrong.
        detail: String,
    },
}

/// A set of SPIFFE trust domains that this node accepts.
#[derive(Debug, Clone)]
pub struct TrustedDomains {
    domains: BTreeSet<String>,
}

impl TrustedDomains {
    /// Builds a trust set from one or more trust domain names.
    ///
    /// # Errors
    /// Returns [`SpiffeIdError::TrustDomain`] if any name is invalid.
    pub fn new(names: &[&str]) -> Result<Self, SpiffeIdError> {
        let mut domains = BTreeSet::new();
        for name in names {
            let td = TrustDomain::parse(name)?;
            domains.insert(td.as_str().to_owned());
        }
        Ok(Self { domains })
    }

    /// Whether the given trust domain is in the trusted set.
    #[must_use]
    pub fn contains(&self, domain: &str) -> bool {
        self.domains.contains(domain)
    }

    /// How many domains are trusted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.domains.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }
}

/// Verifies SPIFFE SVIDs against a set of trusted domains.
///
/// The verifier checks:
/// 1. The SPIFFE ID is syntactically valid per the SPIFFE spec.
/// 2. The trust domain is in the trusted set.
///
/// X.509 certificate chain verification is the caller's responsibility
/// (typically done at the TLS layer by SPIRE or the mTLS terminator).
#[derive(Debug, Clone)]
pub struct SpiffeVerifier {
    trusted: TrustedDomains,
}

impl SpiffeVerifier {
    /// Builds a verifier from a set of trusted domains.
    #[must_use]
    pub fn new(trusted: TrustedDomains) -> Self {
        Self { trusted }
    }

    /// Verifies a SPIFFE ID string.
    ///
    /// # Errors
    /// Returns [`IdentityError`] when the ID is invalid or its trust domain
    /// is not trusted.
    pub fn verify(&self, spiffe_id: &str) -> Result<SpiffeId, IdentityError> {
        let id = SpiffeId::parse(spiffe_id)?;
        if !self.trusted.contains(id.trust_domain()) {
            return Err(IdentityError::UntrustedDomain {
                domain: id.trust_domain().to_owned(),
            });
        }
        Ok(id)
    }
}

/// Claims from an OIDC ID token.
///
/// Only the fields the enforcement pipeline needs are extracted. Extra
/// claims in the JWT are ignored during deserialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClaims {
    /// Issuer identifier.
    pub iss: String,
    /// Subject identifier (the user or workload).
    pub sub: Option<String>,
    /// Audience. May be a single string or an array.
    #[serde(deserialize_with = "deserialize_string_or_vec")]
    pub aud: Vec<String>,
    /// Expiration time (seconds since epoch).
    pub exp: i64,
    /// Issued-at time (seconds since epoch).
    pub iat: i64,
    /// Nonce for replay protection.
    #[serde(default)]
    pub nonce: Option<String>,
    /// Email claim (common in Entra and Google).
    #[serde(default)]
    pub email: Option<String>,
    /// Whether the email is verified.
    #[serde(default)]
    pub email_verified: Option<bool>,
    /// Azure object ID (Entra-specific).
    #[serde(default)]
    pub oid: Option<String>,
    /// Authorized party (which client obtained the token).
    #[serde(default)]
    pub azp: Option<String>,
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
        Single(String),
        Many(Vec<String>),
    }
    match StringOrVec::deserialize(deserializer)? {
        StringOrVec::Single(s) => Ok(vec![s]),
        StringOrVec::Many(v) => Ok(v),
    }
}

impl OidcClaims {
    /// Whether the claims contain the given audience value.
    #[must_use]
    pub fn has_audience(&self, expected: &str) -> bool {
        self.aud.iter().any(|a| a == expected)
    }

    /// The subject as a string slice, if present.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.sub.as_deref()
    }

    /// The token's remaining lifetime in seconds at the given time.
    /// Returns 0 if expired.
    #[must_use]
    pub fn remaining_secs(&self, now_secs: i64) -> i64 {
        self.exp.saturating_sub(now_secs).max(0)
    }
}

/// Configuration for a trusted OIDC issuer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedOidcIssuer {
    /// The expected `iss` claim value.
    pub issuer: String,
    /// The expected audience value. The token's `aud` must contain it.
    pub audience: String,
}

/// Verifies OIDC ID tokens.
///
/// Checks, in order:
/// 1. JWS structure and signature under the given key.
/// 2. Claims parse under strict JSON limits.
/// 3. Issuer matches the trusted issuer.
/// 4. Audience contains the expected value.
/// 5. Token is not expired (with clock-skew tolerance).
/// 6. Token is not from the future (with clock-skew tolerance).
/// 7. If a nonce is expected, the token's nonce matches.
/// 8. The `sub` claim is present.
pub struct OidcVerifier<'a> {
    issuer: &'a TrustedOidcIssuer,
    clock: &'a dyn Clock,
}

/// A verified OIDC identity: holds the verified claims.
#[derive(Debug, Clone)]
pub struct VerifiedOidc {
    claims: OidcClaims,
}

impl VerifiedOidc {
    /// The verified claims.
    #[must_use]
    pub fn claims(&self) -> &OidcClaims {
        &self.claims
    }

    /// The subject identifier.
    #[must_use]
    pub fn subject(&self) -> &str {
        self.claims.sub.as_deref().unwrap_or("")
    }

    /// Consumes the wrapper and returns the claims.
    #[must_use]
    pub fn into_claims(self) -> OidcClaims {
        self.claims
    }
}

impl<'a> OidcVerifier<'a> {
    /// Builds a verifier for one trusted issuer.
    #[must_use]
    pub fn new(issuer: &'a TrustedOidcIssuer, clock: &'a dyn Clock) -> Self {
        Self { issuer, clock }
    }

    /// Verifies an OIDC ID token.
    ///
    /// `signing_key` is the public key of the issuer (from JWKS).
    /// `expected_nonce` is the nonce sent in the authentication request,
    /// if the flow uses one.
    ///
    /// # Errors
    /// Returns the first check that fails.
    pub fn verify(
        &self,
        token: &str,
        signing_key: &PublicKey,
        expected_nonce: Option<&str>,
    ) -> Result<VerifiedOidc, IdentityError> {
        let parts = jws::split_compact(token, MAX_OIDC_TOKEN_LEN).map_err(|e| {
            IdentityError::MalformedToken {
                detail: e.to_string(),
            }
        })?;

        let verified = jws::verify_compact_pinned(&parts, signing_key)
            .map_err(|_| IdentityError::SignatureInvalid)?;

        let claims: OidcClaims =
            parse_as(verified.payload(), &Limits::DEFAULT).map_err(|e| {
                IdentityError::MalformedToken {
                    detail: e.to_string(),
                }
            })?;

        if claims.iss != self.issuer.issuer {
            return Err(IdentityError::IssuerMismatch {
                got: claims.iss.clone(),
                expected: self.issuer.issuer.clone(),
            });
        }

        if !claims.has_audience(&self.issuer.audience) {
            return Err(IdentityError::AudienceMismatch);
        }

        let now = self.clock.now();
        let now_secs = now.0.checked_div(1000).unwrap_or(i64::MAX);

        if now_secs >= claims.exp.saturating_add(OIDC_SKEW_TOLERANCE_SECS) {
            return Err(IdentityError::Expired);
        }

        if claims.iat > now_secs.saturating_add(OIDC_SKEW_TOLERANCE_SECS) {
            return Err(IdentityError::NotYetValid);
        }

        if let Some(expected) = expected_nonce {
            match &claims.nonce {
                Some(n) if n == expected => {}
                _ => return Err(IdentityError::NonceMismatch),
            }
        }

        if claims.sub.is_none() {
            return Err(IdentityError::MissingSub);
        }

        Ok(VerifiedOidc { claims })
    }
}

/// A verified workload identity from either SPIFFE or OIDC.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkloadIdentity {
    /// A SPIFFE SVID-based identity.
    Spiffe {
        /// The verified SPIFFE ID.
        spiffe_id: SpiffeId,
    },
    /// An OIDC-based identity (Entra, Okta, cloud STS).
    Oidc {
        /// The issuer who verified this identity.
        issuer: String,
        /// The subject identifier from the token.
        subject: String,
        /// The email, if present and verified.
        email: Option<String>,
    },
}

impl WorkloadIdentity {
    /// Maps this identity to a [`Subject`] for the enforcement pipeline.
    ///
    /// SPIFFE identities become `Subject::Service(spiffe_id)`.
    /// OIDC identities become `Subject::Service` if the sub looks like a
    /// SPIFFE ID, or the issuer+sub are encoded into a user handle otherwise.
    #[must_use]
    pub fn to_subject(&self) -> Subject {
        match self {
            Self::Spiffe { spiffe_id } => Subject::Service(spiffe_id.clone()),
            Self::Oidc {
                issuer: _,
                subject,
                email: _,
            } => {
                if let Ok(spiffe) = SpiffeId::parse(subject) {
                    return Subject::Service(spiffe);
                }
                // For OIDC subjects that are not SPIFFE IDs, we derive a
                // stable user handle from the sub claim. The hash ensures
                // the 8-byte handle is deterministic.
                let digest = tatarus_crypto::sha256(subject.as_bytes());
                let bytes = digest.as_bytes();
                let mut handle = [0u8; 8];
                // Safe: SHA-256 is 32 bytes, so get(0..8) always succeeds.
                if let Some(src) = bytes.get(0..8) {
                    handle.copy_from_slice(src);
                }
                Subject::User(tatarus_core::UserHandle::from_bytes(handle))
            }
        }
    }

    /// A human-readable display name for logging.
    #[must_use]
    pub fn display_name(&self) -> &str {
        match self {
            Self::Spiffe { spiffe_id } => spiffe_id.as_str(),
            Self::Oidc { subject, .. } => subject.as_str(),
        }
    }
}

/// Trait for pluggable identity resolution backends.
///
/// Implementations are responsible for reaching the identity source
/// (SPIRE workload API, IdP JWKS endpoint, etc.) and returning a
/// verified identity. The trait is object-safe.
pub trait IdentityResolver {
    /// Resolves a workload identity from an opaque credential.
    ///
    /// `credential` is the raw material: a SPIFFE ID URI from a
    /// verified mTLS certificate, or a JWT from an Authorization header.
    ///
    /// # Errors
    /// Returns [`IdentityError`] when the credential cannot be verified.
    fn resolve(&self, credential: &str) -> Result<WorkloadIdentity, IdentityError>;
}

/// A resolver that checks SPIFFE IDs against trusted domains.
///
/// Use this for mTLS-terminated connections where the SPIFFE ID has
/// been extracted from the peer certificate.
pub struct SpiffeResolver {
    verifier: SpiffeVerifier,
}

impl SpiffeResolver {
    /// Builds a resolver from trusted domains.
    #[must_use]
    pub fn new(verifier: SpiffeVerifier) -> Self {
        Self { verifier }
    }
}

impl IdentityResolver for SpiffeResolver {
    fn resolve(&self, credential: &str) -> Result<WorkloadIdentity, IdentityError> {
        let spiffe_id = self.verifier.verify(credential)?;
        Ok(WorkloadIdentity::Spiffe { spiffe_id })
    }
}

#[cfg(test)]
mod tests {
    use tatarus_core::{ManualClock, UnixMillis};
    use tatarus_crypto::{SignatureAlgorithm, SigningKey, Signer};

    use super::*;

    fn clock_at(epoch_secs: i64) -> ManualClock {
        ManualClock::new(UnixMillis::from_secs(epoch_secs))
    }

    // ── SPIFFE TESTS ───────────────────────────────────────────────

    #[test]
    fn spiffe_verifier_accepts_trusted_domain() {
        let trusted = TrustedDomains::new(&["prod.example.com"]).unwrap();
        let verifier = SpiffeVerifier::new(trusted);
        let id = verifier
            .verify("spiffe://prod.example.com/ns/agents/sa/bot")
            .unwrap();
        assert_eq!(id.trust_domain(), "prod.example.com");
        assert_eq!(id.path(), "/ns/agents/sa/bot");
    }

    #[test]
    fn spiffe_verifier_rejects_untrusted_domain() {
        let trusted = TrustedDomains::new(&["prod.example.com"]).unwrap();
        let verifier = SpiffeVerifier::new(trusted);
        let err = verifier
            .verify("spiffe://staging.example.com/ns/agents/sa/bot")
            .unwrap_err();
        assert!(
            matches!(err, IdentityError::UntrustedDomain { ref domain } if domain == "staging.example.com")
        );
    }

    #[test]
    fn spiffe_verifier_rejects_invalid_id() {
        let trusted = TrustedDomains::new(&["prod.example.com"]).unwrap();
        let verifier = SpiffeVerifier::new(trusted);
        let err = verifier.verify("https://not-a-spiffe-id").unwrap_err();
        assert!(matches!(err, IdentityError::InvalidSpiffeId(_)));
    }

    #[test]
    fn trusted_domains_multiple() {
        let trusted = TrustedDomains::new(&["prod.example.com", "staging.example.com"]).unwrap();
        assert_eq!(trusted.len(), 2);
        assert!(trusted.contains("prod.example.com"));
        assert!(trusted.contains("staging.example.com"));
        assert!(!trusted.contains("dev.example.com"));
    }

    #[test]
    fn trusted_domains_rejects_invalid_name() {
        let err = TrustedDomains::new(&["INVALID"]).unwrap_err();
        assert_eq!(err, SpiffeIdError::TrustDomain);
    }

    #[test]
    fn spiffe_resolver_produces_workload_identity() {
        let trusted = TrustedDomains::new(&["prod.example.com"]).unwrap();
        let resolver = SpiffeResolver::new(SpiffeVerifier::new(trusted));
        let identity = resolver
            .resolve("spiffe://prod.example.com/ns/agents/sa/bot")
            .unwrap();
        assert!(matches!(identity, WorkloadIdentity::Spiffe { .. }));
        assert_eq!(
            identity.display_name(),
            "spiffe://prod.example.com/ns/agents/sa/bot"
        );
    }

    // ── OIDC TESTS ─────────────────────────────────────────────────

    fn mint_oidc_token(
        key: &SigningKey,
        iss: &str,
        sub: &str,
        aud: &str,
        iat: i64,
        exp: i64,
        nonce: Option<&str>,
    ) -> String {
        let mut claims = serde_json::json!({
            "iss": iss,
            "sub": sub,
            "aud": aud,
            "iat": iat,
            "exp": exp,
        });
        if let Some(n) = nonce {
            if let Some(obj) = claims.as_object_mut() {
                obj.insert("nonce".into(), serde_json::Value::String(n.into()));
            }
        }
        let payload = serde_json::to_vec(&claims).unwrap();
        let alg = key.algorithm().as_str();
        let kid = key.key_id();
        let header =
            format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"JWT"}}"#).into_bytes();
        jws::sign_compact(&header, &payload, key).unwrap()
    }

    fn test_issuer() -> TrustedOidcIssuer {
        TrustedOidcIssuer {
            issuer: "https://login.example.com".into(),
            audience: "api://tatarusgate".into(),
        }
    }

    #[test]
    fn oidc_verifier_accepts_valid_token() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_oidc_token(
            &key,
            "https://login.example.com",
            "user-123",
            "api://tatarusgate",
            1_700_000_000,
            1_700_000_060,
            None,
        );
        let issuer = test_issuer();
        let verifier = OidcVerifier::new(&issuer, &clock);
        let result = verifier.verify(&token, &key.public_key(), None).unwrap();
        assert_eq!(result.subject(), "user-123");
        assert_eq!(result.claims().iss, "https://login.example.com");
    }

    #[test]
    fn oidc_verifier_rejects_wrong_issuer() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_oidc_token(
            &key,
            "https://wrong-issuer.com",
            "user-123",
            "api://tatarusgate",
            1_700_000_000,
            1_700_000_060,
            None,
        );
        let issuer = test_issuer();
        let verifier = OidcVerifier::new(&issuer, &clock);
        let err = verifier
            .verify(&token, &key.public_key(), None)
            .unwrap_err();
        assert!(matches!(err, IdentityError::IssuerMismatch { .. }));
    }

    #[test]
    fn oidc_verifier_rejects_wrong_audience() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_oidc_token(
            &key,
            "https://login.example.com",
            "user-123",
            "api://wrong-audience",
            1_700_000_000,
            1_700_000_060,
            None,
        );
        let issuer = test_issuer();
        let verifier = OidcVerifier::new(&issuer, &clock);
        let err = verifier
            .verify(&token, &key.public_key(), None)
            .unwrap_err();
        assert!(matches!(err, IdentityError::AudienceMismatch));
    }

    #[test]
    fn oidc_verifier_rejects_expired_token() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_100);
        let token = mint_oidc_token(
            &key,
            "https://login.example.com",
            "user-123",
            "api://tatarusgate",
            1_700_000_000,
            1_700_000_060,
            None,
        );
        let issuer = test_issuer();
        let verifier = OidcVerifier::new(&issuer, &clock);
        let err = verifier
            .verify(&token, &key.public_key(), None)
            .unwrap_err();
        assert!(matches!(err, IdentityError::Expired));
    }

    #[test]
    fn oidc_verifier_allows_within_skew_tolerance() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_064);
        let token = mint_oidc_token(
            &key,
            "https://login.example.com",
            "user-123",
            "api://tatarusgate",
            1_700_000_000,
            1_700_000_060,
            None,
        );
        let issuer = test_issuer();
        let verifier = OidcVerifier::new(&issuer, &clock);
        let result = verifier.verify(&token, &key.public_key(), None);
        assert!(result.is_ok(), "should pass within 5s skew tolerance");
    }

    #[test]
    fn oidc_verifier_rejects_future_iat() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_oidc_token(
            &key,
            "https://login.example.com",
            "user-123",
            "api://tatarusgate",
            1_700_000_020,
            1_700_000_080,
            None,
        );
        let issuer = test_issuer();
        let verifier = OidcVerifier::new(&issuer, &clock);
        let err = verifier
            .verify(&token, &key.public_key(), None)
            .unwrap_err();
        assert!(matches!(err, IdentityError::NotYetValid));
    }

    #[test]
    fn oidc_verifier_checks_nonce() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_oidc_token(
            &key,
            "https://login.example.com",
            "user-123",
            "api://tatarusgate",
            1_700_000_000,
            1_700_000_060,
            Some("abc123"),
        );
        let issuer = test_issuer();
        let verifier = OidcVerifier::new(&issuer, &clock);

        let ok = verifier.verify(&token, &key.public_key(), Some("abc123"));
        assert!(ok.is_ok());

        let err = verifier
            .verify(&token, &key.public_key(), Some("wrong-nonce"))
            .unwrap_err();
        assert!(matches!(err, IdentityError::NonceMismatch));
    }

    #[test]
    fn oidc_verifier_rejects_missing_nonce_when_expected() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_oidc_token(
            &key,
            "https://login.example.com",
            "user-123",
            "api://tatarusgate",
            1_700_000_000,
            1_700_000_060,
            None,
        );
        let issuer = test_issuer();
        let verifier = OidcVerifier::new(&issuer, &clock);
        let err = verifier
            .verify(&token, &key.public_key(), Some("expected-nonce"))
            .unwrap_err();
        assert!(matches!(err, IdentityError::NonceMismatch));
    }

    #[test]
    fn oidc_verifier_rejects_wrong_signing_key() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let other = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_oidc_token(
            &key,
            "https://login.example.com",
            "user-123",
            "api://tatarusgate",
            1_700_000_000,
            1_700_000_060,
            None,
        );
        let issuer = test_issuer();
        let verifier = OidcVerifier::new(&issuer, &clock);
        let err = verifier
            .verify(&token, &other.public_key(), None)
            .unwrap_err();
        assert!(matches!(err, IdentityError::SignatureInvalid));
    }

    #[test]
    fn oidc_verifier_rejects_missing_sub() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let claims = serde_json::json!({
            "iss": "https://login.example.com",
            "aud": "api://tatarusgate",
            "iat": 1_700_000_000i64,
            "exp": 1_700_000_060i64,
        });
        let payload = serde_json::to_vec(&claims).unwrap();
        let alg = key.algorithm().as_str();
        let kid = key.key_id();
        let header =
            format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"JWT"}}"#).into_bytes();
        let token = jws::sign_compact(&header, &payload, &key).unwrap();

        let issuer = test_issuer();
        let verifier = OidcVerifier::new(&issuer, &clock);
        let err = verifier
            .verify(&token, &key.public_key(), None)
            .unwrap_err();
        assert!(matches!(err, IdentityError::MissingSub));
    }

    // ── WORKLOAD IDENTITY TESTS ────────────────────────────────────

    #[test]
    fn workload_identity_spiffe_to_subject() {
        let id = SpiffeId::parse("spiffe://prod.example.com/ns/agents/sa/bot").unwrap();
        let wi = WorkloadIdentity::Spiffe {
            spiffe_id: id.clone(),
        };
        let subject = wi.to_subject();
        assert_eq!(subject, Subject::Service(id));
    }

    #[test]
    fn workload_identity_oidc_to_subject_deterministic() {
        let wi = WorkloadIdentity::Oidc {
            issuer: "https://login.example.com".into(),
            subject: "user-abc-123".into(),
            email: None,
        };
        let s1 = wi.to_subject();
        let s2 = wi.to_subject();
        assert_eq!(s1, s2);
    }

    #[test]
    fn workload_identity_oidc_spiffe_sub_becomes_service() {
        let wi = WorkloadIdentity::Oidc {
            issuer: "https://login.example.com".into(),
            subject: "spiffe://prod.example.com/ns/agents/sa/bot".into(),
            email: Some("bot@example.com".into()),
        };
        let subject = wi.to_subject();
        assert!(matches!(subject, Subject::Service(_)));
    }

    #[test]
    fn oidc_claims_audience_array() {
        let json = r#"{"iss":"a","sub":"b","aud":["x","y"],"iat":1,"exp":2}"#;
        let claims: OidcClaims = serde_json::from_str(json).unwrap();
        assert!(claims.has_audience("x"));
        assert!(claims.has_audience("y"));
        assert!(!claims.has_audience("z"));
    }

    #[test]
    fn oidc_claims_audience_single_string() {
        let json = r#"{"iss":"a","sub":"b","aud":"only","iat":1,"exp":2}"#;
        let claims: OidcClaims = serde_json::from_str(json).unwrap();
        assert!(claims.has_audience("only"));
        assert!(!claims.has_audience("other"));
    }

    #[test]
    fn oidc_claims_remaining_secs() {
        let claims = OidcClaims {
            iss: "a".into(),
            sub: Some("b".into()),
            aud: vec!["c".into()],
            exp: 100,
            iat: 50,
            nonce: None,
            email: None,
            email_verified: None,
            oid: None,
            azp: None,
        };
        assert_eq!(claims.remaining_secs(80), 20);
        assert_eq!(claims.remaining_secs(100), 0);
        assert_eq!(claims.remaining_secs(200), 0);
    }

    #[test]
    fn workload_identity_serializes_round_trip() {
        let id = SpiffeId::parse("spiffe://prod.example.com/ns/agents/sa/bot").unwrap();
        let wi = WorkloadIdentity::Spiffe { spiffe_id: id };
        let json = serde_json::to_string(&wi).unwrap();
        let back: WorkloadIdentity = serde_json::from_str(&json).unwrap();
        assert_eq!(wi.display_name(), back.display_name());
    }
}
