//! The OAuth 2.1 resource server: Gate 1 (Authenticate) of the enforcement
//! lifecycle.
//!
//! [`ResourceServer::authenticate`] extracts the bearer token from the HTTP
//! headers, resolves the signing key, verifies the token and returns an
//! [`AuthenticatedCaller`] that downstream gates can use.

use http::header::HeaderMap;
use tatarus_core::{Clock, KeyId, ResourceUri};
use tatarus_crypto::PublicKey;
use tatarus_token::{TokenVerifier, VerifiedToken};

use crate::bearer::extract_bearer;
use crate::error::AuthError;

/// Resolves the signing key for a bearer token.
///
/// A production implementation reads the key set from the pinned trust roots.
/// An evaluation implementation can hold a single key. The trait is
/// object-safe so it can be stored behind `&dyn`.
pub trait KeyResolver {
    /// Returns the public key that should verify this token, or `None` when
    /// the key set has no match.
    fn resolve(&self, token: &str) -> Option<PublicKey>;
}

/// An authenticated caller: the output of Gate 1.
///
/// This type can only be constructed by [`ResourceServer::authenticate`].
/// Holding one proves:
/// - A well-formed bearer token was extracted from the request.
/// - The token's JWS signature was verified.
/// - The claims passed all checks (issuer, audience, expiry, presenter key).
#[derive(Debug)]
pub struct AuthenticatedCaller {
    verified: VerifiedToken,
}

impl AuthenticatedCaller {
    /// The verified token and its claims.
    #[must_use]
    pub fn token(&self) -> &VerifiedToken {
        &self.verified
    }

    /// Consumes the wrapper and returns the verified token.
    #[must_use]
    pub fn into_token(self) -> VerifiedToken {
        self.verified
    }
}

/// The OAuth 2.1 resource server for Gate 1.
///
/// Combines bearer token extraction (RFC 6750), key resolution and token
/// verification (JWS + delegation claims). No I/O: the clock comes from
/// [`tatarus_core::Clock`], keys come from the [`KeyResolver`], and
/// randomness is not needed.
pub struct ResourceServer<'a> {
    issuer: String,
    clock: &'a dyn Clock,
    keys: &'a dyn KeyResolver,
    realm: String,
}

impl<'a> ResourceServer<'a> {
    /// Builds a resource server.
    ///
    /// `issuer` is the expected `iss` claim. `realm` is the OAuth 2.1 realm
    /// used in `WWW-Authenticate` challenges.
    #[must_use]
    pub fn new(
        issuer: String,
        clock: &'a dyn Clock,
        keys: &'a dyn KeyResolver,
        realm: String,
    ) -> Self {
        Self {
            issuer,
            clock,
            keys,
            realm,
        }
    }

    /// The realm string for challenge responses.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// Runs Gate 1: extracts the bearer token, resolves the signing key,
    /// and verifies the token.
    ///
    /// # Errors
    ///
    /// Returns the first check that fails. The caller can build a
    /// [`WwwAuthenticate`](super::WwwAuthenticate) challenge from the error.
    pub fn authenticate(
        &self,
        headers: &HeaderMap,
        expected_resource: &ResourceUri,
        presenter_key: &KeyId,
    ) -> Result<AuthenticatedCaller, AuthError> {
        let bearer = extract_bearer(headers)?;

        let signing_key = self
            .keys
            .resolve(bearer.as_str())
            .ok_or(AuthError::UnknownKey)?;

        let verifier = TokenVerifier::new(self.issuer.clone(), self.clock);
        let verified = verifier.verify(
            bearer.as_str(),
            &signing_key,
            expected_resource,
            presenter_key,
        )?;

        Ok(AuthenticatedCaller { verified })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use http::header::AUTHORIZATION;
    use http::HeaderValue;
    use tatarus_core::{
        KeyId, ManualClock, Namespace, ResourceUri, StateIsolation, Subject, UnixMillis,
        UserHandle,
    };
    use tatarus_crypto::{SignatureAlgorithm, SigningKey};
    use tatarus_token::{MintRequest, TokenMint};

    use super::*;

    const ISSUER: &str = "tatarus-test";

    struct SingleKey(PublicKey);

    impl KeyResolver for SingleKey {
        fn resolve(&self, _token: &str) -> Option<PublicKey> {
            Some(self.0.clone())
        }
    }

    struct NoKey;

    impl KeyResolver for NoKey {
        fn resolve(&self, _token: &str) -> Option<PublicKey> {
            None
        }
    }

    fn clock_at(epoch_secs: i64) -> ManualClock {
        ManualClock::new(UnixMillis::from_secs(epoch_secs))
    }

    fn mint_token(key: &SigningKey, clock: &ManualClock) -> String {
        let mint = TokenMint::new(ISSUER.into(), key, clock);
        let result = mint
            .mint(MintRequest {
                sub: Subject::User(UserHandle::from_bytes([0x01; 8])),
                aud: ResourceUri::parse("https://api.example.com/v1").unwrap(),
                ns: Namespace::parse("acme").unwrap(),
                presenter_key: KeyId::parse("key-01").unwrap(),
                hops: 2,
                state_isolation: StateIsolation::PerRequest,
                lifetime_secs: 30,
            })
            .unwrap();
        result.compact
    }

    fn resource() -> ResourceUri {
        ResourceUri::parse("https://api.example.com/v1").unwrap()
    }

    fn presenter() -> KeyId {
        KeyId::parse("key-01").unwrap()
    }

    fn headers_with_bearer(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        let v = format!("Bearer {token}");
        h.insert(AUTHORIZATION, HeaderValue::from_str(&v).unwrap());
        h
    }

    #[test]
    fn authenticate_round_trips_a_valid_token() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_token(&key, &clock);
        let resolver = SingleKey(key.public_key());

        let server = ResourceServer::new(
            ISSUER.into(),
            &clock,
            &resolver,
            "tatarusgate".into(),
        );

        let headers = headers_with_bearer(&token);
        let caller = server
            .authenticate(&headers, &resource(), &presenter())
            .unwrap();

        assert_eq!(caller.token().claims().iss(), ISSUER);
        assert_eq!(caller.token().claims().hops_remaining(), 2);
    }

    #[test]
    fn authenticate_rejects_missing_header() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let resolver = SingleKey(key.public_key());

        let server = ResourceServer::new(
            ISSUER.into(),
            &clock,
            &resolver,
            "tatarusgate".into(),
        );

        let err = server
            .authenticate(&HeaderMap::new(), &resource(), &presenter())
            .unwrap_err();

        assert!(matches!(err, AuthError::MissingToken));
        assert_eq!(err.status_code(), 401);
    }

    #[test]
    fn authenticate_rejects_unknown_key() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_token(&key, &clock);
        let resolver = NoKey;

        let server = ResourceServer::new(
            ISSUER.into(),
            &clock,
            &resolver,
            "tatarusgate".into(),
        );

        let headers = headers_with_bearer(&token);
        let err = server
            .authenticate(&headers, &resource(), &presenter())
            .unwrap_err();

        assert!(matches!(err, AuthError::UnknownKey));
        assert_eq!(err.rfc6750_error(), "invalid_token");
    }

    #[test]
    fn authenticate_rejects_wrong_signing_key() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let other_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_token(&key, &clock);
        let resolver = SingleKey(other_key.public_key());

        let server = ResourceServer::new(
            ISSUER.into(),
            &clock,
            &resolver,
            "tatarusgate".into(),
        );

        let headers = headers_with_bearer(&token);
        let err = server
            .authenticate(&headers, &resource(), &presenter())
            .unwrap_err();

        assert!(matches!(err, AuthError::InvalidToken(_)));
        assert_eq!(err.rfc6750_error(), "invalid_token");
    }

    #[test]
    fn authenticate_rejects_expired_token() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_token(&key, &clock);
        let resolver = SingleKey(key.public_key());

        clock.advance(Duration::from_secs(60));

        let server = ResourceServer::new(
            ISSUER.into(),
            &clock,
            &resolver,
            "tatarusgate".into(),
        );

        let headers = headers_with_bearer(&token);
        let err = server
            .authenticate(&headers, &resource(), &presenter())
            .unwrap_err();

        assert!(matches!(err, AuthError::InvalidToken(_)));
    }

    #[test]
    fn authenticate_rejects_wrong_audience() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_token(&key, &clock);
        let resolver = SingleKey(key.public_key());

        let server = ResourceServer::new(
            ISSUER.into(),
            &clock,
            &resolver,
            "tatarusgate".into(),
        );

        let wrong = ResourceUri::parse("https://other.example.com").unwrap();
        let headers = headers_with_bearer(&token);
        let err = server
            .authenticate(&headers, &wrong, &presenter())
            .unwrap_err();

        assert!(matches!(err, AuthError::InvalidToken(_)));
    }

    #[test]
    fn authenticate_rejects_wrong_presenter() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_token(&key, &clock);
        let resolver = SingleKey(key.public_key());

        let server = ResourceServer::new(
            ISSUER.into(),
            &clock,
            &resolver,
            "tatarusgate".into(),
        );

        let wrong_key = KeyId::parse("wrong-key").unwrap();
        let headers = headers_with_bearer(&token);
        let err = server
            .authenticate(&headers, &resource(), &wrong_key)
            .unwrap_err();

        assert!(matches!(err, AuthError::InvalidToken(_)));
    }

    #[test]
    fn into_token_consumes_the_wrapper() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_token(&key, &clock);
        let resolver = SingleKey(key.public_key());

        let server = ResourceServer::new(
            ISSUER.into(),
            &clock,
            &resolver,
            "tatarusgate".into(),
        );

        let headers = headers_with_bearer(&token);
        let caller = server
            .authenticate(&headers, &resource(), &presenter())
            .unwrap();

        let verified = caller.into_token();
        assert_eq!(verified.claims().iss(), ISSUER);
    }

    #[test]
    fn realm_is_accessible() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let resolver = SingleKey(key.public_key());

        let server = ResourceServer::new(
            ISSUER.into(),
            &clock,
            &resolver,
            "my-realm".into(),
        );

        assert_eq!(server.realm(), "my-realm");
    }

    #[test]
    fn es256_token_also_authenticates() {
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let clock = clock_at(1_700_000_000);
        let token = mint_token(&key, &clock);
        let resolver = SingleKey(key.public_key());

        let server = ResourceServer::new(
            ISSUER.into(),
            &clock,
            &resolver,
            "tatarusgate".into(),
        );

        let headers = headers_with_bearer(&token);
        let caller = server
            .authenticate(&headers, &resource(), &presenter())
            .unwrap();

        assert_eq!(caller.token().claims().hops_remaining(), 2);
    }
}
