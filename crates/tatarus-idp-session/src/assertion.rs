//! The client assertion with which the Token Service authenticates to an
//! identity provider's introspection endpoint.
//!
//! The specification: "The Token Service authenticates to an IdP with its
//! workload identity where the IdP accepts that, otherwise with
//! private_key_jwt. That signing key lives in the key manager and rotates."
//! This is `private_key_jwt` (OpenID Connect Core section 9, RFC 7523
//! section 2.2): a JWT whose issuer and subject are the client, whose
//! audience is the endpoint, with a unique `jti` and a short life, signed by
//! a [`Signer`] that the key manager backs. No shared secret is involved.

use std::time::Duration;

use serde_json::json;
use tatarus_core::UnixMillis;
use tatarus_crypto::jws::sign_compact;
use tatarus_crypto::random::random_array;
use tatarus_crypto::{SignatureAlgorithm, Signer, b64url_encode};

/// The longest life an assertion may be given.
pub const MAX_ASSERTION_LIFETIME: Duration = Duration::from_secs(60);

/// Why an assertion could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AssertionError {
    /// The client identifier or the audience is empty, longer than 512
    /// bytes, or not visible ASCII.
    #[error("the client identifier or the audience is not a printable string of at most 512 bytes")]
    Text,
    /// The lifetime is zero or longer than [`MAX_ASSERTION_LIFETIME`].
    #[error("an assertion lives between one second and one minute")]
    Lifetime,
    /// No random `jti` could be drawn.
    #[error("no random identifier could be drawn")]
    Random,
    /// The signer failed.
    #[error("the assertion could not be signed")]
    Sign,
}

/// A signed client assertion for `client_id`, addressed to `audience`,
/// issued at `now` and living `lifetime`.
///
/// The header names the signer's algorithm (`ES256`, or `EdDSA` for an
/// Ed25519 key) and its key identifier. The `jti` is 16 random bytes, so an
/// assertion is never sent twice.
///
/// # Errors
/// [`AssertionError`] for text or a lifetime outside its bounds, and when
/// randomness or the signer fails.
pub fn client_assertion(
    signer: &dyn Signer,
    client_id: &str,
    audience: &str,
    now: UnixMillis,
    lifetime: Duration,
) -> Result<String, AssertionError> {
    let printable =
        |text: &str| (1..=512).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic());
    if !printable(client_id) || !printable(audience) {
        return Err(AssertionError::Text);
    }
    if lifetime.is_zero() || lifetime > MAX_ASSERTION_LIFETIME {
        return Err(AssertionError::Lifetime);
    }
    let jti = b64url_encode(&random_array::<16>().map_err(|_| AssertionError::Random)?);
    let alg = match signer.algorithm() {
        SignatureAlgorithm::Es256 => "ES256",
        SignatureAlgorithm::Ed25519 => "EdDSA",
    };
    let header = json!({ "alg": alg, "typ": "JWT", "kid": signer.key_id().as_str() });
    let iat = now.as_secs();
    let exp = now.plus(lifetime).as_secs();
    let claims = json!({
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "jti": jti,
        "iat": iat,
        "exp": exp,
    });
    sign_compact(
        header.to_string().as_bytes(),
        claims.to_string().as_bytes(),
        signer,
    )
    .map_err(|_| AssertionError::Sign)
}

#[cfg(test)]
mod tests {
    use tatarus_crypto::SigningKey;
    use tatarus_crypto::jws::{split_compact, verify_compact_pinned};

    use super::*;

    const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

    #[test]
    fn an_assertion_is_a_verifiable_jwt_naming_the_client_twice() {
        for algorithm in SignatureAlgorithm::ALL {
            let key = SigningKey::generate(algorithm).unwrap();
            let token = client_assertion(
                &key,
                "tatarus-token-service",
                "https://idp.example/oauth2/v1/introspect",
                NOW,
                Duration::from_secs(60),
            )
            .unwrap();
            let parts = split_compact(&token, 4096).unwrap();
            let verified = verify_compact_pinned(&parts, &key.public_key()).unwrap();
            let header: serde_json::Value = serde_json::from_slice(verified.header()).unwrap();
            assert_eq!(header["typ"], "JWT");
            assert_eq!(header["kid"], key.key_id().as_str());
            let claims: serde_json::Value = serde_json::from_slice(verified.payload()).unwrap();
            assert_eq!(claims["iss"], "tatarus-token-service");
            assert_eq!(claims["sub"], "tatarus-token-service");
            assert_eq!(claims["aud"], "https://idp.example/oauth2/v1/introspect");
            assert_eq!(claims["iat"], 1_800_000_000);
            assert_eq!(claims["exp"], 1_800_000_060);
            assert_eq!(claims["jti"].as_str().unwrap().len(), 22);
        }
    }

    #[test]
    fn two_assertions_never_share_a_jti() {
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let jti = |token: String| {
            let parts = split_compact(&token, 4096).unwrap();
            let claims: serde_json::Value =
                serde_json::from_slice(parts.unverified_payload()).unwrap();
            claims["jti"].as_str().unwrap().to_owned()
        };
        let one = client_assertion(&key, "c", "a", NOW, Duration::from_secs(30)).unwrap();
        let two = client_assertion(&key, "c", "a", NOW, Duration::from_secs(30)).unwrap();
        assert_ne!(jti(one), jti(two));
    }

    #[test]
    fn text_and_lifetime_are_bounded() {
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let make = |client: &str, aud: &str, life: u64| {
            client_assertion(&key, client, aud, NOW, Duration::from_secs(life))
        };
        assert_eq!(make("", "a", 30), Err(AssertionError::Text));
        assert_eq!(make("c", "a b", 30), Err(AssertionError::Text));
        assert_eq!(make("c", &"a".repeat(513), 30), Err(AssertionError::Text));
        assert_eq!(make("c\"", "a", 30).map(|_| ()), Ok(()));
        assert_eq!(make("c", "a", 0), Err(AssertionError::Lifetime));
        assert_eq!(make("c", "a", 61), Err(AssertionError::Lifetime));
        assert!(make("c", "a", 60).is_ok());
    }
}
