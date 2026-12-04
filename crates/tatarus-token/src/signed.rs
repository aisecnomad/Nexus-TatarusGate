//! The delegation token on the wire: a JWT access token (RFC 9068) signed
//! with ES256 in the JWS compact serialisation.
//!
//! [`sign`] is what the Token Service runs after a mint commits. [`verify`] is
//! what every reader of a token runs first: an enforcement point at gate 2,
//! and the Token Service before it passes a parent's claims to
//! [`crate::exchange`]. Both live here so that the writer and the readers
//! cannot drift apart.
//!
//! # What [`verify`] checks
//!
//! In this order, and each failure is final:
//!
//! 1. The token is at most [`MAX_TOKEN_LEN`] bytes of canonical compact JWS.
//! 2. Its header names, by `kid`, one of the keys pinned for the issuer. The
//!    unauthenticated header is read for this and for nothing else.
//! 3. The signature verifies under that key with the key's own algorithm,
//!    ES256. The header never chooses the algorithm, so `none`, a MAC or
//!    another algorithm cannot pass.
//! 4. The authenticated header is exactly `alg` `ES256`, that `kid` and `typ`
//!    `at+jwt`: no other member, none twice, no `crit`. RFC 9068 requires a
//!    resource server to check `typ`, so a JWT of another kind cannot pass as
//!    an access token. RFC 9068 would also let a reader take the long form
//!    `application/at+jwt`; these readers take only the one spelling that
//!    [`sign`] writes, since no other issuer's tokens are read.
//! 5. The payload is exactly the claims of a delegation token
//!    ([`DelegationClaims::from_json`]).
//! 6. `iss` is the pinned issuer, the token lived between one and sixty
//!    seconds (`exp` after `iat`), `hops_left` is at most the platform's
//!    ceiling, and the token is current: `iat` no later than
//!    [`MAX_CLOCK_SKEW`] after now, and now before `exp`.
//!
//! What it does not check, because it needs the request: that `aud` is the
//! receiver, that the presenter proves the key in `cnf`, the request-bound
//! proof on high-assurance routes, and the revocation set. Gate 2 checks those
//! with the claims this returns; [`crate::exchange`] checks the audience.
//!
//! A refusal is a [`TokenError`]. Every variant maps to
//! [`Reason::InvalidToken`]: the caller learns that the token was refused and
//! not which check refused it.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::limits::delegation::{HOPS_CEILING, TOKEN_MAX_TTL};
use tatarus_core::{KeyId, Reason, Refusal, ResourceUri, Stage, UnixMillis};
use tatarus_crypto::jws::{JwsError, sign_compact, split_compact, verify_compact_pinned};
use tatarus_crypto::{PublicKey, SignatureAlgorithm, Signer};

use crate::DelegationClaims;
use crate::wire::ClaimsError;

/// The `typ` header of every delegation token (RFC 9068, section 2.1).
pub const TOKEN_TYPE: &str = "at+jwt";

/// The longest token [`verify`] reads, in bytes. A delegation token with the
/// deepest actor chain is well under 4 KiB; the limit is checked before
/// anything is decoded.
pub const MAX_TOKEN_LEN: usize = 8 * 1024;

/// How far a token's `iat` may lie after the verifier's clock.
///
/// A node whose clock is more than 500 ms from the signed time in its
/// heartbeat marks itself stale (specification, *Time is authenticated*), so
/// two nodes that are not stale differ by at most a second. `iat` is in whole
/// seconds. No allowance is made on `exp`: a token is never accepted after it
/// expires.
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(1);

/// How many keys one issuer may have pinned at a time: the current signing
/// keys of each replica and the ones they replaced, while their tokens live.
pub const MAX_PINNED_KEYS: usize = 64;

/// The JOSE name of the one algorithm delegation tokens are signed with.
const ALG: &str = "ES256";

/// Why a token was refused.
///
/// The variant is for the verifier's log. A caller is told only
/// [`Reason::InvalidToken`], through [`TokenError::refusal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// The token is too long, or not canonical compact JWS.
    #[error("the token is not a well-formed compact JWS")]
    Malformed,
    /// The header is not exactly `alg`, `kid` and `typ` `at+jwt`, each once,
    /// with `alg` `ES256`.
    #[error("the token header is not the delegation token's")]
    Header,
    /// The header's `kid` names no key pinned for the issuer.
    #[error("the token names a key that is not pinned")]
    UnknownKey,
    /// The signature does not verify under the pinned key.
    #[error("the token signature does not verify")]
    Signature,
    /// The payload is not the claims of a delegation token.
    #[error("the token claims are invalid: {0}")]
    Claims(ClaimsError),
    /// `iss` is not the pinned issuer.
    #[error("the token is from another issuer")]
    WrongIssuer,
    /// `exp` is not between one and sixty seconds after `iat`, or `hops_left`
    /// is above the platform's ceiling.
    #[error("the token is outside the platform's bounds")]
    OutOfBounds,
    /// The token's `iat` is later than the verifier's clock allows.
    #[error("the token is not valid yet")]
    NotYetValid,
    /// The token has expired.
    #[error("the token has expired")]
    Expired,
}

impl TokenError {
    /// The reason a caller is given. It is the same for every variant.
    #[must_use]
    pub const fn reason(self) -> Reason {
        Reason::InvalidToken
    }

    /// The refusal an enforcement point returns at `stage`.
    #[must_use]
    pub fn refusal(self, stage: Stage) -> Refusal {
        Refusal::new(self.reason(), stage)
    }
}

/// Why the Token Service could not sign a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SigningError {
    /// The signer's key is not an ES256 key. Delegation tokens are signed
    /// with ES256 only, so a token no verifier would accept is never made.
    #[error("the signing key is not an ES256 key")]
    WrongAlgorithm,
    /// The claims are not ones [`verify`] would accept: another issuer than
    /// the signer's, a lifetime outside one to sixty seconds, or too many
    /// hops. The issuer refuses to sign what every reader must refuse.
    #[error("the claims are outside the platform's bounds")]
    OutOfBounds,
    /// The claims could not be written as JSON.
    #[error("the claims could not be encoded")]
    Encoding,
    /// The signer failed: a key manager or hardware module did not answer or
    /// refused. This is a dependency failure, not a refusal of the request.
    #[error("the signer failed")]
    Signer,
}

impl SigningError {
    /// Whether the failure is of a dependency rather than of the claims. A
    /// dependency failure is answered with 503 and the mint may be tried
    /// again; anything else is a fault in the caller and is never retried.
    #[must_use]
    pub const fn is_dependency_failure(self) -> bool {
        matches!(self, Self::Signer)
    }
}

/// Why a set of pinned keys was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PinError {
    /// No key was given.
    #[error("no key is pinned")]
    Empty,
    /// More than [`MAX_PINNED_KEYS`] keys were given.
    #[error("too many keys are pinned")]
    TooMany,
    /// A key is not an ES256 key.
    #[error("a pinned key is not an ES256 key")]
    WrongAlgorithm,
    /// Two keys were pinned under one `kid`.
    #[error("a key id is pinned twice")]
    DuplicateKeyId,
}

/// The keys a verifier trusts for one issuer, each pinned with its `kid`.
///
/// Only ES256 keys can be pinned, so the algorithm is fixed by the pin and
/// never by a token.
#[derive(Clone)]
pub struct IssuerKeys {
    issuer: ResourceUri,
    keys: BTreeMap<KeyId, PublicKey>,
}

impl IssuerKeys {
    /// Pins `keys` for `issuer`.
    ///
    /// # Errors
    /// [`PinError`] for no key, too many, a key that is not ES256, or a `kid`
    /// given twice.
    pub fn new(
        issuer: ResourceUri,
        keys: impl IntoIterator<Item = (KeyId, PublicKey)>,
    ) -> Result<Self, PinError> {
        let mut pinned = BTreeMap::new();
        for (key_id, key) in keys {
            if pinned.len() >= MAX_PINNED_KEYS {
                return Err(PinError::TooMany);
            }
            if key.algorithm() != SignatureAlgorithm::Es256 {
                return Err(PinError::WrongAlgorithm);
            }
            if pinned.insert(key_id, key).is_some() {
                return Err(PinError::DuplicateKeyId);
            }
        }
        if pinned.is_empty() {
            return Err(PinError::Empty);
        }
        Ok(Self {
            issuer,
            keys: pinned,
        })
    }

    /// The issuer whose tokens these keys verify.
    #[must_use]
    pub fn issuer(&self) -> &ResourceUri {
        &self.issuer
    }

    /// Whether a key is pinned under `key_id`.
    #[must_use]
    pub fn contains(&self, key_id: &KeyId) -> bool {
        self.keys.contains_key(key_id)
    }
}

impl std::fmt::Debug for IssuerKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerKeys")
            .field("issuer", &self.issuer)
            .field("key_ids", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// A token that passed [`verify`], and the claims it carries.
///
/// A value of this type exists only as the result of [`verify`], so code that
/// holds one knows the claims are authentic, current and within the
/// platform's bounds at the time they were checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    claims: DelegationClaims,
    key_id: KeyId,
}

impl VerifiedToken {
    /// The token's claims.
    #[must_use]
    pub fn claims(&self) -> &DelegationClaims {
        &self.claims
    }

    /// The `kid` of the key the signature verified under. Revoking a signing
    /// key revokes it by this identifier.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// The claims, giving up the proof that they were verified.
    #[must_use]
    pub fn into_claims(self) -> DelegationClaims {
        self.claims
    }
}

/// Signs `claims` as a delegation token with `signer`'s key, which must be an
/// ES256 key. The header is `{"alg":"ES256","kid":<the key's id>,"typ":"at+jwt"}`
/// and the `kid` is the RFC 7638 thumbprint of the key, the identifier its
/// revocation names.
///
/// `issuer` is the issuer the signer signs for; claims that name another are
/// refused, as are claims [`verify`] would refuse for their lifetime or hop
/// count.
///
/// # Errors
/// [`SigningError`]. Only [`SigningError::Signer`] is a dependency failure.
pub fn sign(
    claims: &DelegationClaims,
    issuer: &ResourceUri,
    signer: &dyn Signer,
) -> Result<String, SigningError> {
    if signer.algorithm() != SignatureAlgorithm::Es256 {
        return Err(SigningError::WrongAlgorithm);
    }
    if claims.iss != *issuer || !within_bounds(claims) {
        return Err(SigningError::OutOfBounds);
    }
    let key_id = signer.key_id();
    let header = HeaderOut {
        alg: ALG,
        kid: key_id.as_str(),
        typ: TOKEN_TYPE,
    };
    let header = serde_json::to_vec(&header).map_err(|_| SigningError::Encoding)?;
    let payload = claims.to_json().map_err(|_| SigningError::Encoding)?;
    sign_compact(&header, &payload, signer).map_err(|error| match error {
        JwsError::Sign(_) => SigningError::Signer,
        JwsError::TooLong
        | JwsError::SegmentCount
        | JwsError::EmptySegment
        | JwsError::Encoding
        | JwsError::Signature(_)
        | JwsError::Header
        | JwsError::AlgMismatch
        | JwsError::Critical => SigningError::Encoding,
    })
}

/// Verifies a delegation token against the keys pinned for its issuer, at
/// `now`. See the module documentation for every check, in order.
///
/// # Errors
/// [`TokenError`], whose every variant is [`Reason::InvalidToken`] to a
/// caller.
pub fn verify(
    token: &str,
    keys: &IssuerKeys,
    now: UnixMillis,
) -> Result<VerifiedToken, TokenError> {
    let parts = split_compact(token, MAX_TOKEN_LEN).map_err(|_| TokenError::Malformed)?;
    // The unauthenticated header chooses the key and nothing else.
    let chosen = HeaderIn::parse(parts.unverified_header())?;
    let key = keys.keys.get(&chosen.kid).ok_or(TokenError::UnknownKey)?;
    let verified = verify_compact_pinned(&parts, key).map_err(|error| match error {
        JwsError::Signature(_) | JwsError::Sign(_) => TokenError::Signature,
        JwsError::Header | JwsError::AlgMismatch | JwsError::Critical => TokenError::Header,
        JwsError::TooLong
        | JwsError::SegmentCount
        | JwsError::EmptySegment
        | JwsError::Encoding => TokenError::Malformed,
    })?;
    // The same bytes, now authenticated. `verify_compact_pinned` has already
    // matched `alg` to the key; it is checked here as well so that this
    // profile's rule does not rest on that function's list of spellings.
    let header = HeaderIn::parse(verified.header())?;
    if header.alg != ALG || header.typ != TOKEN_TYPE {
        return Err(TokenError::Header);
    }
    let claims = DelegationClaims::from_json(verified.payload()).map_err(TokenError::Claims)?;
    if claims.iss != keys.issuer {
        return Err(TokenError::WrongIssuer);
    }
    if !within_bounds(&claims) {
        return Err(TokenError::OutOfBounds);
    }
    let skew = i64::try_from(MAX_CLOCK_SKEW.as_millis()).unwrap_or(i64::MAX);
    if seconds_to_millis(claims.iat) > now.as_millis().saturating_add(skew) {
        return Err(TokenError::NotYetValid);
    }
    if now.as_millis() >= seconds_to_millis(claims.exp) {
        return Err(TokenError::Expired);
    }
    Ok(VerifiedToken {
        claims,
        key_id: header.kid,
    })
}

/// The bounds every token keeps, whoever checks them: a lifetime of one to
/// sixty seconds and no more hops than the platform's ceiling.
pub(crate) fn within_bounds(claims: &DelegationClaims) -> bool {
    let max_secs = i64::try_from(TOKEN_MAX_TTL.as_secs()).unwrap_or(i64::MAX);
    claims.iat > 0
        && claims.exp > claims.iat
        && claims.exp.saturating_sub(claims.iat) <= max_secs
        && claims.hops_left <= HOPS_CEILING
}

fn seconds_to_millis(secs: i64) -> i64 {
    secs.saturating_mul(1000)
}

#[derive(Serialize)]
struct HeaderOut<'a> {
    alg: &'a str,
    kid: &'a str,
    typ: &'a str,
}

/// A header with exactly the three members a delegation token has.
struct HeaderIn {
    alg: String,
    kid: KeyId,
    typ: String,
}

impl HeaderIn {
    fn parse(bytes: &[u8]) -> Result<Self, TokenError> {
        let wire: HeaderWire = serde_json::from_slice(bytes).map_err(|_| TokenError::Header)?;
        let (Some(alg), Some(kid), Some(typ)) = (wire.alg, wire.kid, wire.typ) else {
            return Err(TokenError::Header);
        };
        let kid = KeyId::parse(&kid).map_err(|_| TokenError::Header)?;
        Ok(Self { alg, kid, typ })
    }
}

/// The header as it is read: serde refuses a member that is not one of these
/// three, a member twice, and a `null`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderWire {
    #[serde(default, deserialize_with = "crate::wire::present")]
    alg: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    kid: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    typ: Option<String>,
}
