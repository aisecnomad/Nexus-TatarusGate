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
//!    seconds (`exp` after `iat`), and `hops_left` is at most the platform's
//!    ceiling.
//! 7. For a key pinned by its certificate, the token lies inside the
//!    certificate: `iat` no earlier than the second the certificate starts
//!    in, and `exp` no later than the moment it ends.
//! 8. The token is current: `iat` no later than [`MAX_CLOCK_SKEW`] after
//!    now, and now before `exp`.
//!
//! What it does not check, because it needs the request: that `aud` is the
//! receiver, that the presenter proves the key in `cnf`, the request-bound
//! proof on high-assurance routes, and the revocation set. Gate 2 checks those
//! with the claims this returns; [`crate::exchange`] checks the audience.
//!
//! A refusal is a [`TokenError`]. Every variant maps to
//! [`Reason::InvalidToken`]: the caller learns that the token was refused and
//! not which check refused it.
//!
//! # What [`sign`] refuses
//!
//! Whatever [`verify`] would refuse: another issuer, a lifetime outside one to
//! sixty seconds, more hops than the ceiling, a token longer than
//! [`MAX_TOKEN_LEN`], and a token outside its key's certificate. It signs
//! only with a [`WorkingKey`], and none is made for a signer whose `kid` is
//! not the thumbprint of its own key, since a reader pins each key under its
//! thumbprint and would not find the key under another name, nor for a
//! certificate that is not that key's. The issuer never makes a token that no
//! reader accepts.
//!
//! # Certified keys
//!
//! Each Token Service replica signs with a working key that the issuer root
//! in the key manager certified for at most twelve hours (specification,
//! *Key management*). A verifier checks each certificate against its pinned
//! roots with [`tatarus_trust::verify_key_certificate`] and pins the keys
//! with [`IssuerKeys::certified`], which takes only token-signing keys
//! certified for the Token Service's own workload. A key used outside its
//! certificate then signs nothing a reader accepts: a token must lie inside
//! the certificate (check 7) and be current (check 8), so none is accepted
//! once the certificate has ended, whatever `iat` and `exp` it carries.
//!
//! [`IssuerKeys::uncertified`] pins keys that nothing vouches for, for the
//! Phase 0 conformance corpus, a developer machine and tests. A token
//! verified under one carries [`KeyCustody::Evaluation`], and the platform
//! refuses high-impact routes on evaluation custody.
//!
//! # Nothing is keyed on a token's text
//!
//! An ECDSA signature has a second valid form (`s` and `n - s`), so anyone who
//! holds a token can write a second string that [`verify`] accepts with the
//! same claims. A revocation list, a replay cache or a log that needs to name
//! a token uses its `jti`, its `txn` or the `kid` of the key that signed it,
//! never the text.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::limits::delegation::{HOPS_CEILING, TOKEN_MAX_TTL};
use tatarus_core::{KeyCustody, KeyId, Reason, Refusal, ResourceUri, SpiffeId, Stage, UnixMillis};
use tatarus_crypto::jws::{JwsError, sign_compact, split_compact, verify_compact_pinned_low_s};
use tatarus_crypto::{PublicKey, SignatureAlgorithm, Signer};
use tatarus_trust::{CertifiedKey, WorkingKeyClass};

use crate::DelegationClaims;
use crate::wire::ClaimsError;

/// The `typ` header of every delegation token (RFC 9068, section 2.1).
pub const TOKEN_TYPE: &str = "at+jwt";

/// The longest token [`verify`] reads, in bytes, checked before anything is
/// decoded. [`sign`] and [`crate::exchange`] refuse claims whose token would
/// be longer. A token of eight actors with Kubernetes-shaped SPIFFE IDs of
/// typical length is about 2 KiB; the identities and the audience the types
/// allow at their longest would not fit.
pub const MAX_TOKEN_LEN: usize = 8 * 1024;

/// The length of a key identifier: the RFC 7638 thumbprint of a key, a
/// SHA-256 digest in unpadded base64url.
const THUMBPRINT_LEN: usize = 43;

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
    /// The token does not lie inside the certificate of the key that signed
    /// it: its `iat` is before the second the certificate starts in, or its
    /// `exp` is after the certificate ends. [`sign`] never writes one, so the
    /// key was used outside its certificate.
    #[error("the token is outside its key's certificate")]
    KeyNotInForce,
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
    /// the signer's, a lifetime outside one to sixty seconds, too many hops,
    /// or a token longer than [`MAX_TOKEN_LEN`]. The issuer refuses to sign
    /// what every reader must refuse.
    #[error("the claims are outside the platform's bounds")]
    OutOfBounds,
    /// The signer's key identifier is not the RFC 7638 thumbprint of its own
    /// public key. Readers pin each key under its thumbprint, so a token
    /// naming another `kid` would verify nowhere, or under an alias that a
    /// revocation of the thumbprint would not reach.
    #[error("the signer's key id is not its key's thumbprint")]
    KeyId,
    /// The certificate given with the signer is not a token-signing
    /// certificate, is for another workload than the Token Service, or is for
    /// another key than the signer's.
    #[error("the certificate is not the signer's token-signing certificate")]
    Certificate,
    /// The signing key's certificate does not cover the token: it starts
    /// after the second of the token's `iat` or ends before its `exp`, so
    /// every verifier that pinned the key by its certificate would refuse the
    /// token. The replica has no key to sign this token with until a new one
    /// is certified, which is an outage of the key manager's, not a fault in
    /// the request (specification, *When the key manager is unavailable*).
    #[error("the signing key's certificate does not cover the token")]
    KeyNotInForce,
    /// The claims could not be written as JSON.
    #[error("the claims could not be encoded")]
    Encoding,
    /// The signer failed: a key manager or hardware module did not answer or
    /// refused. This is a dependency failure, not a refusal of the request.
    #[error("the signer failed")]
    Signer,
}

impl SigningError {
    /// Whether the failure is of a dependency rather than of the claims: the
    /// signer failed, or the key's certificate does not cover the token. A
    /// dependency failure is answered with 503 and the mint may be tried
    /// again; anything else is a fault in the caller and is never retried.
    #[must_use]
    pub const fn is_dependency_failure(self) -> bool {
        matches!(self, Self::Signer | Self::KeyNotInForce)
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
    /// One key was pinned twice, under two `kid`s or with two certificates.
    #[error("a key is pinned twice")]
    DuplicateKey,
    /// A certified key's certificate is for another class of working key
    /// than token signing.
    #[error("a certified key is not a token-signing key")]
    WrongClass,
    /// A certified key's certificate is for another workload than the Token
    /// Service.
    #[error("a certified key is for another workload")]
    WrongSubject,
}

/// The keys a verifier trusts for one issuer, each pinned under the `kid` its
/// tokens name.
///
/// A `kid` names one key, and a key is pinned once: no key can be reached
/// under an alias. The `kid` is only how a token chooses among the pinned
/// keys. What identifies the key afterwards, and what a revocation names, is
/// its RFC 7638 thumbprint, computed from the key ([`VerifiedToken::key_id`]).
/// [`sign`] writes that thumbprint as `kid`, so for the Token Service's own
/// tokens the two are the same. Only ES256 keys can be pinned, so the
/// algorithm is fixed by the pin and never by a token.
///
/// A deployment pins the keys by their certificates
/// ([`IssuerKeys::certified`]). Keys that nothing certifies are pinned as
/// they are ([`IssuerKeys::uncertified`]), and the tokens they verify carry
/// evaluation custody.
#[derive(Clone)]
pub struct IssuerKeys {
    issuer: ResourceUri,
    keys: BTreeMap<KeyId, Pinned>,
}

/// One pinned key and what vouches for it.
#[derive(Clone)]
struct Pinned {
    key: PublicKey,
    /// The span the key's certificate covers, or `None` for a key pinned
    /// without one.
    window: Option<Window>,
    /// The custody of the key's chain of trust: the certificate's, or
    /// evaluation for a key pinned without one.
    custody: KeyCustody,
}

impl IssuerKeys {
    /// Pins the working keys the issuer root certified for the Token Service,
    /// each under its RFC 7638 thumbprint, the `kid` [`sign`] writes.
    ///
    /// `keys` are certificates that the caller has verified against its
    /// pinned roots with [`tatarus_trust::verify_key_certificate`] for
    /// [`WorkingKeyClass::TokenSigning`]. Each must still be a token-signing
    /// certificate, for `token_service`, the one workload whose signing keys
    /// the issuer root certifies, and for an ES256 key. A token verified
    /// under one of these keys must lie inside the key's certificate, and it
    /// carries the certificate's custody.
    ///
    /// # Errors
    /// [`PinError`] for no key, too many, a certificate of another class or
    /// for another workload, a key that is not ES256, or one key twice.
    pub fn certified(
        issuer: ResourceUri,
        token_service: &SpiffeId,
        keys: impl IntoIterator<Item = CertifiedKey>,
    ) -> Result<Self, PinError> {
        let mut pinned = BTreeMap::new();
        for certified in keys {
            if pinned.len() >= MAX_PINNED_KEYS {
                return Err(PinError::TooMany);
            }
            if certified.class() != WorkingKeyClass::TokenSigning {
                return Err(PinError::WrongClass);
            }
            if certified.subject() != token_service {
                return Err(PinError::WrongSubject);
            }
            if certified.public_key().algorithm() != SignatureAlgorithm::Es256 {
                return Err(PinError::WrongAlgorithm);
            }
            let entry = Pinned {
                key: certified.public_key().clone(),
                window: Some(Window::of(&certified)),
                custody: certified.custody(),
            };
            if pinned.insert(certified.key_id(), entry).is_some() {
                return Err(PinError::DuplicateKey);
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

    /// Pins `keys` for `issuer` with no certificate, each under the `kid`
    /// given with it.
    ///
    /// Nothing vouches for these keys. This is for the Phase 0 conformance
    /// corpus, a developer machine and tests. A token verified under one of
    /// them has no certificate to lie inside, and it carries
    /// [`KeyCustody::Evaluation`], on which the platform refuses high-impact
    /// routes. A verifier in a deployment pins with
    /// [`IssuerKeys::certified`].
    ///
    /// # Errors
    /// [`PinError`] for no key, too many, a key that is not ES256, a `kid`
    /// given twice, or a key given twice.
    pub fn uncertified(
        issuer: ResourceUri,
        keys: impl IntoIterator<Item = (KeyId, PublicKey)>,
    ) -> Result<Self, PinError> {
        let mut pinned = BTreeMap::new();
        let mut thumbprints = BTreeSet::new();
        for (key_id, key) in keys {
            if pinned.len() >= MAX_PINNED_KEYS {
                return Err(PinError::TooMany);
            }
            if key.algorithm() != SignatureAlgorithm::Es256 {
                return Err(PinError::WrongAlgorithm);
            }
            if !thumbprints.insert(key.key_id()) {
                return Err(PinError::DuplicateKey);
            }
            let entry = Pinned {
                key,
                window: None,
                custody: KeyCustody::Evaluation,
            };
            if pinned.insert(key_id, entry).is_some() {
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
    custody: KeyCustody,
}

impl VerifiedToken {
    /// The token's claims.
    #[must_use]
    pub fn claims(&self) -> &DelegationClaims {
        &self.claims
    }

    /// The identifier of the key the signature verified under: its RFC 7638
    /// thumbprint, computed from the pinned key and not read from the
    /// token's header. Revoking a signing key revokes it by this identifier,
    /// so a revocation reaches the key whatever `kid` it was pinned under.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// The custody of the signing key's chain of trust: the weakest of its
    /// certificate's and the pinned roots', or [`KeyCustody::Evaluation`] for
    /// a key pinned without a certificate. The platform refuses high-impact
    /// routes unless this is [`KeyCustody::Hardware`]
    /// ([`KeyCustody::permits_high_impact`]).
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.custody
    }

    /// The claims, giving up the proof that they were verified.
    #[must_use]
    pub fn into_claims(self) -> DelegationClaims {
        self.claims
    }
}

/// A Token Service signing key, with the certificate the issuer root gave it.
///
/// [`sign`] signs only with one. A key with a certificate signs only tokens
/// that lie inside it, so the issuer never makes a token that a verifier
/// pinning the key by its certificate must refuse.
pub struct WorkingKey<'a> {
    signer: &'a dyn Signer,
    key_id: KeyId,
    window: Option<Window>,
}

impl<'a> WorkingKey<'a> {
    /// `signer`, with its key's certificate.
    ///
    /// `certificate` is the replica's own certificate, verified against the
    /// pinned roots as a verifier would. It must be a token-signing
    /// certificate for `token_service` and for the signer's key.
    ///
    /// # Errors
    /// [`SigningError::WrongAlgorithm`] for a key that is not ES256,
    /// [`SigningError::KeyId`] for a signer whose key id is not its key's
    /// thumbprint, and [`SigningError::Certificate`] for a certificate of
    /// another class, for another workload or for another key.
    pub fn certified(
        signer: &'a dyn Signer,
        certificate: &CertifiedKey,
        token_service: &SpiffeId,
    ) -> Result<Self, SigningError> {
        let key_id = checked_key_id(signer)?;
        if certificate.class() != WorkingKeyClass::TokenSigning
            || certificate.subject() != token_service
            || *certificate.public_key() != signer.public_key()
        {
            return Err(SigningError::Certificate);
        }
        Ok(Self {
            signer,
            key_id,
            window: Some(Window::of(certificate)),
        })
    }

    /// `signer` with no certificate, for the conformance corpus, a developer
    /// machine and tests. Its tokens verify under
    /// [`IssuerKeys::uncertified`], with evaluation custody.
    ///
    /// # Errors
    /// [`SigningError::WrongAlgorithm`] for a key that is not ES256 and
    /// [`SigningError::KeyId`] for a signer whose key id is not its key's
    /// thumbprint.
    pub fn uncertified(signer: &'a dyn Signer) -> Result<Self, SigningError> {
        Ok(Self {
            signer,
            key_id: checked_key_id(signer)?,
            window: None,
        })
    }

    /// The key's identifier: its RFC 7638 thumbprint, the `kid` [`sign`]
    /// writes and the identifier a revocation of the key names.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }
}

impl std::fmt::Debug for WorkingKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkingKey")
            .field("key_id", &self.key_id)
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

/// The key id of a signer that may sign delegation tokens: an ES256 key whose
/// `kid` is its own thumbprint.
fn checked_key_id(signer: &dyn Signer) -> Result<KeyId, SigningError> {
    if signer.algorithm() != SignatureAlgorithm::Es256 {
        return Err(SigningError::WrongAlgorithm);
    }
    let key_id = signer.key_id();
    if key_id != signer.public_key().key_id() {
        return Err(SigningError::KeyId);
    }
    Ok(key_id)
}

/// The span a key's certificate lets it sign tokens in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Window {
    not_before: UnixMillis,
    not_after: UnixMillis,
}

impl Window {
    fn of(key: &CertifiedKey) -> Self {
        Self {
            not_before: key.not_before(),
            not_after: key.not_after(),
        }
    }

    /// Whether a token with `claims` lies inside the window: issued no
    /// earlier than the second the window starts in, and expiring no later
    /// than the window ends.
    ///
    /// `iat` and `exp` are whole seconds and the window is in milliseconds.
    /// The Token Service writes `iat` as its clock rounded down to the
    /// second, so a token minted in the window's first, partial second is
    /// inside it. `exp` has no such allowance: a token never outlives its
    /// key's certificate.
    fn covers(self, claims: &DelegationClaims) -> bool {
        claims.iat >= self.not_before.as_secs()
            && seconds_to_millis(claims.exp) <= self.not_after.as_millis()
    }
}

/// Signs `claims` as a delegation token with `key`. The header is
/// `{"alg":"ES256","kid":<the key's id>,"typ":"at+jwt"}` and the `kid` is the
/// RFC 7638 thumbprint of the key, the identifier its revocation names.
///
/// `issuer` is the issuer the key signs for; claims that name another are
/// refused, as are claims [`verify`] would refuse for their lifetime, their
/// hop count or the length of their token, and, for a key with a
/// certificate, claims that do not lie inside it. The signer is not asked to
/// sign until every check has passed.
///
/// # Errors
/// [`SigningError`]. [`SigningError::Signer`] and
/// [`SigningError::KeyNotInForce`] are dependency failures.
pub fn sign(
    claims: &DelegationClaims,
    issuer: &ResourceUri,
    key: &WorkingKey<'_>,
) -> Result<String, SigningError> {
    if claims.iss != *issuer || !within_bounds(claims) {
        return Err(SigningError::OutOfBounds);
    }
    let header = header_json(key.key_id.as_str()).map_err(|_| SigningError::Encoding)?;
    let payload = claims.to_json().map_err(|_| SigningError::Encoding)?;
    if !compact_len(header.len(), payload.len()).is_some_and(|len| len <= MAX_TOKEN_LEN) {
        return Err(SigningError::OutOfBounds);
    }
    // The claims are checked before the key, so a request that no key could
    // sign is refused as the caller's fault and never answered with 503.
    if key.window.is_some_and(|window| !window.covers(claims)) {
        return Err(SigningError::KeyNotInForce);
    }
    sign_compact(&header, &payload, key.signer).map_err(|error| match error {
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
    let pinned = keys.keys.get(&chosen.kid).ok_or(TokenError::UnknownKey)?;
    // The strict form: `sign` writes the low-S spelling whatever signer holds
    // the key, so the other spelling of a delegation token is one an observer
    // computed from a token it saw (T-001, known limit C1).
    let verified =
        verify_compact_pinned_low_s(&parts, &pinned.key).map_err(|error| match error {
            JwsError::Signature(_) | JwsError::Sign(_) => TokenError::Signature,
            JwsError::Header | JwsError::AlgMismatch | JwsError::Critical => TokenError::Header,
            JwsError::TooLong
            | JwsError::SegmentCount
            | JwsError::EmptySegment
            | JwsError::Encoding => TokenError::Malformed,
        })?;
    // The same bytes, now authenticated. `verify_compact_pinned_low_s` has already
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
    if pinned.window.is_some_and(|window| !window.covers(&claims)) {
        return Err(TokenError::KeyNotInForce);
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
        key_id: pinned.key.key_id(),
        custody: pinned.custody,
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
        && claims.operation.as_ref().is_none_or(|operation| {
            claims.act.is_some()
                && operation.registry_version > 0
                && (1..=32).contains(&operation.policy_bundle_versions.len())
                && operation.policy_bundle_versions.values().all(|v| *v > 0)
                && (operation.expected_preview.is_none() || claims.approval.is_some())
        })
}

/// Whether the token of `claims` fits in [`MAX_TOKEN_LEN`] once it is signed
/// by a key whose `kid` is its thumbprint, which [`sign`] requires. The
/// header and the signature have fixed lengths, so this is the length
/// [`sign`] will compute. Claims that cannot be encoded do not fit.
pub(crate) fn fits(claims: &DelegationClaims) -> bool {
    let kid = "0".repeat(THUMBPRINT_LEN);
    let (Ok(header), Ok(payload)) = (header_json(&kid), claims.to_json()) else {
        return false;
    };
    compact_len(header.len(), payload.len()).is_some_and(|len| len <= MAX_TOKEN_LEN)
}

fn header_json(kid: &str) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&HeaderOut {
        alg: ALG,
        kid,
        typ: TOKEN_TYPE,
    })
}

/// The length of a compact JWS whose header and payload have these lengths,
/// signed with ES256, or `None` if it does not fit in a `usize`.
fn compact_len(header: usize, payload: usize) -> Option<usize> {
    let signature = b64url_len(SignatureAlgorithm::Es256.signature_len())?;
    b64url_len(header)?
        .checked_add(b64url_len(payload)?)?
        .checked_add(signature)?
        .checked_add(2)
}

/// The length of `bytes` bytes in unpadded base64url: four characters for
/// every three bytes, and two or three for one or two bytes left over.
fn b64url_len(bytes: usize) -> Option<usize> {
    bytes.checked_mul(4)?.checked_add(2)?.checked_div(3)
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
        // The header is read from a JSON object only. A derived `Deserialize`
        // would also take a positional array, which the JWS layer refuses
        // today; this profile does not lean on that.
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let wire: HeaderWire = crate::wire::object_only(&mut de).map_err(|_| TokenError::Header)?;
        de.end().map_err(|_| TokenError::Header)?;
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

#[cfg(test)]
mod tests {
    use tatarus_core::{BackendName, Jti, PodUid, Sha256Digest, Subject, Txn, UserHandle};
    use tatarus_crypto::SigningKey;

    use super::*;
    use crate::{Confirmation, Scope};

    #[test]
    fn an_array_header_is_refused_by_this_profile_not_only_by_the_jws_layer() {
        // A positional array spells the three members in order. A derived
        // reader would take it; this one reads an object and nothing else.
        let kid = "0".repeat(43);
        let array = format!(r#"["ES256","{kid}","at+jwt"]"#);
        assert!(matches!(
            HeaderIn::parse(array.as_bytes()).map(|_| ()),
            Err(TokenError::Header)
        ));
        let object = format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"at+jwt"}}"#);
        let header = HeaderIn::parse(object.as_bytes()).unwrap();
        assert_eq!(
            (header.alg.as_str(), header.typ.as_str()),
            ("ES256", "at+jwt")
        );
        // Trailing bytes after the object are not a header either.
        let trailing = format!("{object} 1");
        assert!(matches!(
            HeaderIn::parse(trailing.as_bytes()).map(|_| ()),
            Err(TokenError::Header)
        ));
    }

    fn claims() -> DelegationClaims {
        DelegationClaims {
            operation: None,
            iss: ResourceUri::parse("https://tokens.tatarusgate.example").unwrap(),
            sub: Subject::User(UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap()),
            client_id: BackendName::parse("edge-gateway").unwrap(),
            aud: ResourceUri::parse("https://finops-coordinator.agents.corp.example/a2a").unwrap(),
            iat: 1_795_478_400,
            exp: 1_795_478_460,
            jti: Jti::parse("5a0c9e14-2b7f-4d63-8e1a-3f6b2c9d8e70").unwrap(),
            txn: Txn::parse("del-99481a0c-3e12-4b77-88c1-0029a8f71c44").unwrap(),
            scope: Scope::parse("agent:invoke").unwrap(),
            hops_left: 2,
            pod_uid: PodUid::parse("edge-gateway-4c2a").unwrap(),
            cnf: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([0xE0; 32])),
            act: None,
            approval: None,
        }
    }

    /// The length `sign` and `exchange` compute is the length `sign`
    /// writes, and a key's `kid` has the length `fits` assumes.
    #[test]
    fn the_computed_length_is_the_signed_length() {
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        assert_eq!(key.key_id().as_str().len(), THUMBPRINT_LEN);
        assert_eq!(b64url_len(32), Some(THUMBPRINT_LEN));
        let claims = claims();
        let token = sign(
            &claims,
            &claims.iss,
            &WorkingKey::uncertified(&key).unwrap(),
        )
        .unwrap();
        let header = header_json(key.key_id().as_str()).unwrap();
        let payload = claims.to_json().unwrap();
        assert_eq!(compact_len(header.len(), payload.len()), Some(token.len()));
    }

    /// A token lies inside its key's certificate from the second the
    /// certificate starts in, because `iat` is the clock rounded down, and
    /// until the very millisecond the certificate ends, because a token never
    /// outlives it.
    #[test]
    fn a_window_covers_tokens_from_its_first_second_to_its_last_millisecond() {
        let at = |iat: i64, exp: i64| DelegationClaims {
            iat,
            exp,
            ..claims()
        };
        let window = |not_before: i64, not_after: i64| Window {
            not_before: UnixMillis(not_before),
            not_after: UnixMillis(not_after),
        };
        // A certificate on whole seconds, [1000 s, 1100 s).
        let whole = window(1_000_000, 1_100_000);
        assert!(whole.covers(&at(1000, 1060)));
        assert!(whole.covers(&at(1040, 1100)));
        assert!(!whole.covers(&at(999, 1059)));
        assert!(!whole.covers(&at(1041, 1101)));
        // A certificate that starts and ends inside a second,
        // [1000.5 s, 1100.5 s). A token minted at 1000.7 s has iat 1000 and is
        // inside; one minted at 999.9 s has iat 999 and is not. The last exp
        // inside is 1100 s, since 1101 s is after the end.
        let partial = window(1_000_500, 1_100_500);
        assert!(partial.covers(&at(1000, 1060)));
        assert!(!partial.covers(&at(999, 1059)));
        assert!(partial.covers(&at(1040, 1100)));
        assert!(!partial.covers(&at(1041, 1101)));
        // The end is exclusive to the millisecond: a certificate that ends at
        // 1099.999 s does not cover an exp of 1100 s.
        assert!(!window(1_000_000, 1_099_999).covers(&at(1040, 1100)));
        // Times before the epoch round down too, so -0.5 s starts in second -1.
        assert!(window(-500, 100_000).covers(&at(-1, 59)));
        assert!(!window(-500, 100_000).covers(&at(-2, 58)));
    }

    #[test]
    fn base64url_lengths_are_exact() {
        for (bytes, chars) in [
            (0, 0),
            (1, 2),
            (2, 3),
            (3, 4),
            (4, 6),
            (5, 7),
            (6, 8),
            (64, 86),
        ] {
            assert_eq!(b64url_len(bytes), Some(chars), "{bytes} bytes");
        }
        assert_eq!(b64url_len(usize::MAX), None);
        assert_eq!(compact_len(usize::MAX, 1), None);
    }
    /// A 64-byte signature is 86 base64url characters, and the last one
    /// carries four unused bits, so the same bytes have sixteen texts. The
    /// reader takes one: every other text is `Malformed`, before any key is
    /// consulted. Together with the one spelling of the signature itself,
    /// a token therefore has one text.
    #[test]
    fn the_other_base64url_texts_of_a_signature_are_refused() {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let claims = claims();
        let token = sign(
            &claims,
            &claims.iss,
            &WorkingKey::uncertified(&key).unwrap(),
        )
        .unwrap();
        let keys = IssuerKeys::uncertified(claims.iss.clone(), [(key.key_id(), key.public_key())])
            .unwrap();
        let now = UnixMillis(claims.iat.saturating_mul(1000).saturating_add(1));
        assert!(verify(&token, &keys, now).is_ok());

        let (signed, signature) = token.rsplit_once('.').unwrap();
        assert_eq!(signature.len(), 86);
        let last = signature.as_bytes()[85];
        let index = ALPHABET.iter().position(|c| *c == last).unwrap();
        let mut aliases = 0;
        for low_bits in 0..16 {
            let alias_index = (index & !0xF) | low_bits;
            if alias_index == index {
                continue;
            }
            let mut alias = signature.as_bytes()[..85].to_vec();
            alias.push(ALPHABET[alias_index]);
            let alias = format!("{signed}.{}", String::from_utf8(alias).unwrap());
            assert_ne!(alias, token);
            assert_eq!(verify(&alias, &keys, now), Err(TokenError::Malformed));
            aliases += 1;
        }
        assert_eq!(aliases, 15);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]
        #[test]
        fn arbitrary_tokens_and_claim_bytes_never_panic_and_refuse_forgeries(
            raw_token in "\\PC{0,256}",
            raw_claims in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..256),
            header in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..96),
            sig in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..80),
        ) {
            DelegationClaims::from_json(&raw_claims).ok();

            let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
            let iss = claims().iss;
            let keys = IssuerKeys::uncertified(iss, [(key.key_id(), key.public_key())]).unwrap();
            let now = UnixMillis(1_700_000_000_000);

            proptest::prop_assert!(verify(&raw_token, &keys, now).is_err());

            let forged = format!(
                "{}.{}.{}",
                tatarus_crypto::b64url_encode(&header),
                tatarus_crypto::b64url_encode(&raw_claims),
                tatarus_crypto::b64url_encode(&sig),
            );
            proptest::prop_assert!(verify(&forged, &keys, now).is_err());
        }
    }
}
