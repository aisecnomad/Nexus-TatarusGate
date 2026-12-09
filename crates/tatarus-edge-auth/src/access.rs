//! Gate 2 for a user's access token: an RFC 9068 JWT access token, checked
//! against the authorization servers configuration pins.
//!
//! The checks, after RFC 9068 section 4 and the specification's gate table
//! ("the token type (at+jwt), signature, issuer, single audience, expiry
//! and key binding"):
//!
//! 1. One canonical compact JWS of at most 16 KiB. An encrypted token (five
//!    segments) is refused, not decrypted.
//! 2. The unauthenticated `iss` chooses one configured issuer, and the
//!    unauthenticated `kid` chooses one of its pinned keys. Neither is
//!    believed: they only choose.
//! 3. The signature verifies under that key with the key's own algorithm,
//!    RS256 or ES256, the header names that algorithm once and lists no
//!    critical extension.
//! 4. The authenticated header types the token `at+jwt`, so that an ID token
//!    or any other JWT signed by the same keys cannot pass as an access
//!    token.
//! 5. The authenticated claims: `iss` is the chosen issuer's; `aud` holds
//!    exactly one value, the configured resource; `exp`, `iat`, `sub`,
//!    `client_id` and `jti` are present; the token has not expired, is not
//!    issued in the future and does not live longer than the issuer may
//!    issue; `nbf`, if present, has passed. `iat`, `nbf` and `auth_time` may
//!    be ahead of the clock by the configured leeway, which excuses a
//!    provider's fast clock. `exp` gets the configured expiry leeway, which
//!    is none unless configuration says otherwise: an expired token is
//!    refused from the second it expires.
//! 6. A confirmation (`cnf`), if present, is exactly `{"jkt": ...}`: a DPoP
//!    key thumbprint. A token bound some other way (a certificate, a JWK) is
//!    refused, because the edge cannot check that binding and must not
//!    ignore it.

use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use tatarus_core::UnixMillis;
use tatarus_crypto::jws::{JwsError, split_compact};
use tatarus_crypto::pinned::{KeySelection, PinnedKey};

use crate::config::{EdgeConfig, Issuer};
use crate::json::{audience_member, numeric_date_member, parse_object, string_member};

/// The longest access token read, in bytes.
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

/// The longest `sub`, `client_id` or `sid` accepted, in bytes.
pub const MAX_CLAIM_LEN: usize = 1024;

/// The longest `jti` accepted, in bytes.
pub const MAX_JTI_LEN: usize = 256;

/// Why an access token was refused. Each is answered `401` with
/// `invalid_token`; the variant is for the operator's log, never for the
/// caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum TokenRefusal {
    /// Not one canonical compact JWS of at most 16 KiB.
    #[error("the access token is not a compact JWS")]
    NotCompact,
    /// The header is not an object with each read member once and of its
    /// type.
    #[error("the access token header is not well-formed")]
    MalformedHeader,
    /// The unauthenticated `iss` names no configured issuer.
    #[error("the access token names an issuer that is not configured")]
    UnknownIssuer,
    /// The issuer pins several keys and the header names none.
    #[error("the access token names no key and its issuer pins several")]
    KidMissing,
    /// The header names a key the issuer has not pinned.
    #[error("the access token names a key its issuer has not pinned")]
    KeyNotPinned,
    /// The header names another algorithm than the pinned key's.
    #[error("the access token names another algorithm than its pinned key")]
    AlgorithmNotPinned,
    /// The header lists critical extensions.
    #[error("the access token lists critical header extensions")]
    CriticalHeader,
    /// The signature does not verify under the pinned key.
    #[error("the access token's signature does not verify")]
    BadSignature,
    /// The authenticated header does not type the token `at+jwt`.
    #[error("the token is not typed at+jwt")]
    NotTyped,
    /// The claims are not an object with each read member once and of its
    /// type, a required claim is missing, a value is empty, too long or
    /// holds a control character, `iss` differs from the one that chose the
    /// key, or `exp` is not after `iat`.
    #[error("the access token's claims are not well-formed")]
    MalformedClaims,
    /// `aud` does not hold exactly one value, the configured resource.
    #[error("the access token is not for this resource alone")]
    WrongAudience,
    /// `exp` has passed, by more than the configured expiry leeway, which
    /// is none by default.
    #[error("the access token has expired")]
    Expired,
    /// `nbf` has not been reached.
    #[error("the access token is not valid yet")]
    NotYetValid,
    /// `iat` or `auth_time` is in the future.
    #[error("the access token was issued in the future")]
    IssuedInFuture,
    /// `exp` is further after `iat` than the issuer may issue.
    #[error("the access token lives longer than its issuer may issue")]
    LifetimeTooLong,
    /// `cnf` holds something other than exactly one DPoP key thumbprint.
    #[error("the access token is bound in a way this resource cannot check")]
    UnsupportedBinding,
}

/// An access token that passed every check of gate 2 except the binding,
/// which depends on how it was presented.
pub struct VerifiedAccessToken<'c> {
    issuer: &'c Issuer,
    subject: String,
    client_id: String,
    jti: String,
    session_id: Option<String>,
    issued_at: UnixMillis,
    expires_at: UnixMillis,
    auth_time: Option<UnixMillis>,
    bound_key: Option<String>,
}

impl<'c> VerifiedAccessToken<'c> {
    /// The issuer, as configuration pins it.
    #[must_use]
    pub fn issuer(&self) -> &'c Issuer {
        self.issuer
    }

    /// The token's `sub`: the user, as the issuer names them. Personal data.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The token's `client_id`.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// The token's `jti`.
    #[must_use]
    pub fn jti(&self) -> &str {
        &self.jti
    }

    /// The identity provider's session, from the token's `sid`, if it names
    /// one.
    #[must_use]
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// The token's `iat`.
    #[must_use]
    pub fn issued_at(&self) -> UnixMillis {
        self.issued_at
    }

    /// The token's `exp`.
    #[must_use]
    pub fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }

    /// When the user signed in, from `auth_time`, if the token says.
    #[must_use]
    pub fn auth_time(&self) -> Option<UnixMillis> {
        self.auth_time
    }

    /// The RFC 7638 thumbprint of the DPoP key the token is bound to
    /// (`cnf.jkt`), if it is bound.
    #[must_use]
    pub fn bound_key(&self) -> Option<&str> {
        self.bound_key.as_deref()
    }
}

impl fmt::Debug for VerifiedAccessToken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The subject and the session name a person: their lengths only.
        f.debug_struct("VerifiedAccessToken")
            .field("issuer", &self.issuer.issuer())
            .field("subject_len", &self.subject.len())
            .field("client_id", &self.client_id)
            .field("session_id", &self.session_id.is_some())
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("auth_time", &self.auth_time)
            .field("bound_key", &self.bound_key)
            .finish_non_exhaustive()
    }
}

/// The header members read: `kid` to choose a key and `typ`. `alg` and
/// `crit` are the pinned verifier's.
#[derive(Deserialize)]
struct Header {
    #[serde(default, deserialize_with = "string_member")]
    kid: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    typ: Option<String>,
}

/// The one claim read before the signature.
#[derive(Deserialize)]
struct IssuerOnly {
    #[serde(default, deserialize_with = "string_member")]
    iss: Option<String>,
}

#[derive(Deserialize)]
struct Claims {
    #[serde(default, deserialize_with = "string_member")]
    iss: Option<String>,
    #[serde(default, deserialize_with = "audience_member")]
    aud: Option<Vec<String>>,
    #[serde(default, deserialize_with = "string_member")]
    sub: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    client_id: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    jti: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    sid: Option<String>,
    #[serde(default, deserialize_with = "numeric_date_member")]
    exp: Option<i64>,
    #[serde(default, deserialize_with = "numeric_date_member")]
    iat: Option<i64>,
    #[serde(default, deserialize_with = "numeric_date_member")]
    nbf: Option<i64>,
    #[serde(default, deserialize_with = "numeric_date_member")]
    auth_time: Option<i64>,
    #[serde(default, deserialize_with = "confirmation_member")]
    cnf: Option<Confirmation>,
}

/// The `cnf` claim (RFC 7800) as read: the `jkt` member, if it is the only
/// member and a string; otherwise a binding this resource cannot check.
enum Confirmation {
    /// Exactly `{"jkt": "<thumbprint>"}`.
    Jkt(String),
    /// Anything else: another confirmation method, an extra member, an
    /// empty object, or a `jkt` that is not a string.
    Unsupported,
}

fn confirmation_member<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Confirmation>, D::Error> {
    struct ConfirmationVisitor;

    impl<'de> Visitor<'de> for ConfirmationVisitor {
        type Value = Confirmation;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a confirmation object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Confirmation, A::Error> {
            let mut jkt: Option<String> = None;
            let mut unsupported = false;
            while let Some(name) = map.next_key::<String>()? {
                if name == "jkt" && jkt.is_none() && !unsupported {
                    match map.next_value::<serde_json::Value>()? {
                        serde_json::Value::String(value) => jkt = Some(value),
                        serde_json::Value::Null
                        | serde_json::Value::Bool(_)
                        | serde_json::Value::Number(_)
                        | serde_json::Value::Array(_)
                        | serde_json::Value::Object(_) => unsupported = true,
                    }
                } else {
                    // Another confirmation method, or `jkt` given twice:
                    // either way not one key this resource can check.
                    map.next_value::<IgnoredAny>()?;
                    unsupported = true;
                }
            }
            Ok(match jkt {
                Some(jkt) if !unsupported => Confirmation::Jkt(jkt),
                Some(_) | None => Confirmation::Unsupported,
            })
        }
    }

    deserializer.deserialize_any(ConfirmationVisitor).map(Some)
}

/// Whether `typ` types the token as an RFC 9068 access token. Media type
/// names are case-insensitive, and RFC 7515 section 4.1.9 lets the
/// `application/` prefix be left out.
fn typed_as_access_token(typ: Option<&str>) -> bool {
    typ.is_some_and(|typ| {
        typ.eq_ignore_ascii_case("at+jwt") || typ.eq_ignore_ascii_case("application/at+jwt")
    })
}

/// Whether `value` is 1 to `max` bytes and holds no control character.
fn acceptable(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

/// Whether `jkt` is an RFC 7638 SHA-256 thumbprint: 43 characters of
/// unpadded base64url.
fn thumbprint_shaped(jkt: &str) -> bool {
    jkt.len() == 43
        && jkt
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Checks `token` against `config` at time `now`.
///
/// # Errors
/// The [`TokenRefusal`] of the first check that fails.
pub fn verify_access_token<'c>(
    token: &str,
    config: &'c EdgeConfig,
    now: UnixMillis,
) -> Result<VerifiedAccessToken<'c>, TokenRefusal> {
    // 1. One canonical compact JWS of bounded length.
    if token.len() > MAX_TOKEN_LEN {
        return Err(TokenRefusal::NotCompact);
    }
    let parts = split_compact(token, MAX_TOKEN_LEN).map_err(|_| TokenRefusal::NotCompact)?;

    // 2. The unauthenticated issuer and key identifier choose a pinned key.
    let unverified_header: Header =
        parse_object(parts.unverified_header()).ok_or(TokenRefusal::MalformedHeader)?;
    let unverified_iss = parse_object::<IssuerOnly>(parts.unverified_payload())
        .ok_or(TokenRefusal::MalformedClaims)?
        .iss
        .ok_or(TokenRefusal::MalformedClaims)?;
    let issuer = config
        .issuer(&unverified_iss)
        .ok_or(TokenRefusal::UnknownIssuer)?;
    let key = match PinnedKey::select(issuer.keys(), unverified_header.kid.as_deref()) {
        KeySelection::Key(key) => key,
        KeySelection::KidMissing => return Err(TokenRefusal::KidMissing),
        KeySelection::NotPinned => return Err(TokenRefusal::KeyNotPinned),
    };

    // 3. The signature, under the pinned key and its pinned algorithm.
    let verified = key.verify_compact(&parts).map_err(|error| match error {
        JwsError::AlgMismatch => TokenRefusal::AlgorithmNotPinned,
        JwsError::Critical => TokenRefusal::CriticalHeader,
        JwsError::Header => TokenRefusal::MalformedHeader,
        JwsError::Signature(_)
        | JwsError::TooLong
        | JwsError::SegmentCount
        | JwsError::EmptySegment
        | JwsError::Encoding
        | JwsError::Sign(_) => TokenRefusal::BadSignature,
    })?;

    // 4. The authenticated header types the token.
    let header: Header = parse_object(verified.header()).ok_or(TokenRefusal::MalformedHeader)?;
    if !typed_as_access_token(header.typ.as_deref()) {
        return Err(TokenRefusal::NotTyped);
    }

    // 5. The authenticated claims.
    let claims: Claims = parse_object(verified.payload()).ok_or(TokenRefusal::MalformedClaims)?;
    if claims.iss.as_deref() != Some(issuer.issuer()) {
        return Err(TokenRefusal::MalformedClaims);
    }
    match claims.aud.as_deref() {
        Some([only]) if only == config.resource_id() => {}
        Some(_) | None => return Err(TokenRefusal::WrongAudience),
    }
    let (Some(subject), Some(client_id), Some(jti), Some(exp), Some(iat)) = (
        claims.sub,
        claims.client_id,
        claims.jti,
        claims.exp,
        claims.iat,
    ) else {
        return Err(TokenRefusal::MalformedClaims);
    };
    if !acceptable(&subject, MAX_CLAIM_LEN)
        || !acceptable(&client_id, MAX_CLAIM_LEN)
        || !acceptable(&jti, MAX_JTI_LEN)
    {
        return Err(TokenRefusal::MalformedClaims);
    }
    let session_id = match claims.sid {
        Some(sid) if acceptable(&sid, MAX_CLAIM_LEN) => Some(sid),
        Some(_) => return Err(TokenRefusal::MalformedClaims),
        None => None,
    };
    // NumericDates are within 2^53 seconds, so their milliseconds do not
    // saturate.
    let expires_at = UnixMillis::from_secs(exp);
    let issued_at = UnixMillis::from_secs(iat);
    if expires_at <= issued_at {
        return Err(TokenRefusal::MalformedClaims);
    }
    // `exp` is judged by the edge's own clock, with no leeway unless
    // configuration grants one; the leeway for the other dates excuses a
    // provider whose clock runs ahead. Both come from the one clock rule
    // the configuration holds (CR-18).
    let freshness = config.freshness();
    if freshness.is_expired(expires_at, now) {
        return Err(TokenRefusal::Expired);
    }
    if freshness.is_not_yet_valid(issued_at, now) {
        return Err(TokenRefusal::IssuedInFuture);
    }
    if let Some(nbf) = claims.nbf
        && freshness.is_not_yet_valid(UnixMillis::from_secs(nbf), now)
    {
        return Err(TokenRefusal::NotYetValid);
    }
    if expires_at.since(issued_at) > issuer.max_token_lifetime() {
        return Err(TokenRefusal::LifetimeTooLong);
    }
    let auth_time = claims.auth_time.map(UnixMillis::from_secs);
    if auth_time.is_some_and(|auth_time| freshness.is_not_yet_valid(auth_time, now)) {
        return Err(TokenRefusal::IssuedInFuture);
    }

    // 6. The binding, if any, must be one this resource can check.
    let bound_key = match claims.cnf {
        None => None,
        Some(Confirmation::Jkt(jkt)) if thumbprint_shaped(&jkt) => Some(jkt),
        Some(Confirmation::Jkt(_) | Confirmation::Unsupported) => {
            return Err(TokenRefusal::UnsupportedBinding);
        }
    };

    Ok(VerifiedAccessToken {
        issuer,
        subject,
        client_id,
        jti,
        session_id,
        issued_at,
        expires_at,
        auth_time,
        bound_key,
    })
}

/// Reads `cnf` from a claims object for the unit tests below.
#[cfg(test)]
fn read_confirmation(json: &str) -> Option<Option<Confirmation>> {
    #[derive(Deserialize)]
    struct OnlyCnf {
        #[serde(default, deserialize_with = "confirmation_member")]
        cnf: Option<Confirmation>,
    }
    let mut parser = serde_json::Deserializer::from_str(json);
    let only: OnlyCnf = crate::json::object(&mut parser).ok()?;
    Some(only.cnf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jkt(json: &str) -> Option<String> {
        match read_confirmation(json) {
            Some(Some(Confirmation::Jkt(jkt))) => Some(jkt),
            Some(Some(Confirmation::Unsupported) | None) | None => None,
        }
    }

    fn unsupported(json: &str) -> bool {
        matches!(
            read_confirmation(json),
            Some(Some(Confirmation::Unsupported))
        )
    }

    #[test]
    fn a_confirmation_is_one_jkt_and_nothing_else() {
        assert_eq!(jkt(r#"{"cnf":{"jkt":"abc"}}"#), Some("abc".to_owned()));
        assert!(unsupported(r#"{"cnf":{"jkt":"abc","x5t#S256":"def"}}"#));
        assert!(unsupported(r#"{"cnf":{"x5t#S256":"def","jkt":"abc"}}"#));
        assert!(unsupported(r#"{"cnf":{"jkt":"abc","jkt":"abc"}}"#));
        assert!(unsupported(r#"{"cnf":{"jwk":{"kty":"EC"}}}"#));
        assert!(unsupported(r#"{"cnf":{"jkt":null}}"#));
        assert!(unsupported(r#"{"cnf":{"jkt":1}}"#));
        assert!(unsupported(r#"{"cnf":{}}"#));
        // A cnf that is not an object is not a claims object this reader
        // accepts at all.
        assert!(read_confirmation(r#"{"cnf":"abc"}"#).is_none());
        assert!(read_confirmation(r#"{"cnf":null}"#).is_none());
        assert!(read_confirmation(r#"{"cnf":{"jkt":"a"},"cnf":{"jkt":"a"}}"#).is_none());
        assert!(matches!(read_confirmation("{}"), Some(None)));
    }

    #[test]
    fn the_type_must_be_at_jwt_in_either_spelling() {
        assert!(typed_as_access_token(Some("at+jwt")));
        assert!(typed_as_access_token(Some("AT+JWT")));
        assert!(typed_as_access_token(Some("application/at+jwt")));
        assert!(typed_as_access_token(Some("Application/At+Jwt")));
        assert!(!typed_as_access_token(Some("JWT")));
        assert!(!typed_as_access_token(Some("at+jwt ")));
        assert!(!typed_as_access_token(Some("application/jwt")));
        assert!(!typed_as_access_token(Some("dpop+jwt")));
        assert!(!typed_as_access_token(Some("")));
        assert!(!typed_as_access_token(None));
    }

    #[test]
    fn a_thumbprint_is_43_characters_of_base64url() {
        let good = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
        assert!(thumbprint_shaped(good));
        assert!(!thumbprint_shaped(&good[..42]));
        assert!(!thumbprint_shaped(&format!("{good}A")));
        assert!(!thumbprint_shaped(&good.replace('-', "+")));
        assert!(!thumbprint_shaped(&good.replace('-', "=")));
    }

    #[test]
    fn claim_values_are_bounded_and_free_of_control_characters() {
        assert!(acceptable("a", 1));
        assert!(!acceptable("", 1));
        assert!(!acceptable("ab", 1));
        assert!(!acceptable("a\nb", 8));
        assert!(!acceptable("a\u{7f}b", 8));
        assert!(!acceptable("a\u{85}b", 8));
        assert!(acceptable("ünïcode", 16));
    }
}
