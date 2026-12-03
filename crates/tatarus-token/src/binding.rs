//! Proof-of-possession binding (`cnf`).
//!
//! Identity rule 3 (spec: *Identity*): no bearer tokens between workloads.
//! Every delegation token is bound either to the presenter's mTLS
//! certificate (RFC 8705, `x5t#S256`) or to its DPoP key (RFC 9449, `jkt`,
//! the RFC 7638 thumbprint). A sibling workload that obtains another
//! workload's token cannot use it, because it cannot present the bound key.

use tatarus_canon::{Object, Value, canonical_bytes};
use tatarus_crypto::{Es256PublicKey, constant_time_eq, sha256};

use crate::b64;
use crate::error::BindingError;
use crate::jws::VerifiedToken;

/// The `cnf` claim: exactly one confirmation method, as a 32-byte thumbprint.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Confirmation {
    /// RFC 8705 certificate-bound: SHA-256 of the DER certificate.
    X5tS256([u8; 32]),
    /// RFC 9449 DPoP: RFC 7638 JWK thumbprint (SHA-256).
    Jkt([u8; 32]),
}

impl std::fmt::Debug for Confirmation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::X5tS256(t) => write!(f, "x5t#S256={}", b64::encode(t)),
            Self::Jkt(t) => write!(f, "jkt={}", b64::encode(t)),
        }
    }
}

impl Confirmation {
    /// Claim member name.
    #[must_use]
    pub fn member(&self) -> &'static str {
        match self {
            Self::X5tS256(_) => "x5t#S256",
            Self::Jkt(_) => "jkt",
        }
    }

    fn thumbprint(&self) -> &[u8; 32] {
        match self {
            Self::X5tS256(t) | Self::Jkt(t) => t,
        }
    }

    /// The confirmation for a presenter: what a new token for it is bound to.
    #[must_use]
    pub fn for_presenter(presenter: &Presenter<'_>) -> Self {
        match presenter {
            Presenter::MtlsCertificate(der) => Self::X5tS256(sha256(der).0),
            Presenter::DpopKey(key) => Self::Jkt(jwk_thumbprint_p256_bytes(key)),
        }
    }

    pub(crate) fn to_value(&self) -> Value {
        let mut o = Object::new();
        // A fresh object cannot already hold the member.
        let _ = o.insert(self.member(), Value::String(b64::encode(self.thumbprint())));
        Value::Object(o)
    }

    /// Parses `{"x5t#S256": "..."}` or `{"jkt": "..."}`; anything else
    /// (both, neither, extra members, wrong length) is refused.
    pub(crate) fn from_value(v: &Value) -> Option<Self> {
        let o = v.as_object()?;
        if o.len() != 1 {
            return None;
        }
        let (name, value) = o.iter().next()?;
        let thumb = b64::decode_32(value.as_str()?)?;
        match name {
            "x5t#S256" => Some(Self::X5tS256(thumb)),
            "jkt" => Some(Self::Jkt(thumb)),
            _ => None,
        }
    }
}

/// The key a caller proved possession of on this request.
#[derive(Debug, Clone, Copy)]
pub enum Presenter<'a> {
    /// The DER certificate from the verified mTLS handshake.
    MtlsCertificate(&'a [u8]),
    /// The public key from a verified DPoP proof.
    DpopKey(&'a Es256PublicKey),
}

fn jwk_thumbprint_p256_bytes(key: &Es256PublicKey) -> [u8; 32] {
    // RFC 7638 §3.2: required members only, lexicographic order, no
    // whitespace. JCS produces exactly that for these four ASCII members.
    let jwk = Object::from_pairs([
        ("crv", Value::from("P-256")),
        ("kty", Value::from("EC")),
        ("x", Value::String(b64::encode(key.x()))),
        ("y", Value::String(b64::encode(key.y()))),
    ]);
    let bytes = jwk
        .ok()
        .and_then(|o| canonical_bytes(&Value::Object(o)).ok())
        .unwrap_or_default();
    sha256(&bytes).0
}

/// RFC 7638 thumbprint of a P-256 key, base64url (the `jkt` value).
#[must_use]
pub fn jwk_thumbprint_p256(key: &Es256PublicKey) -> String {
    b64::encode(&jwk_thumbprint_p256_bytes(key))
}

/// RFC 8705 `x5t#S256` of a DER certificate, base64url.
#[must_use]
pub fn x5t_s256(cert_der: &[u8]) -> String {
    b64::encode(&sha256(cert_der).0)
}

/// Checks that the presenter holds the key the token is bound to. The
/// thumbprint comparison is constant-time.
///
/// # Errors
/// [`BindingError`] on any mismatch.
pub fn check_key_binding(
    token: &VerifiedToken,
    presenter: &Presenter<'_>,
) -> Result<(), BindingError> {
    let presented = Confirmation::for_presenter(presenter);
    let bound = &token.claims().cnf;
    if presented.member() != bound.member() {
        return Err(BindingError::MethodMismatch);
    }
    if constant_time_eq(presented.thumbprint(), bound.thumbprint()) {
        Ok(())
    } else {
        Err(BindingError::KeyMismatch)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// RFC 7638 §3.1 example is RSA; for P-256 we check the construction
    /// against an independent computation of the same canonical string.
    #[test]
    fn thumbprint_uses_required_members_in_order() {
        let x = [1_u8; 32];
        let y = [2_u8; 32];
        let key = Es256PublicKey::from_coordinates(&x, &y).unwrap();
        let expected_json = format!(
            "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            b64::encode(&x),
            b64::encode(&y)
        );
        assert_eq!(
            jwk_thumbprint_p256(&key),
            b64::encode(&sha256(expected_json.as_bytes()).0)
        );
    }

    #[test]
    fn cnf_parsing_requires_exactly_one_method() {
        let t = b64::encode(&[9_u8; 32]);
        let one = tatarus_canon::parse(
            format!("{{\"jkt\":\"{t}\"}}").as_bytes(),
            &tatarus_canon::Limits::CONTROL,
        )
        .unwrap();
        assert_eq!(
            Confirmation::from_value(&one),
            Some(Confirmation::Jkt([9; 32]))
        );
        let both = tatarus_canon::parse(
            format!("{{\"jkt\":\"{t}\",\"x5t#S256\":\"{t}\"}}").as_bytes(),
            &tatarus_canon::Limits::CONTROL,
        )
        .unwrap();
        assert_eq!(Confirmation::from_value(&both), None);
        let short =
            tatarus_canon::parse(br#"{"jkt":"AAAA"}"#, &tatarus_canon::Limits::CONTROL).unwrap();
        assert_eq!(Confirmation::from_value(&short), None);
        let other = tatarus_canon::parse(
            format!("{{\"x5t\":\"{t}\"}}").as_bytes(),
            &tatarus_canon::Limits::CONTROL,
        )
        .unwrap();
        assert_eq!(Confirmation::from_value(&other), None);
    }
}
