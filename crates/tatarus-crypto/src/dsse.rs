//! DSSE: the Dead Simple Signing Envelope.
//!
//! An envelope carries a payload, a payload type and one or more signatures.
//! Each signature covers the *pre-authentication encoding* ([`pae`]) of the
//! type and the payload, so a signature made for one type of document cannot
//! be presented as covering another, and a signature over the bare payload is
//! not a DSSE signature at all.
//!
//! # What verification promises
//!
//! [`verify`] answers one question: which of the keys the caller knows have
//! signed exactly this payload with exactly this type. It returns the set of
//! distinct key identifiers that did. **How many signers are enough, and
//! which ones, is the caller's decision**: check
//! [`VerifiedEnvelope::signers`] against the policy for the document at hand.
//! One valid signature from any known key is the minimum for an envelope to
//! verify at all, and is rarely the right policy for a document that needs
//! two parties.
//!
//! # Encoding
//!
//! The JSON form is the standard one: `payloadType`, `payload` and
//! `signatures`, each signature with `keyid` and `sig`. `payload` and `sig`
//! are standard base64 **with padding**, and only that: the URL-safe alphabet
//! and missing padding are refused when an envelope is read. The DSSE
//! specification lets a reader accept either alphabet; this crate accepts
//! the one form its peers emit, so an envelope has one spelling. Nexus
//! Symbiote's signer writes standard padded base64 (its reader also takes the
//! URL-safe alphabet, but nothing in that product writes it), so every
//! envelope that tool produces is accepted here, as the Symbiote test vector
//! in this module's tests shows. Unknown members are refused, because nothing
//! outside the three members is signed.
//!
//! Symbiote names keys by the hex SHA-256 of the DER SubjectPublicKeyInfo and
//! this crate names them by RFC 7638 thumbprint. Both are valid [`KeyId`]
//! values, and the resolver passed to [`verify`] is where a deployment maps
//! the identifiers it accepts to the keys it trusts.
//!
//! Reading decodes the whole payload before [`verify`] can apply its limit,
//! so the caller bounds the size of the JSON text it hands to the parser.
//!
//! ES256 signatures are the 64-byte `r || s` form, as everywhere in this
//! crate. Tools that put DER-encoded ECDSA signatures in DSSE envelopes are
//! not interoperable with this reader.

use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use tatarus_core::KeyId;

use crate::b64::{b64_decode_strict, b64_encode};
use crate::sig::{PublicKey, SignError, Signer};

/// The most signature entries an envelope may carry. Reading stops at the
/// seventeenth, and [`verify`] refuses before checking any signature, so a
/// hostile envelope cannot buy more than sixteen signature verifications.
pub const MAX_SIGNATURES: usize = 16;

/// The longest payload type, in bytes. Payload types are short media types
/// or URIs.
pub const MAX_PAYLOAD_TYPE_LEN: usize = 256;

/// A DSSE envelope as it is stored and sent. Nothing in it has been checked:
/// pass it to [`verify`] and use the [`VerifiedEnvelope`] that comes back.
///
/// Reading accepts a JSON object and nothing else. Unknown and repeated
/// members are refused.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Envelope {
    /// What kind of document the payload is, for example
    /// `application/vnd.in-toto+json`. It is covered by every signature.
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// The signed bytes, exactly as they were signed.
    #[serde(with = "base64_standard")]
    pub payload: Vec<u8>,
    /// The signatures. Their order carries no meaning.
    pub signatures: Vec<EnvelopeSignature>,
}

impl std::fmt::Debug for Envelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Envelope")
            .field("payload_type", &self.payload_type)
            .field("payload_len", &self.payload.len())
            .field(
                "payload_digest",
                &crate::sha256(&self.payload).to_prefixed(),
            )
            .field("signatures", &self.signatures)
            .finish()
    }
}

/// One signature in an [`Envelope`].
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct EnvelopeSignature {
    /// The identifier of the key that is claimed to have signed. It is a
    /// hint for finding the key and is not itself signed: it proves nothing
    /// until the signature verifies under the key it resolves to.
    pub keyid: KeyId,
    /// The signature over [`pae`] of the envelope's type and payload.
    #[serde(with = "base64_standard")]
    pub sig: Vec<u8>,
}

impl fmt::Debug for EnvelopeSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeSignature")
            .field("keyid", &self.keyid)
            .field("sig_len", &self.sig.len())
            .finish()
    }
}

/// The members of an [`Envelope`] as they are read from JSON.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnvelope {
    #[serde(rename = "payloadType")]
    payload_type: String,
    #[serde(with = "base64_standard")]
    payload: Vec<u8>,
    #[serde(deserialize_with = "bounded_signatures")]
    signatures: Vec<EnvelopeSignature>,
}

/// The members of an [`EnvelopeSignature`] as they are read from JSON.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignature {
    keyid: KeyId,
    #[serde(with = "base64_standard")]
    sig: Vec<u8>,
}

/// Reads a `T` from a JSON object and from nothing else.
///
/// A derived `Deserialize` for a struct also accepts a JSON array and fills
/// the members by position, so `["type","aGk=",[]]` would be an envelope
/// here while every other DSSE reader refuses it. Asking for a map makes any
/// other shape an error, so two readers of the same bytes cannot disagree
/// about whether they hold an envelope.
fn from_object<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    struct ObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectVisitor(PhantomData))
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawEnvelope = from_object(deserializer)?;
        Ok(Self {
            payload_type: raw.payload_type,
            payload: raw.payload,
            signatures: raw.signatures,
        })
    }
}

impl<'de> Deserialize<'de> for EnvelopeSignature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawSignature = from_object(deserializer)?;
        Ok(Self {
            keyid: raw.keyid,
            sig: raw.sig,
        })
    }
}

/// Bytes as standard padded base64 text, strictly.
mod base64_standard {
    use super::{Deserializer, Serializer, Visitor, b64_decode_strict, b64_encode, fmt};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&b64_encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        struct Base64Visitor;

        impl Visitor<'_> for Base64Visitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("standard base64 text with padding")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Vec<u8>, E> {
                // The message is fixed: the text is untrusted and is not
                // echoed into an error.
                b64_decode_strict(text)
                    .map_err(|_| E::custom("not canonical standard base64 with padding"))
            }
        }

        deserializer.deserialize_str(Base64Visitor)
    }
}

/// Reads the `signatures` array, refusing as soon as it has more than
/// [`MAX_SIGNATURES`] entries, so an oversized array is not decoded and held
/// before [`verify`] gets to refuse it.
fn bounded_signatures<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<EnvelopeSignature>, D::Error> {
    struct SignaturesVisitor;

    impl<'de> Visitor<'de> for SignaturesVisitor {
        type Value = Vec<EnvelopeSignature>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "an array of at most {MAX_SIGNATURES} signatures")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut signatures = Vec::new();
            while let Some(signature) = seq.next_element()? {
                if signatures.len() >= MAX_SIGNATURES {
                    return Err(A::Error::custom("too many signatures in a DSSE envelope"));
                }
                signatures.push(signature);
            }
            Ok(signatures)
        }
    }

    deserializer.deserialize_seq(SignaturesVisitor)
}

/// Why an envelope could not be made or did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DsseError {
    /// The envelope has more than [`MAX_SIGNATURES`] signature entries, or
    /// more signers were given than that.
    #[error("more than 16 signatures")]
    TooManySignatures,
    /// The envelope has no signature entries.
    #[error("the envelope has no signatures")]
    NoSignatures,
    /// No signer was given to sign with.
    #[error("no signer was given")]
    NoSigners,
    /// The payload is longer than the limit the caller set.
    #[error("the payload is larger than the limit")]
    PayloadTooLarge,
    /// The payload type is empty or longer than [`MAX_PAYLOAD_TYPE_LEN`].
    #[error("the payload type is empty or too long")]
    PayloadType,
    /// No signature verified under a key the caller knows.
    #[error(
        "no signature verified: {unknown_keys} from unknown keys, \
         {invalid_signatures} invalid under known keys"
    )]
    NoVerifiedSignature {
        /// Entries whose key identifier the resolver did not know.
        unknown_keys: usize,
        /// Entries whose key was known and whose signature did not verify.
        invalid_signatures: usize,
    },
    /// A signer failed.
    #[error("signing failed: {0}")]
    Sign(#[from] SignError),
}

/// The DSSE pre-authentication encoding: the bytes a DSSE signature covers.
///
/// ```text
/// "DSSEv1" SP len(type) SP type SP len(payload) SP payload
/// ```
///
/// with the lengths as ASCII decimal byte counts. Because both lengths are
/// stated, no choice of type and payload encodes to the bytes of another.
#[must_use]
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let type_len = payload_type.len().to_string();
    let payload_len = payload.len().to_string();
    [
        b"DSSEv1 ".as_slice(),
        type_len.as_bytes(),
        b" ",
        payload_type.as_bytes(),
        b" ",
        payload_len.as_bytes(),
        b" ",
        payload,
    ]
    .concat()
}

fn check_payload_type(payload_type: &str) -> Result<(), DsseError> {
    if payload_type.is_empty() || payload_type.len() > MAX_PAYLOAD_TYPE_LEN {
        return Err(DsseError::PayloadType);
    }
    Ok(())
}

/// Signs `payload` as a document of type `payload_type` with every signer,
/// and returns the envelope.
///
/// Each signature entry carries the signer's key identifier. Giving the same
/// signer twice yields two entries, which [`verify`] counts as one signer.
///
/// # Errors
/// Returns [`DsseError`] when there are no signers or more than
/// [`MAX_SIGNATURES`], when the payload type is empty or too long, or when a
/// signer fails. No envelope is returned unless every signer signed.
pub fn sign(
    payload_type: &str,
    payload: &[u8],
    signers: &[&dyn Signer],
) -> Result<Envelope, DsseError> {
    if signers.is_empty() {
        return Err(DsseError::NoSigners);
    }
    if signers.len() > MAX_SIGNATURES {
        return Err(DsseError::TooManySignatures);
    }
    check_payload_type(payload_type)?;
    let message = pae(payload_type, payload);
    let mut signatures = Vec::with_capacity(signers.len());
    for signer in signers {
        signatures.push(EnvelopeSignature {
            keyid: signer.key_id(),
            sig: signer.sign(&message)?,
        });
    }
    Ok(Envelope {
        payload_type: payload_type.to_owned(),
        payload: payload.to_vec(),
        signatures,
    })
}

/// A payload whose signatures have been checked.
///
/// A value of this type exists only as the result of [`verify`]: at least one
/// key the caller's resolver knows has signed this payload type and payload.
/// It says who signed. Whether those signers are enough is for the caller to
/// decide from [`VerifiedEnvelope::signers`].
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedEnvelope {
    payload_type: String,
    payload: Vec<u8>,
    signers: BTreeSet<KeyId>,
    invalid_signatures: usize,
    unknown_keys: usize,
}

impl fmt::Debug for VerifiedEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedEnvelope")
            .field("payload_type", &self.payload_type)
            .field("payload_len", &self.payload.len())
            .field(
                "payload_digest",
                &crate::sha256(&self.payload).to_prefixed(),
            )
            .field("signers", &self.signers)
            .field("invalid_signatures", &self.invalid_signatures)
            .field("unknown_keys", &self.unknown_keys)
            .finish()
    }
}

impl VerifiedEnvelope {
    /// The payload type the signatures cover.
    #[must_use]
    pub fn payload_type(&self) -> &str {
        &self.payload_type
    }

    /// The payload the signatures cover.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The payload, by value.
    #[must_use]
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }

    /// The identifiers of the distinct keys that signed. Never empty.
    ///
    /// Each identifier is one the resolver was asked about and answered. Two
    /// identifiers that resolve to the same public key count as one signer
    /// and appear here once, under the identifier seen first, so one key
    /// cannot meet a two-signer rule by being registered under two names.
    #[must_use]
    pub fn signers(&self) -> &BTreeSet<KeyId> {
        &self.signers
    }

    /// Whether the key with this identifier is among the signers.
    #[must_use]
    pub fn is_signed_by(&self, key_id: &KeyId) -> bool {
        self.signers.contains(key_id)
    }

    /// How many entries named a known key and carried a signature that did
    /// not verify under it. They were skipped. A number above zero on an
    /// envelope that otherwise verified is worth recording: someone attached
    /// a bad signature in a known key's name.
    #[must_use]
    pub fn invalid_signatures(&self) -> usize {
        self.invalid_signatures
    }

    /// How many entries named a key the resolver did not know. They were
    /// skipped.
    #[must_use]
    pub fn unknown_keys(&self) -> usize {
        self.unknown_keys
    }
}

/// Checks the signatures of an envelope against the keys the caller knows.
///
/// `resolve` maps a key identifier to the public key the caller trusts under
/// that identifier, or `None`. It is the caller's trust decision; the
/// identifier in the envelope is only the question. It is called at most
/// once per signature entry.
///
/// `max_payload_len` is the largest payload, in bytes, the caller accepts
/// for this kind of document.
///
/// The order of work is fixed so that a hostile envelope is cheap to refuse:
/// the number of entries, the payload size and the payload type are checked
/// first, and no signature is examined and the resolver is not called until
/// they pass.
///
/// For each entry: an identifier the resolver does not know is skipped; a
/// signature that does not verify under the resolved key is skipped and
/// counted; a signature that verifies adds its key to the signers, once per
/// distinct key.
///
/// # Errors
/// Returns [`DsseError::NoSignatures`], [`DsseError::TooManySignatures`],
/// [`DsseError::PayloadTooLarge`] or [`DsseError::PayloadType`] for an
/// envelope refused before any signature work, and
/// [`DsseError::NoVerifiedSignature`] when no entry verified.
pub fn verify(
    envelope: &Envelope,
    resolve: &dyn Fn(&KeyId) -> Option<PublicKey>,
    max_payload_len: usize,
) -> Result<VerifiedEnvelope, DsseError> {
    if envelope.signatures.is_empty() {
        return Err(DsseError::NoSignatures);
    }
    if envelope.signatures.len() > MAX_SIGNATURES {
        return Err(DsseError::TooManySignatures);
    }
    if envelope.payload.len() > max_payload_len {
        return Err(DsseError::PayloadTooLarge);
    }
    check_payload_type(&envelope.payload_type)?;

    let message = pae(&envelope.payload_type, &envelope.payload);
    let mut signers = BTreeSet::new();
    let mut verified_keys: Vec<PublicKey> = Vec::new();
    let mut invalid_signatures = 0usize;
    let mut unknown_keys = 0usize;
    for entry in &envelope.signatures {
        let Some(key) = resolve(&entry.keyid) else {
            unknown_keys = unknown_keys.saturating_add(1);
            continue;
        };
        if key.verify(&message, &entry.sig).is_err() {
            invalid_signatures = invalid_signatures.saturating_add(1);
            continue;
        }
        // Signers are counted by key, not by name or by signature: the same
        // key under a second identifier, or a second (for ECDSA, possibly
        // malleated) signature from it, is still one signer.
        if !verified_keys.contains(&key) {
            verified_keys.push(key);
            signers.insert(entry.keyid.clone());
        }
    }
    if signers.is_empty() {
        return Err(DsseError::NoVerifiedSignature {
            unknown_keys,
            invalid_signatures,
        });
    }
    Ok(VerifiedEnvelope {
        payload_type: envelope.payload_type.clone(),
        payload: envelope.payload.clone(),
        signers,
        invalid_signatures,
        unknown_keys,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::*;
    use crate::sig::{SignatureAlgorithm, SigningKey};

    const TYPE: &str = "application/vnd.tatarusgate.test+json";
    const LIMIT: usize = 1024;

    fn es256() -> SigningKey {
        SigningKey::generate(SignatureAlgorithm::Es256).unwrap()
    }

    fn ed25519() -> SigningKey {
        SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap()
    }

    /// A resolver over the public keys of `keys`, under their own key IDs.
    fn resolver(keys: &[&SigningKey]) -> impl Fn(&KeyId) -> Option<PublicKey> + use<> {
        let known: BTreeMap<KeyId, PublicKey> = keys
            .iter()
            .map(|key| (key.key_id(), key.public_key()))
            .collect();
        move |id| known.get(id).cloned()
    }

    fn ids(keys: &[&SigningKey]) -> BTreeSet<KeyId> {
        keys.iter().map(|key| key.key_id()).collect()
    }

    /// Parses a pre-authentication encoding back into its parts.
    fn parse_pae(bytes: &[u8]) -> Option<(String, Vec<u8>)> {
        fn number(bytes: &[u8]) -> Option<(usize, &[u8])> {
            let end = bytes.iter().position(|b| *b == b' ')?;
            let (digits, rest) = bytes.split_at(end);
            let value = std::str::from_utf8(digits).ok()?.parse().ok()?;
            Some((value, &rest[1..]))
        }
        let rest = bytes.strip_prefix(b"DSSEv1 ")?;
        let (type_len, rest) = number(rest)?;
        let (payload_type, rest) = rest.split_at_checked(type_len)?;
        let rest = rest.strip_prefix(b" ")?;
        let (payload_len, payload) = number(rest)?;
        (payload.len() == payload_len).then(|| {
            (
                String::from_utf8(payload_type.to_vec()).unwrap(),
                payload.to_vec(),
            )
        })
    }

    #[test]
    fn pae_matches_the_vector_in_the_dsse_specification() {
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
    }

    #[test]
    fn pae_of_empty_parts_and_of_non_ascii_counts_bytes() {
        assert_eq!(pae("", b""), b"DSSEv1 0  0 ");
        // "é" is two bytes in UTF-8.
        assert_eq!(pae("é", b"\xff"), b"DSSEv1 2 \xc3\xa9 1 \xff");
    }

    #[test]
    fn two_signers_give_two_key_ids() {
        let (a, b) = (es256(), ed25519());
        let envelope = sign(TYPE, b"payload", &[&a, &b]).unwrap();
        assert_eq!(envelope.signatures.len(), 2);
        let verified = verify(&envelope, &resolver(&[&a, &b]), LIMIT).unwrap();
        assert_eq!(verified.signers(), &ids(&[&a, &b]));
        assert_eq!(verified.payload_type(), TYPE);
        assert_eq!(verified.payload(), b"payload");
        assert_eq!(verified.invalid_signatures(), 0);
        assert_eq!(verified.unknown_keys(), 0);
        assert!(verified.is_signed_by(&a.key_id()));
        assert_eq!(verified.into_payload(), b"payload");
    }

    #[test]
    fn the_same_signer_twice_counts_once() {
        let a = es256();
        let envelope = sign(TYPE, b"payload", &[&a, &a]).unwrap();
        assert_eq!(envelope.signatures.len(), 2);
        // ECDSA is randomised, so these are two different valid signatures.
        assert_ne!(envelope.signatures[0].sig, envelope.signatures[1].sig);
        let verified = verify(&envelope, &resolver(&[&a]), LIMIT).unwrap();
        assert_eq!(verified.signers(), &ids(&[&a]));
        assert_eq!(verified.signers().len(), 1);
    }

    #[test]
    fn one_key_under_two_identifiers_counts_once() {
        let a = ed25519();
        let mut envelope = sign(TYPE, b"payload", &[&a, &a]).unwrap();
        let alias = KeyId::parse("alias-of-the-same-key").unwrap();
        envelope.signatures[1].keyid = alias.clone();
        let public = a.public_key();
        let verified = verify(&envelope, &|_| Some(public.clone()), LIMIT).unwrap();
        assert_eq!(verified.signers().len(), 1);
        assert!(verified.is_signed_by(&a.key_id()));
        assert!(!verified.is_signed_by(&alias));
    }

    #[test]
    fn a_signature_over_the_raw_payload_fails() {
        for key in [es256(), ed25519()] {
            let envelope = Envelope {
                payload_type: TYPE.to_owned(),
                payload: b"payload".to_vec(),
                signatures: vec![EnvelopeSignature {
                    keyid: key.key_id(),
                    sig: key.sign(b"payload").unwrap(),
                }],
            };
            assert_eq!(
                verify(&envelope, &resolver(&[&key]), LIMIT).unwrap_err(),
                DsseError::NoVerifiedSignature {
                    unknown_keys: 0,
                    invalid_signatures: 1
                }
            );
        }
    }

    #[test]
    fn a_signature_for_one_payload_type_fails_for_another() {
        let key = es256();
        let mut envelope = sign("application/vnd.example.grant", b"payload", &[&key]).unwrap();
        verify(&envelope, &resolver(&[&key]), LIMIT).unwrap();
        envelope.payload_type = "application/vnd.example.revocation".to_owned();
        assert_eq!(
            verify(&envelope, &resolver(&[&key]), LIMIT).unwrap_err(),
            DsseError::NoVerifiedSignature {
                unknown_keys: 0,
                invalid_signatures: 1
            }
        );
    }

    #[test]
    fn bytes_cannot_move_between_the_type_and_the_payload() {
        let key = ed25519();
        let mut envelope = sign("type", b" 7 payload", &[&key]).unwrap();
        envelope.payload_type = "type 7".to_owned();
        envelope.payload = b"payload".to_vec();
        assert!(verify(&envelope, &resolver(&[&key]), LIMIT).is_err());
    }

    #[test]
    fn a_changed_payload_fails() {
        let key = ed25519();
        let mut envelope = sign(TYPE, b"payload", &[&key]).unwrap();
        envelope.payload[0] ^= 0x01;
        assert!(matches!(
            verify(&envelope, &resolver(&[&key]), LIMIT),
            Err(DsseError::NoVerifiedSignature {
                invalid_signatures: 1,
                ..
            })
        ));
    }

    #[test]
    fn unknown_keys_are_skipped_and_invalid_signatures_are_skipped_and_counted() {
        let (known, stranger, forger) = (es256(), ed25519(), es256());
        let mut envelope = sign(TYPE, b"payload", &[&stranger, &known, &forger]).unwrap();
        // The third entry claims the known key but was made by another key.
        envelope.signatures[2].keyid = known.key_id();
        let verified = verify(&envelope, &resolver(&[&known]), LIMIT).unwrap();
        assert_eq!(verified.signers(), &ids(&[&known]));
        assert_eq!(verified.unknown_keys(), 1);
        assert_eq!(verified.invalid_signatures(), 1);
    }

    #[test]
    fn an_envelope_signed_only_by_unknown_keys_fails() {
        let (known, stranger) = (es256(), es256());
        let envelope = sign(TYPE, b"payload", &[&stranger, &stranger]).unwrap();
        assert_eq!(
            verify(&envelope, &resolver(&[&known]), LIMIT).unwrap_err(),
            DsseError::NoVerifiedSignature {
                unknown_keys: 2,
                invalid_signatures: 0
            }
        );
    }

    #[test]
    fn a_signature_of_the_wrong_length_or_algorithm_is_invalid_not_a_panic() {
        let (es, ed) = (es256(), ed25519());
        let mut envelope = sign(TYPE, b"payload", &[&es, &es, &es, &es]).unwrap();
        envelope.signatures[0].sig = Vec::new();
        envelope.signatures[1].sig.truncate(63);
        envelope.signatures[2].sig.push(0);
        envelope.signatures[3].sig = ed.sign(&pae(TYPE, b"payload")).unwrap();
        assert_eq!(
            verify(&envelope, &resolver(&[&es]), LIMIT).unwrap_err(),
            DsseError::NoVerifiedSignature {
                unknown_keys: 0,
                invalid_signatures: 4
            }
        );
    }

    #[test]
    fn more_than_16_signatures_are_refused_before_any_work() {
        let key = ed25519();
        let mut envelope = sign(TYPE, b"payload", &[&key]).unwrap();
        let entry = envelope.signatures[0].clone();
        envelope.signatures = vec![entry; 17];
        let calls = Cell::new(0u32);
        let public = key.public_key();
        let counting = |_: &KeyId| {
            calls.set(calls.get().saturating_add(1));
            Some(public.clone())
        };
        assert_eq!(
            verify(&envelope, &counting, LIMIT).unwrap_err(),
            DsseError::TooManySignatures
        );
        assert_eq!(calls.get(), 0, "the resolver must not be called");

        envelope.signatures.truncate(16);
        let verified = verify(&envelope, &counting, LIMIT).unwrap();
        assert_eq!(verified.signers().len(), 1);
        assert_eq!(calls.get(), 16);
    }

    #[test]
    fn an_oversize_payload_is_refused_before_any_signature_check() {
        let key = ed25519();
        let envelope = sign(TYPE, &[0x61; 65], &[&key]).unwrap();
        let calls = Cell::new(0u32);
        let public = key.public_key();
        let counting = |_: &KeyId| {
            calls.set(calls.get().saturating_add(1));
            Some(public.clone())
        };
        assert_eq!(
            verify(&envelope, &counting, 64).unwrap_err(),
            DsseError::PayloadTooLarge
        );
        assert_eq!(
            verify(&envelope, &counting, 0).unwrap_err(),
            DsseError::PayloadTooLarge
        );
        assert_eq!(calls.get(), 0, "the resolver must not be called");
        verify(&envelope, &counting, 65).unwrap();
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn an_envelope_without_signatures_is_refused() {
        let envelope = Envelope {
            payload_type: TYPE.to_owned(),
            payload: b"payload".to_vec(),
            signatures: Vec::new(),
        };
        assert_eq!(
            verify(&envelope, &|_| None, LIMIT).unwrap_err(),
            DsseError::NoSignatures
        );
    }

    #[test]
    fn an_empty_or_overlong_payload_type_is_refused_on_both_sides() {
        let key = ed25519();
        let long = "t".repeat(MAX_PAYLOAD_TYPE_LEN + 1);
        assert_eq!(
            sign("", b"payload", &[&key]).unwrap_err(),
            DsseError::PayloadType
        );
        assert_eq!(
            sign(&long, b"payload", &[&key]).unwrap_err(),
            DsseError::PayloadType
        );
        sign(&long[1..], b"payload", &[&key]).unwrap();
        for payload_type in ["", long.as_str()] {
            let message = pae(payload_type, b"payload");
            let envelope = Envelope {
                payload_type: payload_type.to_owned(),
                payload: b"payload".to_vec(),
                signatures: vec![EnvelopeSignature {
                    keyid: key.key_id(),
                    sig: key.sign(&message).unwrap(),
                }],
            };
            assert_eq!(
                verify(&envelope, &resolver(&[&key]), LIMIT).unwrap_err(),
                DsseError::PayloadType
            );
        }
    }

    #[test]
    fn signing_needs_between_one_and_16_signers() {
        let key = ed25519();
        assert_eq!(
            sign(TYPE, b"payload", &[]).unwrap_err(),
            DsseError::NoSigners
        );
        let seventeen: Vec<&dyn Signer> = vec![&key; 17];
        assert_eq!(
            sign(TYPE, b"payload", &seventeen).unwrap_err(),
            DsseError::TooManySignatures
        );
        sign(TYPE, b"payload", &seventeen[..16]).unwrap();
    }

    #[test]
    fn a_failing_signer_fails_the_whole_envelope() {
        struct Broken(PublicKey);
        impl Signer for Broken {
            fn algorithm(&self) -> SignatureAlgorithm {
                self.0.algorithm()
            }
            fn key_id(&self) -> KeyId {
                self.0.key_id()
            }
            fn public_key(&self) -> PublicKey {
                self.0.clone()
            }
            fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, SignError> {
                Err(SignError::Unavailable)
            }
        }
        let good = ed25519();
        let broken = Broken(es256().public_key());
        assert_eq!(
            sign(TYPE, b"payload", &[&good, &broken]).unwrap_err(),
            DsseError::Sign(SignError::Unavailable)
        );
    }

    #[test]
    fn json_form_uses_the_standard_member_names_and_padded_base64() {
        let key = ed25519();
        let envelope = sign(TYPE, b"hello world!!", &[&key]).unwrap();
        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(json["payloadType"], TYPE);
        // 13 bytes encode to 18 characters and two of padding.
        assert_eq!(json["payload"], "aGVsbG8gd29ybGQhIQ==");
        assert_eq!(json["signatures"][0]["keyid"], key.key_id().as_str());
        let sig = json["signatures"][0]["sig"].as_str().unwrap();
        assert_eq!(sig.len(), 88);
        assert!(sig.ends_with("=="));
        let object = json.as_object().unwrap();
        assert_eq!(object.len(), 3);
        let again: Envelope = serde_json::from_value(json).unwrap();
        assert_eq!(again, envelope);
        verify(&again, &resolver(&[&key]), LIMIT).unwrap();
    }

    fn envelope_json(payload: &str, sig: &str, extra: &str) -> String {
        format!(
            r#"{{"payloadType":"t","payload":"{payload}","signatures":[{{"keyid":"k","sig":"{sig}"}}]{extra}}}"#
        )
    }

    #[test]
    fn reading_accepts_only_standard_padded_base64() {
        serde_json::from_str::<Envelope>(&envelope_json("+/8=", "+/8=", "")).unwrap();
        serde_json::from_str::<Envelope>(&envelope_json("", "", "")).unwrap();
        for bad in [
            "-_8=", "+/8", "+/8==", "+/9=", "+/8=\n", " +/8=", "+/8=+/8=",
        ] {
            let bad = bad.replace('\n', "\\n");
            assert!(
                serde_json::from_str::<Envelope>(&envelope_json(&bad, "+/8=", "")).is_err(),
                "payload {bad:?}"
            );
            assert!(
                serde_json::from_str::<Envelope>(&envelope_json("+/8=", &bad, "")).is_err(),
                "sig {bad:?}"
            );
        }
    }

    #[test]
    fn reading_refuses_unknown_members_wrong_types_and_bad_key_ids() {
        for json in [
            envelope_json("+/8=", "+/8=", r#","extra":1"#),
            r#"{"payloadType":"t","payload":"+/8=","signatures":[{"keyid":"k","sig":"+/8=","cert":"x"}]}"#.to_owned(),
            r#"{"payloadType":"t","payload":"+/8=","signatures":[{"sig":"+/8="}]}"#.to_owned(),
            r#"{"payloadType":"t","payload":"+/8=","signatures":[{"keyid":null,"sig":"+/8="}]}"#.to_owned(),
            r#"{"payloadType":"t","payload":"+/8=","signatures":[{"keyid":"","sig":"+/8="}]}"#.to_owned(),
            r#"{"payloadType":"t","payload":"+/8=","signatures":[{"keyid":"has space","sig":"+/8="}]}"#.to_owned(),
            r#"{"payloadType":"t","payload":[1,2],"signatures":[]}"#.to_owned(),
            r#"{"payloadType":"t","payload":null,"signatures":[]}"#.to_owned(),
            r#"{"payloadType":"t","payload":"+/8=","signatures":{}}"#.to_owned(),
            r#"{"payloadType":"t","payload":"+/8="}"#.to_owned(),
            r#"{"payload":"+/8=","signatures":[]}"#.to_owned(),
            r#"{"payloadType":"t","payloadType":"u","payload":"+/8=","signatures":[]}"#.to_owned(),
        ] {
            assert!(serde_json::from_str::<Envelope>(&json).is_err(), "{json}");
        }
    }

    #[test]
    fn reading_refuses_arrays_in_place_of_objects() {
        // A derived `Deserialize` also fills a struct from a JSON array by
        // position. Every other DSSE reader requires an object, so an array
        // would be one envelope here and none elsewhere.
        let envelope = r#"["application/x","aGk=",[]]"#;
        assert!(serde_json::from_str::<Envelope>(envelope).is_err());
        let signature = r#"["abc","aGk="]"#;
        assert!(serde_json::from_str::<EnvelopeSignature>(signature).is_err());
        let nested = format!(
            r#"{{"payloadType":"application/x","payload":"aGk=","signatures":[{signature}]}}"#
        );
        assert!(serde_json::from_str::<Envelope>(&nested).is_err());
        let ok = r#"{"payloadType":"application/x","payload":"aGk=","signatures":[{"keyid":"abc","sig":"aGk="}]}"#;
        assert!(serde_json::from_str::<Envelope>(ok).is_ok());
    }

    #[test]
    fn reading_stops_at_the_seventeenth_signature() {
        let entry = r#"{"keyid":"k","sig":"+/8="}"#;
        let with = |count: usize| {
            format!(
                r#"{{"payloadType":"t","payload":"","signatures":[{}]}}"#,
                vec![entry; count].join(",")
            )
        };
        let sixteen: Envelope = serde_json::from_str(&with(16)).unwrap();
        assert_eq!(sixteen.signatures.len(), 16);
        let message = serde_json::from_str::<Envelope>(&with(17))
            .unwrap_err()
            .to_string();
        assert!(message.contains("too many signatures"), "{message}");
    }

    #[test]
    fn reading_errors_do_not_echo_the_input() {
        let message = serde_json::from_str::<Envelope>(&envelope_json("attacker*text", "", ""))
            .unwrap_err()
            .to_string();
        assert!(!message.contains("attacker"), "{message}");
    }

    #[test]
    fn verifies_an_envelope_emitted_by_nexus_symbiote() {
        // A published test vector of Nexus Symbiote (its repository's
        // tests/vectors/attestation/inventory-v1.json, MIT licence), signed
        // with that project's public test key. It shows what the sibling
        // product emits: standard padded base64, a raw Ed25519 signature, and
        // a key identifier that is the hex SHA-256 of the key's
        // SubjectPublicKeyInfo. That is not this crate's thumbprint, so the
        // resolver maps Symbiote's identifier to the key.
        const SPKI: &str = "302a300506032b657003210003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
        const KEYID: &str = "a050837d85070582ccf7394b0988847cc312cb88259b894899f6f239cf1791a5";
        const ENVELOPE: &str = r#"{"payloadType":"application/vnd.in-toto+json","payload":"eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJwcmVkaWNhdGUiOnsicHVycG9zZSI6ImdlbmVyYXRlZCIsInNpZ25lZF9hdCI6IjIwMjYtMTEtMTJUMTA6MDA6MDBaIiwic3ViamVjdF9mb3JtYXQiOiJvdGhlciIsInZlcnNpb24iOiIxIn0sInByZWRpY2F0ZVR5cGUiOiJodHRwczovL2dpdGh1Yi5jb20vSHVuemVlLVZDL05leHVzLVN5bWJpb3RlL2F0dGVzdGF0aW9uL2ludmVudG9yeS92MSIsInN1YmplY3QiOlt7ImRpZ2VzdCI6eyJzaGEyNTYiOiJhY2ZiOTU2OTkzOWIzZjMwYzdhZTUxYjhjODUwZWYwODlmZGUzYTFhZTY1YWNkYWU5NGNkMDI0OGFiMjBlMDVkIn0sIm5hbWUiOiJhZ2VudGJvbS5jZHguanNvbiJ9XX0=","signatures":[{"keyid":"a050837d85070582ccf7394b0988847cc312cb88259b894899f6f239cf1791a5","sig":"3F7W1gdZxEQ9vivSav/ZIx1o+OzIBYuZzHidqWnj5eLDuPgIi3FhrYyfM8JOgH7v+vEihPyZE3AwNQna9hgiCA=="}]}"#;

        let spki = hex::decode(SPKI).unwrap();
        assert_eq!(crate::sha256(&spki).to_hex(), KEYID);
        let key = PublicKey::from_spki_der(&spki).unwrap();
        let envelope: Envelope = serde_json::from_str(ENVELOPE).unwrap();
        assert_eq!(envelope.payload.len(), 368);
        let resolve = |id: &KeyId| (id.as_str() == KEYID).then(|| key.clone());
        let verified = verify(&envelope, &resolve, 4096).unwrap();
        assert_eq!(verified.payload_type(), "application/vnd.in-toto+json");
        assert_eq!(verified.signers().len(), 1);
        assert!(
            verified
                .payload()
                .starts_with(br#"{"_type":"https://in-toto.io/Statement/v1""#)
        );
        // Writing it back gives the same text: one spelling.
        assert_eq!(serde_json::to_string(&envelope).unwrap(), ENVELOPE);
    }

    #[test]
    fn debug_redacts_payload_and_signature_bytes() {
        let signer = ed25519();
        let secret_payload = b"sensitive-intent-marker-xyzzy-12345";
        let envelope = sign(TYPE, secret_payload, &[&signer]).unwrap();
        let verified = verify(&envelope, &resolver(&[&signer]), LIMIT).unwrap();

        let env_dbg = format!("{envelope:?}");
        let ver_dbg = format!("{verified:?}");
        let b64_payload = b64_encode(secret_payload);
        let b64_sig = b64_encode(&envelope.signatures[0].sig);

        assert!(env_dbg.contains("payload_len: 35"));
        assert!(env_dbg.contains("sig_len: 64"));
        assert!(!env_dbg.contains("xyzzy"));
        assert!(!env_dbg.contains(&b64_payload));
        assert!(!env_dbg.contains(&b64_sig));

        assert!(ver_dbg.contains("payload_len: 35"));
        assert!(!ver_dbg.contains("xyzzy"));
        assert!(!ver_dbg.contains(&b64_payload));
    }

    proptest! {
        #[test]
        fn pae_can_be_parsed_back(
            payload_type in "[ -~]{0,40}",
            payload in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            let encoded = pae(&payload_type, &payload);
            prop_assert_eq!(parse_pae(&encoded), Some((payload_type, payload)));
        }

        #[test]
        fn different_inputs_have_different_encodings(
            type_a in "[ 0-9a-z]{0,12}",
            type_b in "[ 0-9a-z]{0,12}",
            payload_a in proptest::collection::vec(any::<u8>(), 0..24),
            payload_b in proptest::collection::vec(any::<u8>(), 0..24),
        ) {
            let same_input = type_a == type_b && payload_a == payload_b;
            prop_assert_eq!(pae(&type_a, &payload_a) == pae(&type_b, &payload_b), same_input);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]
        #[test]
        fn sign_serialise_parse_verify_round_trip(
            payload in proptest::collection::vec(any::<u8>(), 0..300),
            ed in any::<bool>(),
        ) {
            let key = if ed { ed25519() } else { es256() };
            let envelope = sign(TYPE, &payload, &[&key]).unwrap();
            let json = serde_json::to_string(&envelope).unwrap();
            let parsed: Envelope = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(&parsed, &envelope);
            let verified = verify(&parsed, &resolver(&[&key]), 300).unwrap();
            prop_assert_eq!(verified.payload(), payload.as_slice());
        }
    }

    #[test]
    fn debug_formatting_redacts_payload_and_signature_bytes() {
        let key = ed25519();
        let secret_payload = b"sensitive-dispatch-intent-body-marker";
        let envelope = sign(TYPE, secret_payload, &[&key]).unwrap();
        let verified = verify(&envelope, &resolver(&[&key]), 1024).unwrap();
        let shown = format!("{envelope:?} {envelope:#?} {verified:?} {verified:#?}");
        assert!(shown.contains("payload_digest"));
        assert!(shown.contains("payload_len"));
        assert!(shown.contains("sig_len"));
        assert!(!shown.contains("sensitive-dispatch-intent-body-marker"));
        assert!(!shown.contains(&format!("{:?}", &secret_payload[..8])));
        assert!(!shown.contains(&format!("{:?}", &envelope.signatures[0].sig[..8])));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]
        #[test]
        fn arbitrary_dsse_json_and_envelopes_never_panic_and_refuse_forgeries(
            raw_json in "\\PC{0,256}",
            payload_type in "\\PC{0,300}",
            payload in proptest::collection::vec(any::<u8>(), 0..128),
            sigs in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..80),
                0..20,
            ),
        ) {
            let key = ed25519();
            let keys = resolver(&[&key]);
            if let Ok(parsed) = serde_json::from_str::<Envelope>(&raw_json) {
                prop_assert!(verify(&parsed, &keys, 256).is_err());
            }

            let forged = Envelope {
                payload_type,
                payload,
                signatures: sigs
                    .into_iter()
                    .map(|sig| EnvelopeSignature {
                        keyid: key.key_id(),
                        sig,
                    })
                    .collect(),
            };
            prop_assert!(verify(&forged, &keys, 64).is_err());
        }
    }
}
