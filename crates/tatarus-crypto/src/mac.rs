//! HMAC-SHA-256.

use std::fmt;

use aws_lc_rs::hmac;

use crate::ct::constant_time_eq;
use crate::digest::{fixed_output, try_fixed_output};
use crate::framing::length_prefix;
use crate::secret::Secret;

/// An HMAC-SHA-256 key.
///
/// The key is opaque: it cannot be read back, cloned, formatted or
/// serialised. The key state held by the library is erased when the value is
/// dropped.
///
/// A key is built from a 32-byte [`Secret`], which is what
/// [`KeyManager::derive`](crate::KeyManager::derive) and
/// [`hkdf_sha256_secret`](crate::hkdf_sha256_secret) return. There is no
/// constructor from a byte slice, so a short, guessable or attacker-supplied
/// string cannot become a MAC key by accident.
pub struct HmacKey(hmac::Key);

impl HmacKey {
    /// Builds a key from 32 secret bytes.
    #[must_use]
    pub fn from_secret(secret: &Secret<32>) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, secret.expose_secret()))
    }

    /// A key of any length, for the RFC 4231 vectors, whose keys are not 32
    /// bytes.
    #[cfg(test)]
    pub(crate) fn from_bytes_for_test(key: &[u8]) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, key))
    }
}

impl fmt::Debug for HmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacKey(redacted)")
    }
}

/// The HMAC-SHA-256 tag of `data` under `key`.
///
/// To authenticate several values together, use [`hmac_sha256_fields`]
/// instead of concatenating them.
///
/// A tag is compared with [`verify_hmac_sha256`], never with `==`.
#[must_use]
pub fn hmac_sha256(key: &HmacKey, data: &[u8]) -> [u8; 32] {
    fixed_output(hmac::sign(&key.0, data).as_ref())
}

/// The HMAC-SHA-256 tag of a list of fields under `key`.
///
/// Each field is preceded by its length as eight big-endian bytes before it
/// enters the MAC, so the tag covers the boundaries as well as the bytes: the
/// result equals `hmac_sha256(key, &frame_fields(fields))`. A caller never has
/// to join a secret or a fixed label to attacker-chosen data by hand, and
/// moving bytes from one field to its neighbour changes the tag.
///
/// This is not the HMAC of the plain concatenation. Use [`hmac_sha256`] where
/// another system defines the exact bytes to authenticate.
#[must_use]
pub fn hmac_sha256_fields(key: &HmacKey, fields: &[&[u8]]) -> [u8; 32] {
    let mut context = hmac::Context::with_key(&key.0);
    for field in fields {
        context.update(&length_prefix(field.len()));
        context.update(field);
    }
    fixed_output(context.sign().as_ref())
}

/// Whether `tag` is the HMAC-SHA-256 tag of `data` under `key`.
///
/// The comparison takes the same time wherever the first difference is. A
/// tag of any length other than 32 bytes is wrong: truncated tags are not
/// accepted.
#[must_use]
pub fn verify_hmac_sha256(key: &HmacKey, data: &[u8], tag: &[u8]) -> bool {
    try_fixed_output::<32>(hmac::sign(&key.0, data).as_ref())
        .is_some_and(|computed| constant_time_eq(&computed, tag))
}

/// Whether `tag` is the tag [`hmac_sha256_fields`] gives for `fields` under
/// `key`, compared in constant time.
#[must_use]
pub fn verify_hmac_sha256_fields(key: &HmacKey, fields: &[&[u8]], tag: &[u8]) -> bool {
    let mut context = hmac::Context::with_key(&key.0);
    for field in fields {
        context.update(&length_prefix(field.len()));
        context.update(field);
    }
    try_fixed_output::<32>(context.sign().as_ref())
        .is_some_and(|computed| constant_time_eq(&computed, tag))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::b64::{b64_encode, b64url_encode};
    use crate::framing::frame_fields;

    // RFC 4231 section 4.2 (test case 1) and 4.3 (test case 2). Expected tags
    // recomputed with Python 3 `hmac.new(key, data, hashlib.sha256)`.
    const TC1_TAG: &str = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    const TC2_TAG: &str = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

    fn key(byte: u8) -> HmacKey {
        HmacKey::from_secret(&Secret::new(&[byte; 32]))
    }

    #[test]
    fn rfc_4231_test_case_1() {
        let key = HmacKey::from_bytes_for_test(&[0x0b; 20]);
        assert_eq!(hex::encode(hmac_sha256(&key, b"Hi There")), TC1_TAG);
        assert!(verify_hmac_sha256(
            &key,
            b"Hi There",
            &hex::decode(TC1_TAG).unwrap()
        ));
    }

    #[test]
    fn rfc_4231_test_case_2() {
        let key = HmacKey::from_bytes_for_test(b"Jefe");
        let data = b"what do ya want for nothing?";
        assert_eq!(hex::encode(hmac_sha256(&key, data)), TC2_TAG);
        assert!(verify_hmac_sha256(
            &key,
            data,
            &hex::decode(TC2_TAG).unwrap()
        ));
    }

    #[test]
    fn verification_fails_for_any_flipped_tag_bit() {
        let key = key(1);
        let tag = hmac_sha256(&key, b"message");
        assert!(verify_hmac_sha256(&key, b"message", &tag));
        for position in 0..tag.len() {
            for bit in 0..8u32 {
                let mut bad = tag;
                bad[position] ^= 1u8.rotate_left(bit);
                assert!(!verify_hmac_sha256(&key, b"message", &bad));
            }
        }
    }

    #[test]
    fn verification_fails_for_another_message_or_key() {
        let tag = hmac_sha256(&key(1), b"message");
        assert!(!verify_hmac_sha256(&key(1), b"messagf", &tag));
        assert!(!verify_hmac_sha256(&key(1), b"", &tag));
        assert!(!verify_hmac_sha256(&key(2), b"message", &tag));
    }

    #[test]
    fn a_truncated_extended_or_empty_tag_is_refused() {
        let key = key(1);
        let tag = hmac_sha256(&key, b"message");
        assert!(!verify_hmac_sha256(&key, b"message", &tag[..31]));
        assert!(!verify_hmac_sha256(&key, b"message", &tag[..16]));
        assert!(!verify_hmac_sha256(&key, b"message", &[]));
        let mut longer = tag.to_vec();
        longer.push(0);
        assert!(!verify_hmac_sha256(&key, b"message", &longer));
        assert!(!verify_hmac_sha256_fields(&key, &[b"message"], &tag[..31]));
    }

    #[test]
    fn field_boundaries_are_authenticated() {
        let key = key(3);
        let tag = hmac_sha256_fields(&key, &[b"tenant-a", b"bc"]);
        assert!(verify_hmac_sha256_fields(&key, &[b"tenant-a", b"bc"], &tag));
        assert!(!verify_hmac_sha256_fields(
            &key,
            &[b"tenant-ab", b"c"],
            &tag
        ));
        assert!(!verify_hmac_sha256_fields(&key, &[b"tenant-abc"], &tag));
        assert!(!verify_hmac_sha256_fields(
            &key,
            &[b"tenant-a", b"bc", b""],
            &tag
        ));
        // The fields form is deliberately not the MAC of the concatenation.
        assert!(!verify_hmac_sha256(&key, b"tenant-abc", &tag));
    }

    #[test]
    fn debug_shows_no_key_bytes() {
        let bytes: [u8; 32] = std::array::from_fn(|i| 0x40 ^ u8::try_from(i).unwrap());
        let key = HmacKey::from_secret(&Secret::new(&bytes));
        let shown = format!("{key:?} {key:#?}");
        assert_eq!(format!("{key:?}"), "HmacKey(redacted)");
        assert!(!shown.contains(&hex::encode(bytes)));
        assert!(!shown.contains(&hex::encode(&bytes[..4])));
        assert!(!shown.contains(&b64_encode(&bytes)));
        assert!(!shown.contains(&b64url_encode(&bytes)));
    }

    #[test]
    fn all_zero_tags_are_refused() {
        let key = key(7);
        let zeros = [0u8; 32];
        assert!(!verify_hmac_sha256(&key, b"payload", &zeros));
        assert!(!verify_hmac_sha256_fields(&key, &[b"a", b"b"], &zeros));
    }

    proptest! {
        #[test]
        fn fields_form_equals_mac_of_the_framed_encoding(
            key_bytes in any::<[u8; 32]>(),
            fields in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..50), 0..6),
        ) {
            let key = HmacKey::from_secret(&Secret::new(&key_bytes));
            let borrowed: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
            let tag = hmac_sha256_fields(&key, &borrowed);
            prop_assert_eq!(tag, hmac_sha256(&key, &frame_fields(&borrowed)));
            prop_assert!(verify_hmac_sha256_fields(&key, &borrowed, &tag));
        }
    }
}
