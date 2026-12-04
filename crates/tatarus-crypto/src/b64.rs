//! Strict base64.
//!
//! One place decides what "base64" means for the product, so that an encoded
//! value has exactly one spelling. A decoder that also accepts padding
//! variants, the other alphabet or whitespace lets one signed object travel
//! under several spellings, and code that compares or deduplicates the encoded
//! text then disagrees with code that compares the decoded bytes.
//!
//! These functions are not constant time. Do not use them on secret values;
//! this crate stores keys as raw bytes for that reason.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

/// The text is not the one canonical base64 spelling of any byte string.
///
/// The error carries nothing from the input, which is usually untrusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not canonical base64")]
pub struct Base64Error;

/// Encodes bytes as base64url without padding (RFC 4648 section 5), the form
/// JWS and JWK use.
#[must_use]
pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decodes base64url without padding, accepting only the spelling
/// [`b64url_encode`] produces.
///
/// # Errors
/// Returns [`Base64Error`] for padding, a character outside the URL-safe
/// alphabet (including `+`, `/` and whitespace), an impossible length, or
/// unused bits in the last character that are not zero.
pub fn b64url_decode_strict(text: &str) -> Result<Vec<u8>, Base64Error> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| Base64Error)
}

/// Encodes bytes as standard base64 with padding (RFC 4648 section 4), the
/// form DSSE envelopes use.
#[must_use]
pub fn b64_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Decodes standard base64 with padding, accepting only the spelling
/// [`b64_encode`] produces.
///
/// # Errors
/// Returns [`Base64Error`] for missing or excess padding, a character outside
/// the standard alphabet (including `-`, `_` and whitespace), or unused bits
/// in the last character that are not zero.
pub fn b64_decode_strict(text: &str) -> Result<Vec<u8>, Base64Error> {
    STANDARD.decode(text).map_err(|_| Base64Error)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn rfc_4648_vectors_encode_and_decode() {
        // RFC 4648 section 10.
        let cases: &[(&str, &str)] = &[
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in cases {
            assert_eq!(b64_encode(plain.as_bytes()), *encoded);
            assert_eq!(b64_decode_strict(encoded).unwrap(), plain.as_bytes());
            let unpadded = encoded.trim_end_matches('=');
            assert_eq!(b64url_encode(plain.as_bytes()), unpadded);
            assert_eq!(b64url_decode_strict(unpadded).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn the_two_alphabets_differ_in_two_characters() {
        assert_eq!(b64_encode(&[0xfb, 0xff]), "+/8=");
        assert_eq!(b64url_encode(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn url_decoder_refuses_every_other_spelling() {
        for bad in [
            "Zg==",   // padding
            "Zg=",    // partial padding
            "Zh",     // trailing bits not zero ('h' = 100001)
            "Zm9",    // trailing bits not zero
            "+/8",    // standard alphabet
            "Zm9v ",  // trailing space
            " Zm9v",  // leading space
            "Zm\n9v", // line break
            "Zm9v\0", // NUL
            "Z",      // impossible length
            "Zm9vY",  // impossible length
            "Zm9v.",  // foreign character
            "Zm9vé",  // non-ASCII
        ] {
            assert_eq!(b64url_decode_strict(bad), Err(Base64Error), "{bad:?}");
        }
    }

    #[test]
    fn standard_decoder_refuses_every_other_spelling() {
        for bad in [
            "Zg",        // missing padding
            "Zg=",       // short padding
            "Zg===",     // excess padding
            "Zm9v=",     // padding where none belongs
            "Zh==",      // trailing bits not zero
            "Zm9=",      // trailing bits not zero
            "-_8=",      // URL-safe alphabet
            "Zm9v\n",    // line break
            "Zm9v Zg==", // inner space
            "=Zm9",      // padding first
            "Zg==Zg==",  // two padded groups
        ] {
            assert_eq!(b64_decode_strict(bad), Err(Base64Error), "{bad:?}");
        }
    }

    proptest! {
        #[test]
        fn url_round_trip_and_one_spelling(data in proptest::collection::vec(any::<u8>(), 0..200)) {
            let text = b64url_encode(&data);
            prop_assert!(text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
            prop_assert_eq!(b64url_decode_strict(&text).unwrap(), data);
        }

        #[test]
        fn standard_round_trip(data in proptest::collection::vec(any::<u8>(), 0..200)) {
            let text = b64_encode(&data);
            prop_assert_eq!(text.len() % 4, 0);
            prop_assert_eq!(b64_decode_strict(&text).unwrap(), data);
        }

        #[test]
        fn anything_the_url_decoder_accepts_is_canonical(text in "[A-Za-z0-9_=+/ -]{0,24}") {
            if let Ok(bytes) = b64url_decode_strict(&text) {
                prop_assert_eq!(b64url_encode(&bytes), text);
            }
        }

        #[test]
        fn anything_the_standard_decoder_accepts_is_canonical(text in "[A-Za-z0-9_=+/ -]{0,24}") {
            if let Ok(bytes) = b64_decode_strict(&text) {
                prop_assert_eq!(b64_encode(&bytes), text);
            }
        }
    }
}
