//! Strict base64url (RFC 4648 §5) without padding.
//!
//! One byte string has exactly one accepted spelling: padding, the standard
//! alphabet, whitespace and non-zero trailing bits are all refused, and the
//! decoded bytes must re-encode to the input. A token whose segments could be
//! spelled two ways could slip past a replay cache or a denylist keyed on the
//! token text.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub(crate) fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (encode(&bytes) == text).then_some(bytes)
}

/// Decodes a 32-byte value (a SHA-256 thumbprint).
pub(crate) fn decode_32(text: &str) -> Option<[u8; 32]> {
    decode(text)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn refuses_alternative_spellings() {
        assert_eq!(decode("YWI").unwrap(), b"ab");
        assert!(decode("YWI=").is_none(), "padding");
        assert!(decode("YWJ").is_none(), "non-zero trailing bits");
        assert!(decode("+/8").is_none(), "standard alphabet");
        assert!(decode("Y WI").is_none(), "whitespace");
        assert_eq!(decode("-_8").unwrap(), [0xfb, 0xff]);
    }
}
