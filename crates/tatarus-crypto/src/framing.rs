//! Unambiguous encoding of a list of byte strings.

/// Encodes a list of fields as one byte string in which every field is
/// preceded by its length as eight big-endian bytes.
///
/// Two different lists never encode to the same bytes, which plain
/// concatenation does not give: `["ab", "c"]` and `["a", "bc"]` concatenate
/// to one string. Use this wherever several values, some of them chosen by
/// another party, are bound together by one MAC, one derived key or one AEAD
/// associated-data string. Without it a tenant named `a` with resource `bc`
/// and a tenant named `ab` with resource `c` would share a key or a tag.
///
/// [`hmac_sha256_fields`](crate::hmac_sha256_fields) authenticates exactly
/// this encoding.
#[must_use]
pub fn frame_fields(fields: &[&[u8]]) -> Vec<u8> {
    let total = fields.iter().fold(0usize, |sum, field| {
        sum.saturating_add(LEN_PREFIX).saturating_add(field.len())
    });
    let mut out = Vec::with_capacity(total);
    for field in fields {
        out.extend_from_slice(&length_prefix(field.len()));
        out.extend_from_slice(field);
    }
    out
}

/// Bytes in a length prefix.
const LEN_PREFIX: usize = 8;

/// The length prefix of a field of `len` bytes.
pub(crate) fn length_prefix(len: usize) -> [u8; LEN_PREFIX] {
    // usize is at most 64 bits on every target Rust supports, so the
    // conversion cannot fail; the fallback keeps this free of a panic path.
    u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Decodes what `frame_fields` produced; `None` if the bytes are not a
    /// complete encoding.
    fn unframe(mut bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
        let mut fields = Vec::new();
        while !bytes.is_empty() {
            let (prefix, rest) = bytes.split_first_chunk::<8>()?;
            let len = usize::try_from(u64::from_be_bytes(*prefix)).ok()?;
            if rest.len() < len {
                return None;
            }
            let (field, rest) = rest.split_at(len);
            fields.push(field.to_vec());
            bytes = rest;
        }
        Some(fields)
    }

    #[test]
    fn the_encoding_is_length_then_bytes() {
        assert_eq!(frame_fields(&[]), Vec::<u8>::new());
        assert_eq!(frame_fields(&[b""]), vec![0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            frame_fields(&[b"ab", b"c"]),
            vec![
                0, 0, 0, 0, 0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0, 0, 0, 0, 1, b'c'
            ]
        );
    }

    #[test]
    fn moving_a_boundary_changes_the_encoding() {
        assert_ne!(frame_fields(&[b"ab", b"c"]), frame_fields(&[b"a", b"bc"]));
        assert_ne!(frame_fields(&[b"abc"]), frame_fields(&[b"abc", b""]));
        assert_ne!(frame_fields(&[b"", b"abc"]), frame_fields(&[b"abc", b""]));
        assert_ne!(frame_fields(&[]), frame_fields(&[b""]));
    }

    proptest! {
        #[test]
        fn framing_is_injective(
            fields in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..40), 0..8),
        ) {
            let borrowed: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
            let encoded = frame_fields(&borrowed);
            // A decoder that recovers the list proves no other list shares
            // the encoding.
            prop_assert_eq!(unframe(&encoded), Some(fields));
        }
    }
}
