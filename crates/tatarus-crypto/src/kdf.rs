//! HKDF-SHA-256.

use aws_lc_rs::hkdf;
use zeroize::Zeroize;

use crate::secret::Secret;

/// The longest output HKDF-SHA-256 can produce: 255 blocks of 32 bytes
/// (RFC 5869 section 2.3).
pub const MAX_HKDF_OUTPUT_LEN: usize = 8160;

/// Why a key derivation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KdfError {
    /// The input key material is empty. An empty input derives a key anyone
    /// can compute, so it is always a caller bug.
    #[error("input key material is empty")]
    EmptyKeyMaterial,
    /// The requested output is empty or longer than HKDF-SHA-256 can produce.
    #[error("requested output length is zero or above 8160 bytes")]
    OutputLength,
    /// The library failed.
    #[error("key derivation failed")]
    Failed,
}

/// The output length, in the form `aws-lc-rs` wants it.
struct OutputLen(usize);

impl hkdf::KeyType for OutputLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Derives `out.len()` bytes from `ikm` with HKDF-SHA-256 (RFC 5869):
/// extract with `salt`, then expand with `info`.
///
/// The parts of `info` are **concatenated** with nothing between them, as
/// RFC 5869 defines `info` as one byte string. `[b"ab", b"c"]` and
/// `[b"a", b"bc"]` therefore derive the same key. When a part is chosen by
/// another party, or parts have variable length, pass a single part built
/// with [`frame_fields`](crate::frame_fields) so that different lists give
/// unrelated keys.
///
/// `salt` should be a fixed label that names the purpose of the derivation.
/// An empty salt is allowed and means a salt of 32 zero bytes, as in the RFC.
///
/// # Errors
/// Returns [`KdfError`] when `ikm` is empty, when `out` is empty or longer
/// than [`MAX_HKDF_OUTPUT_LEN`], or when the library fails. `out` is all
/// zeros after an error and must not be used.
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), KdfError> {
    let result = derive(ikm, salt, info, out);
    if result.is_err() {
        // A partly written or stale buffer must never be mistaken for a key.
        out.zeroize();
    }
    result
}

fn derive(ikm: &[u8], salt: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), KdfError> {
    if ikm.is_empty() {
        return Err(KdfError::EmptyKeyMaterial);
    }
    if out.is_empty() || out.len() > MAX_HKDF_OUTPUT_LEN {
        return Err(KdfError::OutputLength);
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(ikm);
    prk.expand(info, OutputLen(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| KdfError::Failed)
}

/// Derives an `N`-byte [`Secret`] with [`hkdf_sha256`]. The derived bytes are
/// written straight into the secret and exist nowhere else.
///
/// # Errors
/// As [`hkdf_sha256`]; `N` of zero or above [`MAX_HKDF_OUTPUT_LEN`] is
/// [`KdfError::OutputLength`].
pub fn hkdf_sha256_secret<const N: usize>(
    ikm: &[u8],
    salt: &[u8],
    info: &[&[u8]],
) -> Result<Secret<N>, KdfError> {
    let mut secret = Secret::<N>::zeroed();
    hkdf_sha256(ikm, salt, info, secret.as_mut_slice())?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 5869 appendix A.1 (test case 1) and A.3 (test case 3). The expected
    // outputs were recomputed for this crate with Python 3 `hmac` and
    // `hashlib` from the definition of HKDF, not copied from this library.
    const TC1_OKM: &str = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                           34007208d5b887185865";
    const TC3_OKM: &str = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
                           9d201395faa4b61a96c8";

    #[test]
    fn rfc_5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let mut out = [0u8; 42];
        hkdf_sha256(&ikm, &salt, &[&info], &mut out).unwrap();
        assert_eq!(hex::encode(out), TC1_OKM);
    }

    #[test]
    fn rfc_5869_test_case_3_with_empty_salt_and_info() {
        let ikm = [0x0bu8; 22];
        let mut out = [0u8; 42];
        hkdf_sha256(&ikm, &[], &[], &mut out).unwrap();
        assert_eq!(hex::encode(out), TC3_OKM);
    }

    #[test]
    fn info_parts_are_concatenated_as_the_rfc_defines() {
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let (head, tail) = info.split_at(3);
        let mut out = [0u8; 42];
        hkdf_sha256(&ikm, &salt, &[head, &[], tail], &mut out).unwrap();
        assert_eq!(hex::encode(out), TC1_OKM);
    }

    #[test]
    fn framed_info_separates_what_concatenation_merges() {
        let ikm = [0x42u8; 32];
        let a = hkdf_sha256_secret::<32>(&ikm, b"label", &[b"ab", b"c"]).unwrap();
        let b = hkdf_sha256_secret::<32>(&ikm, b"label", &[b"a", b"bc"]).unwrap();
        assert_eq!(a, b, "plain parts collide by definition");
        let fa = crate::frame_fields(&[b"ab", b"c"]);
        let fb = crate::frame_fields(&[b"a", b"bc"]);
        let a = hkdf_sha256_secret::<32>(&ikm, b"label", &[&fa]).unwrap();
        let b = hkdf_sha256_secret::<32>(&ikm, b"label", &[&fb]).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn salt_info_and_ikm_each_change_the_output() {
        let base = hkdf_sha256_secret::<32>(&[1u8; 32], b"salt", &[b"info"]).unwrap();
        assert_eq!(
            base,
            hkdf_sha256_secret::<32>(&[1u8; 32], b"salt", &[b"info"]).unwrap()
        );
        assert_ne!(
            base,
            hkdf_sha256_secret::<32>(&[2u8; 32], b"salt", &[b"info"]).unwrap()
        );
        assert_ne!(
            base,
            hkdf_sha256_secret::<32>(&[1u8; 32], b"tlas", &[b"info"]).unwrap()
        );
        assert_ne!(
            base,
            hkdf_sha256_secret::<32>(&[1u8; 32], b"salt", &[b"ofni"]).unwrap()
        );
    }

    #[test]
    fn a_shorter_output_is_a_prefix_of_a_longer_one() {
        let mut long = [0u8; 64];
        let mut short = [0u8; 16];
        hkdf_sha256(&[9u8; 32], b"s", &[b"i"], &mut long).unwrap();
        hkdf_sha256(&[9u8; 32], b"s", &[b"i"], &mut short).unwrap();
        assert_eq!(&long[..16], &short);
    }

    #[test]
    fn refuses_empty_key_material_and_erases_the_output() {
        let mut out = [0xEEu8; 32];
        assert_eq!(
            hkdf_sha256(&[], b"salt", &[b"info"], &mut out),
            Err(KdfError::EmptyKeyMaterial)
        );
        assert_eq!(out, [0u8; 32]);
    }

    #[test]
    fn refuses_an_empty_or_oversize_output() {
        assert_eq!(
            hkdf_sha256(&[1u8; 32], b"salt", &[], &mut []),
            Err(KdfError::OutputLength)
        );
        let mut too_long = vec![0xEEu8; 8161];
        assert_eq!(
            hkdf_sha256(&[1u8; 32], b"salt", &[], &mut too_long),
            Err(KdfError::OutputLength)
        );
        assert!(too_long.iter().all(|b| *b == 0));
        let mut longest = vec![0u8; MAX_HKDF_OUTPUT_LEN];
        hkdf_sha256(&[1u8; 32], b"salt", &[], &mut longest).unwrap();
        assert!(longest.iter().any(|b| *b != 0));
        assert!(hkdf_sha256_secret::<0>(&[1u8; 32], b"salt", &[]).is_err());
    }
}
