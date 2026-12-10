//! Low-S normalisation for ECDSA P-256 signatures.
//!
//! An ECDSA signature (r, s) has a twin (r, n − s) that also verifies.
//! Normalising to the lower of the two values of s removes that ambiguity
//! from signatures this product mints, and rejecting the higher value in
//! verification prevents an observer from forging a second spelling of a
//! product-issued token.
//!
//! Ed25519 signatures have one spelling (the library rejects S ≥ L), so
//! this module touches only ES256.

use std::cmp::Ordering;

/// The order of the P-256 base point, big-endian.
const P256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// (n − 1) / 2, big-endian. A value of s is "low" when it does not exceed
/// this. The boundary itself is low: exactly one of s and n − s is at most
/// this value, so normalisation is deterministic.
const P256_HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

/// Whether the S component of a 64-byte `r || s` ES256 signature exceeds
/// half the curve order.
///
/// Returns `true` for high-S (s > (n − 1) / 2) and `false` for low-S.
/// A zero S returns `false`; it will fail verification anyway.
#[must_use]
pub(super) fn is_high_s_p256(signature: &[u8; 64]) -> bool {
    let (_, s) = signature.split_at(32);
    for (si, hi) in s.iter().zip(P256_HALF_ORDER.iter()) {
        match si.cmp(hi) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }
    }
    false
}

/// If S > (n − 1) / 2, replace it with n − S in place. Does nothing when
/// S is already low.
///
/// After this call, [`is_high_s_p256`] returns `false` and the signature
/// still verifies for the same message and key.
pub(crate) fn normalize_s_low_p256(signature: &mut [u8; 64]) {
    if is_high_s_p256(signature) {
        negate_s_p256(signature);
    }
}

/// Replaces S with n − S in place, whichever of the two it is: the other
/// spelling of the same signature.
///
/// For S in [1, n − 1] the result is in the same range and no borrow
/// propagates past the most significant byte. An S outside that range is not
/// a signature, and what this leaves in its place does not verify either.
pub(crate) fn negate_s_p256(signature: &mut [u8; 64]) {
    let mut borrow: u16 = 0;
    for (n_byte, s_byte) in P256_ORDER.iter().rev().zip(signature.iter_mut().rev()) {
        let n = u16::from(*n_byte);
        let s = u16::from(*s_byte).saturating_add(borrow);
        if n >= s {
            *s_byte = u8::try_from(n.wrapping_sub(s)).unwrap_or(0);
            borrow = 0;
        } else {
            *s_byte = u8::try_from(n.wrapping_add(256).wrapping_sub(s)).unwrap_or(0);
            borrow = 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_order_is_correct() {
        // 2 * half_order + 1 == order.
        let mut doubled = [0u8; 32];
        let mut carry: u16 = 0;
        for (d, &h) in doubled.iter_mut().rev().zip(P256_HALF_ORDER.iter().rev()) {
            let sum = u16::from(h) * 2 + carry;
            *d = u8::try_from(sum & 0xFF).unwrap();
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        // doubled + 1 should equal the order.
        let mut plus_one = doubled;
        let mut c: u16 = 1;
        for byte in plus_one.iter_mut().rev() {
            let sum = u16::from(*byte) + c;
            *byte = u8::try_from(sum & 0xFF).unwrap();
            c = sum >> 8;
        }
        assert_eq!(c, 0);
        assert_eq!(plus_one, P256_ORDER);
    }

    #[test]
    fn zero_s_is_low() {
        let mut sig = [0u8; 64];
        sig[0] = 0x01; // some r value
        assert!(!is_high_s_p256(&sig));
    }

    #[test]
    fn half_order_itself_is_low() {
        let mut sig = [0u8; 64];
        sig[32..].copy_from_slice(&P256_HALF_ORDER);
        assert!(!is_high_s_p256(&sig));
    }

    #[test]
    fn half_order_plus_one_is_high() {
        let mut s = P256_HALF_ORDER;
        let mut carry: u16 = 1;
        for byte in s.iter_mut().rev() {
            let sum = u16::from(*byte) + carry;
            *byte = u8::try_from(sum & 0xFF).unwrap();
            carry = sum >> 8;
        }
        let mut sig = [0u8; 64];
        sig[32..].copy_from_slice(&s);
        assert!(is_high_s_p256(&sig));
    }

    #[test]
    fn normalize_turns_high_s_into_low_s() {
        // Start with s = n − 1 (the maximum valid s, definitely high).
        let mut s_max = P256_ORDER;
        *s_max.last_mut().unwrap() -= 1;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&[0xAA; 32]); // arbitrary r
        sig[32..].copy_from_slice(&s_max);
        assert!(is_high_s_p256(&sig));
        normalize_s_low_p256(&mut sig);
        assert!(!is_high_s_p256(&sig));
        // r is untouched.
        assert_eq!(&sig[..32], &[0xAA; 32]);
        // The result should be n − (n − 1) = 1.
        assert_eq!(sig[63], 1);
        assert!(sig[32..63].iter().all(|&b| b == 0));
    }

    #[test]
    fn normalize_is_idempotent_on_low_s() {
        let mut sig = [0u8; 64];
        sig[63] = 0x42;
        let before = sig;
        normalize_s_low_p256(&mut sig);
        assert_eq!(sig, before);
    }

    #[test]
    fn normalize_round_trips_with_the_test_vectors() {
        use super::super::testkeys::{P256_SIG_FIXED, P256_SIG_TWIN};

        let fixed = hex::decode(P256_SIG_FIXED).unwrap();
        let twin = hex::decode(P256_SIG_TWIN).unwrap();
        let fixed_arr: [u8; 64] = fixed.as_slice().try_into().unwrap();
        let twin_arr: [u8; 64] = twin.as_slice().try_into().unwrap();

        // The OpenSSL-produced signature is high-S.
        assert!(is_high_s_p256(&fixed_arr));
        // The twin (computed by Python) is low-S.
        assert!(!is_high_s_p256(&twin_arr));

        // Normalising the high-S signature gives the low-S twin.
        let mut normalised = fixed_arr;
        normalize_s_low_p256(&mut normalised);
        assert_eq!(normalised, twin_arr);

        // Normalising the low-S twin is a no-op.
        let mut already_low = twin_arr;
        normalize_s_low_p256(&mut already_low);
        assert_eq!(already_low, twin_arr);
    }
}
