//! Low-S normalisation for ES256 signatures the token returns.
//!
//! PKCS#11 `CKM_ECDSA` does not promise a low-S spelling. Product-issued
//! signatures use the low-S form, so this adapter rewrites S when needed.

/// The order of the P-256 base point, big-endian.
const P256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// (n − 1) / 2, big-endian.
const P256_HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

/// Rewrites a 64-byte `r || s` signature so that `s` is at most half the curve order.
pub(crate) fn normalize_s_low_p256(signature: &mut [u8; 64]) {
    if !is_high_s(signature) {
        return;
    }
    let mut s = [0u8; 32];
    s.copy_from_slice(signature.get(32..).unwrap_or(&[0; 32]));
    if let Some(out) = signature.get_mut(32..) {
        out.copy_from_slice(&sub_be(&P256_ORDER, &s));
    }
}

fn is_high_s(signature: &[u8; 64]) -> bool {
    signature
        .get(32..)
        .unwrap_or(&[])
        .iter()
        .zip(P256_HALF_ORDER.iter())
        .find_map(|(si, hi)| match si.cmp(hi) {
            std::cmp::Ordering::Greater => Some(true),
            std::cmp::Ordering::Less => Some(false),
            std::cmp::Ordering::Equal => None,
        })
        .unwrap_or(false)
}

fn sub_be(lhs: &[u8; 32], rhs: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0u16;
    for i in (0..32).rev() {
        let left = u16::from(*lhs.get(i).unwrap_or(&0));
        let right = u16::from(*rhs.get(i).unwrap_or(&0)).saturating_add(borrow);
        if left >= right {
            if let Some(slot) = out.get_mut(i) {
                *slot = u8::try_from(left.saturating_sub(right)).unwrap_or(0);
            }
            borrow = 0;
        } else {
            if let Some(slot) = out.get_mut(i) {
                *slot = u8::try_from(left.saturating_add(256).saturating_sub(right)).unwrap_or(0);
            }
            borrow = 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_s_is_rewritten_and_low_s_is_unchanged() {
        let mut high = [0u8; 64];
        if let Some(s) = high.get_mut(32..) {
            s.copy_from_slice(&P256_ORDER);
        }
        if let Some(last) = high.get_mut(63) {
            *last = last.saturating_sub(1);
        }
        assert!(is_high_s(&high));
        normalize_s_low_p256(&mut high);
        assert!(!is_high_s(&high));

        let mut low = [0u8; 64];
        if let Some(last) = low.get_mut(63) {
            *last = 1;
        }
        let before = low;
        normalize_s_low_p256(&mut low);
        assert_eq!(low, before);
    }
}
