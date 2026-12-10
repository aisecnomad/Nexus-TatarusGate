//! The entropy of a string, in integer arithmetic (`DAT-038`).
//!
//! Shannon entropy needs a logarithm. A floating-point one would need casts
//! from lengths and counts that the workspace denies, and its result could
//! differ between targets; the threshold that decides whether a value is a
//! credential must give one answer everywhere. This module computes
//! `log2` in Q16 fixed point by repeated squaring and the entropy of a byte
//! string in millibits per byte from it. The error is below one millibit for
//! strings of up to 4,096 bytes, which is far finer than any threshold here.

/// The longest string whose entropy is computed. Longer values are not
/// credentials in any format this crate knows, and a bound keeps the work
/// and the fixed-point range fixed.
pub(crate) const MAX_ENTROPY_BYTES: usize = 4_096;

/// Fractional bits of the fixed-point logarithm.
const FRACTION_BITS: u32 = 16;

/// `log2(x)` in Q16 fixed point, for `x >= 1`. `log2(0)` is read as 0, which
/// is what a term `c * log2(c)` needs for a count of zero.
fn log2_q16(x: u32) -> u64 {
    if x <= 1 {
        return 0;
    }
    let whole = x.ilog2();
    // The mantissa m / 2^30 is in [1, 2): x shifted so its top bit is bit 30.
    let mut mantissa = (u64::from(x) << 30).checked_shr(whole).unwrap_or(0);
    let mut fraction = 0u64;
    for _ in 0..FRACTION_BITS {
        // Squaring doubles the logarithm; whether the square reached 2 is
        // the next bit of the fraction.
        mantissa = mantissa.saturating_mul(mantissa) >> 30;
        fraction <<= 1;
        if mantissa >= (2u64 << 30) {
            mantissa >>= 1;
            fraction |= 1;
        }
    }
    (u64::from(whole) << FRACTION_BITS) | fraction
}

/// The Shannon entropy of `bytes` in millibits per byte (so 3,000 is three
/// bits per byte), or `None` for an empty string or one longer than
/// [`MAX_ENTROPY_BYTES`].
pub(crate) fn millibits_per_byte(bytes: &[u8]) -> Option<u32> {
    let n = bytes.len();
    if n == 0 || n > MAX_ENTROPY_BYTES {
        return None;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let n32 = u32::try_from(n).ok()?;
    let total = u64::from(n32).saturating_mul(log2_q16(n32));
    let spread: u64 = counts
        .iter()
        .map(|&c| u64::from(c).saturating_mul(log2_q16(c)))
        .fold(0u64, u64::saturating_add);
    // H * n in Q16 bits; per byte and per mille: * 1000 / (n * 2^16).
    let scaled = total.saturating_sub(spread).saturating_mul(1_000);
    let per = u64::from(n32).saturating_mul(1 << FRACTION_BITS);
    u32::try_from(scaled.checked_div(per)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log2_is_exact_for_powers_of_two() {
        for k in 0..=20u32 {
            assert_eq!(log2_q16(1 << k), u64::from(k) << FRACTION_BITS, "2^{k}");
        }
    }

    #[test]
    fn log2_is_close_for_other_values() {
        // log2(3) = 1.5849625..., log2(10) = 3.3219280..., log2(1000) = 9.9657842...
        let check = |x: u32, millionths: u64| {
            let got = log2_q16(x).saturating_mul(1_000_000) >> FRACTION_BITS;
            assert!(
                got.abs_diff(millionths) <= 40,
                "log2({x}): got {got}, expected {millionths}"
            );
        };
        check(3, 1_584_963);
        check(10, 3_321_928);
        check(1000, 9_965_784);
        check(4096, 12_000_000);
    }

    #[test]
    fn log2_never_decreases() {
        let mut last = 0;
        for x in 1..=5_000u32 {
            let now = log2_q16(x);
            assert!(now >= last, "{x}");
            last = now;
        }
    }

    #[test]
    fn a_repeated_byte_has_no_entropy() {
        assert_eq!(millibits_per_byte(b"aaaaaaaa"), Some(0));
        assert_eq!(millibits_per_byte(b"a"), Some(0));
    }

    #[test]
    fn two_equally_common_bytes_have_one_bit() {
        let got = millibits_per_byte(b"abababab").unwrap();
        assert!(got.abs_diff(1_000) <= 2, "{got}");
    }

    #[test]
    fn n_distinct_bytes_have_log2_n_bits() {
        let got = millibits_per_byte(b"abcdefgh").unwrap();
        assert!(got.abs_diff(3_000) <= 2, "{got}");
        let got = millibits_per_byte(b"0123456789abcdef").unwrap();
        assert!(got.abs_diff(4_000) <= 2, "{got}");
        let all: Vec<u8> = (0..=255u8).collect();
        let got = millibits_per_byte(&all).unwrap();
        assert!(got.abs_diff(8_000) <= 2, "{got}");
    }

    #[test]
    fn a_skewed_string_is_in_between() {
        // "aaab": p = 3/4, 1/4 -> 0.8113 bits.
        let got = millibits_per_byte(b"aaab").unwrap();
        assert!(got.abs_diff(811) <= 3, "{got}");
        // "hunter22": seven symbols over eight bytes, one doubled -> 2.75 bits.
        let got = millibits_per_byte(b"hunter22").unwrap();
        assert!(got.abs_diff(2_750) <= 3, "{got}");
    }

    #[test]
    fn nothing_and_too_much_have_no_answer() {
        assert_eq!(millibits_per_byte(b""), None);
        assert!(millibits_per_byte(&vec![b'a'; MAX_ENTROPY_BYTES]).is_some());
        assert_eq!(millibits_per_byte(&vec![b'a'; MAX_ENTROPY_BYTES + 1]), None);
    }

    #[test]
    fn entropy_does_not_depend_on_order() {
        assert_eq!(
            millibits_per_byte(b"Xk9mQvR7pLw4z"),
            millibits_per_byte(b"zw4LpR7vQm9kX")
        );
    }
}
