//! Constant-time comparison.

/// Whether two byte strings are equal, compared without an early exit.
///
/// The time taken depends on the lengths of the inputs and not on their
/// contents, so the result cannot be used to guess a secret one byte at a
/// time. Inputs of different lengths are unequal, and that comparison is not
/// hidden: a length is never the secret.
///
/// Use this for every comparison in which one side is a secret or a value an
/// attacker is trying to forge: MAC tags, approval codes, session identifiers
/// and digests of secrets.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_inputs_are_equal() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"a", b"a"));
        assert!(constant_time_eq(&[0xAA; 64], &[0xAA; 64]));
    }

    #[test]
    fn a_difference_in_any_position_is_unequal() {
        let reference = [0x5Au8; 48];
        for position in 0..reference.len() {
            for bit in 0..8u32 {
                let mut other = reference;
                other[position] ^= 1u8.rotate_left(bit);
                assert!(
                    !constant_time_eq(&reference, &other),
                    "byte {position} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn different_lengths_are_unequal() {
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"abcd", b"abc"));
        assert!(!constant_time_eq(b"", b"\0"));
    }
}
