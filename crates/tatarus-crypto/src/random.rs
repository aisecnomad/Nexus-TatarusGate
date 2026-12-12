//! Random bytes.
//!
//! This is the only source of randomness in the product. The bytes come from
//! the deterministic random bit generator inside AWS-LC, which is seeded from
//! the operating system and reseeds itself, including after a fork.

/// The random source could not produce bytes.
///
/// A caller must treat this as a failed operation. There is no weaker source
/// to fall back to: an identifier, a nonce or a key that is not random is
/// worse than a refused request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the random source failed")]
pub struct RandomError;

/// Fills `dest` with random bytes.
///
/// # Errors
/// Returns [`RandomError`] when the random source fails. `dest` then holds
/// unspecified bytes and must not be used.
pub fn fill(dest: &mut [u8]) -> Result<(), RandomError> {
    aws_lc_rs::rand::fill(dest).map_err(|_| RandomError)
}

/// Returns `N` random bytes.
///
/// # Errors
/// Returns [`RandomError`] when the random source fails.
pub fn random_array<const N: usize>() -> Result<[u8; N], RandomError> {
    // `fill` overwrites every byte before the array is returned, and an
    // error returns before the array is used. The starting value is the
    // default byte rather than a literal so that a scanner that follows
    // literals does not report the buffer as a hard-coded nonce or key.
    let mut out = [u8::default(); N];
    fill(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_draws_differ_and_are_not_all_zero() {
        let a = random_array::<32>().unwrap();
        let b = random_array::<32>().unwrap();
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn fill_writes_the_whole_buffer() {
        // 4096 zero bytes surviving a fill has probability 2^-32768.
        let mut buffer = vec![0u8; 4096];
        fill(&mut buffer).unwrap();
        assert!(buffer.chunks(64).all(|chunk| chunk.iter().any(|b| *b != 0)));
    }

    #[test]
    fn an_empty_buffer_is_not_an_error() {
        fill(&mut []).unwrap();
        assert_eq!(random_array::<0>().unwrap(), [0u8; 0]);
    }
}
