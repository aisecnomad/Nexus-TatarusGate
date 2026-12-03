//! A fixed-size secret.

use std::fmt;

use zeroize::Zeroize;

use crate::ct::constant_time_eq;
use crate::random::{self, RandomError};

/// `N` secret bytes: a derived key, a master secret or a token seed.
///
/// * `Debug` prints the length and nothing else. There is no `Display` and no
///   `Serialize`, so a secret cannot reach a log line or a response by being
///   formatted.
/// * The bytes are erased when the value is dropped. They live on the heap,
///   so moving a `Secret` moves a pointer and leaves no copy behind.
/// * Equality takes the same time whatever the contents.
/// * There is no `Clone`. A second copy of a secret is a decision, made by
///   calling [`Secret::new`] on the exposed bytes where it is needed.
pub struct Secret<const N: usize>(Box<[u8; N]>);

impl<const N: usize> Secret<N> {
    /// Copies `bytes` into a new secret. The caller still owns the original
    /// and is responsible for erasing it.
    #[must_use]
    pub fn new(bytes: &[u8; N]) -> Self {
        let mut secret = Self::zeroed();
        secret.0.copy_from_slice(bytes);
        secret
    }

    /// Copies `bytes` into a new secret, or returns `None` when the length is
    /// not `N`.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != N {
            return None;
        }
        let mut secret = Self::zeroed();
        secret.0.copy_from_slice(bytes);
        Some(secret)
    }

    /// A new secret of `N` random bytes.
    ///
    /// # Errors
    /// Returns [`RandomError`] when the random source fails.
    pub fn random() -> Result<Self, RandomError> {
        let mut secret = Self::zeroed();
        random::fill(secret.0.as_mut_slice())?;
        Ok(secret)
    }

    /// The secret bytes.
    ///
    /// The name is deliberate: every use of the raw bytes is visible in a
    /// search for `expose_secret`. Do not format, log or serialise the result.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; N] {
        &self.0
    }

    /// An all-zero value for this crate to fill in place, so that derived
    /// bytes never exist anywhere but inside the secret.
    pub(crate) fn zeroed() -> Self {
        Self(Box::new([0u8; N]))
    }

    /// The bytes, for this crate to fill.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret<{N}>(redacted)")
    }
}

impl<const N: usize> PartialEq for Secret<N> {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_slice(), other.0.as_slice())
    }
}

impl<const N: usize> Eq for Secret<N> {}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::b64::{b64_encode, b64url_encode};

    #[test]
    fn exposes_the_bytes_it_was_given() {
        let bytes = [7u8; 32];
        assert_eq!(Secret::new(&bytes).expose_secret(), &bytes);
        assert_eq!(
            Secret::<32>::from_slice(&bytes).unwrap().expose_secret(),
            &bytes
        );
    }

    #[test]
    fn from_slice_refuses_a_wrong_length() {
        assert!(Secret::<32>::from_slice(&[0u8; 31]).is_none());
        assert!(Secret::<32>::from_slice(&[0u8; 33]).is_none());
        assert!(Secret::<32>::from_slice(&[]).is_none());
    }

    #[test]
    fn random_secrets_differ() {
        let a = Secret::<32>::random().unwrap();
        let b = Secret::<32>::random().unwrap();
        assert_ne!(a, b);
        assert_ne!(a.expose_secret(), &[0u8; 32]);
    }

    #[test]
    fn debug_shows_no_key_bytes() {
        let bytes: [u8; 32] = std::array::from_fn(|i| 0xA0 ^ u8::try_from(i).unwrap());
        let secret = Secret::new(&bytes);
        let shown = format!("{secret:?} {secret:#?}");
        assert_eq!(format!("{secret:?}"), "Secret<32>(redacted)");
        assert!(!shown.contains(&hex::encode(bytes)));
        assert!(!shown.contains(&hex::encode(&bytes[..4])));
        assert!(!shown.contains(&b64_encode(&bytes)));
        assert!(!shown.contains(&b64url_encode(&bytes)));
        assert!(!shown.contains("160"), "no decimal byte list either");
    }

    proptest! {
        #[test]
        fn equality_agrees_with_byte_equality(a in any::<[u8; 16]>(), b in any::<[u8; 16]>()) {
            prop_assert_eq!(Secret::new(&a) == Secret::new(&b), a == b);
            prop_assert!(Secret::new(&a) == Secret::new(&a));
        }
    }
}
