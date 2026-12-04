//! AES-256-GCM with a random nonce.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use zeroize::Zeroizing;

use crate::secret::Secret;

/// Bytes in the authentication tag.
const TAG_LEN: usize = 16;

/// How much longer a sealed value is than its plaintext: the 12-byte nonce in
/// front and the 16-byte tag behind.
pub const SEAL_OVERHEAD: usize = 28;

/// The most values one [`SealingKey`] will seal: 2^32.
///
/// A sealed value carries a fresh random 96-bit nonce. Two values sealed
/// under one key with the same nonce expose the XOR of their plaintexts and
/// let an attacker forge tags, and random nonces collide by the birthday
/// bound. NIST SP 800-38D section 8.3 therefore limits a key used with random
/// nonces to 2^32 encryptions, which keeps the chance of any collision below
/// 2^-32.
///
/// The limit that matters is over **every holder of the same key bytes**, and
/// a counter in one process cannot see the others. The design keeps the
/// product far inside the limit by rotation, not by this counter: the caller
/// derives a new key for each pool every day, and 2^32 seals in a day is
/// about 49,700 a second, sustained, summed over the pool. This constant is
/// the backstop for one instance that is never rotated. A deployment whose
/// pool could approach that rate has to rotate more often.
pub const MAX_SEALS_PER_KEY: u64 = 4_294_967_296;

/// Why sealing or opening failed.
///
/// [`AeadError::Open`] deliberately does not say which check failed: a wrong
/// key, a changed byte, other associated data and a truncated input are one
/// answer, so the error is not an oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AeadError {
    /// The library refused the key.
    #[error("the sealing key could not be set up")]
    Key,
    /// Sealing failed, or the random source did.
    #[error("sealing failed")]
    Seal,
    /// The sealed value is not authentic for this key and associated data.
    #[error("the sealed value is not authentic")]
    Open,
    /// This key has sealed [`MAX_SEALS_PER_KEY`] values and must be replaced.
    #[error("the sealing key has reached its usage limit and must be rotated")]
    KeyExhausted,
}

/// An AES-256-GCM key that seals and opens values.
///
/// The key cannot be read back, cloned, formatted or serialised, and the
/// library erases it on drop.
pub struct SealingKey {
    key: RandomizedNonceKey,
    /// Values sealed by this instance; see [`MAX_SEALS_PER_KEY`].
    seals: AtomicU64,
}

impl SealingKey {
    /// Builds a key from 32 secret bytes.
    ///
    /// # Errors
    /// Returns [`AeadError::Key`] when the library refuses the key.
    pub fn new(key: &Secret<32>) -> Result<Self, AeadError> {
        let key = RandomizedNonceKey::new(&AES_256_GCM, key.expose_secret())
            .map_err(|_| AeadError::Key)?;
        Ok(Self {
            key,
            seals: AtomicU64::new(0),
        })
    }

    /// Encrypts `plaintext` and binds it to `aad`.
    ///
    /// The result is `nonce || ciphertext || tag`: a fresh random 12-byte
    /// nonce, then as many ciphertext bytes as there were plaintext bytes,
    /// then the 16-byte tag. It is [`SEAL_OVERHEAD`] bytes longer than the
    /// plaintext, so its length reveals the plaintext length.
    ///
    /// `aad` is authenticated and not encrypted or stored: [`open`] must be
    /// given the same bytes. Put in it everything that says what the value is
    /// for (the tenant, the session, the record kind), built with
    /// [`frame_fields`](crate::frame_fields), so a value sealed for one
    /// purpose cannot be replayed for another.
    ///
    /// [`open`]: SealingKey::open
    ///
    /// # Errors
    /// Returns [`AeadError::KeyExhausted`] once this instance has sealed
    /// [`MAX_SEALS_PER_KEY`] values, and [`AeadError::Seal`] when the library
    /// or the random source fails. Nothing is returned on error.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, AeadError> {
        // Count before sealing, so that concurrent callers cannot pass the
        // limit together.
        let mut count = self.seals.load(Ordering::Relaxed);
        loop {
            if count >= MAX_SEALS_PER_KEY {
                return Err(AeadError::KeyExhausted);
            }
            match self.seals.compare_exchange_weak(
                count,
                count.saturating_add(1),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(seen) => count = seen,
            }
        }

        // The buffer holds the plaintext until it is encrypted in place. It
        // is allocated at its final size so it never moves, and is erased if
        // sealing fails part way.
        let capacity = plaintext.len().saturating_add(SEAL_OVERHEAD);
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        out.extend_from_slice(&[0u8; NONCE_LEN]);
        out.extend_from_slice(plaintext);
        let (nonce_slot, body) = out.split_at_mut_checked(NONCE_LEN).ok_or(AeadError::Seal)?;
        // The nonce is drawn inside the library for each call; this crate has
        // no way to supply or repeat one.
        let (nonce, tag) = self
            .key
            .seal_in_place_separate_tag(Aad::from(aad), body)
            .map_err(|_| AeadError::Seal)?;
        nonce_slot.copy_from_slice(nonce.as_ref());
        out.extend_from_slice(tag.as_ref());
        Ok(std::mem::take(&mut *out))
    }

    /// Checks and decrypts a value made by [`seal`](SealingKey::seal) with
    /// the same key and the same `aad`.
    ///
    /// The plaintext is returned in a buffer that is erased when dropped,
    /// because what was worth encrypting is worth not leaving in freed
    /// memory.
    ///
    /// # Errors
    /// Returns [`AeadError::Open`] when the input is shorter than a nonce and
    /// a tag, or when any bit of the nonce, ciphertext, tag or `aad` differs
    /// from what was sealed, or when the key is another key. No plaintext is
    /// released on error.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, AeadError> {
        let (nonce, body) = sealed
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(AeadError::Open)?;
        if body.len() < TAG_LEN {
            return Err(AeadError::Open);
        }
        let mut buffer = Zeroizing::new(body.to_vec());
        // `assume_unique_for_key` is about encryption. Decrypting with the
        // nonce the sealed value carries is the intended use.
        let plaintext_len = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                buffer.as_mut_slice(),
            )
            .map_err(|_| AeadError::Open)?
            .len();
        buffer.truncate(plaintext_len);
        Ok(buffer)
    }
}

impl fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealingKey(AES-256-GCM, redacted)")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::b64::{b64_encode, b64url_encode};

    fn key(byte: u8) -> SealingKey {
        SealingKey::new(&Secret::new(&[byte; 32])).unwrap()
    }

    #[test]
    fn overhead_constant_matches_the_layout() {
        assert_eq!(SEAL_OVERHEAD, NONCE_LEN + TAG_LEN);
        assert_eq!(MAX_SEALS_PER_KEY, 1u64 << 32);
    }

    #[test]
    fn seals_and_opens() {
        let key = key(7);
        let sealed = key.seal(b"aad", b"plaintext").unwrap();
        assert_eq!(sealed.len(), b"plaintext".len() + SEAL_OVERHEAD);
        assert_eq!(key.open(b"aad", &sealed).unwrap().as_slice(), b"plaintext");
    }

    #[test]
    fn an_empty_plaintext_and_empty_aad_round_trip() {
        let key = key(7);
        let sealed = key.seal(b"", b"").unwrap();
        assert_eq!(sealed.len(), SEAL_OVERHEAD);
        assert_eq!(key.open(b"", &sealed).unwrap().as_slice(), b"");
    }

    #[test]
    fn the_same_plaintext_seals_differently_each_time() {
        let key = key(7);
        let a = key.seal(b"aad", b"same").unwrap();
        let b = key.seal(b"aad", b"same").unwrap();
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN], "nonces must differ");
        assert_ne!(a, b);
    }

    #[test]
    fn the_ciphertext_does_not_contain_the_plaintext() {
        let key = key(7);
        let plaintext = b"a recognisable plaintext string!";
        let sealed = key.seal(b"", plaintext).unwrap();
        assert!(
            !sealed
                .windows(8)
                .any(|w| plaintext.windows(8).any(|p| p == w))
        );
    }

    #[test]
    fn any_flipped_bit_in_nonce_ciphertext_or_tag_fails() {
        let key = key(7);
        let sealed = key.seal(b"aad", b"thirteen byte").unwrap();
        for position in 0..sealed.len() {
            for bit in 0..8u32 {
                let mut bad = sealed.clone();
                bad[position] ^= 1u8.rotate_left(bit);
                assert_eq!(
                    key.open(b"aad", &bad).unwrap_err(),
                    AeadError::Open,
                    "byte {position} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn any_change_to_the_aad_fails() {
        let key = key(7);
        let aad = b"tenant-a/session-1";
        let sealed = key.seal(aad, b"plaintext").unwrap();
        for position in 0..aad.len() {
            for bit in 0..8u32 {
                let mut bad = *aad;
                bad[position] ^= 1u8.rotate_left(bit);
                assert_eq!(key.open(&bad, &sealed).unwrap_err(), AeadError::Open);
            }
        }
        assert_eq!(key.open(b"", &sealed).unwrap_err(), AeadError::Open);
        assert_eq!(
            key.open(b"tenant-a/session-1 ", &sealed).unwrap_err(),
            AeadError::Open
        );
    }

    #[test]
    fn another_key_fails() {
        let sealed = key(7).seal(b"aad", b"plaintext").unwrap();
        assert_eq!(key(8).open(b"aad", &sealed).unwrap_err(), AeadError::Open);
    }

    #[test]
    fn every_truncation_fails_without_a_panic() {
        let key = key(7);
        let sealed = key.seal(b"aad", b"plaintext").unwrap();
        for len in 0..sealed.len() {
            assert_eq!(
                key.open(b"aad", &sealed[..len]).unwrap_err(),
                AeadError::Open,
                "length {len}"
            );
        }
        let mut extended = sealed.clone();
        extended.push(0);
        assert_eq!(key.open(b"aad", &extended).unwrap_err(), AeadError::Open);
    }

    #[test]
    fn opens_the_gcm_specification_vector() {
        // Test case 16 of the GCM specification (McGrew and Viega), AES-256
        // with a 96-bit IV and associated data. Checked independently with
        // the Python `cryptography` package's AESGCM before it was pasted
        // here. `seal` cannot be given a nonce, so the vector exercises
        // `open` and proves the layout nonce || ciphertext || tag.
        let key = hex::decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
            .unwrap();
        let nonce = "cafebabefacedbaddecaf888";
        let aad = hex::decode("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
        let plaintext = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
        let ciphertext = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                          8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662";
        let tag = "76fc6ece0f4e1768cddf8853bb2d551b";
        let sealed = hex::decode(format!("{nonce}{ciphertext}{tag}")).unwrap();
        let key = SealingKey::new(&Secret::from_slice(&key).unwrap()).unwrap();
        assert_eq!(hex::encode(&*key.open(&aad, &sealed).unwrap()), plaintext);
    }

    #[test]
    fn a_key_at_its_limit_refuses_to_seal_but_still_opens() {
        let key = key(7);
        let sealed = key.seal(b"aad", b"plaintext").unwrap();
        key.seals.store(MAX_SEALS_PER_KEY - 1, Ordering::Relaxed);
        key.seal(b"aad", b"the last one").unwrap();
        assert_eq!(
            key.seal(b"aad", b"one too many").unwrap_err(),
            AeadError::KeyExhausted
        );
        assert_eq!(
            key.seal(b"aad", b"still refused").unwrap_err(),
            AeadError::KeyExhausted
        );
        assert_eq!(key.seals.load(Ordering::Relaxed), MAX_SEALS_PER_KEY);
        assert_eq!(key.open(b"aad", &sealed).unwrap().as_slice(), b"plaintext");
    }

    #[test]
    fn concurrent_callers_cannot_seal_past_the_limit() {
        // Eight threads start together and keep sealing until the key refuses.
        // The count is taken before sealing, so each success owns one slot and
        // exactly `LEFT` succeed in all. A read-modify-write that is not atomic
        // lets two threads take one slot: the successes then exceed `LEFT` and
        // the counter ends below the limit.
        const LEFT: u64 = 20_000;
        const THREADS: usize = 8;
        let key = std::sync::Arc::new(key(9));
        key.seals.store(MAX_SEALS_PER_KEY - LEFT, Ordering::Relaxed);
        let start = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let key = std::sync::Arc::clone(&key);
                let start = std::sync::Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    std::iter::from_fn(|| key.seal(b"aad", b"x").ok()).count()
                })
            })
            .collect();
        let sealed: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(u64::try_from(sealed).unwrap(), LEFT);
        assert_eq!(key.seals.load(Ordering::Relaxed), MAX_SEALS_PER_KEY);
    }

    #[test]
    fn debug_shows_no_key_bytes() {
        let bytes: [u8; 32] = std::array::from_fn(|i| 0x80 ^ u8::try_from(i).unwrap());
        let key = SealingKey::new(&Secret::new(&bytes)).unwrap();
        let shown = format!("{key:?} {key:#?}");
        assert!(!shown.contains(&hex::encode(bytes)));
        assert!(!shown.contains(&hex::encode(&bytes[..4])));
        assert!(!shown.contains(&b64_encode(&bytes)));
        assert!(!shown.contains(&b64url_encode(&bytes)));
    }

    proptest! {
        #[test]
        fn round_trip(
            key_bytes in any::<[u8; 32]>(),
            aad in proptest::collection::vec(any::<u8>(), 0..64),
            plaintext in proptest::collection::vec(any::<u8>(), 0..300),
        ) {
            let key = SealingKey::new(&Secret::new(&key_bytes)).unwrap();
            let sealed = key.seal(&aad, &plaintext).unwrap();
            prop_assert_eq!(sealed.len(), plaintext.len().saturating_add(SEAL_OVERHEAD));
            let opened = key.open(&aad, &sealed).unwrap();
            prop_assert_eq!(opened.as_slice(), plaintext.as_slice());
        }

        #[test]
        fn one_flipped_bit_anywhere_fails(
            plaintext in proptest::collection::vec(any::<u8>(), 0..100),
            position in any::<proptest::sample::Index>(),
            bit in 0u32..8,
        ) {
            let key = key(9);
            let mut sealed = key.seal(b"aad", &plaintext).unwrap();
            let position = position.index(sealed.len());
            sealed[position] ^= 1u8.rotate_left(bit);
            prop_assert_eq!(key.open(b"aad", &sealed).unwrap_err(), AeadError::Open);
        }
    }
}
