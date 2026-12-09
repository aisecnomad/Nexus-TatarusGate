//! Private keys held in memory.

use std::fmt;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
};
use tatarus_core::KeyId;
use zeroize::Zeroizing;

use super::{KeyError, PublicKey, SignError, SignatureAlgorithm, Signer};

/// The longest PKCS#8 document [`SigningKey::from_pkcs8`] will parse. A P-256
/// key is 138 bytes and an Ed25519 key at most 83; nothing legitimate comes
/// near this.
const MAX_PKCS8_LEN: usize = 512;

/// Whether `der` is exactly one DER SEQUENCE and nothing else: the tag, a
/// minimal definite length, and a body that fills the rest of the input.
///
/// The library's PKCS#8 parser stops at the end of the SEQUENCE and ignores
/// whatever follows. A key file with bytes after the key is not the file its
/// writer made, so it is refused here instead of being half read.
fn is_exactly_one_sequence(der: &[u8]) -> bool {
    let Some((&0x30, rest)) = der.split_first() else {
        return false;
    };
    let Some((&first, rest)) = rest.split_first() else {
        return false;
    };
    let (declared, body) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        // Long form: `0x80 | n`, then n big-endian length bytes. A PKCS#8
        // key is far below 64 KiB, so one or two bytes are all that is read.
        let Some((length, body)) = rest.split_at_checked(usize::from(first & 0x7f)) else {
            return false;
        };
        let declared = match *length {
            // DER uses the short form below 128 and no leading zero byte.
            [only] if only >= 0x80 => usize::from(only),
            [high, low] if high != 0 => usize::from(u16::from_be_bytes([high, low])),
            _ => return false,
        };
        (declared, body)
    };
    body.len() == declared
}

/// The key pair, by algorithm.
enum Inner {
    Es256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

/// A private signing key held in this process.
///
/// The private key cannot be formatted, cloned or serialised. `Debug` prints
/// the algorithm and the key identifier only. This crate keeps no copy of the
/// private key outside the library's key object, and relies on the library to
/// clear that memory when it frees it; it does not check that.
///
/// The one way out for the private key is [`SigningKey::to_pkcs8`], which
/// exists so the evaluation key store can write a key to disk. Production
/// root keys are never a `SigningKey`: they live behind
/// [`KeyManager`](crate::KeyManager).
pub struct SigningKey {
    inner: Inner,
    public: PublicKey,
}

impl SigningKey {
    /// Generates a new key.
    ///
    /// # Errors
    /// Returns [`KeyError::Generation`] when the library or the random source
    /// fails.
    pub fn generate(algorithm: SignatureAlgorithm) -> Result<Self, KeyError> {
        let inner = match algorithm {
            SignatureAlgorithm::Es256 => Inner::Es256(
                EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
                    .map_err(|_| KeyError::Generation)?,
            ),
            SignatureAlgorithm::Ed25519 => {
                Inner::Ed25519(Ed25519KeyPair::generate().map_err(|_| KeyError::Generation)?)
            }
        };
        Self::from_inner(inner)
    }

    /// Loads a key from an unencrypted PKCS#8 DER document.
    ///
    /// The document must hold a key of exactly `algorithm`: a P-256 key is
    /// refused as Ed25519 and the reverse, and so is a key on another curve.
    /// The caller owns `pkcs8` and is responsible for erasing it.
    ///
    /// # Errors
    /// Returns [`KeyError::Pkcs8`] when the document is too long, is not
    /// PKCS#8, or is not a private key of `algorithm`.
    pub fn from_pkcs8(algorithm: SignatureAlgorithm, pkcs8: &[u8]) -> Result<Self, KeyError> {
        if pkcs8.len() > MAX_PKCS8_LEN || !is_exactly_one_sequence(pkcs8) {
            return Err(KeyError::Pkcs8);
        }
        let inner = match algorithm {
            SignatureAlgorithm::Es256 => Inner::Es256(
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
                    .map_err(|_| KeyError::Pkcs8)?,
            ),
            SignatureAlgorithm::Ed25519 => {
                Inner::Ed25519(Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| KeyError::Pkcs8)?)
            }
        };
        Self::from_inner(inner)
    }

    fn from_inner(inner: Inner) -> Result<Self, KeyError> {
        let public = match &inner {
            Inner::Es256(pair) => {
                PublicKey::from_bytes(SignatureAlgorithm::Es256, pair.public_key().as_ref())
            }
            Inner::Ed25519(pair) => {
                PublicKey::from_bytes(SignatureAlgorithm::Ed25519, pair.public_key().as_ref())
            }
        }
        // The library derived this public key from a private key it accepted.
        // If it is not a valid public key, that is a fault and not bad input.
        .map_err(|_| KeyError::Internal)?;
        Ok(Self { inner, public })
    }

    /// The private key as an unencrypted PKCS#8 version 1 DER document, in a
    /// buffer that is erased when dropped.
    ///
    /// This is the private key in the clear. It is for writing the key to
    /// protected storage and for nothing else: do not log it, send it or
    /// keep it longer than the write takes.
    ///
    /// # Errors
    /// Returns [`KeyError::Internal`] when the library cannot encode the key.
    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        // The library's document type erases itself on drop, so the only
        // copy that outlives this call is the one returned.
        let document = match &self.inner {
            Inner::Es256(pair) => pair.to_pkcs8v1(),
            Inner::Ed25519(pair) => pair.to_pkcs8v1(),
        }
        .map_err(|_| KeyError::Internal)?;
        let mut out = Zeroizing::new(Vec::with_capacity(document.as_ref().len()));
        out.extend_from_slice(document.as_ref());
        Ok(out)
    }

    /// The algorithm of this key.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.public.algorithm()
    }

    /// The identifier of this key: the RFC 7638 thumbprint of its public key.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.public.key_id()
    }

    /// The public half of this key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// Signs `message` and returns the 64-byte signature: `r || s` for ES256,
    /// the RFC 8032 form for Ed25519.
    ///
    /// ES256 signatures use a fresh random nonce, so signing the same message
    /// twice gives two different signatures. Ed25519 is deterministic.
    ///
    /// # Errors
    /// Returns [`SignError::Failed`] when the library or the random source
    /// fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let signature = match &self.inner {
            // The library draws the ECDSA nonce from its own generator and
            // ignores this argument; the parameter is kept by its API.
            Inner::Es256(pair) => pair.sign(&SystemRandom::new(), message),
            // `try_sign` and not `sign`: the latter panics on failure.
            Inner::Ed25519(pair) => pair.try_sign(message),
        }
        .map_err(|_| SignError::Failed)?;
        let bytes = signature.as_ref();
        if bytes.len() != self.algorithm().signature_len() {
            return Err(SignError::Failed);
        }
        let mut out = bytes.to_vec();
        if let Inner::Es256(_) = &self.inner
            && let Ok(array) = <&mut [u8; 64]>::try_from(out.as_mut_slice())
        {
            super::low_s::normalize_s_low_p256(array);
        }
        Ok(out)
    }
}

impl Signer for SigningKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        SigningKey::algorithm(self)
    }

    fn key_id(&self) -> KeyId {
        SigningKey::key_id(self)
    }

    fn public_key(&self) -> PublicKey {
        SigningKey::public_key(self)
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        SigningKey::sign(self, message)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm().as_str())
            .field("key_id", &self.public.key_id().as_str())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::super::testkeys::*;
    use super::super::{SignatureError, Signer};
    use super::*;
    use crate::b64::{b64_encode, b64url_encode};

    #[test]
    fn sign_and_verify_round_trip_for_both_algorithms() {
        for algorithm in SignatureAlgorithm::ALL {
            let key = SigningKey::generate(algorithm).unwrap();
            assert_eq!(key.algorithm(), algorithm);
            let signature = key.sign(b"message").unwrap();
            assert_eq!(signature.len(), 64);
            key.public_key().verify(b"message", &signature).unwrap();
            assert_eq!(
                key.public_key().verify(b"messagf", &signature),
                Err(SignatureError::Invalid)
            );
            let empty = key.sign(b"").unwrap();
            key.public_key().verify(b"", &empty).unwrap();
        }
    }

    #[test]
    fn a_signature_does_not_verify_under_another_key() {
        for algorithm in SignatureAlgorithm::ALL {
            let key = SigningKey::generate(algorithm).unwrap();
            let other = SigningKey::generate(algorithm).unwrap();
            assert_ne!(key.key_id(), other.key_id());
            let signature = key.sign(b"message").unwrap();
            assert_eq!(
                other.public_key().verify(b"message", &signature),
                Err(SignatureError::Invalid)
            );
        }
    }

    #[test]
    fn a_signature_does_not_verify_under_a_key_of_the_other_algorithm() {
        let es = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let ed = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let es_signature = es.sign(b"message").unwrap();
        let ed_signature = ed.sign(b"message").unwrap();
        assert_eq!(
            ed.public_key().verify(b"message", &es_signature),
            Err(SignatureError::Invalid)
        );
        assert_eq!(
            es.public_key().verify(b"message", &ed_signature),
            Err(SignatureError::Invalid)
        );
    }

    #[test]
    fn es256_signatures_are_fixed_width_and_not_der() {
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        for _ in 0..32 {
            let signature = key.sign(b"message").unwrap();
            assert_eq!(signature.len(), 64);
            assert_eq!(
                key.public_key().verify_es256_der(b"message", &signature),
                Err(SignatureError::Invalid)
            );
        }
    }

    #[test]
    fn ed25519_is_deterministic_and_es256_is_randomised() {
        let ed = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        assert_eq!(ed.sign(b"m").unwrap(), ed.sign(b"m").unwrap());
        let es = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        assert_ne!(es.sign(b"m").unwrap(), es.sign(b"m").unwrap());
    }

    #[test]
    fn loads_keys_made_by_openssl_and_matches_their_public_keys() {
        let es =
            SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &hex::decode(P256_PKCS8).unwrap())
                .unwrap();
        assert_eq!(hex::encode(es.public_key().as_bytes()), P256_POINT);
        assert_eq!(es.key_id().as_str(), P256_THUMBPRINT);
        let signature = es.sign(MESSAGE).unwrap();
        es.public_key().verify(MESSAGE, &signature).unwrap();

        let ed =
            SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, &hex::decode(ED_PKCS8).unwrap())
                .unwrap();
        assert_eq!(hex::encode(ed.public_key().as_bytes()), ED_PUBLIC);
        assert_eq!(ed.key_id().as_str(), ED_THUMBPRINT);
        // Ed25519 is deterministic, so this must equal OpenSSL's signature.
        assert_eq!(hex::encode(ed.sign(MESSAGE).unwrap()), ED_SIG);
    }

    #[test]
    fn pkcs8_round_trips() {
        for algorithm in SignatureAlgorithm::ALL {
            let key = SigningKey::generate(algorithm).unwrap();
            let pkcs8 = key.to_pkcs8().unwrap();
            let again = SigningKey::from_pkcs8(algorithm, &pkcs8).unwrap();
            assert_eq!(again.public_key(), key.public_key());
            let signature = again.sign(b"message").unwrap();
            key.public_key().verify(b"message", &signature).unwrap();
        }
        let pkcs8 = hex::decode(P256_PKCS8).unwrap();
        let key = SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &pkcs8).unwrap();
        assert_eq!(key.to_pkcs8().unwrap().as_slice(), pkcs8.as_slice());
        let pkcs8 = hex::decode(ED_PKCS8).unwrap();
        let key = SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, &pkcs8).unwrap();
        assert_eq!(key.to_pkcs8().unwrap().as_slice(), pkcs8.as_slice());
    }

    #[test]
    fn a_key_of_the_other_algorithm_is_refused() {
        assert_eq!(
            SigningKey::from_pkcs8(
                SignatureAlgorithm::Ed25519,
                &hex::decode(P256_PKCS8).unwrap()
            )
            .unwrap_err(),
            KeyError::Pkcs8
        );
        assert_eq!(
            SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &hex::decode(ED_PKCS8).unwrap())
                .unwrap_err(),
            KeyError::Pkcs8
        );
    }

    #[test]
    fn malformed_pkcs8_is_an_error_not_a_panic() {
        let good = hex::decode(P256_PKCS8).unwrap();
        for algorithm in SignatureAlgorithm::ALL {
            for bad in [
                Vec::new(),
                vec![0x30],
                vec![0u8; 138],
                good[..good.len() - 1].to_vec(),
                hex::decode(P256_SPKI).unwrap(),
                hex::decode(ED_SPKI).unwrap(),
                vec![0x30; MAX_PKCS8_LEN + 1],
            ] {
                assert_eq!(
                    SigningKey::from_pkcs8(algorithm, &bad).unwrap_err(),
                    KeyError::Pkcs8
                );
            }
        }
        // The library alone accepts a document with bytes after the key.
        for (algorithm, document) in [
            (SignatureAlgorithm::Es256, P256_PKCS8),
            (SignatureAlgorithm::Ed25519, ED_PKCS8),
        ] {
            let mut trailing = hex::decode(document).unwrap();
            trailing.push(0);
            assert_eq!(
                SigningKey::from_pkcs8(algorithm, &trailing).unwrap_err(),
                KeyError::Pkcs8
            );
        }
    }

    #[test]
    fn the_der_length_check_is_exact() {
        assert!(is_exactly_one_sequence(&[0x30, 0x00]));
        assert!(is_exactly_one_sequence(&[0x30, 0x02, 0xaa, 0xbb]));
        let mut long = vec![0x30, 0x81, 0x80];
        long.extend_from_slice(&[0u8; 0x80]);
        assert!(is_exactly_one_sequence(&long));
        let mut longer = vec![0x30, 0x82, 0x01, 0x00];
        longer.extend_from_slice(&[0u8; 0x100]);
        assert!(is_exactly_one_sequence(&longer));
        for bad in [
            &[][..],
            &[0x30],
            &[0x31, 0x00],
            &[0x30, 0x01],
            &[0x30, 0x00, 0x00],
            &[0x30, 0x80],
            &[0x30, 0x81],
            // Long form for a length the short form can hold.
            &[0x30, 0x81, 0x01, 0xaa],
            // A leading zero length byte.
            &[0x30, 0x82, 0x00, 0x80],
            // More length bytes than this reader supports.
            &[0x30, 0x83, 0x00, 0x00, 0x00],
        ] {
            assert!(!is_exactly_one_sequence(bad), "{bad:02x?}");
        }
    }

    #[test]
    fn the_signer_trait_agrees_with_the_inherent_methods() {
        for algorithm in SignatureAlgorithm::ALL {
            let key = SigningKey::generate(algorithm).unwrap();
            let signer: &dyn Signer = &key;
            assert_eq!(signer.algorithm(), algorithm);
            assert_eq!(signer.key_id(), key.public_key().key_id());
            assert_eq!(signer.public_key(), key.public_key());
            let signature = signer.sign(b"message").unwrap();
            signer.public_key().verify(b"message", &signature).unwrap();
        }
    }

    /// Every spelling of `secret` a careless `Debug` could print.
    fn spellings(secret: &[u8]) -> Vec<String> {
        vec![
            hex::encode(secret),
            hex::encode_upper(secret),
            b64_encode(secret),
            b64url_encode(secret),
            hex::encode(&secret[..6]),
            format!("{secret:?}"),
        ]
    }

    #[test]
    fn debug_prints_the_algorithm_and_key_id_and_no_key_bytes() {
        // The private scalar of the OpenSSL P-256 key: the 32 bytes after
        // the `04 20` OCTET STRING header at offset 34 of the PKCS#8.
        let p256_pkcs8 = hex::decode(P256_PKCS8).unwrap();
        let p256_scalar = &p256_pkcs8[36..68];
        // The Ed25519 seed is the last 32 bytes of the PKCS#8 version 1.
        let ed_pkcs8 = hex::decode(ED_PKCS8).unwrap();
        let ed_seed = &ed_pkcs8[16..];
        assert_eq!(ed_seed.len(), 32);

        let cases = [
            (
                SignatureAlgorithm::Es256,
                &p256_pkcs8,
                p256_scalar,
                P256_THUMBPRINT,
            ),
            (
                SignatureAlgorithm::Ed25519,
                &ed_pkcs8,
                ed_seed,
                ED_THUMBPRINT,
            ),
        ];
        for (algorithm, pkcs8, secret, thumbprint) in cases {
            let key = SigningKey::from_pkcs8(algorithm, pkcs8).unwrap();
            let shown = format!("{key:?} {key:#?}");
            assert!(shown.contains(algorithm.as_str()), "{shown}");
            assert!(shown.contains(thumbprint), "{shown}");
            for spelling in spellings(secret).into_iter().chain(spellings(pkcs8)) {
                assert!(!shown.contains(&spelling), "{shown}");
            }
        }
    }
}
