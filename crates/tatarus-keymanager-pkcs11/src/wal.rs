//! A dedicated, enrolled Receipt WAL node key. The root manager never
//! provisions this key or grants access to it through a root key class.

use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;

use cryptoki::context::Pkcs11;
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use tatarus_core::{KeyCustody, KeyId};
use tatarus_crypto::{PublicKey, SignError, SignatureAlgorithm, Signer, random::random_array};

use crate::manager::{
    Pkcs11Error, SessionMode, find_optional, find_private, open_session, refuse_extractable,
};

/// Select one existing Ed25519 key pair on an authenticated hardware slot.
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pkcs11WalConfig {
    /// Absolute path of the trusted vendor PKCS#11 module.
    pub module: PathBuf,
    /// Unique token label, without PKCS#11's space padding.
    pub token_label: String,
    /// File containing the token user PIN.
    pub pin_file: PathBuf,
    /// Exact CKA_LABEL shared by one public key and one private key.
    pub key_label: String,
}

impl fmt::Debug for Pkcs11WalConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11WalConfig").finish_non_exhaustive()
    }
}

/// A hardware-backed Ed25519 signer for use by the WAL's node signer.
pub struct Pkcs11WalSigner {
    session: Mutex<Session>,
    _pkcs11: Pkcs11,
    custody: KeyCustody,
    private: ObjectHandle,
    public: PublicKey,
}

impl fmt::Debug for Pkcs11WalSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11WalSigner")
            .field("custody", &self.custody)
            .finish_non_exhaustive()
    }
}

impl Pkcs11WalSigner {
    /// Open a read-only user session and bind both halves of the selected key
    /// to `expected`, the public key from the verified node certificate. This
    /// signs a fresh challenge. The module must report both CKF_HW_SLOT and
    /// hardware CKM_EDDSA signing. The module itself is a trusted input.
    ///
    /// # Errors
    /// Returns [`Pkcs11Error`] on ambiguous labels, missing hardware, login
    /// failure, unsafe attributes, a different public key or a failed proof.
    /// No key is created and no software signer is substituted.
    pub fn open(config: &Pkcs11WalConfig, expected: &PublicKey) -> Result<Self, Pkcs11Error> {
        if expected.algorithm() != SignatureAlgorithm::Ed25519 {
            return Err(Pkcs11Error::KeyMismatch);
        }
        // cryptoki decodes CK_TOKEN_INFO's label with from_utf8_lossy.
        // Never select a token through a replacement for invalid bytes.
        if config.token_label.contains(char::REPLACEMENT_CHARACTER) {
            return Err(Pkcs11Error::InvalidLabel);
        }
        for (label, limit) in [(&config.token_label, 32), (&config.key_label, 128)] {
            if label.is_empty()
                || label.len() > limit
                || label.trim() != label
                || label.chars().any(char::is_control)
            {
                return Err(Pkcs11Error::InvalidLabel);
            }
        }
        let (pkcs11, session, custody) = open_session(
            &config.module,
            &config.token_label,
            &config.pin_file,
            SessionMode::WalSigner,
        )?;
        let private = bind(&session, &config.key_label, expected)?;
        Ok(Self {
            session: Mutex::new(session),
            _pkcs11: pkcs11,
            custody,
            private,
            public: expected.clone(),
        })
    }

    /// The custody reported by the selected slot, for the WAL node signer.
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.custody
    }
}

impl Signer for Pkcs11WalSigner {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.public.algorithm()
    }

    fn key_id(&self) -> KeyId {
        self.public.key_id()
    }

    fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let session = self.session.lock().map_err(|_| SignError::Failed)?;
        sign_checked(&session, self.private, &self.public, message)
    }
}

// CKA_EC_PARAMS encodes the curve as a DER PrintableString or the DER
// id-Ed25519 object identifier (1.3.101.112).
const ED25519_NAME: &[u8] = b"\x13\x0cedwards25519";
const ED25519_OID: &[u8] = b"\x06\x03\x2b\x65\x70";

fn ed25519(attrs: &[Attribute]) -> bool {
    attrs.contains(&Attribute::Token(true))
        && attrs.contains(&Attribute::KeyType(KeyType::EC_EDWARDS))
        && attrs.iter().any(|a| {
            matches!(a, Attribute::EcParams(p)
            if p == ED25519_NAME || p == ED25519_OID)
        })
}

fn bind(session: &Session, label: &str, expected: &PublicKey) -> Result<ObjectHandle, Pkcs11Error> {
    let private = find_private(session, label.to_owned())?;
    let public = find_optional(session, label.to_owned(), ObjectClass::PUBLIC_KEY)?
        .ok_or(Pkcs11Error::KeyMissing)?;
    refuse_extractable(session, private)?;
    let attrs = session
        .get_attributes(
            private,
            &[
                AttributeType::Token,
                AttributeType::KeyType,
                AttributeType::EcParams,
                AttributeType::Sign,
            ],
        )
        .map_err(|_| Pkcs11Error::Token)?;
    if !ed25519(&attrs) || !attrs.contains(&Attribute::Sign(true)) {
        return Err(Pkcs11Error::Token);
    }
    let attrs = session
        .get_attributes(
            public,
            &[
                AttributeType::Token,
                AttributeType::KeyType,
                AttributeType::EcParams,
                AttributeType::Verify,
                AttributeType::EcPoint,
            ],
        )
        .map_err(|_| Pkcs11Error::Token)?;
    if !ed25519(&attrs) || !attrs.contains(&Attribute::Verify(true)) {
        return Err(Pkcs11Error::Token);
    }
    // Only the raw 32 bytes or their minimal DER OCTET STRING wrapper.
    let pinned = expected.as_bytes();
    if !attrs.iter().any(|a| {
        matches!(a, Attribute::EcPoint(p)
        if p == pinned || p.strip_prefix(&[0x04, 0x20]) == Some(pinned))
    }) {
        return Err(Pkcs11Error::KeyMismatch);
    }
    // Matching labels alone cannot establish that the private key is the
    // one certified. Prove possession on every open, including reloads.
    let mut challenge = b"tatarusgate/v1/pkcs11/wal-node-binding:".to_vec();
    challenge.extend_from_slice(&random_array::<32>().map_err(|_| Pkcs11Error::Token)?);
    sign_checked(session, private, expected, &challenge).map_err(|_| Pkcs11Error::KeyMismatch)?;
    Ok(private)
}

fn sign_checked(
    session: &Session,
    private: ObjectHandle,
    public: &PublicKey,
    message: &[u8],
) -> Result<Vec<u8>, SignError> {
    // Pure Ed25519 signs the exact DSSE message, with no pre-hash.
    let mechanism = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Ed25519));
    let signature = session
        .sign(&mechanism, private, message)
        .map_err(|_| SignError::Unavailable)?;
    public
        .verify(message, &signature)
        .map_err(|_| SignError::Failed)?;
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_token::{raw_session, with_token};
    use tatarus_crypto::SigningKey;

    #[test]
    fn invalid_selections_are_refused_before_loading_a_module() {
        let mut config = Pkcs11WalConfig {
            module: "relative.so".into(),
            pin_file: "/absent".into(),
            token_label: "test".into(),
            key_label: "wal.node".into(),
        };
        let other = SigningKey::generate(SignatureAlgorithm::Es256)
            .unwrap()
            .public_key();
        assert!(matches!(
            Pkcs11WalSigner::open(&config, &other),
            Err(Pkcs11Error::KeyMismatch)
        ));
        let public = SigningKey::generate(SignatureAlgorithm::Ed25519)
            .unwrap()
            .public_key();
        for label in ["", " wal.node", "wal.node ", "wal\0node", &"x".repeat(129)] {
            config.key_label = label.into();
            assert!(matches!(
                Pkcs11WalSigner::open(&config, &public),
                Err(Pkcs11Error::InvalidLabel)
            ));
        }
        config.key_label = "wal.node".into();
        for label in ["", " test", "bad\u{fffd}", &"x".repeat(33)] {
            config.token_label = label.into();
            assert!(matches!(
                Pkcs11WalSigner::open(&config, &public),
                Err(Pkcs11Error::InvalidLabel)
            ));
        }
    }

    fn generate(session: &Session, name: &str, extractable: bool) -> (ObjectHandle, PublicKey) {
        let label = Attribute::Label(name.as_bytes().to_vec());
        let (public, _) = session
            .generate_key_pair(
                &Mechanism::EccEdwardsKeyPairGen,
                &[
                    Attribute::Token(true),
                    Attribute::Verify(true),
                    label.clone(),
                    Attribute::EcParams(ED25519_NAME.to_vec()),
                ],
                &[
                    Attribute::Token(true),
                    Attribute::Private(true),
                    Attribute::Sign(true),
                    Attribute::Sensitive(true),
                    Attribute::Extractable(extractable),
                    label,
                ],
            )
            .unwrap();
        let attrs = session
            .get_attributes(public, &[AttributeType::EcPoint])
            .unwrap();
        let [Attribute::EcPoint(point)] = attrs.as_slice() else {
            panic!("test token did not expose a public key");
        };
        let raw = if point.len() == 32 {
            point.as_slice()
        } else {
            point.strip_prefix(&[4, 32]).unwrap()
        };
        (
            public,
            PublicKey::from_bytes(SignatureAlgorithm::Ed25519, raw).unwrap(),
        )
    }

    // Exercise the real key operations independently from the hardware gate.
    // A software token never constructs a Pkcs11WalSigner.
    #[test]
    fn enrolled_pair_signs_the_exact_message_and_fails_closed_on_logout() {
        with_token(|token| {
            let (module, setup) = raw_session(token);
            let (_, expected) = generate(&setup, "wal.node", false);
            let slot = setup.get_session_info().unwrap().slot_id();
            let ro = module.open_ro_session(slot).unwrap();
            for message in [b"first".as_slice(), b"second"] {
                let private = bind(&ro, "wal.node", &expected).unwrap();
                let signature = sign_checked(&ro, private, &expected, message).unwrap();
                expected.verify(message, &signature).unwrap();
                assert!(expected.verify(b"different", &signature).is_err());
            }
            let private = bind(&ro, "wal.node", &expected).unwrap();
            setup.logout().unwrap();
            assert!(sign_checked(&ro, private, &expected, b"after logout").is_err());
        });
    }

    #[test]
    fn missing_unsafe_ambiguous_and_mismatched_key_pairs_are_refused() {
        with_token(|token| {
            let (_module, session) = raw_session(token);
            let (original, expected) = generate(&session, "wal.node", false);
            let (other, wrong) = generate(&session, "other", false);
            assert!(matches!(
                bind(&session, "absent", &expected),
                Err(Pkcs11Error::KeyMissing)
            ));
            assert!(matches!(
                bind(&session, "wal.node", &wrong),
                Err(Pkcs11Error::KeyMismatch)
            ));
            let (_, unsafe_key) = generate(&session, "unsafe", true);
            assert!(matches!(
                bind(&session, "unsafe", &unsafe_key),
                Err(Pkcs11Error::ExtractableKey)
            ));
            session
                .update_attributes(other, &[Attribute::Label(b"wal.node".to_vec())])
                .unwrap();
            assert!(matches!(
                bind(&session, "wal.node", &expected),
                Err(Pkcs11Error::DuplicateKey)
            ));
            session.destroy_object(original).unwrap();
            // The public object now matches the requested pin but the private
            // key has not changed. Only the challenge detects the mismatch.
            assert!(matches!(
                bind(&session, "wal.node", &wrong),
                Err(Pkcs11Error::KeyMismatch)
            ));
        });
    }
}
