//! Keys pinned for a token issuer, and the choice among them by `kid`.
//!
//! An identity provider's tokens (its access tokens at the edge, its
//! security event tokens at the revocation receiver) are checked against
//! keys that configuration pins for that issuer, never against keys fetched
//! at run time. ADR 0004 admits RS256 and ES256 for them, and the algorithm
//! is the pinned key's, never the token's.
//!
//! The `kid` in a token's header is unauthenticated: it only chooses among
//! the issuer's pinned keys, and the signature under the chosen key decides.

use tatarus_core::KeyId;

use crate::jws::{
    CompactParts, JwsError, VerifiedCompact, verify_compact_pinned, verify_compact_rs256_pinned,
};
use crate::rsa::RsaPublicKey;
use crate::sig::{PublicKey, SignatureAlgorithm};

/// A key an identity provider signs its tokens with: RS256 or ES256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerKey {
    /// An RSA key, for RS256.
    Rs256(RsaPublicKey),
    /// A P-256 key, for ES256. A key of another curve placed here is never
    /// used: [`IssuerKey::verify_compact`] refuses every token under it.
    Es256(PublicKey),
}

/// A key offered for ES256 that is not a P-256 key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an identity provider key for ES256 must be a P-256 key")]
pub struct NotEs256;

impl IssuerKey {
    /// Wraps an elliptic-curve key for ES256.
    ///
    /// # Errors
    /// [`NotEs256`] for a key that is not P-256: an Ed25519 key signs the
    /// product's own statements, not an identity provider's tokens.
    pub fn es256(key: PublicKey) -> Result<Self, NotEs256> {
        match key.algorithm() {
            SignatureAlgorithm::Es256 => Ok(Self::Es256(key)),
            SignatureAlgorithm::Ed25519 => Err(NotEs256),
        }
    }

    /// Whether the key is one this type admits. Only false for a key of
    /// another curve placed in the public [`IssuerKey::Es256`] variant
    /// directly; a configuration should refuse such a key when it loads.
    #[must_use]
    pub fn is_admissible(&self) -> bool {
        match self {
            Self::Rs256(_) => true,
            Self::Es256(key) => key.algorithm() == SignatureAlgorithm::Es256,
        }
    }

    /// The JOSE name of the key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        match self {
            Self::Rs256(_) => "RS256",
            Self::Es256(_) => "ES256",
        }
    }

    /// Checks a split token's signature under this key with its pinned
    /// algorithm, then the pinned header rule of [`crate::jws`]: `alg` once,
    /// naming this key's algorithm, and no `crit`.
    ///
    /// # Errors
    /// The [`JwsError`] of the check that fails, and
    /// [`JwsError::AlgMismatch`] for every token when the key is not
    /// [admissible](IssuerKey::is_admissible).
    pub fn verify_compact<'p>(
        &self,
        parts: &'p CompactParts,
    ) -> Result<VerifiedCompact<'p>, JwsError> {
        match self {
            Self::Rs256(key) => verify_compact_rs256_pinned(parts, key),
            Self::Es256(key) if key.algorithm() == SignatureAlgorithm::Es256 => {
                verify_compact_pinned(parts, key)
            }
            Self::Es256(_) => Err(JwsError::AlgMismatch),
        }
    }

    /// The RFC 7638 thumbprint of the key.
    #[must_use]
    pub fn thumbprint(&self) -> KeyId {
        match self {
            Self::Rs256(key) => key.key_id(),
            Self::Es256(key) => key.key_id(),
        }
    }
}

/// A key pinned for an issuer, with the `kid` its tokens name it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKey {
    /// The `kid` the issuer writes in the header of a token signed with this
    /// key, compared exactly. Required when the issuer pins more than one
    /// key.
    pub kid: Option<String>,
    /// The key.
    pub key: IssuerKey,
}

/// What a token's `kid` selects among an issuer's pinned keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySelection<'k> {
    /// The key to check the signature with.
    Key(&'k IssuerKey),
    /// The header names a `kid` the issuer has not pinned: a rotation the
    /// configuration has not caught up with, or a forgery. Nothing about the
    /// token is believed.
    NotPinned,
    /// The issuer pins several keys and the header names none.
    KidMissing,
}

impl PinnedKey {
    /// The key a token's header selects among `keys`, the keys pinned for
    /// one issuer.
    ///
    /// With one pinned key and no `kid` on it, that key is chosen whatever
    /// the header says, because there is no other to choose. Otherwise the
    /// header must carry a `kid`, and it must equal the `kid` of a pinned
    /// key exactly.
    ///
    /// A key without a `kid` pinned beside other keys is therefore never
    /// selected: no header can name it. That fails closed, and it is a
    /// configuration mistake, so the loaders of a configuration should
    /// refuse it rather than pin a key that can verify nothing.
    #[must_use]
    pub fn select<'k>(keys: &'k [PinnedKey], kid: Option<&str>) -> KeySelection<'k> {
        if let [only] = keys
            && only.kid.is_none()
        {
            return KeySelection::Key(&only.key);
        }
        let Some(kid) = kid else {
            return KeySelection::KidMissing;
        };
        keys.iter()
            .find(|pinned| pinned.kid.as_deref() == Some(kid))
            .map_or(KeySelection::NotPinned, |pinned| {
                KeySelection::Key(&pinned.key)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jws::{sign_compact, split_compact};
    use crate::sig::SigningKey;

    fn p256() -> SigningKey {
        SigningKey::generate(SignatureAlgorithm::Es256).unwrap()
    }

    #[test]
    fn selection_follows_the_kid_only_where_there_is_a_choice() {
        let a = IssuerKey::es256(p256().public_key()).unwrap();
        let b = IssuerKey::es256(p256().public_key()).unwrap();
        let lone = [PinnedKey {
            kid: None,
            key: a.clone(),
        }];
        assert_eq!(PinnedKey::select(&lone, None), KeySelection::Key(&a));
        assert_eq!(PinnedKey::select(&lone, Some("x")), KeySelection::Key(&a));

        let named = [
            PinnedKey {
                kid: Some("a".into()),
                key: a.clone(),
            },
            PinnedKey {
                kid: Some("b".into()),
                key: b.clone(),
            },
        ];
        assert_eq!(PinnedKey::select(&named, Some("a")), KeySelection::Key(&a));
        assert_eq!(PinnedKey::select(&named, Some("b")), KeySelection::Key(&b));
        assert_eq!(PinnedKey::select(&named, None), KeySelection::KidMissing);
        assert_eq!(
            PinnedKey::select(&named, Some("A")),
            KeySelection::NotPinned
        );
        assert_eq!(PinnedKey::select(&[], None), KeySelection::KidMissing);
        assert_eq!(PinnedKey::select(&[], Some("a")), KeySelection::NotPinned);

        // One pinned key that carries a kid is chosen by that kid only.
        let one_named = [PinnedKey {
            kid: Some("a".into()),
            key: a.clone(),
        }];
        assert_eq!(
            PinnedKey::select(&one_named, None),
            KeySelection::KidMissing
        );
        assert_eq!(
            PinnedKey::select(&one_named, Some("b")),
            KeySelection::NotPinned
        );
    }

    #[test]
    fn an_unnamed_key_beside_a_named_one_is_never_selected() {
        let named = IssuerKey::es256(p256().public_key()).unwrap();
        let unnamed = IssuerKey::es256(p256().public_key()).unwrap();
        let keys = [
            PinnedKey {
                kid: Some("a".into()),
                key: named.clone(),
            },
            PinnedKey {
                kid: None,
                key: unnamed,
            },
        ];
        // The named key is reachable by its kid, and by nothing else.
        assert_eq!(
            PinnedKey::select(&keys, Some("a")),
            KeySelection::Key(&named)
        );
        // The unnamed key is reachable by no header at all: not by a missing
        // kid, not by an empty one, not by any other spelling.
        assert_eq!(PinnedKey::select(&keys, None), KeySelection::KidMissing);
        assert_eq!(PinnedKey::select(&keys, Some("")), KeySelection::NotPinned);
        assert_eq!(PinnedKey::select(&keys, Some("b")), KeySelection::NotPinned);
        // The same with the unnamed key first, so order does not decide.
        let reversed = [keys[1].clone(), keys[0].clone()];
        assert_eq!(
            PinnedKey::select(&reversed, Some("a")),
            KeySelection::Key(&named)
        );
        assert_eq!(PinnedKey::select(&reversed, None), KeySelection::KidMissing);
    }

    #[test]
    fn an_ed25519_key_is_never_an_issuer_key() {
        let ed = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        assert_eq!(IssuerKey::es256(ed.public_key()), Err(NotEs256));

        // Placed in the variant directly, it verifies nothing, not even a
        // token it signed itself.
        let smuggled = IssuerKey::Es256(ed.public_key());
        assert!(!smuggled.is_admissible());
        let token = sign_compact(br#"{"alg":"EdDSA"}"#, b"{}", &ed).unwrap();
        let parts = split_compact(&token, 4096).unwrap();
        assert_eq!(
            smuggled.verify_compact(&parts).err(),
            Some(JwsError::AlgMismatch)
        );
    }

    #[test]
    fn an_es256_key_verifies_its_own_tokens_and_names_its_algorithm() {
        let signer = p256();
        let key = IssuerKey::es256(signer.public_key()).unwrap();
        assert!(key.is_admissible());
        assert_eq!(key.algorithm(), "ES256");
        assert_eq!(key.thumbprint(), signer.public_key().key_id());
        let token = sign_compact(br#"{"alg":"ES256"}"#, b"{}", &signer).unwrap();
        let parts = split_compact(&token, 4096).unwrap();
        assert!(key.verify_compact(&parts).is_ok());

        let other = IssuerKey::es256(p256().public_key()).unwrap();
        assert!(matches!(
            other.verify_compact(&parts),
            Err(JwsError::Signature(_))
        ));
    }
}
