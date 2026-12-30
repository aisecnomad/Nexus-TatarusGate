//! Read-only access to a dedicated ledger checkpoint key.

use std::fmt;
use std::path::Path;
use std::sync::Mutex;

use cryptoki::context::Pkcs11;
use cryptoki::object::ObjectHandle;
use cryptoki::session::Session;
use tatarus_core::{KeyCustody, SpiffeId};
use tatarus_crypto::{
    DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
};

use super::{
    Pkcs11Error, SessionMode, bind_root_public_key, find_private, open_session, root_label,
    sign_root, validate_root_private,
};

const CHECKPOINT: RootKeyClass = RootKeyClass::LedgerCheckpoint;

/// A hardware-only [`KeyManager`] restricted to one checkpoint signer.
/// No other root or derivation master is opened or required.
pub struct Pkcs11CheckpointKey {
    session: Mutex<Session>,
    _pkcs11: Pkcs11,
    custody: KeyCustody,
    caller: SpiffeId,
    private: ObjectHandle,
    public: PublicKey,
}

impl fmt::Debug for Pkcs11CheckpointKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11CheckpointKey")
            .finish_non_exhaustive()
    }
}

impl Pkcs11CheckpointKey {
    /// Open a read-only user session with hardware ECDSA signing. The existing
    /// P-256 pair labelled `tatarus.root.ledger_checkpoint` signs a binding
    /// probe. The application must supply its authenticated SPIFFE identity
    /// and match the public key against its active pinned checkpoint roots
    /// before signing a checkpoint.
    ///
    /// # Errors
    /// Returns [`Pkcs11Error`] if the token, login, hardware mechanism, key
    /// attributes or binding cannot be verified. No objects are provisioned.
    pub fn open(
        module: &Path,
        token_label: &str,
        pin_file: &Path,
        caller: SpiffeId,
    ) -> Result<Self, Pkcs11Error> {
        let (pkcs11, session, custody) =
            open_session(module, token_label, pin_file, SessionMode::Checkpoint)?;
        let (private, public) = bind(&session)?;
        Ok(Self {
            session: Mutex::new(session),
            _pkcs11: pkcs11,
            custody,
            caller,
            private,
            public,
        })
    }
}

fn bind(session: &Session) -> Result<(ObjectHandle, PublicKey), Pkcs11Error> {
    let private = find_private(session, root_label(CHECKPOINT))?;
    validate_root_private(session, private)?;
    Ok((private, bind_root_public_key(session, CHECKPOINT, private)?))
}

fn authorize(
    class: RootKeyClass,
    caller: &SpiffeId,
    assigned: &SpiffeId,
) -> Result<(), KeyManagerError> {
    if class != CHECKPOINT || caller != assigned {
        return Err(KeyManagerError::AccessDenied);
    }
    Ok(())
}

impl KeyManager for Pkcs11CheckpointKey {
    fn custody(&self) -> KeyCustody {
        self.custody
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        if class != CHECKPOINT {
            return Err(KeyManagerError::AccessDenied);
        }
        Ok(self.public.clone())
    }

    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        authorize(class, caller, &self.caller)?;
        let session = self.session.lock().map_err(|_| KeyManagerError::Failed)?;
        sign_root(&session, self.private, &self.public, message)
    }

    fn derive(
        &self,
        _: DerivationMaster,
        _: &SpiffeId,
        _: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        Err(KeyManagerError::AccessDenied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::generate_root;
    use crate::test_token::{raw_session, with_token};

    #[test]
    fn permits_only_the_assigned_checkpoint_workload_and_class() {
        let assigned = SpiffeId::parse("spiffe://example.org/ns/audit/sa/ledger").unwrap();
        let other = SpiffeId::parse("spiffe://example.org/ns/other/sa/ledger").unwrap();
        for class in RootKeyClass::ALL {
            assert_eq!(
                authorize(class, &other, &assigned),
                Err(KeyManagerError::AccessDenied)
            );
            assert_eq!(
                authorize(class, &assigned, &assigned),
                if class == RootKeyClass::LedgerCheckpoint {
                    Ok(())
                } else {
                    Err(KeyManagerError::AccessDenied)
                }
            );
        }
    }

    #[test]
    fn ambiguous_token_labels_are_rejected_before_loading_the_module() {
        let assigned = SpiffeId::parse("spiffe://example.org/ns/audit/sa/ledger").unwrap();
        for label in [
            "",
            " ledger",
            "ledger ",
            "a\0b",
            "bad\u{fffd}",
            &"x".repeat(33),
        ] {
            assert!(matches!(
                Pkcs11CheckpointKey::open(
                    Path::new("/absent"),
                    label,
                    Path::new("/absent"),
                    assigned.clone()
                ),
                Err(Pkcs11Error::InvalidLabel)
            ));
        }
    }

    // Exercise only the pair operations on a software token. Opening the
    // dedicated checkpoint manager on this same token must still fail.
    #[test]
    fn a_single_provisioned_pair_binds_and_signs_in_a_read_only_session() {
        with_token(|token| {
            let (module, setup) = raw_session(token);
            let slot = setup.get_session_info().unwrap().slot_id();
            let session = module.open_ro_session(slot).unwrap();
            assert!(matches!(bind(&session), Err(Pkcs11Error::KeyMissing)));
            generate_root(&setup, CHECKPOINT).unwrap();
            let (private, public) = bind(&session).unwrap();
            let signature = sign_root(&session, private, &public, b"checkpoint").unwrap();
            public.verify_low_s(b"checkpoint", &signature).unwrap();
            assert!(public.verify_low_s(b"changed", &signature).is_err());
            let config = &token.config;
            assert!(matches!(
                Pkcs11CheckpointKey::open(
                    &config.module,
                    &config.token_label,
                    &config.pin_file,
                    config.access.ledger_checkpoint.clone()
                ),
                Err(Pkcs11Error::HardwareRequired)
            ));
            generate_root(&setup, CHECKPOINT).unwrap();
            assert!(matches!(bind(&session), Err(Pkcs11Error::DuplicateKey)));
            setup.logout().unwrap();
            assert!(sign_root(&session, private, &public, b"after logout").is_err());
        });
    }
}
