//! A signer handle the writer already holds, whose key can be replaced.
//!
//! The spool thread signs each receipt with whatever key is current. A
//! rotation takes effect on the next signature and does not rewrite receipts
//! already sealed under the previous key.

use std::sync::{Arc, RwLock};

use tatarus_core::KeyId;
use tatarus_crypto::{PublicKey, SignError, SignatureAlgorithm, Signer};

/// An [`Signer`] whose current key can be replaced without rebuilding the spool.
pub struct ReloadableSigner {
    current: RwLock<Arc<dyn Signer>>,
}

impl ReloadableSigner {
    /// Signs with `signer` until [`Self::rotate`].
    #[must_use]
    pub fn new(signer: Arc<dyn Signer>) -> Self {
        Self {
            current: RwLock::new(signer),
        }
    }

    /// Later signatures use `next`. Receipts already sealed keep their key.
    pub fn rotate(&self, next: Arc<dyn Signer>) {
        let mut guard = self
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = next;
    }

    fn current(&self) -> Arc<dyn Signer> {
        let guard = self
            .current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(&guard)
    }
}

impl Signer for ReloadableSigner {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.current().algorithm()
    }

    fn key_id(&self) -> KeyId {
        self.current().key_id()
    }

    fn public_key(&self) -> PublicKey {
        self.current().public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.current().sign(message)
    }
}
