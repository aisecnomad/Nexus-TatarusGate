//! An in-memory vault for tests and evaluation.
//!
//! [`InMemoryVault`] stores credentials sealed with AES-256-GCM via
//! [`tatarus_crypto::aead::SealingKey`]. The sealing key is derived once
//! from a root secret using HKDF-SHA-256, and the AAD for each credential
//! binds the tenant, entry ID, and credential kind via
//! [`tatarus_crypto::frame_fields`]. This prevents cross-tenant and
//! cross-entry replay even if the same root key is reused.
//!
//! This adapter is **not production-grade**: it has no persistence, no
//! replication and no hardware-backed key storage. Its purpose is to let
//! the enforcement pipeline exercise the full credential release path in
//! tests and in a local evaluation deployment.

use std::collections::HashMap;
use std::sync::Mutex;

use tatarus_core::Namespace;
use tatarus_crypto::aead::{AeadError, SealingKey};
use tatarus_crypto::{Secret, frame_fields, hkdf_sha256_secret};

use crate::credential::{CredentialKind, CredentialValue};
use crate::entry::VaultEntryId;
use crate::error::{PolicyDeniedReason, VaultError};
use crate::policy::ReleasePolicy;
use crate::request::{
    ReleaseRequest, ReleaseResponse, RevokeRequest, StoreRequest, StoreResponse,
};
use crate::Vault;

struct Entry {
    kind: CredentialKind,
    sealed: Vec<u8>,
    policy: ReleasePolicy,
    revoked: bool,
    uses_by_tree: HashMap<String, u32>,
}

/// An in-memory vault backed by AES-256-GCM.
pub struct InMemoryVault {
    sealing_key: SealingKey,
    entries: Mutex<HashMap<(String, String), Entry>>,
}

impl InMemoryVault {
    /// Builds a vault from a 32-byte root secret.
    ///
    /// The sealing key is derived with HKDF-SHA-256 using `info =
    /// "tatarus-vault-memory-v1"`. Use a fresh random secret for each test
    /// run; reusing one is safe but reduces independence between runs.
    ///
    /// # Errors
    /// Returns [`VaultError::Unavailable`] if the key derivation or key
    /// setup fails.
    pub fn new(root_secret: &Secret<32>) -> Result<Self, VaultError> {
        let derived: Secret<32> =
            hkdf_sha256_secret(root_secret.expose_secret(), &[], &[b"tatarus-vault-memory-v1"])
                .map_err(|e| VaultError::Unavailable {
                    detail: format!("key derivation failed: {e}"),
                })?;
        let sealing_key = SealingKey::new(&derived).map_err(|e| VaultError::Unavailable {
            detail: format!("sealing key setup failed: {e}"),
        })?;
        Ok(Self {
            sealing_key,
            entries: Mutex::new(HashMap::new()),
        })
    }

    fn aad(tenant: &Namespace, entry_id: &VaultEntryId, kind: CredentialKind) -> Vec<u8> {
        frame_fields(&[
            b"tatarus-vault-v1",
            tenant.as_str().as_bytes(),
            entry_id.as_str().as_bytes(),
            kind.as_str().as_bytes(),
        ])
    }

    fn map_key(tenant: &Namespace, entry_id: &VaultEntryId) -> (String, String) {
        (tenant.to_string(), entry_id.to_string())
    }
}

impl Vault for InMemoryVault {
    fn store(&self, request: StoreRequest) -> Result<StoreResponse, VaultError> {
        let (tenant, kind, value, policy) = request.into_parts();

        let mut rng_bytes = [0u8; 16];
        tatarus_crypto::random::fill(&mut rng_bytes).map_err(|e| VaultError::Unavailable {
            detail: format!("random generation failed: {e}"),
        })?;
        let entry_id = VaultEntryId::from_random(rng_bytes);

        let aad = Self::aad(&tenant, &entry_id, kind);
        let sealed = self
            .sealing_key
            .seal(&aad, value.expose_value())
            .map_err(|e| match e {
                AeadError::KeyExhausted => VaultError::Unavailable {
                    detail: "sealing key exhausted; rotate the root secret".to_owned(),
                },
                AeadError::Key | AeadError::Seal | AeadError::Open => VaultError::Unavailable {
                    detail: format!("seal failed: {e}"),
                },
            })?;

        let key = Self::map_key(&tenant, &entry_id);
        let entry = Entry {
            kind,
            sealed,
            policy,
            revoked: false,
            uses_by_tree: HashMap::new(),
        };

        let mut entries = self.entries.lock().map_err(|_| VaultError::Unavailable {
            detail: "lock poisoned".to_owned(),
        })?;

        if entries.contains_key(&key) {
            return Err(VaultError::AlreadyExists);
        }
        entries.insert(key, entry);
        Ok(StoreResponse::new(entry_id))
    }

    fn release(&self, request: &ReleaseRequest) -> Result<ReleaseResponse, VaultError> {
        let key = Self::map_key(request.tenant(), request.entry_id());

        let mut entries = self.entries.lock().map_err(|_| VaultError::Unavailable {
            detail: "lock poisoned".to_owned(),
        })?;

        let entry = entries.get_mut(&key).ok_or(VaultError::CredentialNotFound)?;

        if entry.revoked {
            return Err(VaultError::CredentialNotFound);
        }

        if !entry.policy.origin_allowed(request.origin()) {
            return Err(VaultError::OriginMismatch);
        }

        if !entry.policy.tier_sufficient(request.caller_tier()) {
            return Err(VaultError::TrustTierInsufficient {
                caller: request.caller_tier().get(),
                required: entry
                    .policy
                    .required_trust_tier()
                    .map_or(3, |t| t.get()),
            });
        }

        if entry.policy.requires_approval() && request.approval_ticket().is_none() {
            return Err(VaultError::PolicyDenied {
                reason: PolicyDeniedReason::ApprovalRequired,
            });
        }

        if let Some(max) = entry.policy.max_uses_per_tree() {
            let txn_key = request.txn().to_string();
            let count = entry.uses_by_tree.entry(txn_key).or_insert(0);
            if *count >= max {
                return Err(VaultError::UsageLimitReached);
            }
            *count = count.saturating_add(1);
        }

        let aad = Self::aad(request.tenant(), request.entry_id(), entry.kind);
        let plaintext = self
            .sealing_key
            .open(&aad, &entry.sealed)
            .map_err(|_| VaultError::Sealed)?;

        let value = CredentialValue::new(entry.kind, plaintext.to_vec());
        Ok(ReleaseResponse::new(
            request.entry_id().clone(),
            entry.kind,
            value,
        ))
    }

    fn revoke(&self, request: &RevokeRequest) -> Result<(), VaultError> {
        let key = Self::map_key(request.tenant(), request.entry_id());

        let mut entries = self.entries.lock().map_err(|_| VaultError::Unavailable {
            detail: "lock poisoned".to_owned(),
        })?;

        let entry = entries.get_mut(&key).ok_or(VaultError::CredentialNotFound)?;

        if entry.revoked {
            return Err(VaultError::CredentialNotFound);
        }

        entry.revoked = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tatarus_core::{ResourceUri, TicketId, TrustTier, Txn};

    use super::*;

    fn root_secret() -> Secret<32> {
        Secret::new(&[0xAB; 32])
    }

    fn tenant() -> Namespace {
        "test-tenant".parse().unwrap()
    }

    fn origin() -> ResourceUri {
        "https://api.example.com/v1/pay".parse().unwrap()
    }

    fn other_origin() -> ResourceUri {
        "https://evil.example.com/v1/pay".parse().unwrap()
    }

    fn txn() -> Txn {
        Txn::from_random([0x01; 16])
    }

    fn policy() -> ReleasePolicy {
        ReleasePolicy::new(vec![origin()], None, false, None).unwrap()
    }

    fn store_cred(vault: &InMemoryVault) -> VaultEntryId {
        let req = StoreRequest::new(
            tenant(),
            CredentialKind::BearerToken,
            CredentialValue::new(CredentialKind::BearerToken, b"secret-token-123".to_vec()),
            policy(),
        );
        vault.store(req).unwrap().entry_id().clone()
    }

    #[test]
    fn store_and_release_round_trip() {
        let vault = InMemoryVault::new(&root_secret()).unwrap();
        let entry_id = store_cred(&vault);

        let release = ReleaseRequest::new(
            tenant(),
            entry_id.clone(),
            origin(),
            TrustTier::new(0).unwrap(),
            txn(),
            None,
        );
        let resp = vault.release(&release).unwrap();
        assert_eq!(resp.entry_id(), &entry_id);
        assert_eq!(resp.kind(), CredentialKind::BearerToken);
        assert_eq!(resp.into_value().expose_value(), b"secret-token-123");
    }

    #[test]
    fn wrong_origin_is_denied() {
        let vault = InMemoryVault::new(&root_secret()).unwrap();
        let entry_id = store_cred(&vault);

        let release = ReleaseRequest::new(
            tenant(),
            entry_id,
            other_origin(),
            TrustTier::new(0).unwrap(),
            txn(),
            None,
        );
        assert_eq!(vault.release(&release).unwrap_err(), VaultError::OriginMismatch);
    }

    #[test]
    fn wrong_tenant_is_not_found() {
        let vault = InMemoryVault::new(&root_secret()).unwrap();
        let entry_id = store_cred(&vault);

        let release = ReleaseRequest::new(
            "other-tenant".parse().unwrap(),
            entry_id,
            origin(),
            TrustTier::new(0).unwrap(),
            txn(),
            None,
        );
        assert_eq!(
            vault.release(&release).unwrap_err(),
            VaultError::CredentialNotFound
        );
    }

    #[test]
    fn revoked_credential_is_not_found() {
        let vault = InMemoryVault::new(&root_secret()).unwrap();
        let entry_id = store_cred(&vault);

        let revoke = RevokeRequest::new(tenant(), entry_id.clone(), "test revocation".to_owned());
        vault.revoke(&revoke).unwrap();

        let release = ReleaseRequest::new(
            tenant(),
            entry_id,
            origin(),
            TrustTier::new(0).unwrap(),
            txn(),
            None,
        );
        assert_eq!(
            vault.release(&release).unwrap_err(),
            VaultError::CredentialNotFound
        );
    }

    #[test]
    fn trust_tier_check() {
        let policy_with_tier = ReleasePolicy::new(
            vec![origin()],
            Some(TrustTier::new(1).unwrap()),
            false,
            None,
        )
        .unwrap();

        let vault = InMemoryVault::new(&root_secret()).unwrap();
        let req = StoreRequest::new(
            tenant(),
            CredentialKind::ApiKey,
            CredentialValue::new(CredentialKind::ApiKey, b"api-key-456".to_vec()),
            policy_with_tier,
        );
        let entry_id = vault.store(req).unwrap().entry_id().clone();

        // Tier 0 passes (more trusted)
        let release = ReleaseRequest::new(
            tenant(),
            entry_id.clone(),
            origin(),
            TrustTier::new(0).unwrap(),
            txn(),
            None,
        );
        assert!(vault.release(&release).is_ok());

        // Tier 2 fails (less trusted)
        let release = ReleaseRequest::new(
            tenant(),
            entry_id,
            origin(),
            TrustTier::new(2).unwrap(),
            txn(),
            None,
        );
        match vault.release(&release).unwrap_err() {
            VaultError::TrustTierInsufficient { caller, required } => {
                assert_eq!(caller, 2);
                assert_eq!(required, 1);
            }
            VaultError::OriginMismatch
            | VaultError::CredentialNotFound
            | VaultError::PolicyDenied { .. }
            | VaultError::UsageLimitReached
            | VaultError::AlreadyExists
            | VaultError::Unavailable { .. }
            | VaultError::Sealed => panic!("unexpected error variant"),
        }
    }

    #[test]
    fn approval_required_without_ticket() {
        let policy = ReleasePolicy::new(vec![origin()], None, true, None).unwrap();
        let vault = InMemoryVault::new(&root_secret()).unwrap();
        let req = StoreRequest::new(
            tenant(),
            CredentialKind::BearerToken,
            CredentialValue::new(CredentialKind::BearerToken, b"needs-approval".to_vec()),
            policy,
        );
        let entry_id = vault.store(req).unwrap().entry_id().clone();

        // Without ticket
        let release = ReleaseRequest::new(
            tenant(),
            entry_id.clone(),
            origin(),
            TrustTier::new(0).unwrap(),
            txn(),
            None,
        );
        match vault.release(&release).unwrap_err() {
            VaultError::PolicyDenied { reason } => {
                assert_eq!(reason, PolicyDeniedReason::ApprovalRequired);
            }
            VaultError::OriginMismatch
            | VaultError::CredentialNotFound
            | VaultError::TrustTierInsufficient { .. }
            | VaultError::UsageLimitReached
            | VaultError::AlreadyExists
            | VaultError::Unavailable { .. }
            | VaultError::Sealed => panic!("unexpected error variant"),
        }

        // With ticket
        let release = ReleaseRequest::new(
            tenant(),
            entry_id,
            origin(),
            TrustTier::new(0).unwrap(),
            txn(),
            Some(TicketId::from_random([0x02; 16])),
        );
        assert!(vault.release(&release).is_ok());
    }

    #[test]
    fn per_tree_usage_limit() {
        let policy = ReleasePolicy::new(vec![origin()], None, false, Some(2)).unwrap();
        let vault = InMemoryVault::new(&root_secret()).unwrap();
        let req = StoreRequest::new(
            tenant(),
            CredentialKind::BearerToken,
            CredentialValue::new(CredentialKind::BearerToken, b"limited-cred".to_vec()),
            policy,
        );
        let entry_id = vault.store(req).unwrap().entry_id().clone();
        let tree = txn();

        // First two succeed
        for _ in 0..2 {
            let release = ReleaseRequest::new(
                tenant(),
                entry_id.clone(),
                origin(),
                TrustTier::new(0).unwrap(),
                tree.clone(),
                None,
            );
            assert!(vault.release(&release).is_ok());
        }

        // Third is denied
        let release = ReleaseRequest::new(
            tenant(),
            entry_id.clone(),
            origin(),
            TrustTier::new(0).unwrap(),
            tree,
            None,
        );
        assert_eq!(
            vault.release(&release).unwrap_err(),
            VaultError::UsageLimitReached
        );

        // Different tree still works
        let release = ReleaseRequest::new(
            tenant(),
            entry_id,
            origin(),
            TrustTier::new(0).unwrap(),
            Txn::from_random([0x99; 16]),
            None,
        );
        assert!(vault.release(&release).is_ok());
    }

    #[test]
    fn debug_does_not_leak_values() {
        let vault = InMemoryVault::new(&root_secret()).unwrap();
        let entry_id = store_cred(&vault);
        let release = ReleaseRequest::new(
            tenant(),
            entry_id,
            origin(),
            TrustTier::new(0).unwrap(),
            txn(),
            None,
        );
        let resp = vault.release(&release).unwrap();
        let debug = format!("{resp:?}");
        assert!(!debug.contains("secret-token-123"));
        assert!(debug.contains("redacted"));
    }
}
