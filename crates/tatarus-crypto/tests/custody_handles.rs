//! The key manager's public surface as another crate sees it: a caller-bound
//! handle over the software store, custody attestation under a pinned root,
//! and derivation as a capability a backend may lack.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::sync::Arc;

use tatarus_core::{KeyCustody, SpiffeId, UnixMillis};
use tatarus_crypto::{
    AccessPolicy, CustodyAttestation, CustodyError, DerivationMaster, KeyHandle, KeyManager,
    KeyManagerError, OpenPolicy, PublicKey, RootKeyClass, Signer, SoftwareKeyStore, process_uid,
};

const NOT_AFTER: UnixMillis = UnixMillis(1_800_000_000_000);

fn spiffe(name: &str) -> SpiffeId {
    SpiffeId::parse(&format!(
        "spiffe://eval.example/ns/tatarus-system/sa/{name}"
    ))
    .unwrap()
}

fn policy() -> AccessPolicy {
    AccessPolicy {
        issuer: spiffe("issuer"),
        revocation: spiffe("revocation"),
        freshness: spiffe("freshness"),
        enrolment: spiffe("enrolment"),
        ledger_checkpoint: spiffe("ledger"),
        agent_card: spiffe("registry"),
        argument_hash: spiffe("gateway-hash"),
        session_seal: spiffe("gateway-session"),
        approval_code: spiffe("approvals"),
        subject_map: spiffe("subject-map"),
    }
}

/// A store in a fresh directory, shared as a trait object the way a process
/// shares its key manager.
fn store() -> (tempfile::TempDir, Arc<dyn KeyManager>) {
    let parent = tempfile::tempdir().unwrap();
    let store = SoftwareKeyStore::create(&parent.path().join("keys"), policy()).unwrap();
    (parent, Arc::new(store))
}

/// A backend that signs and attests and has no derivation masters: the
/// shape of a hardware module's client.
struct HardwareLike {
    inner: Arc<dyn KeyManager>,
}

impl KeyManager for HardwareLike {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Hardware
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        self.inner.root_public_key(class)
    }

    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        self.inner.sign_with_root(class, caller, message)
    }
}

#[test]
fn a_handle_is_bound_once_and_application_code_names_no_caller() {
    let (_dir, manager) = store();
    let issuer = KeyHandle::bind(manager.clone(), spiffe("issuer"));
    let gateway = KeyHandle::bind(manager, spiffe("gateway-hash"));

    // The issuer signs with its root and nothing else.
    let signature = issuer
        .sign_with_root(RootKeyClass::Issuer, b"token")
        .unwrap();
    issuer
        .root_public_key(RootKeyClass::Issuer)
        .unwrap()
        .verify(b"token", &signature)
        .unwrap();
    assert_eq!(
        issuer.sign_with_root(RootKeyClass::Enrolment, b"token"),
        Err(KeyManagerError::AccessDenied)
    );
    assert_eq!(
        issuer.derive(DerivationMaster::ArgumentHash, &[b"info"]),
        Err(KeyManagerError::AccessDenied)
    );

    // The gateway derives from its master and signs with nothing.
    let key = gateway
        .derive(DerivationMaster::ArgumentHash, &[b"node", b"tenant", b"1"])
        .unwrap();
    assert_eq!(key.expose_secret().len(), 32);
    for class in RootKeyClass::ALL {
        assert_eq!(
            gateway.sign_with_root(class, b"x"),
            Err(KeyManagerError::AccessDenied),
            "{class}"
        );
    }

    // A signer from the handle signs as the bound workload.
    let signer = issuer.root_signer(RootKeyClass::Issuer).unwrap();
    let signature = signer.sign(b"envelope").unwrap();
    signer.public_key().verify(b"envelope", &signature).unwrap();
    assert_eq!(
        gateway
            .root_signer(RootKeyClass::Issuer)
            .unwrap()
            .sign(b"envelope"),
        Err(tatarus_crypto::SignError::Denied)
    );
}

#[test]
fn the_software_store_attests_evaluation_and_a_hardware_claim_over_it_is_refused() {
    let (_dir, manager) = store();
    let enrolment = KeyHandle::bind(manager.clone(), spiffe("enrolment"));
    let root = manager.root_public_key(RootKeyClass::Enrolment).unwrap();

    let attestation = enrolment
        .attest_custody(RootKeyClass::Enrolment, NOT_AFTER)
        .unwrap();
    assert_eq!(attestation.custody, KeyCustody::Evaluation);
    let verified = attestation.verify(&root, UnixMillis(0)).unwrap();
    assert!(!verified.permits_high_impact());

    let mut forged = attestation.clone();
    forged.custody = KeyCustody::Hardware;
    assert_eq!(
        forged.verify(&root, UnixMillis(0)),
        Err(CustodyError::BadSignature)
    );
    assert_eq!(
        attestation.verify(&root, NOT_AFTER),
        Err(CustodyError::Expired)
    );

    // Serialised and read back, it is the same attestation.
    let text = serde_json::to_string(&attestation).unwrap();
    let back: CustodyAttestation = serde_json::from_str(&text).unwrap();
    assert_eq!(back, attestation);
    assert!(back.verify(&root, UnixMillis(0)).is_ok());
}

#[test]
fn a_hardware_like_backend_attests_hardware_and_declines_to_derive() {
    let (_dir, inner) = store();
    let manager: Arc<dyn KeyManager> = Arc::new(HardwareLike { inner });
    let enrolment = KeyHandle::bind(manager.clone(), spiffe("enrolment"));
    let gateway = KeyHandle::bind(manager.clone(), spiffe("gateway-hash"));

    let attestation = enrolment
        .attest_custody(RootKeyClass::Enrolment, NOT_AFTER)
        .unwrap();
    assert_eq!(attestation.custody, KeyCustody::Hardware);
    let root = manager.root_public_key(RootKeyClass::Enrolment).unwrap();
    assert!(
        attestation
            .verify(&root, UnixMillis(0))
            .unwrap()
            .permits_high_impact()
    );

    assert_eq!(
        gateway.derive(DerivationMaster::ArgumentHash, &[b"info"]),
        Err(KeyManagerError::NoDerivation)
    );
}

#[test]
fn a_store_is_opened_under_a_policy_and_root_is_refused_by_default() {
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("keys");
    drop(SoftwareKeyStore::create(&dir, policy()).unwrap());
    let strict = SoftwareKeyStore::open(&dir);
    if process_uid() == Some(0) {
        assert!(matches!(
            strict,
            Err(tatarus_crypto::KeyStoreError::RunningAsRoot)
        ));
    } else {
        assert!(strict.is_ok());
    }
    assert!(SoftwareKeyStore::open_with(&dir, OpenPolicy::default().allow_root()).is_ok());
}
