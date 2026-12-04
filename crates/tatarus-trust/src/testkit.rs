//! Shared scaffolding for tests: a software key store in a temporary
//! directory, a key manager that claims hardware custody, people with keys,
//! and builders for trust-roots files and certificates.

use std::time::Duration;

use tatarus_core::{KeyCustody, PersonId, SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass,
    RootSigner, Secret, SignatureAlgorithm, SigningKey, SoftwareKeyStore, sha256,
};
use tempfile::TempDir;

use crate::certificate::{
    CertificateSerial, KEY_CERTIFICATE_SCHEMA, KeyCertificate, WorkingKeyClass,
};
use crate::payload_type;
use crate::role::Role;
use crate::roots::{TrustRoot, TrustRoots, TrustRootsDocument, TrustRootsError, TrustSigner};

/// The base of every test's clock. No test reads the date.
pub(crate) const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub(crate) const HOUR: Duration = Duration::from_secs(60 * 60);
pub(crate) const DAY: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) fn days(n: u64) -> Duration {
    Duration::from_secs(n.saturating_mul(24 * 60 * 60))
}
pub(crate) fn hours(n: u64) -> Duration {
    Duration::from_secs(n.saturating_mul(60 * 60))
}
pub(crate) const DOMAIN: &str = "eval.example";

pub(crate) fn spiffe(name: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{name}")).unwrap()
}

pub(crate) fn domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}

fn access_policy() -> AccessPolicy {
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

/// A software key store in a temporary directory.
pub(crate) struct Store {
    _dir: TempDir,
    pub(crate) store: SoftwareKeyStore,
    pub(crate) policy: AccessPolicy,
}

impl Store {
    pub(crate) fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let policy = access_policy();
        let store = SoftwareKeyStore::create(&dir.path().join("keys"), policy.clone()).unwrap();
        Self {
            _dir: dir,
            store,
            policy,
        }
    }

    /// The workload that may use the root key of `class`.
    pub(crate) fn caller(&self, class: RootKeyClass) -> SpiffeId {
        self.policy.root_user(class).clone()
    }

    /// The root key of `class`, in force over `[not_before, not_after)`.
    pub(crate) fn root(
        &self,
        class: RootKeyClass,
        not_before: UnixMillis,
        not_after: UnixMillis,
    ) -> TrustRoot {
        TrustRoot {
            class,
            key: self.store.root_public_key(class).unwrap(),
            not_before,
            not_after,
        }
    }

    /// The four roots that certify working keys, all in force for 100 days
    /// from [`T0`].
    pub(crate) fn certifying_roots(&self) -> Vec<TrustRoot> {
        [
            RootKeyClass::Issuer,
            RootKeyClass::Revocation,
            RootKeyClass::Freshness,
            RootKeyClass::Enrolment,
        ]
        .into_iter()
        .map(|class| self.root(class, T0, T0.plus(days(100))))
        .collect()
    }

    /// Signs `cert` as it is, with the root key of `class`. This is how tests
    /// make certificates that no issuing function would write.
    pub(crate) fn forge(&self, class: RootKeyClass, cert: &KeyCertificate) -> Envelope {
        let bytes = tatarus_canon::canonical_bytes_of(cert).unwrap();
        let caller = self.caller(class);
        let signer = RootSigner::new(&self.store, class, &caller).unwrap();
        dsse::sign(payload_type::KEY_CERTIFICATE, &bytes, &[&signer]).unwrap()
    }
}

/// A key manager that holds the same keys as a software store and says its
/// custody is hardware. Only tests can build one.
pub(crate) struct HardwareManager<'a>(pub(crate) &'a SoftwareKeyStore);

impl KeyManager for HardwareManager<'_> {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Hardware
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        self.0.root_public_key(class)
    }

    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        self.0.sign_with_root(class, caller, message)
    }

    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        self.0.derive(master, caller, info)
    }
}

/// A certificate document with sensible defaults: issued and valid from
/// `issued_at` for twelve hours, evaluation custody.
pub(crate) fn certificate(
    class: WorkingKeyClass,
    key: &PublicKey,
    issued_at: UnixMillis,
    not_before: UnixMillis,
    not_after: UnixMillis,
) -> KeyCertificate {
    KeyCertificate {
        schema: KEY_CERTIFICATE_SCHEMA.to_owned(),
        class,
        key: key.clone(),
        subject: spiffe("workload"),
        pod_uid: None,
        issued_at,
        not_before,
        not_after,
        custody: KeyCustody::Evaluation,
        serial: CertificateSerial::random().unwrap(),
    }
}

/// A new working key.
pub(crate) fn working_key() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap()
}

/// A person and a key of theirs.
pub(crate) struct Person {
    pub(crate) id: PersonId,
    pub(crate) key: SigningKey,
}

pub(crate) fn person(name: &str) -> Person {
    Person {
        id: PersonId::parse(&format!("person:{name}")).unwrap(),
        key: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
    }
}

/// Another key for a person who already has one.
pub(crate) fn second_key(person: &Person) -> Person {
    Person {
        id: person.id.clone(),
        key: SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
    }
}

pub(crate) fn signer(person: &Person, roles: &[Role], not_after: UnixMillis) -> TrustSigner {
    TrustSigner {
        subject: person.id.clone(),
        key: person.key.public_key(),
        roles: roles.iter().copied().collect(),
        not_after,
    }
}

pub(crate) fn document(
    custody: KeyCustody,
    roots: Vec<TrustRoot>,
    signers: Vec<TrustSigner>,
) -> TrustRootsDocument {
    TrustRootsDocument::new(domain(), 1, custody, roots, signers)
}

/// Loads a document through the real path: canonical bytes, their digest,
/// and [`TrustRoots::load`].
pub(crate) fn try_load(document: &TrustRootsDocument) -> Result<TrustRoots, TrustRootsError> {
    let bytes = document.to_canonical_bytes().unwrap();
    TrustRoots::load(&bytes, &sha256(&bytes))
}

pub(crate) fn load(document: &TrustRootsDocument) -> TrustRoots {
    try_load(document).unwrap()
}
