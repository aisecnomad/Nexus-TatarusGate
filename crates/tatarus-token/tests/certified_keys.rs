//! Certified signing keys (specification, *Key management*). Each Token
//! Service replica signs with an ES256 working key that the issuer root in
//! the key manager certified for twelve hours. A verifier pins the roots,
//! accepts a working key only with its certificate, and accepts a token only
//! inside its key's certificate. The Token Service signs only tokens its
//! key's certificate covers.
//!
//! The certificates here are issued by a software key store through
//! `tatarus_trust::issue_key_certificate`, on the key manager's attestation
//! of the issuer root's custody, and checked by
//! `tatarus_trust::verify_key_certificate`, the path a deployment takes.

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
#![cfg(unix)]

use std::sync::Arc;
use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{
    BackendName, Jti, KeyCustody, PodUid, ResourceUri, Sha256Digest, SpiffeId, Subject,
    TrustDomain, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyHandle, KeyManager, KeyManagerError, PublicKey,
    RootKeyClass, Secret, SignatureAlgorithm, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_token::{
    ActorChain, Confirmation, DelegationClaims, IssuerKeys, MAX_PINNED_KEYS, PinError, Scope,
    SigningError, TokenError, WorkingKey, sign, verify,
};
use tatarus_trust::{
    CertificateError, CertificateRequest, CertifiedKey, TrustRoot, TrustRoots, TrustRootsDocument,
    WorkingKeyClass, issue_key_certificate, verify_key_certificate,
};
use tempfile::TempDir;

const ISSUER: &str = "https://tokens.tatarusgate.example";
const DOMAIN: &str = "prod.corp.example";
/// The base of every test's clock, on a whole second. No test reads the date.
const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const HOUR: Duration = Duration::from_secs(60 * 60);
const TWELVE_HOURS: Duration = Duration::from_secs(12 * 60 * 60);

fn uri(s: &str) -> ResourceUri {
    ResourceUri::parse(s).unwrap()
}

fn workload(sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{sa}")).unwrap()
}

/// The Token Service's workload: the one the issuer root certifies signing
/// keys for, and the only one that may use the issuer root.
fn token_service() -> SpiffeId {
    workload("token-service")
}

fn es256() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Es256).unwrap()
}

/// A key manager: a software key store in a temporary directory. Its issuer
/// root answers only to the Token Service and its revocation root only to
/// the Revocation service.
struct Kms {
    _dir: TempDir,
    store: Arc<dyn KeyManager>,
}

impl Kms {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let policy = AccessPolicy {
            issuer: token_service(),
            revocation: workload("revocation"),
            freshness: workload("freshness"),
            enrolment: workload("enrolment"),
            ledger_checkpoint: workload("ledger"),
            agent_card: workload("registry"),
            argument_hash: workload("gateway-hash"),
            session_seal: workload("gateway-session"),
            approval_code: workload("approvals"),
            subject_map: workload("subject-map"),
        };
        let store = SoftwareKeyStore::create(&dir.path().join("keys"), policy).unwrap();
        Self {
            _dir: dir,
            store: Arc::new(store),
        }
    }
}

/// The same keys, in a key manager that reports hardware custody, as a
/// module would. Only a test can make one.
///
/// It leaves `attest_custody` to the trait default, which signs a hardware
/// attestation with the root it holds, as a module would; the issuer
/// verifies it under the pinned roots before it certifies hardware custody.
struct Hardware(Arc<dyn KeyManager>);

impl KeyManager for Hardware {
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

/// The trust roots a verifier pins by the digest of their file: the issuer
/// and revocation roots of `kms`, in force from a day before [`T0`] for 100
/// days, under the custody the file declares. Its issuer pins the same.
fn roots(kms: &Arc<dyn KeyManager>, custody: KeyCustody) -> TrustRoots {
    let root = |class| TrustRoot {
        class,
        key: kms.root_public_key(class).unwrap(),
        not_before: T0.minus(Duration::from_secs(24 * 60 * 60)),
        not_after: T0.plus(Duration::from_secs(100 * 24 * 60 * 60)),
    };
    let document = TrustRootsDocument::new(
        TrustDomain::parse(DOMAIN).unwrap(),
        1,
        custody,
        vec![root(RootKeyClass::Issuer), root(RootKeyClass::Revocation)],
        Vec::new(),
    );
    let bytes = document.to_canonical_bytes().unwrap();
    TrustRoots::load(&bytes, &sha256(&bytes)).unwrap()
}

/// A certificate for `key` from the root that certifies `class`, naming
/// `subject`, issued at `not_before` and valid until `not_after`: through the
/// handle of the workload assigned that root, on the key manager's
/// attestation of the root's custody, under the roots of `kms`.
fn certificate(
    kms: &Arc<dyn KeyManager>,
    class: WorkingKeyClass,
    key: &PublicKey,
    subject: &SpiffeId,
    not_before: UnixMillis,
    not_after: UnixMillis,
) -> Envelope {
    let root = class.certifying_root().unwrap();
    let caller = match root {
        RootKeyClass::Issuer => token_service(),
        RootKeyClass::Revocation => workload("revocation"),
        other @ (RootKeyClass::Freshness
        | RootKeyClass::Enrolment
        | RootKeyClass::LedgerCheckpoint
        | RootKeyClass::AgentCard) => panic!("no test root of class {other:?}"),
    };
    let request = CertificateRequest {
        class,
        key: key.clone(),
        subject: subject.clone(),
        pod_uid: None,
        issued_at: not_before,
        not_before,
        not_after,
    };
    let keys = KeyHandle::bind(kms.clone(), caller);
    let custody = keys
        .attest_custody(root, T0.plus(Duration::from_secs(100 * 24 * 60 * 60)))
        .unwrap();
    let pinned = roots(kms, KeyCustody::Evaluation);
    issue_key_certificate(&keys, root, &custody, &pinned, request).unwrap()
}

/// A certificate as a verifier holds it once it has checked it against its
/// roots at the start of its window.
fn certified(
    kms: &Arc<dyn KeyManager>,
    roots: &TrustRoots,
    class: WorkingKeyClass,
    key: &PublicKey,
    subject: &SpiffeId,
    not_before: UnixMillis,
    not_after: UnixMillis,
) -> CertifiedKey {
    let envelope = certificate(kms, class, key, subject, not_before, not_after);
    verify_key_certificate(&envelope, roots, class, not_before).unwrap()
}

/// A Token Service replica: its ES256 signing key and that key's
/// certificate, valid for twelve hours from `start`.
struct Replica {
    key: SigningKey,
    certificate: CertifiedKey,
}

impl Replica {
    fn new(kms: &Arc<dyn KeyManager>, roots: &TrustRoots, start: UnixMillis) -> Self {
        let key = es256();
        let certificate = certified(
            kms,
            roots,
            WorkingKeyClass::TokenSigning,
            &key.public_key(),
            &token_service(),
            start,
            start.plus(TWELVE_HOURS),
        );
        Self { key, certificate }
    }

    /// The key as the replica signs with it: bound to its certificate.
    fn working(&self) -> WorkingKey<'_> {
        WorkingKey::certified(&self.key, &self.certificate, &token_service()).unwrap()
    }

    /// The key as a thief signs with it: with no regard to its certificate.
    fn stolen(&self) -> WorkingKey<'_> {
        WorkingKey::uncertified(&self.key).unwrap()
    }
}

/// The keys a verifier pins for the issuer, by their certificates.
fn pinned(certificates: &[&CertifiedKey]) -> IssuerKeys {
    IssuerKeys::certified(
        uri(ISSUER),
        &token_service(),
        certificates.iter().map(|&c| c.clone()),
    )
    .unwrap()
}

/// A token's claims, issued at `iat` and expiring at `exp` (whole seconds).
fn claims(iat: i64, exp: i64) -> DelegationClaims {
    let agent =
        |sa: &str| SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/agents/sa/{sa}")).unwrap();
    DelegationClaims {
        iss: uri(ISSUER),
        sub: Subject::User(UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap()),
        client_id: BackendName::parse("reconciliation-agent").unwrap(),
        aud: uri("https://erp-billing.tools.corp.example/mcp"),
        iat,
        exp,
        jti: Jti::parse("7f4b7d20-9a11-4e82-c019-b3f2a1c0d5e6").unwrap(),
        txn: Txn::parse("del-99481a0c-3e12-4b77-88c1-0029a8f71c44").unwrap(),
        scope: Scope::parse("ledger:read").unwrap(),
        hops_left: 1,
        pod_uid: PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33").unwrap(),
        cnf: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([7; 32])),
        act: ActorChain::from_actors(vec![
            agent("reconciliation-agent"),
            agent("finops-coordinator"),
        ]),
        approval: None,
        ceiling: None,
    }
}

/// A token minted at `at`, living sixty seconds.
fn minted_at(at: UnixMillis) -> DelegationClaims {
    claims(at.as_secs(), at.as_secs() + 60)
}

// ---------------------------------------------------------------------------
// A working key is accepted only with its certificate (KEY-039)
// ---------------------------------------------------------------------------

/// KEY-039's verification, in full: three tokens with valid ES256 signatures
/// are refused (a key with no certificate, a key whose certificate has
/// expired, a key whose certificate another key signed) and a token whose
/// key carries a valid certificate is accepted.
#[test]
fn a_token_verifies_only_under_a_key_the_pinned_issuer_root_certified() {
    let kms = Kms::new();
    let roots = roots(&kms.store, KeyCustody::Evaluation);
    let replica = Replica::new(&kms.store, &roots, T0);
    let keys = pinned(&[&replica.certificate]);
    let at = T0.plus(HOUR);

    // A key the issuer root certified: accepted, under its thumbprint.
    let token = sign(&minted_at(at), &uri(ISSUER), &replica.working()).unwrap();
    let verified = verify(&token, &keys, at).unwrap();
    assert_eq!(verified.claims(), &minted_at(at));
    assert_eq!(verified.key_id(), &replica.certificate.key_id());
    assert_eq!(verified.key_id(), &replica.key.key_id());

    // A key with no certificate signs a token that no reader finds a key
    // for, however valid its signature.
    let stray = es256();
    let token = sign(
        &minted_at(at),
        &uri(ISSUER),
        &WorkingKey::uncertified(&stray).unwrap(),
    )
    .unwrap();
    assert_eq!(verify(&token, &keys, at), Err(TokenError::UnknownKey));

    // A key whose certificate has expired is never pinned: the certificate
    // is accepted in its last millisecond and refused from its end on.
    let expired = certificate(
        &kms.store,
        WorkingKeyClass::TokenSigning,
        &stray.public_key(),
        &token_service(),
        T0,
        T0.plus(TWELVE_HOURS),
    );
    let last = T0.plus(TWELVE_HOURS).minus(Duration::from_millis(1));
    assert!(verify_key_certificate(&expired, &roots, WorkingKeyClass::TokenSigning, last).is_ok());
    assert_eq!(
        verify_key_certificate(
            &expired,
            &roots,
            WorkingKeyClass::TokenSigning,
            T0.plus(TWELVE_HOURS)
        ),
        Err(CertificateError::Expired)
    );

    // A key certified by another key manager's issuer root is never pinned:
    // its certificate verifies under no pinned root.
    let rogue = Kms::new();
    let forged = certificate(
        &rogue.store,
        WorkingKeyClass::TokenSigning,
        &stray.public_key(),
        &token_service(),
        T0,
        T0.plus(TWELVE_HOURS),
    );
    assert!(matches!(
        verify_key_certificate(&forged, &roots, WorkingKeyClass::TokenSigning, at),
        Err(CertificateError::Dsse(_))
    ));
}

/// KEY-030: a verifier refuses a token signed by a working key whose
/// certificate has ended, whatever the token says about its own times. A
/// key kept or stolen past its certificate writes either a current token,
/// which is outside the certificate, or one inside it, which has expired.
#[test]
fn a_key_kept_past_its_certificate_signs_nothing_a_reader_accepts() {
    let kms = Kms::new();
    let roots = roots(&kms.store, KeyCustody::Evaluation);
    let replica = Replica::new(&kms.store, &roots, T0);
    let keys = pinned(&[&replica.certificate]);
    let end = T0.plus(TWELVE_HOURS);

    // The last token the replica signs ends exactly when the certificate
    // does, and is accepted until then.
    let last = claims(end.as_secs() - 60, end.as_secs());
    let token = sign(&last, &uri(ISSUER), &replica.working()).unwrap();
    let just_before = end.minus(Duration::from_millis(1));
    assert!(verify(&token, &keys, just_before).is_ok());
    assert_eq!(verify(&token, &keys, end), Err(TokenError::Expired));

    // After the end, a current token is outside the certificate...
    let after = end.plus(Duration::from_secs(30));
    let current = minted_at(after);
    let token = sign(&current, &uri(ISSUER), &replica.stolen()).unwrap();
    assert_eq!(verify(&token, &keys, after), Err(TokenError::KeyNotInForce));
    // ...and so is one that straddles the end.
    let straddling = claims(end.as_secs() - 30, end.as_secs() + 30);
    let token = sign(&straddling, &uri(ISSUER), &replica.stolen()).unwrap();
    assert_eq!(
        verify(&token, &keys, end.minus(Duration::from_secs(1))),
        Err(TokenError::KeyNotInForce)
    );
    // A token backdated into the certificate has expired by then.
    let backdated = claims(end.as_secs() - 60, end.as_secs());
    let token = sign(&backdated, &uri(ISSUER), &replica.stolen()).unwrap();
    assert_eq!(verify(&token, &keys, after), Err(TokenError::Expired));

    // A token from before the certificate starts is outside it too.
    let early = claims(T0.as_secs() - 1, T0.as_secs() + 59);
    let token = sign(&early, &uri(ISSUER), &replica.stolen()).unwrap();
    assert_eq!(
        verify(&token, &keys, T0.minus(Duration::from_secs(1))),
        Err(TokenError::KeyNotInForce)
    );
    // The first token of the certificate's first second is inside it.
    let first = minted_at(T0);
    let token = sign(&first, &uri(ISSUER), &replica.working()).unwrap();
    assert!(verify(&token, &keys, T0).is_ok());
}

/// KEY-120: no token is minted under a key whose certificate does not cover
/// it. The replica has no key to sign it with, which is an outage answered
/// with 503, not a fault in the request.
#[test]
fn the_service_never_signs_a_token_its_keys_certificate_does_not_cover() {
    let kms = Kms::new();
    let roots = roots(&kms.store, KeyCustody::Evaluation);
    let replica = Replica::new(&kms.store, &roots, T0);
    let end = T0.plus(TWELVE_HOURS);
    for (iat, exp) in [
        (end.as_secs() - 59, end.as_secs() + 1),
        (end.as_secs(), end.as_secs() + 60),
        (T0.as_secs() - 1, T0.as_secs() + 59),
    ] {
        let refused = sign(&claims(iat, exp), &uri(ISSUER), &replica.working()).unwrap_err();
        assert_eq!(refused, SigningError::KeyNotInForce, "iat {iat}, exp {exp}");
        assert!(refused.is_dependency_failure());
    }
    // A request that no key could sign is the caller's fault, whatever the
    // key: it is refused as out of bounds, never answered with 503.
    let too_long = claims(end.as_secs() - 30, end.as_secs() + 31);
    let refused = sign(&too_long, &uri(ISSUER), &replica.working()).unwrap_err();
    assert_eq!(refused, SigningError::OutOfBounds);
    assert!(!refused.is_dependency_failure());
}

// ---------------------------------------------------------------------------
// What a verifier pins
// ---------------------------------------------------------------------------

#[test]
fn only_es256_token_signing_keys_certified_for_the_token_service_are_pinned() {
    let kms = Kms::new();
    let roots = roots(&kms.store, KeyCustody::Evaluation);
    let end = T0.plus(TWELVE_HOURS);
    let key = es256();
    let pin = |certificates: Vec<CertifiedKey>| {
        IssuerKeys::certified(uri(ISSUER), &token_service(), certificates).unwrap_err()
    };

    // A key the revocation root certified to sign list entries.
    let entries = certified(
        &kms.store,
        &roots,
        WorkingKeyClass::RevocationEntry,
        &key.public_key(),
        &workload("revocation"),
        T0,
        end,
    );
    assert_eq!(pin(vec![entries]), PinError::WrongClass);

    // A token-signing key certified for another workload.
    let elsewhere = certified(
        &kms.store,
        &roots,
        WorkingKeyClass::TokenSigning,
        &key.public_key(),
        &workload("gateway"),
        T0,
        end,
    );
    assert_eq!(pin(vec![elsewhere]), PinError::WrongSubject);
    // The workload is the Token Service's, not whichever one the caller
    // names: the same certificate is refused for a verifier that expects
    // the Token Service.
    let ours = certified(
        &kms.store,
        &roots,
        WorkingKeyClass::TokenSigning,
        &key.public_key(),
        &token_service(),
        T0,
        end,
    );
    assert_eq!(
        IssuerKeys::certified(uri(ISSUER), &workload("gateway"), [ours.clone()]).unwrap_err(),
        PinError::WrongSubject
    );

    // A token-signing key that is not ES256.
    let ed25519 = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let wrong_algorithm = certified(
        &kms.store,
        &roots,
        WorkingKeyClass::TokenSigning,
        &ed25519.public_key(),
        &token_service(),
        T0,
        end,
    );
    assert_eq!(pin(vec![wrong_algorithm]), PinError::WrongAlgorithm);

    // One key twice: the same certificate, or two certificates.
    assert_eq!(
        pin(vec![ours.clone(), ours.clone()]),
        PinError::DuplicateKey
    );
    let again = certified(
        &kms.store,
        &roots,
        WorkingKeyClass::TokenSigning,
        &key.public_key(),
        &token_service(),
        T0.plus(HOUR),
        end.plus(HOUR),
    );
    assert_eq!(pin(vec![ours, again]), PinError::DuplicateKey);

    // None, and more than a verifier pins.
    assert_eq!(pin(Vec::new()), PinError::Empty);
    let mut many: Vec<CertifiedKey> = (0..MAX_PINNED_KEYS)
        .map(|_| Replica::new(&kms.store, &roots, T0).certificate)
        .collect();
    assert!(IssuerKeys::certified(uri(ISSUER), &token_service(), many.clone()).is_ok());
    many.push(Replica::new(&kms.store, &roots, T0).certificate);
    assert_eq!(pin(many), PinError::TooMany);
}

#[test]
fn a_working_key_is_made_only_from_the_signers_own_certificate() {
    let kms = Kms::new();
    let roots = roots(&kms.store, KeyCustody::Evaluation);
    let replica = Replica::new(&kms.store, &roots, T0);
    let other = Replica::new(&kms.store, &roots, T0);
    let end = T0.plus(TWELVE_HOURS);
    let refused = |certificate: &CertifiedKey, service: &SpiffeId| {
        WorkingKey::certified(&replica.key, certificate, service).unwrap_err()
    };

    // Another replica's certificate.
    assert_eq!(
        refused(&other.certificate, &token_service()),
        SigningError::Certificate
    );
    // A certificate for the key, but of another class.
    let entries = certified(
        &kms.store,
        &roots,
        WorkingKeyClass::RevocationEntry,
        &replica.key.public_key(),
        &workload("revocation"),
        T0,
        end,
    );
    assert_eq!(
        refused(&entries, &workload("revocation")),
        SigningError::Certificate
    );
    // A token-signing certificate for the key, but for another workload.
    let elsewhere = certified(
        &kms.store,
        &roots,
        WorkingKeyClass::TokenSigning,
        &replica.key.public_key(),
        &workload("gateway"),
        T0,
        end,
    );
    assert_eq!(
        refused(&elsewhere, &token_service()),
        SigningError::Certificate
    );
    // The replica's own certificate, for a service that is not the one it
    // names.
    assert_eq!(
        refused(&replica.certificate, &workload("gateway")),
        SigningError::Certificate
    );
    // An Ed25519 key with its own token-signing certificate signs nothing.
    let ed25519 = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let its_own = certified(
        &kms.store,
        &roots,
        WorkingKeyClass::TokenSigning,
        &ed25519.public_key(),
        &token_service(),
        T0,
        end,
    );
    assert_eq!(
        WorkingKey::certified(&ed25519, &its_own, &token_service()).unwrap_err(),
        SigningError::WrongAlgorithm
    );
    // The replica's own certificate makes its working key, named by the
    // key's thumbprint.
    assert_eq!(replica.working().key_id(), &replica.key.key_id());
}

/// The specification renews a working key before the old one ends. A
/// verifier can pin the next certificate as soon as it is issued: the new
/// key's tokens are refused until its certificate starts, and the old key's
/// after its certificate ends.
#[test]
fn the_next_key_can_be_pinned_before_it_starts() {
    let kms = Kms::new();
    let roots = roots(&kms.store, KeyCustody::Evaluation);
    let current = Replica::new(&kms.store, &roots, T0);
    let six_hours = Duration::from_secs(6 * 60 * 60);
    let next_start = T0.plus(six_hours);
    let next_key = es256();
    let next_envelope = certificate(
        &kms.store,
        WorkingKeyClass::TokenSigning,
        &next_key.public_key(),
        &token_service(),
        next_start,
        next_start.plus(TWELVE_HOURS),
    );
    let next = verify_key_certificate(
        &next_envelope,
        &roots,
        WorkingKeyClass::TokenSigning,
        next_start,
    )
    .unwrap();
    let keys = pinned(&[&current.certificate, &next]);
    let before = next_start.minus(Duration::from_secs(60));

    // Before the new certificate starts, only the current key signs.
    let token = sign(&minted_at(before), &uri(ISSUER), &current.working()).unwrap();
    assert!(verify(&token, &keys, before).is_ok());
    let early = sign(
        &minted_at(before),
        &uri(ISSUER),
        &WorkingKey::uncertified(&next_key).unwrap(),
    )
    .unwrap();
    assert_eq!(
        verify(&early, &keys, before),
        Err(TokenError::KeyNotInForce)
    );

    // While both are in force, both sign.
    let overlap = next_start.plus(HOUR);
    let working = WorkingKey::certified(&next_key, &next, &token_service()).unwrap();
    for key in [&current.working(), &working] {
        let token = sign(&minted_at(overlap), &uri(ISSUER), key).unwrap();
        assert!(verify(&token, &keys, overlap).is_ok());
    }

    // After the current certificate ends, only the new key signs.
    let later = T0.plus(TWELVE_HOURS).plus(HOUR);
    assert_eq!(
        sign(&minted_at(later), &uri(ISSUER), &current.working()),
        Err(SigningError::KeyNotInForce)
    );
    let token = sign(&minted_at(later), &uri(ISSUER), &working).unwrap();
    assert!(verify(&token, &keys, later).is_ok());
}

// ---------------------------------------------------------------------------
// Custody
// ---------------------------------------------------------------------------

/// A token carries the custody of its key's whole chain: hardware only when
/// the key manager that certified the key attests hardware and the roots
/// file says hardware. A key pinned without a certificate is evaluation custody, on
/// which the platform refuses high-impact routes.
#[test]
fn a_token_carries_the_weakest_custody_of_its_keys_chain() {
    let kms = Kms::new();
    let module: Arc<dyn KeyManager> = Arc::new(Hardware(kms.store.clone()));
    let at = T0.plus(HOUR);
    let custody_of = |certifier: &Arc<dyn KeyManager>, declared: KeyCustody| {
        let roots = roots(certifier, declared);
        let replica = Replica::new(certifier, &roots, T0);
        let token = sign(&minted_at(at), &uri(ISSUER), &replica.working()).unwrap();
        verify(&token, &pinned(&[&replica.certificate]), at)
            .unwrap()
            .custody()
    };
    assert_eq!(
        custody_of(&module, KeyCustody::Hardware),
        KeyCustody::Hardware
    );
    assert!(KeyCustody::Hardware.permits_high_impact());
    assert_eq!(
        custody_of(&module, KeyCustody::Evaluation),
        KeyCustody::Evaluation
    );
    assert_eq!(
        custody_of(&kms.store, KeyCustody::Hardware),
        KeyCustody::Evaluation
    );
    assert_eq!(
        custody_of(&kms.store, KeyCustody::Evaluation),
        KeyCustody::Evaluation
    );

    // No certificate, no custody: a key pinned as it is never permits a
    // high-impact route, whatever holds it.
    let key = es256();
    let keys = IssuerKeys::uncertified(uri(ISSUER), [(key.key_id(), key.public_key())]).unwrap();
    let token = sign(
        &minted_at(at),
        &uri(ISSUER),
        &WorkingKey::uncertified(&key).unwrap(),
    )
    .unwrap();
    let verified = verify(&token, &keys, at).unwrap();
    assert_eq!(verified.custody(), KeyCustody::Evaluation);
    assert!(!verified.custody().permits_high_impact());
}

// ---------------------------------------------------------------------------
// The issuer and its readers agree
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// For any certificate window and any token near its edges, the Token
    /// Service signs the token exactly when a reader that pinned the key by
    /// that certificate accepts it at the token's own `iat`. The issuer never
    /// makes a token its readers refuse, and never refuses one they accept.
    #[test]
    fn the_issuer_signs_exactly_what_its_readers_accept(
        // Half the windows start or end on a whole second, where `iat` and
        // `exp` can meet them exactly.
        start_ms in prop_oneof![Just(0i64), Just(1_000), 0i64..3_000],
        length_ms in prop_oneof![(61i64..180).prop_map(|s| s * 1000), 61_000i64..180_000],
        iat_offset in -3i64..4,
        life in 1i64..=60,
        at_end in any::<bool>(),
    ) {
        let kms = Kms::new();
        let roots = roots(&kms.store, KeyCustody::Evaluation);
        let not_before = T0.plus(Duration::from_millis(start_ms.unsigned_abs()));
        let not_after = not_before.plus(Duration::from_millis(length_ms.unsigned_abs()));
        let key = es256();
        let certificate = certified(
            &kms.store,
            &roots,
            WorkingKeyClass::TokenSigning,
            &key.public_key(),
            &token_service(),
            not_before,
            not_after,
        );
        // A token near the start of the window, or ending near its end.
        let (iat, exp) = if at_end {
            let exp = not_after.as_secs() + iat_offset;
            (exp - life, exp)
        } else {
            let iat = not_before.as_secs() + iat_offset;
            (iat, iat + life)
        };
        let claims = claims(iat, exp);
        let working = WorkingKey::certified(&key, &certificate, &token_service()).unwrap();
        let signed = sign(&claims, &uri(ISSUER), &working);
        let token = sign(&claims, &uri(ISSUER), &WorkingKey::uncertified(&key).unwrap()).unwrap();
        let read = verify(&token, &pinned(&[&certificate]), UnixMillis::from_secs(iat));
        prop_assert_eq!(signed.is_ok(), read.is_ok(), "signed {:?}, read {:?}", signed, read);
        if let Err(refused) = signed {
            prop_assert_eq!(refused, SigningError::KeyNotInForce);
            prop_assert_eq!(read, Err(TokenError::KeyNotInForce));
        }
        // The window rule itself, computed here from the certificate.
        let inside = iat >= not_before.as_millis().div_euclid(1000)
            && exp * 1000 <= not_after.as_millis();
        prop_assert_eq!(inside, signed.is_ok());
    }
}
