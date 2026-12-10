//! Certified attenuator keys (ADR 0029, section 7). The issuer root, through
//! the Token Service, certifies each gateway's ES256 key to the gateway's
//! SPIFFE ID; a verifier pins the certificates it checked against its roots
//! in an `AttenuatorKeys` catalog and accepts a block only inside its key's
//! certificate. A key that may sign roots never signs a block, and the
//! reverse.
//!
//! The certificates here are issued by a software key store through
//! `tatarus_trust::issue_key_certificate` and checked by
//! `tatarus_trust::verify_key_certificate`, the path a deployment takes.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{
    BackendName, Jti, KeyCustody, KeyId, PodUid, ResourceUri, Sha256Digest, SpiffeId, Subject,
    TrustDomain, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::{
    AccessPolicy, KeyHandle, KeyManager, PublicKey, RootKeyClass, SignError, SignatureAlgorithm,
    Signer, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_token::{
    AllowedAttenuators, AttenuateError, AttenuationContext, AttenuationError, AttenuationRequest,
    AttenuationSigner, AttenuatorKeys, AudienceGrants, BLOCK_SEPARATOR, Confirmation,
    DelegationClaims, IssuerKeys, Listing, MemorySeenBlocks, PinError, Possession, Presentation,
    RevocationView, Scope, TokenError, TreeCeiling, VerifiedAttenuated, WorkingKey, attenuate,
    sign, verify_attenuated,
};
use tatarus_trust::{
    CertificateRequest, CertifiedKey, TrustRoot, TrustRoots, TrustRootsDocument, WorkingKeyClass,
    issue_key_certificate, verify_key_certificate,
};
use tempfile::TempDir;

const ISSUER: &str = "https://tokens.tatarusgate.example";
const DOMAIN: &str = "prod.corp.example";
const COORDINATOR_AUD: &str = "https://finops-coordinator.agents.corp.example/a2a";
const RECONCILER_AUD: &str = "https://reconciliation.agents.corp.example/a2a";
/// The base of every test's clock, on a whole second.
const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const HOUR: Duration = Duration::from_secs(60 * 60);
const TWELVE_HOURS: Duration = Duration::from_secs(12 * 60 * 60);

fn uri(s: &str) -> ResourceUri {
    ResourceUri::parse(s).unwrap()
}

fn workload(sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{sa}")).unwrap()
}

fn token_service() -> SpiffeId {
    workload("token-service")
}

fn es256() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Es256).unwrap()
}

/// A key manager: a software key store in a temporary directory.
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

    /// The issuer and revocation roots, in force from a day before [`T0`]
    /// for 100 days.
    fn roots(&self) -> TrustRoots {
        let root = |class| TrustRoot {
            class,
            key: self.store.root_public_key(class).unwrap(),
            not_before: T0.minus(Duration::from_secs(24 * 60 * 60)),
            not_after: T0.plus(Duration::from_secs(100 * 24 * 60 * 60)),
        };
        let document = TrustRootsDocument::new(
            TrustDomain::parse(DOMAIN).unwrap(),
            1,
            KeyCustody::Evaluation,
            vec![root(RootKeyClass::Issuer), root(RootKeyClass::Revocation)],
            Vec::new(),
        );
        let bytes = document.to_canonical_bytes().unwrap();
        TrustRoots::load(&bytes, &sha256(&bytes)).unwrap()
    }

    /// A certificate for `key` of `class`, naming `subject`, valid from
    /// `not_before` until `not_after`, as a verifier holds it once it has
    /// checked it against its roots.
    fn certify(
        &self,
        class: WorkingKeyClass,
        key: &PublicKey,
        subject: &SpiffeId,
        not_before: UnixMillis,
        not_after: UnixMillis,
    ) -> CertifiedKey {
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
        let keys = KeyHandle::bind(self.store.clone(), caller);
        let custody = keys
            .attest_custody(root, T0.plus(Duration::from_secs(100 * 24 * 60 * 60)))
            .unwrap();
        let roots = self.roots();
        let envelope = issue_key_certificate(&keys, root, &custody, &roots, request).unwrap();
        verify_key_certificate(&envelope, &roots, class, not_before).unwrap()
    }
}

/// A gateway's key, with the certificate it holds for it, if any.
struct Gateway<'a> {
    id: SpiffeId,
    key: &'a SigningKey,
    certificate: Option<CertifiedKey>,
}

impl Signer for Gateway<'_> {
    fn algorithm(&self) -> SignatureAlgorithm {
        Signer::algorithm(self.key)
    }

    fn key_id(&self) -> KeyId {
        Signer::key_id(self.key)
    }

    fn public_key(&self) -> PublicKey {
        Signer::public_key(self.key)
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        Signer::sign(self.key, message)
    }
}

impl AttenuationSigner for Gateway<'_> {
    fn attenuator(&self) -> &SpiffeId {
        &self.id
    }

    fn certificate(&self) -> Option<&CertifiedKey> {
        self.certificate.as_ref()
    }
}

struct NothingRevoked;

impl RevocationView for NothingRevoked {
    fn tree(&self, _txn: &Txn, _sub: &Subject) -> Listing {
        Listing::Clear
    }

    fn attenuator(&self, _attenuator: &SpiffeId, _key_id: &KeyId) -> Listing {
        Listing::Clear
    }
}

/// A Token Service replica and a coordinator gateway, each with a key the
/// issuer root certified, and a verifier that pins both by certificate.
struct Deployment {
    replica: SigningKey,
    replica_certificate: CertifiedKey,
    gateway_id: SpiffeId,
    gateway_key: SigningKey,
    gateway_certificate: CertifiedKey,
    issuer_keys: IssuerKeys,
    attenuator_keys: AttenuatorKeys,
    allowed: AllowedAttenuators,
    seen: MemorySeenBlocks,
    ceiling: TreeCeiling,
    grants: AudienceGrants,
}

impl Deployment {
    /// The gateway's certificate is valid for `gateway_window` from [`T0`].
    fn new(kms: &Kms, gateway_window: Duration) -> Self {
        let replica = es256();
        let replica_certificate = kms.certify(
            WorkingKeyClass::TokenSigning,
            &replica.public_key(),
            &token_service(),
            T0,
            T0.plus(TWELVE_HOURS),
        );
        let id = workload("coordinator-gateway");
        let key = es256();
        let gateway_certificate = kms.certify(
            WorkingKeyClass::TokenSigning,
            &key.public_key(),
            &id,
            T0,
            T0.plus(gateway_window),
        );
        let issuer_keys =
            IssuerKeys::certified(uri(ISSUER), &token_service(), [replica_certificate.clone()])
                .unwrap();
        let attenuator_keys =
            AttenuatorKeys::certified(&token_service(), [gateway_certificate.clone()]).unwrap();
        let allowed = AllowedAttenuators::new([(uri(COORDINATOR_AUD), id.clone())]);
        Self {
            replica,
            replica_certificate,
            gateway_id: id,
            gateway_key: key,
            gateway_certificate,
            issuer_keys,
            attenuator_keys,
            allowed,
            seen: MemorySeenBlocks::new(64),
            ceiling: tree_ceiling(),
            grants: AudienceGrants::new([(
                uri(COORDINATOR_AUD),
                uri(RECONCILER_AUD),
                Scope::parse("agent:invoke").unwrap(),
            )]),
        }
    }

    /// The gateway's key with `certificate`.
    fn gateway_with(&self, certificate: Option<CertifiedKey>) -> Gateway<'_> {
        Gateway {
            id: self.gateway_id.clone(),
            key: &self.gateway_key,
            certificate,
        }
    }

    /// The gateway's key as the gateway signs with it: with its certificate.
    fn gateway(&self) -> Gateway<'_> {
        self.gateway_with(Some(self.gateway_certificate.clone()))
    }

    /// `wire` presented to the audience it is for by a presenter that holds
    /// every key the tokens here bind: the reconciler for a chain with a
    /// block, every block here being for it, and the coordinator for the
    /// root alone.
    fn verify(&self, wire: &str, now: UnixMillis) -> Result<VerifiedAttenuated, AttenuationError> {
        let ctx = AttenuationContext {
            issuer_keys: &self.issuer_keys,
            attenuator_keys: &self.attenuator_keys,
            allowed: &self.allowed,
            revocation: &NothingRevoked,
            seen: &self.seen,
            root_lineage: None,
            root_calls: 10,
            ceiling: Some(&self.ceiling),
            grants: &self.grants,
        };
        let audience = if wire.contains(BLOCK_SEPARATOR) {
            uri(RECONCILER_AUD)
        } else {
            uri(COORDINATOR_AUD)
        };
        let holder = |_: &Confirmation| Possession::Proven;
        let presentation = Presentation {
            audience: &audience,
            possession: &holder,
        };
        verify_attenuated(wire, &ctx, &presentation, now)
    }

    /// A root token for the coordinator issued at `iat`, signed by the
    /// replica with its certified key.
    fn root(&self, iat: UnixMillis) -> String {
        let claims = DelegationClaims {
            iss: uri(ISSUER),
            sub: Subject::User(UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap()),
            client_id: BackendName::parse("edge-gateway").unwrap(),
            aud: uri(COORDINATOR_AUD),
            iat: iat.as_secs(),
            exp: iat.as_secs() + 60,
            jti: Jti::parse("5a0c9e14-2b7f-4d63-8e1a-3f6b2c9d8e70").unwrap(),
            txn: Txn::parse("del-99481a0c-3e12-4b77-88c1-0029a8f71c44").unwrap(),
            scope: Scope::parse("agent:invoke erp:read").unwrap(),
            hops_left: 2,
            pod_uid: PodUid::parse("edge-gateway-pod-01").unwrap(),
            cnf: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([0x11; 32])),
            act: None,
            approval: None,
            ceiling: Some(tree_ceiling().digest()),
        };
        let working =
            WorkingKey::certified(&self.replica, &self.replica_certificate, &token_service())
                .unwrap();
        sign(&claims, &uri(ISSUER), &working).unwrap()
    }
}

/// What the tree may reach: the coordinator and the reconciler.
fn tree_ceiling() -> TreeCeiling {
    TreeCeiling::new(BTreeMap::from([
        (
            uri(COORDINATOR_AUD),
            Scope::parse("agent:invoke erp:read").unwrap(),
        ),
        (uri(RECONCILER_AUD), Scope::parse("agent:invoke").unwrap()),
    ]))
    .unwrap()
}

fn request(lifetime: Duration) -> AttenuationRequest {
    AttenuationRequest {
        audience: uri(RECONCILER_AUD),
        scope: Scope::parse("agent:invoke").unwrap(),
        cnf: Confirmation::DpopThumbprint(Sha256Digest::from_bytes([0x22; 32])),
        calls_left: 9,
        jti: Jti::parse("011f2e3d-4c5b-4a69-8877-665544332211").unwrap(),
        lifetime: Some(lifetime),
    }
}

/// A gateway whose key the issuer root certified to its SPIFFE ID signs a
/// block that a verifier pinning that certificate accepts, with the custody
/// of the weakest key in the chain.
#[test]
fn a_certified_gateway_key_attenuates_and_its_block_verifies() {
    let kms = Kms::new();
    let deployment = Deployment::new(&kms, TWELVE_HOURS);
    let at = T0.plus(HOUR);
    let parent = deployment.verify(&deployment.root(at), at).unwrap();
    let hop = attenuate(
        &parent,
        &request(Duration::from_secs(30)),
        &deployment.gateway(),
        at,
    )
    .unwrap();
    let verified = deployment
        .verify(&hop.token.to_wire(), at.plus(Duration::from_secs(1)))
        .unwrap();
    assert_eq!(verified.effective().aud, uri(RECONCILER_AUD));
    assert_eq!(
        verified.blocks()[0].key_id(),
        &deployment.gateway_key.key_id()
    );
    assert_eq!(verified.blocks()[0].custody(), KeyCustody::Evaluation);
    assert_eq!(verified.custody(), KeyCustody::Evaluation);
    assert_eq!(verified.records(), vec![hop.record]);
}

/// The two catalogs keep the two roles apart: a Token Service key is refused
/// as an attenuator's, a gateway's key is refused as the issuer's, and a
/// key certified for another class is refused as either.
#[test]
fn a_key_certified_for_one_role_is_refused_in_the_other() {
    let kms = Kms::new();
    let deployment = Deployment::new(&kms, TWELVE_HOURS);
    let gateway_certificate = deployment.gateway_certificate.clone();

    assert_eq!(
        AttenuatorKeys::certified(&token_service(), [deployment.replica_certificate.clone()])
            .unwrap_err(),
        PinError::WrongSubject
    );
    assert_eq!(
        IssuerKeys::certified(uri(ISSUER), &token_service(), [gateway_certificate.clone()])
            .unwrap_err(),
        PinError::WrongSubject
    );
    let revocation_key = es256();
    let revocation = kms.certify(
        WorkingKeyClass::RevocationEntry,
        &revocation_key.public_key(),
        &deployment.gateway_id,
        T0,
        T0.plus(TWELVE_HOURS),
    );
    assert_eq!(
        AttenuatorKeys::certified(&token_service(), [revocation]).unwrap_err(),
        PinError::WrongClass
    );
    assert_eq!(
        AttenuatorKeys::certified(&token_service(), []).unwrap_err(),
        PinError::Empty
    );
    assert_eq!(
        AttenuatorKeys::certified(
            &token_service(),
            [gateway_certificate.clone(), gateway_certificate]
        )
        .unwrap_err(),
        PinError::DuplicateKey
    );

    // A root signed with the gateway's certified key is no root.
    let at = T0.plus(HOUR);
    let claims_from = deployment.root(at);
    let payload = claims_from.split('.').nth(1).unwrap();
    let claims =
        DelegationClaims::from_json(&tatarus_crypto::b64url_decode_strict(payload).unwrap())
            .unwrap();
    let forged = sign(
        &claims,
        &uri(ISSUER),
        &WorkingKey::uncertified(&deployment.gateway_key).unwrap(),
    )
    .unwrap();
    assert_eq!(
        deployment.verify(&forged, at).unwrap_err(),
        AttenuationError::Root(TokenError::UnknownKey)
    );
}

/// A gateway signs no block that outlives its key's certificate, and a
/// verifier refuses one a gateway signs anyway.
#[test]
fn a_block_outside_its_keys_certificate_is_refused() {
    let kms = Kms::new();
    let deployment = Deployment::new(&kms, HOUR);
    let at = T0.plus(HOUR).minus(Duration::from_secs(20));
    let parent = deployment.verify(&deployment.root(at), at).unwrap();
    let now = at.plus(Duration::from_secs(10));

    let refused = attenuate(
        &parent,
        &request(Duration::from_secs(30)),
        &deployment.gateway(),
        now,
    )
    .unwrap_err();
    assert_eq!(refused, AttenuateError::KeyNotInForce);
    assert!(refused.is_dependency_failure());

    // The same key with no regard to its certificate.
    let stolen = deployment.gateway_with(None);
    let outliving = attenuate(&parent, &request(Duration::from_secs(30)), &stolen, now).unwrap();
    assert_eq!(
        deployment
            .verify(&outliving.token.to_wire(), now)
            .unwrap_err(),
        AttenuationError::KeyNotInForce
    );

    // A block that ends with the certificate is accepted.
    let inside = attenuate(
        &parent,
        &request(Duration::from_secs(10)),
        &deployment.gateway(),
        now,
    )
    .unwrap();
    deployment.verify(&inside.token.to_wire(), now).unwrap();
}

/// A gateway signs only with the certificate of its own key, for its own
/// identity, of the token-signing class.
#[test]
fn a_signer_with_a_certificate_not_its_own_is_refused() {
    let kms = Kms::new();
    let deployment = Deployment::new(&kms, TWELVE_HOURS);
    let at = T0.plus(HOUR);
    let parent = deployment.verify(&deployment.root(at), at).unwrap();

    let other_key = es256();
    let certificates = [
        // Another identity's certificate for this key.
        kms.certify(
            WorkingKeyClass::TokenSigning,
            &deployment.gateway_key.public_key(),
            &workload("reconciler-gateway"),
            T0,
            T0.plus(TWELVE_HOURS),
        ),
        // This identity's certificate for another key.
        kms.certify(
            WorkingKeyClass::TokenSigning,
            &other_key.public_key(),
            &deployment.gateway_id,
            T0,
            T0.plus(TWELVE_HOURS),
        ),
        // A certificate of another class.
        kms.certify(
            WorkingKeyClass::RevocationEntry,
            &deployment.gateway_key.public_key(),
            &deployment.gateway_id,
            T0,
            T0.plus(TWELVE_HOURS),
        ),
    ];
    for certificate in certificates {
        let signer = deployment.gateway_with(Some(certificate));
        assert_eq!(
            attenuate(&parent, &request(Duration::from_secs(30)), &signer, at),
            Err(AttenuateError::Certificate)
        );
    }
    // Its own certificate signs.
    attenuate(
        &parent,
        &request(Duration::from_secs(30)),
        &deployment.gateway(),
        at,
    )
    .unwrap();
}
