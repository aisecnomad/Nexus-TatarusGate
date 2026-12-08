//! `CC-SWARM-036`: the Token Service holds a dispatch intent only when the Receipt WAL's reader
//! verified it. The intent is the request a mint under cumulative limits is checked against, so
//! it must be one an enforcement point signed, and not a value a caller made.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{DOMAIN, Phase1World, T0, spiffe};
use tatarus_core::{
    BackendName, Clock, KeyCustody, ManualClock, Namespace, OperationId, ResourceUri, Sha256Digest,
    SpiffeId, Subject, ToolName, TrustDomain, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
    SignatureAlgorithm, Signer, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_token_service::{IntentRegistration, MintError, TokenService};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, TrustRoot, TrustRoots, TrustRootsDocument,
    WorkingKeyClass, issue_key_certificate, issue_node_certificate,
};
use tatarus_wal::reconcile::{Attested, VerifiedRecords};
use tatarus_wal::statement::{BundleVersions, DispatchIntent};
use tatarus_wal::{NodeSigner, Statement, StatementKind, UnverifiedRecord, WalAccess};

const HOUR: Duration = Duration::from_secs(60 * 60);
const MINUTE: Duration = Duration::from_secs(60);

/// The enforcement point that the Receipt WAL lets write dispatch intents.
fn engine() -> SpiffeId {
    spiffe("gateway", "engine")
}

/// The Receipt WAL's grants: the engine writes intents, and nobody else does.
fn grants() -> WalAccess {
    WalAccess::new().allow_writer(engine(), [StatementKind::DispatchIntent])
}

fn op(n: u8) -> OperationId {
    OperationId::parse(&format!("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a{n:04x}")).unwrap()
}

/// An intent for operation `n` written at `time`, whose call must end a minute later.
fn intent(node: &SpiffeId, n: u8, time: UnixMillis) -> DispatchIntent {
    let platform = Namespace::parse("platform").unwrap();
    DispatchIntent {
        operation_id: op(n),
        node: node.clone(),
        time,
        txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001").unwrap(),
        sub: Subject::User(UserHandle::from_bytes([7; 8])),
        actor: spiffe("finance", "specialist-agent"),
        backend: BackendName::parse("payments-mcp").unwrap(),
        tool: ToolName::parse("refund.create").unwrap(),
        target: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
        request_digest: Sha256Digest::from_bytes([n; 32]),
        idempotency_key_digest: None,
        tool_pin: Sha256Digest::from_bytes([50; 32]),
        registry_version: 3,
        policy_bundle_versions: BundleVersions::new(std::iter::once((platform, 4)).collect())
            .unwrap(),
        revocation_seq: 12,
        call_deadline: time.plus(MINUTE),
        high_impact: true,
        approval_h: None,
    }
}

/// A key manager that holds the keys of a software store and says its custody is hardware.
/// A node audit key signs for the Receipt WAL only under roots held in hardware, and only a
/// test can build this: the software store reports evaluation custody.
struct HardwareManager<'a>(&'a SoftwareKeyStore);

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

/// The Receipt WAL's side: the roots its readers pin, and the enrolment key that certifies node
/// audit keys.
struct Wal {
    roots: TrustRoots,
    enrolment_key: SigningKey,
    enrolment_cert: Envelope,
}

impl Wal {
    fn new(world: &Phase1World) -> Self {
        let manager = HardwareManager(&world.km);
        let roots: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: manager.root_public_key(class).unwrap(),
                not_before: T0,
                not_after: T0.plus(HOUR.saturating_mul(24)),
            })
            .collect();
        let document = TrustRootsDocument::new(
            TrustDomain::parse(DOMAIN).unwrap(),
            1,
            KeyCustody::Hardware,
            roots,
            Vec::new(),
        );
        let bytes = document.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();

        let enrolment = spiffe("tatarus-system", "enrolment");
        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_cert = issue_key_certificate(
            &manager,
            RootKeyClass::Enrolment,
            &enrolment,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: enrolment.clone(),
                pod_uid: None,
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        Self {
            roots,
            enrolment_key,
            enrolment_cert,
        }
    }

    /// Signs `statement` with a node audit key certified for `node`, verifies the record as a
    /// reader of the Receipt WAL does, and sorts it under the WAL's grants: the intents that
    /// may be given to the Token Service, and the records the reader refused.
    fn read(
        &self,
        node: &SpiffeId,
        statement: DispatchIntent,
    ) -> (Vec<Attested<DispatchIntent>>, Vec<UnverifiedRecord>) {
        let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
        let chain = issue_node_certificate(
            &self.enrolment_key,
            &self.enrolment_cert,
            NodeCertificateRequest {
                key: key.public_key(),
                subject: node.clone(),
                pod_uid: None,
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(HOUR.saturating_mul(9)),
            },
        )
        .unwrap();
        let at = T0.plus(MINUTE);
        let signer: Arc<dyn Signer> = key;
        let clock: &dyn Clock = &ManualClock::new(at);
        let record = NodeSigner::new(signer, chain.clone(), &self.roots, at)
            .unwrap()
            .sign(&Statement::Intent(statement), clock)
            .unwrap();
        let verified = record.verify_with_chain(&chain, &self.roots, at).unwrap();
        let (sorted, refused) = VerifiedRecords::from_verified([verified], &grants());
        (sorted.intents, refused)
    }
}

/// The one intent the reader kept.
fn attested(world: &Phase1World, statement: DispatchIntent) -> Attested<DispatchIntent> {
    let (mut intents, refused) = Wal::new(world).read(&engine(), statement);
    assert!(refused.is_empty(), "the reader refused: {refused:?}");
    assert_eq!(intents.len(), 1);
    intents.remove(0)
}

fn held(svc: &TokenService) -> usize {
    svc.store_size().intents
}

#[test]
fn an_intent_an_enforcement_point_signed_is_held() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);

    let read = attested(&world, intent(&engine(), 1, now));
    assert_eq!(
        svc.register_durable_intent(&read, now),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(held(&svc), 1);
}

/// What the function takes exists only for a record the reader kept. A workload with a good
/// node audit key and no grant to write intents signs one: the record verifies, the reader
/// refuses it, and there is nothing to give the Token Service.
#[test]
fn an_intent_from_a_workload_that_may_not_write_intents_never_reaches_the_service() {
    let world = Phase1World::new();
    let agent = spiffe("finance", "specialist-agent");
    let now = T0.plus(MINUTE);

    let (intents, refused) = Wal::new(&world).read(&agent, intent(&agent, 1, now));
    assert!(intents.is_empty());
    assert_eq!(refused.len(), 1);
}

#[test]
fn the_first_intent_for_an_operation_is_the_one_held() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);
    let first = intent(&engine(), 1, now);

    assert_eq!(
        svc.register_durable_intent(&attested(&world, first.clone()), now),
        Ok(IntentRegistration::Stored)
    );
    // A reader that meets the record again, or the same intent signed again, changes nothing.
    assert_eq!(
        svc.register_durable_intent(&attested(&world, first.clone()), now),
        Ok(IntentRegistration::AlreadyHeld)
    );

    // A second intent for the operation, for another request, does not take the first one's
    // place: a mint stays checked against the request that was written first.
    let other_request = DispatchIntent {
        request_digest: Sha256Digest::from_bytes([99; 32]),
        ..first.clone()
    };
    assert_eq!(
        svc.register_durable_intent(&attested(&world, other_request), now),
        Err(MintError::ConflictingIntent(op(1)))
    );
    // Nor does one for another tree, user, caller or target, or one that is not high-impact.
    let other_tree = DispatchIntent {
        txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0002").unwrap(),
        ..first.clone()
    };
    let not_high_impact = DispatchIntent {
        high_impact: false,
        ..first.clone()
    };
    for other in [other_tree, not_high_impact] {
        assert_eq!(
            svc.register_durable_intent(&attested(&world, other), now),
            Err(MintError::ConflictingIntent(op(1)))
        );
    }
    assert_eq!(held(&svc), 1);
    assert_eq!(
        svc.register_durable_intent(&attested(&world, first), now),
        Ok(IntentRegistration::AlreadyHeld)
    );
}

#[test]
fn an_intent_is_held_until_its_call_must_have_ended() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);

    // Two intents whose calls end a minute from now, and one that ends a minute after that.
    for n in [1, 2] {
        let read = attested(&world, intent(&engine(), n, now));
        assert_eq!(
            svc.register_durable_intent(&read, now),
            Ok(IntentRegistration::Stored)
        );
    }
    let later = attested(&world, intent(&engine(), 3, now.plus(MINUTE)));
    assert_eq!(
        svc.register_durable_intent(&later, now),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(held(&svc), 3);

    // An intent whose deadline has passed is not held: nothing may be minted for it. Offering
    // it drops the two whose deadline has passed too, and keeps the one still in flight.
    let deadline = now.plus(MINUTE);
    let stale = attested(&world, intent(&engine(), 4, now.minus(MINUTE)));
    assert_eq!(
        svc.register_durable_intent(&stale, deadline),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 1);
    assert_eq!(
        svc.register_durable_intent(&later, deadline),
        Ok(IntentRegistration::AlreadyHeld)
    );

    // A dropped intent is gone for good: its operation's deadline has passed, so the same
    // record offered again is not held either.
    let again = attested(&world, intent(&engine(), 1, now));
    assert_eq!(
        svc.register_durable_intent(&again, deadline),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 1);
}
