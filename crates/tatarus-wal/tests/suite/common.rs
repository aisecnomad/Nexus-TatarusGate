//! Shared scaffolding: a certificate authority for node audit keys, builders
//! for each kind of statement, and signing helpers.
//!
//! Everything runs against a manual clock fixed at [`NOW`], so no test
//! depends on the date.

use std::sync::Arc;
use std::time::Duration;

use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{
    BackendName, Clock, Jti, KeyCustody, ManualClock, OperationId, Outcome, PersonId, PodUid,
    ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject, TicketId, ToolName, TrustDomain, Txn,
    UnixMillis, UserHandle,
};
use tatarus_crypto::{
    AccessPolicy, CustodyAttestation, DerivationMaster, KeyHandle, KeyManager, KeyManagerError,
    PublicKey, RootKeyClass, Secret, SignatureAlgorithm, Signer, SigningKey, SoftwareKeyStore,
    dsse, sha256,
};
use tatarus_trust::{
    CertificateRequest, CustodyAttestationRef, KeyCertificate, NodeCertificateRequest, NodeChain,
    TrustRoot, TrustRoots, TrustRootsDocument, WorkingKeyClass, issue_key_certificate,
    issue_node_certificate, payload_type,
};
use tatarus_wal::reconcile::VerifiedRecords;
use tatarus_wal::statement::{
    ApprovalUse, Approver, Approvers, BackendReference, BundleVersions, DispatchIntent,
    DispatchOutcome, MintKind, MintRecord, Resolution, RevocationAccepted, RevocationTarget,
    Scopes,
};
use tatarus_wal::{
    NodeSigner, Statement, StatementKind, UnverifiedRecord, VerifiedRecord, WalAccess, WalRecord,
};
use tempfile::TempDir;

/// The time every test starts at, as milliseconds since the epoch.
pub(crate) const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
/// A long wait that no test is meant to reach: a test that does has hung.
pub(crate) const PATIENCE: Duration = Duration::from_secs(20);

pub(crate) const DOMAIN: &str = "dev.example";

pub(crate) fn trust_domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}

pub(crate) fn spiffe(namespace: &str, account: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{namespace}/sa/{account}")).unwrap()
}

/// The workload of the node that writes intents and outcomes.
pub(crate) fn engine() -> SpiffeId {
    spiffe("gateway", "engine")
}

/// The workload of the Token Service.
pub(crate) fn token_service() -> SpiffeId {
    spiffe("tatarus-system", "token-service")
}

/// The workload of the Revocation service.
pub(crate) fn revocation_service() -> SpiffeId {
    spiffe("tatarus-system", "revocation")
}

/// The workload through which a person's decision on an unknown outcome is
/// recorded.
pub(crate) fn resolver() -> SpiffeId {
    spiffe("tatarus-system", "resolver")
}

/// Which workload may write which kind of statement: the grants the replicas
/// and the readers of these tests are configured with.
pub(crate) fn writers() -> WalAccess {
    WalAccess::new()
        .allow_writer(
            engine(),
            [
                StatementKind::DispatchIntent,
                StatementKind::DispatchOutcome,
            ],
        )
        .allow_writer(
            token_service(),
            [StatementKind::MintRecord, StatementKind::ApprovalUse],
        )
        .allow_writer(revocation_service(), [StatementKind::RevocationAccepted])
        .allow_resolver(resolver())
}

pub(crate) fn pod(n: u8) -> PodUid {
    PodUid::parse(&format!("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c{n:02}")).unwrap()
}

pub(crate) fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(NOW))
}

// ---- A key manager that says it holds keys in hardware --------------------

/// A stand-in for a hardware module: it holds the same keys as a software
/// store and says its custody is hardware. Only tests can build one: the
/// software store reports and attests evaluation custody and cannot be
/// configured to say otherwise.
///
/// It leaves `attest_custody` to the trait default, which signs a hardware
/// attestation with the root it holds, as a module would. The issuer of the
/// enrolment certificate verifies that attestation under the pinned roots
/// before it writes hardware custody.
struct HardwareManager(Arc<SoftwareKeyStore>);

impl KeyManager for HardwareManager {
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

fn access_policy() -> AccessPolicy {
    let named = |name: &str| spiffe("tatarus-system", name);
    AccessPolicy {
        issuer: named("issuer"),
        revocation: named("revocation"),
        freshness: named("freshness"),
        enrolment: named("enrolment"),
        ledger_checkpoint: named("ledger"),
        agent_card: named("registry"),
        argument_hash: named("gateway-hash"),
        session_seal: named("gateway-session"),
        approval_code: named("approvals"),
        subject_map: named("subject-map"),
    }
}

// ---- The authority --------------------------------------------------------

/// A certificate authority for node audit keys: pinned roots, an enrolment
/// signing key and its certificate.
pub(crate) struct Pki {
    _dir: TempDir,
    pub(crate) roots: Arc<TrustRoots>,
    /// The software store behind the key manager, which attests evaluation
    /// custody with the same roots whatever the manager in front says.
    store: Arc<SoftwareKeyStore>,
    /// The enrolment workload's handle on the key manager.
    enrolment: KeyHandle,
    enrolment_key: SigningKey,
    enrolment_cert: dsse::Envelope,
    /// The key manager's attestation of the enrolment root's custody, as
    /// the enrolment workload obtained it, valid for a day after [`NOW`]. The
    /// enrolment certificate was issued on it and names it, and every chain
    /// this authority hands out carries it.
    pub(crate) custody_attestation: CustodyAttestation,
}

/// A node: its audit key and the chain that certifies it.
pub(crate) struct Node {
    pub(crate) key: Arc<SigningKey>,
    pub(crate) chain: NodeChain,
}

impl Pki {
    /// An authority whose key manager reports and attests `custody`
    /// (hardware or evaluation).
    pub(crate) fn new(custody: KeyCustody) -> Self {
        let dir = TempDir::new().unwrap();
        let policy = access_policy();
        let store =
            Arc::new(SoftwareKeyStore::create(&dir.path().join("keys"), policy.clone()).unwrap());
        let manager: Arc<dyn KeyManager> = match custody {
            KeyCustody::Hardware => Arc::new(HardwareManager(store.clone())),
            _ => store.clone(),
        };
        // The enrolment workload's handle, bound once as its process would.
        let enrolment = KeyHandle::bind(manager, policy.enrolment.clone());
        let day = Duration::from_secs(24 * 60 * 60);
        let roots: Vec<TrustRoot> = [
            RootKeyClass::Issuer,
            RootKeyClass::Revocation,
            RootKeyClass::Freshness,
            RootKeyClass::Enrolment,
        ]
        .into_iter()
        .map(|class| TrustRoot {
            class,
            key: enrolment.root_public_key(class).unwrap(),
            not_before: NOW.minus(day),
            not_after: NOW.plus(day.saturating_mul(100)),
        })
        .collect();
        let document = TrustRootsDocument::new(trust_domain(), 1, custody, roots, Vec::new());
        let bytes = document.to_canonical_bytes().unwrap();
        let roots = Arc::new(TrustRoots::load(&bytes, &sha256(&bytes)).unwrap());

        let hour = Duration::from_secs(60 * 60);
        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let custody_attestation = enrolment
            .attest_custody(RootKeyClass::Enrolment, NOW.plus(day))
            .unwrap();
        let enrolment_cert = issue_key_certificate(
            &enrolment,
            RootKeyClass::Enrolment,
            &custody_attestation,
            &roots,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: spiffe("tatarus-system", "enrolment"),
                pod_uid: None,
                issued_at: NOW.minus(hour.saturating_mul(2)),
                not_before: NOW.minus(hour.saturating_mul(2)),
                not_after: NOW.plus(hour.saturating_mul(10)),
            },
        )
        .unwrap();
        Self {
            _dir: dir,
            roots,
            store,
            enrolment,
            enrolment_key,
            enrolment_cert,
            custody_attestation,
        }
    }

    /// Another attestation of the enrolment root's custody, genuine and
    /// signed as the first was, valid until `not_after`.
    pub(crate) fn attest_enrolment_root(&self, not_after: UnixMillis) -> CustodyAttestation {
        self.enrolment
            .attest_custody(RootKeyClass::Enrolment, not_after)
            .unwrap()
    }

    /// The software store's own attestation of the enrolment root, which
    /// says evaluation and is signed by the pinned enrolment root.
    pub(crate) fn evaluation_attestation(&self) -> CustodyAttestation {
        let caller = self.enrolment.caller();
        let attestation = self
            .store
            .attest_custody(RootKeyClass::Enrolment, caller, NOW.plus(HOUR))
            .unwrap();
        assert_eq!(attestation.custody, KeyCustody::Evaluation);
        attestation
    }

    /// A node of `subject` under an enrolment certificate that the pinned
    /// enrolment root signed and that names `named` as the attestation of
    /// its hardware custody, whatever `named` says: what a careless or
    /// compromised issuer could write. The chain carries `carried`.
    pub(crate) fn node_naming(
        &self,
        subject: &SpiffeId,
        named: &CustodyAttestation,
        carried: Option<CustodyAttestation>,
    ) -> Node {
        let mut cert: KeyCertificate =
            parse_as(&self.enrolment_cert.payload, &Limits::DEFAULT).unwrap();
        cert.custody = KeyCustody::Hardware;
        cert.custody_attestation = Some(CustodyAttestationRef::of(named).unwrap());
        let signer = self.enrolment.root_signer(RootKeyClass::Enrolment).unwrap();
        let enrolment_cert = dsse::sign(
            payload_type::KEY_CERTIFICATE,
            &canonical_bytes_of(&cert).unwrap(),
            &[&signer],
        )
        .unwrap();
        let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
        let mut chain = issue_node_certificate(
            &self.enrolment_key,
            &enrolment_cert,
            NodeCertificateRequest {
                key: key.public_key(),
                subject: subject.clone(),
                pod_uid: None,
                issued_at: NOW.minus(HOUR),
                not_before: NOW.minus(HOUR),
                not_after: NOW.plus(HOUR.saturating_mul(9)),
            },
        )
        .unwrap();
        chain.custody_attestation = carried;
        Node { key, chain }
    }

    /// A node of `subject` whose chain carries `carried` in place of the
    /// attestation its enrolment certificate names.
    pub(crate) fn node_carrying(
        &self,
        subject: &SpiffeId,
        carried: Option<CustodyAttestation>,
    ) -> Node {
        let mut node = self.node(subject);
        node.chain.custody_attestation = carried;
        node
    }

    /// A node audit key for `subject`, valid from an hour before [`NOW`] for
    /// ten hours.
    pub(crate) fn node(&self, subject: &SpiffeId) -> Node {
        self.node_with(
            subject,
            None,
            NOW.minus(HOUR),
            NOW.plus(HOUR.saturating_mul(9)),
        )
    }

    /// A node audit key with an explicit pod instance and window.
    pub(crate) fn node_with(
        &self,
        subject: &SpiffeId,
        pod_uid: Option<PodUid>,
        not_before: UnixMillis,
        not_after: UnixMillis,
    ) -> Node {
        let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
        self.node_for_key(key, subject, pod_uid, not_before, not_after)
    }

    /// A chain for a key the caller made, which may be of any algorithm.
    pub(crate) fn node_for_key(
        &self,
        key: Arc<SigningKey>,
        subject: &SpiffeId,
        pod_uid: Option<PodUid>,
        not_before: UnixMillis,
        not_after: UnixMillis,
    ) -> Node {
        let chain = issue_node_certificate(
            &self.enrolment_key,
            &self.enrolment_cert,
            NodeCertificateRequest {
                key: key.public_key(),
                subject: subject.clone(),
                pod_uid,
                issued_at: NOW.minus(HOUR),
                not_before,
                not_after,
            },
        )
        .unwrap()
        .with_custody_attestation(self.custody_attestation.clone());
        Node { key, chain }
    }

    /// The key certified by the enrolment certificate, which is not a node
    /// audit key.
    pub(crate) fn enrolment_certified(&self) -> tatarus_trust::CertifiedKey {
        tatarus_trust::verify_key_certificate(
            &self.enrolment_cert,
            &self.roots,
            WorkingKeyClass::EnrolmentSigning,
            NOW,
        )
        .unwrap()
    }

    /// The signer a node uses to write records.
    pub(crate) fn signer(&self, node: &Node) -> NodeSigner {
        let key: Arc<dyn Signer> = node.key.clone();
        NodeSigner::new(key, node.chain.clone(), &self.roots, NOW).unwrap()
    }

    /// Signs `statement` as `node`, with the chain attached, as a writer
    /// would.
    pub(crate) fn sign(&self, node: &Node, statement: &Statement) -> WalRecord {
        let clock: &dyn Clock = &ManualClock::new(NOW);
        self.signer(node).sign(statement, clock).unwrap()
    }

    /// Signs and verifies, through the path a reader uses.
    pub(crate) fn verified(&self, node: &Node, statement: &Statement) -> VerifiedRecord {
        self.sign(node, statement)
            .verify_with_chain(&node.chain, &self.roots, NOW)
            .unwrap()
    }
}

pub(crate) const HOUR: Duration = Duration::from_secs(60 * 60);

/// Sorts verified records as a reader does, under [`writers`]: the records
/// kept, and those whose signer may not write their kind.
pub(crate) fn sorted_and_refused(
    records: impl IntoIterator<Item = VerifiedRecord>,
) -> (VerifiedRecords, Vec<UnverifiedRecord>) {
    VerifiedRecords::from_verified(records, &writers())
}

/// Sorts verified records that their writers were all entitled to write.
pub(crate) fn sorted(records: impl IntoIterator<Item = VerifiedRecord>) -> VerifiedRecords {
    let (sorted, refused) = sorted_and_refused(records);
    assert!(refused.is_empty(), "a writer has no grant: {refused:?}");
    sorted
}

// ---- Statements -----------------------------------------------------------

pub(crate) fn op(n: u8) -> OperationId {
    OperationId::parse(&format!("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a{n:04x}")).unwrap()
}

pub(crate) fn jti(n: u8) -> Jti {
    Jti::parse(&format!("5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b{n:04x}")).unwrap()
}

pub(crate) fn txn(n: u8) -> Txn {
    Txn::parse(&format!("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c{n:04x}")).unwrap()
}

pub(crate) fn digest(n: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([n; 32])
}

pub(crate) fn subject() -> Subject {
    Subject::User(UserHandle::from_bytes([7; 8]))
}

fn bundles() -> BundleVersions {
    let platform = tatarus_core::Namespace::parse("platform").unwrap();
    BundleVersions::new(std::iter::once((platform, 4)).collect()).unwrap()
}

/// An intent for operation `n`, written by `node` at `time`, whose call must
/// end at `time` plus one minute.
pub(crate) fn intent(node: &SpiffeId, n: u8, time: UnixMillis) -> DispatchIntent {
    DispatchIntent {
        operation_id: op(n),
        node: node.clone(),
        time,
        txn: txn(1),
        sub: subject(),
        actor: spiffe("agents", "assistant"),
        backend: BackendName::parse("payments").unwrap(),
        tool: ToolName::parse("pay.create").unwrap(),
        target: ResourceUri::parse("https://payments.example/v1/pay").unwrap(),
        request_digest: digest(n),
        idempotency_key_digest: Some(digest(n.wrapping_add(100))),
        tool_pin: digest(50),
        registry_version: 3,
        policy_bundle_versions: bundles(),
        revocation_seq: 12,
        call_deadline: time.plus(Duration::from_secs(60)),
        high_impact: false,
        approval_h: None,
    }
}

/// As [`intent`], for a high-impact call with an approval.
pub(crate) fn high_impact_intent(node: &SpiffeId, n: u8, time: UnixMillis) -> DispatchIntent {
    DispatchIntent {
        high_impact: true,
        approval_h: Some(digest(n.wrapping_add(200))),
        ..intent(node, n, time)
    }
}

pub(crate) fn outcome(
    node: &SpiffeId,
    n: u8,
    time: UnixMillis,
    result: Outcome,
) -> DispatchOutcome {
    DispatchOutcome {
        operation_id: op(n),
        node: node.clone(),
        time,
        outcome: result,
        backend_reference: Some(BackendReference::parse("pay_0001").unwrap()),
        response_withheld: false,
        resolved_by: None,
    }
}

/// An outcome that resolves an earlier one of operation `n`, by `way`.
pub(crate) fn resolution(
    node: &SpiffeId,
    n: u8,
    time: UnixMillis,
    result: Outcome,
    way: Resolution,
) -> DispatchOutcome {
    DispatchOutcome {
        resolved_by: Some(way),
        ..outcome(node, n, time, result)
    }
}

pub(crate) fn mint(
    node: &SpiffeId,
    token: u8,
    operation: Option<u8>,
    time: UnixMillis,
) -> MintRecord {
    MintRecord {
        operation_id: operation.map(op),
        jti: jti(token),
        txn: txn(1),
        node: node.clone(),
        time,
        kind: MintKind::Exchange,
        sub: subject(),
        actor: spiffe("agents", "assistant"),
        audience: ResourceUri::parse("https://payments.example/v1").unwrap(),
        scope: Scopes::new(std::iter::once(ScopeName::parse("payments:write").unwrap()).collect())
            .unwrap(),
        hops_left: 1,
        approval_h: None,
        request_digest: operation.map(digest),
    }
}

pub(crate) fn approved_mint(
    node: &SpiffeId,
    token: u8,
    operation: u8,
    time: UnixMillis,
) -> MintRecord {
    MintRecord {
        approval_h: Some(digest(operation.wrapping_add(200))),
        ..mint(node, token, Some(operation), time)
    }
}

pub(crate) fn approval_use(n: u8, time: UnixMillis, key_id: tatarus_core::KeyId) -> ApprovalUse {
    ApprovalUse {
        ticket_id: TicketId::parse("apr-7d4f9c40-83a0-4f31-8e4d-9a5b3c7d0001").unwrap(),
        h: digest(n.wrapping_add(200)),
        txn: txn(1),
        approvers: Approvers::new(vec![Approver {
            person: PersonId::parse("person:alice").unwrap(),
            key_id,
        }])
        .unwrap(),
        time,
        operation_id: op(n),
    }
}

pub(crate) fn revocation(time: UnixMillis) -> RevocationAccepted {
    RevocationAccepted {
        entry_digest: digest(77),
        sequence: 41,
        target: RevocationTarget::Txn(txn(1)),
        time,
        stored_in_database: false,
    }
}

/// A key identifier, for the places that need one.
pub(crate) fn key_id() -> tatarus_core::KeyId {
    SigningKey::generate(SignatureAlgorithm::Es256)
        .unwrap()
        .public_key()
        .key_id()
}
