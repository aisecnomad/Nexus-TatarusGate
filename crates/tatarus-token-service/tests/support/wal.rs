//! The Receipt WAL's side of a Token Service test: node audit keys, signed dispatch intents, and
//! the reader that turns a verified record into the attested statement the service takes.
//!
//! The parent module supplies `DOMAIN`, `T0`, `spiffe` and a `Phase1World` with a `km` key
//! store. Not every test binary uses every helper.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_core::{
    BackendName, Clock, KeyCustody, ManualClock, Namespace, OperationId, ResourceUri, Sha256Digest,
    SpiffeId, Subject, ToolName, TrustDomain, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
    SignatureAlgorithm, Signer, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, TrustRoot, TrustRoots,
    TrustRootsDocument, WorkingKeyClass, issue_key_certificate, issue_node_certificate,
};
use tatarus_wal::reconcile::{Attested, VerifiedRecords};
use tatarus_wal::statement::{BundleVersions, DispatchIntent, DispatchOutcome};
use tatarus_wal::wire::WireRecord;
use tatarus_wal::{NodeSigner, Statement, StatementKind, UnverifiedRecord, WalAccess};

use super::{DOMAIN, Phase1World, T0, spiffe};

pub(crate) const HOUR: Duration = Duration::from_secs(60 * 60);
pub(crate) const MINUTE: Duration = Duration::from_secs(60);

/// The enforcement point that the Receipt WAL lets write dispatch intents.
pub(crate) fn engine() -> SpiffeId {
    spiffe("gateway", "engine")
}

/// The Receipt WAL's grants: the engine writes intents and outcomes, and nobody else does.
pub(crate) fn grants() -> WalAccess {
    WalAccess::new().allow_writer(
        engine(),
        [
            StatementKind::DispatchIntent,
            StatementKind::DispatchOutcome,
        ],
    )
}

pub(crate) fn op(n: u8) -> OperationId {
    OperationId::parse(&format!("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a{n:04x}")).unwrap()
}

/// An intent for operation `n` written at `time`, whose call must end a minute later.
pub(crate) fn intent(node: &SpiffeId, n: u8, time: UnixMillis) -> DispatchIntent {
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
        task_grant_digest: None,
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
pub(crate) struct ReceiptWal {
    start: UnixMillis,
    roots: TrustRoots,
    enrolment_key: SigningKey,
    enrolment_cert: Envelope,
    /// One node audit key for each workload that signed, so that a statement signed twice is
    /// one record, as it is for a pod that signs with one key.
    nodes: Mutex<BTreeMap<SpiffeId, (Arc<SigningKey>, NodeChain)>>,
}

impl ReceiptWal {
    pub(crate) fn new(world: &Phase1World) -> Self {
        Self::at(world, T0)
    }

    pub(crate) fn at(world: &Phase1World, start: UnixMillis) -> Self {
        let manager = HardwareManager(&world.km);
        let roots: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: manager.root_public_key(class).unwrap(),
                not_before: start,
                not_after: start.plus(HOUR.saturating_mul(24)),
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
                issued_at: start,
                not_before: start,
                not_after: start.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        Self {
            start,
            roots,
            enrolment_key,
            enrolment_cert,
            nodes: Mutex::new(BTreeMap::new()),
        }
    }

    /// The node audit key of `node`, made and certified the first time it is asked for.
    fn node(&self, node: &SpiffeId) -> (Arc<SigningKey>, NodeChain) {
        let mut nodes = self.nodes.lock().unwrap();
        nodes
            .entry(node.clone())
            .or_insert_with(|| {
                let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
                let chain = issue_node_certificate(
                    &self.enrolment_key,
                    &self.enrolment_cert,
                    NodeCertificateRequest {
                        key: key.public_key(),
                        subject: node.clone(),
                        pod_uid: None,
                        issued_at: self.start,
                        not_before: self.start,
                        not_after: self.start.plus(HOUR.saturating_mul(9)),
                    },
                )
                .unwrap();
                (key, chain)
            })
            .clone()
    }

    /// `statement` as the Token Service is given it: signed by the engine's node audit key
    /// and kept by the reader. The same statement gives the same record each time.
    pub(crate) fn attest(&self, statement: DispatchIntent) -> Attested<DispatchIntent> {
        let (mut intents, refused) = self.read(&engine(), statement);
        assert!(refused.is_empty(), "the reader refused: {refused:?}");
        assert_eq!(intents.len(), 1);
        intents.remove(0)
    }

    /// `outcome` as the Token Service is given it: signed by the engine's node audit key and
    /// kept by the reader.
    pub(crate) fn attest_outcome(&self, outcome: DispatchOutcome) -> Attested<DispatchOutcome> {
        let (mut sorted, refused) = self.read_statement(&engine(), Statement::Outcome(outcome));
        assert!(refused.is_empty(), "the reader refused: {refused:?}");
        assert_eq!(sorted.outcomes.len(), 1);
        sorted.outcomes.remove(0)
    }

    /// Signs `statement` with a node audit key certified for `node`, verifies the record as a
    /// reader of the Receipt WAL does, and sorts it under the WAL's grants: the intents that
    /// may be given to the Token Service, and the records the reader refused.
    pub(crate) fn read(
        &self,
        node: &SpiffeId,
        statement: DispatchIntent,
    ) -> (Vec<Attested<DispatchIntent>>, Vec<UnverifiedRecord>) {
        let (sorted, refused) = self.read_statement(node, Statement::Intent(statement));
        (sorted.intents, refused)
    }

    /// The roots the replica's node chains are certified under: what a reader of the replica
    /// pins.
    pub(crate) fn roots(&self) -> TrustRoots {
        self.roots.clone()
    }

    /// `statement` as a replica serves it at `position`: signed by a node audit key certified
    /// for `node`, with the chain it was stored with.
    pub(crate) fn wire(&self, node: &SpiffeId, statement: &Statement, position: u64) -> WireRecord {
        let (key, chain) = self.node(node);
        let at = self.start.plus(MINUTE);
        let signer: Arc<dyn Signer> = key;
        let clock: &dyn Clock = &ManualClock::new(at);
        let record = NodeSigner::new(signer, KeyCustody::Hardware, chain.clone(), &self.roots, at)
            .unwrap()
            .sign(statement, clock)
            .unwrap();
        WireRecord {
            position,
            envelope: record.envelope().clone(),
            node_chain: chain,
        }
    }

    /// Signs `statement` with a node audit key certified for `node`, verifies the record as a
    /// reader of the Receipt WAL does, and sorts it under the WAL's grants.
    pub(crate) fn read_statement(
        &self,
        node: &SpiffeId,
        statement: Statement,
    ) -> (VerifiedRecords, Vec<UnverifiedRecord>) {
        let (key, chain) = self.node(node);
        let at = self.start.plus(MINUTE);
        let signer: Arc<dyn Signer> = key;
        let clock: &dyn Clock = &ManualClock::new(at);
        let record = NodeSigner::new(signer, KeyCustody::Hardware, chain.clone(), &self.roots, at)
            .unwrap()
            .sign(&statement, clock)
            .unwrap();
        let verified = record.verify_with_chain(&chain, &self.roots, at).unwrap();
        VerifiedRecords::from_verified([verified], &grants())
    }
}

/// `statement` as the Token Service is given it, signed by a node audit key of the engine made
/// for this one record. Two calls sign with two keys and give two records: use
/// [`ReceiptWal::attest`] where a test offers one record twice.
pub(crate) fn attested_intent(
    world: &Phase1World,
    statement: DispatchIntent,
) -> Attested<DispatchIntent> {
    ReceiptWal::new(world).attest(statement)
}
