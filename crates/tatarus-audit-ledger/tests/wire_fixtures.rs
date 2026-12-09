//! The shared receipt wire-format corpus under `tests/fixtures/receipts` (ADR 0009, amendment of
//! 2026-12-09).
//!
//! The corpus is generated here from keys derived from fixed seeds and consumed by the Go
//! controller's `internal/receipts` tests, so that both verifiers accept exactly the same valid
//! exports and refuse exactly the same invalid ones. With `TATARUS_WRITE_FIXTURES=1` the test
//! writes the corpus and its `SHA256SUMS`; otherwise it reads the corpus, checks the manifest
//! and sums, verifies every case with [`verify_chain_export`] against the verdict the manifest
//! records, and compares what is deterministic with a fresh generation: every receipt envelope
//! and every node-signed checkpoint envelope byte for byte. Certificate serials and ES256
//! signatures (the roots and the ledger's countersignatures) are randomised by the libraries
//! that make them, so those are verified cryptographically instead of compared.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_audit_ledger::{
    AuditLedger, CHAIN_EXPORT_SCHEMA, CHECKPOINT_SCHEMA, ChainExport, ChainSummary,
    CheckpointPayload, CheckpointStatus, CountersignedCheckpoint, LedgerError, NodeInstanceId,
    RECEIPT_SCHEMA, ReceiptBody, ReceiptDecision, ReceiptEnvelopePayload, ReplicaLimits,
    SignedCheckpoint, SignedReceipt, VerifiedSvidAttestation, enrol_node_audit_key,
    sign_enrolment_request, verify_chain_export,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, EnforcementMode, KeyCustody, OperationId, Outcome, PodUid, Sha256Digest, SpiffeId,
    Subject, ToolName, TraceId, TrustDomain, Txn, UnixMillis,
};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{
    CustodyAttestation, DerivationMaster, KeyHandle, KeyManager, KeyManagerError, PublicKey,
    RootKeyClass, Secret, SignatureAlgorithm, SigningKey, sha256,
};
use tatarus_trust::{
    CertificateRequest, NodeChain, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument,
    WorkingKeyClass, issue_key_certificate, payload_type,
};

const DOMAIN: &str = "fixtures.tatarus.internal";
const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const ENROLLED_AT: UnixMillis = T0;
const AS_OF: UnixMillis = UnixMillis(1_800_000_060_000);
const MANIFEST_SCHEMA: &str = "tatarusgate/receipt-fixtures/v1";

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/receipts")
}

fn spiffe(sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{sa}")).unwrap()
}

fn after(base: UnixMillis, millis: u64) -> UnixMillis {
    base.plus(Duration::from_millis(millis))
}

/// An Ed25519 key whose seed is the SHA-256 of `label`: PKCS#8 v1 around the raw seed.
fn seeded_ed25519(label: &str) -> SigningKey {
    let seed = sha256(format!("tatarus receipt fixtures ed25519 {label}").as_bytes());
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(seed.as_bytes());
    SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, &der).unwrap()
}

/// A P-256 key whose scalar is the SHA-256 of `label`: PKCS#8 v1 around an `ECPrivateKey`
/// without its public point, which the library computes.
fn seeded_es256(label: &str) -> SigningKey {
    let scalar = sha256(format!("tatarus receipt fixtures es256 {label}").as_bytes());
    let mut der = vec![
        0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25,
        0x02, 0x01, 0x01, 0x04, 0x20,
    ];
    der.extend_from_slice(scalar.as_bytes());
    SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &der).unwrap()
}

/// A key manager whose ES256 roots come from fixed seeds, so the trust roots document is the
/// same on every run. It can be made unavailable to exercise deferred countersigning.
struct SeededKeyManager {
    roots: BTreeMap<RootKeyClass, SigningKey>,
    unavailable: AtomicBool,
}

impl SeededKeyManager {
    fn new() -> Self {
        let roots = RootKeyClass::ALL
            .into_iter()
            .map(|class| (class, seeded_es256(&format!("root {}", class.as_str()))))
            .collect();
        Self {
            roots,
            unavailable: AtomicBool::new(false),
        }
    }

    fn set_unavailable(&self, down: bool) {
        self.unavailable.store(down, Ordering::SeqCst);
    }
}

impl KeyManager for SeededKeyManager {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Hardware
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(KeyManagerError::Unavailable);
        }
        Ok(self.roots[&class].public_key())
    }

    fn sign_with_root(
        &self,
        class: RootKeyClass,
        _caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(KeyManagerError::Unavailable);
        }
        self.roots[&class]
            .sign(message)
            .map_err(|_| KeyManagerError::Failed)
    }

    fn derive(
        &self,
        _master: DerivationMaster,
        _caller: &SpiffeId,
        _info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        Err(KeyManagerError::Failed)
    }
}

struct World {
    km: Arc<SeededKeyManager>,
    roots: TrustRoots,
    roots_bytes: Vec<u8>,
    enrolment_key: SigningKey,
    enrolment_cert: Envelope,
    /// The custody attestation `enrolment_cert` was issued on and names.
    enrolment_custody: CustodyAttestation,
    ledger_id: SpiffeId,
}

impl World {
    fn new() -> Self {
        let km = Arc::new(SeededKeyManager::new());
        let roots: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: km.root_public_key(class).unwrap(),
                not_before: T0.minus(Duration::from_secs(24 * 60 * 60)),
                not_after: T0.plus(Duration::from_secs(400 * 24 * 60 * 60)),
            })
            .collect();
        let document = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            version: 1,
            custody: KeyCustody::Hardware,
            roots,
            signers: Vec::new(),
        };
        let roots_bytes = canonical_bytes_of(&document).unwrap();
        let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();

        let enrolment_key = seeded_ed25519("enrolment signing key");
        let enrolment_caller = spiffe("enrolment");
        // The roots come from fixed seeds, so a second seeded manager holds the same root keys;
        // the enrolment workload's handle on it signs, under its root's custody attestation.
        let enrolment =
            KeyHandle::bind(Arc::new(SeededKeyManager::new()), enrolment_caller.clone());
        let custody = enrolment
            .attest_custody(
                RootKeyClass::Enrolment,
                T0.plus(Duration::from_secs(12 * 60 * 60)),
            )
            .unwrap();
        let enrolment_cert = issue_key_certificate(
            &enrolment,
            RootKeyClass::Enrolment,
            &custody,
            &roots,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: enrolment_caller.clone(),
                pod_uid: None,
                issued_at: T0.minus(Duration::from_secs(60)),
                not_before: T0.minus(Duration::from_secs(60)),
                not_after: T0.plus(Duration::from_secs(11 * 60 * 60)),
            },
        )
        .unwrap();
        Self {
            km,
            roots,
            roots_bytes,
            enrolment_key,
            enrolment_cert,
            enrolment_custody: custody,
            ledger_id: spiffe("audit-ledger"),
        }
    }

    /// The audit ledger's handle, bound to its workload. It shares the key manager, so
    /// [`SeededKeyManager::set_unavailable`] reaches it.
    fn ledger_keys(&self) -> KeyHandle {
        KeyHandle::bind(self.km.clone(), self.ledger_id.clone())
    }

    fn enrol(
        &self,
        sa: &str,
        pod: Option<PodUid>,
        key_label: &str,
    ) -> (NodeInstanceId, SigningKey, NodeChain) {
        let node_id = spiffe(sa);
        let svid_key = seeded_es256(&format!("svid {sa}"));
        let audit_key = seeded_ed25519(key_label);
        let request = sign_enrolment_request(
            node_id.clone(),
            pod.clone(),
            &svid_key,
            &audit_key,
            ENROLLED_AT,
            ENROLLED_AT.plus(Duration::from_secs(7 * 24 * 60 * 60)),
        )
        .unwrap();
        let attestation = VerifiedSvidAttestation {
            spiffe_id: node_id.clone(),
            svid_public_key: svid_key.public_key(),
            svid_not_before: ENROLLED_AT,
            svid_not_after: ENROLLED_AT.plus(Duration::from_secs(60 * 60)),
            pod_uid: pod.clone(),
        };
        let enrolled = enrol_node_audit_key(
            &request,
            Some(&attestation),
            &self.enrolment_key,
            &self.enrolment_cert,
            &self.enrolment_custody,
            &self.roots,
            ENROLLED_AT,
        )
        .unwrap();
        (NodeInstanceId::new(node_id, pod), audit_key, enrolled.chain)
    }
}

fn body(instance: &NodeInstanceId, seq: u64) -> ReceiptBody {
    ReceiptBody {
        schema: RECEIPT_SCHEMA.to_owned(),
        node_id: instance.node_id.clone(),
        pod_uid: instance.pod_uid.clone(),
        seq,
        timestamp: after(T0, seq.saturating_mul(1_000)),
        trace_id: TraceId::parse(&format!("4bf92f3577b34da6a3ce929d0e0e{seq:04x}")).unwrap(),
        txn: Txn::from_random([0x5a; 16]),
        sub: Subject::parse("usr_0123456789abcdef").unwrap(),
        actor: spiffe("refund-agent"),
        mode: EnforcementMode::Gateway,
        lower_assurance: false,
        backend: Some(BackendName::parse("payments-mcp").unwrap()),
        tool: Some(ToolName::parse("issue_refund").unwrap()),
        tool_pin: Some(sha256(b"pinned-tool-definition")),
        arguments_keyed_hash: sha256(format!("keyed-argument-hash-{seq}").as_bytes()),
        policy_bundle_version: 7,
        deciding_rule: None,
        decision: if seq.is_multiple_of(2) {
            ReceiptDecision::Allow
        } else {
            ReceiptDecision::Deny
        },
        refusal_reason: None,
        operation_id: (seq.is_multiple_of(2)).then(|| {
            OperationId::from_random([
                0x0a,
                0x0b,
                0x0c,
                0x0d,
                0x0e,
                0x0f,
                0x10,
                0x11,
                0x12,
                0x13,
                0x14,
                0x15,
                0x16,
                0x17,
                0x18,
                u8::try_from(seq).unwrap(),
            ])
        }),
        dispatch_outcome: (seq.is_multiple_of(2)).then_some(Outcome::Committed),
        minted_jti: None,
        partition_mode: false,
    }
}

/// A chain under construction: the ledger it is appended to and what it has produced.
struct Builder<'w> {
    world: &'w World,
    ledger: AuditLedger,
    instance: NodeInstanceId,
    key: SigningKey,
    chain: NodeChain,
    prev: Option<Sha256Digest>,
    receipts: Vec<Envelope>,
    checkpoint_seq: u64,
}

impl<'w> Builder<'w> {
    fn new(world: &'w World, sa: &str, pod: Option<PodUid>, key_label: &str) -> Self {
        let (instance, key, chain) = world.enrol(sa, pod, key_label);
        let mut ledger = AuditLedger::new(world.ledger_keys());
        ledger
            .register_node_chain(chain.clone(), &world.roots, ENROLLED_AT)
            .unwrap();
        Self {
            world,
            ledger,
            instance,
            key,
            chain,
            prev: None,
            receipts: Vec::new(),
            checkpoint_seq: 0,
        }
    }

    fn append(&mut self, seq: u64) {
        let (signed, link) =
            SignedReceipt::sign(body(&self.instance, seq), self.prev, &self.key).unwrap();
        self.ledger
            .append_receipt(&signed, &self.world.roots, AS_OF)
            .unwrap();
        self.prev = Some(link);
        self.receipts.push(signed.envelope);
    }

    fn checkpoint_payload(&mut self, signed_at: UnixMillis) -> CheckpointPayload {
        self.checkpoint_seq += 1;
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: self.instance.node_id.clone(),
            pod_uid: self.instance.pod_uid.clone(),
            checkpoint_seq: self.checkpoint_seq,
            tree_size: self.ledger.chain_len_for_instance(&self.instance),
            merkle_root: self
                .ledger
                .current_merkle_root_for_instance(&self.instance)
                .unwrap(),
            last_receipt_link_hash: self.prev,
            signed_at,
        }
    }

    fn checkpoint(
        &mut self,
        signed_at: UnixMillis,
        received_at: UnixMillis,
    ) -> CountersignedCheckpoint {
        let payload = self.checkpoint_payload(signed_at);
        let signed = SignedCheckpoint::sign(payload, &self.key).unwrap();
        self.ledger
            .submit_checkpoint(&signed, &self.world.roots, received_at)
            .unwrap()
    }

    fn export(&self) -> ChainExport {
        ChainExport {
            schema: CHAIN_EXPORT_SCHEMA.to_owned(),
            enrolled_at: ENROLLED_AT,
            as_of: AS_OF,
            node_chain: self.chain.clone(),
            receipts: self.receipts.clone(),
            checkpoints: self
                .ledger
                .checkpoints_for_instance(&self.instance)
                .to_vec(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    Accept,
    Refuse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    count: u64,
    last_link_hash: Sha256Digest,
    merkle_root: Sha256Digest,
    checkpoints: usize,
}

impl From<&ChainSummary> for Summary {
    fn from(s: &ChainSummary) -> Self {
        Self {
            count: s.count,
            last_link_hash: s.last_link_hash,
            merkle_root: s.merkle_root,
            checkpoints: s.checkpoints,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    file: String,
    expect: Verdict,
    why: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    summary: Option<Summary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    trust_roots: String,
    cases: Vec<Case>,
}

struct Fixture {
    name: &'static str,
    expect: Verdict,
    why: &'static str,
    export: ChainExport,
}

fn fixture(name: &'static str, expect: Verdict, why: &'static str, export: ChainExport) -> Fixture {
    Fixture {
        name,
        expect,
        why,
        export,
    }
}

fn payload_of(envelope: &Envelope) -> ReceiptEnvelopePayload {
    serde_json::from_slice(&envelope.payload).unwrap()
}

fn resign_payload(payload: &ReceiptEnvelopePayload, key: &SigningKey) -> Envelope {
    let bytes = canonical_bytes_of(payload).unwrap();
    dsse::sign(payload_type::RECEIPT, &bytes, &[key]).unwrap()
}

fn build_corpus(world: &World) -> Vec<Fixture> {
    let pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000001").unwrap();
    let mut out = Vec::new();

    // The reference chain: five receipts, a checkpoint after the third and after the fifth.
    let mut reference = Builder::new(world, "gateway", Some(pod.clone()), "gateway audit key");
    for seq in 1..=3 {
        reference.append(seq);
    }
    reference.checkpoint(after(T0, 3_500), after(T0, 4_000));
    for seq in 4..=5 {
        reference.append(seq);
    }
    reference.checkpoint(after(T0, 9_500), after(T0, 10_000));
    let valid = reference.export();
    out.push(fixture(
        "valid-chain",
        Verdict::Accept,
        "five receipts of a pod-bound replica with two countersigned checkpoints",
        valid.clone(),
    ));

    // A replica without a pod, a checkpoint over no receipt, and one that arrived late.
    let mut no_pod = Builder::new(world, "token-service", None, "token-service audit key");
    no_pod.checkpoint(after(T0, 500), after(T0, 1_000));
    for seq in 1..=3 {
        no_pod.append(seq);
    }
    no_pod.checkpoint(after(T0, 30_000), after(T0, 30_500));
    let no_pod_export = no_pod.export();
    assert!(no_pod_export.checkpoints[1].arrived_late);
    out.push(fixture(
        "valid-no-pod-late-checkpoint",
        Verdict::Accept,
        "a replica with no pod uid, a checkpoint over the empty tree and one that arrived late",
        no_pod_export,
    ));

    // A countersignature deferred past a Key Manager outage.
    let mut deferred = Builder::new(
        world,
        "revocation",
        Some(pod.clone()),
        "revocation audit key",
    );
    for seq in 1..=2 {
        deferred.append(seq);
    }
    world.km.set_unavailable(true);
    let pending = deferred.checkpoint(after(T0, 2_500), after(T0, 3_000));
    assert_eq!(pending.status, CheckpointStatus::PendingCountersignature);
    world.km.set_unavailable(false);
    assert_eq!(
        deferred
            .ledger
            .countersign_pending_checkpoints(after(T0, 25_000))
            .unwrap(),
        1
    );
    let deferred_export = deferred.export();
    assert!(matches!(
        deferred_export.checkpoints[0].status,
        CheckpointStatus::Countersigned { countersigned_at, .. } if countersigned_at == after(T0, 25_000)
    ));
    out.push(fixture(
        "valid-deferred-countersignature",
        Verdict::Accept,
        "the ledger countersigned 22 seconds after arrival, once the Key Manager was back",
        deferred_export.clone(),
    ));

    // A checkpoint the Key Manager never countersigned, verified by the ledger all the same.
    let mut uncountersigned =
        Builder::new(world, "approval", Some(pod.clone()), "approval audit key");
    uncountersigned.append(1);
    world.km.set_unavailable(true);
    uncountersigned.checkpoint(after(T0, 1_500), after(T0, 2_000));
    world.km.set_unavailable(false);
    out.push(fixture(
        "valid-pending-countersignature",
        Verdict::Accept,
        "a node-verified checkpoint still awaiting the ledger's countersignature",
        uncountersigned.export(),
    ));

    // Refusals, each one defect on the reference chain.
    let mut gap = valid.clone();
    gap.receipts.remove(2);
    gap.checkpoints.clear();
    out.push(fixture(
        "gap",
        Verdict::Refuse,
        "receipt 3 is missing: receipt 4 does not follow receipt 2",
        gap,
    ));

    let mut duplicate = valid.clone();
    duplicate.receipts.insert(2, valid.receipts[2].clone());
    duplicate.checkpoints.clear();
    out.push(fixture(
        "duplicate-receipt",
        Verdict::Refuse,
        "receipt 3 appears twice",
        duplicate,
    ));

    let mut fork = valid.clone();
    fork.checkpoints.clear();
    fork.receipts.truncate(3);
    {
        let link_2 = sha256(&valid.receipts[1].payload);
        let mut alternative_3 = body(&reference.instance, 3);
        alternative_3.trace_id = TraceId::parse("4bf92f3577b34da6a3ce929d0e0effff").unwrap();
        let (_, alternative_link) =
            SignedReceipt::sign(alternative_3, Some(link_2), &reference.key).unwrap();
        let (forked_4, _) = SignedReceipt::sign(
            body(&reference.instance, 4),
            Some(alternative_link),
            &reference.key,
        )
        .unwrap();
        fork.receipts.push(forked_4.envelope);
    }
    out.push(fixture(
        "fork",
        Verdict::Refuse,
        "receipt 4 links to another receipt 3 than the one in the chain",
        fork,
    ));

    let mut tampered = valid.clone();
    {
        let mut payload = payload_of(&tampered.receipts[1]);
        payload.body.decision = ReceiptDecision::Deny;
        tampered.receipts[1].payload = canonical_bytes_of(&payload).unwrap();
    }
    out.push(fixture(
        "tampered-body",
        Verdict::Refuse,
        "receipt 2's decision was changed after signing; the signature no longer covers the payload",
        tampered,
    ));

    let mut bad_signature = valid.clone();
    bad_signature.receipts[1].signatures[0].sig[0] ^= 0x01;
    out.push(fixture(
        "bad-signature",
        Verdict::Refuse,
        "one bit of receipt 2's signature is flipped",
        bad_signature,
    ));

    let mut bad_receipt_hash = valid.clone();
    bad_receipt_hash.checkpoints.clear();
    bad_receipt_hash.receipts.truncate(1);
    {
        let mut payload = payload_of(&valid.receipts[1]);
        payload.receipt_hash = sha256(b"not the body");
        bad_receipt_hash
            .receipts
            .push(resign_payload(&payload, &reference.key));
    }
    out.push(fixture(
        "bad-receipt-hash",
        Verdict::Refuse,
        "the node signed a receipt whose receipt_hash is not the digest of its body",
        bad_receipt_hash,
    ));

    let mut wrong_key = valid.clone();
    wrong_key.checkpoints.clear();
    {
        let stranger = seeded_ed25519("an unenrolled key");
        let mut prev = None;
        wrong_key.receipts.clear();
        for seq in 1..=2 {
            let (signed, link) =
                SignedReceipt::sign(body(&reference.instance, seq), prev, &stranger).unwrap();
            prev = Some(link);
            wrong_key.receipts.push(signed.envelope);
        }
    }
    out.push(fixture(
        "wrong-key",
        Verdict::Refuse,
        "well-formed receipts signed by an Ed25519 key the replica never enrolled",
        wrong_key,
    ));

    let mut foreign_schema = valid.clone();
    foreign_schema.checkpoints.clear();
    foreign_schema.receipts.clear();
    {
        let mut first = body(&reference.instance, 1);
        first.schema = "nexus-symbiote/runtime-receipt/v1".to_owned();
        let body_bytes = canonical_bytes_of(&first).unwrap();
        let payload = ReceiptEnvelopePayload {
            receipt_hash: sha256(&body_bytes),
            body: first,
            prev_receipt_hash: None,
        };
        foreign_schema
            .receipts
            .push(resign_payload(&payload, &reference.key));
    }
    out.push(fixture(
        "foreign-schema",
        Verdict::Refuse,
        "a body that claims the nexus-symbiote/runtime-receipt/v1 schema inside a TatarusGate envelope",
        foreign_schema,
    ));

    let mut bad_root = valid.clone();
    {
        let first = &valid.checkpoints[0];
        let mut payload = first.payload.clone();
        payload.merkle_root = sha256(b"not the root");
        let signed = SignedCheckpoint::sign(payload.clone(), &reference.key).unwrap();
        bad_root.checkpoints = vec![CountersignedCheckpoint {
            payload,
            node_envelope: signed.envelope,
            received_at: first.received_at,
            arrived_late: first.arrived_late,
            status: CheckpointStatus::PendingCountersignature,
        }];
    }
    out.push(fixture(
        "bad-checkpoint-root",
        Verdict::Refuse,
        "the node signed a checkpoint whose merkle_root is not the RFC 6962 root of its receipts",
        bad_root,
    ));

    let mut bad_countersignature = valid.clone();
    bad_countersignature.checkpoints[1].received_at = after(T0, 10_001);
    out.push(fixture(
        "bad-countersignature",
        Verdict::Refuse,
        "checkpoint 2's received_at was moved by one millisecond after the ledger countersigned it",
        bad_countersignature,
    ));

    let mut ahead = valid.clone();
    ahead.receipts.truncate(4);
    out.push(fixture(
        "checkpoint-ahead",
        Verdict::Refuse,
        "checkpoint 2 covers five receipts and the export holds four",
        ahead,
    ));

    let mut empty = valid.clone();
    empty.receipts.clear();
    empty.checkpoints.clear();
    out.push(fixture(
        "empty",
        Verdict::Refuse,
        "an export with no receipt attests nothing",
        empty,
    ));

    let mut repeated = valid.clone();
    repeated.checkpoints.push(valid.checkpoints[0].clone());
    out.push(fixture(
        "repeated-checkpoint",
        Verdict::Refuse,
        "checkpoint 1 is listed again after checkpoint 2; an export lists each checkpoint once",
        repeated,
    ));

    let mut listed_twice = deferred_export.clone();
    listed_twice.checkpoints.insert(0, pending);
    out.push(fixture(
        "checkpoint-listed-pending-and-countersigned",
        Verdict::Refuse,
        "checkpoint 1 is listed as pending and again as countersigned; an export holds only its final status",
        listed_twice,
    ));

    out
}

fn verify(export: &ChainExport, roots: &TrustRoots) -> Result<ChainSummary, LedgerError> {
    verify_chain_export(export, roots, ReplicaLimits::DEFAULT)
}

fn sha256sums(dir: &Path) -> String {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().unwrap() != "SHA256SUMS" {
                files.push(path);
            }
        }
    }
    files.sort();
    let mut out = String::new();
    for path in files {
        let relative = path.strip_prefix(dir).unwrap().to_str().unwrap().to_owned();
        let digest = sha256(&fs::read(&path).unwrap());
        out.push_str(&format!("{}  {relative}\n", digest.to_hex()));
    }
    out
}

fn write_corpus(world: &World, corpus: &[Fixture]) {
    let dir = fixture_dir();
    let cases = dir.join("cases");
    if cases.exists() {
        fs::remove_dir_all(&cases).unwrap();
    }
    fs::create_dir_all(&cases).unwrap();
    fs::write(dir.join("trust-roots.json"), &world.roots_bytes).unwrap();
    let mut manifest = Manifest {
        schema: MANIFEST_SCHEMA.to_owned(),
        trust_roots: "trust-roots.json".to_owned(),
        cases: Vec::new(),
    };
    for f in corpus {
        let file = format!("cases/{}.json", f.name);
        fs::write(dir.join(&file), canonical_bytes_of(&f.export).unwrap()).unwrap();
        let summary = verify(&f.export, &world.roots)
            .ok()
            .map(|s| Summary::from(&s));
        assert_eq!(summary.is_some(), f.expect == Verdict::Accept, "{}", f.name);
        manifest.cases.push(Case {
            name: f.name.to_owned(),
            file,
            expect: f.expect,
            why: f.why.to_owned(),
            summary,
        });
    }
    let mut manifest_json = serde_json::to_string_pretty(&manifest).unwrap();
    manifest_json.push('\n');
    fs::write(dir.join("manifest.json"), manifest_json).unwrap();
    fs::write(dir.join("SHA256SUMS"), sha256sums(&dir)).unwrap();
}

fn status_kind(status: &CheckpointStatus) -> &'static str {
    match status {
        CheckpointStatus::Countersigned { .. } => "countersigned",
        CheckpointStatus::PendingReceiptVerification => "pending_receipt_verification",
        CheckpointStatus::PendingCountersignature => "pending_countersignature",
    }
}

fn compare_corpus(world: &World, corpus: &[Fixture]) {
    let dir = fixture_dir();
    assert!(
        dir.join("manifest.json").exists(),
        "no corpus at {}; run with TATARUS_WRITE_FIXTURES=1 to write it",
        dir.display()
    );
    assert_eq!(
        fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
        sha256sums(&dir),
        "SHA256SUMS does not match the files in the corpus"
    );
    let manifest: Manifest =
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.schema, MANIFEST_SCHEMA);
    let roots_bytes = fs::read(dir.join(&manifest.trust_roots)).unwrap();
    assert_eq!(
        roots_bytes, world.roots_bytes,
        "the seeded roots document changed"
    );
    let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();

    let names: Vec<&str> = manifest.cases.iter().map(|c| c.name.as_str()).collect();
    let generated: Vec<&str> = corpus.iter().map(|f| f.name).collect();
    assert_eq!(
        names, generated,
        "the manifest lists other cases than the generator makes"
    );

    for (case, fresh) in manifest.cases.iter().zip(corpus) {
        let bytes = fs::read(dir.join(&case.file)).unwrap();
        let stored: ChainExport = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            canonical_bytes_of(&stored).unwrap(),
            bytes,
            "{}: the case file is not canonical JSON",
            case.name
        );
        assert_eq!(case.expect, fresh.expect, "{}", case.name);

        let outcome = verify(&stored, &roots);
        match (case.expect, &outcome) {
            (Verdict::Accept, Ok(summary)) => {
                assert_eq!(
                    case.summary.as_ref(),
                    Some(&Summary::from(summary)),
                    "{}",
                    case.name
                );
            }
            (Verdict::Refuse, Err(_)) => assert!(case.summary.is_none(), "{}", case.name),
            (expect, got) => panic!("{}: expected {expect:?}, got {got:?}", case.name),
        }
        let fresh_outcome = verify(&fresh.export, &world.roots);
        assert_eq!(fresh_outcome.is_ok(), outcome.is_ok(), "{}", case.name);

        // The deterministic parts: node-signed envelopes are byte for byte what the seeds make.
        assert_eq!(stored.schema, fresh.export.schema);
        assert_eq!(stored.enrolled_at, fresh.export.enrolled_at);
        assert_eq!(stored.as_of, fresh.export.as_of);
        assert_eq!(
            stored.receipts, fresh.export.receipts,
            "{}: receipts differ",
            case.name
        );
        assert_eq!(
            stored.checkpoints.len(),
            fresh.export.checkpoints.len(),
            "{}",
            case.name
        );
        for (stored_cp, fresh_cp) in stored.checkpoints.iter().zip(&fresh.export.checkpoints) {
            assert_eq!(stored_cp.payload, fresh_cp.payload, "{}", case.name);
            assert_eq!(
                stored_cp.node_envelope, fresh_cp.node_envelope,
                "{}",
                case.name
            );
            assert_eq!(stored_cp.received_at, fresh_cp.received_at, "{}", case.name);
            assert_eq!(
                stored_cp.arrived_late, fresh_cp.arrived_late,
                "{}",
                case.name
            );
            assert_eq!(
                status_kind(&stored_cp.status),
                status_kind(&fresh_cp.status),
                "{}",
                case.name
            );
        }
    }
}

#[test]
fn the_shared_receipt_corpus_is_what_the_seeds_make_and_verifies_as_the_manifest_says() {
    let world = World::new();
    let corpus = build_corpus(&world);
    // Every case verifies as it claims before anything touches the disk.
    for f in &corpus {
        let outcome = verify(&f.export, &world.roots);
        assert_eq!(
            outcome.is_ok(),
            f.expect == Verdict::Accept,
            "{}: {outcome:?}",
            f.name
        );
    }
    if std::env::var_os("TATARUS_WRITE_FIXTURES").is_some_and(|v| v == "1") {
        write_corpus(&world, &corpus);
    }
    compare_corpus(&world, &corpus);
}

#[test]
fn the_accepted_corpus_names_the_refusals_a_verifier_must_make() {
    let world = World::new();
    let corpus = build_corpus(&world);
    let by_name: BTreeMap<&str, &Fixture> = corpus.iter().map(|f| (f.name, f)).collect();
    let refusal = |name: &str| verify(&by_name[name].export, &world.roots).unwrap_err();
    assert!(matches!(
        refusal("gap"),
        LedgerError::InvalidSequence {
            expected: 3,
            got: 4
        }
    ));
    assert!(matches!(
        refusal("duplicate-receipt"),
        LedgerError::InvalidSequence {
            expected: 4,
            got: 3
        }
    ));
    assert!(matches!(
        refusal("fork"),
        LedgerError::BrokenHashChain { seq: 4, .. }
    ));
    assert!(matches!(
        refusal("tampered-body"),
        LedgerError::InvalidSignature(_)
    ));
    assert!(matches!(
        refusal("bad-signature"),
        LedgerError::InvalidSignature(_)
    ));
    assert!(matches!(
        refusal("bad-receipt-hash"),
        LedgerError::ReceiptHashMismatch { seq: 2, .. }
    ));
    assert!(matches!(
        refusal("wrong-key"),
        LedgerError::InvalidSignature(_)
    ));
    assert!(matches!(
        refusal("foreign-schema"),
        LedgerError::InvalidSchema
    ));
    assert!(matches!(
        refusal("bad-checkpoint-root"),
        LedgerError::CheckpointRootMismatch { tree_size: 3, .. }
    ));
    assert!(matches!(
        refusal("bad-countersignature"),
        LedgerError::InvalidCountersignature(_)
    ));
    assert!(matches!(
        refusal("checkpoint-ahead"),
        LedgerError::InvalidStoredRecord(_)
    ));
    assert!(matches!(
        refusal("empty"),
        LedgerError::InvalidStoredRecord(_)
    ));
    assert!(matches!(
        refusal("repeated-checkpoint"),
        LedgerError::InvalidCheckpointSequence {
            expected: 3,
            got: 1
        }
    ));
    assert!(matches!(
        refusal("checkpoint-listed-pending-and-countersigned"),
        LedgerError::InvalidCheckpointSequence {
            expected: 2,
            got: 1
        }
    ));
}
