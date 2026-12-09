//! Shared deterministic fixtures for `tatarus-audit-ledger` integration and adversarial tests.
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tatarus_audit_ledger::{
    EnrolledNodeAuditKey, ReceiptBody, ReceiptDecision, VerifiedSvidAttestation,
    enrol_node_audit_key, sign_enrolment_request,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, EnforcementMode, Jti, KeyCustody, OperationId, Outcome, PodUid, SpiffeId, Subject,
    ToolName, TraceId, TrustDomain, Txn, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    AccessPolicy, CustodyAttestation, DerivationMaster, KeyHandle, KeyManager, KeyManagerError,
    PublicKey, RootKeyClass, Secret, SignatureAlgorithm, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_trust::{
    CertificateRequest, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument,
    WorkingKeyClass, issue_key_certificate,
};
use tempfile::TempDir;

pub(crate) const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub(crate) const DOMAIN: &str = "prod.tatarus.internal";

pub(crate) fn spiffe(sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{sa}")).unwrap()
}

/// Wrapper around [`SoftwareKeyStore`] that claims `KeyCustody::Hardware` (so high-impact WAL
/// records verify cleanly) and supports fault-injecting `KeyManagerError::Unavailable` (`OBS-075`).
/// A clone shares the store and the fault switch, so a [`KeyHandle`] bound to a clone acts on the
/// same keys.
#[derive(Clone)]
pub(crate) struct ToggleableHsmKeyManager {
    _dir: Arc<TempDir>,
    inner: Arc<SoftwareKeyStore>,
    pub(crate) policy: AccessPolicy,
    unavailable: Arc<AtomicBool>,
}

impl ToggleableHsmKeyManager {
    pub(crate) fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let policy = AccessPolicy {
            issuer: spiffe("token-service"),
            revocation: spiffe("revocation"),
            freshness: spiffe("freshness"),
            enrolment: spiffe("enrolment"),
            ledger_checkpoint: spiffe("audit-ledger"),
            agent_card: spiffe("registry"),
            argument_hash: spiffe("gateway-hash"),
            session_seal: spiffe("gateway-session"),
            approval_code: spiffe("approval-verifier"),
            subject_map: spiffe("token-service"),
        };
        let inner = SoftwareKeyStore::create(&dir.path().join("km"), policy.clone()).unwrap();
        Self {
            _dir: Arc::new(dir),
            inner: Arc::new(inner),
            policy,
            unavailable: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn set_unavailable(&self, down: bool) {
        self.unavailable.store(down, Ordering::SeqCst);
    }
}

impl KeyManager for ToggleableHsmKeyManager {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Hardware
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(KeyManagerError::Unavailable);
        }
        self.inner.root_public_key(class)
    }

    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(KeyManagerError::Unavailable);
        }
        self.inner.sign_with_root(class, caller, message)
    }

    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(KeyManagerError::Unavailable);
        }
        self.inner.derive(master, caller, info)
    }
}

pub(crate) struct AuditTestWorld {
    pub(crate) km: ToggleableHsmKeyManager,
    pub(crate) roots: TrustRoots,
    pub(crate) enrolment_signing_key: SigningKey,
    pub(crate) enrolment_cert: Envelope,
    /// The custody attestation `enrolment_cert` was issued on and names.
    pub(crate) enrolment_custody: CustodyAttestation,
    pub(crate) ledger_id: SpiffeId,
}

impl AuditTestWorld {
    pub(crate) fn new() -> Self {
        let km = ToggleableHsmKeyManager::new();
        let days_100 = Duration::from_secs(100 * 24 * 60 * 60);
        let root_entries: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: km.root_public_key(class).unwrap(),
                not_before: T0,
                not_after: T0.plus(days_100),
            })
            .collect();

        let doc = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            custody: KeyCustody::Hardware,
            roots: root_entries,
            signers: Vec::new(),
        };
        let bytes = canonical_bytes_of(&doc).unwrap();
        let digest = sha256(&bytes);
        let roots = TrustRoots::load(&bytes, &digest).unwrap();

        let enrolment_signing_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_caller = km.policy.enrolment.clone();
        // The enrolment workload's own handle signs; the certificate's custody is the one its
        // root's attestation states (Hardware, as this wrapper claims), not `custody()`.
        let enrolment = KeyHandle::bind(Arc::new(km.clone()), enrolment_caller.clone());
        let custody = enrolment
            .attest_custody(RootKeyClass::Enrolment, T0.plus(days_100))
            .unwrap();
        let enrolment_cert = issue_key_certificate(
            &enrolment,
            RootKeyClass::Enrolment,
            &custody,
            &roots,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_signing_key.public_key(),
                subject: enrolment_caller.clone(),
                pod_uid: None,
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(Duration::from_secs(12 * 60 * 60)),
            },
        )
        .unwrap();

        let ledger_id = km.policy.ledger_checkpoint.clone();
        Self {
            km,
            roots,
            enrolment_signing_key,
            enrolment_cert,
            enrolment_custody: custody,
            ledger_id,
        }
    }

    /// The audit ledger's handle, bound to the ledger workload as its process would bind it.
    /// It shares the key manager, so [`ToggleableHsmKeyManager::set_unavailable`] reaches it.
    pub(crate) fn ledger_keys(&self) -> KeyHandle {
        self.keys_for(self.ledger_id.clone())
    }

    /// A handle on the same key manager bound to `workload`, for a ledger the access policy
    /// does not assign the checkpoint root.
    pub(crate) fn keys_for(&self, workload: SpiffeId) -> KeyHandle {
        KeyHandle::bind(Arc::new(self.km.clone()), workload)
    }

    pub(crate) fn enrol_node(
        &self,
        sa_name: &str,
        at: UnixMillis,
    ) -> (SpiffeId, SigningKey, EnrolledNodeAuditKey) {
        self.enrol_node_pod(sa_name, Some(default_pod_uid()), at)
    }

    pub(crate) fn enrol_node_pod(
        &self,
        sa_name: &str,
        pod: Option<PodUid>,
        at: UnixMillis,
    ) -> (SpiffeId, SigningKey, EnrolledNodeAuditKey) {
        let node_id = spiffe(sa_name);
        let svid_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let audit_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

        let req = sign_enrolment_request(
            node_id.clone(),
            pod.clone(),
            &svid_key,
            &audit_key,
            at,
            at.plus(Duration::from_secs(7 * 24 * 60 * 60)),
        )
        .unwrap();

        let svid_att = VerifiedSvidAttestation {
            spiffe_id: node_id.clone(),
            svid_public_key: svid_key.public_key(),
            svid_not_before: at,
            svid_not_after: at.plus(Duration::from_secs(60 * 60)),
            pod_uid: pod,
        };

        let enrolled = enrol_node_audit_key(
            &req,
            Some(&svid_att),
            &self.enrolment_signing_key,
            &self.enrolment_cert,
            &self.enrolment_custody,
            &self.roots,
            at,
        )
        .unwrap();

        (node_id, audit_key, enrolled)
    }
}

pub(crate) fn default_pod_uid() -> PodUid {
    PodUid::parse("pod-00000000-0000-4000-8000-000000000001").unwrap()
}

pub(crate) fn sample_receipt_body(
    node_id: &SpiffeId,
    seq: u64,
    timestamp: UnixMillis,
    operation_id: Option<OperationId>,
    minted_jti: Option<Jti>,
) -> ReceiptBody {
    sample_receipt_body_for_pod(
        node_id,
        Some(default_pod_uid()),
        seq,
        timestamp,
        operation_id,
        minted_jti,
    )
}

pub(crate) fn sample_receipt_body_for_pod(
    node_id: &SpiffeId,
    pod_uid: Option<PodUid>,
    seq: u64,
    timestamp: UnixMillis,
    operation_id: Option<OperationId>,
    minted_jti: Option<Jti>,
) -> ReceiptBody {
    let trace_hex = format!("01{:030x}", seq.max(1));

    ReceiptBody {
        schema: tatarus_audit_ledger::RECEIPT_SCHEMA.to_owned(),
        node_id: node_id.clone(),
        pod_uid,
        seq,
        timestamp,
        trace_id: TraceId::parse(&trace_hex).unwrap(),
        txn: Txn::from_random([0x11; 16]),
        sub: Subject::parse("usr_0123456789abcdef").unwrap(),
        actor: spiffe("refund-agent"),
        mode: EnforcementMode::Gateway,
        lower_assurance: false,
        backend: Some(BackendName::parse("payments-mcp").unwrap()),
        tool: Some(ToolName::parse("issue_refund").unwrap()),
        tool_pin: Some(sha256(b"pinned-tool-def")),
        arguments_keyed_hash: sha256(format!("keyed-arg-hmac-{seq}").as_bytes()),
        policy_bundle_version: 5,
        deciding_rule: None,
        decision: if minted_jti.is_some() && operation_id.is_none() {
            ReceiptDecision::TokenMint
        } else {
            ReceiptDecision::Allow
        },
        refusal_reason: None,
        operation_id,
        dispatch_outcome: Some(Outcome::Committed),
        minted_jti,
        partition_mode: false,
    }
}
