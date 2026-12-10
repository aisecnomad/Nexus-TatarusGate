//! A node audit key certified under development trust roots with an
//! attested hardware custody, and a dispatch-intent log over a local WAL
//! replica, as the gateway's binary builds them.

use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{KeyCustody, SpiffeId, SystemClock, TrustDomain};
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyHandle, KeyManager, KeyManagerError, PublicKey,
    RootKeyClass, Secret, SignatureAlgorithm, Signer, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_gateway::adapters::wal::{IntentDefaults, LocalReplica, WalIntentLog};
use tatarus_net::Address;
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, TrustRoot, TrustRoots, TrustRootsDocument,
    TrustSigner, WorkingKeyClass, issue_key_certificate, issue_node_certificate,
};
use tatarus_wal::client::ReplicaSpec;
use tatarus_wal::{NodeSigner, Replication, WalClient};

use super::{DOMAIN, now, spiffe};

const HOUR: Duration = Duration::from_secs(3_600);

/// A key manager that reports hardware custody, as an HSM-backed one does:
/// a node key certified under evaluation custody may not sign dispatch
/// intents.
pub struct HardwareManager(pub Arc<SoftwareKeyStore>);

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

/// A node signing key certified under development trust roots, as the
/// gateway's audit key is in a deployment.
pub struct NodePki {
    _dir: tempfile::TempDir,
    pub roots: TrustRoots,
    /// The canonical bytes of the trust roots document, as a deployment
    /// pins them.
    pub roots_bytes: Vec<u8>,
    pub signer: NodeSigner,
    pub chain: tatarus_trust::NodeChain,
    /// The node's audit key.
    pub key: Arc<SigningKey>,
}

pub fn named(name: &str) -> SpiffeId {
    spiffe(&format!("ns/tatarus-system/sa/{name}"))
}

impl NodePki {
    /// A node chain that carries its enrolment custody attestation, under
    /// trust roots with no people in them.
    pub fn new(node: &SpiffeId) -> Self {
        Self::issue(node, Vec::new(), true)
    }

    /// A node chain for `node` under trust roots that also list `signers`.
    /// Without `attested`, the chain lacks the custody attestation, as a
    /// chain copied from before enrolment recorded it does, and the WAL
    /// attributes its records at evaluation custody.
    pub fn issue(node: &SpiffeId, signers: Vec<TrustSigner>, attested: bool) -> Self {
        let now = now();
        let dir = tempfile::tempdir().unwrap();
        let policy = AccessPolicy {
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
        };
        let store: Arc<dyn KeyManager> = Arc::new(HardwareManager(Arc::new(
            SoftwareKeyStore::create(&dir.path().join("keys"), policy.clone()).unwrap(),
        )));
        let enrolment = KeyHandle::bind(store, policy.enrolment.clone());
        let day = Duration::from_secs(24 * 3_600);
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
            not_before: now.minus(day),
            not_after: now.plus(day * 100),
        })
        .collect();
        let document = TrustRootsDocument::new(
            TrustDomain::parse(DOMAIN).unwrap(),
            1,
            KeyCustody::Hardware,
            roots,
            signers,
        );
        let bytes = document.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();
        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let attestation = enrolment
            .attest_custody(RootKeyClass::Enrolment, now.plus(day))
            .unwrap();
        let enrolment_cert = issue_key_certificate(
            &enrolment,
            RootKeyClass::Enrolment,
            &attestation,
            &roots,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: named("enrolment"),
                pod_uid: None,
                issued_at: now.minus(HOUR * 2),
                not_before: now.minus(HOUR * 2),
                not_after: now.plus(HOUR * 10),
            },
        )
        .unwrap();
        let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
        let chain = issue_node_certificate(
            &enrolment_key,
            &enrolment_cert,
            NodeCertificateRequest {
                key: key.public_key(),
                subject: node.clone(),
                pod_uid: None,
                issued_at: now.minus(HOUR),
                not_before: now.minus(HOUR),
                not_after: now.plus(HOUR * 9),
            },
        )
        .unwrap();
        // The chain carries the custody attestation its enrolment
        // certificate was issued under, so the WAL attributes its records
        // at hardware custody.
        let chain = if attested {
            chain.with_custody_attestation(attestation.clone())
        } else {
            chain
        };
        let signing: Arc<dyn Signer> = key.clone();
        let signer = NodeSigner::new(signing, chain.clone(), &roots, now).unwrap();
        Self {
            _dir: dir,
            roots,
            roots_bytes: bytes,
            signer,
            chain,
            key,
        }
    }
}

pub fn defaults() -> IntentDefaults {
    IntentDefaults {
        registry_version: 7,
        policy_bundle_version: 3,
        call_window: Duration::from_secs(60),
    }
}

pub fn wal_log(pki: NodePki, dir: &std::path::Path, deadline: Duration) -> WalIntentLog {
    let replica_id = named("wal-local");
    let local = LocalReplica::open(
        &dir.join("wal"),
        replica_id.clone(),
        pki.chain.clone(),
        pki.roots.clone(),
        Arc::new(SystemClock),
    )
    .unwrap();
    let spec = ReplicaSpec {
        address: Address::from(std::net::SocketAddr::from(([127, 0, 0, 1], 1))),
        identity: replica_id,
    };
    let wal = WalClient::with_deadline(Replication::single(spec), Arc::new(local), deadline);
    WalIntentLog::new(
        wal,
        pki.signer,
        Arc::new(SystemClock),
        defaults(),
        tokio::runtime::Handle::current(),
    )
}
