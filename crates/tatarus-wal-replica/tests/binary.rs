//! The replica as a process: the binary, started from files, serving the WAL
//! over mutual TLS with certificates from the development authority, judged
//! by what a writer and a reader on the other end of a connection see.
//!
//! Every test runs at the real time, because the binary reads the system
//! clock: certificates, node chains and statements are made around it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs,
    unreachable_pub
)]

use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, Clock, KeyCustody, Namespace, OperationId, PersonId, PodUid, Reason, ResourceUri,
    Sha256Digest, SpiffeId, Subject, SystemClock, ToolName, TrustDomain, Txn, UnixMillis,
    UserHandle,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    AccessPolicy, KeyManager as _, RootKeyClass, SignatureAlgorithm, Signer, SigningKey,
    SoftwareKeyStore, sha256,
};
use tatarus_devpki::DevCa;
use tatarus_net::{Address, Client, IdentitySource, WorkloadIdentity};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, Role, TrustRoot, TrustRoots, TrustRootsDocument,
    TrustSigner, WorkingKeyClass, issue_key_certificate, issue_node_certificate, payload_type,
    sign_statement,
};
use tatarus_wal::statement::{BundleVersions, DispatchIntent};
use tatarus_wal::{
    MtlsTransport, NodeSigner, ReplicaSpec, Statement, Transport as _, TransportError, WalRecord,
};
use tempfile::TempDir;

/// A wait no test is meant to reach: a test that does has hung.
const PATIENCE: Duration = Duration::from_secs(30);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DOMAIN: &str = "wal.example";
const CLUSTER: &str = "receipts-eu-1";

fn spiffe(account: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{account}")).unwrap()
}

fn pod(n: u8) -> PodUid {
    PodUid::parse(&format!("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c{n:02}")).unwrap()
}

fn replica_id(n: usize) -> SpiffeId {
    spiffe(&format!("wal-{n}"))
}

fn engine() -> SpiffeId {
    spiffe("engine")
}

fn token_service() -> SpiffeId {
    spiffe("token-service")
}

fn auditor() -> SpiffeId {
    spiffe("auditor")
}

fn now() -> UnixMillis {
    SystemClock.now()
}

fn soon() -> tokio::time::Instant {
    tokio::time::Instant::now().checked_add(PATIENCE).unwrap()
}

// ---- The deployment's keys and files ------------------------------------------

/// The deployment: a development authority for workload certificates, the
/// platform's root keys, a platform administrator and a policy signer, the
/// trust-roots file pinned by its digest, and the enrolment key that
/// certifies node audit keys.
struct Rig {
    dir: TempDir,
    ca: DevCa,
    admin: SigningKey,
    reviewer: SigningKey,
    roots: Arc<TrustRoots>,
    roots_path: PathBuf,
    roots_digest: Sha256Digest,
    enrolment_key: SigningKey,
    enrolment_certificate: Envelope,
}

impl Rig {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let domain = TrustDomain::parse(DOMAIN).unwrap();
        let named = |account: &str| spiffe(account);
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
        let keys = SoftwareKeyStore::create(&dir.path().join("keys"), policy.clone()).unwrap();
        let at = now();
        let day = Duration::from_secs(24 * 60 * 60);
        let roots: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: keys.root_public_key(class).unwrap(),
                not_before: at.minus(day),
                not_after: at.plus(day),
            })
            .collect();
        let admin = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let signer = |key: &SigningKey, subject: &str, role: Role| TrustSigner {
            subject: PersonId::parse(subject).unwrap(),
            key: key.public_key(),
            roles: [role].into(),
            not_after: at.plus(day),
        };
        let bytes = TrustRootsDocument::new(
            domain.clone(),
            1,
            KeyCustody::Evaluation,
            roots,
            vec![
                signer(&admin, "person:5b2d0001", Role::PlatformAdmin),
                signer(&reviewer, "person:5b2d0002", Role::PolicySigner),
            ],
        )
        .to_canonical_bytes()
        .unwrap();
        let roots_path = dir.path().join("trust-roots.json");
        fs::write(&roots_path, &bytes).unwrap();
        let roots_digest = sha256(&bytes);
        let roots = Arc::new(TrustRoots::load(&bytes, &roots_digest).unwrap());

        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_certificate = issue_key_certificate(
            &keys,
            RootKeyClass::Enrolment,
            &policy.enrolment,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: policy.enrolment.clone(),
                pod_uid: None,
                issued_at: at.minus(HOUR.saturating_mul(2)),
                not_before: at.minus(HOUR.saturating_mul(2)),
                not_after: at.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        Self {
            ca: DevCa::generate(&domain).unwrap(),
            dir,
            admin,
            reviewer,
            roots,
            roots_path,
            roots_digest,
            enrolment_key,
            enrolment_certificate,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// A directory only this user can write, made fresh.
    fn private_dir(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    /// Writes the certificate chain, key and bundle `ca` issues `id` for
    /// `pod`, into `dir`.
    fn write_identity(ca: &DevCa, dir: &Path, id: &SpiffeId, pod: Option<&PodUid>) -> Identity {
        fs::create_dir_all(dir).unwrap();
        let issued = ca.issue_workload(id, pod, HOUR, now()).unwrap();
        let identity = Identity {
            chain: dir.join("chain.pem"),
            key: dir.join("key.pem"),
            bundle: dir.join("bundle.pem"),
        };
        fs::write(&identity.chain, issued.cert_chain_pem()).unwrap();
        fs::write(&identity.bundle, ca.bundle_pem()).unwrap();
        let mut key = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&identity.key)
            .unwrap();
        key.write_all(issued.private_key_pem().as_bytes()).unwrap();
        identity
    }

    /// The identity of a workload that calls the replica.
    fn source(&self, id: &SpiffeId, pod: Option<&PodUid>) -> Arc<IdentitySource> {
        let issued = self.ca.issue_workload(id, pod, HOUR, now()).unwrap();
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(identity, Arc::new(SystemClock))
    }

    fn transport(&self, id: &SpiffeId, pod: Option<&PodUid>) -> MtlsTransport {
        MtlsTransport::new(Client::new(self.source(id, pod)))
    }

    /// The signer of a node audit key certified for `id` in `pod`.
    fn node_signer(&self, id: &SpiffeId, pod: &PodUid) -> NodeSigner {
        let at = now();
        let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
        let chain = issue_node_certificate(
            &self.enrolment_key,
            &self.enrolment_certificate,
            NodeCertificateRequest {
                key: key.public_key(),
                subject: id.clone(),
                pod_uid: Some(pod.clone()),
                issued_at: at.minus(HOUR),
                not_before: at.minus(HOUR),
                not_after: at.plus(HOUR.saturating_mul(9)),
            },
        )
        .unwrap();
        let signer: Arc<dyn Signer> = key;
        NodeSigner::new(signer, chain, &self.roots, at).unwrap()
    }

    /// Writes `payload` as an access policy signed by `signers`, as
    /// `payload_type`.
    fn write_policy_as(
        &self,
        name: &str,
        payload: &Value,
        payload_type: &str,
        signers: &[&dyn Signer],
    ) -> PathBuf {
        let envelope =
            sign_statement(payload_type, &canonical_bytes_of(payload).unwrap(), signers).unwrap();
        let path = self.path(name);
        fs::write(&path, canonical_bytes_of(&envelope).unwrap()).unwrap();
        path
    }

    /// Writes `payload` as an access policy the platform administrator
    /// signed.
    fn write_policy(&self, name: &str, payload: &Value) -> PathBuf {
        self.write_policy_as(name, payload, payload_type::WAL_ACCESS, &[&self.admin])
    }
}

/// The files of a workload identity.
struct Identity {
    chain: PathBuf,
    key: PathBuf,
    bundle: PathBuf,
}

/// The cluster's policy: three replicas, an engine that writes intents and
/// outcomes, a Token Service that writes mints, an auditor that reads.
fn policy(version: u64) -> Value {
    json!({
        "version": version,
        "cluster": CLUSTER,
        "replicas": [replica_id(0), replica_id(1), replica_id(2)],
        "writers": [
            {"workload": engine(), "kinds": ["dispatch_intent", "dispatch_outcome"]},
            {"workload": token_service(), "kinds": ["mint_record"]},
        ],
        "resolvers": [spiffe("resolver")],
        "readers": [auditor()],
    })
}

/// An intent for operation `n`, written by `node` now.
fn intent(node: &SpiffeId, n: u16) -> Statement {
    let at = now();
    let digest = |b: u8| Sha256Digest::from_bytes([b; 32]);
    let platform = Namespace::parse("platform").unwrap();
    Statement::Intent(DispatchIntent {
        operation_id: OperationId::parse(&format!("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a{n:04x}"))
            .unwrap(),
        node: node.clone(),
        time: at,
        txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001").unwrap(),
        sub: Subject::User(UserHandle::from_bytes([7; 8])),
        actor: spiffe("assistant"),
        backend: BackendName::parse("payments").unwrap(),
        tool: ToolName::parse("pay.create").unwrap(),
        target: ResourceUri::parse("https://payments.example/v1/pay").unwrap(),
        request_digest: digest(1),
        idempotency_key_digest: Some(digest(2)),
        tool_pin: digest(3),
        registry_version: 3,
        policy_bundle_versions: BundleVersions::new(std::iter::once((platform, 4)).collect())
            .unwrap(),
        revocation_seq: 12,
        call_deadline: at.plus(Duration::from_secs(60)),
        high_impact: false,
        approval_h: None,
    })
}

fn signed_intent(signer: &NodeSigner, node: &SpiffeId, n: u16) -> WalRecord {
    signer.sign(&intent(node, n), &SystemClock).unwrap()
}

// ---- The binary, running ------------------------------------------------------

/// What one replica process is started with.
struct Launch {
    identity: Identity,
    trust_roots: PathBuf,
    trust_roots_sha256: String,
    cluster: String,
    access_policy: PathBuf,
    store_dir: PathBuf,
    state_dir: PathBuf,
}

impl Launch {
    /// Replica `n` of the rig's cluster, under `access_policy`, with its own
    /// store and state directories.
    fn replica(rig: &Rig, n: usize, access_policy: PathBuf) -> Self {
        Self {
            identity: Rig::write_identity(
                &rig.ca,
                &rig.path(&format!("wal-{n}-identity")),
                &replica_id(n),
                Some(&pod(u8::try_from(50 + n).unwrap())),
            ),
            trust_roots: rig.roots_path.clone(),
            trust_roots_sha256: rig.roots_digest.to_hex(),
            cluster: CLUSTER.to_owned(),
            access_policy,
            store_dir: rig.path(&format!("wal-{n}-store")),
            state_dir: rig.private_dir(&format!("wal-{n}-state")),
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tatarus-wal-replica"));
        command
            .arg("serve")
            .args(["--listen", "127.0.0.1:0"])
            .arg("--certificate-chain")
            .arg(&self.identity.chain)
            .arg("--private-key")
            .arg(&self.identity.key)
            .arg("--trust-bundle")
            .arg(&self.identity.bundle)
            .arg("--trust-roots")
            .arg(&self.trust_roots)
            .args(["--trust-roots-sha256", &self.trust_roots_sha256])
            .args(["--cluster", &self.cluster])
            .arg("--access-policy")
            .arg(&self.access_policy)
            .arg("--store-dir")
            .arg(&self.store_dir)
            .arg("--state-dir")
            .arg(&self.state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }

    /// Starts the replica and waits until it serves.
    fn serve(&self) -> Running {
        let mut running = Running::start(self.command());
        let line = running.wait_for("serving on ");
        let address = line
            .split("serving on ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap();
        running.address = Some(address.parse().unwrap());
        running
    }

    /// Starts the replica and expects it to refuse: returns all it said.
    fn refused(&self) -> String {
        let (succeeded, said) = Running::start(self.command()).exit();
        assert!(!succeeded, "the replica started; it said:\n{said}");
        assert!(!said.contains("serving on"), "{said}");
        said
    }
}

/// The binary and what it has written to stderr. Killed if a test ends
/// without stopping it.
struct Running {
    child: Child,
    lines: Receiver<String>,
    seen: Vec<String>,
    address: Option<SocketAddr>,
}

impl Running {
    fn start(mut command: Command) -> Self {
        let mut child = command.spawn().unwrap();
        let stderr = child.stderr.take().unwrap();
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines,
            seen: Vec::new(),
            address: None,
        }
    }

    /// Waits for a line that contains `text`, and returns it.
    fn wait_for(&mut self, text: &str) -> String {
        let deadline = Instant::now().checked_add(PATIENCE).unwrap();
        loop {
            match self
                .lines
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(line) => {
                    self.seen.push(line.clone());
                    if line.contains(text) {
                        return line;
                    }
                }
                Err(error) => panic!(
                    "no line with {text:?} ({error:?}); the replica said:\n{}",
                    self.seen.join("\n")
                ),
            }
        }
    }

    fn spec(&self, n: usize) -> ReplicaSpec {
        ReplicaSpec {
            address: Address::from(self.address.unwrap()),
            identity: replica_id(n),
        }
    }

    fn signal(&self, signal: Signal) {
        kill_process(Pid::from_child(&self.child), signal).unwrap();
    }

    /// Waits for the binary to exit: whether it succeeded, and all it said.
    fn exit(mut self) -> (bool, String) {
        let deadline = Instant::now().checked_add(PATIENCE).unwrap();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the replica did not exit; it said:\n{}",
                self.seen.join("\n")
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        loop {
            match self.lines.recv_timeout(PATIENCE) {
                Ok(line) => self.seen.push(line),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => panic!("stderr stayed open after exit"),
            }
        }
        (status.success(), self.seen.join("\n"))
    }

    /// As [`Self::stop`], from an async test: the wait runs on a blocking
    /// thread, so the test's own runtime goes on driving its clients'
    /// connections. A replica that is stopping sends each HTTP/2 client a
    /// `GOAWAY` and waits for its `PING` acknowledgement; a client whose
    /// runtime is blocked never sends one, and the replica would wait for
    /// it until the drain period ends.
    async fn stop_async(self) -> String {
        match tokio::task::spawn_blocking(move || self.stop()).await {
            Ok(said) => said,
            Err(error) => std::panic::resume_unwind(error.into_panic()),
        }
    }

    /// Stops the replica with `SIGTERM` and expects a clean exit.
    fn stop(self) -> String {
        self.signal(Signal::TERM);
        let (succeeded, said) = self.exit();
        assert!(
            succeeded,
            "the replica did not stop cleanly; it said:\n{said}"
        );
        assert!(said.contains("stopped"), "{said}");
        said
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _killed = self.child.kill();
            let _reaped = self.child.wait();
        }
    }
}

fn refusal(result: Result<impl std::fmt::Debug, TransportError>) -> Reason {
    match result {
        Err(TransportError::Refused(reason)) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The digests replica `n` holds, read by the auditor.
async fn held(rig: &Rig, replica: &Running, n: usize) -> Vec<Sha256Digest> {
    let reader = rig.transport(&auditor(), Some(&pod(9)));
    let page = reader
        .read_page(&replica.spec(n), 0, 100, soon())
        .await
        .unwrap();
    page.records
        .into_iter()
        .map(|wire| {
            let chain = wire.node_chain.clone();
            let stored = wire.into_stored().unwrap();
            stored
                .record
                .verify_with_chain(&chain, &rig.roots, now())
                .expect("a stored record verifies");
            stored.record.digest()
        })
        .collect()
}

// ---- What a writer and a reader see ---------------------------------------------

#[tokio::test]
async fn a_granted_writers_intent_is_acknowledged_after_it_is_stored_and_a_granted_reader_reads_it()
{
    let rig = Rig::new();
    let replica = Launch::replica(&rig, 0, rig.write_policy("policy.json", &policy(1))).serve();

    let engine_pod = pod(1);
    let signer = rig.node_signer(&engine(), &engine_pod);
    let record = signed_intent(&signer, &engine(), 1);
    let writer = rig.transport(&engine(), Some(&engine_pod));
    let ack = writer
        .append(&replica.spec(0), &record, soon())
        .await
        .unwrap();
    assert_eq!(ack.digest, record.digest());
    assert_eq!(ack.replica, replica_id(0));

    assert_eq!(held(&rig, &replica, 0).await, vec![record.digest()]);
    let health = writer.health(&replica.spec(0), soon()).await.unwrap();
    assert_eq!(health.replica, replica_id(0));
    assert_eq!(health.last_position, ack.position);
    drop(writer);
    replica.stop_async().await;
}

#[tokio::test]
async fn each_caller_gets_only_what_the_policy_grants() {
    let rig = Rig::new();
    let replica = Launch::replica(&rig, 0, rig.write_policy("policy.json", &policy(1))).serve();
    let spec = replica.spec(0);

    // The Token Service may write mint records, not intents: refused on the
    // payload type, before its signature is checked.
    let tokens_pod = pod(2);
    let tokens = rig.transport(&token_service(), Some(&tokens_pod));
    let forged = signed_intent(
        &rig.node_signer(&token_service(), &tokens_pod),
        &token_service(),
        2,
    );
    assert_eq!(
        refusal(tokens.append(&spec, &forged, soon()).await),
        Reason::RouteForbidden
    );

    // The auditor reads and writes nothing.
    let auditor_pod = pod(9);
    let auditor_signer = rig.node_signer(&auditor(), &auditor_pod);
    assert_eq!(
        refusal(
            rig.transport(&auditor(), Some(&auditor_pod))
                .append(
                    &spec,
                    &signed_intent(&auditor_signer, &auditor(), 3),
                    soon()
                )
                .await
        ),
        Reason::RouteForbidden
    );

    // The engine writes and does not read.
    let engine_pod = pod(1);
    let engine_transport = rig.transport(&engine(), Some(&engine_pod));
    assert_eq!(
        refusal(engine_transport.read_page(&spec, 0, 10, soon()).await),
        Reason::RouteForbidden
    );

    // A workload of the trust domain that the policy does not name may do
    // nothing, not even ask for the health report. Nor may a replica of the
    // cluster.
    for stranger in [spiffe("stranger"), replica_id(1)] {
        let stranger_pod = pod(7);
        let transport = rig.transport(&stranger, Some(&stranger_pod));
        let record = signed_intent(&rig.node_signer(&stranger, &stranger_pod), &stranger, 4);
        assert_eq!(
            refusal(transport.append(&spec, &record, soon()).await),
            Reason::RouteForbidden,
            "{stranger}"
        );
        assert_eq!(
            refusal(transport.read_page(&spec, 0, 10, soon()).await),
            Reason::RouteForbidden,
            "{stranger}"
        );
        assert_eq!(
            refusal(transport.health(&spec, soon()).await),
            Reason::RouteForbidden,
            "{stranger}"
        );
    }

    // Nothing was stored.
    assert!(held(&rig, &replica, 0).await.is_empty());
    drop((tokens, engine_transport));
    replica.stop_async().await;
}

#[tokio::test]
async fn a_caller_whose_certificate_names_no_pod_is_refused_at_the_handshake() {
    let rig = Rig::new();
    let replica = Launch::replica(&rig, 0, rig.write_policy("policy.json", &policy(1))).serve();
    let record = signed_intent(&rig.node_signer(&engine(), &pod(1)), &engine(), 1);
    let result = rig
        .transport(&engine(), None)
        .append(&replica.spec(0), &record, soon())
        .await;
    // Not a refusal by the replica's handler: the connection never gets
    // that far.
    assert!(matches!(result, Err(TransportError::Send(_))), "{result:?}");
    assert!(held(&rig, &replica, 0).await.is_empty());
    replica.stop_async().await;
}

// ---- What the replica refuses to start on ---------------------------------------

#[test]
fn the_replica_does_not_start_on_a_policy_it_cannot_accept() {
    let rig = Rig::new();
    let stranger = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut other_cluster = policy(1);
    other_cluster["cluster"] = json!("receipts-us-1");
    let mut without_this_replica = policy(1);
    without_this_replica["replicas"] = json!([replica_id(1), replica_id(2)]);
    let mut replica_writes = policy(1);
    replica_writes["writers"][0]["workload"] = json!(replica_id(0));
    let mut audit_mode = policy(1);
    audit_mode["audit_mode"] = json!(true);

    let cases: Vec<(&str, PathBuf)> = vec![
        (
            "signed by a key the trust roots do not name",
            rig.write_policy_as(
                "stranger.json",
                &policy(1),
                payload_type::WAL_ACCESS,
                &[&stranger],
            ),
        ),
        (
            "signed by a signer of the roots who is not a platform administrator",
            rig.write_policy_as(
                "reviewer.json",
                &policy(1),
                payload_type::WAL_ACCESS,
                &[&rig.reviewer],
            ),
        ),
        (
            "the administrator's signature over another kind of document",
            rig.write_policy_as(
                "readers.json",
                &policy(1),
                payload_type::REVOCATION_READERS,
                &[&rig.admin],
            ),
        ),
        (
            "for another cluster",
            rig.write_policy("other-cluster.json", &other_cluster),
        ),
        (
            "without this replica",
            rig.write_policy("without.json", &without_this_replica),
        ),
        (
            "granting this replica a write",
            rig.write_policy("replica-writes.json", &replica_writes),
        ),
        (
            "with a member this version does not know",
            rig.write_policy("audit-mode.json", &audit_mode),
        ),
    ];
    for (case, path) in cases {
        let said = Launch::replica(&rig, 0, path).refused();
        assert!(said.contains("--access-policy"), "{case}: {said}");
    }

    // Not an envelope at all, and no file.
    let garbage = rig.path("garbage.json");
    fs::write(&garbage, b"{\"policy\": \"everyone may write\"}").unwrap();
    for path in [garbage, rig.path("absent.json")] {
        let said = Launch::replica(&rig, 0, path).refused();
        assert!(said.contains("--access-policy"), "{said}");
    }

    // None of these moved the guard: the first acceptable policy is taken.
    let replica = Launch::replica(&rig, 0, rig.write_policy("policy.json", &policy(1))).serve();
    replica.stop();
}

#[tokio::test]
async fn a_policy_older_than_one_accepted_is_refused_at_the_next_start_and_records_survive() {
    let rig = Rig::new();
    let two = rig.write_policy("two.json", &policy(2));
    let launch = Launch::replica(&rig, 0, two.clone());
    let replica = launch.serve();
    let engine_pod = pod(1);
    let record = signed_intent(&rig.node_signer(&engine(), &engine_pod), &engine(), 1);
    rig.transport(&engine(), Some(&engine_pod))
        .append(&replica.spec(0), &record, soon())
        .await
        .unwrap();
    replica.stop_async().await;

    // An older policy: rolled back.
    let older = Launch {
        access_policy: rig.write_policy("one.json", &policy(1)),
        ..Launch::replica(&rig, 0, two.clone())
    };
    let said = older.refused();
    assert!(
        said.contains("rollback") || said.contains("lower"),
        "{said}"
    );

    // Another document under the version already accepted.
    let mut changed = policy(2);
    changed["readers"] = json!([auditor(), spiffe("someone-else")]);
    let same_version = Launch {
        access_policy: rig.write_policy("two-changed.json", &changed),
        ..Launch::replica(&rig, 0, two.clone())
    };
    let said = same_version.refused();
    assert!(said.contains("--access-policy"), "{said}");

    // The accepted policy again, on the same disk: the record is there.
    let replica = Launch::replica(&rig, 0, two).serve();
    assert_eq!(held(&rig, &replica, 0).await, vec![record.digest()]);
    replica.stop_async().await;
}

#[test]
fn a_second_process_cannot_share_the_version_guard_of_a_running_replica() {
    let rig = Rig::new();
    let path = rig.write_policy("policy.json", &policy(1));
    let first = Launch::replica(&rig, 0, path.clone());
    let running = first.serve();
    let second = Launch {
        store_dir: rig.path("second-store"),
        ..Launch::replica(&rig, 0, path)
    };
    let said = second.refused();
    assert!(said.contains("--state-dir"), "{said}");
    running.stop();
}

#[test]
fn the_replica_refuses_trust_roots_that_are_not_the_pinned_document() {
    let rig = Rig::new();
    let launch = Launch {
        trust_roots_sha256: Sha256Digest::from_bytes([9; 32]).to_hex(),
        ..Launch::replica(&rig, 0, rig.write_policy("policy.json", &policy(1)))
    };
    let said = launch.refused();
    assert!(said.contains("--trust-roots"), "{said}");
}

#[test]
fn the_replica_refuses_a_state_directory_another_user_could_write() {
    let rig = Rig::new();
    let launch = Launch::replica(&rig, 0, rig.write_policy("policy.json", &policy(1)));
    fs::set_permissions(&launch.state_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let said = launch.refused();
    assert!(said.contains("--state-dir"), "{said}");
    assert!(!launch.state_dir.join("wal-access-versions.json").exists());
}

#[test]
fn a_cluster_name_is_checked_before_any_file_is_read() {
    let rig = Rig::new();
    let launch = Launch {
        cluster: "Receipts-EU-1".to_owned(),
        trust_roots: rig.path("absent-roots.json"),
        access_policy: rig.path("absent-policy.json"),
        ..Launch::replica(&rig, 0, rig.path("absent-policy.json"))
    };
    let said = launch.refused();
    assert!(said.contains("--cluster"), "{said}");
    assert!(!said.contains("absent"), "{said}");
}

#[test]
fn a_replica_whose_certificate_is_outside_the_trust_domain_does_not_start() {
    let rig = Rig::new();
    let foreign_domain = TrustDomain::parse("other.example").unwrap();
    let foreign_ca = DevCa::generate(&foreign_domain).unwrap();
    let foreign = SpiffeId::parse("spiffe://other.example/ns/tatarus-system/sa/wal-0").unwrap();
    let launch = Launch {
        identity: Rig::write_identity(
            &foreign_ca,
            &rig.path("foreign-identity"),
            &foreign,
            Some(&pod(50)),
        ),
        ..Launch::replica(&rig, 0, rig.write_policy("policy.json", &policy(1)))
    };
    let said = launch.refused();
    assert!(said.contains("outside the trust domain"), "{said}");
}

// ---- Signals --------------------------------------------------------------------

#[tokio::test]
async fn sighup_reloads_the_identity_and_a_failed_reload_keeps_the_one_in_use() {
    let rig = Rig::new();
    let launch = Launch::replica(&rig, 0, rig.write_policy("policy.json", &policy(1)));
    let mut replica = launch.serve();
    let engine_pod = pod(1);
    let signer = rig.node_signer(&engine(), &engine_pod);

    // A renewed certificate for the same replica.
    Rig::write_identity(
        &rig.ca,
        rig.path("wal-0-identity").as_path(),
        &replica_id(0),
        Some(&pod(50)),
    );
    replica.signal(Signal::HUP);
    replica.wait_for("identity reloaded");
    rig.transport(&engine(), Some(&engine_pod))
        .append(
            &replica.spec(0),
            &signed_intent(&signer, &engine(), 1),
            soon(),
        )
        .await
        .unwrap();

    // A key file that is not a key: the reload fails and the replica keeps
    // serving with what it has.
    fs::write(&launch.identity.key, b"not a key").unwrap();
    replica.signal(Signal::HUP);
    replica.wait_for("identity not reloaded");
    rig.transport(&engine(), Some(&engine_pod))
        .append(
            &replica.spec(0),
            &signed_intent(&signer, &engine(), 2),
            soon(),
        )
        .await
        .unwrap();
    assert_eq!(held(&rig, &replica, 0).await.len(), 2);
    replica.stop_async().await;
}
