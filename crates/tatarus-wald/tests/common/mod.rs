//! What a deployment's operators hold, made for a test: a workload
//! certificate authority, pinned trust roots with a platform administrator,
//! node audit keys, and the files one replica is started from.
//!
//! Everything is valid at the wall clock's time, because the binary under
//! test reads the system clock.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process};
use tatarus_core::{
    Clock, Jti, KeyCustody, PersonId, PodUid, ResourceUri, ScopeName, SpiffeId, Subject,
    SystemClock, TrustDomain, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::keymanager::RootKeyClass;
use tatarus_crypto::{
    AccessPolicy, KeyManager, SignatureAlgorithm, Signer, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_devpki::DevCa;
use tatarus_net::{Address, Client, IdentitySource, WorkloadIdentity};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, Role, TrustRoot, TrustRoots, TrustRootsDocument,
    TrustSigner, WorkingKeyClass, issue_key_certificate, issue_node_certificate,
};
use tatarus_wal::statement::{MintKind, MintRecord, Scopes};
use tatarus_wal::{
    NodeSigner, ReplicaSpec, Statement, StatementKind, WalAccess, WalRecord, sign_access_document,
};
use tempfile::TempDir;

/// How long the binary has to say what a test waits for.
pub(crate) const PATIENCE: Duration = Duration::from_secs(30);
pub(crate) const DOMAIN: &str = "dev.example";
pub(crate) const DEPLOYMENT: &str = "cluster-a";
const HOUR: Duration = Duration::from_secs(60 * 60);

pub(crate) fn domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}

pub(crate) fn spiffe(namespace: &str, account: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{namespace}/sa/{account}")).unwrap()
}

pub(crate) fn replica_id(n: usize) -> SpiffeId {
    spiffe("tatarus-system", &format!("wal-{n}"))
}

pub(crate) fn token_service() -> SpiffeId {
    spiffe("tatarus-system", "token-service")
}

pub(crate) fn engine() -> SpiffeId {
    spiffe("gateway", "engine")
}

pub(crate) fn auditor() -> SpiffeId {
    spiffe("tatarus-system", "auditor")
}

pub(crate) fn pod(n: u8) -> PodUid {
    PodUid::parse(&format!("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c{n:02}")).unwrap()
}

/// The grants of the deployment these tests run: the Token Service writes
/// mint records, the engine writes intents and outcomes, an auditor reads.
pub(crate) fn grants() -> WalAccess {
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
        .allow_reader(auditor())
}

pub(crate) fn replicas(count: usize) -> BTreeSet<SpiffeId> {
    (0..count).map(replica_id).collect()
}

/// The deployment's authorities.
pub(crate) struct World {
    _keys: TempDir,
    pub(crate) ca: DevCa,
    pub(crate) roots_bytes: Vec<u8>,
    pub(crate) roots: TrustRoots,
    pub(crate) admin: SigningKey,
    pub(crate) policy_signer: SigningKey,
    enrolment_key: SigningKey,
    enrolment_cert: Envelope,
    now: UnixMillis,
}

impl World {
    pub(crate) fn new() -> Self {
        let now = SystemClock.now();
        let keys = TempDir::new().unwrap();
        let named = |name: &str| spiffe("tatarus-system", name);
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
        let store = SoftwareKeyStore::create(&keys.path().join("keys"), policy.clone()).unwrap();
        let day = HOUR.saturating_mul(24);
        let roots: Vec<TrustRoot> = [
            RootKeyClass::Issuer,
            RootKeyClass::Revocation,
            RootKeyClass::Freshness,
            RootKeyClass::Enrolment,
        ]
        .into_iter()
        .map(|class| TrustRoot {
            class,
            key: store.root_public_key(class).unwrap(),
            not_before: now.minus(day),
            not_after: now.plus(day.saturating_mul(100)),
        })
        .collect();
        let admin = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let policy_signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let signer = |name: &str, key: &SigningKey, role: Role| TrustSigner {
            subject: PersonId::parse(name).unwrap(),
            key: key.public_key(),
            roles: BTreeSet::from([role]),
            not_after: now.plus(day),
        };
        let roots_bytes = TrustRootsDocument::new(
            domain(),
            1,
            KeyCustody::Evaluation,
            roots,
            vec![
                signer("person:admin", &admin, Role::PlatformAdmin),
                signer("person:policy", &policy_signer, Role::PolicySigner),
            ],
        )
        .to_canonical_bytes()
        .unwrap();
        let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();

        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_cert = issue_key_certificate(
            &store,
            RootKeyClass::Enrolment,
            &policy.enrolment,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: named("enrolment"),
                pod_uid: None,
                issued_at: now.minus(HOUR),
                not_before: now.minus(HOUR),
                not_after: now.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        Self {
            _keys: keys,
            ca: DevCa::generate(&domain()).unwrap(),
            roots_bytes,
            roots,
            admin,
            policy_signer,
            enrolment_key,
            enrolment_cert,
            now,
        }
    }

    /// The signer of a node's audit key, certified for `subject`.
    pub(crate) fn node(&self, subject: &SpiffeId) -> NodeSigner {
        let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
        let chain = issue_node_certificate(
            &self.enrolment_key,
            &self.enrolment_cert,
            NodeCertificateRequest {
                key: key.public_key(),
                subject: subject.clone(),
                pod_uid: None,
                issued_at: self.now.minus(HOUR),
                not_before: self.now.minus(HOUR),
                not_after: self.now.plus(HOUR.saturating_mul(9)),
            },
        )
        .unwrap();
        let key: Arc<dyn Signer> = key;
        NodeSigner::new(key, KeyCustody::Hardware, chain, &self.roots, self.now).unwrap()
    }

    /// A client that presents `id`'s workload certificate, in `pod` if given.
    pub(crate) fn client(&self, id: &SpiffeId, pod: Option<&PodUid>) -> Client {
        let issued = self.ca.issue_workload(id, pod, HOUR, self.now).unwrap();
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        Client::new(IdentitySource::fixed(identity, Arc::new(SystemClock)))
    }

    /// The access document file, signed by the platform administrator.
    pub(crate) fn access(
        &self,
        version: u64,
        replicas: &BTreeSet<SpiffeId>,
        access: &WalAccess,
    ) -> Vec<u8> {
        self.access_signed_by(version, DEPLOYMENT, replicas, access, &self.admin)
    }

    pub(crate) fn access_signed_by(
        &self,
        version: u64,
        deployment: &str,
        replicas: &BTreeSet<SpiffeId>,
        access: &WalAccess,
        signer: &SigningKey,
    ) -> Vec<u8> {
        sign_access_document(version, deployment, replicas, access, &[signer]).unwrap()
    }

    /// A mint record for token `n`, signed now by `node`.
    pub(crate) fn mint(&self, node: &NodeSigner, n: u8) -> WalRecord {
        let statement = Statement::Mint(MintRecord {
            operation_id: None,
            jti: Jti::parse(&format!("5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b{n:04x}")).unwrap(),
            txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001").unwrap(),
            node: node.subject().clone(),
            time: SystemClock.now(),
            kind: MintKind::Exchange,
            sub: Subject::User(UserHandle::from_bytes([7; 8])),
            actor: spiffe("agents", "assistant"),
            audience: ResourceUri::parse("https://payments.example/v1").unwrap(),
            scope: Scopes::new(
                std::iter::once(ScopeName::parse("payments:write").unwrap()).collect(),
            )
            .unwrap(),
            hops_left: 1,
            approval_h: None,
            request_digest: None,
        });
        node.sign(&statement, &SystemClock).unwrap()
    }
}

// ---- The files of one replica ----------------------------------------------

/// The directory one replica is started from.
pub(crate) struct ReplicaFiles {
    pub(crate) dir: TempDir,
    pub(crate) id: SpiffeId,
    bind: String,
}

impl ReplicaFiles {
    /// Files for replica `n` of [`DEPLOYMENT`], with `access` as its access
    /// document.
    pub(crate) fn new(world: &World, n: usize, access: &[u8]) -> Self {
        let files = Self {
            dir: TempDir::new().unwrap(),
            id: replica_id(n),
            bind: "127.0.0.1:0".to_owned(),
        };
        fs::create_dir(files.path("state")).unwrap();
        fs::set_permissions(files.path("state"), fs::Permissions::from_mode(0o700)).unwrap();
        files.write("trust-roots.json", &world.roots_bytes);
        files.write("access.json", access);
        let issued = world
            .ca
            .issue_workload(&files.id, None, HOUR, SystemClock.now())
            .unwrap();
        files.write("tls.crt", issued.cert_chain_pem().as_bytes());
        files.write("tls.key", issued.private_key_pem().as_bytes());
        fs::set_permissions(files.path("tls.key"), fs::Permissions::from_mode(0o600)).unwrap();
        files.write("bundle.crt", world.ca.bundle_pem().as_bytes());
        files.write_config(world, |_| {});
        files
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub(crate) fn write(&self, name: &str, bytes: &[u8]) {
        fs::write(self.path(name), bytes).unwrap();
    }

    /// Writes the configuration, after `change` has had its way with it.
    pub(crate) fn write_config(&self, world: &World, change: impl FnOnce(&mut serde_json::Value)) {
        let mut config = serde_json::json!({
            "bind": self.bind,
            "deployment": DEPLOYMENT,
            "identity": {
                "certificate_chain": self.path("tls.crt"),
                "private_key": self.path("tls.key"),
                "trust_bundle": self.path("bundle.crt"),
            },
            "trust_roots": self.path("trust-roots.json"),
            "trust_roots_sha256": sha256(&world.roots_bytes).to_hex(),
            "access": self.path("access.json"),
            "log_dir": self.path("log"),
            "state_dir": self.path("state"),
        });
        change(&mut config);
        self.write("wald.json", &serde_json::to_vec(&config).unwrap());
    }

    /// Makes later starts bind `address`, so that a restarted replica is
    /// where its writers expect it.
    pub(crate) fn pin_address(&mut self, world: &World, address: SocketAddr) {
        self.bind = address.to_string();
        self.write_config(world, |_| {});
    }

    pub(crate) fn log_was_opened(&self) -> bool {
        self.path("log").exists()
    }

    fn command(&self, subcommand: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tatarus-wald"));
        command
            .arg(subcommand)
            .arg("--config")
            .arg(self.path("wald.json"))
            .stdin(Stdio::null());
        command
    }

    /// Runs `check-config`: whether it succeeded, its stdout and its stderr.
    pub(crate) fn check(&self) -> (bool, String, String) {
        let output = self.command("check-config").output().unwrap();
        (
            output.status.success(),
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    /// Starts `serve` and returns once the replica is listening.
    pub(crate) fn serve(&self) -> Process {
        let mut process = self.spawn();
        let line = process.wait_for("receipt WAL replica listening");
        process.address = Some(address_in(&line));
        process.start_line = line;
        process
    }

    /// Starts `serve` and expects it to refuse: what it said on stderr.
    pub(crate) fn serve_refused(&self) -> String {
        let (ok, said) = self.spawn().exit();
        assert!(!ok, "the replica started; it said:\n{said}");
        assert!(
            !said.contains("receipt WAL replica listening"),
            "the replica listened before it refused:\n{said}"
        );
        said
    }

    /// Starts `serve` without waiting for it to listen.
    pub(crate) fn spawn_serve(&self) -> Process {
        self.spawn()
    }

    fn spawn(&self) -> Process {
        let mut command = self.command("serve");
        command.stdout(Stdio::null()).stderr(Stdio::piped());
        Process::start(command)
    }
}

fn address_in(line: &str) -> SocketAddr {
    let (_, rest) = line
        .split_once("addr=\"")
        .expect("the line names an address");
    let (address, _) = rest.split_once('"').unwrap();
    address.parse().unwrap()
}

// ---- The binary, running ----------------------------------------------------

/// The binary and what it has written to stderr. Killed if a test ends
/// without stopping it.
pub(crate) struct Process {
    child: Child,
    lines: Receiver<String>,
    seen: Vec<String>,
    address: Option<SocketAddr>,
    start_line: String,
}

impl Process {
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
            start_line: String::new(),
        }
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address.expect("the replica is listening")
    }

    /// The line the replica wrote when it began to listen.
    pub(crate) fn start_line(&self) -> &str {
        &self.start_line
    }

    pub(crate) fn spec(&self, id: &SpiffeId) -> ReplicaSpec {
        ReplicaSpec {
            address: Address::from(self.address()),
            identity: id.clone(),
        }
    }

    /// Waits for a line that contains `text`, and returns it.
    pub(crate) fn wait_for(&mut self, text: &str) -> String {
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
                    "no line with {text:?} ({error:?}); the binary said:\n{}",
                    self.seen.join("\n")
                ),
            }
        }
    }

    /// Sends `SIGHUP` and waits for the result of this reload.
    pub(crate) fn reload(&mut self) -> String {
        kill_process(Pid::from_child(&self.child), Signal::HUP).unwrap();
        self.wait_for("access document")
    }

    /// Sends `SIGTERM` and waits for a clean exit: all the binary said.
    pub(crate) fn stop(self) -> String {
        kill_process(Pid::from_child(&self.child), Signal::TERM).unwrap();
        let (ok, said) = self.exit();
        assert!(ok, "the replica did not stop cleanly; it said:\n{said}");
        said
    }

    /// Sends `SIGTERM` and waits for the exit: whether it succeeded, and all
    /// the binary said.
    pub(crate) fn terminate(self) -> (bool, String) {
        kill_process(Pid::from_child(&self.child), Signal::TERM).unwrap();
        self.exit()
    }

    /// Kills the process without letting it finish anything.
    pub(crate) fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// Waits for the binary to exit: whether it succeeded, and all it said.
    pub(crate) fn exit(mut self) -> (bool, String) {
        let deadline = Instant::now().checked_add(PATIENCE).unwrap();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the binary did not exit; it said:\n{}",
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
}

impl Drop for Process {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _killed = self.child.kill();
            let _reaped = self.child.wait();
        }
    }
}
