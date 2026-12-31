//! The processing server as an operator runs it: the binary, started from
//! files on disk, answering Envoy over mutual TLS, reloaded with `SIGHUP`
//! and stopped with `SIGTERM`; and refusing to start on inputs it must not
//! serve with.
//!
//! The revocation authority is a real distribution service on loopback. The
//! write-ahead log replica is an address nothing listens on: no call made
//! here reaches its dispatch intent.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::deployment::{World, domain, issuer, token_service_id};
use common::envoy::{check_request, check_request_as_map, connect, envoy};
use common::{DOMAIN, engine, spiffe};
use rustix::process::{Pid, Signal, kill_process};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Clock, PodUid, Sha256Digest, SpiffeId, SystemClock, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_devpki::DevCa;
use tatarus_extproc_server::Code;
use tatarus_net::{IdentitySource, ServerTlsPolicy, WorkloadIdentity, server_config};
use tatarus_registry::RegistryFile;
use tatarus_revocation_api::serve_distribution;
use tatarus_revocation_state::revocation::Authority;
use tatarus_revocation_state::signing_key_from_seed;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};

/// How long the binary has to say what a test waits for.
const PATIENCE: Duration = Duration::from_secs(30);
const CLUSTER: &str = "local";
const ENTRY_SEED: [u8; 32] = [41; 32];
const FRESHNESS_SEED: [u8; 32] = [42; 32];
const NODE_SEED: [u8; 32] = [43; 32];
/// Nothing listens here: the discard port on loopback.
const NOWHERE: &str = "127.0.0.1:9";

fn revocation_id() -> SpiffeId {
    spiffe("tatarus-system", "revocation")
}

fn pod() -> PodUid {
    PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33").unwrap()
}

/// An identity from `ca` for `id` in `pod`, valid now.
fn source(ca: &DevCa, id: &SpiffeId, pod: Option<&PodUid>) -> Arc<IdentitySource> {
    let issued = ca
        .issue_workload(id, pod, Duration::from_secs(3600), SystemClock.now())
        .unwrap();
    let identity = WorkloadIdentity::from_pem(
        issued.cert_chain_pem().as_bytes(),
        issued.private_key_pem().as_bytes(),
        ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    IdentitySource::fixed(identity, Arc::new(SystemClock))
}

// ---- What a node is started from ---------------------------------------------------

/// The files of one node, written as an operator holds them: the signed
/// state, the node's workload identity and audit key, and the revocation
/// authority's public keys.
struct Files {
    dir: TempDir,
    world: World,
    ca: DevCa,
}

impl Files {
    fn new() -> Self {
        Self::at(common::NOW)
    }

    fn at(now: UnixMillis) -> Self {
        let files = Self {
            dir: TempDir::new().unwrap(),
            world: World::new_at(now),
            ca: DevCa::generate(&domain()).unwrap(),
        };
        fs::create_dir(files.path("state")).unwrap();
        files.write("trust-roots.json", &files.world.roots_bytes);
        files.write(
            "working-certificates.json",
            &serde_json::to_vec(files.world.token_service.published_working_certificates())
                .unwrap(),
        );
        let registry = files.world.registry_file_at(1);
        files.write_registry(&registry);
        let bundle = files
            .world
            .policy_bundle(&files.world.schema_of(&registry), 1);
        files.write("policy-bundle.json", &canonical_bytes_of(&bundle).unwrap());

        files.write_identity(&engine());
        files.write("bundle.crt", files.ca.bundle_pem().as_bytes());
        files.write_private("audit.key", &NODE_SEED);
        files.write_audit_chain(&engine());
        for (name, seed) in [
            ("revocation-entry.pub", ENTRY_SEED),
            ("revocation-freshness.pub", FRESHNESS_SEED),
        ] {
            let key = signing_key_from_seed(&seed).unwrap().public_key();
            files.write(name, key.as_bytes());
        }
        files
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        fs::write(self.path(name), bytes).unwrap();
    }

    fn write_private(&self, name: &str, bytes: &[u8]) {
        self.write(name, bytes);
        fs::set_permissions(self.path(name), fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The node's workload certificate and key, for `id` in the node's pod.
    fn write_identity(&self, id: &SpiffeId) {
        let issued = self
            .ca
            .issue_workload(
                id,
                Some(&pod()),
                Duration::from_secs(3600),
                SystemClock.now(),
            )
            .unwrap();
        self.write("node.crt", issued.cert_chain_pem().as_bytes());
        self.write_private("node.pem", issued.private_key_pem().as_bytes());
    }

    fn write_sender_identity(&self, id: &SpiffeId) -> Sha256Digest {
        let issued = self
            .ca
            .issue_workload(
                id,
                Some(&pod()),
                Duration::from_secs(3600),
                SystemClock.now(),
            )
            .unwrap();
        self.write("sender.crt", issued.cert_chain_pem().as_bytes());
        self.write_private("sender.pem", issued.private_key_pem().as_bytes());
        sha256(issued.certificate_der())
    }

    fn add_sender(&self, command: &mut Command) {
        command
            .arg("--sender-certificate-chain")
            .arg(self.path("sender.crt"))
            .arg("--sender-private-key")
            .arg(self.path("sender.pem"))
            .arg("--sender-trust-bundle")
            .arg(self.path("bundle.crt"));
    }

    fn write_registry(&self, file: &RegistryFile) {
        self.write("registry.json", &self.world.signed_registry(file));
    }

    /// A chain that certifies the audit key for `subject`.
    fn write_audit_chain(&self, subject: &SpiffeId) {
        let key = signing_key_from_seed(&NODE_SEED).unwrap().public_key();
        let chain = self.world.node_chain(subject, key, SystemClock.now());
        self.write("audit-chain.json", &serde_json::to_vec(&chain).unwrap());
    }

    fn state_files(&self) -> Vec<String> {
        fs::read_dir(self.path("state"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    /// The command that serves from these files on an ephemeral loopback
    /// port, following the revocation authority at `authority`.
    fn serve(&self, authority: &str) -> Command {
        self.serve_with_token_service(authority, NOWHERE)
    }

    fn serve_with_token_service(&self, authority: &str, tokens: &str) -> Command {
        let mut command = self.base_command(authority, tokens);
        command.arg("--evaluation-adapters");
        command
    }

    fn serve_without_adapters(&self, authority: &str) -> Command {
        self.base_command(authority, NOWHERE)
    }

    fn base_command(&self, authority: &str, tokens: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tatarus-extproc-server"));
        command
            .arg("serve")
            .args(["--listen", "127.0.0.1:0"])
            .arg("--certificate-chain")
            .arg(self.path("node.crt"))
            .arg("--private-key")
            .arg(self.path("node.pem"))
            .arg("--trust-bundle")
            .arg(self.path("bundle.crt"))
            .args(["--trust-domain", DOMAIN])
            .args(["--envoy", envoy().as_str()])
            .args(["--issuer", issuer().as_str()])
            .args(["--token-service", token_service_id().as_str()])
            .args(["--token-service-address", tokens])
            .arg("--trust-roots")
            .arg(self.path("trust-roots.json"))
            .args([
                "--trust-roots-sha256",
                &sha256(&self.world.roots_bytes).to_hex(),
            ])
            .arg("--registry")
            .arg(self.path("registry.json"))
            .arg("--working-certificates")
            .arg(self.path("working-certificates.json"))
            .arg("--policy-bundle")
            .arg(self.path("policy-bundle.json"))
            .arg("--state-dir")
            .arg(self.path("state"))
            .args(["--revocation-authority", authority])
            .args(["--revocation-authority-id", revocation_id().as_str()])
            .args(["--revocation-cluster", CLUSTER])
            .arg("--revocation-entry-key")
            .arg(self.path("revocation-entry.pub"))
            .arg("--revocation-freshness-key")
            .arg(self.path("revocation-freshness.pub"))
            .args([
                "--wal-replica",
                &format!("{NOWHERE}={}", spiffe("tatarus-system", "wal-0")),
            ])
            .arg("--node-key")
            .arg(self.path("audit.key"))
            .arg("--node-chain")
            .arg(self.path("audit-chain.json"))
            .args(["--message-timeout-ms", "2000"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }
}

// ---- The binary, running -----------------------------------------------------------

/// The binary and what it has written to stderr. Killed if a test ends
/// without stopping it.
struct Running {
    child: Child,
    lines: Receiver<String>,
    seen: Vec<String>,
}

/// Runs a blocking wait off the Tokio worker thread when called inside a
/// multi-threaded async test so in-process servers (KeyService, Authority)
/// are never starved while waiting for child stderr or exit.
fn run_blocking<T>(operation: impl FnOnce() -> T) -> T {
    if matches!(
        tokio::runtime::Handle::try_current().map(|handle| handle.runtime_flavor()),
        Ok(tokio::runtime::RuntimeFlavor::MultiThread)
    ) {
        tokio::task::block_in_place(operation)
    } else {
        operation()
    }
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
        }
    }

    /// Returns an already-seen line containing `text`, or waits for a new one.
    fn wait_until_seen(&mut self, text: &str) -> String {
        if let Some(line) = self.seen.iter().find(|line| line.contains(text)) {
            return line.clone();
        }
        self.wait_for(text)
    }

    /// Waits for a line that contains `text`, and returns it.
    fn wait_for(&mut self, text: &str) -> String {
        run_blocking(|| {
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
        })
    }

    fn signal(&self, signal: Signal) {
        kill_process(Pid::from_child(&self.child), signal).unwrap();
    }

    /// Waits for the binary to exit: whether it succeeded, and all it said.
    fn exit(mut self) -> (bool, String) {
        run_blocking(|| {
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
        })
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

/// The revocation authority's distribution service on loopback, which
/// lets the node read its feed.
struct Served {
    address: SocketAddr,
    _dir: TempDir,
    _updates: watch::Sender<()>,
    _stop: oneshot::Sender<()>,
}

async fn serve_authority(ca: &DevCa) -> Served {
    let dir = TempDir::new().unwrap();
    let journal = dir.path().join("kills");
    Authority::initialize(&journal).unwrap();
    let authority = Arc::new(Mutex::new(
        Authority::open(
            &journal,
            CLUSTER,
            signing_key_from_seed(&ENTRY_SEED).unwrap(),
            signing_key_from_seed(&FRESHNESS_SEED).unwrap(),
        )
        .unwrap(),
    ));
    let tls = server_config(
        source(ca, &revocation_id(), None),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (updates, published) = watch::channel(());
    let (stop, stopped) = oneshot::channel();
    tokio::spawn(serve_distribution(
        listener,
        tls,
        authority,
        BTreeSet::from([engine()]),
        published,
        async move {
            let _stopped = stopped.await;
        },
    ));
    Served {
        address,
        _dir: dir,
        _updates: updates,
        _stop: stop,
    }
}

/// The address in the binary's "serving on" line.
fn served_address(line: &str) -> SocketAddr {
    let rest = line.split("serving on ").nth(1).unwrap();
    rest.split(' ').next().unwrap().parse().unwrap()
}

// The real Token Service serves its current signed keys, with a catalog that
// admits only the separate sender as a forwarding gateway. This catches a
// processor that exchanges as the sender but refreshes keys as the listener.
struct NoMintLog;

impl tatarus_tokend::MintLog for NoMintLog {
    fn record<'a>(
        &'a self,
        _: &'a tatarus_wal::statement::MintRecord,
    ) -> tatarus_tokend::mintlog::BoxFuture<'a, Result<(), tatarus_tokend::MintLogUnavailable>>
    {
        Box::pin(async { Err(tatarus_tokend::MintLogUnavailable::outage()) })
    }
}

struct NoRevocation;

impl tatarus_tokend::RevocationSource for NoRevocation {
    fn current(
        &self,
    ) -> Result<Arc<tatarus_token_service::RevocationSet>, tatarus_tokend::StaleRevocation> {
        Err(tatarus_tokend::StaleRevocation)
    }
}

type KeyObservation = (SpiffeId, Sha256Digest, http::StatusCode);

struct KeyService {
    address: SocketAddr,
    observed: Arc<Mutex<Vec<KeyObservation>>>,
    stop: oneshot::Sender<()>,
    served: tokio::task::JoinHandle<tatarus_net::ShutdownReport>,
}

impl KeyService {
    async fn start(files: &Files, sender: &SpiffeId) -> Self {
        let mut catalog = common::deployment::catalog_document();
        catalog.version = 2;
        catalog.forwarding_gateways = BTreeSet::from([sender.clone()]);
        let signers: [&dyn tatarus_crypto::Signer; 2] =
            [&files.world.reviewer_a, &files.world.reviewer_b];
        let signed = tatarus_token_service::sign_minimal_entry_catalog(
            &catalog,
            &files.world.roots,
            &signers,
            2,
            SystemClock.now(),
        )
        .unwrap();
        let catalog = tatarus_token_service::SignedEntryCatalog::load_from_bytes(
            &signed,
            &files.world.roots,
            2,
            SystemClock.now(),
        )
        .unwrap();
        assert!(catalog.is_forwarding_gateway(sender));
        assert!(!catalog.is_forwarding_gateway(&engine()));
        let mut service = files.world.another_token_service();
        service.update_catalog(catalog).unwrap();
        let (bindings, _) =
            tatarus_tokend::PodBindingJournal::open(&files.path("pod-bindings"), &mut service)
                .unwrap();
        let identity = source(&files.ca, &token_service_id(), None);
        let tls = server_config(
            identity.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain()]),
                require_pod_uid: true,
            },
        )
        .unwrap();
        let endpoint = Arc::new(tatarus_tokend::TokenEndpoint::new(
            tatarus_tokend::EndpointParts {
                service,
                roots: Arc::new(files.world.roots.clone()),
                revocation: Arc::new(NoRevocation),
                log: Arc::new(NoMintLog),
                key_manager: files.world.km.clone(),
                clock: Arc::new(SystemClock),
                identity,
                replay: None,
                request_timeout: Duration::from_secs(2),
                admission: tatarus_tokend::AdmissionLimits::default(),
                bindings,
            },
        ));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let observations = observed.clone();
        let handler = move |request: http::Request<hyper::body::Incoming>,
                            peer: Arc<tatarus_net::PeerIdentity>| {
            let endpoint = endpoint.clone();
            let observations = observations.clone();
            async move {
                assert_eq!(request.uri().path(), tatarus_token_api::wire::KEYS_PATH);
                assert_eq!(request.method(), http::Method::GET);
                let response = endpoint.handle(request, &peer).await;
                observations.lock().unwrap().push((
                    peer.spiffe_id().clone(),
                    *peer.certificate_thumbprint(),
                    response.status(),
                ));
                response
            }
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let served = tokio::spawn(tatarus_net::serve(
            listener,
            tls,
            tatarus_net::ServerLimits::default(),
            handler,
            async {
                let _stopped = stopped.await;
            },
        ));
        Self {
            address,
            observed,
            stop,
            served,
        }
    }

    async fn wait_for_key(&self, sender: &SpiffeId, thumbprint: Sha256Digest, after: usize) {
        tokio::time::timeout(PATIENCE, async {
            loop {
                if self
                    .observed
                    .lock()
                    .unwrap()
                    .iter()
                    .skip(after)
                    .any(|(id, key, status)| {
                        id == sender && *key == thumbprint && *status == http::StatusCode::OK
                    })
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a key refresh used the current sender identity");
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        let report = tokio::time::timeout(PATIENCE, self.served)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(report.connections_cut_off, 0);
    }
}

// ---- Tests ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binary_serves_envoy_reloads_on_sighup_and_stops_on_sigterm() {
    let files = Files::new();
    let authority = serve_authority(&files.ca).await;
    let mut node = Running::start(files.serve(&authority.address.to_string()));
    node.wait_until_seen("registry version 1, policy bundle version 1");
    let address = served_address(&node.wait_until_seen("serving on "));
    node.wait_until_seen("revocation replica fresh at sequence 0");

    // Envoy, in its pod, is answered.
    let mut envoy_client = connect(
        address,
        source(&files.ca, &envoy(), Some(&pod())),
        &engine(),
    )
    .await
    .unwrap();
    let answer = envoy_client
        .try_check(&check_request(None, None, &[]))
        .await
        .unwrap();
    assert_eq!(answer.status, i32::from(Code::OK.value()));
    assert!(answer.message.is_some());
    // Another workload of the trust domain is not Envoy.
    let mut other = connect(
        address,
        source(&files.ca, &spiffe("gateway", "not-envoy"), Some(&pod())),
        &engine(),
    )
    .await
    .unwrap();
    let refused = other
        .try_check(&check_request(None, None, &[]))
        .await
        .unwrap();
    assert_eq!(refused.status, i32::from(Code::PERMISSION_DENIED.value()));
    assert!(refused.message.is_none());
    // Envoy whose certificate names no pod is turned away by TLS.
    let unpodded = match connect(address, source(&files.ca, &envoy(), None), &engine()).await {
        Err(_) => None,
        Ok(mut client) => client.try_check(&check_request(None, None, &[])).await.ok(),
    };
    assert!(unpodded.is_none(), "answered without a pod");

    // A reload of what is on disk takes it again.
    node.signal(Signal::HUP);
    node.wait_for("trust reloaded, registry version 1");
    node.wait_for("node audit key reloaded");
    node.wait_for("identity reloaded");

    // A Registry whose tools need another Cedar schema than the running
    // bundle was proved against is refused, and the loaded trust stays.
    files.write_registry(&files.world.registry_file_with_more_tools(2));
    node.signal(Signal::HUP);
    let line = node.wait_for("trust not reloaded");
    assert!(line.contains("another Cedar schema"), "{line}");
    node.wait_for("identity reloaded");
    let answer = envoy_client
        .try_check(&check_request(None, None, &[]))
        .await
        .unwrap();
    assert_eq!(answer.status, i32::from(Code::OK.value()));

    // A later Registry with the running bundle's schema is taken.
    files.write_registry(&files.world.registry_file_at(3));
    node.signal(Signal::HUP);
    node.wait_for("trust reloaded, registry version 3");
    node.wait_for("identity reloaded");

    // The node stays the workload its audit key is certified for: a
    // certificate for another one, put in its place, is not taken.
    files.write_identity(&spiffe("gateway", "another-engine"));
    node.signal(Signal::HUP);
    node.wait_for("identity not reloaded");

    node.signal(Signal::TERM);
    let (succeeded, said) = node.exit();
    assert!(succeeded, "{said}");
    assert!(said.contains("stopped"), "{said}");
}

/// What the server and its libraries log reaches standard error, one line
/// an event: a `Check` in the map form is refused, and the binary says why.
/// The bearer token the request carried is on no line it writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binary_logs_why_it_refused_a_check_but_not_its_credential() {
    let token = "tatarus-test-bearer-5f0c1d2e3a4b";
    let bearer = format!("Bearer {token}");
    let files = Files::new();
    let authority = serve_authority(&files.ca).await;
    let mut node = Running::start(files.serve(&authority.address.to_string()));
    let address = served_address(&node.wait_for("serving on "));
    let mut envoy_client = connect(
        address,
        source(&files.ca, &envoy(), Some(&pod())),
        &engine(),
    )
    .await
    .unwrap();
    let answer = envoy_client
        .try_check(&check_request_as_map(
            None,
            None,
            &[("authorization", bearer.as_str())],
        ))
        .await
        .unwrap();
    assert_eq!(answer.status, i32::from(Code::OK.value()));
    let Some(tatarus_extproc_server::proto::HttpResponse::DeniedResponse(denied)) =
        answer.message.and_then(|m| m.http_response)
    else {
        panic!("not denied");
    };
    assert_eq!(denied.status.map(|s| s.code), Some(403));
    let line = node.wait_for("encode_raw_headers");
    assert!(line.starts_with("ts="), "{line}");
    assert!(
        line.contains(" level=ERROR target=tatarus_extproc_server::service message=\""),
        "{line}"
    );
    node.signal(Signal::TERM);
    let (succeeded, said) = node.exit();
    assert!(succeeded, "{said}");
    assert!(!said.contains(token), "{said}");
}

#[test]
fn the_binary_refuses_to_start_without_security_adapters_or_the_evaluation_escape() {
    let files = Files::new();
    let (succeeded, said) = Running::start(files.serve_without_adapters(NOWHERE)).exit();
    assert!(!succeeded, "{said}");
    assert!(said.contains("security adapters are required"), "{said}");
    assert!(!said.contains("serving on"), "{said}");
    assert!(files.state_files().is_empty(), "{:?}", files.state_files());
}

#[test]
fn armed_security_adapters_require_accounting_before_reading_files_or_moving_guards() {
    let files = Files::new();
    for with_budget in [false, true] {
        let mut command = files.serve_without_adapters(NOWHERE);
        command
            .arg("--security-adapters")
            .arg(files.path("not-loaded.json"));
        if with_budget {
            command
                .arg("--revocation-journal-budget")
                .arg(files.path("not-loaded-either.json"));
        }
        let (succeeded, said) = Running::start(command).exit();
        assert!(!succeeded, "{said}");
        assert!(
            said.contains("--security-adapters requires --accounting-dir"),
            "{said}"
        );
        assert!(!said.contains("serving on"), "{said}");
        assert!(files.state_files().is_empty(), "{:?}", files.state_files());
    }
}

#[cfg(unix)]
#[test]
fn the_binary_initializes_accounting_once_and_resumes_the_same_directory() {
    use std::os::unix::fs::PermissionsExt;
    let files = Files::new();
    let directory = files.path("accounting");
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    for initialize in [true, false] {
        let mut command = files.serve(NOWHERE);
        command.arg("--accounting-dir").arg(&directory);
        if initialize {
            command.arg("--initialize-accounting");
        }
        let mut node = Running::start(command);
        node.wait_for("serving on ");
        node.signal(Signal::TERM);
        let (succeeded, said) = node.exit();
        assert!(succeeded, "{said}");
        assert!(directory.join("accounting.json").is_file());
    }
    let mut reset = files.serve(NOWHERE);
    reset
        .arg("--accounting-dir")
        .arg(directory)
        .arg("--initialize-accounting");
    let (succeeded, said) = Running::start(reset).exit();
    assert!(!succeeded, "{said}");
    assert!(said.contains("already initialized or in use"), "{said}");
    assert!(!said.contains("serving on "), "{said}");
}

#[test]
fn adapter_names_must_resolve_before_any_adapter_starts() {
    use common::deployment::{AGENT_NAME, CONNECTOR_NAME, ROUTE};
    use serde_json::json;

    // A second registered route on a distinct, unprotected backend is
    // deliberately outside the relationship rules and must advance to the next
    // configuration check, whereas an unguarded sibling route targeting the
    // relationship-protected backend must be refused (`N6`).
    let files = Files::new();
    let mut registry = files.world.registry_file_at(1);
    let mut other_backend = registry.backends.first().unwrap().clone();
    other_backend.name = tatarus_core::BackendName::parse("public-connector").unwrap();
    other_backend.spiffe_id = common::spiffe(other_backend.namespace.as_str(), "public-connector");
    other_backend.resource =
        tatarus_core::ResourceUri::parse("https://public.acme.internal/mcp").unwrap();
    registry.backends.push(other_backend);
    let mut other = registry.routes.first().unwrap().clone();
    other.id = tatarus_core::RouteId::parse("unselected-route").unwrap();
    other.backend = tatarus_core::BackendName::parse("public-connector").unwrap();
    registry.routes.push(other);
    files.write_registry(&registry);
    files.write(
        "policy-bundle.json",
        &serde_json::to_vec(
            &files
                .world
                .policy_bundle(&files.world.schema_of(&registry), 1),
        )
        .unwrap(),
    );
    let make_config = |route: &str, backend: &str| {
        json!({
            "opa": {"socket":"/unused", "uid":1, "decision_path":"invalid", "rule_owner":"finance"},
            "relationship": {
                "host":"localhost", "port":443, "server_spiffe_id":"unused",
                "store_id":"unused", "model_id":"unused", "tenant":"finance",
                "routes":[{"route":route, "relation":"reader", "record_arg":"id",
                           "record_type":"invoice", "require_record":true}]
            },
            "receipt_spool":{"directory":files.path("unused-spool"), "capacity":1024, "sealing_key":"unused", "ledger_socket":"/unused", "ledger_uid":2},
            "vault":{
                "host":"localhost", "port":443, "server_spiffe_id":"unused", "login_role":"unused",
                "tenant":"finance", "routes":[{"backend":backend, "reference":"unused",
                    "vault_path":"unused", "engine":"unused", "field":"unused"}]
            }
        })
    };
    for (route, backend, expected) in [
        (
            "records-typo",
            CONNECTOR_NAME,
            "relationship route records-typo is absent",
        ),
        (
            ROUTE,
            "records-typo",
            "vault backend records-typo is absent",
        ),
        (ROUTE, AGENT_NAME, "vault backend refund-agent is absent"),
        (ROUTE, CONNECTOR_NAME, "OPA decision path"),
    ] {
        // The deliberately invalid OPA path stops the control case before
        // it needs any external service or spool key.
        files.write_private(
            "security.json",
            &serde_json::to_vec(&make_config(route, backend)).unwrap(),
        );
        let mut command = files.serve_without_adapters(NOWHERE);
        command
            .arg("--security-adapters")
            .arg(files.path("security.json"))
            .arg("--accounting-dir")
            .arg(files.path("unused-accounting"));
        let (succeeded, said) = Running::start(command).exit();
        assert!(!succeeded, "{said}");
        assert!(said.contains(expected), "{said}");
        assert!(!said.contains("security adapters armed"), "{said}");
        assert!(!said.contains("serving on"), "{said}");
        assert!(!files.path("unused-spool").exists());
    }

    // Adding an unguarded sibling route targeting the same relationship-protected
    // backend must be refused before any adapter starts (`N6`).
    registry.version = 2;
    let mut sibling = registry.routes.first().unwrap().clone();
    sibling.id = tatarus_core::RouteId::parse("unguarded-sibling").unwrap();
    registry.routes.push(sibling);
    files.write_registry(&registry);
    files.write_private(
        "security.json",
        &serde_json::to_vec(&make_config(ROUTE, CONNECTOR_NAME)).unwrap(),
    );
    let mut command = files.serve_without_adapters(NOWHERE);
    command
        .arg("--security-adapters")
        .arg(files.path("security.json"))
        .arg("--accounting-dir")
        .arg(files.path("unused-accounting"));
    let (succeeded, said) = Running::start(command).exit();
    assert!(!succeeded, "{said}");
    assert!(
        said.contains("route unguarded-sibling targets relationship-protected backend"),
        "{said}"
    );
    assert!(!files.path("unused-spool").exists());
}

#[test]
fn the_binary_refuses_trust_roots_other_than_the_pinned_document_and_moves_no_guard() {
    let files = Files::new();
    files.write("trust-roots.json", b"{}");

    let (succeeded, said) = Running::start(files.serve(NOWHERE)).exit();

    assert!(!succeeded, "{said}");
    assert!(said.contains("signed state"), "{said}");
    assert!(!said.contains("serving on"), "{said}");
    assert!(files.state_files().is_empty(), "{:?}", files.state_files());
}

#[test]
fn the_binary_refuses_an_audit_key_certified_for_another_workload() {
    let files = Files::new();
    files.write_audit_chain(&spiffe("gateway", "another-engine"));

    let (succeeded, said) = Running::start(files.serve(NOWHERE)).exit();

    assert!(!succeeded, "{said}");
    assert!(
        said.contains("every write-ahead log replica would refuse"),
        "{said}"
    );
    assert!(!said.contains("serving on"), "{said}");
}

#[test]
fn inventory_has_a_nonzero_budget_inside_the_message_timeout() {
    let files = Files::new();
    for (wait, diagnostic) in [
        ("0", "--inventory-deadline-ms must be above zero"),
        // 650 + 1000 (intent) + 250 (exchange) + 100 (grace) = 2000.
        ("650", "--message-timeout-ms must be longer"),
    ] {
        let mut command = files.serve(NOWHERE);
        command.args(["--inventory-deadline-ms", wait]);
        let (succeeded, said) = Running::start(command).exit();
        assert!(!succeeded, "{said}");
        assert!(said.contains(diagnostic), "{said}");
        assert!(!said.contains("serving on"), "{said}");
    }
}

#[test]
fn an_oversized_worker_pool_is_refused_before_opening_state() {
    let files = Files::new();
    let mut command = files.serve(NOWHERE);
    command.arg("--max-in-flight").arg(usize::MAX.to_string());
    let (succeeded, said) = Running::start(command).exit();
    assert!(!succeeded, "{said}");
    assert!(
        said.contains("--max-in-flight exceeds the worker semaphore limit"),
        "{said}"
    );
    assert!(!said.contains("serving on"), "{said}");
    assert!(files.state_files().is_empty(), "{:?}", files.state_files());
}

#[test]
fn a_caller_limit_that_limits_nothing_or_refuses_everyone_stops_the_binary() {
    let files = Files::new();
    for (limits, diagnostic) in [
        (
            ["--max-in-flight-per-tenant", "0"].as_slice(),
            "must be above zero",
        ),
        (&["--max-in-flight-per-tree", "0"], "must be above zero"),
        // The server runs 256 calls unless it is told otherwise.
        (
            &["--max-in-flight-per-tenant", "257"],
            "one tenant may hold 257 calls, and the server runs only 256",
        ),
        // A tenant may then hold a quarter of 40.
        (
            &["--max-in-flight", "40", "--max-in-flight-per-tree", "11"],
            "one delegation tree may hold 11 calls, and its tenant only 10",
        ),
    ] {
        let mut command = files.serve(NOWHERE);
        command.args(limits);
        let (succeeded, said) = Running::start(command).exit();
        assert!(!succeeded, "{said}");
        assert!(
            said.contains("--max-in-flight-per-tenant and --max-in-flight-per-tree"),
            "{said}"
        );
        assert!(said.contains(diagnostic), "{said}");
        assert!(!said.contains("serving on"), "{said}");
        assert!(files.state_files().is_empty(), "{:?}", files.state_files());
    }
}

#[test]
fn the_binary_refuses_a_message_timeout_that_leaves_no_room_for_the_exchange() {
    let files = Files::new();
    // The intent may take 1000 ms and the exchange 1000 ms more, with the
    // port's 100 ms of grace: Envoy's 2000 ms would end calls still being
    // answered.
    let mut command = files.serve(NOWHERE);
    command.args(["--exchange-deadline-ms", "1000"]);
    let (succeeded, said) = Running::start(command).exit();
    assert!(!succeeded, "{said}");
    assert!(
        said.contains("--message-timeout-ms must be longer"),
        "{said}"
    );
    assert!(!said.contains("serving on"), "{said}");

    let mut command = files.serve(NOWHERE);
    command.args(["--exchange-deadline-ms", "0"]);
    let (succeeded, said) = Running::start(command).exit();
    assert!(!succeeded, "{said}");
    assert!(
        said.contains("--exchange-deadline-ms must be above zero"),
        "{said}"
    );
    assert!(files.state_files().is_empty(), "{:?}", files.state_files());
}

#[test]
fn the_binary_refuses_an_audit_key_that_others_can_read() {
    let files = Files::new();
    fs::set_permissions(files.path("audit.key"), fs::Permissions::from_mode(0o640)).unwrap();

    let (succeeded, said) = Running::start(files.serve(NOWHERE)).exit();

    assert!(!succeeded, "{said}");
    assert!(said.contains("node audit key"), "{said}");
    assert!(!said.contains("serving on"), "{said}");
}

#[test]
fn the_envoy_client_certificate_and_key_are_set_together() {
    let output = Command::new(env!("CARGO_BIN_EXE_tatarus-extproc-server"))
        .args(["serve", "--envoy-client-certificate-chain", "client.crt"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("envoy-client-private-key"), "{said}");
}

#[test]
fn partial_sender_configuration_is_refused_before_state_is_opened() {
    // The sender may use the shared trust bundle when both key paths are provided.
    for mask in [1_u8, 2, 4, 5, 6] {
        let files = Files::new();
        files.write_sender_identity(&spiffe("gateway", "sender"));
        let mut command = files.serve(NOWHERE);
        for (index, (argument, path)) in [
            ("--sender-certificate-chain", "sender.crt"),
            ("--sender-private-key", "sender.pem"),
            ("--sender-trust-bundle", "bundle.crt"),
        ]
        .into_iter()
        .enumerate()
        {
            if mask & (1 << index) != 0 {
                command.arg(argument).arg(files.path(path));
            }
        }
        let (succeeded, said) = Running::start(command).exit();
        assert!(!succeeded, "{said}");
        assert!(
            said.contains("required arguments were not provided"),
            "{said}"
        );
        assert!(!said.contains("serving on"), "{said}");
        assert!(files.state_files().is_empty());
    }
}

#[test]
fn the_sender_cannot_reuse_the_listener_workload() {
    let files = Files::new();
    // A newly issued certificate and key still name the listener workload.
    files.write_sender_identity(&engine());
    let mut command = files.serve(NOWHERE);
    files.add_sender(&mut command);
    let (succeeded, said) = Running::start(command).exit();
    assert!(!succeeded, "{said}");
    assert!(
        said.contains("paired identities require distinct workloads"),
        "{said}"
    );
    assert!(!said.contains("serving on"), "{said}");
    assert!(files.state_files().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn separate_sender_refreshes_signed_keys_and_rotates_without_changing_the_listener() {
    // The shared audit-chain fixture backdates enrollment by two hours.
    // Keep its roots older than that chain, with working keys still current.
    let files = Files::at(SystemClock.now().minus(Duration::from_secs(3 * 3600)));
    let sender = spiffe("gateway", "sender");
    let initial = files.write_sender_identity(&sender);
    let keys = KeyService::start(&files, &sender).await;
    let authority = serve_authority(&files.ca).await;
    let mut command =
        files.serve_with_token_service(&authority.address.to_string(), &keys.address.to_string());
    files.add_sender(&mut command);
    command.arg("--refresh-working-certificates");
    let mut node = Running::start(command);
    let address = served_address(&node.wait_for("serving on "));
    keys.wait_for_key(&sender, initial, 0).await;

    // The endpoint really rejects the listener; a permissive mock could hide
    // an incorrect identity choice in the processor's refresh client.
    let listener_keys = tatarus_token_api::TokenServiceClient::new(
        tatarus_net::Client::new(source(&files.ca, &engine(), Some(&pod()))),
        tatarus_net::Address::new("127.0.0.1", keys.address.port()).unwrap(),
        token_service_id(),
    );
    assert!(
        listener_keys
            .keys(tokio::time::Instant::now().checked_add(PATIENCE).unwrap())
            .await
            .is_err()
    );

    assert!(
        keys.observed
            .lock()
            .unwrap()
            .iter()
            .any(|(id, _, status)| { id == &engine() && *status == http::StatusCode::FORBIDDEN })
    );

    let renewed = files.write_sender_identity(&sender);
    assert_ne!(initial, renewed);
    let before = keys.observed.lock().unwrap().len();
    node.signal(Signal::HUP);
    node.wait_for("envoy client identity reloaded");
    keys.wait_for_key(&sender, renewed, before).await;

    // The sender pin survives invalid replacement files and later refreshes
    // continue with the last valid identity rather than the other workload.
    files.write_sender_identity(&spiffe("gateway", "other-sender"));
    node.signal(Signal::HUP);
    node.wait_for("envoy client identity not reloaded");
    let before = keys.observed.lock().unwrap().len();
    keys.wait_for_key(&sender, renewed, before).await;
    let mut envoy_client = connect(
        address,
        source(&files.ca, &envoy(), Some(&pod())),
        &engine(),
    )
    .await
    .unwrap();
    let answer = envoy_client
        .try_check(&check_request(None, None, &[]))
        .await
        .unwrap();
    assert_eq!(answer.status, i32::from(Code::OK.value()));
    assert!(
        keys.observed
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, _, status)| *status == http::StatusCode::OK)
            .all(|(id, _, _)| id == &sender)
    );
    node.signal(Signal::TERM);
    let (succeeded, said) = node.exit();
    assert!(succeeded, "{said}");
    keys.stop().await;
}

#[test]
fn approval_pilot_requires_all_authorities_before_startup() {
    let files = Files::new();
    let flags: &[&[&str]] = &[
        &["--annotation-authority", "authority"],
        &["--annotation-task", "task"],
        &["--approval-origin", "https://approve.example.org"],
        &["--approval-rp-id", "approve.example.org"],
        &["--refresh-working-certificates"],
        &["--envoy-client-certificate-chain", "sender.crt"],
        &["--envoy-client-private-key", "sender.pem"],
        &["--security-adapters", "adapters.json"],
    ];
    for omit in 0..=flags.len() {
        let mut command = files.base_command(NOWHERE, "127.0.0.1:9444");
        command.args(["--engineering-approval-pilot", "pilot"]);
        for (index, group) in flags.iter().enumerate() {
            if index != omit {
                command.args(*group);
            }
        }
        let output = command.output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{said}");
        if let Some(missing) = flags.get(omit) {
            assert_eq!(output.status.code(), Some(2), "{said}");
            assert!(said.contains(missing[0]), "{said}");
        } else {
            // Even a complete set must refuse the fixture's ephemeral
            // listener before opening files or advancing version guards.
            assert!(said.contains("distinct loopback listeners"), "{said}");
        }
        assert!(!said.contains("serving on"), "{said}");
        assert!(files.state_files().is_empty());
    }
    let output = files
        .serve(NOWHERE)
        .args(["--engineering-approval-pilot", "pilot"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("evaluation-adapters"));
}
