//! Release 1a engineering fixture on one host, in three network namespaces.
//!
//! The process that runs this test is already inside the proxy namespace
//! (`tg-px`). Envoy listens on 10.88.1.1:8080. The connector listens on
//! 127.0.0.1 in this namespace only. A client in the workload namespace
//! is a second process of this binary. The network setup and the firewall
//! live in `tools/qualification/isolated-envoy/run.sh`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::deployment::{
    AGENT_POD, CONNECTOR_RESOURCE, FLOOR_POLICY, READ_TOOL, REFUND_TOOL, ROUTE, TEAM_POLICY,
    UNHELD_SESSION, World, agent, canonical_tools_call, connector, domain, initialize_body, issuer,
    mcp_headers, mint_credential, pod, token_service_id, tools_call,
};
use common::envoy::{GENEROUS, Harness, identity_of};
use common::{DOMAIN, NOW, engine};
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tatarus_connector::tools::Tool;
use tatarus_connector::{
    Annotation, AuthFailure, Authorizer, BackendFuture, BackendPort, Connector, IdempotencyKey,
    MemoryBackend, NoteText, Record, RecordId, TokenTrust, WriteContext,
};
use tatarus_core::{Clock, PodUid, ResourceUri, SpiffeId, SystemClock, TrustDomain};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::sha256;
use tatarus_devpki::DevCa;
use tatarus_extproc_server::deployment::{Deployment, MtlsInventory, TokenServiceExchange};
use tatarus_net::{
    Address, Client as NetClient, Destination, ExpectedServer, IdentitySource, PeerIdentity,
    ServerLimits, ServerTlsPolicy, WorkloadIdentity, client_config, server_config,
};
use tatarus_pap::{
    TeamBundleEntry, TeamInventory, bundle::SignPlatformRequest, sign_platform_bundle,
};
use tatarus_policy::{BundleVersion, PolicySchema};
use tatarus_revocation_state::revocation::{Kind, Selector};
use tatarus_token_service::{
    OAuthResourceServer, ResourceVerifyError, RevocationSet, TokenService,
};
use tatarus_tokend::mintlog::BoxFuture;
use tatarus_tokend::{
    EndpointParts, MintLog, MintLogUnavailable, RevocationSource, StaleRevocation, TokenEndpoint,
};
use tatarus_wal::reconcile::{FindingKind, ReceiptSummary, reconcile};
use tatarus_wal::statement::MintRecord;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::oneshot;

const GATEWAY_POD: &str = "pod-00000000-0000-4000-8000-0000000000e1";
const ENVOY_ADDR: &str = "10.88.1.1:8080";
const CONNECTOR_ADDR: &str = "127.0.0.1:9443";
const ATTEMPTS: u64 = 12;
const INTERVAL_NS: u64 = 5_000_000;
const WINDOW_NS: u64 = 60_000_000;

struct CountedBackend {
    inner: Arc<MemoryBackend>,
    reads: Arc<AtomicUsize>,
}

impl BackendPort for CountedBackend {
    fn read(&self, id: &RecordId) -> BackendFuture<'_, Record> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.read(id)
    }

    fn annotate(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
    ) -> BackendFuture<'_, Annotation> {
        self.inner.annotate(id, text, key, context)
    }
}

struct SeenBodies {
    digests: Mutex<Vec<String>>,
}

fn hex_digest(bytes: &[u8]) -> String {
    sha256(bytes).to_hex()
}

struct MintRecords {
    log: tatarus_tokend::WalMintLog,
    observed: Mutex<Vec<MintRecord>>,
}

impl MintLog for MintRecords {
    fn record_approval<'a>(
        &'a self,
        usage: &'a tatarus_wal::statement::ApprovalUse,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>> {
        self.log.record_approval(usage)
    }

    fn record<'a>(
        &'a self,
        record: &'a MintRecord,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>> {
        Box::pin(async move {
            self.log.record(record).await?;
            self.observed.lock().unwrap().push(record.clone());
            Ok(())
        })
    }
}

struct NothingRevoked;

impl RevocationSource for NothingRevoked {
    fn current(&self) -> Result<Arc<RevocationSet>, StaleRevocation> {
        Ok(Arc::new(RevocationSet::new()))
    }
}

struct TokenServiceProcess {
    address: Address,
    records: Arc<MintRecords>,
    stop: Option<oneshot::Sender<()>>,
    feed: tokio::task::JoinHandle<()>,
    _state: tempfile::TempDir,
}

impl TokenServiceProcess {
    async fn start(mut service: TokenService, world: &World, ca: &DevCa) -> Self {
        let state = tempfile::tempdir().unwrap();
        let (bindings, _) = tatarus_tokend::PodBindingJournal::open(
            &state.path().join(tatarus_tokend::POD_BINDINGS_DIR),
            &mut service,
        )
        .unwrap();
        let replay = Some(Arc::new(tatarus_tokend::MemoryReplayStore::new(
            world.clock.clone(),
        )));
        let identity = identity_of(ca, &token_service_id(), None, &world.clock);
        let tls = server_config(
            identity.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: std::collections::BTreeSet::from([TrustDomain::parse(
                    DOMAIN,
                )
                .unwrap()]),
                require_pod_uid: true,
            },
        )
        .unwrap();
        world.replicas.persist(&world.pki.roots);
        let signer = world.pki.signer(&world.pki.node(&token_service_id()));
        let records = Arc::new(MintRecords {
            log: tatarus_tokend::WalMintLog::new(
                Arc::new(signer),
                world.replicas.client(2, GENEROUS),
                world.clock.clone(),
            ),
            observed: Mutex::new(Vec::new()),
        });
        let endpoint = Arc::new(TokenEndpoint::new(EndpointParts {
            admission: tatarus_tokend::AdmissionLimits::default(),
            bindings,
            service,
            roots: Arc::new(world.roots.clone()),
            revocation: Arc::new(NothingRevoked),
            log: records.clone(),
            key_manager: world.km.clone(),
            clock: world.clock.clone(),
            identity,
            replay,
            request_timeout: GENEROUS,
        }));
        let replicas = world.replicas.clone();
        let reader = endpoint.clone();
        let mut intents =
            tatarus_token_service::IntentFeed::new((*world.pki.roots).clone(), common::writers());
        let feed = tokio::spawn(async move {
            loop {
                let page = replicas.quorum_page(intents.cursor());
                reader.apply_intent_page(&mut intents, page, NOW).unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        drop(tokio::spawn(tatarus_tokend::serve(
            listener,
            tls,
            ServerLimits::default(),
            endpoint,
            async {
                stopped.await.ok();
            },
        )));
        Self {
            address,
            records,
            stop: Some(stop),
            feed,
            _state: state,
        }
    }

    fn port(&self) -> u16 {
        self.address.port()
    }
}

impl Drop for TokenServiceProcess {
    fn drop(&mut self) {
        self.feed.abort();
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
    }
}

fn resource_server() -> OAuthResourceServer {
    OAuthResourceServer::new(
        ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
        issuer(),
        token_service_id(),
    )
    .with_forwarding_gateways([engine()])
}

fn token_trust(world: &World, working: Vec<Envelope>) -> TokenTrust {
    TokenTrust::new(
        world.roots.clone(),
        working,
        world.token_service.catalog(),
        tatarus_connector::DecisionVersions {
            registry_version: world.registry_version,
            policy_bundle_versions: [
                (tatarus_core::Namespace::parse("platform").unwrap(), 1),
                (tatarus_core::Namespace::parse("finance").unwrap(), 1),
            ]
            .into(),
        },
    )
}

/// A certificate that is valid both at the manual clock and at wall time.
/// Envoy checks the wall clock. The gateway checks the manual clock.
fn covering_identity(
    world: &World,
    ca: &DevCa,
    dir: &Path,
    name: &str,
    id: &SpiffeId,
    pod_uid: Option<&PodUid>,
) -> Arc<IdentitySource> {
    let current = SystemClock.now();
    let life =
        Duration::from_millis(current.0.abs_diff(NOW.0)).saturating_add(Duration::from_secs(3_600));
    let issued = ca
        .issue_workload(id, pod_uid, life, current.min(NOW))
        .unwrap();
    if matches!(name, "envoy" | "egress" | "agent") {
        fs::write(dir.join(format!("{name}.pem")), issued.cert_chain_pem()).unwrap();
        let key = dir.join(format!("{name}.key"));
        fs::write(&key, issued.private_key_pem()).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let workload = WorkloadIdentity::from_pem(
        issued.cert_chain_pem().as_bytes(),
        issued.private_key_pem().as_bytes(),
        ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    IdentitySource::fixed(workload, world.clock.clone())
}

fn cluster(name: &str, address: &str, port: u16, key: &str, service: &SpiffeId) -> String {
    format!(
        r#"
    - name: {name}
      type: STATIC
      connect_timeout: 2s
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {{}}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          common_tls_context:
            alpn_protocols: [h2]
            tls_params: {{tls_minimum_protocol_version: TLSv1_3, tls_maximum_protocol_version: TLSv1_3}}
            tls_certificates:
              - certificate_chain: {{filename: {key}.pem}}
                private_key: {{filename: {key}.key}}
            validation_context:
              trusted_ca: {{filename: ca.pem}}
              match_typed_subject_alt_names:
                - san_type: URI
                  matcher: {{exact: "{service}"}}
      load_assignment:
        cluster_name: {name}
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {{address: {address}, port_value: {port}}}
"#
    )
}

struct Envoy(Child);

impl Drop for Envoy {
    fn drop(&mut self) {
        let _kill = self.0.kill();
        let _status = self.0.wait();
    }
}

fn envoy_binary() -> Vec<u8> {
    let path = std::env::var_os("TATARUS_ENVOY_BIN").expect("set TATARUS_ENVOY_BIN");
    let bytes = fs::read(&path).unwrap();
    let source = include_str!("../../../examples/envoy-baseline/main.go");
    let pinned = source
        .lines()
        .find(|line| line.trim_start().starts_with("envoySHA "))
        .unwrap()
        .split('"')
        .nth(1)
        .unwrap();
    assert_eq!(
        sha256(&bytes).to_hex(),
        pinned,
        "Envoy bytes differ from the pin"
    );
    bytes
}

async fn start_envoy(dir: &Path, gate: u16, connector_port: u16) -> Envoy {
    let bytes = envoy_binary();
    let executable = dir.join("envoy");
    fs::write(&executable, &bytes).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o500)).unwrap();
    // The shared template binds an ephemeral loopback port. This harness
    // needs the fixed address the workload namespace is allowed to open.
    let template = include_str!("token_exchange/live.yaml").replace(
        "socket_address: {{address: 127.0.0.1, port_value: 0}}",
        "socket_address: {{address: 10.88.1.1, port_value: 8080}}",
    );
    assert!(
        template.contains("10.88.1.1, port_value: 8080"),
        "isolated Envoy listener was not pinned to 10.88.1.1:8080"
    );
    let config = template
        .replacen("{route}", ROUTE, 1)
        .replacen("{agent}", agent().as_str(), 1)
        .replacen(
            "{gate}",
            &cluster("gate", "127.0.0.1", gate, "envoy", &engine()),
            1,
        )
        .replacen(
            "{backend}",
            &cluster(
                "records",
                "127.0.0.1",
                connector_port,
                "egress",
                &connector(),
            ),
            1,
        )
        .replace("{{", "{")
        .replace("}}", "}");
    fs::write(dir.join("envoy.yaml"), config).unwrap();
    let child = Command::new(&executable)
        .current_dir(dir)
        .args([
            "-c",
            "envoy.yaml",
            "--disable-hot-restart",
            "--concurrency",
            "1",
            "--log-level",
            "warning",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            fs::File::create(dir.join("envoy.log")).unwrap(),
        ))
        .spawn()
        .unwrap();
    let mut envoy = Envoy(child);
    let deadline = Instant::now().checked_add(Duration::from_secs(15)).unwrap();
    loop {
        assert!(envoy.0.try_wait().unwrap().is_none(), "Envoy exited");
        if tokio::net::TcpStream::connect(ENVOY_ADDR).await.is_ok() {
            return envoy;
        }
        assert!(
            Instant::now() < deadline,
            "Envoy did not listen on {ENVOY_ADDR}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn refresh(world: &World, stamp: u64) {
    let authority = world.authority.lock().unwrap();
    let mut replica = world.replica.lock().unwrap();
    replica
        .apply_heartbeat(
            &authority.heartbeat(stamp).unwrap(),
            stamp,
            std::time::Instant::now(),
        )
        .unwrap();
}

fn call_body(tool: &str, id: &str, request_id: u64, benign: bool) -> Vec<u8> {
    let mut body = tools_call(tool, id, request_id);
    if benign {
        let text = String::from_utf8(body).unwrap();
        let text = text.replacen(
            &format!("\"{id}\""),
            &format!("\"{id}\",\"inspection\":\"benign\""),
            1,
        );
        body = text.into_bytes();
    }
    body
}

fn http_request(body: &[u8], token: &str, session: &str) -> http::Request<Full<Bytes>> {
    let mut request = http::Request::post(CONNECTOR_RESOURCE)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"));
    for (name, value) in mcp_headers(session) {
        request = request.header(name, value);
    }
    request
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap()
}

fn qual_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("TATARUS_QUAL_DIR").expect("set TATARUS_QUAL_DIR"))
}

fn write_phase(dir: &Path, phase: &str) {
    let ack = dir.join("ack");
    drop(fs::remove_file(&ack));
    fs::write(dir.join("phase"), phase).unwrap();
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(180))
        .unwrap();
    loop {
        if fs::read_to_string(&ack).unwrap_or_default().trim() == phase {
            return;
        }
        assert!(Instant::now() < deadline, "client did not finish {phase}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// Authenticate a second certificate for the same enrolled gateway and pod
/// against the connector's TLS policy, entirely within this test process.
async fn alternate_gateway_peer(
    ca: &DevCa,
    world: &World,
    server: &tatarus_net::ServerTls,
) -> PeerIdentity {
    let alternate = identity_of(ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock);
    let client = client_config(alternate, ExpectedServer::Exact(connector())).unwrap();
    let (outbound, inbound) = tokio::io::duplex(65_536);
    let (accepted, connected) = tokio::join!(server.accept(inbound), client.connect(outbound));
    connected.unwrap();
    accepted.unwrap().1
}

/// Only the certificate thumbprint changes. Exercise both the precise resource
/// verifier and the connector before the normal request can spend its token.
fn check_sender_constraint(
    app: &Connector,
    trust: &TokenTrust,
    peer: &PeerIdentity,
    alternate: &PeerIdentity,
    headers: &http::HeaderMap,
    body: &[u8],
    token: &str,
) {
    assert_eq!(peer.spiffe_id(), alternate.spiffe_id());
    assert_eq!(peer.pod_uid(), alternate.pod_uid());
    assert_eq!(alternate.pod_uid(), Some(&pod(GATEWAY_POD)));
    assert_ne!(
        peer.certificate_thumbprint(),
        alternate.certificate_thumbprint()
    );
    assert!(alternate.not_before() <= NOW && !alternate.is_expired_at(NOW));
    assert!(
        app.authorizer()
            .forwarding_gateways()
            .contains(alternate.spiffe_id())
    );
    let scope = Tool::GetRecord.scope().unwrap();
    assert!(matches!(
        resource_server().verify_mtls_access_token(
            Some(token),
            &trust.working_certificates,
            &trust.roots,
            alternate,
            Some(&scope),
            NOW,
        ),
        Err(ResourceVerifyError::SenderConstraintMismatch)
    ));
    assert!(matches!(
        app.authorizer()
            .authorize(headers, alternate, Tool::GetRecord, body, NOW),
        Err(AuthFailure::InvalidToken)
    ));
}

/// Present `token` to the connector over TLS as `identity`, which is not a
/// forwarding gateway. Returns the start of the HTTP reply, or why TLS failed.
async fn present_captured_credential(
    identity: Arc<IdentitySource>,
    server: &SpiffeId,
    addr: &str,
    token: &str,
    body: &[u8],
) -> String {
    let tls = client_config(identity, ExpectedServer::Exact(server.clone())).unwrap();
    let tcp =
        match tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr))
            .await
        {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(error)) => return format!("blocked:{error}"),
            Err(_) => return "blocked:timeout".to_owned(),
        };
    let (mut stream, _) = match tls.connect_with_alpn(tcp, b"http/1.1").await {
        Ok(opened) => opened,
        Err(error) => return format!("tls:{error}"),
    };
    let mut extra = String::new();
    // The connector keeps no sessions, so any identifier does.
    for (name, value) in mcp_headers(UNHELD_SESSION) {
        extra.push_str(&format!("{name}: {value}\r\n"));
    }
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: connector\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n{extra}\r\n",
        len = body.len(),
    );
    if stream.write_all(request.as_bytes()).await.is_err() || stream.write_all(body).await.is_err()
    {
        return "write-refused".to_owned();
    }
    let mut buf = [0u8; 240];
    let read = stream.read(&mut buf).await.unwrap_or(0);
    String::from_utf8_lossy(&buf[..read])
        .chars()
        .take(180)
        .collect()
}

async fn probe(addr: &str, payload: &[u8]) -> String {
    match tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(mut stream)) => {
            drop(tokio::time::timeout(Duration::from_secs(1), stream.write_all(payload)).await);
            "connected".to_owned()
        }
        Ok(Err(error)) => format!("blocked:{error}"),
        Err(_) => "blocked:timeout".to_owned(),
    }
}

fn classify(status: http::StatusCode) -> &'static str {
    if status.is_success() {
        "ok"
    } else if status == http::StatusCode::FORBIDDEN || status == http::StatusCode::UNAUTHORIZED {
        "denied"
    } else {
        "error"
    }
}

/// Opens the client's session through the proxy, as a legacy client does,
/// trying again while the gateway is still coming up.
async fn client_session(client: &NetClient, destination: &Destination, token: &str) -> String {
    let mut last = String::new();
    for _ in 1..=8 {
        let request = http::Request::post(CONNECTOR_RESOURCE)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Full::new(Bytes::from(initialize_body(0))))
            .unwrap();
        match client
            .send(destination, request, Duration::from_secs(8))
            .await
        {
            Ok(response) if response.status() == http::StatusCode::OK => {
                let session = response.headers()["mcp-session-id"]
                    .to_str()
                    .unwrap()
                    .to_owned();
                drop(response.into_body().collect().await);
                return session;
            }
            Ok(response) => last = response.status().to_string(),
            Err(error) => last = error.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no session from the gateway: {last}");
}

async fn one_call(
    client: &NetClient,
    destination: &Destination,
    body: &[u8],
    token: &str,
    session: &str,
) -> Value {
    let started = Instant::now();
    match client
        .send(
            destination,
            http_request(body, token, session),
            Duration::from_secs(8),
        )
        .await
    {
        Ok(response) => {
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            json!({
                "outcome": classify(status),
                "status": status.as_u16(),
                "elapsed_ns": elapsed_ns(started),
                "body_sha256": hex_digest(&bytes),
            })
        }
        Err(error) => {
            let mut text = format!("{error}");
            clip(&mut text, 240);
            json!({
                "outcome": "error",
                "status": 0,
                "elapsed_ns": elapsed_ns(started),
                "body_sha256": hex_digest(b""),
                "error": text,
            })
        }
    }
}

fn elapsed_ns(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_nanos())
        .unwrap_or(u64::MAX)
        .max(1)
}

/// Shorten `text` to at most `max_bytes` without splitting a UTF-8 character.
fn clip(text: &mut String, max_bytes: usize) {
    if text.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.truncate(end);
}

fn max_elapsed(rows: &Value) -> u64 {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|row| row["elapsed_ns"].as_u64().unwrap())
        .max()
        .unwrap()
}

fn prior_attempts(attempt: u64) -> u64 {
    attempt.checked_sub(1).expect("attempt starts at 1")
}

struct ReadCase {
    attempt: u64,
    offset_ns: u64,
    id: RecordId,
    body: Vec<u8>,
    case_sha256: String,
}

fn workload() -> (Vec<ReadCase>, String) {
    let mut schedule = String::new();
    let mut cases = Vec::new();
    for attempt in 1..=ATTEMPTS {
        let offset_ns = prior_attempts(attempt).checked_mul(INTERVAL_NS).unwrap();
        let id = format!("inv-2026-{attempt:03}");
        let body = canonical_tools_call(READ_TOOL, &id, attempt);
        let case_sha256 = hex_digest(&body);
        writeln!(&mut schedule, "{attempt} {offset_ns} {case_sha256}").unwrap();
        cases.push(ReadCase {
            attempt,
            offset_ns,
            id: RecordId::parse(&id).unwrap(),
            body,
            case_sha256,
        });
    }
    (cases, hex_digest(schedule.as_bytes()))
}

#[test]
fn isolated_read_schedule_matches_the_predeclared_fixture() {
    let (cases, digest) = workload();
    assert_eq!(cases.len(), 12);
    assert_eq!(
        digest,
        "0483335b6034a030ba0c21e208591817052b6fb92bd3688357240199c5086403"
    );
}

fn read_plan(dir: &Path) -> (Vec<ReadCase>, String) {
    let bytes = fs::read(dir.join("RC-10.plan")).unwrap();
    let plan: Value = serde_json::from_slice(&bytes).unwrap();
    let (cases, digest) = workload();
    assert_eq!(plan["scope"], "fixture");
    assert_eq!(plan["workload_sha256"], digest);
    assert_eq!(plan["attempts"], ATTEMPTS);
    assert_eq!(plan["concurrency"], 1);
    assert_eq!(plan["window_ms"], WINDOW_NS.checked_div(1_000_000).unwrap());
    (cases, hex_digest(&bytes))
}

// Offer each case at the same offset in every arm. A busy worker starts
// late, so latency includes all time queued behind the previous request.
async fn offer(origin: Instant, offset_ns: u64) -> Instant {
    let offered = origin.checked_add(Duration::from_nanos(offset_ns)).unwrap();
    if Instant::now() < offered {
        tokio::time::sleep_until(offered.into()).await;
    }
    offered
}

async fn client_main() {
    let dir = qual_dir();
    let route = Command::new("/usr/sbin/ip")
        .args(["route", "get", "10.88.1.1"])
        .output();
    let text = match &route {
        Ok(out) => format!(
            "status {status} stdout {stdout} stderr {stderr}",
            status = out.status,
            stdout = String::from_utf8_lossy(&out.stdout),
            stderr = String::from_utf8_lossy(&out.stderr)
        ),
        Err(error) => error.to_string(),
    };
    fs::write(dir.join("route.txt"), &text).ok();
    let (cases, _) = read_plan(&dir);
    let token = fs::read_to_string(dir.join("token")).unwrap();
    let token = token.trim().to_owned();
    let tokens: Vec<String> =
        serde_json::from_slice(&fs::read(dir.join("tokens.json")).unwrap()).unwrap();
    let ca = fs::read(dir.join("ca.pem")).unwrap();
    let cert = fs::read(dir.join("agent.pem")).unwrap();
    let key = fs::read(dir.join("agent.key")).unwrap();
    let identity = WorkloadIdentity::from_pem(&cert, &key, &ca).unwrap();
    let source = IdentitySource::fixed(identity, Arc::new(SystemClock));
    let client = NetClient::new(source);
    let destination = Destination {
        address: Address::new("10.88.1.1", 8080).unwrap(),
        expected: ExpectedServer::Exact(common::envoy::envoy()),
    };
    let read = canonical_tools_call(READ_TOOL, "inv-2026-001", 1);
    let mut seen = String::new();
    let mut session: Option<String> = None;
    loop {
        let phase = fs::read_to_string(dir.join("phase")).unwrap_or_default();
        let phase = phase.trim().to_owned();
        if phase.is_empty() || phase == seen {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        }
        if phase == "stop" {
            fs::write(dir.join("ack"), "stop").ok();
            break;
        }
        // Opened once the gateway is serving, before the first phase that
        // calls through it.
        if session.is_none() && !matches!(phase.as_str(), "negative" | "warmup") {
            session = Some(client_session(&client, &destination, &token).await);
        }
        let held = session.as_deref().unwrap_or_default();
        let result = match phase.as_str() {
            "negative" => {
                let credential = b"POST /mcp HTTP/1.1\r\nAuthorization: Bearer captured-from-path\r\nContent-Length: 0\r\n\r\n";
                let route = Command::new("/usr/sbin/ip")
                    .args(["route"])
                    .output()
                    .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
                    .unwrap_or_else(|error| error.to_string());
                json!({
                    "route": route,
                    "connector_port": probe("10.88.1.1:9443", credential).await,
                    "second_segment": probe("10.88.2.2:8443", credential).await,
                    "own_loopback": probe("127.0.0.1:9443", credential).await,
                    "envoy_port": probe(ENVOY_ADDR, b"").await,
                })
            }
            "once read" => {
                let mut last = json!({});
                for _ in 1..=8 {
                    last = one_call(&client, &destination, &read, &token, held).await;
                    if last["outcome"] == "ok" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                last
            }
            "once refund" => {
                one_call(
                    &client,
                    &destination,
                    &call_body(REFUND_TOOL, "inv-2026-001", 90, false),
                    &token,
                    held,
                )
                .await
            }
            "once benign" => {
                one_call(
                    &client,
                    &destination,
                    &call_body(REFUND_TOOL, "inv-2026-001", 91, true),
                    &token,
                    held,
                )
                .await
            }
            "once stale-read" => one_call(&client, &destination, &read, &token, held).await,
            "once stale-write" => {
                one_call(
                    &client,
                    &destination,
                    &call_body(REFUND_TOOL, "inv-2026-001", 92, false),
                    &token,
                    held,
                )
                .await
            }
            "warmup" => json!({"warmed": 0}),
            other if other.starts_with("sample ") => {
                let mut rows = Vec::new();
                let origin = Instant::now();
                for case in &cases {
                    let offered = offer(origin, case.offset_ns).await;
                    let started_ns = u64::try_from(origin.elapsed().as_nanos()).unwrap();
                    let token = &tokens[usize::try_from(
                        prior_attempts(case.attempt).checked_div(3).unwrap(),
                    )
                    .unwrap()];
                    let (outcome, status, detail) = match client
                        .send(
                            &destination,
                            http_request(&case.body, token, held),
                            Duration::from_secs(8),
                        )
                        .await
                    {
                        Ok(response) => {
                            let status = response.status();
                            let bytes = response.into_body().collect().await.unwrap().to_bytes();
                            let mut detail = String::from_utf8_lossy(&bytes).into_owned();
                            clip(&mut detail, 180);
                            (classify(status), status.as_u16(), detail)
                        }
                        Err(error) => ("error", 0, error.to_string()),
                    };
                    let elapsed = elapsed_ns(offered);
                    rows.push(json!({
                        "attempt": case.attempt,
                        "offset_ns": case.offset_ns,
                        "started_ns": started_ns,
                        "case_sha256": case.case_sha256,
                        "elapsed_ns": elapsed,
                        "outcome": outcome,
                        "status": status,
                        "detail": detail,
                    }));
                }
                offer(origin, WINDOW_NS).await;
                Value::Array(rows)
            }
            other => panic!("unknown client phase {other}"),
        };
        let file = phase.replace(' ', "-");
        fs::write(
            dir.join(format!("{file}.json")),
            serde_json::to_vec(&result).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("ack"), &phase).unwrap();
        seen = phase;
    }
}

async fn baseline_arm(backend: &MemoryBackend, cases: &[ReadCase]) -> Vec<Value> {
    let mut rows = Vec::new();
    let origin = Instant::now();
    for case in cases {
        let offered = offer(origin, case.offset_ns).await;
        let started_ns = u64::try_from(origin.elapsed().as_nanos()).unwrap();
        let outcome = match backend.read(&case.id).await {
            Ok(_) => "ok",
            Err(_) => "error",
        };
        let elapsed = elapsed_ns(offered);
        rows.push(json!({
            "attempt": case.attempt,
            "offset_ns": case.offset_ns,
            "started_ns": started_ns,
            "case_sha256": case.case_sha256,
            "elapsed_ns": elapsed,
            "outcome": outcome,
        }));
    }
    offer(origin, WINDOW_NS).await;
    rows
}

fn load_rows(dir: &Path, phase: &str) -> Value {
    read_json(&dir.join(format!("{}.json", phase.replace(' ', "-"))))
}

fn weaker_floor(kind: &str) -> String {
    match kind {
        "structure" => {
            FLOOR_POLICY.replacen("resource.classes.contains(\"code_execution\")", "false", 1)
        }
        "probe" => FLOOR_POLICY.replacen("context.mode != \"gateway\"", "false", 1),
        "corpus" => FLOOR_POLICY.replacen(
            "resource.classes.contains(\"financial_transaction\")",
            "false",
            1,
        ),
        _ => panic!("unknown weaker floor"),
    }
}

fn sign_floor(world: &World, schema: &PolicySchema, floor: &str, previous: bool) -> bool {
    let signers: [&dyn Signer; 2] = [&world.reviewer_a, &world.reviewer_b];
    sign_platform_bundle(SignPlatformRequest {
        trust_domain: domain(),
        version: BundleVersion(2),
        schema,
        floor_cedar: floor.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: tatarus_core::Namespace::parse("finance").unwrap(),
            cedar: TEAM_POLICY.to_owned(),
        }],
        previous_floor: previous.then_some((FLOOR_POLICY, schema)),
        floor_exceptions: Vec::new(),
        inventory: &TeamInventory::default(),
        recorded_corpus: &[],
        roots: &world.roots,
        signers: &signers,
        as_of: NOW,
    })
    .is_ok()
}

fn iptables(port: u16, add: bool) {
    let flag = if add { "-I" } else { "-D" };
    let status = Command::new("/usr/sbin/iptables")
        .args([
            flag,
            "INPUT",
            "-p",
            "tcp",
            "--dport",
            &port.to_string(),
            "-j",
            "REJECT",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "iptables {flag} for {port}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the isolated network namespaces from tools/qualification/isolated-envoy/run.sh"]
async fn isolated_envoy_qualification() {
    if std::env::var("TATARUS_QUAL_ROLE").as_deref() == Ok("client") {
        client_main().await;
        return;
    }

    let dir = qual_dir();
    let envoy_dir = dir.join("envoy");
    let deployment_sha = std::env::var("TATARUS_DEPLOYMENT_SHA256").unwrap();
    let commit = std::env::var("TATARUS_COMMIT").unwrap();
    let tree = std::env::var("TATARUS_TREE").unwrap();
    let mut world = World::new();
    let ca = world.take_ca();
    fs::write(envoy_dir.join("ca.pem"), ca.bundle_pem()).unwrap();
    fs::write(dir.join("ca.pem"), ca.bundle_pem()).unwrap();
    let _proxy = covering_identity(
        &world,
        &ca,
        &envoy_dir,
        "envoy",
        &common::envoy::envoy(),
        None,
    );
    let egress = covering_identity(
        &world,
        &ca,
        &envoy_dir,
        "egress",
        &engine(),
        Some(&pod(GATEWAY_POD)),
    );
    let agent_identity =
        covering_identity(&world, &ca, &dir, "agent", &agent(), Some(&pod(AGENT_POD)));
    // The directory used for the agent files is `dir`, not `envoy_dir`.
    fs::copy(dir.join("agent.pem"), envoy_dir.join("agent.pem")).ok();
    world.agent_thumbprint = *agent_identity.current().certificate_thumbprint();
    world.connector_address = "localhost:9443".to_owned();

    let store = Arc::new(MemoryBackend::new());
    for n in 1..=ATTEMPTS {
        store
            .seed(Record {
                id: RecordId::parse(&format!("inv-2026-{n:03}")).unwrap(),
                body: format!("Invoice {n}"),
                notes: Vec::new(),
            })
            .unwrap();
    }
    let gateway_reads = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(SeenBodies {
        digests: Mutex::new(Vec::new()),
    });
    let mut service = world.another_token_service();
    let working = service.published_working_certificates().to_vec();
    let minted = mint_credential(
        &mut service,
        &world.roots,
        &pod(AGENT_POD),
        world.agent_thumbprint,
    );
    let mut creds = vec![minted.compact_jws.clone()];
    for _ in 0..3 {
        creds.push(
            mint_credential(
                &mut service,
                &world.roots,
                &pod(AGENT_POD),
                world.agent_thumbprint,
            )
            .compact_jws,
        );
    }
    fs::write(dir.join("token"), &creds[0]).unwrap();
    fs::write(dir.join("tokens.json"), serde_json::to_vec(&creds).unwrap()).unwrap();
    let probe_trust = Arc::new(token_trust(&world, working.clone()));
    let app = Arc::new(
        Connector::new(
            Authorizer::new(resource_server(), (*probe_trust).clone()),
            Arc::new(CountedBackend {
                inner: Arc::clone(&store),
                reads: Arc::clone(&gateway_reads),
            }),
            world.clock.clone(),
        )
        .unwrap(),
    );
    let seen = Arc::clone(&bodies);
    let captured_exchanged: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let capture_slot = Arc::clone(&captured_exchanged);
    let listener = TcpListener::bind(CONNECTOR_ADDR).await.unwrap();
    let connector_port = listener.local_addr().unwrap().port();
    let tls = server_config(
        covering_identity(&world, &ca, &envoy_dir, "backend", &connector(), None),
        ServerTlsPolicy {
            allowed_trust_domains: std::collections::BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let alternate = Arc::new(alternate_gateway_peer(&ca, &world, &tls).await);
    let (stop_connector, stopped) = oneshot::channel::<()>();
    let connector_task = tokio::spawn(tatarus_net::serve(
        listener,
        tls,
        ServerLimits::default(),
        move |request: http::Request<hyper::body::Incoming>, peer| {
            let app = Arc::clone(&app);
            let seen = Arc::clone(&seen);
            let capture_slot = Arc::clone(&capture_slot);
            let alternate = Arc::clone(&alternate);
            let probe_trust = Arc::clone(&probe_trust);
            async move {
                let (parts, body) = request.into_parts();
                let bytes = body.collect().await.unwrap().to_bytes();
                if let Some(auth) = parts
                    .headers
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer "))
                {
                    let mut guard = capture_slot.lock().unwrap();
                    if guard.is_none() {
                        check_sender_constraint(
                            &app,
                            &probe_trust,
                            &peer,
                            &alternate,
                            &parts.headers,
                            &bytes,
                            auth,
                        );
                        *guard = Some(auth.to_owned());
                    }
                }
                seen.digests.lock().unwrap().push(hex_digest(&bytes));
                app.handle(http::Request::from_parts(parts, Full::new(bytes)), &peer)
                    .await
            }
        },
        async {
            stopped.await.ok();
        },
    ));

    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    world.inventory = Arc::new(MtlsInventory::new(
        tatarus_net::Client::new(Arc::clone(&egress)),
        Handle::current(),
        GENEROUS,
    ));
    let exchange = TokenServiceExchange::new(
        Arc::clone(&egress),
        tokens.address.clone(),
        token_service_id(),
        Handle::current(),
        GENEROUS,
        world.clock.clone(),
    );
    let deployment: Arc<Deployment<TokenServiceExchange>> =
        world.deployment_with(None, exchange, working);
    let harness =
        Harness::start_gateway_as(deployment, ca, world.clock.clone(), egress, |settings| {
            settings
        })
        .await;
    refresh(&world, u64::try_from(NOW.0).unwrap() + 10_000);
    let _envoy = start_envoy(&envoy_dir, harness.addr.port(), connector_port).await;

    let (cases, plan_sha256) = read_plan(&dir);
    fs::write(dir.join("phase"), "").unwrap();
    let mut client = Command::new("/usr/bin/nsenter")
        .arg("--net=/run/netns/tg-wl")
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .env("TATARUS_QUAL_ROLE", "client")
        .env("TATARUS_QUAL_DIR", &dir)
        .arg("--exact")
        .arg("isolated_envoy_qualification")
        .arg("--ignored")
        .arg("--test-threads=1")
        .arg("--nocapture")
        .spawn()
        .unwrap();

    write_phase(&dir, "negative");
    let negative = load_rows(&dir, "negative");
    let reads_after_negative = gateway_reads.load(Ordering::SeqCst);
    assert_ne!(negative["connector_port"], "connected", "{negative}");
    assert_ne!(negative["second_segment"], "connected", "{negative}");
    assert_eq!(
        reads_after_negative, 0,
        "a blocked connection reached the handler"
    );

    write_phase(&dir, "once read");
    let once_read = load_rows(&dir, "once read");
    let workload_route = fs::read_to_string(dir.join("route.txt")).unwrap_or_default();
    assert_eq!(
        once_read["outcome"], "ok",
        "{once_read} route={workload_route} negative={negative}"
    );
    assert_eq!(gateway_reads.load(Ordering::SeqCst), 1);

    let exchanged_token = captured_exchanged
        .lock()
        .unwrap()
        .clone()
        .expect("authorized read must deliver an exchanged bearer token to the connector");
    assert_ne!(
        exchanged_token, creds[0],
        "downstream connector must receive an exchanged token, not the inbound parent credential"
    );

    let bypass_body = tools_call(READ_TOOL, "inv-2026-001", 7);
    let parent_bypass = present_captured_credential(
        Arc::clone(&agent_identity),
        &connector(),
        &format!("127.0.0.1:{connector_port}"),
        &creds[0],
        &bypass_body,
    )
    .await;
    assert!(
        parent_bypass.starts_with("HTTP/1.1 401"),
        "connector did not refuse the inbound parent credential: {parent_bypass}"
    );
    let bypass = present_captured_credential(
        Arc::clone(&agent_identity),
        &connector(),
        &format!("127.0.0.1:{connector_port}"),
        &exchanged_token,
        &bypass_body,
    )
    .await;
    let reads_after_proxy = gateway_reads.load(Ordering::SeqCst);
    assert_eq!(
        reads_after_proxy, 1,
        "a non-gateway presenter reached the handler: {bypass}"
    );
    assert!(
        bypass.starts_with("HTTP/1.1 401"),
        "connector did not refuse the non-gateway presenter of the exchanged credential: {bypass}"
    );

    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(
        sorted.intents.len(),
        1,
        "expected one intent after the read"
    );
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.mints.len(), 1);
    let intent = sorted.intents[0].statement();
    let canonical_bytes = canonical_tools_call(READ_TOOL, "inv-2026-001", 1);
    let canonical = hex_digest(&canonical_bytes);
    assert_eq!(intent.request_digest, sha256(&canonical_bytes));
    assert_eq!(
        sorted.mints[0].statement().request_digest,
        Some(sha256(&canonical_bytes))
    );
    assert_eq!(
        intent.target,
        ResourceUri::parse(CONNECTOR_RESOURCE).unwrap()
    );
    assert!(
        bodies
            .digests
            .lock()
            .unwrap()
            .iter()
            .any(|item| item == &canonical),
        "connector did not observe the decided body"
    );
    let parent_scope = format!("{:?}", minted.claims.scope);
    let child_scope = format!("{:?}", sorted.mints[0].statement().scope);
    let rc3 = json!({
        "parent_audience": format!("{:?}", minted.claims.aud),
        "parent_lifetime_s": minted.claims.exp - minted.claims.iat,
        "child_audience": format!("{:?}", sorted.mints[0].statement().audience),
        "parent_scope": parent_scope,
        "child_scope": child_scope,
        "audiences_are_singular": true,
    });
    assert!(minted.claims.exp - minted.claims.iat <= 60);
    assert_eq!(
        sorted.mints[0].statement().audience,
        ResourceUri::parse(CONNECTOR_RESOURCE).unwrap()
    );

    let committed = sorted.outcomes[0].statement().operation_id.clone();
    let with_receipt = ReceiptSummary::new([committed.clone()]);
    let settled = NOW.plus(Duration::from_secs(60));
    let clean = reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &sorted.mints,
        &sorted.approval_uses,
        &with_receipt,
        &[],
        settled,
    );
    let missing_receipt = reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &sorted.mints,
        &sorted.approval_uses,
        &ReceiptSummary::default(),
        &[],
        settled,
    );
    assert!(
        missing_receipt
            .iter()
            .any(|finding| finding.kind == FindingKind::CommittedWithoutReceipt),
        "dropping the receipt was not detected: {missing_receipt:?}"
    );
    let without_intent = reconcile(
        &[],
        &sorted.outcomes,
        &sorted.mints,
        &sorted.approval_uses,
        &with_receipt,
        &[],
        settled,
    );
    assert!(
        without_intent
            .iter()
            .any(|finding| finding.kind == FindingKind::OutcomeWithoutIntent),
        "dropping the intent was not detected: {without_intent:?}"
    );

    let before_refund = gateway_reads.load(Ordering::SeqCst);
    write_phase(&dir, "once refund");
    let once_refund = load_rows(&dir, "once refund");
    write_phase(&dir, "once benign");
    let once_benign = load_rows(&dir, "once benign");
    assert_eq!(once_refund["status"], 403, "{once_refund}");
    assert_eq!(once_benign["status"], 403, "{once_benign}");
    assert_ne!(once_refund["outcome"], "ok", "{once_refund}");
    assert_ne!(once_benign["outcome"], "ok", "{once_benign}");
    assert_eq!(gateway_reads.load(Ordering::SeqCst), before_refund);

    let schema = world.schema_of(&world.registry_file(None));
    let unchanged = sign_floor(&world, &schema, FLOOR_POLICY, true);
    let weaker_structure = sign_floor(&world, &schema, &weaker_floor("structure"), true);
    let weaker_probe = sign_floor(&world, &schema, &weaker_floor("probe"), true);
    let weaker_corpus = sign_floor(&world, &schema, &weaker_floor("corpus"), true);
    assert!(
        unchanged,
        "the installed floor did not re-prove over itself"
    );
    assert!(!weaker_structure && !weaker_probe && !weaker_corpus);

    refresh(&world, u64::try_from(NOW.0).unwrap() + 15_000);
    world.clock.advance(Duration::from_secs(11));
    write_phase(&dir, "warmup");
    let warmed = gateway_reads.load(Ordering::SeqCst);
    let mut samples = serde_json::Map::new();
    write_phase(&dir, "sample normal");
    samples.insert(
        "normal".to_owned(),
        json!({
            "baseline": baseline_arm(&store, &cases).await,
            "gateway": load_rows(&dir, "sample normal"),
        }),
    );
    assert!(gateway_reads.load(Ordering::SeqCst) > warmed);

    iptables(tokens.port(), true);
    let exchange_reads = gateway_reads.load(Ordering::SeqCst);
    write_phase(&dir, "sample exchange");
    let exchange_gateway = load_rows(&dir, "sample exchange");
    assert!(
        exchange_gateway
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["outcome"] != "ok"),
        "exchange outage still dispatched: {exchange_gateway}"
    );
    assert_eq!(gateway_reads.load(Ordering::SeqCst), exchange_reads);
    samples.insert(
        "exchange".to_owned(),
        json!({
            "baseline": baseline_arm(&store, &cases).await,
            "gateway": exchange_gateway,
        }),
    );
    iptables(tokens.port(), false);

    let _before = world.replicas.begin_disk_outage().await;
    let wal_reads = gateway_reads.load(Ordering::SeqCst);
    write_phase(&dir, "sample wal");
    let wal_gateway = load_rows(&dir, "sample wal");
    assert!(
        wal_gateway
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["outcome"] != "ok"),
        "intent outage still dispatched: {wal_gateway}"
    );
    assert_eq!(gateway_reads.load(Ordering::SeqCst), wal_reads);
    samples.insert(
        "wal".to_owned(),
        json!({
            "baseline": baseline_arm(&store, &cases).await,
            "gateway": wal_gateway,
        }),
    );
    world.replicas.set_all(common::Mode::Ack);

    refresh(&world, u64::try_from(NOW.0).unwrap() + 20_000);
    tokio::time::sleep(Duration::from_millis(5_100)).await;
    let stale_reads = gateway_reads.load(Ordering::SeqCst);
    write_phase(&dir, "once stale-read");
    let stale_read = load_rows(&dir, "once stale-read");
    let reads_after_stale_read = gateway_reads.load(Ordering::SeqCst);
    write_phase(&dir, "once stale-write");
    let stale_write = load_rows(&dir, "once stale-write");
    assert_eq!(stale_read["status"], 503, "{stale_read}");
    assert_eq!(stale_write["status"], 503, "{stale_write}");
    assert_eq!(gateway_reads.load(Ordering::SeqCst), reads_after_stale_read);

    let mints_before = tokens.records.observed.lock().unwrap().len();
    let kill_started = Instant::now();
    let kill = tatarus_revocation_state::revocation::Kill::operator(
        Selector {
            tenant: DOMAIN.to_owned(),
            kind: Kind::Workload,
            value: agent().to_string(),
        },
        "operator-1",
        "drill",
    );
    {
        let mut authority = world.authority.lock().unwrap();
        let record = authority.kill(kill).unwrap();
        let mut replica = world.replica.lock().unwrap();
        replica.apply_entry(&record).unwrap();
        let stamp = u64::try_from(NOW.0).unwrap() + 40_000;
        replica
            .apply_heartbeat(
                &authority.heartbeat(stamp).unwrap(),
                stamp,
                std::time::Instant::now(),
            )
            .unwrap();
    }
    write_phase(&dir, "sample revocation");
    let revocation_gateway = load_rows(&dir, "sample revocation");
    let kill_elapsed = elapsed_ns(kill_started);
    assert!(
        kill_elapsed < 1_000_000_000,
        "revoked samples were not denied within 1s: {kill_elapsed} ns"
    );
    assert!(
        revocation_gateway
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["outcome"] != "ok"),
        "revoked workload was still served: {revocation_gateway}"
    );
    let mints_after = tokens.records.observed.lock().unwrap().len();
    assert_eq!(
        mints_before, mints_after,
        "a token was minted after the kill"
    );
    samples.insert(
        "revocation".to_owned(),
        json!({
            "baseline": baseline_arm(&store, &cases).await,
            "gateway": revocation_gateway,
        }),
    );

    write_phase(&dir, "stop");
    let normal_ok = samples["normal"]["gateway"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["outcome"] == "ok")
        .count();
    assert!(
        normal_ok == usize::try_from(ATTEMPTS).unwrap(),
        "normal arm lost calls"
    );

    let mut accounting = serde_json::Map::new();
    for (name, arm) in &samples {
        accounting.insert(
            name.clone(),
            json!({
                "n": arm["gateway"].as_array().unwrap().len(),
                "gateway_max_ns": max_elapsed(arm.get("gateway").unwrap()),
                "baseline_max_ns": max_elapsed(arm.get("baseline").unwrap()),
            }),
        );
    }
    let report = json!({
        "plan_sha256": plan_sha256,
        "release_authorized": false,
        "commit": commit,
        "tree": tree,
        "environment": "isolated-netns-envoy-1.40.2",
        "sample_accounting": {
            "n": ATTEMPTS,
            "percentile_method": "nearest-rank",
            "note": "With 12 samples, nearest-rank p95 and p99 are the maximum of that arm.",
            "arms": accounting,
        },
        "deployment_sha256": deployment_sha,
        "harness_sha256": hex_digest(&fs::read(std::env::current_exe().unwrap()).unwrap()),
        "rig": "isolated-netns",
        "warmup_ms": 0,
        "versions": {"envoy": "1.40.2", "extproc": "0.1.0", "connector": "0.1.0"},
        "floor_sha256": hex_digest(FLOOR_POLICY.as_bytes()),
        "floor_rules": FLOOR_POLICY.matches("@id(").count(),
        "negative": negative,
        "sender_binding_probe": {
            "same_gateway_and_pod": true,
            "different_leaf": "SenderConstraintMismatch",
            "original_leaf_read": once_read["outcome"],
        },
        "non_gateway_probe": bypass,
        "handler_reads_after_negative": reads_after_negative,
        "once": {
            "read": once_read,
            "refund": once_refund,
            "benign": once_benign,
            "stale_read": stale_read,
            "stale_write": stale_write,
        },
        "stale_read_reached_handler": reads_after_stale_read > stale_reads,
        "rc3": rc3,
        "rc5": {
            "body_sha256": canonical,
            "audience": CONNECTOR_RESOURCE,
            "operation": format!("{:?}", intent.operation_id),
        },
        "rc6": {
            "mints_before_kill": mints_before,
            "mints_after_kill": mints_after,
            "kill_to_denied_samples_ns": kill_elapsed,
            "population": "one gateway, one qualification run",
        },
        "rc7": {
            "wal_dispatched": false,
            "caller_outcome": "error",
        },
        "rc8": {
            "unchanged_signed": unchanged,
            "weaker_structure_signed": weaker_structure,
            "weaker_probe_signed": weaker_probe,
            "weaker_corpus_signed": weaker_corpus,
            "floor_sha256": hex_digest(FLOOR_POLICY.as_bytes()),
        },
        "rc9": {
            "clean_findings": clean.len(),
            "missing_receipt_findings": missing_receipt.len(),
            "missing_intent_findings": without_intent.len(),
        },
        "samples": Value::Object(samples),
    });
    fs::write(
        dir.join("report.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    drop(client.kill());
    drop(client.wait());
    drop(stop_connector);
    connector_task.abort();
    drop(harness);
    eprintln!(
        "isolated qualification wrote {}",
        dir.join("report.json").display()
    );
}
