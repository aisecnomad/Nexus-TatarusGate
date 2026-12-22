//! Real relay process, kernel peer credentials, mTLS and deployment Engine.
//! As in deployment_path.rs, a gRPC client plays Envoy, and the token
//! exchange and backend are local fixtures.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "../src/bin/tatarus-devproxy/relay.rs"]
mod relay;
use clap::Parser;
use relay::{Options, Relay};

use std::collections::BTreeSet;
use std::fs::{self, Permissions};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::deployment::{
    AGENT_POD, CONNECTOR_RESOURCE, READ_TOOL, ROUTE, World, agent, canonical_tools_call, domain,
    pod, tools_call,
};
use common::envoy::{
    GENEROUS, Harness, check_request, connect, envoy, identity_of, request_body, request_headers,
    response_body, response_headers, server_id, tag_of,
};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_core::{Clock, Outcome, Sha256Digest, SystemClock};
use tatarus_crypto::random::random_array;
use tatarus_devpki::DevCa;
use tatarus_extproc_server::proto::{Mutation, Response as FilterResponse};
use tatarus_mcp::limits::MAX_SESSION_ID_BYTES;
use tatarus_net::{
    IdentitySource, PeerCredPolicy, PeerIdentity, ServerLimits, ServerTls, ServerTlsPolicy,
    UdsClient, WorkloadIdentity, json_response, read_limited, server_config,
};
use tatarus_revocation_state::{receipt::verify, signing_key_from_seed};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, oneshot};

/// Every test in this file holds this, so they run one at a time.
///
/// They share one process, and some spawn a child. From fork until exec a
/// child holds every open file description of this process, close-on-exec
/// ones included, and a journal's `flock` lock belongs to its description.
/// So a child that one test is spawning briefly holds every other test's
/// journal lock, and a journal that test has already closed reads as in use
/// when it verifies or reopens it.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

const RECORD: &str = "inv-2026-001";
const ANSWER: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Invoice 2026-001"}],"structuredContent":{"id":"inv-2026-001"}}}"#;

fn private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

struct Workspace {
    dir: TempDir,
    audit_key: [u8; 32],
    certificate: String,
    thumbprint: Sha256Digest,
    tls: ServerTls,
}

impl Workspace {
    fn new(ca: &DevCa) -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let start = common::NOW.min(SystemClock.now());
        let lifetime =
            Duration::from_millis(start.0.abs_diff(common::NOW.max(SystemClock.now()).0))
                .saturating_add(common::HOUR);
        let workload = ca
            .issue_workload(&agent(), Some(&pod(AGENT_POD)), lifetime, start)
            .unwrap();
        let certificate = workload.cert_chain_pem().to_owned();
        let identity = WorkloadIdentity::from_pem(
            certificate.as_bytes(),
            workload.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let thumbprint = *identity.certificate_thumbprint();
        let audit_key = random_array().unwrap();
        private_file(&root.join("agent.pem"), certificate.as_bytes());
        private_file(
            &root.join("agent.key"),
            workload.private_key_pem().as_bytes(),
        );
        private_file(&root.join("ca.pem"), ca.bundle_pem().as_bytes());
        private_file(&root.join("record"), RECORD.as_bytes());
        private_file(&root.join("arguments.key"), &random_array::<32>().unwrap());
        private_file(&root.join("audit.key"), &audit_key);
        let server = ca.issue_workload(&envoy(), None, lifetime, start).unwrap();
        let identity = WorkloadIdentity::from_pem(
            server.cert_chain_pem().as_bytes(),
            server.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let tls = server_config(
            IdentitySource::fixed(identity, Arc::new(SystemClock)),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain()]),
                require_pod_uid: true,
            },
        )
        .unwrap();
        Self {
            dir,
            audit_key,
            certificate,
            thumbprint,
            tls,
        }
    }

    fn options(&self, address: SocketAddr) -> Options {
        let cmd = self.relay(address);
        Options::parse_from(
            std::iter::once(cmd.as_std().get_program()).chain(cmd.as_std().get_args()),
        )
    }

    fn relay(&self, address: SocketAddr) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tatarus-devproxy"));
        let root = self.dir.path();
        cmd.kill_on_drop(true)
            .arg("--socket")
            .arg(root.join("relay.sock"))
            .arg("--inputs")
            .arg(root)
            .arg("--receipts")
            .arg(root.join("receipts"))
            .arg("--envoy")
            .arg(address.to_string())
            .arg("--envoy-id")
            .arg(envoy().as_str());
        cmd
    }
}

struct Gateway {
    processor: SocketAddr,
    identity: Arc<IdentitySource>,
    certificate: String,
    thumbprint: Sha256Digest,
    connections: AtomicUsize,
    /// The session identifier the relay was given, and the one the processor
    /// issued. They differ only when `shown_as` is set.
    session: std::sync::Mutex<Option<(String, String)>>,
    shown_as: Option<String>,
}

impl Gateway {
    async fn call(&self, request: Request<Incoming>, peer: &PeerIdentity) -> Response<Full<Bytes>> {
        self.connections.fetch_add(1, Ordering::SeqCst);
        assert_eq!(peer.spiffe_id(), &agent());
        assert_eq!(peer.certificate_thumbprint(), &self.thumbprint);
        assert_eq!(request.uri(), CONNECTOR_RESOURCE);
        let headers = request.headers();
        let text = |name: &str| headers.get(name).map(|v| v.to_str().unwrap().to_owned());
        let mut fields = vec![
            (":authority", "gateway".to_owned()),
            (":scheme", "https".to_owned()),
            ("x-request-id", "req-1".to_owned()),
            ("content-type", text("content-type").unwrap()),
            ("authorization", text("authorization").unwrap()),
        ];
        // Only `initialize` comes without a session and a protocol version.
        if let Some(sent) = text("mcp-session-id") {
            let (shown, issued) = self.session.lock().unwrap().clone().expect("a session");
            assert_eq!(sent, shown);
            fields.push(("mcp-session-id", issued));
            fields.push((
                "mcp-protocol-version",
                text("mcp-protocol-version").unwrap(),
            ));
        } else {
            assert!(text("mcp-protocol-version").is_none());
        }
        let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        // Start the HTTP/2 connection when the relay actually has a request.
        // Docker startup can outlast an idle processor connection.
        let mut client = connect(self.processor, self.identity.clone(), &server_id())
            .await
            .unwrap();
        let check = client
            .check(&check_request(
                Some(self.certificate.clone()),
                Some(ROUTE),
                &fields,
            ))
            .await;
        let tag = tag_of(&check.message.unwrap());
        let mut stream = client.process().await;
        stream.send(&request_headers(&tag, "/mcp")).await;
        let _headers = stream.next().await.unwrap();
        let body = read_limited(request.into_body(), 4096).await.unwrap();
        stream.send(&request_body(&body)).await;
        match stream.next().await.unwrap().response.unwrap() {
            // The gateway's own answer: a refusal, or its side of the
            // handshake. Envoy sends it to the client as it is.
            FilterResponse::ImmediateResponse(response) => {
                let status = u16::try_from(response.status.unwrap().code).unwrap();
                let mut reply = Response::builder().status(status);
                for header in response
                    .headers
                    .iter()
                    .flat_map(|mutation| mutation.set_headers.iter())
                    .filter_map(|option| option.header.as_ref())
                {
                    let mut value = String::from_utf8(header.bytes().to_vec()).unwrap();
                    if header.key == "mcp-session-id" {
                        let shown = self.shown_as.clone().unwrap_or_else(|| value.clone());
                        *self.session.lock().unwrap() = Some((shown.clone(), value));
                        value = shown;
                    }
                    reply = reply.header(header.key.as_str(), value);
                }
                assert_eq!(stream.finish().await, 0);
                return reply.body(Full::new(Bytes::from(response.body))).unwrap();
            }
            FilterResponse::RequestBody(response) => {
                let Mutation::Body(bytes) = response
                    .response
                    .unwrap()
                    .body_mutation
                    .unwrap()
                    .mutation
                    .unwrap()
                else {
                    panic!("no body")
                };
                assert_eq!(bytes, canonical_tools_call(READ_TOOL, RECORD, 1));
            }
            FilterResponse::RequestHeaders(_)
            | FilterResponse::ResponseHeaders(_)
            | FilterResponse::ResponseBody(_)
            | FilterResponse::RequestTrailers(_)
            | FilterResponse::ResponseTrailers(_) => panic!("unexpected request decision"),
        }
        stream.send(&response_headers("200")).await;
        let _headers = stream.next().await.unwrap();
        stream.send(&response_body(ANSWER)).await;
        let Some(FilterResponse::ResponseBody(response)) = stream.next().await.unwrap().response
        else {
            panic!("no response")
        };
        let Mutation::Body(body) = response
            .response
            .unwrap()
            .body_mutation
            .unwrap()
            .mutation
            .unwrap()
        else {
            panic!("no release")
        };
        assert_eq!(stream.finish().await, 0);
        json_response(StatusCode::OK, body)
    }
}

fn call(body: Vec<u8>) -> Request<Full<Bytes>> {
    Request::post("/mcp")
        .header("host", "localhost")
        .header("content-length", body.len())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_handler_runs_the_engine_and_refuses_out_of_scope_and_unrecorded_reads() {
    exercise(Transport::Handler).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workspace_socket_runs_the_engine_and_records_read_and_refusal() {
    exercise(Transport::Socket).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Linux Docker and TATARUS_DEVCONTAINER_IMAGE pinned by digest"]
async fn isolated_workbench_read_reaches_the_engine() {
    exercise(Transport::Container).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_honours_the_mcp_session_limit() {
    exercise_with_session(Transport::Handler, Some("s".repeat(MAX_SESSION_ID_BYTES))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_distinguishes_throttling_and_unknown_outcomes() {
    use http::header::RETRY_AFTER;
    use tatarus_revocation_state::receipt::{DecisionReceipt, Record};

    let _alone = ONE_AT_A_TIME.lock().await;
    let mut world = World::new();
    let workspace = Workspace::new(&world.take_ca());
    let token = world.credential_for(&pod(AGENT_POD), workspace.thumbprint);
    let root = workspace.dir.path();
    private_file(&root.join("token"), token.compact_jws.as_bytes());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = Relay::open(&workspace.options(listener.local_addr().unwrap())).unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let (send, receive) = tokio::sync::mpsc::channel::<Response<Full<Bytes>>>(1);
    let replies = Arc::new(Mutex::new(receive));
    let handshakes = Arc::new(AtomicUsize::new(0));
    let opened = handshakes.clone();
    let task = tokio::spawn(tatarus_net::serve(
        listener,
        workspace.tls.clone(),
        ServerLimits::default(),
        move |request, _| {
            let replies = replies.clone();
            let opened = opened.clone();
            async move {
                let session = request
                    .headers()
                    .get("mcp-session-id")
                    .map(|v| v.to_str().unwrap().to_owned());
                let body = read_limited(request.into_body(), 4096).await.unwrap();
                let message: serde_json::Value = serde_json::from_slice(&body).unwrap();
                match message["method"].as_str() {
                    Some("initialize") => {
                        assert!(session.is_none());
                        let number = opened.fetch_add(1, Ordering::SeqCst) + 1;
                        Response::builder()
                            .header("mcp-session-id", format!("session-{number}"))
                            .body(Full::new(Bytes::from_static(b"{}")))
                            .unwrap()
                    }
                    Some("notifications/initialized") => Response::builder()
                        .status(202)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                    _ => {
                        let number = opened.load(Ordering::SeqCst);
                        assert_eq!(session.unwrap(), format!("session-{number}"));
                        assert_eq!(body, canonical_tools_call(READ_TOOL, RECORD, 1));
                        replies.lock().await.recv().await.unwrap()
                    }
                }
            }
        },
        async {
            let _stopped = rx.await;
        },
    ));
    // Upstream status and delays, then the local status, delay and signed reason.
    type Case<'a> = (u16, &'a [&'a str], u16, Option<&'a str>, &'a str);
    let cases: &[Case<'_>] = &[
        (429, &["7"], 429, Some("7"), "gateway_throttled"),
        (504, &["3"], 504, None, "gateway_outcome_unknown"),
        (503, &["4"], 503, Some("4"), "gateway_unavailable"),
        (429, &["1", "2"], 429, None, "gateway_throttled"),
        (429, &["never"], 429, None, "gateway_throttled"),
        (401, &["1"], 403, None, "gateway_refused"),
        // The gateway lost the session, so the next call opens another.
        (404, &[], 503, None, "gateway_unavailable"),
        (503, &["2"], 503, Some("2"), "gateway_unavailable"),
    ];
    for &(code, delays, expected, retry, _) in cases {
        let mut response = Response::builder()
            .status(code)
            .header("x-detail", "internal");
        for &value in delays {
            response = response.header(RETRY_AFTER, value);
        }
        send.try_send(
            response
                .body(Full::new(Bytes::from_static(b"internal")))
                .unwrap(),
        )
        .unwrap();
        let returned = relay
            .handle(call(tools_call(READ_TOOL, RECORD, 1)))
            .await
            .unwrap();
        assert_eq!(returned.status(), expected);
        assert_eq!(
            returned
                .headers()
                .get(RETRY_AFTER)
                .map(|v| v.to_str().unwrap()),
            retry
        );
        assert!(!returned.headers().contains_key("x-detail"));
        assert!(
            read_limited(returned.into_body(), 1)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(handshakes.load(Ordering::SeqCst), 2);
    drop(relay);
    tx.send(()).unwrap();
    task.await.unwrap();
    let key = signing_key_from_seed(&workspace.audit_key)
        .unwrap()
        .public_key();
    let journal = root.join("receipts");
    assert_eq!(
        verify(&journal, "devproxy", &key, None).unwrap().sequence,
        16
    );
    let log = fs::read_to_string(&journal).unwrap();
    let mut entries = log.lines().map(|line| {
        serde_json::from_str::<Record<DecisionReceipt>>(line)
            .unwrap()
            .body
            .payload
    });
    for &(_, _, _, _, reason) in cases {
        let pending = entries.next().unwrap();
        let terminal = entries.next().unwrap();
        assert_eq!(pending.reason_code, "gateway_pending");
        assert_eq!(terminal.trace_id, pending.trace_id);
        assert_eq!(terminal.reason_code, reason);
    }
}

enum Transport {
    Handler,
    Socket,
    Container,
}

async fn container_read(socket: &Path) -> Bytes {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    let launcher = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/devcontainer/run.sh");
    let mut child = Command::new("bash")
        .arg(launcher)
        .arg("--probe")
        .arg(std::env::var("TATARUS_DEVCONTAINER_IMAGE").unwrap())
        .arg(socket)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&tools_call(READ_TOOL, RECORD, 1))
        .await
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(result.status.success());
    result.stdout.into()
}

enum Ingress {
    Socket(UdsClient),
    Handler(Box<Relay>),
}

impl Ingress {
    async fn submit(&self, req: Request<Full<Bytes>>) -> Response<Full<Bytes>> {
        match self {
            Self::Handler(relay) => relay.handle(req).await.unwrap(),
            Self::Socket(client) => {
                let response = client.send(req, GENEROUS).await.unwrap();
                let (parts, body) = response.into_parts();
                Response::from_parts(parts, Full::new(read_limited(body, 4096).await.unwrap()))
            }
        }
    }
}

async fn exercise(transport: Transport) {
    exercise_with_session(transport, None).await;
}

async fn exercise_with_session(transport: Transport, shown_as: Option<String>) {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut world = World::new();
    let ca = world.take_ca();
    let workspace = Workspace::new(&ca);
    let root = workspace.dir.path();
    let token = world.credential_for(&pod(AGENT_POD), workspace.thumbprint);
    private_file(&root.join("token"), token.compact_jws.as_bytes());
    let harness = Harness::start_gateway(
        world.deployment(None),
        ca,
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let gateway = Arc::new(Gateway {
        processor: harness.addr,
        identity: identity_of(&harness.ca, &envoy(), None, &harness.clock),
        certificate: tatarus_extproc_server::peer::percent_encode(&workspace.certificate),
        thumbprint: workspace.thumbprint,
        connections: AtomicUsize::new(0),
        session: std::sync::Mutex::new(None),
        shown_as,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let observed = gateway.clone();
    let authority = Arc::new(world.authority);
    // Require the fixture to renew even when startup happens to be fast.
    world.replica.lock().unwrap().require_fresh_heartbeat();
    let task = tokio::spawn(tatarus_net::serve(
        listener,
        workspace.tls.clone(),
        ServerLimits::default(),
        move |request, peer: Arc<PeerIdentity>| {
            // Docker startup can outlast the initial heartbeat. Replica age
            // uses real monotonic time, independent of the fixture's clock.
            // Deliver a new signed heartbeat before the gateway's Check.
            let authority = authority.lock().unwrap();
            world.clock.advance(Duration::from_millis(1));
            let now = u64::try_from(world.clock.now().0).unwrap();
            let proof = authority.heartbeat(now).unwrap();
            world
                .replica
                .lock()
                .unwrap()
                .apply_heartbeat(&proof, now, Instant::now())
                .unwrap();
            let observed = observed.clone();
            async move { observed.call(request, &peer).await }
        },
        async {
            let _stopped = rx.await;
        },
    ));
    let mut child = None;
    let client = if !matches!(transport, Transport::Handler) {
        let mut proxy = workspace.relay(address).spawn().unwrap();
        let socket = root.join("relay.sock");
        tokio::time::timeout(GENEROUS, async {
            while !socket.exists() {
                assert!(proxy.try_wait().unwrap().is_none(), "relay exited early");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
            0o600
        );
        child = Some(proxy);
        Ingress::Socket(UdsClient::new(
            &socket,
            PeerCredPolicy::current_process().unwrap(),
        ))
    } else {
        let opts = workspace.options(address);
        Ingress::Handler(Box::new(Relay::open(&opts).unwrap()))
    };
    let read = || call(tools_call(READ_TOOL, RECORD, 1));
    let bytes = if matches!(transport, Transport::Container) {
        container_read(&root.join("relay.sock")).await
    } else {
        let result = client.submit(read()).await;
        assert_eq!(result.status(), StatusCode::OK);
        read_limited(result.into_body(), 4096).await.unwrap()
    };
    assert!(String::from_utf8(bytes.to_vec()).unwrap().contains(RECORD));
    let mut altered = read();
    altered
        .headers_mut()
        .insert("authorization", "untrusted".parse().unwrap());
    let valid = String::from_utf8(tools_call(READ_TOOL, RECORD, 1)).unwrap();
    let mut oversized = valid.as_bytes().to_vec();
    oversized.resize(4097, b' ');
    for refused in [
        altered,
        call(tools_call(READ_TOOL, "inv-2026-002", 1)),
        call(valid.replace(READ_TOOL, "add_note").into_bytes()),
        call(valid.replace(r#""id":1"#, r#""id":1,"id":1"#).into_bytes()),
        call(oversized),
    ] {
        let response = client.submit(refused).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    // The handshake and the first call.
    assert_eq!(gateway.connections.load(Ordering::SeqCst), 3);
    world.replicas.set_all(common::Mode::Refuse);
    let refused = client.submit(read()).await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(gateway.connections.load(Ordering::SeqCst), 4);
    assert_eq!(world.exchange.asked.lock().unwrap().len(), 1);
    let records = world.replicas.sorted(&world.pki.roots);
    assert_eq!(records.intents.len(), 1);
    assert_eq!(records.outcomes.len(), 1);
    assert_eq!(
        records.outcomes.first().unwrap().statement().outcome,
        Outcome::Committed
    );
    drop(client);
    if let Some(mut child) = child {
        child.kill().await.unwrap();
    }
    tx.send(()).unwrap();
    task.await.unwrap();
    drop(gateway);
    harness.stop().await;
    let journal = root.join("receipts");
    let key = signing_key_from_seed(&workspace.audit_key)
        .unwrap()
        .public_key();
    assert_eq!(
        verify(&journal, "devproxy", &key, None).unwrap().sequence,
        9
    );
    let log = fs::read_to_string(&journal).unwrap();
    assert!(log.contains("read_returned") && log.contains("gateway_unavailable"));
    assert_eq!(log.matches("request_refused").count(), 5);
    assert!(!log.contains(RECORD) && !log.contains(&token.compact_jws));
    let opts = workspace.options(address);
    drop(Relay::open(&opts).unwrap());
    fs::write(&journal, "corrupt\n").unwrap();
    assert!(Relay::open(&opts).is_err());
    let failed = workspace.relay(address).output().await.unwrap();
    assert!(!failed.status.success());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains("could not set up the socket"));
}
