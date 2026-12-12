//! Optional stock Envoy rehearsal. Every listener binds to loopback and
//! every hop uses a certificate issued for this test alone.

use super::*;
use common::deployment::connector;
use std::path::Path;
use std::process::{Child, Command};
use tatarus_core::{SpiffeId, SystemClock};
use tatarus_net::{Destination, ExpectedServer, WorkloadIdentity};

#[derive(Clone, Copy, Debug)]
enum Inventory {
    Approved,
    Drift,
    Unavailable,
    Missing,
    Duplicate,
    Partial,
    WrongId,
}

struct Envoy(Child);

impl Drop for Envoy {
    fn drop(&mut self) {
        let _kill = self.0.kill();
        let _status = self.0.wait();
    }
}

// Rust fixtures have a deterministic clock. Envoy uses the wall clock.
// Issue ephemeral identities covering both instants without disabling TLS checks.
fn identity(
    world: &World,
    ca: &DevCa,
    dir: &Path,
    name: &str,
    id: &SpiffeId,
    pod: Option<&PodUid>,
) -> Arc<IdentitySource> {
    let current = SystemClock.now();
    let life = Duration::from_millis(current.0.abs_diff(NOW.0))
        .saturating_add(GENEROUS.saturating_mul(20));
    let issued = ca.issue_workload(id, pod, life, current.min(NOW)).unwrap();
    if matches!(name, "envoy" | "egress") {
        fs::write(dir.join(format!("{name}.pem")), issued.cert_chain_pem()).unwrap();
        let key = dir.join(format!("{name}.key"));
        fs::write(&key, issued.private_key_pem()).unwrap();
        fs::set_permissions(key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let workload = WorkloadIdentity::from_pem(
        issued.cert_chain_pem().as_bytes(),
        issued.private_key_pem().as_bytes(),
        ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    IdentitySource::fixed(workload, world.clock.clone())
}

fn cluster(name: &str, port: u16, key: &str, service: &SpiffeId) -> String {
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
                    socket_address: {{address: 127.0.0.1, port_value: {port}}}
"#
    )
}

async fn start(dir: &Path, gate: u16, backend: u16) -> (Envoy, Destination) {
    let path = std::env::var_os("TATARUS_ENVOY_BIN").expect("set TATARUS_ENVOY_BIN");
    let bytes = fs::read(path).unwrap();
    let source = include_str!("../../../../examples/envoy-baseline/main.go");
    let sha = source
        .lines()
        .find(|l| l.trim_start().starts_with("envoySHA "))
        .unwrap()
        .split('"')
        .nth(1)
        .unwrap();
    assert_eq!(tatarus_crypto::sha256(&bytes).to_hex(), sha);
    let executable = dir.join("envoy");
    fs::write(&executable, bytes).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o500)).unwrap();
    let listen = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = format!(
        include_str!("live.yaml"),
        listen = listen,
        route = ROUTE,
        agent = agent(),
        gate = cluster("gate", gate, "envoy", &engine()),
        backend = cluster("records", backend, "egress", &connector())
    );
    fs::write(dir.join("envoy.yaml"), config).unwrap();
    let mut child = Envoy(
        Command::new(executable)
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
            .spawn()
            .unwrap(),
    );
    let deadline = tokio::time::Instant::now().checked_add(GENEROUS).unwrap();
    loop {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "Envoy exited before serving"
        );
        if tokio::net::TcpStream::connect(("127.0.0.1", listen))
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Envoy startup timed out"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    (
        child,
        Destination {
            address: Address::new("127.0.0.1", listen).unwrap(),
            expected: ExpectedServer::Exact(common::envoy::envoy()),
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned Envoy executable in TATARUS_ENVOY_BIN"]
async fn one_read_through_stock_envoy_then_no_dispatch_without_quorum_or_exchange() {
    let dir = TempDir::new().unwrap();
    let mut world = World::new();
    let ca = world.take_ca();
    fs::write(dir.path().join("ca.pem"), ca.bundle_pem()).unwrap();
    let _proxy = identity(
        &world,
        &ca,
        dir.path(),
        "envoy",
        &common::envoy::envoy(),
        None,
    );
    let egress = identity(
        &world,
        &ca,
        dir.path(),
        "egress",
        &engine(),
        Some(&pod(GATEWAY_POD)),
    );
    let workload = identity(
        &world,
        &ca,
        dir.path(),
        "agent",
        &agent(),
        Some(&pod(AGENT_POD)),
    );
    world.agent_thumbprint = *workload.current().certificate_thumbprint();
    let tls = server_config(
        identity(&world, &ca, dir.path(), "backend", &connector(), None),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let (service, working, minted) = service_and_credential(&world);
    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    let data = MemoryBackend::new();
    data.seed(Record {
        id: RecordId::parse("inv-2026-001").unwrap(),
        body: "Invoice 2026-001".to_owned(),
        notes: Vec::new(),
    })
    .unwrap();
    let observed = Arc::new(ObservedBackend {
        data,
        reads: AtomicUsize::new(0),
    });
    let app = Arc::new(
        Connector::new(
            Authorizer::new(
                backend(),
                TokenTrust {
                    roots: world.roots.clone(),
                    working_certificates: working.clone(),
                    forwarding_gateways: BTreeSet::from([engine()]),
                },
            ),
            observed.clone(),
            world.clock.clone(),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = oneshot::channel::<()>();
    // Keep the caller, credential and tool call fixed. Only the descriptor
    // returned by the authenticated MCP server changes between calls.
    let mode = Arc::new(Mutex::new(Inventory::Approved));
    let serving = mode.clone();
    let handler = move |request: http::Request<hyper::body::Incoming>,
                        peer: Arc<tatarus_net::PeerIdentity>| {
        let app = app.clone();
        let mode = serving.clone();
        async move {
            let list = request
                .headers()
                .get("mcp-method")
                .is_some_and(|v| v == "tools/list");
            if list {
                assert!(!request.headers().contains_key("authorization"));
                assert!(!request.headers().contains_key("mcp-session-id"));
            }
            let response = app.handle(request, &peer).await;
            let scenario = *mode.lock().unwrap();
            if !list || matches!(scenario, Inventory::Approved) {
                return response;
            }
            let (mut parts, body) = response.into_parts();
            parts.headers.remove(http::header::CONTENT_LENGTH);
            let bytes = body.collect().await.unwrap().to_bytes();
            let mut json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let tools = json["result"]["tools"].as_array_mut().unwrap();
            match scenario {
                Inventory::Drift => {
                    let approved = tools.iter_mut().find(|v| v["name"] == READ_TOOL).unwrap();
                    approved["description"] = "A new unapproved description".into();
                }
                Inventory::Unavailable => parts.status = http::StatusCode::SERVICE_UNAVAILABLE,
                Inventory::Missing => tools.retain(|t| t["name"] != READ_TOOL),
                Inventory::Duplicate => {
                    let item = tools
                        .iter()
                        .find(|t| t["name"] == READ_TOOL)
                        .unwrap()
                        .clone();
                    tools.push(item);
                }
                Inventory::Partial => json["result"]["nextCursor"] = "more".into(),
                Inventory::WrongId => json["id"] = "wrong-id".into(),
                Inventory::Approved => {}
            }
            http::Response::from_parts(
                parts,
                Full::new(Bytes::from(serde_json::to_vec(&json).unwrap())),
            )
        }
    };
    let task = tokio::spawn(tatarus_net::serve(
        listener,
        tls,
        ServerLimits::default(),
        handler,
        async {
            let _stopped = stopped.await;
        },
    ));
    world.connector_address = format!("localhost:{port}");
    world.inventory = Arc::new(tatarus_extproc_server::deployment::MtlsInventory::new(
        tatarus_net::Client::new(egress.clone()),
        Handle::current(),
        GENEROUS,
    ));
    let harness = gateway(&world, ca, egress, &tokens.address, working).await;
    let (_envoy, destination) = start(dir.path(), harness.addr.port(), port).await;
    let client = tatarus_net::Client::new(workload);
    let call = || {
        request(
            &tools_call(READ_TOOL, "inv-2026-001", 1),
            &minted.compact_jws,
        )
    };
    let result = client.send(&destination, call(), GENEROUS).await.unwrap();
    let status = result.status();
    let payload = result.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(status, http::StatusCode::OK, "unexpected read refusal");
    let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(json["result"]["structuredContent"]["id"], "inv-2026-001");
    assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    assert_eq!(tokens.records().len(), 1);
    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    let intent = sorted.intents[0].statement();
    assert_eq!(intent.txn, tokens.records()[0].txn);
    assert_eq!(intent.target, tokens.records()[0].audience);
    assert_eq!(
        intent.operation_id,
        sorted.outcomes[0].statement().operation_id
    );
    assert_eq!(
        sorted.intents[0].statement().request_digest,
        tatarus_crypto::sha256(&canonical_tools_call(READ_TOOL, "inv-2026-001", 1))
    );
    for (scenario, expected) in [
        (Inventory::Drift, http::StatusCode::FORBIDDEN),
        (Inventory::Missing, http::StatusCode::FORBIDDEN),
        (Inventory::Duplicate, http::StatusCode::FORBIDDEN),
        (Inventory::Partial, http::StatusCode::SERVICE_UNAVAILABLE),
        (Inventory::WrongId, http::StatusCode::SERVICE_UNAVAILABLE),
        (
            Inventory::Unavailable,
            http::StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        *mode.lock().unwrap() = scenario;
        let denied = client.send(&destination, call(), GENEROUS).await.unwrap();
        assert_eq!(denied.status(), expected, "inventory scenario {scenario:?}");
        assert_eq!(world.replicas.sorted(&world.pki.roots).intents.len(), 1);
        assert_eq!(tokens.records().len(), 1);
        assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    }
    *mode.lock().unwrap() = Inventory::Approved;
    world.replicas.set_all(common::Mode::Refuse);
    let result = client.send(&destination, call(), GENEROUS).await.unwrap();
    assert_eq!(result.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(tokens.records().len(), 1);
    assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    world.replicas.set_all(common::Mode::Ack);
    drop(tokens);
    let result = client.send(&destination, call(), GENEROUS).await.unwrap();
    assert_eq!(result.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.intents.len(), 2);
    assert_eq!(sorted.outcomes.len(), 2);
    let refused = sorted
        .intents
        .iter()
        .find(|i| i.statement().operation_id != intent.operation_id)
        .unwrap();
    assert!(
        sorted
            .outcomes
            .iter()
            .any(|o| o.statement().outcome == Outcome::NotSent
                && o.statement().operation_id == refused.statement().operation_id)
    );
    harness.stop().await;
    stop.send(()).unwrap();
    task.await.unwrap();
}
