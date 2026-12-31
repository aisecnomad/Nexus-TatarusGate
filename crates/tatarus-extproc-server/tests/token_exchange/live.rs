//! Optional stock Envoy rehearsal. Every listener binds to loopback and
//! every hop uses a certificate issued for this test alone.

use super::store::SocketStore;
use super::*;
use common::deployment::connector;
use std::path::Path;
use std::process::{Child, Command};
use tatarus_core::{SpiffeId, SystemClock};
use tatarus_net::{
    ClientError, Destination, ExpectedServer, PeerCredPolicy, UdsClient, WorkloadIdentity,
};

#[path = "timing.rs"]
mod timing;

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

struct InventoryProbe {
    scenario: Inventory,
    outages: usize,
}

pub(super) struct Envoy(Child);

impl Drop for Envoy {
    fn drop(&mut self) {
        let _kill = self.0.kill();
        let _status = self.0.wait();
    }
}

// Rust fixtures have a deterministic clock. Envoy uses the wall clock.
// Issue ephemeral identities covering both instants without disabling TLS checks.
pub(super) fn identity(
    world: &World,
    ca: &DevCa,
    dir: &Path,
    name: &str,
    id: &SpiffeId,
    pod: Option<&PodUid>,
) -> Arc<IdentitySource> {
    let current = SystemClock.now();
    let life = Duration::from_millis(current.0.abs_diff(world.now.0))
        .saturating_add(GENEROUS.saturating_mul(20));
    let issued = ca
        .issue_workload(id, pod, life, current.min(world.now))
        .unwrap();
    if matches!(name, "envoy" | "egress" | "agent" | "connector") {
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

pub(super) async fn start(
    dir: &Path,
    gate: u16,
    backend: u16,
    workload: Arc<IdentitySource>,
) -> (Envoy, Destination) {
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
    let config = format!(
        include_str!("live.yaml"),
        route = ROUTE,
        agent = agent(),
        gate = cluster("gate", gate, "envoy", &engine()),
        backend = cluster("records", backend, "egress", &connector())
    );
    fs::write(dir.join("envoy.yaml"), config).unwrap();
    let mut command = Command::new(executable);
    command.current_dir(dir).args([
        "-c",
        "envoy.yaml",
        "--disable-hot-restart",
        "--concurrency",
        "1",
        "--log-level",
        "warning",
    ]);
    let mut child = Envoy(spawn_written(&mut command).await);
    let port = listener_port(&mut child.0, dir).await;
    listener_tls_ready(&mut child.0, port, workload, common::envoy::envoy()).await;
    (
        child,
        Destination {
            address: Address::new("127.0.0.1", port).unwrap(),
            expected: ExpectedServer::Exact(common::envoy::envoy()),
        },
    )
}

/// Starts an executable that this test has just written.
///
/// A child that another test starts while the copy is open for writing
/// inherits the write descriptor and keeps it until that child execs. Until
/// then Linux refuses to run the file (`ETXTBSY`). Retry only that refusal,
/// for a bounded time. Every other error is final.
pub(super) async fn spawn_written(command: &mut Command) -> Child {
    tokio::time::timeout(GENEROUS, async {
        loop {
            match command.spawn() {
                Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                result => return result.unwrap(),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the copy of Envoy is still open for writing"))
}

// Let the child bind port zero. Ask that process for the actual address only
// once its workers are live, without exercising an authorized business call.
async fn listener_port(child: &mut Child, dir: &Path) -> u16 {
    let admin = UdsClient::new(
        dir.join("admin.sock"),
        PeerCredPolicy::current_process().unwrap(),
    );
    let deadline = tokio::time::Instant::now().checked_add(GENEROUS).unwrap();
    let get = |path: &'static str| {
        http::Request::get(path)
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("Envoy exited before serving: {status}");
        }
        match admin.send_until(get("/ready"), deadline).await {
            Ok(response) if response.status() == http::StatusCode::OK => break,
            Ok(response) => assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE),
            Err(ClientError::Connect(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) => {}
            Err(error) => panic!("Envoy readiness probe failed: {error:?}"),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Envoy startup timed out"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let response = admin
        .send_until(get("/listeners?format=json"), deadline)
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let bytes = tatarus_net::read_limited_within(response.into_body(), 8192, deadline)
        .await
        .unwrap();
    let listeners: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let [listener] = listeners["listener_statuses"]
        .as_array()
        .unwrap()
        .as_slice()
    else {
        panic!("expected one governed listener, got {listeners}");
    };
    assert_eq!(listener["name"], "first_party");
    let socket = &listener["local_address"]["socket_address"];
    assert_eq!(socket["address"], "127.0.0.1");
    let port = u16::try_from(socket["port_value"].as_u64().unwrap()).unwrap();
    assert_ne!(port, 0);
    port
}

// Confirm the governed listener's pinned peer without making a business call.
// Admin readiness establishes which child owns the port; the handshake proves
// that the discovered port is serving the configured workload identity.
pub(super) async fn listener_tls_ready(
    child: &mut Child,
    port: u16,
    workload: Arc<IdentitySource>,
    server: SpiffeId,
) {
    let deadline = tokio::time::Instant::now().checked_add(GENEROUS).unwrap();
    let tls = tatarus_net::client_config(workload, ExpectedServer::Exact(server.clone())).unwrap();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("{server} exited before TLS readiness: {status}");
        }
        let ready = tokio::time::timeout_at(deadline, async {
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .map_err(|error| error.to_string())?;
            tls.connect(tcp)
                .await
                .map(drop)
                .map_err(|error| error.to_string())
        })
        .await;
        let error = match ready {
            Ok(Ok(())) => break,
            Ok(Err(error)) => error,
            Err(error) => panic!("{server} TLS startup timed out: {error}"),
        };
        assert!(
            tokio::time::Instant::now() < deadline,
            "{server} TLS startup timed out: {error}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

const ANNOTATION: &[u8] = br#"{"id":2,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"idempotency_key":"note-2026-001","note":"Checked","record_id":"inv-2026-001"},"name":"annotate_record"}}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned Envoy executable in TATARUS_ENVOY_BIN"]
async fn concurrent_envoys_report_their_own_governed_listener() {
    let mut world = World::new();
    let ca = world.take_ca();
    let first = TempDir::new().unwrap();
    let second = TempDir::new().unwrap();
    for dir in [&first, &second] {
        fs::write(dir.path().join("ca.pem"), ca.bundle_pem()).unwrap();
        identity(
            &world,
            &ca,
            dir.path(),
            "envoy",
            &common::envoy::envoy(),
            None,
        );
        identity(
            &world,
            &ca,
            dir.path(),
            "egress",
            &engine(),
            Some(&pod(GATEWAY_POD)),
        );
    }
    // Hold an upstream address without serving any requests. Readiness is
    // entirely local to each Envoy's workers and its own bound listener.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let workload = identity(
        &world,
        &ca,
        first.path(),
        "agent",
        &agent(),
        Some(&pod(AGENT_POD)),
    );
    let ((a, destination_a), (mut b, destination_b)) = tokio::join!(
        start(first.path(), port, port, workload.clone()),
        start(second.path(), port, port, workload)
    );
    assert_ne!(destination_a.address.port(), destination_b.address.port());
    drop(a);
    assert_eq!(
        listener_port(&mut b.0, second.path()).await,
        destination_b.address.port()
    );
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", destination_b.address.port()))
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn annotation_requires_current_reversal_evidence_before_mint() {
    // Each case signs a real grant and approval against the exact Registry.
    // A separate call with a fresh approved Registry proves the positive path.
    for version in 2..=4 {
        Box::pin(approved::check_reversal_evidence(version)).await;
    }
    Box::pin(approved::run(false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned Envoy executable in TATARUS_ENVOY_BIN"]
async fn one_read_through_stock_envoy_then_no_dispatch_without_quorum_or_exchange() {
    // The approved-write test separately covers the resource mismatch,
    // commitment and retry. These runs cover the read and outage paths.
    run_read_pilot(Pilot::Refusals).await;
    run_read_pilot(Pilot::Recovery).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned Envoy executable in TATARUS_ENVOY_BIN"]
async fn devcontainer_relay_through_stock_envoy_with_mint_quorum_outage() {
    run_read_pilot(Pilot::Relay).await;
}

/// The README quick start: an unmodified MCP client, in both protocol eras,
/// through stock Envoy, this gateway, the Token Service and the tool server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TATARUS_ENVOY_BIN and TATARUS_MCP_PYTHON with examples/mcp-client installed"]
async fn an_unmodified_mcp_client_reads_through_stock_envoy() {
    run_read_pilot(Pilot::McpClient).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measures the loopback read pilot with the pinned Envoy executable"]
async fn measure_buffered_read_response_times() {
    for trial in 1..=20 {
        run_read_pilot(Pilot::Buffered(trial)).await;
    }
}

enum Pilot {
    Refusals,
    Recovery,
    Relay,
    Timing,
    Buffered(usize),
    McpClient,
}

async fn run_read_pilot(pilot: Pilot) {
    let dir = TempDir::new().unwrap();
    let mut world = World::new();
    world.annotation = true;
    world.replicas.persist(&world.pki.roots);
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
    let (mut service, working, minted) = service_and_credential(&world);
    let transactions =
        matches!(pilot, Pilot::Timing).then(|| timing::transactions(&mut service, &world, &minted));
    let write = ANNOTATION;
    let grant = task(&minted, write, *egress.current().certificate_thumbprint());
    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    let (store, data) = SocketStore::start(
        world.clock.clone(),
        Record {
            id: RecordId::parse("inv-2026-001").unwrap(),
            body: "Invoice 2026-001".to_owned(),
            notes: Vec::new(),
        },
    );
    let observed = Arc::new(ObservedBackend {
        data,
        reads: AtomicUsize::new(0),
        allow_annotations: true,
    });
    let app = Arc::new(
        Connector::new(
            Authorizer::new(backend(), trust(&world, working.clone())),
            observed.clone(),
            world.clock.clone(),
        )
        .unwrap()
        .with_annotation_task(Some(grant.clone())),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = oneshot::channel::<()>();
    // Keep the caller, credential and tool call fixed. Only the descriptor
    // returned by the authenticated MCP server changes between calls.
    let mode = Arc::new(Mutex::new(InventoryProbe {
        scenario: Inventory::Approved,
        outages: 0,
    }));
    let serving = mode.clone();
    let handler = move |request: http::Request<hyper::body::Incoming>,
                        peer: Arc<tatarus_net::PeerIdentity>| {
        let list = request
            .headers()
            .get("mcp-method")
            .is_some_and(|v| v == "tools/list");
        let app = app.clone();
        let mode = serving.clone();
        async move {
            if list {
                assert!(!request.headers().contains_key("authorization"));
                assert!(!request.headers().contains_key("mcp-session-id"));
            }
            let response = app.handle(request, &peer).await;
            let scenario = mode.lock().unwrap().scenario;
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
                Inventory::Unavailable => {
                    let mut probe = mode.lock().unwrap();
                    probe.outages = probe.outages.checked_add(1).unwrap();
                    parts.status = http::StatusCode::SERVICE_UNAVAILABLE;
                }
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
    let exchange = TokenServiceExchange::new(
        egress.clone(),
        tokens.address.clone(),
        token_service_id(),
        Handle::current(),
        GENEROUS,
        world.clock.clone(),
    )
    .with_annotation(grant);
    let deployment = world.deployment_with(Some(600), exchange, working);
    let harness =
        Harness::start_gateway_as(deployment, ca, world.clock.clone(), egress, |settings| {
            settings
        })
        .await;
    let (envoy, destination) = start(dir.path(), harness.addr.port(), port, workload.clone()).await;
    if matches!(pilot, Pilot::Relay) {
        check_relay(
            dir.path(),
            &destination,
            &minted,
            &world,
            &observed,
            &tokens,
        )
        .await;
        drop(envoy);
        harness.stop().await;
        stop.send(()).unwrap();
        task.await.unwrap();
        tokens.stop().await;
        assert!(store.stop().await.reopen().await.journal().is_empty());
        world.replicas.verify_recovery(2).await;
        return;
    }
    if matches!(pilot, Pilot::McpClient) {
        // Each SDK process can take longer to import than the gateway's
        // five-second freshness budget. Supply the live feed the pilot
        // assumes, including during startup, without restarting the client.
        let mut client = Box::pin(check_mcp_client(
            dir.path(),
            &destination,
            &minted,
            &observed.reads,
        ));
        loop {
            world.renew_heartbeat();
            tokio::select! {
                () = &mut client => break,
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
        drop(envoy);
        harness.stop().await;
        stop.send(()).unwrap();
        task.await.unwrap();
        tokens.stop().await;
        assert!(store.stop().await.reopen().await.journal().is_empty());
        world.replicas.verify_recovery(2).await;
        return;
    }
    let client = tatarus_net::Client::new(workload);
    if let Some(transactions) = transactions {
        let report = timing::measure(
            &client,
            &destination,
            &transactions,
            &mode,
            &observed.reads,
            &tokens,
            &world,
        )
        .await;
        drop(envoy);
        harness.stop().await;
        stop.send(()).unwrap();
        task.await.unwrap();
        tokens.stop().await;
        assert!(store.stop().await.reopen().await.journal().is_empty());
        world.replicas.verify_recovery(2).await;
        timing::write_report(&report);
        return;
    }
    let session = gateway_session(&client, &destination, &minted.compact_jws).await;
    if let Pilot::Buffered(trial) = pilot {
        let report = measure_reads(
            &client,
            &destination,
            &session,
            &minted,
            &mode,
            &observed.reads,
        )
        .await;
        drop(envoy);
        harness.stop().await;
        stop.send(()).unwrap();
        task.await.unwrap();
        tokens.stop().await;
        assert!(store.stop().await.reopen().await.journal().is_empty());
        world.replicas.verify_recovery(2).await;
        // The retained log has one result per complete trial and the final test status.
        #[allow(clippy::print_stdout)]
        {
            println!(
                "{}",
                serde_json::json!({"scope": "loopback_read_pilot", "trial": trial, "runs": report})
            );
        }
        return;
    }
    if matches!(pilot, Pilot::Refusals) {
        let altered = std::str::from_utf8(write)
            .unwrap()
            .replace("Checked", "Changed");
        let denied = client
            .send(
                &destination,
                request_in(&session, altered.as_bytes(), &minted.compact_jws),
                GENEROUS,
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), http::StatusCode::FORBIDDEN);
        assert!(tokens.records().is_empty());
        assert!(store.data.journal().is_empty());
        // Even the exact annotation grant cannot stand in for the task grant,
        // ticket and preview. The write must stop before an intent or mint.
        let denied = client
            .send(
                &destination,
                request_in(&session, write, &minted.compact_jws),
                GENEROUS,
            )
            .await
            .unwrap();
        assert!(denied.status().is_client_error());
        assert_eq!(world.replicas.appends_attempted(), 0);
        assert!(tokens.records().is_empty());
        assert!(store.data.journal().is_empty());
        let refused = world.replicas.sorted(&world.pki.roots);
        assert!(refused.intents.is_empty());
        assert!(refused.outcomes.is_empty());
        assert!(refused.mints.is_empty());
        drop(envoy);
        harness.stop().await;
        stop.send(()).unwrap();
        task.await.unwrap();
        tokens.stop().await;
        assert!(store.stop().await.reopen().await.journal().is_empty());
        // The task hold preceded the first append. Reopen every disk to
        // verify there is no partial record of a dispatch.
        for replica in world.replicas.recovered().await {
            assert!(replica.intents.is_empty());
            assert!(replica.outcomes.is_empty());
            assert!(replica.mints.is_empty());
            assert!(replica.task_grants.is_empty());
            assert!(replica.approval_uses.is_empty());
        }
        return;
    }
    let call = || {
        request_in(
            &session,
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
        mode.lock().unwrap().scenario = scenario;
        let denied = client.send(&destination, call(), GENEROUS).await.unwrap();
        assert_eq!(denied.status(), expected, "inventory scenario {scenario:?}");
        assert_eq!(world.replicas.sorted(&world.pki.roots).intents.len(), 1);
        assert_eq!(tokens.records().len(), 1);
        assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    }
    mode.lock().unwrap().scenario = Inventory::Approved;

    let recorded = world.replicas.sorted(&world.pki.roots);
    let before = world.replicas.begin_disk_outage().await;
    let result = client.send(&destination, call(), GENEROUS).await.unwrap();
    assert_eq!(result.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(tokens.records().len(), 1);
    for minted in tokens.records() {
        assert_eq!(
            recorded
                .mints
                .iter()
                .filter(|m| m.statement().jti == minted.jti
                    && m.statement().txn == minted.txn
                    && m.statement().audience == minted.audience
                    && m.statement().actor == agent())
                .count(),
            1
        );
    }
    assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    world
        .replicas
        .end_disk_outage_after_one_request(before)
        .await;
    tokens.stop().await;
    let result = client.send(&destination, call(), GENEROUS).await.unwrap();
    assert_eq!(result.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.intents.len(), 2);
    assert_eq!(sorted.outcomes.len(), 2);
    assert_eq!(sorted.mints.len(), 1);
    let refused = sorted
        .intents
        .iter()
        .find(|i| {
            i.statement().tool.as_str() == READ_TOOL
                && i.statement().operation_id != intent.operation_id
        })
        .unwrap();
    assert!(
        sorted
            .outcomes
            .iter()
            .any(|o| o.statement().outcome == Outcome::NotSent
                && o.statement().operation_id == refused.statement().operation_id)
    );
    drop(envoy);
    harness.stop().await;
    stop.send(()).unwrap();
    task.await.unwrap();
    assert!(store.stop().await.reopen().await.journal().is_empty());
    world.replicas.verify_recovery(2).await;
}

async fn measure_reads(
    client: &tatarus_net::Client,
    destination: &Destination,
    session: &str,
    minted: &MintedToken,
    mode: &Mutex<InventoryProbe>,
    reads: &AtomicUsize,
) -> serde_json::Map<String, serde_json::Value> {
    let body = tools_call(READ_TOOL, "inv-2026-001", 1);
    let mut runs = serde_json::Map::new();
    for (name, scenario, status) in [
        ("normal", Inventory::Approved, http::StatusCode::OK),
        (
            "inventory_unavailable",
            Inventory::Unavailable,
            http::StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        mode.lock().unwrap().scenario = scenario;
        for attempt in 1..=2 {
            let call = request_in(session, &body, &minted.compact_jws);
            let start = tokio::time::Instant::now();
            let deadline = start.checked_add(GENEROUS).unwrap();
            let response = client
                .send_until(destination, call, deadline)
                .await
                .unwrap();
            let observed_status = response.status();
            let payload =
                tatarus_net::body::read_limited_within(response.into_body(), 64 * 1024, deadline)
                    .await
                    .unwrap();
            let elapsed_ns = u64::try_from(start.elapsed().as_nanos()).unwrap();
            assert_eq!(observed_status, status, "{name} attempt {attempt}");
            if status.is_success() {
                let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                assert_eq!(json["result"]["structuredContent"]["id"], "inv-2026-001");
            }
            if attempt == 2 {
                runs.insert(
                    name.to_owned(),
                    serde_json::json!({
                        "http_status": observed_status.as_u16(), "elapsed_ns": elapsed_ns,
                    }),
                );
            }
        }
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }
    runs
}

pub(super) fn task(
    minted: &MintedToken,
    bytes: &[u8],
    gateway: Sha256Digest,
) -> Arc<tatarus_token_service::annotation::AnnotationGrant> {
    task_at(minted, bytes, gateway, NOW).0
}

/// Stage the exact same signed task and three public pins for a second process.
pub(super) fn task_at(
    minted: &MintedToken,
    bytes: &[u8],
    gateway: Sha256Digest,
    now: tatarus_core::UnixMillis,
) -> (
    Arc<tatarus_token_service::annotation::AnnotationGrant>,
    TempDir,
) {
    use tatarus_canon::canonical_bytes_of;
    use tatarus_crypto::{SignatureAlgorithm, SigningKey, dsse, sha256};
    use tatarus_token_service::annotation::{AnnotationGrant, AnnotationTask, PAYLOAD_TYPE};
    let definition = tatarus_canon::from_serde_json(
        &tatarus_connector::tools::Tool::AnnotateRecord.definition(),
    )
    .unwrap();
    let signed = AnnotationTask {
        tenant: tatarus_core::Namespace::parse("finance").unwrap(),
        actor: agent(),
        pod: pod(AGENT_POD),
        gateway,
        subject: minted.claims.sub.clone(),
        txn: minted.claims.txn.clone(),
        audience: ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
        pin: tatarus_registry::pin::pin_tool_definition(&definition)
            .unwrap()
            .digest,
        parent: sha256(minted.compact_jws.as_bytes()),
        request: sha256(bytes),
        issued: now,
        expires: now.plus(Duration::from_secs(50)),
    };
    let payload = canonical_bytes_of(&signed).unwrap();
    let key = || SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let (workflow, entitlement, sender) = (key(), key(), key());
    let pins = || {
        [
            workflow.public_key(),
            entitlement.public_key(),
            sender.public_key(),
        ]
    };
    let incomplete = dsse::sign(PAYLOAD_TYPE, &payload, &[&workflow, &sender]).unwrap();
    assert!(
        AnnotationGrant::verify(&canonical_bytes_of(&incomplete).unwrap(), pins(), now).is_err()
    );
    let envelope = dsse::sign(PAYLOAD_TYPE, &payload, &[&workflow, &entitlement, &sender]).unwrap();
    let encoded = canonical_bytes_of(&envelope).unwrap();
    assert!(AnnotationGrant::verify(&encoded, pins(), signed.expires).is_err());
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("task.dsse"), encoded).unwrap();
    for (name, key) in ["workflow.der", "entitlement.der", "sender.der"]
        .into_iter()
        .zip(pins())
    {
        fs::write(dir.path().join(name), key.to_spki_der()).unwrap();
    }
    let valid = AnnotationGrant::load(dir.path(), now).unwrap();
    fs::write(
        dir.path().join("sender.der"),
        workflow.public_key().to_spki_der(),
    )
    .unwrap();
    assert!(AnnotationGrant::load(dir.path(), now).is_err());
    fs::write(
        dir.path().join("sender.der"),
        sender.public_key().to_spki_der(),
    )
    .unwrap();
    (Arc::new(valid), dir)
}

#[test]
fn exact_task_requires_all_roles_and_the_same_authenticated_actor_and_body() {
    use tatarus_token_service::annotation::AnnotationUse;
    let world = World::new();
    let (_, _, minted) = service_and_credential(&world);
    let gateway = world.agent_thumbprint;
    let grant = task(&minted, b"authorized", gateway);
    let actor = agent();
    let mut usage = AnnotationUse {
        actor: &actor,
        subject: &minted.claims.sub,
        txn: &minted.claims.txn,
        audience: &ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
        gateway: &gateway,
        request: &tatarus_crypto::sha256(b"authorized"),
    };
    assert!(grant.covers(&usage, NOW));
    assert!(!grant.covers(&usage, grant.task().expires));
    let other = common::spiffe("finance", "other");
    usage.actor = &other;
    assert!(!grant.covers(&usage, NOW));
    usage.actor = &actor;
    let different = tatarus_crypto::sha256(b"altered");
    usage.request = &different;
    assert!(!grant.covers(&usage, NOW));
}

#[path = "../../src/bin/tatarus-devproxy/relay.rs"]
mod relay;

// Drive the gateway with the official MCP client, which is not part of this
// repository, so that what it accepts is not up to us.
async fn check_mcp_client(
    dir: &Path,
    destination: &Destination,
    token: &MintedToken,
    reads: &AtomicUsize,
) {
    let python = std::env::var_os("TATARUS_MCP_PYTHON").expect("set TATARUS_MCP_PYTHON");
    let token_file = dir.join("token");
    fs::write(&token_file, &token.compact_jws).unwrap();
    fs::set_permissions(token_file, fs::Permissions::from_mode(0o600)).unwrap();
    for (mode, protocol) in [("legacy", "2025-11-25"), ("auto", "2026-07-28")] {
        let before = reads.load(Ordering::SeqCst);
        let run = tokio::process::Command::new(&python)
            .args(["-I", "-B"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../examples/mcp-client/client.py"
            ))
            .arg("--inputs")
            .arg(dir)
            .args(["--url", &format!("https://{}/mcp", destination.address)])
            .args(["--gateway-id", common::envoy::envoy().as_str()])
            .args(["--mode", mode])
            .kill_on_drop(true)
            .output();
        // A new interpreter imports the whole SDK before it sends anything,
        // which from a cold file cache can outlast one gateway deadline. This
        // bound only stops a hang.
        let output = tokio::time::timeout(GENEROUS.saturating_mul(12), run)
            .await
            .expect("the MCP client did not finish")
            .unwrap();
        let printed = String::from_utf8(output.stdout).unwrap();
        #[allow(clippy::print_stdout)]
        {
            println!("MCP client, {mode} mode:\n{printed}");
        }
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            printed,
            format!(
                "protocol: {protocol}\n\
                 tools: annotate_record, get_record\n\
                 get_record inv-2026-001: Invoice 2026-001\n\
                 get_record inv-2026-999: tool error\n\
                 annotate_record: refused: The call could not be authorized.\n"
            )
        );
        assert_eq!(
            Some(reads.load(Ordering::SeqCst)),
            before.checked_add(2),
            "{mode}"
        );
    }
}

// Run the production relay handler in front of stock Envoy. The dedicated
// process test covers the Unix socket and peer UID check separately.
async fn check_relay(
    dir: &Path,
    dest: &Destination,
    token: &MintedToken,
    world: &World,
    observed: &ObservedBackend<tatarus_connector::uds::UdsBackend>,
    tokens: &TokenServiceProcess,
) {
    use clap::Parser;
    use tatarus_crypto::random::random_array;
    use tatarus_revocation_state::{receipt::verify, signing_key_from_seed};

    let private = |name: &str, data: &[u8]| {
        let file = dir.join(name);
        fs::write(&file, data).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let record = "inv-2026-001";
    private("token", token.compact_jws.as_bytes());
    private("record", record.as_bytes());
    private("arguments.key", &random_array::<32>().unwrap());
    let seed = random_array::<32>().unwrap();
    private("audit.key", &seed);
    let journal = dir.join("receipts");
    let opts = relay::Options::parse_from([
        "tatarus-devproxy",
        "--socket",
        dir.join("relay.sock").to_str().unwrap(),
        "--envoy",
        &format!("127.0.0.1:{}", dest.address.port()),
        "--envoy-id",
        common::envoy::envoy().as_str(),
        "--inputs",
        dir.to_str().unwrap(),
        "--receipts",
        journal.to_str().unwrap(),
    ]);
    let relay = relay::Relay::open(&opts).unwrap();
    let read = |target: &str| {
        let bytes = tools_call(READ_TOOL, target, 1);
        http::Request::post("/mcp")
            .header("host", "localhost")
            .header("content-type", "application/json")
            .header("content-length", bytes.len())
            .body(Full::new(Bytes::from(bytes)))
            .unwrap()
    };
    let response = relay.handle(read(record)).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let returned = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&returned).unwrap();
    assert_eq!(body["result"]["structuredContent"]["id"], record);
    assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    assert_eq!(tokens.records().len(), 1);

    // The third acknowledgement can arrive after a successful quorum.
    assert!(
        common::envoy::eventually(|| {
            let wal = world.replicas.sorted(&world.pki.roots);
            wal.intents.len() == 1
                && wal.outcomes.len() == 1
                && wal.mints.len() == 1
                && world.replicas.holders(&wal.intents[0].digest()) == 3
                && world.replicas.holders(&wal.outcomes[0].digest()) == 3
                && world.replicas.holders(&wal.mints[0].digest()) == 3
        })
        .await
    );
    let attempts = world.replicas.appends_attempted();
    assert_eq!(
        relay.handle(read("inv-2026-002")).await.unwrap().status(),
        http::StatusCode::FORBIDDEN
    );
    assert_eq!(world.replicas.appends_attempted(), attempts);
    world.replicas.refuse_mints();
    assert_eq!(
        relay.handle(read(record)).await.unwrap().status(),
        http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    assert_eq!(tokens.records().len(), 1);
    let wal = world.replicas.sorted(&world.pki.roots);
    assert_eq!(wal.intents.len(), 2);
    assert_eq!(wal.mints.len(), 1);
    assert_eq!(wal.outcomes.len(), 2);
    assert_ne!(
        wal.outcomes[0].statement().operation_id,
        wal.outcomes[1].statement().operation_id
    );
    for kind in [Outcome::Committed, Outcome::NotSent] {
        let outcome = wal
            .outcomes
            .iter()
            .find(|x| x.statement().outcome == kind)
            .unwrap()
            .statement();
        assert!(
            wal.intents
                .iter()
                .any(|x| x.statement().operation_id == outcome.operation_id)
        );
    }
    drop(relay);
    let key = signing_key_from_seed(&seed).unwrap().public_key();
    assert_eq!(
        verify(&journal, "devproxy", &key, None).unwrap().sequence,
        5
    );
}
