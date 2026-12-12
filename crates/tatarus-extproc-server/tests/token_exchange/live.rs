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
    if matches!(name, "envoy" | "egress" | "agent") {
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

const ANNOTATION: &[u8] = br#"{"id":2,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"idempotency_key":"note-2026-001","note":"Checked","record_id":"inv-2026-001"},"name":"annotate_record"}}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn annotation_requires_current_reversal_evidence_before_mint() {
    // Each denial and retry belongs to one task. A fourth identical call in
    // the same task would test the behaviour limit instead of the evidence.
    for version in 2..=4 {
        check_reversal_evidence(version).await;
    }
}

async fn check_reversal_evidence(version: u64) {
    let mut world = World::new();
    world.annotation = true;
    let ca = world.take_ca();
    let source = identity_of(&ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock);
    let (service, working, minted) = service_and_credential(&world);
    let grant = task(
        &minted,
        ANNOTATION,
        *source.current().certificate_thumbprint(),
    );
    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    let exchange = TokenServiceExchange::new(
        source.clone(),
        tokens.address.clone(),
        token_service_id(),
        Handle::current(),
        GENEROUS,
        world.clock.clone(),
    )
    .with_annotation(grant);
    let deployment = world.deployment_with(Some(600), exchange, working);
    let harness =
        Harness::start_gateway_as(deployment, ca, world.clock.clone(), source, |s| s).await;
    let mut envoy = harness.envoy().await;
    let route = tatarus_core::RouteId::parse(ROUTE).unwrap();
    let tool = tatarus_core::ToolName::parse("annotate_record").unwrap();

    // A highest route with current commit assurances can pass ordinary
    // preflight even when the signed reversal report is absent or outdated.
    {
        let mut file = world.registry_file(Some(600));
        file.version = version;
        let backend = &mut file.backends[0];
        let annotation = backend.tools.iter_mut().find(|t| t.name == tool).unwrap();
        match version {
            2 => annotation.undo_evidence = None,
            3 => annotation.undo_evidence.as_mut().unwrap().review_due_at = NOW,
            _ => {
                annotation.undo_evidence.as_mut().unwrap().image_digest =
                    tatarus_crypto::sha256(b"previous release")
            }
        }
        world.reload_registry(&harness.gateway, &file);
        let trust = harness.gateway.trust();
        assert!(trust.registry.assure_tool_call(&route, &tool, NOW).is_ok());
        let (stream, reply) =
            submit_body(&mut envoy, &world, &minted.compact_jws, ANNOTATION).await;
        let Some(EnvoyResponse::ImmediateResponse(denied)) = reply.response else {
            panic!("annotation forwarded without current reversal evidence at version {version}")
        };
        assert_eq!(denied.status.map(|s| s.code), Some(403));
        assert_eq!(stream.finish().await, 0);
        assert!(tokens.records().is_empty());
    }
    let refused = world.replicas.sorted(&world.pki.roots);
    assert_eq!(refused.intents.len(), 1);
    assert_eq!(refused.outcomes.len(), 1);
    assert!(
        refused
            .outcomes
            .iter()
            .all(|o| o.statement().outcome == Outcome::NotSent)
    );
    assert!(refused.mints.is_empty());

    // Re-sign with the correct evidence and keep the same task and request.
    let mut file = world.registry_file(Some(600));
    file.version = version.checked_add(1).unwrap();
    world.reload_registry(&harness.gateway, &file);
    let trust = harness.gateway.trust();
    let backend = &trust.registry.backends()[0];
    let annotation = trust.registry.tool(&backend.name, &tool).unwrap();
    assert!(!annotation.is_irreversible_at(backend, NOW));
    let undo = trust
        .registry
        .tool(&backend.name, annotation.undo_tool.as_ref().unwrap())
        .unwrap();
    assert!(
        trust
            .registry
            .agents()
            .iter()
            .flat_map(|a| &a.grants)
            .all(|grant| !grant.scopes.contains(&undo.scope))
    );
    assert!(tatarus_connector::tools::Tool::by_name(&undo.name).is_none());
    let (stream, reply) = submit_body(&mut envoy, &world, &minted.compact_jws, ANNOTATION).await;
    let (body, _) = forwarded(reply);
    assert_eq!(body, ANNOTATION);
    answer_with(stream, &backend_result(2, false)).await;
    assert_eq!(tokens.records().len(), 1);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned Envoy executable in TATARUS_ENVOY_BIN"]
async fn one_read_through_stock_envoy_then_no_dispatch_without_quorum_or_exchange() {
    // Keep the three connector attempts (mismatch, commit, replay) in one
    // task. Pre-mint denials have their own task and an empty mint log.
    run_read_pilot(Pilot::Refusals).await;
    run_read_pilot(Pilot::Recovery).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned Envoy executable in TATARUS_ENVOY_BIN"]
async fn devcontainer_relay_through_stock_envoy_with_mint_quorum_outage() {
    run_read_pilot(Pilot::Relay).await;
}

enum Pilot {
    Refusals,
    Recovery,
    Relay,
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
    let (service, working, minted) = service_and_credential(&world);
    let write = ANNOTATION;
    let grant = task(&minted, write, *egress.current().certificate_thumbprint());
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
        allow_annotations: true,
    });
    let connector = |authorization| {
        Arc::new(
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
            .unwrap()
            .with_annotation_task(Some(authorization)),
        )
    };
    let app = connector(grant.clone());
    // Deny a correctly exchanged call at a connector holding a different signed task.
    let other = connector(task(
        &minted,
        b"other request",
        *egress.current().certificate_thumbprint(),
    ));
    let mismatch = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let switch = mismatch.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = oneshot::channel::<()>();
    // Keep the caller, credential and tool call fixed. Only the descriptor
    // returned by the authenticated MCP server changes between calls.
    let mode = Arc::new(Mutex::new(Inventory::Approved));
    let serving = mode.clone();
    let handler = move |request: http::Request<hyper::body::Incoming>,
                        peer: Arc<tatarus_net::PeerIdentity>| {
        let list = request
            .headers()
            .get("mcp-method")
            .is_some_and(|v| v == "tools/list");
        // An inventory probe must not consume the next call's task mismatch.
        let app = if !list && switch.swap(false, Ordering::SeqCst) {
            other.clone()
        } else {
            app.clone()
        };
        let mode = serving.clone();
        async move {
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
    let (_envoy, destination) = start(dir.path(), harness.addr.port(), port).await;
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
        harness.stop().await;
        stop.send(()).unwrap();
        task.await.unwrap();
        world.replicas.verify_recovery(2).await;
        return;
    }
    let client = tatarus_net::Client::new(workload);
    if matches!(pilot, Pilot::Refusals) {
        let altered = std::str::from_utf8(write)
            .unwrap()
            .replace("Checked", "Changed");
        let denied = client
            .send(
                &destination,
                request(altered.as_bytes(), &minted.compact_jws),
                GENEROUS,
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), http::StatusCode::FORBIDDEN);
        assert!(tokens.records().is_empty());
        assert!(observed.data.journal().is_empty());
        let before = world.replicas.begin_disk_outage().await;
        let unavailable = client
            .send(&destination, request(write, &minted.compact_jws), GENEROUS)
            .await
            .unwrap();
        assert_eq!(unavailable.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(tokens.records().is_empty());
        assert!(observed.data.journal().is_empty());
        world
            .replicas
            .end_disk_outage_after_one_request(before)
            .await;
        let refused = world.replicas.sorted(&world.pki.roots);
        assert_eq!(refused.intents.len(), 1);
        assert_eq!(refused.outcomes.len(), 1);
        assert_eq!(refused.outcomes[0].statement().outcome, Outcome::NotSent);
        assert!(refused.mints.is_empty());
        harness.stop().await;
        stop.send(()).unwrap();
        task.await.unwrap();
        world.replicas.verify_recovery(2).await;
        return;
    }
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

    mismatch.store(true, Ordering::SeqCst);
    let wrong = client
        .send(&destination, request(write, &minted.compact_jws), GENEROUS)
        .await
        .unwrap();
    assert_eq!(wrong.status(), http::StatusCode::FORBIDDEN);
    assert!(!mismatch.load(Ordering::SeqCst));
    assert_eq!(tokens.records().len(), 2);
    assert!(observed.data.journal().is_empty());
    for replay in [false, true] {
        let result = client
            .send(&destination, request(write, &minted.compact_jws), GENEROUS)
            .await
            .unwrap();
        assert_eq!(
            result.status(),
            http::StatusCode::OK,
            "authorized annotation refused"
        );
        let bytes = result.into_body().collect().await.unwrap().to_bytes();
        let reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reply["result"]["structuredContent"]["replayed"], replay);
        let ledger = observed.data.journal();
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].note.text.as_str(), "Checked");
        assert_eq!(ledger[0].record.as_str(), "inv-2026-001");
        assert_eq!(ledger[0].note.key.as_str(), "note-2026-001");
    }
    // Read the backend independently before the operator compensates.
    let record = observed
        .data
        .read(&RecordId::parse("inv-2026-001").unwrap())
        .await
        .unwrap();
    assert_eq!(record.notes.len(), 1);
    assert_eq!(record.notes[0].text.as_str(), "Checked");
    let recorded = world.replicas.sorted(&world.pki.roots);
    assert_eq!(recorded.intents.len(), 4);
    assert_eq!(recorded.outcomes.len(), 4);
    assert_eq!(
        recorded
            .intents
            .iter()
            .filter(
                |i| i.statement().request_digest == tatarus_crypto::sha256(write)
                    && i.statement().idempotency_key_digest.is_some()
                    && recorded
                        .outcomes
                        .iter()
                        .any(|o| o.statement().operation_id == i.statement().operation_id
                            && o.statement().outcome == Outcome::Committed)
            )
            .count(),
        2
    );
    let journal = observed.data.journal();
    observed
        .data
        .retract(&journal[0].record, journal[0].note.id)
        .unwrap();
    assert!(observed.data.journal()[0].retracted);
    assert!(
        observed
            .data
            .read(&journal[0].record)
            .await
            .unwrap()
            .notes
            .is_empty()
    );
    let before = world.replicas.begin_disk_outage().await;
    let result = client.send(&destination, call(), GENEROUS).await.unwrap();
    assert_eq!(result.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(tokens.records().len(), 4);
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
    drop(tokens);
    let result = client.send(&destination, call(), GENEROUS).await.unwrap();
    assert_eq!(result.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(observed.reads.load(Ordering::SeqCst), 1);
    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.intents.len(), 5);
    assert_eq!(sorted.outcomes.len(), 5);
    assert_eq!(sorted.mints.len(), 4);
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
    harness.stop().await;
    stop.send(()).unwrap();
    task.await.unwrap();
    world.replicas.verify_recovery(2).await;
}

fn task(
    minted: &MintedToken,
    bytes: &[u8],
    gateway: Sha256Digest,
) -> Arc<tatarus_token_service::annotation::AnnotationGrant> {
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
        issued: NOW,
        expires: NOW.plus(Duration::from_secs(50)),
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
        AnnotationGrant::verify(&canonical_bytes_of(&incomplete).unwrap(), pins(), NOW).is_err()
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
    let valid = AnnotationGrant::load(dir.path(), NOW).unwrap();
    fs::write(
        dir.path().join("sender.der"),
        workflow.public_key().to_spki_der(),
    )
    .unwrap();
    assert!(AnnotationGrant::load(dir.path(), NOW).is_err());
    Arc::new(valid)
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

// Run the production relay handler in front of stock Envoy. The dedicated
// process test covers the Unix socket and peer UID check separately.
async fn check_relay(
    dir: &Path,
    dest: &Destination,
    token: &MintedToken,
    world: &World,
    observed: &ObservedBackend,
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
    private("session", common::deployment::SESSION.as_bytes());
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
