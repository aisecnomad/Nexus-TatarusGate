//! RC-2 on the gateway request path. Use the same pinned connector tool,
//! read-only grant and signed team permit in three independent deployments.
//! The client plays Envoy and relays only released calls to the connector.

use super::*;
use common::deployment::{FLOOR_POLICY, catalog_document, floor_probe, rc2_team_policy};
use tatarus_canon::{Value, canonical_bytes_of, from_serde_json};
use tatarus_crypto::sha256;
use tatarus_engine::{BudgetLedger, BudgetPolicy, DecisionEngine};
use tatarus_extproc_server::deployment::{InventoryUnavailable, ToolInventory};
use tatarus_extproc_server::files::{InputPaths, Inputs, Loaded};
use tatarus_registry::BackendEntry;

/// Independently pin against the connector's own definition. Echoing the
/// Registry would let an invented test tool get past the inventory check.
struct ReadInventory;

impl ToolInventory for ReadInventory {
    fn list(&self, _: &BackendEntry) -> Result<Vec<Value>, InventoryUnavailable> {
        let read = tatarus_connector::tools::Tool::GetRecord.definition();
        let annotation = tatarus_connector::tools::Tool::AnnotateRecord.definition();
        Ok(vec![
            from_serde_json(&read).unwrap(),
            from_serde_json(&annotation).unwrap(),
        ])
    }
}

fn signed_inputs(world: &World, working: &[Envelope], classified: bool, combined: bool) -> Loaded {
    let mut file = world.registry_file(Some(600));
    file.agents[0].grants[0].scopes = vec![scope("records:read")];
    let backend = &mut file.backends[0];
    if !combined {
        *backend = backend.clone().without_commit_authorization();
    }
    backend
        .tools
        .retain(|entry| entry.name.as_str() == READ_TOOL);
    if classified {
        backend.tools = vec![floor_probe()];
    }
    if combined {
        backend
            .tools
            .push(common::deployment::classified_annotation());
        file.agents[0].grants[0].scopes.push(scope("records:write"));
    }
    let bundle =
        world.bundle_with_team(&world.schema_of(&file), 1, FLOOR_POLICY, &rc2_team_policy());

    // Use the server loader to verify both signatures, the exact shipped
    // floor and the policy schema against this deployment's signed Registry.
    let dir = TempDir::new().unwrap();
    let paths = InputPaths {
        trust_roots: dir.path().join("trust-roots.json"),
        trust_roots_sha256: sha256(&world.roots_bytes),
        registry: dir.path().join("registry.json"),
        working_certificates: dir.path().join("working-certificates.json"),
        policy_bundle: dir.path().join("policy-bundle.json"),
        state_directory: dir.path().to_owned(),
    };
    fs::write(&paths.trust_roots, &world.roots_bytes).unwrap();
    fs::write(&paths.registry, world.signed_registry(&file)).unwrap();
    fs::write(
        &paths.working_certificates,
        serde_json::to_vec(working).unwrap(),
    )
    .unwrap();
    fs::write(&paths.policy_bundle, canonical_bytes_of(&bundle).unwrap()).unwrap();
    Inputs::open(paths, domain(), NOW).unwrap().1
}

#[derive(Clone, Copy)]
enum Probe {
    Permit,
    FloorDenial,
    EvaluationError,
    ClassifiedAnnotation,
}

async fn exercise(probe: Probe) {
    let classified = matches!(probe, Probe::FloorDenial);
    let mut world = World::new();
    world.inventory = Arc::new(ReadInventory);
    let mut catalog = catalog_document();
    let entry = &mut catalog.backends[0];
    entry.supported_scopes = BTreeSet::from([scope("records:read")]);
    catalog.agents[0]
        .allowed_targets
        .insert(entry.name.clone(), entry.supported_scopes.clone());
    if classified {
        entry.high_impact_tools = entry.read_only_tools.keys().cloned().collect();
        entry.read_only_tools.clear();
    }
    world.token_service = world.token_service_for(&catalog);
    let mut service = world.token_service_for(&catalog);
    let working = service.published_working_certificates().to_vec();
    let minted = mint_credential(
        &mut service,
        &world.roots,
        &pod(AGENT_POD),
        world.agent_thumbprint,
    );
    let ca = world.take_ca();
    let source = identity_of(&ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock);
    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    let peer = gateway_peer(&ca, &world, source.clone()).await;
    let harness = gateway(&world, ca, source, &tokens.address, working.clone()).await;
    world.registry_version = world.registry_version.checked_add(1).unwrap();
    let combined = matches!(probe, Probe::ClassifiedAnnotation);
    let loaded = signed_inputs(&world, &working, classified, combined);
    harness.gateway.replace_trust(loaded.trust).unwrap();
    harness.gateway.replace_engine(DecisionEngine::new(
        loaded.policy,
        BudgetLedger::new(BudgetPolicy::default()),
    ));

    let data = MemoryBackend::new();
    for id in ["sample-1", "policy-error"] {
        data.seed(Record {
            id: RecordId::parse(id).unwrap(),
            body: "RC-2 sample".to_owned(),
            notes: Vec::new(),
        })
        .unwrap();
    }
    let observed = Arc::new(ObservedBackend {
        data,
        reads: AtomicUsize::new(0),
        allow_annotations: false,
    });
    let connector = Connector::new(
        Authorizer::new(backend(), trust(&world, working)),
        observed.clone(),
        world.clock.clone(),
    )
    .unwrap();

    let (id, refusal) = match probe {
        Probe::ClassifiedAnnotation => ("sample-1", Some("policy_denied")),
        Probe::Permit => ("sample-1", None),
        Probe::FloorDenial => ("sample-1", Some("policy_denied")),
        Probe::EvaluationError => ("policy-error", Some("policy_error")),
    };
    let mut envoy = harness.envoy().await;
    let body = if combined {
        br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"annotate_record","arguments":{"record_id":"sample-1","note":"qualify","idempotency_key":"qualify-1"}}}"#.to_vec()
    } else {
        tools_call(READ_TOOL, id, 1)
    };
    let (stream, reply) = submit_body(&mut envoy, &world, &minted.compact_jws, &body).await;
    if let Some(EnvoyResponse::ImmediateResponse(denied)) = &reply.response {
        assert_eq!(denied.status.as_ref().map(|s| s.code), Some(403));
        let message: serde_json::Value = serde_json::from_slice(&denied.body).unwrap();
        let detail = &message["error"]["data"];
        assert_eq!(detail["stage"], "gate5", "{detail}");
        assert_eq!(
            detail["reason"],
            refusal.expect("permitted read was refused")
        );
        assert_eq!(stream.finish().await, 0);
    } else {
        let (body, token) = forwarded(reply);
        assert_eq!(body, canonical_tools_call(READ_TOOL, id, 1));
        let response = connector.handle(request(&body, &token), &peer).await;
        assert_eq!(response.status(), http::StatusCode::OK);
        let result = response.into_body().collect().await.unwrap().to_bytes();
        assert!(
            std::str::from_utf8(&result)
                .unwrap()
                .contains("RC-2 sample")
        );
        answer_with(stream, &result).await;
    }

    let dispatches = usize::from(refusal.is_none());
    assert_eq!(observed.reads.load(Ordering::SeqCst), dispatches);
    assert_eq!(tokens.records().len(), dispatches);
    let wal = world.replicas.sorted(&world.pki.roots);
    assert_eq!(wal.intents.len(), dispatches);
    assert_eq!(wal.mints.len(), dispatches);
    assert_eq!(wal.outcomes.len(), dispatches);
    if refusal.is_some() {
        assert_eq!(world.replicas.appends_attempted(), 0);
    } else {
        assert_eq!(wal.outcomes[0].statement().outcome, Outcome::Committed);
        assert_eq!(
            wal.intents[0].statement().request_digest,
            sha256(&canonical_tools_call(READ_TOOL, id, 1))
        );
    }
    harness.stop().await;
    tokens.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn team_permit_dispatches_once() {
    Box::pin(exercise(Probe::Permit)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shipped_floor_overrides_team_permit_without_dispatch() {
    Box::pin(exercise(Probe::FloorDenial)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evaluation_error_overrides_team_permit_without_dispatch() {
    Box::pin(exercise(Probe::EvaluationError)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn installed_floor_refuses_classified_annotation_at_the_policy_gate() {
    Box::pin(exercise(Probe::ClassifiedAnnotation)).await;
}
