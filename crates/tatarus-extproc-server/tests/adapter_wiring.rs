//! End-to-end Envoy `ext_authz` + `ext_proc` integration tests proving that
//! Gate 5 relationship checks (`RelationshipGate`), durable local receipt
//! spooling (`with_receipt_spool`), and Gate 7 external vault brokering
//! (`VaultBrokerExchange`) are actively enforced on `Deployment` calls.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::deployment::{
    CONNECTOR_NAME, CONNECTOR_RESOURCE, PROTOCOL, READ_TOOL, REFUND_TOOL, ROUTE, UNHELD_SESSION,
    World, agent, backend_result, canonical_tools_call, mcp_headers, open_session, tools_call,
};
use common::envoy::{
    Harness, check_request, identity_of, request_body, request_headers, response_body,
    response_headers, tag_of,
};
use common::{NOW, engine};
use tatarus_audit_ledger::chain::RUNTIME_RECEIPT_SCHEMA;
use tatarus_audit_ledger::{NodeInstanceId, ReceiptBody, ReceiptDecision, ReceiptEnvelopePayload};
use tatarus_core::{
    BackendName, Clock, EnforcementMode, Namespace, Outcome, Reason, RouteId, Sha256Digest,
    SpiffeId, Subject, ToolName, TraceId, Txn, UnixMillis,
};
use tatarus_crypto::aead::SealingKey;
use tatarus_crypto::{Secret, SignatureAlgorithm, SigningKey};
use tatarus_extproc_server::deployment::{
    RelationshipGate, RelationshipRouteRule, VaultBrokerExchange, VaultRouteBinding,
};
use tatarus_extproc_server::proto::{
    Mutation, ProcessingResponse, Response as EnvoyResponse, response_status,
};
use tatarus_receipt_spool::{
    FillLevel, LedgerLink, LinkError, NoObserver, Position, Spool, SpoolConfig, Spooled,
};
use tatarus_relationship::{
    MAX_CACHE_ENTRIES, MAX_CACHE_TTL, RecordRef, Relation, RelationshipAdapter,
    RelationshipStorePort, StoreCheckReply, StoreError, StoreId, TaskId,
};
use tatarus_vault::{
    CredentialKind, ExternalVaultKind, ExternalVaultPort, RawVaultReply, RouteKind, VaultBroker,
    VaultError, VaultSecretRef,
};

fn request_headers_of(token: &str, session: &str) -> Vec<(String, String)> {
    let mut headers = World::check_headers(token);
    headers.extend(
        mcp_headers(session)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned())),
    );
    headers
}

fn as_refs(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

/// Opens a session on the route and admits one request under it.
async fn admit(envoy: &mut common::envoy::Client, world: &World, token: &str) -> String {
    world.refresh_heartbeat();
    let session = open_session(envoy, &world.agent_certificate, ROUTE, token).await;
    admit_in(envoy, world, token, &session).await
}

/// Admits one request of a client that already holds `session`.
async fn admit_in(
    envoy: &mut common::envoy::Client,
    world: &World,
    token: &str,
    session: &str,
) -> String {
    world.refresh_heartbeat();
    let headers = request_headers_of(token, session);
    let check = envoy
        .check(&check_request(
            Some(world.agent_certificate.clone()),
            Some(ROUTE),
            &as_refs(&headers),
        ))
        .await;
    assert_eq!(check.status, 0);
    let response = check.message.expect("a CheckResponse");
    tag_of(&response)
}

fn immediate_status(response: &ProcessingResponse) -> (i32, Vec<u8>) {
    match &response.response {
        Some(EnvoyResponse::ImmediateResponse(immediate)) => (
            immediate.status.map_or(0, |s| s.code),
            immediate.body.clone(),
        ),
        other => panic!("expected immediate response, got {other:?}"),
    }
}

fn replaced(response: ProcessingResponse) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
    let Some(EnvoyResponse::RequestBody(b)) = response.response else {
        panic!("expected RequestBody replacement, got {response:?}");
    };
    let common = b.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    let Mutation::Body(body) = common.body_mutation.unwrap().mutation.unwrap() else {
        panic!("not a body replacement");
    };
    let set = common
        .header_mutation
        .map(|headers| {
            headers
                .set_headers
                .iter()
                .map(|o| {
                    let h = o.header.as_ref().unwrap();
                    (h.key.clone(), h.bytes().to_vec())
                })
                .collect()
        })
        .unwrap_or_default();
    (body, set)
}

fn continued_request_headers(response: ProcessingResponse) {
    let Some(EnvoyResponse::RequestHeaders(h)) = response.response else {
        panic!("not a request-headers reply: {response:?}");
    };
    assert_eq!(h.response.unwrap().status, response_status::CONTINUE);
}

fn continued_response_headers(response: ProcessingResponse) {
    let Some(EnvoyResponse::ResponseHeaders(h)) = response.response else {
        panic!("not a response-headers reply: {response:?}");
    };
    assert_eq!(h.response.unwrap().status, response_status::CONTINUE);
}

fn released_marked(response: ProcessingResponse) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
    let Some(EnvoyResponse::ResponseBody(b)) = response.response else {
        panic!("expected ResponseBody release, got {response:?}");
    };
    let common = b.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    let Mutation::Body(body) = common.body_mutation.unwrap().mutation.unwrap() else {
        panic!("not a body replacement");
    };
    let set = common
        .header_mutation
        .map(|headers| {
            headers
                .set_headers
                .iter()
                .map(|option| {
                    let header = option.header.as_ref().unwrap();
                    (header.key.clone(), header.bytes().to_vec())
                })
                .collect()
        })
        .unwrap_or_default();
    (body, set)
}

fn released_body(response: ProcessingResponse) -> Vec<u8> {
    let Some(EnvoyResponse::ResponseBody(b)) = response.response else {
        panic!("expected ResponseBody release, got {response:?}");
    };
    let common = b.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    let Mutation::Body(body) = common.body_mutation.unwrap().mutation.unwrap() else {
        panic!("not a body replacement");
    };
    body
}

// ---- Scripted Gate 5 relationship store ------------------------------------

#[derive(Clone)]
struct ScriptedRelationshipStore {
    mode: Arc<Mutex<Result<(bool, bool), StoreError>>>,
    queries: Arc<AtomicUsize>,
}

impl RelationshipStorePort for ScriptedRelationshipStore {
    fn check(
        &mut self,
        _subject: &Subject,
        _relation: &Relation,
        _record: &RecordRef,
        _task_id: &TaskId,
        _deadline: Duration,
    ) -> Result<StoreCheckReply, StoreError> {
        self.queries.fetch_add(1, Ordering::SeqCst);
        let state = self.mode.lock().unwrap().clone();
        state.map(
            |(user_has_relationship, record_in_task_scope)| StoreCheckReply {
                user_has_relationship,
                record_in_task_scope,
                elapsed: Duration::from_millis(1),
            },
        )
    }
}

// ---- In-memory receipt spool ledger link -----------------------------------

struct MemoryLedgerLink {
    delivered: Arc<Mutex<Vec<Spooled>>>,
    receipts: u64,
    checkpoints: u64,
}

impl LedgerLink for MemoryLedgerLink {
    fn position(&mut self) -> Result<Position, LinkError> {
        Ok(Position {
            receipts: self.receipts,
            checkpoints: self.checkpoints,
        })
    }

    fn deliver(&mut self, entries: &[Spooled]) -> Result<(), LinkError> {
        let mut store = self.delivered.lock().unwrap();
        for entry in entries {
            match entry {
                Spooled::Receipt(_) => self.receipts = self.receipts.saturating_add(1),
                Spooled::Checkpoint(_) => self.checkpoints = self.checkpoints.saturating_add(1),
            }
            store.push(entry.clone());
        }
        Ok(())
    }

    fn close_flushed(&mut self) -> Result<(), LinkError> {
        Ok(())
    }
}

// ---- Scripted external vault port ------------------------------------------

#[derive(Clone)]
struct ScriptedVault {
    mode: Arc<Mutex<Result<(String, CredentialKind), VaultError>>>,
    calls: Arc<AtomicUsize>,
    clock: Arc<dyn Clock>,
}

impl ExternalVaultPort for ScriptedVault {
    fn fetch_short_lived_credential(
        &mut self,
        _secret_ref: &VaultSecretRef,
        _deadline: Duration,
    ) -> Result<RawVaultReply, VaultError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let state = self.mode.lock().unwrap().clone();
        let now = self.clock.now();
        state.map(|(secret, kind)| RawVaultReply {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret,
            kind,
            expires_at: now.plus(Duration::from_secs(60)),
            elapsed: Duration::from_millis(2),
        })
    }
}

#[test]
fn vault_broker_refuses_a_trust_domain_as_a_tenant() {
    let world = World::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let result = VaultBrokerExchange::new(
        world.exchange.clone(),
        VaultBroker::default(),
        Box::new(ScriptedVault {
            mode: Arc::new(Mutex::new(Err(VaultError::Unavailable))),
            calls: calls.clone(),
            clock: world.clock.clone(),
        }),
        BTreeMap::new(),
        common::DOMAIN,
        world.clock.clone(),
    );
    assert!(matches!(
        result,
        Err(tatarus_extproc_server::deployment::DeploymentError::InvalidVaultTenant)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreign_relationship_route_is_refused_on_reload_and_before_store_access() {
    use tatarus_extproc_server::deployment::{DeploymentError, TrustState};

    let mut world = World::new();
    let token = world.credential();
    let queries = Arc::new(AtomicUsize::new(0));
    let route = RouteId::parse(ROUTE).unwrap();
    let rule = RelationshipRouteRule::new(
        Relation::parse("viewer").unwrap(),
        "record_id",
        "record",
        true,
    )
    .unwrap();
    // An embedding host can attach a gate directly. Even a store that
    // would allow this call must never be asked about another tenant.
    let gate = RelationshipGate::new(
        RelationshipAdapter::new(MAX_CACHE_TTL, MAX_CACHE_ENTRIES),
        Box::new(ScriptedRelationshipStore {
            mode: Arc::new(Mutex::new(Ok((true, true)))),
            queries: queries.clone(),
        }),
        Namespace::parse("other-tenant").unwrap(),
        StoreId::parse("store-other").unwrap(),
        BTreeMap::from([(route.clone(), rule)]),
    );
    let deployment = world
        .build_deployment_with(
            Some(600),
            world.exchange.clone(),
            world
                .token_service
                .published_working_certificates()
                .to_vec(),
        )
        .with_relationship_gate(Arc::new(gate));
    let active = deployment.trust();
    assert_eq!(
        active.registry.route(&route).unwrap().namespace.as_str(),
        "finance"
    );
    assert!(matches!(
        deployment.replace_trust(TrustState {
            registry: active.registry.clone(),
            roots: active.roots.clone(),
            working_certificates: active.working_certificates.clone(),
        }),
        Err(DeploymentError::MissingRelationshipRoute(id)) if id == route
    ));
    assert!(Arc::ptr_eq(&active, &deployment.trust()));
    let harness = Harness::start_gateway(
        Arc::new(deployment),
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 1)))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 403);
    assert_eq!(queries.load(Ordering::SeqCst), 0);
    assert_eq!(stream.finish().await, 0);
    drop(envoy);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relationship_gate_enforces_record_access_rejects_injection_and_fails_closed_on_outage() {
    let mut world = World::new();
    let token = world.credential();

    let mode = Arc::new(Mutex::new(Ok((true, true))));
    let queries = Arc::new(AtomicUsize::new(0));
    let store = ScriptedRelationshipStore {
        mode: mode.clone(),
        queries: queries.clone(),
    };
    let mut routes = BTreeMap::new();
    routes.insert(
        RouteId::parse(ROUTE).unwrap(),
        RelationshipRouteRule::new(
            Relation::parse("viewer").unwrap(),
            "record_id",
            "record",
            true,
        )
        .unwrap(),
    );
    let gate = Arc::new(RelationshipGate::new(
        RelationshipAdapter::new(MAX_CACHE_TTL, MAX_CACHE_ENTRIES),
        Box::new(store),
        Namespace::parse("finance").unwrap(),
        StoreId::parse("store-pilot").unwrap(),
        routes,
    ));

    let deployment = Arc::new(
        world
            .build_deployment_with(
                Some(600),
                world.exchange.clone(),
                world
                    .token_service
                    .published_working_certificates()
                    .to_vec(),
            )
            .with_relationship_gate(gate),
    );
    let harness = Harness::start_gateway(
        deployment,
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;

    // 1. Authorized record in task scope passes Gate 5 and forwards end-to-end.
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 1)))
        .await;
    let (forwarded, _) = replaced(stream.next().await.unwrap());
    assert_eq!(
        forwarded,
        canonical_tools_call(READ_TOOL, "inv-2026-001", 1)
    );
    assert_eq!(queries.load(Ordering::SeqCst), 1);
    stream.send(&response_headers("200")).await;
    continued_response_headers(stream.next().await.unwrap());
    stream.send(&response_body(&backend_result(1, false))).await;
    assert!(!released_body(stream.next().await.unwrap()).is_empty());

    // 2. Tuple-injection attempt (`:` / `#`) is refused 403 before querying OpenFGA.
    let before_queries = queries.load(Ordering::SeqCst);
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(
            READ_TOOL,
            "other:secret#owner",
            2,
        )))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 403);
    assert_eq!(
        queries.load(Ordering::SeqCst),
        before_queries,
        "malformed tuple syntax must be refused before reaching the relationship store"
    );

    // 3. Unauthorized record (`user_has_relationship = false`) is refused 403 at Gate 5.
    *mode.lock().unwrap() = Ok((false, true));
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-002", 3)))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 403);
    assert_eq!(
        queries.load(Ordering::SeqCst),
        before_queries.saturating_add(1)
    );

    // 4. Store outage on an uncached record fails closed with 503.
    *mode.lock().unwrap() = Err(StoreError::Unavailable);
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-003", 4)))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 503);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receipt_spool_records_chained_allow_and_deny_receipts() {
    let mut world = World::new();
    let token = world.credential();

    let dir = tempfile::tempdir().unwrap();
    let spool_dir = dir.path().join("spool");
    let stream_id = NodeInstanceId {
        node_id: SpiffeId::parse("spiffe://acme.internal/ns/tatarus/sa/gateway").unwrap(),
        pod_uid: None,
    };
    let config = SpoolConfig::new(spool_dir, stream_id.clone(), 64);
    let sealing_key = SealingKey::new(&Secret::<32>::random().unwrap()).unwrap();
    let signer = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let link = Box::new(MemoryLedgerLink {
        delivered: delivered.clone(),
        receipts: 0,
        checkpoints: 0,
    });
    let spool = Spool::open(
        config,
        sealing_key,
        signer,
        world.clock.clone(),
        link,
        Arc::new(NoObserver),
    )
    .unwrap();

    // Attach a relationship gate that allows inv-2026-001 and denies inv-2026-002.
    let mode = Arc::new(Mutex::new(Ok((true, true))));
    let mut routes = BTreeMap::new();
    routes.insert(
        RouteId::parse(ROUTE).unwrap(),
        RelationshipRouteRule::new(
            Relation::parse("viewer").unwrap(),
            "record_id",
            "record",
            true,
        )
        .unwrap(),
    );
    let rel_gate = Arc::new(RelationshipGate::new(
        RelationshipAdapter::new(MAX_CACHE_TTL, MAX_CACHE_ENTRIES),
        Box::new(ScriptedRelationshipStore {
            mode: mode.clone(),
            queries: Arc::new(AtomicUsize::new(0)),
        }),
        Namespace::parse("finance").unwrap(),
        StoreId::parse("store-pilot").unwrap(),
        routes,
    ));

    let deployment = Arc::new(
        world
            .build_deployment_with(
                Some(600),
                world.exchange.clone(),
                world
                    .token_service
                    .published_working_certificates()
                    .to_vec(),
            )
            .with_relationship_gate(rel_gate)
            .with_receipt_spool(spool.recorder(), stream_id, 1)
            .unwrap(),
    );
    let harness = Harness::start_gateway(
        deployment,
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;

    // 1. Governed read completes and emits seq=1 Allow + Committed receipt.
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 1)))
        .await;
    let _ = replaced(stream.next().await.unwrap());
    stream.send(&response_headers("200")).await;
    continued_response_headers(stream.next().await.unwrap());
    stream.send(&response_body(&backend_result(1, false))).await;
    let _ = released_body(stream.next().await.unwrap());

    // 2. Denied call emits seq=2 Deny receipt with operation_id == None.
    *mode.lock().unwrap() = Ok((false, true));
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-002", 2)))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 403);

    // 3. Forwarded call with unreadable backend response settles via `Deployment::settle`
    //    and still emits seq=3 Allow + Outcome::Unknown receipt (never dropped).
    *mode.lock().unwrap() = Ok((true, true));
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-003", 3)))
        .await;
    let _ = replaced(stream.next().await.unwrap());
    stream.send(&response_headers("502")).await;
    continued_response_headers(stream.next().await.unwrap());
    stream.send(&response_body(b"not-valid-json")).await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 503);

    // Flush the spool cleanly and inspect the shipped signed receipts.
    let report = spool.shutdown(Duration::from_secs(5));
    assert!(report.flushed, "spool must flush cleanly: {report:?}");
    assert_eq!(report.receipts, 3);
    assert_eq!(report.lost, 0);

    let shipped = delivered.lock().unwrap();
    let receipts: Vec<ReceiptEnvelopePayload> = shipped
        .iter()
        .filter_map(|e| match e {
            Spooled::Receipt(r) => {
                Some(serde_json::from_slice(&r.envelope.payload).expect("valid receipt payload"))
            }
            Spooled::Checkpoint(_) => None,
        })
        .collect();
    assert_eq!(receipts.len(), 3);
    assert_eq!(receipts[0].body.seq, 1);
    assert_eq!(receipts[0].body.decision, ReceiptDecision::Allow);
    assert_eq!(receipts[0].body.policy_bundle_version, 1);
    assert!(receipts[0].body.operation_id.is_some());
    assert_eq!(receipts[0].body.dispatch_outcome, Some(Outcome::Committed));
    assert_eq!(receipts[1].body.seq, 2);
    assert_eq!(receipts[1].body.decision, ReceiptDecision::Deny);
    assert_eq!(receipts[1].body.policy_bundle_version, 1);
    assert!(receipts[1].body.operation_id.is_none());
    assert_eq!(receipts[1].body.refusal_reason, Some(Reason::PolicyDenied));
    assert_eq!(receipts[2].body.seq, 3);
    assert_eq!(receipts[2].body.decision, ReceiptDecision::Allow);
    assert_eq!(receipts[2].body.policy_bundle_version, 1);
    assert!(receipts[2].body.operation_id.is_some());
    assert_eq!(receipts[2].body.dispatch_outcome, Some(Outcome::Unknown));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receipt_spool_refuses_high_impact_call_with_503_when_spool_stopped() {
    let mut world = World::new();
    let token = world.credential();

    let dir = tempfile::tempdir().unwrap();
    let spool_dir = dir.path().join("spool-backpressure");
    let stream_id = NodeInstanceId {
        node_id: SpiffeId::parse("spiffe://acme.internal/ns/tatarus/sa/gateway").unwrap(),
        pod_uid: None,
    };
    let config = SpoolConfig::new(spool_dir, stream_id.clone(), 64);
    let sealing_key = SealingKey::new(&Secret::<32>::random().unwrap()).unwrap();
    let signer = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    let link = Box::new(MemoryLedgerLink {
        delivered: Arc::new(Mutex::new(Vec::new())),
        receipts: 0,
        checkpoints: 0,
    });
    let spool = Spool::open(
        config,
        sealing_key,
        signer,
        world.clock.clone(),
        link,
        Arc::new(NoObserver),
    )
    .unwrap();

    let deployment = Arc::new(
        world
            .build_deployment_with(
                Some(600),
                world.exchange.clone(),
                world
                    .token_service
                    .published_working_certificates()
                    .to_vec(),
            )
            .with_receipt_spool(spool.recorder(), stream_id, 1)
            .unwrap(),
    );
    let harness = Harness::start_gateway(
        deployment,
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;

    // Shut the spool down so `admit_high_impact()` enters fail-closed refusal.
    let report = spool.shutdown(Duration::from_secs(5));
    assert!(report.flushed);

    // A request that fails tool validation never reaches the stopped
    // spool. Its 403 must take precedence over the admission outage.
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(
            "unknown_tool",
            "inv-2026-001",
            3,
        )))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 403);
    assert_eq!(stream.finish().await, 0);

    // High-impact financial tool call must be refused with 503 (OBS-062 / DEP-164).
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(REFUND_TOOL, "rf-2026-001", 1)))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 503);

    // A stopped spool cannot hold any receipt, so a read is refused before
    // it is forwarded rather than answered and then failed after the fact.
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 2)))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 503);
    assert_eq!(stream.finish().await, 0);
    assert_eq!(world.replicas.appends_attempted(), 0);
    assert!(world.exchange.asked.lock().unwrap().is_empty());
}

struct HoldingLink;

impl LedgerLink for HoldingLink {
    fn position(&mut self) -> Result<Position, LinkError> {
        Ok(Position {
            receipts: 0,
            checkpoints: 0,
        })
    }

    fn deliver(&mut self, _entries: &[Spooled]) -> Result<(), LinkError> {
        Err(LinkError::Unavailable)
    }

    fn close_flushed(&mut self) -> Result<(), LinkError> {
        Ok(())
    }
}

fn filler_receipt(stream: &NodeInstanceId, n: u64, timestamp: UnixMillis) -> ReceiptBody {
    ReceiptBody {
        schema: RUNTIME_RECEIPT_SCHEMA.to_owned(),
        node_id: stream.node_id.clone(),
        pod_uid: stream.pod_uid.clone(),
        seq: 0,
        timestamp,
        trace_id: TraceId::parse(&format!("{:032x}", n.saturating_add(1))).unwrap(),
        txn: Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap(),
        sub: Subject::parse("usr_0123456789abcdef").unwrap(),
        actor: stream.node_id.clone(),
        mode: EnforcementMode::Gateway,
        lower_assurance: false,
        backend: Some(BackendName::parse("billing").unwrap()),
        tool: Some(ToolName::parse("read").unwrap()),
        tool_pin: Some(Sha256Digest::from_bytes([9; 32])),
        arguments_keyed_hash: Sha256Digest::from_bytes({
            let mut bytes = [1u8; 32];
            bytes[0] = u8::try_from(n % 256).unwrap_or(1);
            bytes
        }),
        policy_bundle_version: 1,
        deciding_rule: None,
        decision: ReceiptDecision::Allow,
        refusal_reason: None,
        operation_id: None,
        dispatch_outcome: None,
        minted_jti: None,
        partition_mode: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_spool_refuses_before_dispatch_and_does_not_503_after_the_effect() {
    check_full_spool(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_backend_reply_marks_a_failed_receipt_even_with_wal_quorum() {
    check_full_spool(true).await;
}

async fn check_full_spool(unreadable: bool) {
    let mut world = World::new();
    let token = world.credential();
    let dir = tempfile::tempdir().unwrap();
    let stream_id = NodeInstanceId {
        node_id: SpiffeId::parse("spiffe://acme.internal/ns/tatarus/sa/gateway").unwrap(),
        pod_uid: None,
    };
    let config = SpoolConfig::new(dir.path().join("spool-full"), stream_id.clone(), 10);
    let sealing_key = SealingKey::new(&Secret::<32>::random().unwrap()).unwrap();
    let signer = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    let spool = Spool::open(
        config,
        sealing_key,
        signer,
        world.clock.clone(),
        Box::new(HoldingLink),
        Arc::new(NoObserver),
    )
    .unwrap();
    let recorder = spool.recorder();
    let mut n = 0u64;
    while spool.status().fill < 8 {
        recorder
            .record(filler_receipt(&stream_id, n, world.clock.now()))
            .unwrap();
        n = n.checked_add(1).unwrap();
    }
    assert!(spool.status().level < FillLevel::Critical);

    let deployment = Arc::new(
        world
            .build_deployment_with(
                Some(600),
                world.exchange.clone(),
                world
                    .token_service
                    .published_working_certificates()
                    .to_vec(),
            )
            .with_receipt_spool(spool.recorder(), stream_id.clone(), 1)
            .unwrap(),
    );
    let harness = Harness::start_gateway(
        deployment,
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;

    // Admitted while the spool still has room. The effect is in flight.
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 1)))
        .await;
    let (forwarded, _) = replaced(stream.next().await.unwrap());
    assert_eq!(
        forwarded,
        canonical_tools_call(READ_TOOL, "inv-2026-001", 1)
    );

    while spool.status().fill < spool.status().capacity {
        recorder
            .record(filler_receipt(&stream_id, n, world.clock.now()))
            .unwrap();
        n = n.checked_add(1).unwrap();
    }
    assert_eq!(spool.status().level, FillLevel::Full);

    stream.send(&response_headers("200")).await;
    continued_response_headers(stream.next().await.unwrap());
    if unreadable {
        stream.send(&response_body(b"truncated")).await;
        let Some(EnvoyResponse::ImmediateResponse(reply)) = stream.next().await.unwrap().response
        else {
            panic!("expected an unknown-outcome response");
        };
        let headers = reply.headers.unwrap();
        let mut set = headers
            .set_headers
            .iter()
            .filter_map(|item| item.header.as_ref());
        assert!(
            set.clone()
                .any(|h| h.key == "x-tatarus-outcome-record" && h.bytes() == b"unrecorded")
        );
        assert!(set.any(|h| h.key == "x-tatarus-operation" && !h.bytes().is_empty()));
    } else {
        stream.send(&response_body(&backend_result(1, false))).await;
        let (body, headers) = released_marked(stream.next().await.unwrap());
        assert!(!body.is_empty(), "the committed read must be released");
        assert!(
            headers
                .iter()
                .any(|(name, value)| name == "x-tatarus-outcome-record" && value == b"unrecorded"),
            "a post-effect receipt failure is unrecorded, not a retryable 503: {headers:?}"
        );
    }

    // A new call is refused before dispatch once the spool cannot hold a receipt.
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-002", 2)))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 503);
    let _report = spool.shutdown(Duration::from_secs(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_broker_exchange_injects_short_lived_secret_outbound_only_and_fails_closed() {
    let mut world = World::new();
    let token = world.credential();

    let vault_mode = Arc::new(Mutex::new(Ok((
        "vault-ephemeral-secret-42".to_owned(),
        CredentialKind::ShortLivedAccessToken,
    ))));
    let vault_calls = Arc::new(AtomicUsize::new(0));
    let backend_name = BackendName::parse(CONNECTOR_NAME).unwrap();
    let secret_ref = VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        "finance",
        "tools/billing/token",
    )
    .unwrap();
    let mut vault_routes = BTreeMap::new();
    vault_routes.insert(
        backend_name.clone(),
        VaultRouteBinding::new(&backend_name, RouteKind::ToolBackend, secret_ref),
    );
    let exchange = VaultBrokerExchange::new(
        world.exchange.clone(),
        VaultBroker::default(),
        Box::new(ScriptedVault {
            mode: vault_mode.clone(),
            calls: vault_calls.clone(),
            clock: world.clock.clone(),
        }),
        vault_routes,
        "finance",
        world.clock.clone(),
    )
    .expect("vault broker exchange");

    let deployment = Arc::new(
        world.build_deployment_with(
            Some(600),
            exchange,
            world
                .token_service
                .published_working_certificates()
                .to_vec(),
        ),
    );
    let harness = Harness::start_gateway(
        deployment,
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;

    // 1. Short-lived vault credential is injected ONLY on the outbound header mutation.
    let session = open_session(&mut envoy, &world.agent_certificate, ROUTE, &token).await;
    let tag = admit_in(&mut envoy, &world, &token, &session).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 1)))
        .await;
    let (forwarded, set) = replaced(stream.next().await.unwrap());
    assert_eq!(
        forwarded,
        canonical_tools_call(READ_TOOL, "inv-2026-001", 1)
    );
    assert!(
        set.contains(&(
            "authorization".to_owned(),
            b"Bearer vault-ephemeral-secret-42".to_vec()
        )),
        "expected outbound brokered secret, got {set:?}"
    );
    assert!(
        set.contains(&(
            "mcp-protocol-version".to_owned(),
            PROTOCOL.as_bytes().to_vec()
        )) && set.contains(&("mcp-session-id".to_owned(), session.into_bytes()))
    );
    assert_eq!(vault_calls.load(Ordering::SeqCst), 1);

    stream.send(&response_headers("200")).await;
    continued_response_headers(stream.next().await.unwrap());
    stream.send(&response_body(&backend_result(1, false))).await;
    let body = released_body(stream.next().await.unwrap());
    assert!(
        !String::from_utf8_lossy(&body).contains("vault-ephemeral-secret-42"),
        "brokered secret must never appear in agent-visible response"
    );

    // 2. Vault outage on a tool route fails closed with 503 (DEP-121).
    *vault_mode.lock().unwrap() = Err(VaultError::Unavailable);
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-002", 2)))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 503);

    // 3. Forbidden long-lived static secret is rejected by VaultBroker and fails closed.
    *vault_mode.lock().unwrap() = Ok((
        "static-master-key-never-release".to_owned(),
        CredentialKind::LongLivedStaticSecret,
    ));
    let tag = admit(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-003", 3)))
        .await;
    let (status, body) = immediate_status(&stream.next().await.unwrap());
    assert!(
        status == 503 || status == 403,
        "expected fail-closed refusal, got {status}"
    );
    assert!(
        !String::from_utf8_lossy(&body).contains("static-master-key-never-release"),
        "rejected static secret must never leak into refusal body"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_broker_exchange_refuses_write_effects_without_calling_vault() {
    use tatarus_core::{
        ActionClasses, Effect, OperationId, ResourceUri, Sha256Digest, ToolName, TraceId, Txn,
    };
    use tatarus_dispatch_record::{DispatchRecorder, IntentFacts, RecorderConfig};
    use tatarus_envoy::{
        DispatchIntentPort, DispatchIntentRequest, TokenExchangePort, TokenExchangeRequest,
    };
    use tatarus_extproc::{FactsSlot, WalIntentPort};
    use tatarus_extproc_server::deployment::{
        CallExchange, DeploymentError, ExchangeSource, ReleaseGrant, TrustState,
    };
    use tatarus_pep::{Caller, PortFailure, Target, TargetKind, TokenFacts};
    use tatarus_wal::statement::BundleVersions;

    let world = World::new();
    let route_id = RouteId::parse(ROUTE).unwrap();
    let mut rel_routes = BTreeMap::new();
    rel_routes.insert(
        route_id.clone(),
        RelationshipRouteRule::new(Relation::parse("viewer").unwrap(), "id", "invoice", true)
            .unwrap(),
    );
    let rel_gate = Arc::new(RelationshipGate::new(
        RelationshipAdapter::new(MAX_CACHE_TTL, MAX_CACHE_ENTRIES),
        Box::new(ScriptedRelationshipStore {
            mode: Arc::new(Mutex::new(Ok((true, true)))),
            queries: Arc::new(AtomicUsize::new(0)),
        }),
        Namespace::parse("finance").unwrap(),
        StoreId::parse("store-acme").unwrap(),
        rel_routes,
    ));
    let deployment = world
        .build_deployment_with(
            Some(600),
            world.exchange.clone(),
            world
                .token_service
                .published_working_certificates()
                .to_vec(),
        )
        .with_relationship_gate(rel_gate);
    let trust = deployment.trust();

    let vault_calls = Arc::new(AtomicUsize::new(0));
    let backend_name = BackendName::parse(CONNECTOR_NAME).unwrap();
    let secret_ref = VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        "finance",
        "tools/billing/token",
    )
    .unwrap();
    let mut vault_routes = BTreeMap::new();
    vault_routes.insert(
        backend_name.clone(),
        VaultRouteBinding::new(&backend_name, RouteKind::ToolBackend, secret_ref),
    );
    let exchange = VaultBrokerExchange::new(
        world.exchange.clone(),
        VaultBroker::new(Duration::from_secs(300)),
        Box::new(ScriptedVault {
            mode: Arc::new(Mutex::new(Ok((
                "vault-secret-read-only".to_owned(),
                CredentialKind::ShortLivedAccessToken,
            )))),
            calls: vault_calls.clone(),
            clock: world.clock.clone(),
        }),
        vault_routes,
        "finance",
        world.clock.clone(),
    )
    .expect("vault broker exchange");
    exchange
        .release_authority()
        .set_oracle(|_, _| Ok(false))
        .expect("oracle");

    let node = world.pki.node(&engine());
    let recorder = DispatchRecorder::new(
        world.replicas.client(2, Duration::from_secs(1)),
        world.pki.signer(&node),
        world.clock.clone(),
        RecorderConfig::default(),
    );
    let audience = ResourceUri::parse(CONNECTOR_RESOURCE).unwrap();
    let body = canonical_tools_call(READ_TOOL, "inv-2026-001", 1);
    let digest = tatarus_crypto::sha256(&body);
    let versions =
        BundleVersions::new(std::iter::once((Namespace::parse("platform").unwrap(), 1)).collect())
            .unwrap();
    let policy_digest = versions.digest().unwrap();
    let cnf = common::deployment::egress_thumbprint();
    let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let subject = Subject::parse("usr_0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap();
    let token_facts = TokenFacts::new(txn.clone(), subject.clone()).with_actor(agent());
    let caller = Caller::Workload {
        id: agent(),
        instance: None,
    };

    let prepare_acknowledged_call = |op: &OperationId, effect: Effect| -> (FactsSlot, Target) {
        let target = Target {
            audience: Some(audience.clone()),
            kind: TargetKind::Tool,
            classes: ActionClasses::from_recorded(Some(&[])),
            effect,
        };
        let slot = FactsSlot::new();
        slot.put_bound(
            op.clone(),
            IntentFacts {
                txn: txn.clone(),
                sub: subject.clone(),
                actor: agent(),
                backend: backend_name.clone(),
                tool: ToolName::parse(READ_TOOL).unwrap(),
                target: audience.clone(),
                idempotency_key_digest: None,
                tool_pin: Sha256Digest::from_bytes([5; 32]),
                policy_bundle_versions: versions.clone(),
                registry_version: 1,
                revocation_seq: 1,
                approval_h: None,
                task_grant: None,
                call_deadline: NOW.plus(Duration::from_secs(30)),
            },
            &target,
            &body,
        )
        .expect("bind facts");
        let mut intent_port = WalIntentPort::new(
            recorder.clone(),
            tokio::runtime::Handle::current(),
            Duration::from_secs(1),
            slot.clone(),
        );
        intent_port
            .record_intent(&DispatchIntentRequest {
                operation: op,
                request_digest: &digest,
                policy_version: policy_digest,
                registry_version: 1,
                target: &target,
                audience: &audience,
                caller: Some(&caller),
                token: Some(&token_facts),
                trace_id: &trace_id,
            })
            .expect("record WAL intent");
        exchange
            .release_authority()
            .authorize(ReleaseGrant {
                operation: op.clone(),
                subject: subject.clone(),
                backend: backend_name.clone(),
                request_digest: digest,
            })
            .expect("grant");
        (slot, target)
    };

    // 1. Write effects fail closed without invoking the external vault.
    for (idx, effect) in [Effect::Additive, Effect::Destructive]
        .into_iter()
        .enumerate()
    {
        let op = OperationId::parse(&format!(
            "op-00000000-0000-4000-8000-00000000000{}",
            idx + 1
        ))
        .unwrap();
        let (slot, target) = prepare_acknowledged_call(&op, effect);
        let mut port = exchange.port(CallExchange {
            trust: &trust,
            facts: &slot,
            peer: None,
        });
        let req = TokenExchangeRequest {
            operation: &op,
            request_digest: &digest,
            policy_version: policy_digest,
            registry_version: 1,
            target: &target,
            audience: &audience,
            caller: Some(&caller),
            subject_token: None,
            token: Some(&token_facts),
            sender_cnf_thumbprint: &cnf,
            hops_left: 1,
            trace_id: &trace_id,
        };
        assert!(
            matches!(port.exchange(&req), Err(PortFailure::Malformed)),
            "write effect {effect:?} must fail closed without releasing a vault credential"
        );
    }
    assert_eq!(
        vault_calls.load(Ordering::SeqCst),
        0,
        "external vault port must never be called for write effects"
    );

    // 2. Positive control: the exact same helper with `Effect::ReadOnly` releases
    //    the brokered credential, proving the write-effect refusals were non-vacuous.
    let read_ok_op = OperationId::parse("op-00000000-0000-4000-8000-000000000003").unwrap();
    let (read_slot, read_target) = prepare_acknowledged_call(&read_ok_op, Effect::ReadOnly);
    let mut read_port = exchange.port(CallExchange {
        trust: &trust,
        facts: &read_slot,
        peer: None,
    });
    let read_ok_req = TokenExchangeRequest {
        operation: &read_ok_op,
        request_digest: &digest,
        policy_version: policy_digest,
        registry_version: 1,
        target: &read_target,
        audience: &audience,
        caller: Some(&caller),
        subject_token: None,
        token: Some(&token_facts),
        sender_cnf_thumbprint: &cnf,
        hops_left: 1,
        trace_id: &trace_id,
    };
    let released = read_port.exchange(&read_ok_req).expect("read-only release");
    assert_eq!(
        released.expose_header_value(),
        "Bearer vault-secret-read-only"
    );
    assert_eq!(vault_calls.load(Ordering::SeqCst), 1);

    // 3. An authorized grant alone cannot release a credential without a WAL-acknowledged intent.
    let unacked_op = OperationId::parse("op-00000000-0000-4000-8000-000000000004").unwrap();
    exchange
        .release_authority()
        .authorize(ReleaseGrant {
            operation: unacked_op.clone(),
            subject: subject.clone(),
            backend: backend_name.clone(),
            request_digest: digest,
        })
        .expect("unacked grant");
    let empty_slot = FactsSlot::new();
    let mut unacked_port = exchange.port(CallExchange {
        trust: &trust,
        facts: &empty_slot,
        peer: None,
    });
    let unacked_req = TokenExchangeRequest {
        operation: &unacked_op,
        request_digest: &digest,
        policy_version: policy_digest,
        registry_version: 1,
        target: &read_target,
        audience: &audience,
        caller: Some(&caller),
        subject_token: None,
        token: Some(&token_facts),
        sender_cnf_thumbprint: &cnf,
        hops_left: 1,
        trace_id: &trace_id,
    };
    assert!(
        exchange
            .release_authority()
            .proof_status(&unacked_op, world.clock.now())
            .is_ok()
    );
    assert!(matches!(
        unacked_port.exchange(&unacked_req),
        Err(PortFailure::Malformed)
    ));
    assert_eq!(vault_calls.load(Ordering::SeqCst), 1);

    // 4. A revoked operation ID must not release even when WAL-acknowledged.
    let revoked_op = OperationId::parse("op-00000000-0000-4000-8000-000000000005").unwrap();
    let (revoked_slot, _) = prepare_acknowledged_call(&revoked_op, Effect::ReadOnly);
    exchange
        .release_authority()
        .revoke(&revoked_op)
        .expect("revoke");
    assert!(matches!(
        exchange
            .release_authority()
            .proof_status(&revoked_op, world.clock.now()),
        Err(tatarus_extproc_server::deployment::ReleaseFault::Revoked)
    ));
    let mut revoked_port = exchange.port(CallExchange {
        trust: &trust,
        facts: &revoked_slot,
        peer: None,
    });
    let revoked_req = TokenExchangeRequest {
        operation: &revoked_op,
        request_digest: &digest,
        policy_version: policy_digest,
        registry_version: 1,
        target: &read_target,
        audience: &audience,
        caller: Some(&caller),
        subject_token: None,
        token: Some(&token_facts),
        sender_cnf_thumbprint: &cnf,
        hops_left: 1,
        trace_id: &trace_id,
    };
    assert!(
        revoked_port.exchange(&revoked_req).is_err(),
        "a revoked operation id must not release a credential"
    );
    assert_eq!(vault_calls.load(Ordering::SeqCst), 1);

    // 5. `replace_trust` refuses a reloaded Registry that drops an armed
    //    relationship route, adds an unguarded sibling route targeting a
    //    protected backend (Finding 1 / N6), or drops a vault backend.
    let guard_dir = tempfile::tempdir().unwrap();
    let mut missing_route_file = world.registry_file_at(2);
    missing_route_file.routes[0].id = RouteId::parse("renamed-route").unwrap();
    let missing_route_bytes = world.signed_registry(&missing_route_file);
    let guard = tatarus_trust::VersionGuard::open(&guard_dir.path().join("v.json")).unwrap();
    let missing_route_registry =
        tatarus_registry::Registry::load(&missing_route_bytes, &world.roots, &guard, NOW).unwrap();
    assert!(matches!(
        deployment.replace_trust(TrustState {
            registry: Arc::new(missing_route_registry),
            roots: trust.roots.clone(),
            working_certificates: trust.working_certificates.clone(),
        }),
        Err(DeploymentError::MissingRelationshipRoute(_))
    ));
    assert_eq!(deployment.trust().registry.version(), 1);

    // Finding 1 / N6 PoC: keeping the original route while adding a second
    // route `billing-v2` to the same relationship-protected backend must fail
    // closed on `replace_trust`.
    let mut sibling_route_file = world.registry_file_at(2);
    let mut sibling = sibling_route_file.routes[0].clone();
    sibling.id = RouteId::parse("billing-v2").unwrap();
    sibling_route_file.routes.push(sibling);
    let sibling_route_bytes = world.signed_registry(&sibling_route_file);
    let guard_sib = tatarus_trust::VersionGuard::open(&guard_dir.path().join("vs.json")).unwrap();
    let sibling_route_registry =
        tatarus_registry::Registry::load(&sibling_route_bytes, &world.roots, &guard_sib, NOW)
            .unwrap();
    assert!(matches!(
        deployment.replace_trust(TrustState {
            registry: Arc::new(sibling_route_registry),
            roots: trust.roots.clone(),
            working_certificates: trust.working_certificates.clone(),
        }),
        Err(DeploymentError::UncoveredRelationshipRoute {
            ref route,
            ref backend
        }) if route.as_str() == "billing-v2" && backend == &backend_name
    ));
    assert_eq!(deployment.trust().registry.version(), 1);

    let fresh_secret_ref = VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        "finance",
        "tools/billing/token",
    )
    .unwrap();
    let mut fresh_routes = BTreeMap::new();
    fresh_routes.insert(
        backend_name.clone(),
        VaultRouteBinding::new(&backend_name, RouteKind::ToolBackend, fresh_secret_ref),
    );
    let fresh_exchange = VaultBrokerExchange::new(
        world.exchange.clone(),
        VaultBroker::new(Duration::from_secs(300)),
        Box::new(ScriptedVault {
            mode: Arc::new(Mutex::new(Ok((
                "vault-secret-read-only".to_owned(),
                CredentialKind::ShortLivedAccessToken,
            )))),
            calls: Arc::new(AtomicUsize::new(0)),
            clock: world.clock.clone(),
        }),
        fresh_routes,
        "finance",
        world.clock.clone(),
    )
    .expect("fresh vault exchange");
    let vault_deployment = world.build_deployment_with(
        Some(600),
        fresh_exchange,
        world
            .token_service
            .published_working_certificates()
            .to_vec(),
    );
    let mut missing_backend_file = world.registry_file_at(3);
    let renamed_backend = BackendName::parse("renamed-connector").unwrap();
    missing_backend_file.backends[0].name = renamed_backend.clone();
    missing_backend_file.routes[0].backend = renamed_backend.clone();
    for grant in &mut missing_backend_file.agents[0].grants {
        if grant.backend == backend_name {
            grant.backend = renamed_backend.clone();
        }
    }
    let missing_backend_bytes = world.signed_registry(&missing_backend_file);
    let guard_b = tatarus_trust::VersionGuard::open(&guard_dir.path().join("vb.json")).unwrap();
    let missing_backend_registry =
        tatarus_registry::Registry::load(&missing_backend_bytes, &world.roots, &guard_b, NOW)
            .unwrap();
    assert!(matches!(
        vault_deployment.replace_trust(TrustState {
            registry: Arc::new(missing_backend_registry),
            roots: trust.roots.clone(),
            working_certificates: trust.working_certificates.clone(),
        }),
        Err(DeploymentError::MissingVaultBackend(_))
    ));
    assert_eq!(vault_deployment.trust().registry.version(), 1);
}

/// Finding 1 / N6 runtime defense-in-depth: even if a deployment is constructed
/// programmatically with a Registry that already has an unguarded sibling route
/// targeting a relationship-protected backend, live requests on that unguarded
/// route must fail closed with `403 PolicyDenied` at Gate 5.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unguarded_sibling_route_on_protected_backend_fails_closed_at_runtime() {
    let mut world = World::new();
    let token = world.credential();
    let mut file = world.registry_file_at(1);
    let mut sibling = file.routes[0].clone();
    sibling.id = RouteId::parse("billing-v2").unwrap();
    file.routes.push(sibling);
    let guard_dir = tempfile::tempdir().unwrap();
    let guard = tatarus_trust::VersionGuard::open(&guard_dir.path().join("g.json")).unwrap();
    let sibling_registry =
        tatarus_registry::Registry::load(&world.signed_registry(&file), &world.roots, &guard, NOW)
            .unwrap();

    let mut routes = BTreeMap::new();
    routes.insert(
        RouteId::parse(ROUTE).unwrap(),
        RelationshipRouteRule::new(Relation::parse("viewer").unwrap(), "id", "invoice", true)
            .unwrap(),
    );
    let gate = Arc::new(RelationshipGate::new(
        RelationshipAdapter::new(MAX_CACHE_TTL, MAX_CACHE_ENTRIES),
        Box::new(ScriptedRelationshipStore {
            mode: Arc::new(Mutex::new(Ok((true, true)))),
            queries: Arc::new(AtomicUsize::new(0)),
        }),
        Namespace::parse("finance").unwrap(),
        StoreId::parse("store-acme").unwrap(),
        routes,
    ));

    let base_deployment = world.build_deployment_with(
        Some(600),
        world.exchange.clone(),
        world
            .token_service
            .published_working_certificates()
            .to_vec(),
    );
    let trust = base_deployment.trust();
    // Install the multi-route Registry before attaching the gate so we exercise
    // the runtime fail-closed check inside `RelationshipGate::check()`.
    base_deployment
        .replace_trust(tatarus_extproc_server::deployment::TrustState {
            registry: Arc::new(sibling_registry),
            roots: trust.roots.clone(),
            working_certificates: trust.working_certificates.clone(),
        })
        .unwrap();
    let deployment = Arc::new(base_deployment.with_relationship_gate(gate));

    let harness = Harness::start_gateway(
        deployment,
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;

    // A call on the unguarded sibling route `billing-v2` targeting the same
    // protected backend must fail closed with 403 even though OpenFGA returns Ok((true, true)).
    let session = open_session(&mut envoy, &world.agent_certificate, "billing-v2", &token).await;
    let headers = request_headers_of(&token, &session);
    let check = envoy
        .check(&check_request(
            Some(world.agent_certificate.clone()),
            Some("billing-v2"),
            &as_refs(&headers),
        ))
        .await;
    assert_eq!(check.status, 0);
    let tag = tag_of(&check.message.expect("a CheckResponse"));
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-999", 1)))
        .await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 403);
}

/// Finding 3 / G2-04 mutation guard: while call 1 holds the broker and
/// external-vault locks inside the vault port, a revocation kill is published.
/// Call 2—already queued on the broker lock—must re-check revocation AFTER
/// acquiring the locks and fail closed WITHOUT invoking the external vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_vault_release_is_refused_if_revoked_while_waiting_on_broker_lock() {
    use std::sync::atomic::AtomicBool;
    use tatarus_core::{
        ActionClasses, Effect, OperationId, ResourceUri, Sha256Digest, ToolName, TraceId, Txn,
    };
    use tatarus_dispatch_record::{DispatchRecorder, IntentFacts, RecorderConfig};
    use tatarus_envoy::{
        DispatchIntentPort, DispatchIntentRequest, TokenExchangePort, TokenExchangeRequest,
    };
    use tatarus_extproc::{FactsSlot, WalIntentPort};
    use tatarus_extproc_server::deployment::{CallExchange, ExchangeSource, ReleaseGrant};
    use tatarus_pep::{Caller, PortFailure, Target, TargetKind, TokenFacts};
    use tatarus_wal::statement::BundleVersions;

    struct LatchedVault {
        entered: std::sync::mpsc::SyncSender<()>,
        release_gate: std::sync::mpsc::Receiver<()>,
        calls: Arc<AtomicUsize>,
        clock: Arc<tatarus_core::ManualClock>,
    }

    impl ExternalVaultPort for LatchedVault {
        fn fetch_short_lived_credential(
            &mut self,
            _secret_ref: &VaultSecretRef,
            _deadline: Duration,
        ) -> Result<RawVaultReply, VaultError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                self.entered.send(()).unwrap();
                self.release_gate.recv().unwrap();
            }
            let now = self.clock.now();
            Ok(RawVaultReply {
                header_name: "authorization".to_owned(),
                header_prefix: "Bearer".to_owned(),
                secret: "vault-latched-token".to_owned(),
                kind: CredentialKind::ShortLivedAccessToken,
                expires_at: now.plus(Duration::from_secs(60)),
                elapsed: Duration::from_millis(2),
            })
        }
    }

    let world = World::new();
    let deployment = world.build_deployment_with(
        Some(600),
        world.exchange.clone(),
        world
            .token_service
            .published_working_certificates()
            .to_vec(),
    );
    let trust = deployment.trust();

    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (go_tx, go_rx) = std::sync::mpsc::sync_channel(1);
    let vault_calls = Arc::new(AtomicUsize::new(0));
    let backend_name = BackendName::parse(CONNECTOR_NAME).unwrap();
    let secret_ref = VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        "finance",
        "tools/billing/token",
    )
    .unwrap();
    let mut vault_routes = BTreeMap::new();
    vault_routes.insert(
        backend_name.clone(),
        VaultRouteBinding::new(&backend_name, RouteKind::ToolBackend, secret_ref),
    );
    let exchange = Arc::new(
        VaultBrokerExchange::new(
            world.exchange.clone(),
            VaultBroker::new(Duration::from_secs(300)),
            Box::new(LatchedVault {
                entered: entered_tx,
                release_gate: go_rx,
                calls: Arc::clone(&vault_calls),
                clock: world.clock.clone(),
            }),
            vault_routes,
            "finance",
            world.clock.clone(),
        )
        .unwrap(),
    );
    let revoked = Arc::new(AtomicBool::new(false));
    let revoked_oracle = Arc::clone(&revoked);
    exchange
        .release_authority()
        .set_oracle(move |_, _| Ok(revoked_oracle.load(Ordering::SeqCst)))
        .unwrap();

    let node = world.pki.node(&engine());
    let recorder = DispatchRecorder::new(
        world.replicas.client(2, Duration::from_secs(1)),
        world.pki.signer(&node),
        world.clock.clone(),
        RecorderConfig::default(),
    );
    let audience = ResourceUri::parse(CONNECTOR_RESOURCE).unwrap();
    let body = canonical_tools_call(READ_TOOL, "inv-2026-001", 1);
    let digest = tatarus_crypto::sha256(&body);
    let versions =
        BundleVersions::new(std::iter::once((Namespace::parse("platform").unwrap(), 1)).collect())
            .unwrap();
    let policy_digest = versions.digest().unwrap();
    let cnf = common::deployment::egress_thumbprint();
    let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let subject = Subject::parse("usr_0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap();
    let token_facts = TokenFacts::new(txn.clone(), subject.clone()).with_actor(agent());
    let caller = Caller::Workload {
        id: agent(),
        instance: None,
    };
    let target = Target {
        audience: Some(audience.clone()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[])),
        effect: Effect::ReadOnly,
    };

    let prepare = |op: &OperationId| {
        let slot = FactsSlot::new();
        slot.put_bound(
            op.clone(),
            IntentFacts {
                txn: txn.clone(),
                sub: subject.clone(),
                actor: agent(),
                backend: backend_name.clone(),
                tool: ToolName::parse(READ_TOOL).unwrap(),
                target: audience.clone(),
                idempotency_key_digest: None,
                tool_pin: Sha256Digest::from_bytes([5; 32]),
                policy_bundle_versions: versions.clone(),
                registry_version: 1,
                revocation_seq: 1,
                approval_h: None,
                task_grant: None,
                call_deadline: NOW.plus(Duration::from_secs(30)),
            },
            &target,
            &body,
        )
        .unwrap();
        let mut intent_port = WalIntentPort::new(
            recorder.clone(),
            tokio::runtime::Handle::current(),
            Duration::from_secs(1),
            slot.clone(),
        );
        intent_port
            .record_intent(&DispatchIntentRequest {
                operation: op,
                request_digest: &digest,
                policy_version: policy_digest,
                registry_version: 1,
                target: &target,
                audience: &audience,
                caller: Some(&caller),
                token: Some(&token_facts),
                trace_id: &trace_id,
            })
            .unwrap();
        exchange
            .release_authority()
            .authorize(ReleaseGrant {
                operation: op.clone(),
                subject: subject.clone(),
                backend: backend_name.clone(),
                request_digest: digest,
            })
            .unwrap();
        slot
    };

    let op1 = OperationId::parse("op-00000000-0000-4000-8000-000000000011").unwrap();
    let op2 = OperationId::parse("op-00000000-0000-4000-8000-000000000012").unwrap();
    let slot1 = prepare(&op1);
    let slot2 = prepare(&op2);

    let port1 = exchange.port(CallExchange {
        trust: &trust,
        facts: &slot1,
        peer: None,
    });
    let port2 = exchange.port(CallExchange {
        trust: &trust,
        facts: &slot2,
        peer: None,
    });

    let run = |mut port: tatarus_extproc_server::deployment::VaultExchangePort<_>,
               op: OperationId| {
        let target = target.clone();
        let audience = audience.clone();
        let caller = caller.clone();
        let token_facts = token_facts.clone();
        let trace_id = trace_id.clone();
        std::thread::spawn(move || {
            let req = TokenExchangeRequest {
                operation: &op,
                request_digest: &digest,
                policy_version: policy_digest,
                registry_version: 1,
                target: &target,
                audience: &audience,
                caller: Some(&caller),
                subject_token: None,
                token: Some(&token_facts),
                sender_cnf_thumbprint: &cnf,
                hops_left: 1,
                trace_id: &trace_id,
            };
            port.exchange(&req)
        })
    };

    let handle1 = run(port1, op1);
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    let handle2 = run(port2, op2);
    std::thread::sleep(Duration::from_millis(50));
    revoked.store(true, Ordering::SeqCst);
    go_tx.send(()).unwrap();

    assert!(handle1.join().unwrap().is_ok());
    assert!(matches!(
        handle2.join().unwrap(),
        Err(PortFailure::Malformed)
    ));
    assert_eq!(
        vault_calls.load(Ordering::SeqCst),
        1,
        "external vault must never be called for a call revoked while waiting on locks"
    );
}

/// Finding 3 mutation guard: if the clock advances past `call_deadline` during
/// the replica oracle check, `release_at >= verified_proof.as_proof().expires_at()`
/// must fail with `PortFailure::DeadlineExceeded` without calling the external vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn elapsed_release_deadline_after_oracle_check_returns_deadline_exceeded() {
    use tatarus_core::{
        ActionClasses, Effect, OperationId, ResourceUri, Sha256Digest, ToolName, TraceId, Txn,
    };
    use tatarus_dispatch_record::{DispatchRecorder, IntentFacts, RecorderConfig};
    use tatarus_envoy::{
        DispatchIntentPort, DispatchIntentRequest, TokenExchangePort, TokenExchangeRequest,
    };
    use tatarus_extproc::{FactsSlot, WalIntentPort};
    use tatarus_extproc_server::deployment::{CallExchange, ExchangeSource, ReleaseGrant};
    use tatarus_pep::{Caller, PortFailure, Target, TargetKind, TokenFacts};
    use tatarus_wal::statement::BundleVersions;

    let world = World::new();
    let deployment = world.build_deployment_with(
        Some(600),
        world.exchange.clone(),
        world
            .token_service
            .published_working_certificates()
            .to_vec(),
    );
    let trust = deployment.trust();
    let vault_calls = Arc::new(AtomicUsize::new(0));
    let backend_name = BackendName::parse(CONNECTOR_NAME).unwrap();
    let secret_ref = VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        "finance",
        "tools/billing/token",
    )
    .unwrap();
    let mut vault_routes = BTreeMap::new();
    vault_routes.insert(
        backend_name.clone(),
        VaultRouteBinding::new(&backend_name, RouteKind::ToolBackend, secret_ref),
    );
    let exchange = VaultBrokerExchange::new(
        world.exchange.clone(),
        VaultBroker::new(Duration::from_secs(300)),
        Box::new(ScriptedVault {
            mode: Arc::new(Mutex::new(Ok((
                "vault-never-released".to_owned(),
                CredentialKind::ShortLivedAccessToken,
            )))),
            calls: Arc::clone(&vault_calls),
            clock: world.clock.clone(),
        }),
        vault_routes,
        "finance",
        world.clock.clone(),
    )
    .unwrap();

    let clock_in_oracle = world.clock.clone();
    let oracle_calls = Arc::new(AtomicUsize::new(0));
    let oracle_calls_ref = Arc::clone(&oracle_calls);
    // Advance clock past `call_deadline` on the second oracle check (inside `verify_release`).
    exchange
        .release_authority()
        .set_oracle(move |_, _| {
            if oracle_calls_ref.fetch_add(1, Ordering::SeqCst) == 1 {
                clock_in_oracle.advance(Duration::from_secs(5));
            }
            Ok(false)
        })
        .unwrap();

    let node = world.pki.node(&engine());
    let recorder = DispatchRecorder::new(
        world.replicas.client(2, Duration::from_secs(1)),
        world.pki.signer(&node),
        world.clock.clone(),
        RecorderConfig::default(),
    );
    let audience = ResourceUri::parse(CONNECTOR_RESOURCE).unwrap();
    let body = canonical_tools_call(READ_TOOL, "inv-2026-001", 1);
    let digest = tatarus_crypto::sha256(&body);
    let versions =
        BundleVersions::new(std::iter::once((Namespace::parse("platform").unwrap(), 1)).collect())
            .unwrap();
    let policy_digest = versions.digest().unwrap();
    let cnf = common::deployment::egress_thumbprint();
    let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let subject = Subject::parse("usr_0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap();
    let token_facts = TokenFacts::new(txn.clone(), subject.clone()).with_actor(agent());
    let caller = Caller::Workload {
        id: agent(),
        instance: None,
    };
    let target = Target {
        audience: Some(audience.clone()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[])),
        effect: Effect::ReadOnly,
    };
    let op = OperationId::parse("op-00000000-0000-4000-8000-000000000013").unwrap();
    let slot = FactsSlot::new();
    slot.put_bound(
        op.clone(),
        IntentFacts {
            txn: txn.clone(),
            sub: subject.clone(),
            actor: agent(),
            backend: backend_name.clone(),
            tool: ToolName::parse(READ_TOOL).unwrap(),
            target: audience.clone(),
            idempotency_key_digest: None,
            tool_pin: Sha256Digest::from_bytes([5; 32]),
            policy_bundle_versions: versions,
            registry_version: 1,
            revocation_seq: 1,
            approval_h: None,
            task_grant: None,
            call_deadline: NOW.plus(Duration::from_secs(2)),
        },
        &target,
        &body,
    )
    .unwrap();
    let mut intent_port = WalIntentPort::new(
        recorder,
        tokio::runtime::Handle::current(),
        Duration::from_secs(1),
        slot.clone(),
    );
    intent_port
        .record_intent(&DispatchIntentRequest {
            operation: &op,
            request_digest: &digest,
            policy_version: policy_digest,
            registry_version: 1,
            target: &target,
            audience: &audience,
            caller: Some(&caller),
            token: Some(&token_facts),
            trace_id: &trace_id,
        })
        .unwrap();
    exchange
        .release_authority()
        .authorize(ReleaseGrant {
            operation: op.clone(),
            subject: subject.clone(),
            backend: backend_name,
            request_digest: digest,
        })
        .unwrap();

    let mut port = exchange.port(CallExchange {
        trust: &trust,
        facts: &slot,
        peer: None,
    });
    let req = TokenExchangeRequest {
        operation: &op,
        request_digest: &digest,
        policy_version: policy_digest,
        registry_version: 1,
        target: &target,
        audience: &audience,
        caller: Some(&caller),
        subject_token: None,
        token: Some(&token_facts),
        sender_cnf_thumbprint: &cnf,
        hops_left: 1,
        trace_id: &trace_id,
    };
    assert!(matches!(
        port.exchange(&req),
        Err(PortFailure::DeadlineExceeded)
    ));
    assert_eq!(vault_calls.load(Ordering::SeqCst), 0);
}

/// Finding 7 / N6 startup binding check: `SecurityAdapters::load` must fail
/// closed before opening adapters when a configured relationship route is
/// missing, a configured vault backend is missing, or a sibling route targets
/// a relationship-protected backend without a rule.
#[test]
fn security_adapters_startup_refuses_missing_or_uncovered_registry_bindings() {
    use std::os::unix::fs::PermissionsExt as _;
    use tatarus_extproc_server::deployment::{SecurityAdapterError, SecurityAdapters};

    let mut world = World::new();
    let ca = world.take_ca();
    let dir = tempfile::tempdir().unwrap();
    let pod = tatarus_core::PodUid::parse("00000000-0000-4000-8000-000000000001").unwrap();
    let identity = identity_of(&ca, &engine(), Some(&pod), &world.clock);
    let signer: Arc<dyn tatarus_crypto::Signer> = Arc::new(
        tatarus_crypto::SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519).unwrap(),
    );
    let node = NodeInstanceId::new(engine(), None);

    let write_cfg = |name: &str, tenant: &str, rel_route: &str, vault_backend: &str| {
        let cfg_path = dir.path().join(name);
        let cfg = serde_json::json!({
            "opa": {
                "socket": "/run/opa/opa.sock",
                "uid": 10020,
                "decision_path": "/v1/data/tatarus/allow",
                "rule_owner": "acme"
            },
            "relationship": {
                "host": "openfga.acme.internal",
                "port": 8443,
                "server_spiffe_id": "spiffe://acme.internal/ns/fga/sa/openfga",
                "store_id": "01J00000000000000000000000",
                "model_id": "01J00000000000000000000001",
                "tenant": tenant,
                "routes": [{
                    "route": rel_route,
                    "relation": "viewer",
                    "record_arg": "id",
                    "record_type": "invoice",
                    "require_record": true
                }]
            },
            "receipt_spool": {
                "directory": "/data/spool",
                "capacity": 1048576,
                "sealing_key": "/data/seal",
                "ledger_socket": "/run/audit/ledger.sock",
                "ledger_uid": 10007
            },
            "vault": {
                "host": "vault.acme.internal",
                "port": 8200,
                "server_spiffe_id": "spiffe://acme.internal/ns/vault/sa/vault",
                "login_role": "gateway",
                "tenant": "acme",
                "routes": [{
                    "backend": vault_backend,
                    "reference": "billing-api",
                    "vault_path": "secret/data/billing",
                    "engine": "kv-v2",
                    "field": "token"
                }]
            }
        });
        std::fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        cfg_path
    };

    let guard = tatarus_trust::VersionGuard::open(&dir.path().join("g1.json")).unwrap();
    let registry = tatarus_registry::Registry::load(
        &world.signed_registry(&world.registry_file_at(1)),
        &world.roots,
        &guard,
        NOW,
    )
    .unwrap();

    // The signed finance route exists, but cannot be served by a different tenant.
    let foreign_cfg = write_cfg("foreign-route.json", "other-tenant", ROUTE, CONNECTOR_NAME);
    let err = SecurityAdapters::load(
        &foreign_cfg,
        &registry,
        Arc::clone(&identity),
        node.clone(),
        Arc::clone(&signer),
        world.clock.clone(),
    )
    .err()
    .expect("a foreign relationship route must fail at startup");
    assert!(
        matches!(err, SecurityAdapterError::Refused(ref msg)
            if msg.contains("relationship route") && msg.contains("finance") && msg.contains("other-tenant")),
        "unexpected error: {err}"
    );

    // 1. Missing relationship route is refused by `check_bindings`.
    let missing_route_cfg = write_cfg(
        "missing-route.json",
        "finance",
        "no-such-route",
        CONNECTOR_NAME,
    );
    let err = SecurityAdapters::load(
        &missing_route_cfg,
        &registry,
        Arc::clone(&identity),
        node.clone(),
        Arc::clone(&signer),
        world.clock.clone(),
    )
    .err()
    .expect("missing relationship route must fail");
    assert!(
        matches!(err, SecurityAdapterError::Refused(ref msg) if msg.contains("relationship route")),
        "unexpected error: {err}"
    );

    // 2. Missing vault backend is refused by `check_bindings`.
    let missing_vault_cfg = write_cfg("missing-vault.json", "finance", ROUTE, "no-such-backend");
    let err = SecurityAdapters::load(
        &missing_vault_cfg,
        &registry,
        Arc::clone(&identity),
        node.clone(),
        Arc::clone(&signer),
        world.clock.clone(),
    )
    .err()
    .expect("missing vault backend must fail");
    assert!(
        matches!(err, SecurityAdapterError::Refused(ref msg) if msg.contains("vault backend")),
        "unexpected error: {err}"
    );

    // 3. Uncovered sibling route targeting the same relationship-protected backend is refused.
    let mut sibling_file = world.registry_file_at(1);
    let mut sibling = sibling_file.routes[0].clone();
    sibling.id = RouteId::parse("billing-v2").unwrap();
    sibling_file.routes.push(sibling);
    let guard2 = tatarus_trust::VersionGuard::open(&dir.path().join("g2.json")).unwrap();
    let multi_route_registry = tatarus_registry::Registry::load(
        &world.signed_registry(&sibling_file),
        &world.roots,
        &guard2,
        NOW,
    )
    .unwrap();
    let sibling_cfg = write_cfg("sibling.json", "finance", ROUTE, CONNECTOR_NAME);
    let err = SecurityAdapters::load(
        &sibling_cfg,
        &multi_route_registry,
        identity,
        node,
        signer,
        world.clock.clone(),
    )
    .err()
    .expect("uncovered sibling route must fail at startup");
    assert!(
        matches!(err, SecurityAdapterError::Refused(ref msg) if msg.contains("billing-v2")),
        "unexpected error: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_broker_exchange_refuses_approval_bearing_reads_without_calling_vault() {
    use tatarus_core::{
        ActionClasses, Effect, OperationId, ResourceUri, Sha256Digest, TraceId, Txn,
    };
    use tatarus_dispatch_record::{DispatchRecorder, IntentFacts, RecorderConfig};
    use tatarus_envoy::{
        DispatchIntentPort, DispatchIntentRequest, TokenExchangePort, TokenExchangeRequest,
    };
    use tatarus_extproc::{FactsSlot, WalIntentPort};
    use tatarus_extproc_server::deployment::{CallExchange, ExchangeSource, ReleaseGrant};
    use tatarus_pep::{Caller, PortFailure, Target, TargetKind, TokenFacts};
    use tatarus_wal::statement::BundleVersions;

    let world = World::new();
    let deployment = world.build_deployment_with(
        Some(600),
        world.exchange.clone(),
        world
            .token_service
            .published_working_certificates()
            .to_vec(),
    );
    let trust = deployment.trust();

    let vault_calls = Arc::new(AtomicUsize::new(0));
    let backend_name = BackendName::parse(CONNECTOR_NAME).unwrap();
    let secret_ref = VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        "finance",
        "tools/billing/token",
    )
    .unwrap();
    let mut vault_routes = BTreeMap::new();
    vault_routes.insert(
        backend_name.clone(),
        VaultRouteBinding::new(&backend_name, RouteKind::ToolBackend, secret_ref),
    );
    let exchange = VaultBrokerExchange::new(
        world.exchange.clone(),
        VaultBroker::new(Duration::from_secs(300)),
        Box::new(ScriptedVault {
            mode: Arc::new(Mutex::new(Ok((
                "vault-secret-must-not-release".to_owned(),
                CredentialKind::ShortLivedAccessToken,
            )))),
            calls: vault_calls.clone(),
            clock: world.clock.clone(),
        }),
        vault_routes,
        "finance",
        world.clock.clone(),
    )
    .expect("vault exchange");
    exchange
        .release_authority()
        .set_oracle(|_, _| Ok(false))
        .expect("oracle");

    let op = OperationId::parse("op-00000000-0000-4000-8000-0000000000aa").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-0000000000aa").unwrap();
    let subject = Subject::parse("usr_0123456789abcdef").unwrap();
    let actor = common::deployment::agent();
    let audience = ResourceUri::parse(common::deployment::CONNECTOR_RESOURCE).unwrap();
    let body = canonical_tools_call(READ_TOOL, "inv-2026-approval", 9);
    let digest = tatarus_crypto::sha256(&body);
    let versions =
        BundleVersions::new(std::iter::once((Namespace::parse("platform").unwrap(), 1)).collect())
            .unwrap();
    let policy_version = versions.digest().expect("bundle digest");
    let read_target = Target {
        audience: Some(audience.clone()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[])),
        effect: Effect::ReadOnly,
    };

    // Put a fully valid ReadOnly intent that carries an approval digest (`approval_h: Some(...)`)
    // and acknowledge it through a real WAL quorum so `FactsSlot` reaches `Ready`.
    let slot = FactsSlot::new();
    let facts = IntentFacts {
        txn: txn.clone(),
        sub: subject.clone(),
        actor: actor.clone(),
        backend: backend_name.clone(),
        tool: ToolName::parse(READ_TOOL).unwrap(),
        target: audience.clone(),
        idempotency_key_digest: None,
        tool_pin: Sha256Digest::from_bytes([0x11; 32]),
        registry_version: 1,
        policy_bundle_versions: versions,
        revocation_seq: 1,
        call_deadline: world.clock.now().plus(Duration::from_secs(30)),
        approval_h: Some(Sha256Digest::from_bytes([0xAB; 32])),
        task_grant: None,
    };
    slot.put_bound(op.clone(), facts, &read_target, &body)
        .expect("bind intent");

    let node = world.pki.node(&common::engine());
    let recorder = DispatchRecorder::new(
        world.replicas.client(2, Duration::from_secs(1)),
        world.pki.signer(&node),
        world.clock.clone(),
        RecorderConfig::default(),
    );
    let mut intent_port = WalIntentPort::new(
        recorder,
        tokio::runtime::Handle::current(),
        Duration::from_secs(2),
        slot.clone(),
    );
    let caller = Caller::Workload {
        id: actor.clone(),
        instance: None,
    };
    let token_facts = TokenFacts::new(txn, subject.clone()).with_actor(actor);
    let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    intent_port
        .record_intent(&DispatchIntentRequest {
            operation: &op,
            request_digest: &digest,
            policy_version,
            registry_version: 1,
            target: &read_target,
            audience: &audience,
            caller: Some(&caller),
            token: Some(&token_facts),
            trace_id: &trace_id,
        })
        .expect("WAL quorum must acknowledge the approval-bearing read intent");

    // Issue a matching single-use release grant as well; the broker path must still
    // refuse because `intent.approval_h` is `Some(...)`.
    exchange
        .release_authority()
        .authorize(ReleaseGrant {
            operation: op.clone(),
            subject,
            backend: backend_name,
            request_digest: digest,
        })
        .expect("release grant");

    let mut port = exchange.port(CallExchange {
        trust: &trust,
        facts: &slot,
        peer: None,
    });
    let cnf = common::deployment::egress_thumbprint();
    let req = TokenExchangeRequest {
        operation: &op,
        request_digest: &digest,
        policy_version,
        registry_version: 1,
        target: &read_target,
        audience: &audience,
        caller: Some(&caller),
        subject_token: None,
        token: Some(&token_facts),
        sender_cnf_thumbprint: &cnf,
        hops_left: 1,
        trace_id: &trace_id,
    };
    assert!(
        matches!(port.exchange(&req), Err(PortFailure::Malformed)),
        "vault broker path must fail closed on any approval_h-bearing read"
    );
    assert_eq!(
        vault_calls.load(Ordering::SeqCst),
        0,
        "external vault must never be contacted for an approval-bearing read"
    );
    assert!(
        slot.take_acknowledged_for(&op).is_none(),
        "acknowledged intent must be consumed even when refused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn namespace_tenant_kill_blocks_admitted_call_and_vault_credential_release() {
    use tatarus_revocation_state::revocation::{Kind, Selector};

    let mut world = World::new();
    let token = world.credential();

    let vault_calls = Arc::new(AtomicUsize::new(0));
    let backend_name = BackendName::parse(CONNECTOR_NAME).unwrap();
    let secret_ref = VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        "finance",
        "tools/billing/token",
    )
    .unwrap();
    let mut vault_routes = BTreeMap::new();
    vault_routes.insert(
        backend_name.clone(),
        VaultRouteBinding::new(&backend_name, RouteKind::ToolBackend, secret_ref),
    );
    let exchange = VaultBrokerExchange::new(
        world.exchange.clone(),
        VaultBroker::default(),
        Box::new(ScriptedVault {
            mode: Arc::new(Mutex::new(Ok((
                "vault-secret-never-released".to_owned(),
                CredentialKind::ShortLivedAccessToken,
            )))),
            calls: vault_calls.clone(),
            clock: world.clock.clone(),
        }),
        vault_routes,
        "finance",
        world.clock.clone(),
    )
    .unwrap();

    let deployment = Arc::new(
        world.build_deployment_with(
            Some(600),
            exchange,
            world
                .token_service
                .published_working_certificates()
                .to_vec(),
        ),
    );
    let harness = Harness::start_gateway(
        deployment,
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;

    // 1. Admit a call at Gate 2 (`ext_authz`) before revocation lands.
    let tag = admit(&mut envoy, &world, &token).await;

    // 2. Issue an RFC 1123 namespace-scoped `Kind::Tenant` kill for `"finance"`
    //    (whose `Selector::validate` passes, whereas dotted `prod.tatarus.internal`
    //    is rejected for `Kind::Tenant`).
    let tenant_kill = Selector {
        tenant: "finance".to_owned(),
        kind: Kind::Tenant,
        value: "finance".to_owned(),
    };
    world.revoke(tenant_kill);

    // 3. The already-admitted call must be refused at `ext_proc` (403) without
    //    ever invoking the external vault (`vault_calls == 0`), and a new `ext_authz`
    //    admission under the killed namespace must also be refused immediately.
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 1)))
        .await;
    let (status, body) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(
        status, 401,
        "namespace Kind::Tenant kill must block in-flight call with 401 Revoked"
    );
    assert!(
        String::from_utf8_lossy(&body).contains("\"revoked\""),
        "expected reason=revoked in refusal body, got {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        vault_calls.load(Ordering::SeqCst),
        0,
        "external vault must never be called after namespace revocation"
    );

    let headers = request_headers_of(&token, UNHELD_SESSION);
    let denied_check = envoy
        .check(&check_request(
            Some(world.agent_certificate.clone()),
            Some(ROUTE),
            &as_refs(&headers),
        ))
        .await;
    let check_msg = denied_check.message.expect("a CheckResponse");
    assert!(
        matches!(
            check_msg.http_response,
            Some(tatarus_extproc_server::proto::HttpResponse::DeniedResponse(
                _
            ))
        ),
        "Gate 2 ext_authz must also deny calls in the revoked namespace"
    );
}

#[tokio::test]
async fn vault_tenant_namespace_mismatch_fails_closed_on_check_registry_and_exchange() {
    use tatarus_core::{ActionClasses, Effect, OperationId, ResourceUri};
    use tatarus_envoy::{TokenExchangePort, TokenExchangeRequest};
    use tatarus_extproc::FactsSlot;
    use tatarus_extproc_server::deployment::{CallExchange, ExchangeSource};
    use tatarus_pep::{Caller, PortFailure, Target, TargetKind, TokenFacts};

    let world = World::new();
    let deployment = world.build_deployment_with(
        Some(600),
        world.exchange.clone(),
        world
            .token_service
            .published_working_certificates()
            .to_vec(),
    );
    let trust = deployment.trust();
    let backend_name = BackendName::parse(CONNECTOR_NAME).unwrap();
    let secret_ref = VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        "other-tenant",
        "tools/billing/token",
    )
    .unwrap();
    let mut vault_routes = BTreeMap::new();
    vault_routes.insert(
        backend_name.clone(),
        VaultRouteBinding::new(&backend_name, RouteKind::ToolBackend, secret_ref),
    );
    let vault_calls = Arc::new(AtomicUsize::new(0));
    let exchange = VaultBrokerExchange::new(
        world.exchange.clone(),
        VaultBroker::default(),
        Box::new(ScriptedVault {
            mode: Arc::new(Mutex::new(Ok((
                "vault-secret-must-not-cross-tenant".to_owned(),
                CredentialKind::ShortLivedAccessToken,
            )))),
            calls: vault_calls.clone(),
            clock: world.clock.clone(),
        }),
        vault_routes,
        "other-tenant",
        world.clock.clone(),
    )
    .expect("vault broker exchange");

    // 1. SIGHUP / check_registry must reject a Registry whose vault backend belongs
    //    to a different namespace ("finance") than the vault tenant ("other-tenant").
    let err = exchange
        .check_registry(&trust.registry)
        .expect_err("mismatched backend namespace must fail check_registry");
    assert_eq!(err, backend_name);

    // 2. Even if check_registry was bypassed programmatically, Gate 7 exchange must
    //    fail closed before touching the external vault.
    let op = OperationId::parse("op-00000000-0000-4000-8000-000000000099").unwrap();
    let slot = FactsSlot::new();
    let audience = ResourceUri::parse(CONNECTOR_RESOURCE).unwrap();
    let digest = tatarus_crypto::sha256(b"body");
    let target = Target {
        audience: Some(audience.clone()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[])),
        effect: Effect::ReadOnly,
    };
    let mut port = exchange.port(CallExchange {
        trust: &trust,
        facts: &slot,
        peer: None,
    });
    let caller = Caller::Workload {
        id: agent(),
        instance: None,
    };
    let token_facts = TokenFacts::new(
        Txn::parse("del-00000000-0000-4000-8000-000000000099").unwrap(),
        Subject::parse("usr_0123456789abcdef").unwrap(),
    )
    .with_actor(agent());
    let req = TokenExchangeRequest {
        operation: &op,
        request_digest: &digest,
        policy_version: Sha256Digest::from_bytes([1; 32]),
        registry_version: 1,
        target: &target,
        audience: &audience,
        caller: Some(&caller),
        subject_token: None,
        token: Some(&token_facts),
        sender_cnf_thumbprint: &common::deployment::egress_thumbprint(),
        hops_left: 1,
        trace_id: &TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
    };
    assert!(
        matches!(port.exchange(&req), Err(PortFailure::Malformed)),
        "Gate 7 vault exchange must fail closed on backend namespace != vault tenant"
    );
    assert_eq!(vault_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initialize_rechecks_trust_and_token_expiry_after_check() {
    use common::deployment::{AGENT_POD, initialize_body, pod};

    for (reload, status, reason) in [(true, 503, "stale_bundle"), (false, 401, "invalid_token")] {
        let mut world = World::new();
        let token = world.credential_for(&pod(AGENT_POD), world.agent_thumbprint);
        let gateway = world.deployment(Some(4));
        let harness = Harness::start_gateway(
            gateway.clone(),
            world.take_ca(),
            world.clock.clone(),
            |settings| settings,
        )
        .await;
        let mut envoy = harness.envoy().await;
        let check = envoy
            .check(&check_request(
                Some(world.agent_certificate.clone()),
                Some(ROUTE),
                &as_refs(&World::check_headers(&token.compact_jws)),
            ))
            .await;
        let tag = tag_of(&check.message.unwrap());
        let mut stream = envoy.process().await;
        stream.send(&request_headers(&tag, "/mcp")).await;
        continued_request_headers(stream.next().await.unwrap());

        if reload {
            let mut file = world.registry_file(Some(4));
            file.version = 2;
            world.reload_registry(&gateway, &file);
        } else {
            world.clock.set(UnixMillis::from_secs(token.claims.exp));
        }
        stream.send(&request_body(&initialize_body(1))).await;
        let Some(EnvoyResponse::ImmediateResponse(reply)) = stream.next().await.unwrap().response
        else {
            panic!("expected a local refusal");
        };
        assert_eq!(reply.status.unwrap().code, status);
        assert!(reply.headers.unwrap().set_headers.iter().all(|option| {
            option
                .header
                .as_ref()
                .is_none_or(|header| header.key != "mcp-session-id")
        }));
        let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["error"]["data"]["reason"], reason);
        assert_eq!(body["error"]["data"]["stage"], "gate4");
        assert_eq!(stream.finish().await, 0);
        assert_eq!(
            gateway.route_slots_taken(&RouteId::parse(ROUTE).unwrap()),
            0
        );
        assert!(world.exchange.asked.lock().unwrap().is_empty());
        assert_eq!(world.replicas.appends_attempted(), 0);
        harness.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_served_tool_list_is_recorded_and_is_withheld_when_it_cannot_be() {
    let mut world = World::new();
    let token = world.credential();

    let dir = tempfile::tempdir().unwrap();
    let stream_id = NodeInstanceId {
        node_id: SpiffeId::parse("spiffe://acme.internal/ns/tatarus/sa/gateway").unwrap(),
        pod_uid: None,
    };
    let config = SpoolConfig::new(dir.path().join("spool-list"), stream_id.clone(), 64);
    let sealing_key = SealingKey::new(&Secret::<32>::random().unwrap()).unwrap();
    let signer = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let link = Box::new(MemoryLedgerLink {
        delivered: delivered.clone(),
        receipts: 0,
        checkpoints: 0,
    });
    let spool = Spool::open(
        config,
        sealing_key,
        signer,
        world.clock.clone(),
        link,
        Arc::new(NoObserver),
    )
    .unwrap();
    let deployment = Arc::new(
        world
            .build_deployment_with(
                Some(600),
                world.exchange.clone(),
                world
                    .token_service
                    .published_working_certificates()
                    .to_vec(),
            )
            .with_receipt_spool(spool.recorder(), stream_id, 1)
            .unwrap(),
    );
    let harness = Harness::start_gateway(
        deployment,
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let session = open_session(&mut envoy, &world.agent_certificate, ROUTE, &token).await;
    let list = br#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;

    let tag = admit_in(&mut envoy, &world, &token, &session).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream.send(&request_body(list)).await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 200);
    assert_eq!(stream.finish().await, 0);

    // The handshake left no receipt; the list left one, naming no tool.
    let report = spool.shutdown(Duration::from_secs(5));
    assert!(report.flushed, "spool must flush cleanly: {report:?}");
    assert_eq!(report.receipts, 1);
    let receipts: Vec<ReceiptEnvelopePayload> = delivered
        .lock()
        .unwrap()
        .iter()
        .filter_map(|entry| match entry {
            Spooled::Receipt(receipt) => Some(
                serde_json::from_slice(&receipt.envelope.payload).expect("valid receipt payload"),
            ),
            Spooled::Checkpoint(_) => None,
        })
        .collect();
    let body = &receipts[0].body;
    assert_eq!(body.decision, ReceiptDecision::Allow);
    assert_eq!(body.backend.as_ref().unwrap().as_str(), CONNECTOR_NAME);
    assert!(body.tool.is_none());
    assert!(body.operation_id.is_none());
    assert!(body.dispatch_outcome.is_none());

    // The spool has stopped, so a list can no longer be recorded.
    let tag = admit_in(&mut envoy, &world, &token, &session).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream.send(&request_body(list)).await;
    let (status, body) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 503);
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("dependency_unavailable"), "{body}");
    assert!(!body.contains(READ_TOOL), "{body}");
}

/// A spool that admits and then refuses the receipt withholds the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_list_whose_receipt_is_rejected_is_withheld() {
    let mut world = World::new();
    let token = world.credential();
    let dir = tempfile::tempdir().unwrap();
    let stream_of = |service: &str| NodeInstanceId {
        node_id: SpiffeId::parse(&format!("spiffe://acme.internal/ns/tatarus/sa/{service}"))
            .unwrap(),
        pod_uid: None,
    };
    let config = SpoolConfig::new(dir.path().join("spool-other"), stream_of("gateway"), 64);
    let sealing_key = SealingKey::new(&Secret::<32>::random().unwrap()).unwrap();
    let signer = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    let spool = Spool::open(
        config,
        sealing_key,
        signer,
        world.clock.clone(),
        Box::new(HoldingLink),
        Arc::new(NoObserver),
    )
    .unwrap();
    // The receipts name a stream the spool does not hold, so it refuses each.
    let deployment = Arc::new(
        world
            .build_deployment_with(
                Some(600),
                world.exchange.clone(),
                world
                    .token_service
                    .published_working_certificates()
                    .to_vec(),
            )
            .with_receipt_spool(spool.recorder(), stream_of("other"), 1)
            .unwrap(),
    );
    let harness = Harness::start_gateway(
        deployment,
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let session = open_session(&mut envoy, &world.agent_certificate, ROUTE, &token).await;
    let list = br#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;

    let tag = admit_in(&mut envoy, &world, &token, &session).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream.send(&request_body(list)).await;
    let (status, body) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 503);
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("record_unavailable"), "{body}");
    assert!(!body.contains(READ_TOOL), "{body}");
    assert_eq!(stream.finish().await, 0);
    harness.stop().await;
}

/// A served list writes a receipt. It stops where a dispatch stops, so that
/// listing cannot use up what is left for the receipts of calls in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_list_is_refused_at_the_spool_critical_level_and_writes_nothing() {
    let mut world = World::new();
    let token = world.credential();
    let dir = tempfile::tempdir().unwrap();
    let stream_id = NodeInstanceId {
        node_id: SpiffeId::parse("spiffe://acme.internal/ns/tatarus/sa/gateway").unwrap(),
        pod_uid: None,
    };
    let config = SpoolConfig::new(dir.path().join("spool-critical"), stream_id.clone(), 10);
    let sealing_key = SealingKey::new(&Secret::<32>::random().unwrap()).unwrap();
    let signer = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    let spool = Spool::open(
        config,
        sealing_key,
        signer,
        world.clock.clone(),
        Box::new(HoldingLink),
        Arc::new(NoObserver),
    )
    .unwrap();
    let recorder = spool.recorder();
    let mut n = 0u64;
    while spool.status().level < FillLevel::Critical {
        recorder
            .record(filler_receipt(&stream_id, n, world.clock.now()))
            .unwrap();
        n = n.checked_add(1).unwrap();
    }
    let fill = spool.status().fill;
    assert!(
        fill < spool.status().capacity,
        "there is still room to write"
    );

    let deployment = Arc::new(
        world
            .build_deployment_with(
                Some(600),
                world.exchange.clone(),
                world
                    .token_service
                    .published_working_certificates()
                    .to_vec(),
            )
            .with_receipt_spool(spool.recorder(), stream_id, 1)
            .unwrap(),
    );
    let harness = Harness::start_gateway(
        deployment,
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let session = open_session(&mut envoy, &world.agent_certificate, ROUTE, &token).await;
    let list = br#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;

    let tag = admit_in(&mut envoy, &world, &token, &session).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.unwrap());
    stream.send(&request_body(list)).await;
    let (status, body) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 503);
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        body.pointer("/error/data/reason")
            .and_then(serde_json::Value::as_str),
        Some("dependency_unavailable")
    );
    assert_eq!(stream.finish().await, 0);
    assert_eq!(spool.status().fill, fill, "nothing was recorded");
    harness.stop().await;
}
