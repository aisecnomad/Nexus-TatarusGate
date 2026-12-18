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
    CONNECTOR_NAME, PROTOCOL, READ_TOOL, REFUND_TOOL, ROUTE, SESSION, World, backend_result,
    canonical_tools_call, mcp_headers, tools_call,
};
use common::envoy::{
    Harness, check_request, request_body, request_headers, response_body, response_headers, tag_of,
};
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

fn request_headers_of(token: &str) -> Vec<(String, String)> {
    let mut headers = World::check_headers(token);
    headers.extend(
        mcp_headers()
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

async fn admit(envoy: &mut common::envoy::Client, world: &World, token: &str) -> String {
    let headers = request_headers_of(token);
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
        "acme.internal",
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
        "acme.internal",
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

    // 1. Short-lived vault credential is injected ONLY on the outbound header mutation.
    let tag = admit(&mut envoy, &world, &token).await;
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
        )) && set.contains(&("mcp-session-id".to_owned(), SESSION.as_bytes().to_vec()))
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

#[tokio::test]
async fn vault_broker_exchange_refuses_write_effects_without_calling_vault() {
    use tatarus_core::{
        ActionClasses, Effect, OperationId, ResourceUri, Sha256Digest, TraceId, Txn,
    };
    use tatarus_envoy::{TokenExchangePort, TokenExchangeRequest};
    use tatarus_extproc::FactsSlot;
    use tatarus_extproc_server::deployment::{CallExchange, ExchangeSource};
    use tatarus_pep::{PortFailure, Target, TargetKind, TokenFacts};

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
        "acme.internal",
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
        "acme.internal",
        world.clock.clone(),
    )
    .unwrap();
    let slot = FactsSlot::new();
    let mut port = exchange.port(CallExchange {
        trust: &trust,
        facts: &slot,
        peer: None,
    });

    let audience = ResourceUri::parse(common::deployment::CONNECTOR_RESOURCE).unwrap();
    let op = OperationId::parse("op-00000000-0000-4000-8000-000000000001").unwrap();
    let digest = Sha256Digest::from_bytes([7; 32]);
    let cnf = common::deployment::egress_thumbprint();
    let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let token_facts = TokenFacts::new(
        Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap(),
        Subject::parse("usr_0123456789abcdef").unwrap(),
    );

    for effect in [Effect::Additive, Effect::Destructive] {
        let target = Target {
            audience: Some(audience.clone()),
            kind: TargetKind::Tool,
            classes: ActionClasses::from_recorded(Some(&[])),
            effect,
        };
        let req = TokenExchangeRequest {
            operation: &op,
            request_digest: &digest,
            policy_version: digest,
            registry_version: 1,
            target: &target,
            audience: &audience,
            caller: None,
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

    // A read with the same binding is refused too while the slot holds no
    // acknowledged intent for the operation: the proof the broker is shown
    // is the call's own intent, never a value the port makes up (`VH1`).
    // `vault_broker_exchange_injects_short_lived_secret_outbound_only_and_fails_closed`
    // is the positive path, through the real Gate 5 deposit and WAL.
    let read_target = Target {
        audience: Some(audience.clone()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[])),
        effect: Effect::ReadOnly,
    };
    let read_req = TokenExchangeRequest {
        operation: &op,
        request_digest: &digest,
        policy_version: digest,
        registry_version: 1,
        target: &read_target,
        audience: &audience,
        caller: None,
        subject_token: None,
        token: Some(&token_facts),
        sender_cnf_thumbprint: &cnf,
        hops_left: 1,
        trace_id: &trace_id,
    };
    assert!(
        matches!(port.exchange(&read_req), Err(PortFailure::Malformed)),
        "a read without an acknowledged intent must fail closed"
    );
    assert_eq!(
        vault_calls.load(Ordering::SeqCst),
        0,
        "no release proof, no vault call"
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

    let headers = request_headers_of(&token);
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
