//! End-to-end connector tests for Issues #244 (immutable signed OperationEnvelope)
//! and #245 (commit-time approval evidence binding and optimistic-concurrency
//! preview precondition).

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::{World, annotate, backend, body_json, mcp};
use http::{HeaderValue, StatusCode};
use serde_json::json;
use tatarus_canon::{Limits, Value, parse, to_canonical_bytes};
use tatarus_connector::{
    BackendPort, CommitGuard, OPERATION_ENVELOPE_HEADER, RecordId, record_preview_digest,
};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, Clock, Effect, EnforcementMode, KeyCustody,
    Namespace, OperationId, ScopeName, Subject, TaintFlags, TaintView, TraceId, TrustTier,
    UnixMillis, UserHandle,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_encode, sha256};
use tatarus_engine::{
    BudgetLedger, BudgetPolicy, DecisionEngine, DispatchSeal, EngineCallRequest, EngineDecision,
    NoOpAdvisor, OutageShare, RecordCheck,
};
use tatarus_pep::{Target, TargetKind};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, PlatformFloor, PolicyAction,
    PolicySchema, PolicyStore, Principal, TeamPolicy, Tool, VerifiedApprovals,
};
use tatarus_schema::{Limits as SchemaLimits, compile, policy_type, to_cedar_type};
use tatarus_token::DelegationClaims;

const RECORD: &str = "inv-2026-001";
const GUARD_TTL: Duration = Duration::from_secs(2);

struct Relationship;

impl RecordCheck for Relationship {
    fn related(&self, sub: &Subject, tool: &Tool, record: &Value, _: UnixMillis) -> bool {
        *sub == Subject::User(UserHandle::from_bytes([0x12; 8]))
            && tool.name.as_str() == "annotate_record"
            && record.as_str() == Some(RECORD)
    }
}

const PERMIT_ANNOTATE: &str = r#"
@id("allow-annotate")
permit (
    principal == Tatarus::Agent::"spiffe://prod.tatarus.internal/ns/finance/sa/refund-agent",
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"records-connector/annotate_record"
)
when {
    context.input.record_id != ""
};
"#;

fn mint_signed_envelope_header(
    world: &World,
    gateway_key: &SigningKey,
    body: &str,
    claims: &DelegationClaims,
) -> HeaderValue {
    let now = world.clock.now();
    let op = claims.operation.as_ref().unwrap();
    let version =
        |ns: &str| BundleVersion(op.policy_bundle_versions[&Namespace::parse(ns).unwrap()]);
    let schema_json =
        tatarus_connector::tools::Tool::AnnotateRecord.definition()["inputSchema"].clone();
    let compiled = compile(
        &tatarus_canon::from_serde_json(&schema_json).unwrap(),
        &SchemaLimits::DEFAULT,
    )
    .unwrap();
    let cedar_type = to_cedar_type(&policy_type(&compiled));
    let schema_text = BASE_SCHEMA
        .replace("input: {},", &format!("input: {cedar_type},"))
        .replace(
            "arg_zones: {},",
            "arg_zones: { record_id?: Long, note?: Long, idempotency_key?: Long },",
        );
    let policy_schema = PolicySchema::parse(&schema_text).unwrap();
    let floor = PlatformFloor::load(&BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: version("platform"),
        schema: &policy_schema,
        policies: "",
    })
    .unwrap();
    let team = TeamPolicy::load(
        Namespace::parse("finance").unwrap(),
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: version("finance"),
            schema: &policy_schema,
            policies: PERMIT_ANNOTATE,
        },
    )
    .unwrap();
    let store = PolicyStore::new(common::domain(), floor, [team]).unwrap();
    let mut engine = DecisionEngine::new(store, BudgetLedger::new(BudgetPolicy::default()))
        .with_record_check(Arc::new(Relationship));
    let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let message = parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
    let args = message.get("params").unwrap().get("arguments").unwrap();
    let raw_args = to_canonical_bytes(args);
    let (registry, grant) = world.dispatch_authority(claims, args);
    let req = EngineCallRequest {
        tenant_id: common::DOMAIN,
        trace_id: &trace_id,
        txn: &claims.txn,
        principal: Principal {
            id: world.agent.clone(),
            entry: claims.client_id.clone(),
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L4,
        },
        action: PolicyAction::ToolsCall,
        tool: Tool {
            namespace: Namespace::parse("finance").unwrap(),
            backend: op.backend.clone(),
            name: op.tool.clone(),
            classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            effect: Effect::Additive,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        },
        schema: &compiled,
        raw_arguments_json: &raw_args,
        arg_zones: json!({"record_id": 2, "note": 2, "idempotency_key": 2}),
        sub: claims.sub.clone(),
        pod: None,
        scope: BTreeSet::from([ScopeName::parse("records:write").unwrap()]),
        tree_taint: TaintView::Known(TaintFlags::CLEAN),
        registry: Arc::new(registry),
        route: None,
        request_payload: body.as_bytes(),
        task_grant: Some(grant),
        mode: EnforcementMode::Gateway,
        high_assurance: true,
        hops_left: 2,
        key_custody: KeyCustody::Hardware,
        approved_rules: VerifiedApprovals::none(),
        estimated_budget_units: 10,
        outage_share: OutageShare::CONNECTED,
        consult_advisor: false,
        operation_id: op.operation_id.clone(),
        target: Target {
            audience: Some(world.resource()),
            kind: TargetKind::Tool,
            classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            effect: Effect::Additive,
        },
        hold_ticket_id: None,
    };
    let EngineDecision::Allow(allowed) = engine.evaluate_call(&req, &mut NoOpAdvisor, now).decision
    else {
        panic!("expected engine allow");
    };
    let dispatch = allowed
        .into_authorized_dispatch(
            engine.policy_store(),
            DispatchSeal {
                expires_at: now.plus(GUARD_TTL),
                approval_digest: claims.approval,
                expected_preview_digest: op.expected_preview,
            },
            now,
        )
        .unwrap();
    let dsse_env = dispatch.sign_envelope(gateway_key).unwrap();
    HeaderValue::from_str(&b64url_encode(&serde_json::to_vec(&dsse_env).unwrap())).unwrap()
}

fn guarded(
    body: &str,
    token: &str,
    header: &HeaderValue,
) -> http::Request<http_body_util::Full<bytes::Bytes>> {
    let mut req = mcp(body, Some(token));
    req.headers_mut()
        .insert(OPERATION_ENVELOPE_HEADER, header.clone());
    req
}

#[tokio::test]
async fn commit_guard_enforces_signed_envelope_replay_and_preview_precondition() {
    let world = World::new();
    let mut svc = world.token_service();
    let mem_backend = backend(world.clock.clone());
    let gateway_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let guard = Arc::new(CommitGuard::new(vec![gateway_key.public_key()], false));
    let connector = world
        .connector(&svc, mem_backend.clone())
        .with_commit_guard(guard);
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;
    let body = annotate(1, RECORD, "paid in full", "k-guard-1");
    let current = mem_backend
        .read(&RecordId::parse(RECORD).unwrap())
        .await
        .unwrap();
    let preview = record_preview_digest(&current).unwrap();
    let mut approved = |digest| world.bound(&mut svc, &gateway, &agent, &body, Some(digest));

    // A valid delegation alone cannot satisfy the additional guard.
    let token = approved(preview);
    let response = connector
        .handle(mcp(&body, Some(&token.compact_jws)), &gateway)
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Both signatures bind the same stale record. The resource rejects it.
    let stale = approved(sha256(b"stale-record-version"));
    let header = mint_signed_envelope_header(&world, &gateway_key, &body, &stale.claims);
    let response = connector
        .handle(guarded(&body, &stale.compact_jws, &header), &gateway)
        .await;
    assert_eq!(
        body_json(response).await["result"]["structuredContent"]["error"],
        "stale_preview"
    );
    assert!(mem_backend.journal().is_empty());

    let token = approved(preview);
    let header = mint_signed_envelope_header(&world, &gateway_key, &body, &token.claims);
    let request = || guarded(&body, &token.compact_jws, &header);
    let response = connector.handle(request(), &gateway).await;
    let first = body_json(response).await;
    assert_eq!(first["result"]["structuredContent"]["replayed"], false);
    assert_eq!(
        mem_backend.journal()[0].evidence.expires_at,
        world.clock.now().plus(GUARD_TTL)
    );

    // A retry must still authenticate the header, but may recover the
    // original receipt even though the write changed the record's preview.
    let missing = connector
        .handle(mcp(&body, Some(&token.compact_jws)), &gateway)
        .await;
    assert_eq!(missing.status(), StatusCode::FORBIDDEN);
    let retry = body_json(connector.handle(request(), &gateway).await).await;
    assert_eq!(retry["result"]["structuredContent"]["replayed"], true);
    assert_eq!(
        retry["result"]["structuredContent"]["note"],
        first["result"]["structuredContent"]["note"]
    );

    // The signed envelope cannot travel with another valid token over the same bytes.
    let fresh = approved(preview);
    let response = connector
        .handle(guarded(&body, &fresh.compact_jws, &header), &gateway)
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(mem_backend.journal().len(), 1);
}

#[tokio::test]
async fn commit_guard_requires_matching_operation_versions_approval_and_preview() {
    let world = World::new();
    let mut svc = world.token_service();
    let mem_backend = backend(world.clock.clone());
    let gateway_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let guard = Arc::new(CommitGuard::new(vec![gateway_key.public_key()], false));
    let connector = world
        .connector(&svc, mem_backend.clone())
        .with_commit_guard(guard);
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;
    let body = annotate(2, RECORD, "needs approval", "k-guard-2");
    let record = mem_backend
        .read(&RecordId::parse(RECORD).unwrap())
        .await
        .unwrap();
    let preview = record.preview_digest().unwrap();
    let token = world.bound(&mut svc, &gateway, &agent, &body, Some(preview));

    // Keep the signed token intact. Vary one input to the independent Engine
    // signature at a time. Each change must be rejected before journal lookup.
    for field in [
        "operation",
        "finance",
        "platform",
        "approval",
        "no approval",
        "preview",
        "no preview",
    ] {
        let mut claims = token.claims.clone();
        let op = claims.operation.as_mut().unwrap();
        match field {
            "operation" => op.operation_id = OperationId::from_random([1; 16]),
            "finance" | "platform" => {
                op.policy_bundle_versions
                    .insert(Namespace::parse(field).unwrap(), 2);
            }
            "approval" => claims.approval = Some(sha256(b"other-approval")),
            "no approval" => claims.approval = None,
            "preview" => op.expected_preview = Some(sha256(b"other-preview")),
            "no preview" => op.expected_preview = None,
            _ => panic!("unknown test input"),
        }
        let header = mint_signed_envelope_header(&world, &gateway_key, &body, &claims);
        let response = connector
            .handle(guarded(&body, &token.compact_jws, &header), &gateway)
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{field}");
    }
    assert!(mem_backend.journal().is_empty());
}

#[tokio::test]
async fn commit_guard_refuses_write_when_approval_evidence_is_required_and_absent() {
    let world = World::new();
    let mut svc = world.token_service();
    let mem_backend = backend(world.clock.clone());
    let gateway_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let guard = Arc::new(CommitGuard::new(vec![gateway_key.public_key()], true));
    let connector = world
        .connector(&svc, mem_backend.clone())
        .with_commit_guard(guard);
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;
    let body = annotate(3, RECORD, "needs approval", "k-guard-3");
    let token = world.bound(&mut svc, &gateway, &agent, &body, None);
    let mut claims = token.claims.clone();
    let record = mem_backend
        .read(&RecordId::parse(RECORD).unwrap())
        .await
        .unwrap();
    claims.approval = Some(sha256(b"claimed-approval"));
    claims.operation.as_mut().unwrap().expected_preview = Some(record.preview_digest().unwrap());
    let header = mint_signed_envelope_header(&world, &gateway_key, &body, &claims);
    let response = connector
        .handle(guarded(&body, &token.compact_jws, &header), &gateway)
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(mem_backend.journal().is_empty());
}

#[tokio::test]
async fn commit_guard_rechecks_expiry_at_the_resource_before_writing() {
    use tatarus_connector::{
        Annotation, BackendFuture, Connector, IdempotencyKey, MemoryBackend, NoteText, Record,
        WriteContext,
    };
    use tatarus_core::ManualClock;

    struct DelayedCommit {
        inner: Arc<MemoryBackend>,
        clock: Arc<ManualClock>,
    }

    impl BackendPort for DelayedCommit {
        fn read(&self, id: &RecordId) -> BackendFuture<'_, Record> {
            self.inner.read(id)
        }

        fn annotate(
            &self,
            id: &RecordId,
            text: NoteText,
            key: IdempotencyKey,
            context: &WriteContext,
        ) -> BackendFuture<'_, Annotation> {
            self.clock.advance(GUARD_TTL);
            self.inner.annotate(id, text, key, context)
        }
    }

    let world = World::new();
    let mut svc = world.token_service();
    let inner = backend(world.clock.clone());
    let record = inner.read(&RecordId::parse(RECORD).unwrap()).await.unwrap();
    let gateway_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let connector = Connector::new(
        world.authorizer(&svc),
        Arc::new(DelayedCommit {
            inner: inner.clone(),
            clock: world.clock.clone(),
        }),
        world.clock.clone(),
    )
    .unwrap()
    .with_commit_guard(Arc::new(CommitGuard::new(
        vec![gateway_key.public_key()],
        false,
    )));
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;
    let body = annotate(4, RECORD, "paid in full", "k-0001");
    let token = world.bound(
        &mut svc,
        &gateway,
        &agent,
        &body,
        Some(record.preview_digest().unwrap()),
    );
    let header = mint_signed_envelope_header(&world, &gateway_key, &body, &token.claims);
    let deadline = world.clock.now().plus(GUARD_TTL);
    let response = connector
        .handle(guarded(&body, &token.compact_jws, &header), &gateway)
        .await;
    assert_eq!(world.clock.now(), deadline);
    assert!(deadline < UnixMillis::from_secs(token.claims.exp));
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(inner.journal().is_empty());
}

#[tokio::test]
async fn pre_commit_guard_refusal_does_not_poison_jti_for_valid_retry() {
    let world = World::new();
    let mut svc = world.token_service();
    let mem_backend = backend(world.clock.clone());
    let record = mem_backend
        .read(&RecordId::parse(RECORD).unwrap())
        .await
        .unwrap();
    let gateway_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let connector = tatarus_connector::Connector::new(
        world.authorizer(&svc),
        mem_backend.clone(),
        world.clock.clone(),
    )
    .unwrap()
    .with_commit_guard(Arc::new(CommitGuard::new(
        vec![gateway_key.public_key()],
        true,
    )));
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;
    let body = annotate(5, RECORD, "retry after missing header", "k-0005");
    let token = world.bound(
        &mut svc,
        &gateway,
        &agent,
        &body,
        Some(record.preview_digest().unwrap()),
    );

    // First presentation omits the signed operation envelope header -> refused before commit.
    let refused = connector
        .handle(mcp(&body, Some(&token.compact_jws)), &gateway)
        .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(mem_backend.journal().is_empty());

    // Presenting the same valid token WITH the signed envelope must commit cleanly
    // instead of failing with OutcomeUnknown from a poisoned ReplayCache entry.
    let header = mint_signed_envelope_header(&world, &gateway_key, &body, &token.claims);
    let committed = connector
        .handle(guarded(&body, &token.compact_jws, &header), &gateway)
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let parsed = body_json(committed).await;
    assert_eq!(parsed["result"]["structuredContent"]["replayed"], false);
    assert_eq!(mem_backend.journal().len(), 1);
}

struct FlakyPreSendBackend {
    inner: Arc<tatarus_connector::MemoryBackend>,
    read_attempts: std::sync::atomic::AtomicUsize,
    write_attempts: std::sync::atomic::AtomicUsize,
}

impl BackendPort for FlakyPreSendBackend {
    fn read(
        &self,
        id: &RecordId,
    ) -> tatarus_connector::BackendFuture<'_, tatarus_connector::Record> {
        let attempt = self
            .read_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if attempt < 2 {
            let err = if attempt == 0 {
                tatarus_connector::BackendError::Unavailable
            } else {
                tatarus_connector::BackendError::Refused
            };
            return Box::pin(async move { Err(err) });
        }
        self.inner.read(id)
    }

    fn annotate(
        &self,
        id: &RecordId,
        text: tatarus_connector::NoteText,
        key: tatarus_connector::IdempotencyKey,
        context: &tatarus_connector::WriteContext,
    ) -> tatarus_connector::BackendFuture<'_, tatarus_connector::Annotation> {
        let attempt = self
            .write_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if attempt < 2 {
            let err = if attempt == 0 {
                tatarus_connector::BackendError::Unavailable
            } else {
                tatarus_connector::BackendError::Refused
            };
            return Box::pin(async move { Err(err) });
        }
        self.inner.annotate(id, text, key, context)
    }

    fn resolve(
        &self,
        operation: &OperationId,
    ) -> tatarus_connector::BackendFuture<'_, tatarus_connector::JournalEntry> {
        self.inner.resolve(operation)
    }
}

#[tokio::test]
async fn pre_send_backend_outage_allows_read_and_commit_guard_write_retries() {
    let world = World::new();
    let mut svc = world.token_service();
    let mem_backend = backend(world.clock.clone());
    let record = mem_backend
        .read(&RecordId::parse(RECORD).unwrap())
        .await
        .unwrap();
    let flaky = Arc::new(FlakyPreSendBackend {
        inner: mem_backend.clone(),
        read_attempts: std::sync::atomic::AtomicUsize::new(0),
        write_attempts: std::sync::atomic::AtomicUsize::new(0),
    });
    let gateway_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let connector =
        tatarus_connector::Connector::new(world.authorizer(&svc), flaky, world.clock.clone())
            .unwrap()
            .with_commit_guard(Arc::new(CommitGuard::new(
                vec![gateway_key.public_key()],
                true,
            )));
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;

    // 1. GetRecord: pre-send Unavailable and Refused return 503 Retry-After: 1
    //    without permanently burning the single-use `jti`; the 3rd attempt succeeds,
    //    and a 4th replay after success is refused with 401.
    let read_body = common::get_record(10, RECORD);
    let read_token = world.bound(&mut svc, &gateway, &agent, &read_body, None);
    for _ in 0..2 {
        let outage = connector
            .handle(mcp(&read_body, Some(&read_token.compact_jws)), &gateway)
            .await;
        assert_eq!(outage.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(outage.headers().get("retry-after").unwrap(), "1");
    }
    let read_ok = connector
        .handle(mcp(&read_body, Some(&read_token.compact_jws)), &gateway)
        .await;
    assert_eq!(read_ok.status(), StatusCode::OK);
    let read_replay = connector
        .handle(mcp(&read_body, Some(&read_token.compact_jws)), &gateway)
        .await;
    assert_eq!(read_replay.status(), StatusCode::UNAUTHORIZED);

    // 2. AnnotateRecord with CommitGuard: pre-send Unavailable and Refused return
    //    503 Retry-After: 1 and release both `jti` and `OperationEnvelope` so the
    //    retry commits cleanly (`replayed: false`) rather than failing with 403/504.
    let write_body = annotate(11, RECORD, "recovered after UDS restart", "k-0011");
    let write_token = world.bound(
        &mut svc,
        &gateway,
        &agent,
        &write_body,
        Some(record.preview_digest().unwrap()),
    );
    let header =
        mint_signed_envelope_header(&world, &gateway_key, &write_body, &write_token.claims);
    for _ in 0..2 {
        let outage = connector
            .handle(
                guarded(&write_body, &write_token.compact_jws, &header),
                &gateway,
            )
            .await;
        assert_eq!(outage.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(outage.headers().get("retry-after").unwrap(), "1");
        assert!(mem_backend.journal().is_empty());
    }
    let committed = connector
        .handle(
            guarded(&write_body, &write_token.compact_jws, &header),
            &gateway,
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let parsed = body_json(committed).await;
    assert_eq!(parsed["result"]["structuredContent"]["replayed"], false);
    assert_eq!(mem_backend.journal().len(), 1);
}
