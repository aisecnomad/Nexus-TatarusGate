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

use common::{CONNECTOR_RESOURCE, T0, World, annotate, backend, body_json, mcp};
use http::{HeaderName, HeaderValue, StatusCode};
use serde_json::json;
use tatarus_connector::{CommitGuard, OPERATION_ENVELOPE_HEADER, RecordId, record_preview_digest};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, OperationId, ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject, TaintFlags,
    TaintView, ToolName, TraceId, TrustDomain, TrustTier, Txn, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_encode, sha256};
use tatarus_engine::{
    BudgetLedger, BudgetPolicy, DecisionEngine, DispatchSeal, EngineCallRequest, EngineDecision,
    NoOpAdvisor, OutageShare,
};
use tatarus_pep::{Target, TargetKind};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, PlatformFloor, PolicyAction,
    PolicySchema, PolicyStore, Principal, TeamPolicy, Tool, VerifiedApprovals,
};
use tatarus_schema::{Limits as SchemaLimits, compile, policy_type, to_cedar_type};

const PERMIT_ANNOTATE: &str = r#"
@id("allow-annotate")
permit (
    principal == Tatarus::Agent::"spiffe://prod.tatarus.internal/ns/agents/sa/refund-agent",
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"records-connector/annotate_record"
)
when {
    context.input.record_id != ""
};
"#;

fn mint_signed_envelope_header(
    gateway_key: &SigningKey,
    audience: &str,
    payload: &[u8],
    op_id: &str,
    approval_digest: Option<Sha256Digest>,
    expected_preview_digest: Option<Sha256Digest>,
    now: UnixMillis,
) -> String {
    let schema_json = json!({
        "type": "object",
        "required": ["record_id", "note", "idempotency_key"],
        "additionalProperties": false,
        "properties": {
            "record_id": { "type": "string" },
            "note": { "type": "string" },
            "idempotency_key": { "type": "string" }
        }
    });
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
        version: BundleVersion(1),
        schema: &policy_schema,
        policies: "",
    })
    .unwrap();
    let team = TeamPolicy::load(
        Namespace::parse("agents").unwrap(),
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &policy_schema,
            policies: PERMIT_ANNOTATE,
        },
    )
    .unwrap();
    let store = PolicyStore::new(
        TrustDomain::parse("prod.tatarus.internal").unwrap(),
        floor,
        [team],
    )
    .unwrap();
    let mut engine = DecisionEngine::new(store, BudgetLedger::new(BudgetPolicy::default()));
    let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::from_random(1u128.to_be_bytes());
    let raw_args =
        br#"{"record_id":"inv-2026-001","note":"paid in full","idempotency_key":"k-0001"}"#;
    let req = EngineCallRequest {
        tenant_id: "prod.tatarus.internal",
        trace_id: &trace_id,
        txn: &txn,
        principal: Principal {
            id: SpiffeId::parse("spiffe://prod.tatarus.internal/ns/agents/sa/refund-agent")
                .unwrap(),
            entry: BackendName::parse("refund-agent").unwrap(),
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsCall,
        tool: Tool {
            namespace: Namespace::parse("agents").unwrap(),
            backend: BackendName::parse("records-connector").unwrap(),
            name: ToolName::parse("annotate_record").unwrap(),
            classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            effect: Effect::Additive,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        },
        schema: &compiled,
        raw_arguments_json: raw_args,
        arg_zones: json!({"record_id": 2, "note": 2, "idempotency_key": 2}),
        sub: Subject::parse("usr_0123456789abcdef").unwrap(),
        pod: None,
        scope: BTreeSet::from([ScopeName::parse("records:write").unwrap()]),
        tree_taint: TaintView::Known(TaintFlags::CLEAN),
        record_in_task_scope: true,
        mode: EnforcementMode::Gateway,
        high_assurance: true,
        hops_left: 2,
        key_custody: KeyCustody::Hardware,
        approved_rules: VerifiedApprovals::none(),
        estimated_budget_units: 10,
        outage_share: OutageShare::CONNECTED,
        consult_advisor: false,
        operation_id: OperationId::parse(op_id).unwrap(),
        target: Target {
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
            payload.to_vec(),
            DispatchSeal {
                audience: ResourceUri::parse(audience).unwrap(),
                registry_version: 1,
                expires_at: UnixMillis(now.0.saturating_add(30_000)),
                approval_digest,
                expected_preview_digest,
            },
            now,
        )
        .unwrap();
    let dsse_env = dispatch.sign_envelope(gateway_key).unwrap();
    let json_bytes = serde_json::to_vec(&dsse_env).unwrap();
    b64url_encode(&json_bytes)
}

#[tokio::test]
async fn commit_guard_enforces_signed_envelope_replay_and_preview_precondition() {
    let world = World::new();
    let mut svc = world.token_service();
    let mem_backend = backend();
    let gateway_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let guard = Arc::new(CommitGuard::new(vec![gateway_key.public_key()], false));
    let connector = world
        .connector(&svc, mem_backend.clone())
        .with_commit_guard(guard);
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;

    let token_no_env = world
        .credential(&mut svc, &gateway, &agent, &["records:write"], T0)
        .compact_jws;
    let req_body = annotate(1, "inv-2026-001", "paid in full", "k-guard-1");

    // 1. Write without signed OperationEnvelope header is refused (#244).
    let resp = connector
        .handle(mcp(&req_body, Some(&token_no_env)), &gateway)
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Write with stale expected_preview_digest is refused (#245: refuse, never warn).
    let token_stale = world
        .credential(&mut svc, &gateway, &agent, &["records:write"], T0)
        .compact_jws;
    let stale_preview = sha256(b"stale-record-version");
    let raw_bytes = req_body.as_bytes();
    let stale_header = mint_signed_envelope_header(
        &gateway_key,
        CONNECTOR_RESOURCE,
        raw_bytes,
        "op-00000000-0000-4000-8000-000000000001",
        None,
        Some(stale_preview),
        T0,
    );
    let mut http_req = mcp(&req_body, Some(&token_stale));
    http_req.headers_mut().insert(
        HeaderName::from_static(OPERATION_ENVELOPE_HEADER),
        HeaderValue::from_str(&stale_header).unwrap(),
    );
    let resp = connector.handle(http_req, &gateway).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3. Write with exact matching current record preview digest succeeds (#244, #245).
    use tatarus_connector::BackendPort;
    let current = mem_backend
        .read(&RecordId::parse("inv-2026-001").unwrap())
        .await
        .unwrap();
    let live_preview = record_preview_digest(&current).unwrap();
    let valid_header = mint_signed_envelope_header(
        &gateway_key,
        CONNECTOR_RESOURCE,
        raw_bytes,
        "op-00000000-0000-4000-8000-000000000002",
        None,
        Some(live_preview),
        T0,
    );
    let token_ok = world
        .credential(&mut svc, &gateway, &agent, &["records:write"], T0)
        .compact_jws;
    let mut ok_req = mcp(&req_body, Some(&token_ok));
    ok_req.headers_mut().insert(
        HeaderName::from_static(OPERATION_ENVELOPE_HEADER),
        HeaderValue::from_str(&valid_header).unwrap(),
    );
    let resp = connector.handle(ok_req, &gateway).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let parsed = body_json(resp).await;
    assert_eq!(parsed["result"]["isError"], false);

    // 4. Replaying the same signed envelope header with a fresh token is refused (#244).
    let token_replay = world
        .credential(&mut svc, &gateway, &agent, &["records:write"], T0)
        .compact_jws;
    let mut replay_req = mcp(&req_body, Some(&token_replay));
    replay_req.headers_mut().insert(
        HeaderName::from_static(OPERATION_ENVELOPE_HEADER),
        HeaderValue::from_str(&valid_header).unwrap(),
    );
    let resp = connector.handle(replay_req, &gateway).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 5. Even when global require_approval_evidence is false, an envelope that
    // carries an approval_digest is refused if the token lacks a matching
    // approval claim (#245).
    let req_body_2 = annotate(3, "inv-2026-001", "second note", "k-guard-3");
    let raw_bytes_2 = req_body_2.as_bytes();
    let header_with_approval = mint_signed_envelope_header(
        &gateway_key,
        CONNECTOR_RESOURCE,
        raw_bytes_2,
        "op-00000000-0000-4000-8000-000000000004",
        Some(sha256(b"required-approval-digest")),
        None,
        T0,
    );
    let token_unapproved = world
        .credential(&mut svc, &gateway, &agent, &["records:write"], T0)
        .compact_jws;
    let mut unapproved_req = mcp(&req_body_2, Some(&token_unapproved));
    unapproved_req.headers_mut().insert(
        HeaderName::from_static(OPERATION_ENVELOPE_HEADER),
        HeaderValue::from_str(&header_with_approval).unwrap(),
    );
    let resp = connector.handle(unapproved_req, &gateway).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn commit_guard_refuses_write_when_approval_evidence_is_required_and_absent() {
    let world = World::new();
    let mut svc = world.token_service();
    let mem_backend = backend();
    let gateway_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let guard = Arc::new(CommitGuard::new(vec![gateway_key.public_key()], true));
    let connector = world.connector(&svc, mem_backend).with_commit_guard(guard);
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;

    let token = world
        .credential(&mut svc, &gateway, &agent, &["records:write"], T0)
        .compact_jws;
    let req_body = annotate(2, "inv-2026-001", "needs approval", "k-guard-2");
    let raw_bytes = req_body.as_bytes();
    let header = mint_signed_envelope_header(
        &gateway_key,
        CONNECTOR_RESOURCE,
        raw_bytes,
        "op-00000000-0000-4000-8000-000000000003",
        Some(sha256(b"claimed-approval")),
        None,
        T0,
    );
    let mut req = mcp(&req_body, Some(&token));
    req.headers_mut().insert(
        HeaderName::from_static(OPERATION_ENVELOPE_HEADER),
        HeaderValue::from_str(&header).unwrap(),
    );
    // Token carries no `approval` claim from the Token Service -> refused (#245).
    let resp = connector.handle(req, &gateway).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn commit_guard_rechecks_expiry_after_preview_before_writing() {
    use tatarus_connector::{
        Annotation, BackendFuture, BackendPort, Connector, IdempotencyKey, MemoryBackend, NoteText,
        Record,
    };
    use tatarus_core::{Clock, ManualClock};

    struct DelayedPreview {
        inner: Arc<MemoryBackend>,
        clock: Arc<ManualClock>,
    }

    impl BackendPort for DelayedPreview {
        fn read(&self, id: &RecordId) -> BackendFuture<'_, Record> {
            let preview = self.inner.read(id);
            Box::pin(async move {
                let record = preview.await?;
                self.clock.advance(std::time::Duration::from_secs(30));
                Ok(record)
            })
        }

        fn annotate(
            &self,
            id: &RecordId,
            text: NoteText,
            key: IdempotencyKey,
        ) -> BackendFuture<'_, Annotation> {
            self.inner.annotate(id, text, key)
        }
    }

    let world = World::new();
    let mut svc = world.token_service();
    let inner = backend();
    let record = inner
        .read(&RecordId::parse("inv-2026-001").unwrap())
        .await
        .unwrap();
    let gateway_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let connector = Connector::new(
        world.authorizer(&svc),
        Arc::new(DelayedPreview {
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
    let token = world
        .credential(&mut svc, &gateway, &agent, &["records:write"], T0)
        .compact_jws;
    let body = annotate(1, "inv-2026-001", "paid in full", "k-0001");
    let header = mint_signed_envelope_header(
        &gateway_key,
        CONNECTOR_RESOURCE,
        body.as_bytes(),
        "op-00000000-0000-4000-8000-000000000005",
        None,
        Some(record_preview_digest(&record).unwrap()),
        T0,
    );
    let mut req = mcp(&body, Some(&token));
    req.headers_mut().insert(
        HeaderName::from_static(OPERATION_ENVELOPE_HEADER),
        HeaderValue::from_str(&header).unwrap(),
    );
    let response = connector.handle(req, &gateway).await;
    assert_eq!(world.clock.now(), UnixMillis(T0.0.saturating_add(30_000)));
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(inner.journal().is_empty());
}
