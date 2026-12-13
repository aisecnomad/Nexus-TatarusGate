//! The Engine and Cedar must agree on the same signed task, final bytes and
//! destination even when every argument is from a trusted zone.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use support::{
    authority::{audience, clause, grant},
    make_request, single_class,
};
use tatarus_canon::{Limits, Value};
use tatarus_core::{
    ActionClass, Effect, GrantBound, GrantClause, GrantSelector, OperationId, ResourceUri, RuleId,
    Subject, TraceId, TrustDomain, Txn, UnixMillis,
};
use tatarus_engine::{
    AmountCap, BudgetLedger, DecisionEngine, DispatchSeal, EngineCallRequest, EngineDecision,
    EnvelopeError, GrantCounter, GrantDebit, GrantJournal, NoOpAdvisor, RecordCheck,
    RecordedOutcome, TaskGrant, verify_task_grant,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, PlatformFloor, PolicySchema,
    PolicyStore, TeamPolicy, Tool, VerifiedApprovals,
};
use tatarus_schema::{CompiledSchema, compile, policy_type, to_cedar_type};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);
const SUB: &str = "usr_0000000000000001";
const REFUND: &[u8] = br#"{"order":184,"recipient":"original","amount":3000}"#;
const TASK_HOLD: &str = "platform::outside-task-needs-approval";

struct Relationship;

impl RecordCheck for Relationship {
    fn related(&self, sub: &Subject, tool: &Tool, record: &Value, _: UnixMillis) -> bool {
        sub.as_str() == SUB && tool.name.as_str() == "issue_refund" && record.as_u64() == Some(184)
    }
}

struct Fixture {
    schema: CompiledSchema,
    txn: Txn,
    trace: TraceId,
}

impl Fixture {
    fn new() -> Self {
        let source = tatarus_canon::parse(br#"{
            "type":"object","additionalProperties":false,
            "required":["order","recipient","amount"],
            "properties":{"order":{"type":"integer"},"recipient":{"type":"string"},"amount":{"type":"integer"}}
        }"#, &Limits::DEFAULT).unwrap();
        Self {
            schema: compile(&source, &tatarus_schema::Limits::DEFAULT).unwrap(),
            txn: Txn::parse("del-00000000-0000-4000-8000-000000000010").unwrap(),
            trace: TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
        }
    }

    fn request(&self, clauses: Vec<GrantClause>, record: bool) -> EngineCallRequest<'_> {
        let classes = single_class(ActionClass::FinancialTransaction);
        let mut req = make_request(
            &self.schema,
            &self.trace,
            &self.txn,
            SUB,
            "payments",
            REFUND,
            classes.clone(),
            Effect::Additive,
            false,
        );
        req.arg_zones = serde_json::json!({"order":1,"recipient":1,"amount":1});
        let (grant, registry) = grant(
            &self.txn,
            SUB,
            NOW,
            &classes,
            Effect::Additive,
            record.then_some("order"),
            clauses,
        );
        req.registry = registry;
        req.task_grant = Some(grant);
        req
    }

    fn engine(&self) -> DecisionEngine {
        let input = to_cedar_type(&policy_type(&self.schema));
        let schema = PolicySchema::parse(
            &BASE_SCHEMA
                .replace("input: {},", &format!("input: {input},"))
                .replace(
                    "arg_zones: {},",
                    "arg_zones: {order?: Long, recipient?: Long, amount?: Long},",
                ),
        )
        .unwrap();
        let source = |policies| BundleSource {
            policies,
            schema: &schema,
            version: BundleVersion(31),
            annotation_semantics: ANNOTATION_SEMANTICS,
        };
        // An older signed floor still cannot skip the built-in task hold.
        let floor = PlatformFloor::load(&source("")).unwrap();
        let team = TeamPolicy::load(
            tatarus_core::Namespace::parse("payments").unwrap(),
            &source(r#"@id("refund") permit(principal, action == Tatarus::Action::"tools/call", resource)
                when { resource.name == "issue_refund" && resource.audience == "https://mcp.corp.example/payments" };"#),
        ).unwrap();
        let store =
            PolicyStore::new(TrustDomain::parse("corp.example").unwrap(), floor, [team]).unwrap();
        DecisionEngine::new(store, BudgetLedger::default())
    }
}

fn bound() -> Vec<GrantClause> {
    vec![
        clause("order", GrantBound::OneOf(vec!["184".into(), "185".into()])),
        clause("recipient", GrantBound::Equals(r#""original""#.into())),
        GrantClause {
            selector: GrantSelector::Class(ActionClass::FinancialTransaction),
            argument: "amount".into(),
            bound: GrantBound::Equals("3000".into()),
        },
    ]
}

fn must_hold(engine: &mut DecisionEngine, req: &EngineCallRequest<'_>, now: UnixMillis) {
    let result = engine.evaluate_call(req, &mut NoOpAdvisor, now);
    assert_eq!(result.record.outcome, RecordedOutcome::Hold);
    let EngineDecision::Hold {
        cedar_holds: Some(holds),
        ..
    } = result.decision
    else {
        panic!("expected the platform task hold");
    };
    assert!(holds.contains(&RuleId::parse(TASK_HOLD).unwrap()));
}

#[test]
fn a_trusted_destination_still_needs_explicit_authority() {
    let f = Fixture::new();
    let mut engine = f.engine().with_record_check(Arc::new(Relationship));
    let mut req = f.request(bound(), true);
    let selected = br#"{"order":184,"recipient":"other","amount":3000}"#;
    req.raw_arguments_json = selected;
    req.request_payload = selected;
    must_hold(&mut engine, &req, NOW);
    req.raw_arguments_json = REFUND;
    req.request_payload = REFUND;
    let grant = req.task_grant.take().unwrap();
    must_hold(&mut engine, &req, NOW);
    req.task_grant = Some(grant.clone());
    must_hold(&mut engine, &req, grant.expires_at());
    let other_tree = Txn::parse("del-00000000-0000-4000-8000-000000000011").unwrap();
    req.txn = &other_tree;
    must_hold(&mut engine, &req, NOW);
    req.txn = &f.txn;
    let fresh = f.request(bound(), true);
    req.registry = fresh.registry.clone();
    must_hold(&mut engine, &req, NOW);
    let result = engine.evaluate_call(&fresh, &mut NoOpAdvisor, NOW);
    assert_eq!(result.record.outcome, RecordedOutcome::Allow);
    assert_eq!(
        result.record.task_grant_digest,
        fresh.task_grant.as_ref().map(|g| g.digest())
    );
}

#[test]
fn an_amount_alone_cannot_authorize_an_order_or_recipient_and_a_grant_cannot_supply_a_relationship()
{
    let f = Fixture::new();
    let mut engine = f.engine().with_record_check(Arc::new(Relationship));
    for missing in ["order", "recipient"] {
        let mut clauses = bound();
        clauses.retain(|c| c.argument != missing);
        must_hold(&mut engine, &f.request(clauses, true), NOW);
    }
    let mut req = f.request(bound(), true);
    must_hold(&mut f.engine(), &req, NOW);
    let unrelated = br#"{"order":185,"recipient":"original","amount":3000}"#;
    req.raw_arguments_json = unrelated;
    req.request_payload = unrelated;
    must_hold(&mut engine, &req, NOW);
    req.approved_rules =
        VerifiedApprovals::from_verified_assertions([RuleId::parse(TASK_HOLD).unwrap()]);
    assert_eq!(
        engine
            .evaluate_call(&req, &mut NoOpAdvisor, NOW)
            .record
            .outcome,
        RecordedOutcome::Deny
    );
}

fn register_single_tree_call(engine: &mut DecisionEngine, req: &EngineCallRequest<'_>) {
    use tatarus_crypto::{SignatureAlgorithm, SigningKey};

    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let limit = TaskGrant {
        grant_id: "single-refund".into(),
        tenant_id: req.tenant_id.to_owned(),
        txn: req.txn.clone(),
        subject: req.sub.clone(),
        allowed_backends: [req.tool.backend.clone()].into(),
        allowed_tools: [req.tool.name.clone()].into(),
        allowed_audiences: [audience()].into(),
        pinned_arguments: Default::default(),
        amount_cap: Some(AmountCap {
            argument: "amount".into(),
            max_total: 3000,
        }),
        max_calls: 1,
        expires_at: NOW.plus(std::time::Duration::from_secs(120)),
    };
    let verified = verify_task_grant(&limit.sign(&key).unwrap(), &[key.public_key()], NOW).unwrap();
    engine.register_task_grant(verified, NOW).unwrap();
}

#[test]
fn the_grant_cumulative_window_survives_a_new_engine_and_an_unknown_outcome() {
    let f = Fixture::new();
    let mut clauses = bound();
    clauses.last_mut().unwrap().bound = GrantBound::MaxMinorUnits {
        max: 5000,
        window_ms: 1000,
    };
    let mut req = f.request(clauses, false);
    must_hold(&mut f.engine(), &req, NOW);
    let dir = tempfile::tempdir().unwrap();
    let engine = || {
        f.engine()
            .with_grant_counter(Arc::new(GrantJournal::new(dir.path())))
    };
    assert_eq!(
        engine()
            .evaluate_call(&req, &mut NoOpAdvisor, NOW)
            .record
            .outcome,
        RecordedOutcome::Allow
    );
    req.operation_id = OperationId::from_random([2; 16]);
    let mut blocked = engine();
    register_single_tree_call(&mut blocked, &req);
    // The tree limit cannot replace signed authority. A failed debit and its
    // internal retry must also return the reserved tree slot and amount.
    let authority = req.task_grant.take();
    must_hold(&mut blocked, &req, NOW);
    req.task_grant = authority;
    must_hold(&mut blocked, &req, UnixMillis(NOW.0 + 999));
    assert_eq!(blocked.budgets().txn_call_count(req.tenant_id, req.txn), 0);
    let counters = blocked.behaviour().counters(req.txn).unwrap();
    assert_eq!(counters.total_calls, 1);
    assert_eq!(counters.in_flight, 0);
    // A fresh owner decision can authorize just this proposal. The internal
    // policy retry must neither double-count the call nor lose its reservation.
    req.approved_rules =
        VerifiedApprovals::from_verified_assertions([RuleId::parse(TASK_HOLD).unwrap()]);
    let out = blocked.evaluate_call(&req, &mut NoOpAdvisor, UnixMillis(NOW.0 + 999));
    assert_eq!(out.record.outcome, RecordedOutcome::Allow);
    let counters = blocked.behaviour().counters(req.txn).unwrap();
    assert_eq!(counters.total_calls, 2);
    assert_eq!(counters.in_flight, 1);
    assert_eq!(blocked.budgets().txn_call_count(req.tenant_id, req.txn), 1);
    assert!(blocked.close_operation(&req.operation_id, tatarus_core::Outcome::Committed, None));
    assert_eq!(blocked.behaviour().counters(req.txn).unwrap().in_flight, 0);
    req.approved_rules = VerifiedApprovals::none();
    req.operation_id = OperationId::from_random([3; 16]);
    // The shared window is open again but the tree slot has been consumed.
    // A denial here must leave the journal untouched for the other Engine.
    let denied = blocked.evaluate_call(&req, &mut NoOpAdvisor, UnixMillis(NOW.0 + 1000));
    assert_eq!(denied.record.outcome, RecordedOutcome::Deny);
    assert_eq!(denied.record.anomaly, None);
    assert_eq!(blocked.behaviour().counters(req.txn).unwrap().in_flight, 0);
    assert_eq!(
        engine()
            .evaluate_call(&req, &mut NoOpAdvisor, UnixMillis(NOW.0 + 1000))
            .record
            .outcome,
        RecordedOutcome::Allow
    );
}

#[test]
fn a_busy_grant_journal_declines_the_debit_without_waiting_or_charging() {
    let dir = tempfile::tempdir().unwrap();
    let digest = tatarus_crypto::sha256(b"busy grant");
    let counter = GrantJournal::new(dir.path());
    let operation = OperationId::from_random([1; 16]);
    let charges = [GrantDebit {
        clause: 1,
        amount: 100,
        max: 100,
        window_ms: 1000,
    }];
    let debit = || counter.debit(digest, &operation, &charges, NOW);
    let holder = std::fs::File::create_new(dir.path().join(digest.to_hex())).unwrap();
    holder.try_lock().unwrap();
    let (done, result) = std::sync::mpsc::sync_channel(1);
    let while_locked = std::thread::scope(|scope| {
        scope.spawn(|| done.send(debit()).unwrap());
        let attempt = result.recv_timeout(std::time::Duration::from_secs(5));
        // Release before joining even if a blocking lock regresses.
        drop(holder);
        attempt
    });
    assert_eq!(while_locked, Ok(false));
    assert!(
        debit(),
        "the full allowance remains available after release"
    );
    assert!(!debit(), "the successful debit was recorded");
}

#[test]
fn a_grant_charge_is_atomic_across_concurrent_engines_and_multiple_limits() {
    let dir = tempfile::tempdir().unwrap();
    let digest = tatarus_crypto::sha256(b"grant");
    let counter = GrantJournal::new(dir.path());
    let charge = GrantDebit {
        clause: 2,
        amount: 60,
        max: 100,
        window_ms: 1000,
    };
    let excessive = GrantDebit {
        clause: 1,
        amount: 101,
        ..charge.clone()
    };
    assert!(!counter.debit(
        digest,
        &OperationId::from_random([0; 16]),
        &[charge.clone(), excessive],
        NOW
    ));
    let successes = std::thread::scope(|scope| {
        let joins: Vec<_> = (1..=8u8)
            .map(|n| {
                let counter = GrantJournal::new(dir.path());
                let charge = charge.clone();
                scope.spawn(move || {
                    counter.debit(digest, &OperationId::from_random([n; 16]), &[charge], NOW)
                })
            })
            .collect();
        joins
            .into_iter()
            .filter_map(|j| j.join().unwrap().then_some(()))
            .count()
    });
    assert_eq!(successes, 1);
}

#[test]
fn dispatch_binds_the_exact_final_message_and_the_registry_audience() {
    let f = Fixture::new();
    let mut req = f.request(bound(), false);
    req.request_payload = br#"{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"issue_refund","arguments":{"order":184,"recipient":"original","amount":3000}}}"#;
    let expected_payload = req.request_payload;
    let mut engine = f.engine();
    let out = engine.evaluate_call(&req, &mut NoOpAdvisor, NOW);
    let EngineDecision::Allow(allow) = out.decision else {
        panic!("expected grant");
    };
    assert!(allow.covers(&req));
    assert_eq!(
        allow.request_digest(),
        tatarus_crypto::sha256(req.request_payload)
    );
    assert_eq!(allow.registry_version(), req.registry.version());
    assert_eq!(allow.target().audience, Some(audience()));
    let versions =
        tatarus_canon::canonical_bytes_of(&allow.policy_bundle_versions().unwrap()).unwrap();
    assert_eq!(allow.policy_version(), tatarus_crypto::sha256(&versions));
    req.request_payload = br#"{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"issue_refund","arguments":{"order":184,"recipient":"other","amount":3000}}}"#;
    assert!(!allow.covers(&req));
    assert_eq!(
        f.engine()
            .evaluate_call(&req, &mut NoOpAdvisor, NOW)
            .record
            .outcome,
        RecordedOutcome::Deny
    );
    req.request_payload = REFUND;
    req.target.audience = Some(ResourceUri::parse("https://mcp.corp.example/other").unwrap());
    assert_eq!(
        f.engine()
            .evaluate_call(&req, &mut NoOpAdvisor, NOW)
            .record
            .outcome,
        RecordedOutcome::Deny
    );
    // Changes to the adapter's request cannot affect the bytes or destination
    // captured by the Engine, even if the adapter skips its own covers check.
    let deadline = req.task_grant.as_ref().unwrap().expires_at();
    assert_eq!(allow.grant_deadline(), Some(deadline));
    let seal = DispatchSeal {
        expires_at: deadline,
        approval_digest: None,
        expected_preview_digest: None,
    };
    let dispatch = allow
        .into_authorized_dispatch(engine.policy_store(), seal.clone(), NOW)
        .unwrap();
    dispatch
        .consume_for_send(NOW, |body, envelope| {
            assert_eq!(body, expected_payload);
            assert_eq!(envelope.audience(), &audience());
        })
        .unwrap();

    let req = f.request(bound(), false);
    let mut fresh = f.engine();
    let EngineDecision::Allow(allow) = fresh.evaluate_call(&req, &mut NoOpAdvisor, NOW).decision
    else {
        panic!("expected grant");
    };
    let late = DispatchSeal {
        expires_at: deadline.plus(std::time::Duration::from_millis(1)),
        ..seal
    };
    assert!(matches!(
        allow.into_authorized_dispatch(fresh.policy_store(), late, NOW),
        Err(EnvelopeError::Invalid(_))
    ));
}

#[test]
fn the_shared_refund_vectors_run_through_owner_signing_and_the_engine() {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Proposal {
        id: String,
        at_ms: i64,
        arguments: serde_json::Value,
        expect: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Vectors {
        clauses: Vec<GrantClause>,
        proposals: Vec<Proposal>,
    }
    let vectors: Vectors = serde_json::from_str(include_str!(
        "../../../conformance/vectors/task-grants.json"
    ))
    .unwrap();
    let f = Fixture::new();
    let bodies: Vec<_> = vectors
        .proposals
        .iter()
        .map(|p| tatarus_canon::canonical_bytes_of(&p.arguments).unwrap())
        .collect();
    let mut call = f.request(vectors.clauses, true);
    let dir = tempfile::tempdir().unwrap();
    let mut engine = f
        .engine()
        .with_grant_counter(Arc::new(GrantJournal::new(dir.path())))
        .with_record_check(Arc::new(Relationship));
    for (i, (proposal, bytes)) in vectors.proposals.into_iter().zip(&bodies).enumerate() {
        call.raw_arguments_json = bytes;
        call.request_payload = bytes;
        call.operation_id = OperationId::from_random([u8::try_from(i).unwrap(); 16]);
        let now = UnixMillis(NOW.0.checked_add(proposal.at_ms).unwrap());
        let result = engine.evaluate_call(&call, &mut NoOpAdvisor, now);
        let outcome = match result.record.outcome {
            RecordedOutcome::Allow => "allow",
            RecordedOutcome::Hold => "hold",
            other @ (RecordedOutcome::Deny
            | RecordedOutcome::BudgetExhausted
            | RecordedOutcome::Outage) => panic!("unexpected result {other:?}"),
        };
        assert_eq!(outcome, proposal.expect, "{}", proposal.id);
    }
}
