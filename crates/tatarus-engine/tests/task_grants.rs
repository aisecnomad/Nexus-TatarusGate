//! The Engine and Cedar must agree on the same signed task, final bytes and
//! destination even when every argument is from a trusted zone.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use support::{
    Meeting,
    authority::{OTHER_TOOL, Workflow, audience, clause, grant, other_actor, workflow},
    make_request, single_class,
};
use tatarus_approval::VerifiedTaskGrant;
use tatarus_canon::{Limits, Value};
use tatarus_core::{
    ActionClass, Effect, GrantBound, GrantClause, GrantSelector, OperationId, ResourceUri, RuleId,
    Subject, TraceId, TrustDomain, Txn, UnixMillis,
};
use tatarus_engine::{
    AmountCap, BudgetLedger, DecisionEngine, DispatchSeal, EngineCallRequest, EngineDecision,
    EnvelopeError, GrantCounter, GrantDebit, GrantJournal, NoOpAdvisor, RecordCheck,
    RecordedOutcome, SharedEngine, TaskGrant, verify_task_grant,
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

/// The record a refund case names, whoever asks: the caller checks of a
/// grant are then the only thing between another caller and the refund.
struct CaseRecord;

impl RecordCheck for CaseRecord {
    fn related(&self, _: &Subject, tool: &Tool, record: &Value, _: UnixMillis) -> bool {
        tool.name.as_str() == "issue_refund" && record.as_u64() == Some(184)
    }
}

const TEN_MINUTES: std::time::Duration = std::time::Duration::from_secs(600);

impl Fixture {
    /// The Registry with the refund workflow in it, and the workflow's keys.
    fn refund_workflow(&self) -> Workflow {
        workflow(
            &self.txn,
            SUB,
            NOW,
            &single_class(ActionClass::FinancialTransaction),
            Effect::Additive,
            Some("order"),
            &["order", "recipient", "amount"],
        )
    }

    /// The refund of [`REFUND`], asked for under `grant`.
    fn refund_under(
        &self,
        grant: &VerifiedTaskGrant,
        workflow: &Workflow,
    ) -> EngineCallRequest<'_> {
        let classes = single_class(ActionClass::FinancialTransaction);
        let mut req = make_request(
            &self.schema,
            &self.trace,
            &self.txn,
            SUB,
            "payments",
            REFUND,
            classes,
            Effect::Additive,
            false,
        );
        req.arg_zones = serde_json::json!({"order":1,"recipient":1,"amount":1});
        req.task_grant = Some(grant.clone());
        req.registry = workflow.registry.clone();
        req
    }

    /// What `workflow` signs for `clauses` and the verifier accepts.
    fn workflow_grant(&self, workflow: &Workflow, clauses: Vec<GrantClause>) -> VerifiedTaskGrant {
        let subject = workflow.subject(&self.txn, SUB, NOW, NOW.plus(TEN_MINUTES), clauses);
        let signed = workflow.sign(subject, NOW).unwrap();
        VerifiedTaskGrant::verify_workflow(signed, &workflow.registry, NOW).unwrap()
    }
}

/// The bounds of the refund case: one of two orders, the original payer,
/// and 5,000 minor units a minute in total.
fn case_bounds() -> Vec<GrantClause> {
    vec![
        clause("order", GrantBound::OneOf(vec!["184".into(), "185".into()])),
        clause("recipient", GrantBound::Equals(r#""original""#.into())),
        clause(
            "amount",
            GrantBound::MaxMinorUnits {
                max: 5000,
                window_ms: 60_000,
            },
        ),
    ]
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
    assert_eq!(
        result.record.outcome,
        RecordedOutcome::Hold,
        "{:?}",
        result.record
    );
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

/// ADR 0030 end to end for the issuer a deployment automates: the workflow
/// signs, the verifier checks both signatures against the Registry, and the
/// Engine decides each dispatch against the verified grant. Every bound is
/// tried from outside before the call inside all of them is released.
#[test]
fn a_workflow_grant_binds_each_dispatch_to_its_tool_record_amount_time_and_caller() {
    let f = Fixture::new();
    let journal = tempfile::tempdir().unwrap();
    // An Engine a decision: what one call leaves in an Engine's memory
    // cannot be why the next is held. The journal of amounts is shared.
    let engine = || {
        f.engine()
            .with_record_check(Arc::new(CaseRecord))
            .with_grant_counter(Arc::new(GrantJournal::new(journal.path())))
    };
    // A refund case of one of two orders, to the original payer, of at most
    // 5,000 minor units a minute in total, for ten minutes.
    let workflow = f.refund_workflow();
    let grant = f.workflow_grant(&workflow, case_bounds());
    let req = f.refund_under(&grant, &workflow);
    let with_arguments = |arguments: &'static [u8]| {
        let mut changed = f.refund_under(&grant, &workflow);
        changed.raw_arguments_json = arguments;
        changed.request_payload = arguments;
        changed
    };

    // Tool: the same bounds, signed by the same workflow for the same tree,
    // subject and agent, but naming the backend's other tool.
    let for_another_tool = f.workflow_grant(
        &workflow,
        case_bounds()
            .into_iter()
            .map(|mut clause| {
                clause.selector = GrantSelector::Tool {
                    backend: tatarus_core::BackendName::parse("stripe-mcp").unwrap(),
                    tool: tatarus_core::ToolName::parse(OTHER_TOOL).unwrap(),
                };
                clause
            })
            .collect(),
    );
    must_hold(
        &mut engine(),
        &f.refund_under(&for_another_tool, &workflow),
        NOW,
    );

    // Record: an order outside the two, and one of the two that the case
    // does not relate to.
    for arguments in [
        br#"{"order":186,"recipient":"original","amount":3000}"#.as_slice(),
        br#"{"order":185,"recipient":"original","amount":3000}"#.as_slice(),
        br#"{"order":184,"recipient":"other","amount":3000}"#.as_slice(),
    ] {
        must_hold(&mut engine(), &with_arguments(arguments), NOW);
    }

    // Amount: more than the total in one call.
    must_hold(
        &mut engine(),
        &with_arguments(br#"{"order":184,"recipient":"original","amount":5001}"#),
        NOW,
    );

    // Time: the deadline is exclusive, and a grant does not act before the
    // instant it was issued.
    must_hold(&mut engine(), &req, grant.expires_at());
    must_hold(&mut engine(), &req, UnixMillis(NOW.0 - 1));

    // Caller: another tree, another subject, and another agent. The last is
    // what delegation would have to get past: a grant names one workload,
    // and a second registered agent of the same team, in the same tree and
    // for the same subject, has none.
    let other_tree = Txn::parse("del-00000000-0000-4000-8000-000000000011").unwrap();
    let mut moved = with_arguments(REFUND);
    moved.txn = &other_tree;
    must_hold(&mut engine(), &moved, NOW);
    let mut another = with_arguments(REFUND);
    another.sub = Subject::parse("usr_0000000000000002").unwrap();
    must_hold(&mut engine(), &another, NOW);
    let mut delegate = with_arguments(REFUND);
    delegate.principal.id = other_actor();
    delegate.principal.entry = tatarus_core::BackendName::parse("helper-agent").unwrap();
    must_hold(&mut engine(), &delegate, NOW);

    // Nothing above was charged: the whole total is still there.
    let mut first = engine();
    let out = first.evaluate_call(&req, &mut NoOpAdvisor, NOW);
    assert_eq!(out.record.outcome, RecordedOutcome::Allow);
    assert_eq!(out.record.task_grant_digest, Some(grant.digest()));
    let EngineDecision::Allow(allow) = out.decision else {
        panic!("expected the grant to cover the refund");
    };
    // The dispatch it authorizes cannot outlive the grant.
    assert_eq!(allow.grant_deadline(), Some(grant.expires_at()));
    let late = DispatchSeal {
        expires_at: grant.expires_at().plus(std::time::Duration::from_millis(1)),
        approval_digest: None,
        expected_preview_digest: None,
    };
    assert!(matches!(
        allow.into_authorized_dispatch(first.policy_store(), late, NOW),
        Err(EnvelopeError::Invalid(_))
    ));

    // Amount, cumulatively: 3,000 is charged, so 3,000 more is over the
    // total and 2,000 more is exactly it.
    let mut second = with_arguments(REFUND);
    second.operation_id = OperationId::from_random([2; 16]);
    must_hold(&mut engine(), &second, UnixMillis(NOW.0 + 1));
    let mut third = with_arguments(br#"{"order":184,"recipient":"original","amount":2000}"#);
    third.operation_id = OperationId::from_random([3; 16]);
    assert_eq!(
        engine()
            .evaluate_call(&third, &mut NoOpAdvisor, UnixMillis(NOW.0 + 2))
            .record
            .outcome,
        RecordedOutcome::Allow
    );
    let mut fourth = with_arguments(br#"{"order":184,"recipient":"original","amount":1}"#);
    fourth.operation_id = OperationId::from_random([4; 16]);
    must_hold(&mut engine(), &fourth, UnixMillis(NOW.0 + 3));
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
fn both_grant_rulings_use_one_record_lookup_per_call() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tatarus_engine::{AdvisorFailure, AdvisorVerdict, PolicyAdvisorPort};
    use tatarus_policy::DecisionInput;

    struct Records(AtomicUsize);

    impl RecordCheck for Records {
        fn related(&self, sub: &Subject, tool: &Tool, record: &Value, now: UnixMillis) -> bool {
            self.0.fetch_add(1, Ordering::Relaxed);
            Relationship.related(sub, tool, record, now)
        }
    }

    struct Advisor(Vec<DecisionInput>);

    impl PolicyAdvisorPort for Advisor {
        fn consult(&mut self, input: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
            self.0.push(input.clone());
            Ok(AdvisorVerdict::NoObjection)
        }
    }

    let f = Fixture::new();
    let journal = tempfile::tempdir().unwrap();
    let records = Arc::new(Records(AtomicUsize::new(0)));
    let mut engine = f
        .engine()
        .with_advisor(true)
        .with_record_check(records.clone())
        .with_grant_counter(Arc::new(GrantJournal::new(journal.path())));
    let mut req = f.request(case_bounds(), true);

    // The first debit succeeds. The second exceeds the remaining allowance
    // and takes the prepared hold. Each call has its own record snapshot.
    for (n, expected) in [(1, RecordedOutcome::Allow), (2, RecordedOutcome::Hold)] {
        req.operation_id = OperationId::from_random([n; 16]);
        let mut advisor = Advisor(Vec::new());
        let output = engine.evaluate_call(&req, &mut advisor, NOW);
        assert_eq!(output.record.outcome, expected);
        assert_eq!(records.0.load(Ordering::Relaxed), usize::from(n));
        let [mut covered, spent]: [DecisionInput; 2] = advisor.0.try_into().unwrap();
        assert!(covered.context.record_in_task_scope);
        assert!(covered.context.task_grant.covered);
        covered.context.task_grant.covered = false;
        assert_eq!(covered, spent);
    }
}

/// Two refunds of 3,000 are judged at the same moment under one allowance of
/// 5,000, and both rulings say it covers them. Only one can have it. The other
/// ends as the policy rules when the allowance is spent: held for approval,
/// with nothing reserved.
#[test]
fn two_calls_judged_together_cannot_both_spend_one_allowance() {
    let f = Fixture::new();
    let journal = tempfile::tempdir().unwrap();
    let workflow = f.refund_workflow();
    let grant = f.workflow_grant(&workflow, case_bounds());
    let engine = SharedEngine::new(
        f.engine()
            .with_advisor(true)
            .with_record_check(Arc::new(CaseRecord))
            .with_grant_counter(Arc::new(GrantJournal::new(journal.path()))),
    );
    let clock = tatarus_core::ManualClock::new(NOW);
    let meeting = Meeting::of(2);

    let outputs: Vec<_> = std::thread::scope(|scope| {
        let calls: Vec<_> = [1, 2]
            .map(|n| {
                let mut req = f.refund_under(&grant, &workflow);
                req.operation_id = OperationId::from_random([n; 16]);
                let (engine, clock, mut advisor) = (&engine, &clock, &meeting);
                scope.spawn(move || engine.evaluate_call(&req, &mut advisor, clock).unwrap())
            })
            .into();
        calls.into_iter().map(|c| c.join().unwrap()).collect()
    });

    let mut outcomes: Vec<_> = outputs.iter().map(|o| o.record.outcome).collect();
    outcomes.sort_by_key(|outcome| *outcome != RecordedOutcome::Allow);
    assert_eq!(outcomes, [RecordedOutcome::Allow, RecordedOutcome::Hold]);
    for output in outputs {
        if let EngineDecision::Hold { cedar_holds, .. } = output.decision {
            assert!(
                cedar_holds
                    .unwrap()
                    .contains(&RuleId::parse(TASK_HOLD).unwrap())
            );
        }
    }
    let (calls, counters) = engine
        .with(|e| {
            (
                e.budgets().txn_call_count("payments", &f.txn),
                e.behaviour().counters(&f.txn).unwrap().clone(),
            )
        })
        .unwrap();
    assert_eq!(calls, 1, "the held call kept its budget reservation");
    assert_eq!(counters.in_flight, 1, "the held call kept its slot");
    assert_eq!(counters.total_calls, 2, "each attempt counts once");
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

#[test]
fn blocked_grant_debit_does_not_block_other_shared_engine_calls_and_panics_fail_closed() {
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;

    struct BlockingCounter {
        entered_tx: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
        release_rx: std::sync::Mutex<std::sync::mpsc::Receiver<bool>>,
    }

    impl GrantCounter for BlockingCounter {
        fn debit(
            &self,
            _grant: tatarus_core::Sha256Digest,
            _operation_key: &OperationId,
            _charges: &[GrantDebit],
            _now: UnixMillis,
        ) -> bool {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                tx.send(()).unwrap();
            }
            self.release_rx
                .lock()
                .unwrap()
                .recv_timeout(support::PATIENCE)
                .unwrap()
        }
    }

    struct PanickingCounter;

    impl GrantCounter for PanickingCounter {
        fn debit(
            &self,
            _grant: tatarus_core::Sha256Digest,
            _operation_key: &OperationId,
            _charges: &[GrantDebit],
            _now: UnixMillis,
        ) -> bool {
            panic!("simulated external GrantCounter panic");
        }
    }

    let f = Fixture::new();
    let workflow = f.refund_workflow();
    let cumulative_grant = f.workflow_grant(&workflow, case_bounds());
    let (entered_tx, entered_rx) = sync_channel(1);
    let (release_tx, release_rx) = sync_channel(1);
    let engine = SharedEngine::new(
        f.engine()
            .with_record_check(Arc::new(CaseRecord))
            .with_grant_counter(Arc::new(BlockingCounter {
                entered_tx: std::sync::Mutex::new(Some(entered_tx)),
                release_rx: std::sync::Mutex::new(release_rx),
            })),
    );
    let clock = tatarus_core::ManualClock::new(NOW);

    std::thread::scope(|scope| {
        let mut debit_req = f.refund_under(&cumulative_grant, &workflow);
        debit_req.operation_id = OperationId::from_random([0x11; 16]);
        let (engine_ref, clock_ref) = (&engine, &clock);
        let debit_handle = scope.spawn(move || {
            engine_ref
                .evaluate_call(&debit_req, &mut NoOpAdvisor, clock_ref)
                .unwrap()
        });

        // Wait until Thread 1 is parked inside `GrantCounter::debit`.
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("call did not reach GrantCounter::debit");

        // While Thread 1 is blocked inside `GrantCounter::debit`, a concurrent
        // non-cumulative call MUST evaluate and commit without waiting on Thread 1!
        let mut fast_req = f.request(bound(), true);
        fast_req.operation_id = OperationId::from_random([0x22; 16]);
        let (fast_tx, fast_rx) = sync_channel(1);
        let (engine_ref, clock_ref) = (&engine, &clock);
        scope.spawn(move || {
            let out = engine_ref
                .evaluate_call(&fast_req, &mut NoOpAdvisor, clock_ref)
                .unwrap();
            fast_tx.send(out.record.outcome).unwrap();
        });
        assert_eq!(
            fast_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("SharedEngine remained locked during GrantCounter::debit"),
            RecordedOutcome::Allow
        );

        // Premature closure of Thread 1's in-flight operation while debit is pending must be refused.
        let pending_op = OperationId::from_random([0x11; 16]);
        assert!(
            !engine
                .with(|e| e.close_tenant_operation(
                    "payments",
                    &pending_op,
                    tatarus_core::Outcome::Committed,
                    None
                ))
                .unwrap()
        );

        // Release Thread 1's debit and verify it commits cleanly.
        release_tx.send(true).unwrap();
        assert_eq!(
            debit_handle.join().unwrap().record.outcome,
            RecordedOutcome::Allow
        );
    });

    let (entered_tx, entered_rx) = sync_channel(1);
    let (release_tx, release_rx) = sync_channel(1);
    let expiry_engine = SharedEngine::new(
        f.engine()
            .with_record_check(Arc::new(CaseRecord))
            .with_grant_counter(Arc::new(BlockingCounter {
                entered_tx: std::sync::Mutex::new(Some(entered_tx)),
                release_rx: std::sync::Mutex::new(release_rx),
            })),
    );
    #[cfg(unix)]
    let accounting = {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        expiry_engine
            .enable_local_accounting(dir.path(), true)
            .unwrap();
        dir
    };
    let expiry_clock = tatarus_core::ManualClock::new(NOW);
    std::thread::scope(|scope| {
        let mut debit_req = f.refund_under(&cumulative_grant, &workflow);
        debit_req.operation_id = OperationId::from_random([0x55; 16]);
        let (engine_ref, clock_ref) = (&expiry_engine, &expiry_clock);
        let debit_handle = scope.spawn(move || {
            engine_ref
                .evaluate_call(&debit_req, &mut NoOpAdvisor, clock_ref)
                .unwrap()
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("call did not reach GrantCounter::debit");
        assert!(expiry_engine.replace_engine(f.engine()).is_err());
        expiry_clock.set(
            NOW.plus(TEN_MINUTES)
                .plus(std::time::Duration::from_millis(1)),
        );
        release_tx.send(true).unwrap();
        assert_eq!(
            debit_handle.join().unwrap().record.outcome,
            RecordedOutcome::Deny
        );
    });

    // Expiry releases both the budget and the detector slot, including
    // the persisted reservation from before the external debit.
    let assert_released = |engine: &SharedEngine| {
        engine
            .inspect(|e| {
                assert_eq!(e.budgets().txn_call_count("payments", &f.txn), 0);
                assert_eq!(e.behaviour().counters(&f.txn).map_or(0, |c| c.in_flight), 0);
            })
            .unwrap();
    };
    assert_released(&expiry_engine);
    #[cfg(unix)]
    {
        drop(expiry_engine);
        let restored = SharedEngine::new(f.engine());
        restored
            .enable_local_accounting(accounting.path(), false)
            .unwrap();
        assert_released(&restored);
    }
    // If an external `GrantCounter::debit` panics while unlocked, `SharedEngine`
    // latches `EnginePoisoned` fail-closed for all subsequent calls.
    let poisoned_engine = SharedEngine::new(
        f.engine()
            .with_record_check(Arc::new(CaseRecord))
            .with_grant_counter(Arc::new(PanickingCounter)),
    );
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut req = f.refund_under(&cumulative_grant, &workflow);
        req.operation_id = OperationId::from_random([0x33; 16]);
        poisoned_engine.evaluate_call(&req, &mut NoOpAdvisor, &clock)
    }));
    assert!(panic_res.is_err());
    let mut after_req = f.request(bound(), true);
    after_req.operation_id = OperationId::from_random([0x44; 16]);
    assert!(
        poisoned_engine
            .evaluate_call(&after_req, &mut NoOpAdvisor, &clock)
            .is_err()
    );
}

#[test]
fn blocked_grant_debit_preserves_fence_across_replace_engine_and_rejects_expired_grant() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;

    struct BlockingCounter {
        entered_tx: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
        release_rx: std::sync::Mutex<std::sync::mpsc::Receiver<bool>>,
    }

    impl GrantCounter for BlockingCounter {
        fn debit(
            &self,
            _grant: tatarus_core::Sha256Digest,
            _operation_key: &OperationId,
            _charges: &[GrantDebit],
            _now: UnixMillis,
        ) -> bool {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                tx.send(()).unwrap();
            }
            self.release_rx.lock().unwrap().recv().unwrap()
        }
    }

    #[derive(Debug)]
    struct AtomicClock(AtomicI64);
    impl tatarus_core::Clock for AtomicClock {
        fn now(&self) -> UnixMillis {
            UnixMillis(self.0.load(Ordering::SeqCst))
        }
    }

    // 1. Durable accounting + live replace_engine preserves pending_debit fence.
    let f = Fixture::new();
    let workflow = f.refund_workflow();
    let cumulative_grant = f.workflow_grant(&workflow, case_bounds());
    let acct_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(acct_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (entered_tx, entered_rx) = sync_channel(1);
    let (release_tx, release_rx) = sync_channel(1);
    let engine = SharedEngine::new(
        f.engine()
            .with_record_check(Arc::new(CaseRecord))
            .with_grant_counter(Arc::new(BlockingCounter {
                entered_tx: std::sync::Mutex::new(Some(entered_tx)),
                release_rx: std::sync::Mutex::new(release_rx),
            })),
    );
    engine
        .enable_local_accounting(acct_dir.path(), true)
        .unwrap();
    let clock = AtomicClock(AtomicI64::new(NOW.0));
    let op_id = OperationId::from_random([0x55; 16]);

    std::thread::scope(|scope| {
        let mut req = f.refund_under(&cumulative_grant, &workflow);
        req.operation_id = op_id.clone();
        let (engine_ref, clock_ref) = (&engine, &clock);
        let handle = scope.spawn(move || {
            engine_ref
                .evaluate_call(&req, &mut NoOpAdvisor, clock_ref)
                .unwrap()
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        engine.replace_engine(f.engine()).unwrap();
        assert!(
            !engine
                .with(|e| e.close_tenant_operation(
                    "payments",
                    &op_id,
                    tatarus_core::Outcome::Rejected,
                    None
                ))
                .unwrap(),
            "replace_engine must preserve pending_debit fence across live reload"
        );

        release_tx.send(true).unwrap();
        let out = handle.join().unwrap();
        assert_eq!(out.record.outcome, RecordedOutcome::Deny);
    });
    let (calls, in_flight) = engine
        .with(|e| {
            (
                e.budgets().txn_call_count("payments", &f.txn),
                e.behaviour()
                    .counters(&f.txn)
                    .map_or(0, |counters| counters.in_flight),
            )
        })
        .unwrap();
    assert_eq!(calls, 0);
    assert_eq!(in_flight, 0);

    // 2. Grant expiring while GrantCounter::debit runs must deny rather than allow.
    let (entered_tx, entered_rx) = sync_channel(1);
    let (release_tx, release_rx) = sync_channel(1);
    let engine = SharedEngine::new(
        f.engine()
            .with_record_check(Arc::new(CaseRecord))
            .with_grant_counter(Arc::new(BlockingCounter {
                entered_tx: std::sync::Mutex::new(Some(entered_tx)),
                release_rx: std::sync::Mutex::new(release_rx),
            })),
    );
    let clock = AtomicClock(AtomicI64::new(NOW.0));
    let mut req = f.refund_under(&cumulative_grant, &workflow);
    let expiry = req.task_grant.as_ref().unwrap().expires_at().0;

    std::thread::scope(|scope| {
        req.operation_id = OperationId::from_random([0x66; 16]);
        let (engine_ref, clock_ref) = (&engine, &clock);
        let handle = scope.spawn(move || {
            engine_ref
                .evaluate_call(&req, &mut NoOpAdvisor, clock_ref)
                .unwrap()
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        clock.0.store(expiry.saturating_add(1), Ordering::SeqCst);
        release_tx.send(true).unwrap();
        let out = handle.join().unwrap();
        assert_eq!(out.record.outcome, RecordedOutcome::Deny);
    });
    let (calls, in_flight) = engine
        .with(|e| {
            (
                e.budgets().txn_call_count("payments", &f.txn),
                e.behaviour()
                    .counters(&f.txn)
                    .map_or(0, |counters| counters.in_flight),
            )
        })
        .unwrap();
    assert_eq!(calls, 0);
    assert_eq!(in_flight, 0);
}
