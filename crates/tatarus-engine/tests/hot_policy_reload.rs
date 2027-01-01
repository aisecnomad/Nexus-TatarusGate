//! Positive and adversarial security tests for in-place hot policy bundle reload
//! (`DecisionEngine::replace_policy_store` / `SharedEngine::replace_policy_store`).
//!
//! Verifies that hot-swapping a `PolicyStore` immediately enforces new policy rules
//! while preserving 100% of live budget reservations, spend totals, behaviour detector
//! history, and open/finalized operation tracking — and fails closed against version
//! rollbacks, trust-domain mismatches, and concurrent in-flight evaluations started
//! under the replaced snapshot.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::{Arc, mpsc};

use support::{PATIENCE, make_request, refund_schema, single_class};
use tatarus_core::{
    ActionClass, Effect, ManualClock, Namespace, OperationId, Reason, Stage, Subject, TraceId,
    TrustDomain, Txn, UnixMillis,
};
use tatarus_engine::{
    AdvisorFailure, AdvisorVerdict, BudgetKey, BudgetLedger, BudgetPolicy, DecisionEngine,
    EngineCallRequest, EngineDecision, NoOpAdvisor, PolicyAdvisorPort, PolicyReloadError,
    RecordedOutcome, SharedEngine,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, DecisionInput, PlatformFloor,
    PolicySchema, PolicyStore, TeamPolicy,
};
use tatarus_schema::{CompiledSchema, policy_type, to_cedar_type};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const TENANT: &str = "tenant-a";
const SUB: &str = "usr_0000000000000001";

fn store_with(
    schema: &CompiledSchema,
    domain: &str,
    floor_version: u64,
    team_version: u64,
    max_allowed_amount: &str,
) -> PolicyStore {
    let ptype = policy_type(schema);
    let cedar_type = to_cedar_type(&ptype);
    let schema_text = BASE_SCHEMA
        .replace("input: {},", &format!("input: {cedar_type},"))
        .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },");
    let pschema = PolicySchema::parse(&schema_text).unwrap();
    let ns = Namespace::parse("payments").unwrap();
    let floor_text = r#"
@id("platform.floor-max-refund")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.classes.contains("financial_transaction") &&
    context.input.amount_usd.greaterThan(decimal("10000.0000"))
};
"#;
    let floor = PlatformFloor::load(&BundleSource {
        policies: floor_text,
        version: BundleVersion(floor_version),
        schema: &pschema,
        annotation_semantics: ANNOTATION_SEMANTICS,
    })
    .unwrap();
    let team_text = format!(
        r#"
@id("team.allow-up-to-limit")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {{
    context.input.amount_usd.lessThanOrEqual(decimal("{max_allowed_amount}"))
}};
"#
    );
    let team = TeamPolicy::load(
        ns,
        &BundleSource {
            policies: &team_text,
            version: BundleVersion(team_version),
            schema: &pschema,
            annotation_semantics: ANNOTATION_SEMANTICS,
        },
    )
    .unwrap();
    PolicyStore::new(TrustDomain::parse(domain).unwrap(), floor, [team]).unwrap()
}

fn call_req<'a>(
    schema: &'a CompiledSchema,
    trace: &'a TraceId,
    tree: &'a Txn,
    op_byte: u8,
    body: &'a [u8],
    units: u64,
) -> EngineCallRequest<'a> {
    let mut req = make_request(
        schema,
        trace,
        tree,
        SUB,
        TENANT,
        body,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        true,
    );
    req.estimated_budget_units = units;
    req.operation_id = OperationId::from_random([op_byte; 16]);
    req
}

#[test]
fn hot_policy_reload_preserves_live_budgets_behaviour_and_open_operations() {
    let schema = refund_schema();
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let tree = Txn::from_random([1; 16]);
    let clock = ManualClock::new(T0);

    // Tight budget (200 units total) so preserving reservations across reload is falsifiable.
    let policy = BudgetPolicy {
        unit_cap: 200,
        ..BudgetPolicy::default()
    };
    let shared = SharedEngine::new(DecisionEngine::new(
        store_with(&schema, "corp.example", 1, 1, "100.0000"),
        BudgetLedger::new(policy),
    ));

    // Call 1 ($50, 120 units) is allowed under v1 (limit $100) and stays open.
    let out1 = shared
        .evaluate_call(
            &call_req(&schema, &trace, &tree, 1, br#"{"amount_usd": 50.00}"#, 120),
            &mut NoOpAdvisor,
            &clock,
        )
        .unwrap();
    assert_eq!(out1.record.outcome, RecordedOutcome::Allow);
    assert_eq!(out1.record.floor_version, BundleVersion(1));

    let key = BudgetKey {
        tenant_id: TENANT.to_owned(),
        subject: Subject::parse(SUB).unwrap(),
        pod: None,
    };
    assert_eq!(
        shared.inspect(|e| e.budgets().total_used(&key)).unwrap(),
        120
    );

    // Hot-swap policy to v2 tightening limit from $100 to $25!
    let swap = shared
        .replace_policy_store(store_with(&schema, "corp.example", 2, 2, "25.0000"))
        .unwrap();
    assert_eq!(swap.previous_floor, BundleVersion(1));
    assert_eq!(swap.next_floor, BundleVersion(2));

    // Live budget reservation from Call 1 MUST still be charged (120 units).
    assert_eq!(
        shared.inspect(|e| e.budgets().total_used(&key)).unwrap(),
        120
    );

    // Call 2 ($50) is now DENIED immediately under v2 (limit $25).
    let out2 = shared
        .evaluate_call(
            &call_req(&schema, &trace, &tree, 2, br#"{"amount_usd": 50.00}"#, 10),
            &mut NoOpAdvisor,
            &clock,
        )
        .unwrap();
    assert_eq!(out2.record.outcome, RecordedOutcome::Deny);
    assert_eq!(out2.record.floor_version, BundleVersion(2));

    // Call 3 ($20, 100 units) passes v2 policy ($20 <= $25) BUT MUST BE BUDGET-DENIED
    // because Call 1's 120-unit reservation survived the hot policy swap (120 + 100 > 200)!
    let out3 = shared
        .evaluate_call(
            &call_req(&schema, &trace, &tree, 3, br#"{"amount_usd": 20.00}"#, 100),
            &mut NoOpAdvisor,
            &clock,
        )
        .unwrap();
    assert_eq!(out3.record.outcome, RecordedOutcome::BudgetExhausted);

    // Replay of Call 1's open operation ID MUST still be refused after policy swap.
    let replay = shared
        .evaluate_call(
            &call_req(&schema, &trace, &tree, 1, br#"{"amount_usd": 10.00}"#, 10),
            &mut NoOpAdvisor,
            &clock,
        )
        .unwrap();
    assert_eq!(replay.record.outcome, RecordedOutcome::Deny);
}

#[test]
fn hot_policy_reload_refuses_rollbacks_and_cross_domain_without_mutating_live_store() {
    let schema = refund_schema();
    let shared = SharedEngine::new(DecisionEngine::new(
        store_with(&schema, "corp.example", 3, 5, "100.0000"),
        BudgetLedger::new(BudgetPolicy::default()),
    ));

    // 1. Floor rollback (2 < 3) refused.
    assert_eq!(
        shared
            .replace_policy_store(store_with(&schema, "corp.example", 2, 5, "100.0000"))
            .unwrap_err(),
        PolicyReloadError::FloorRollback {
            current: 3,
            next: 2,
        }
    );

    // 2. Team policy rollback (4 < 5) refused even when floor advances.
    assert_eq!(
        shared
            .replace_policy_store(store_with(&schema, "corp.example", 4, 4, "100.0000"))
            .unwrap_err(),
        PolicyReloadError::TeamRollback {
            namespace: Namespace::parse("payments").unwrap(),
            current: 5,
            next: 4,
        }
    );

    // 3. Different trust domain refused even when versions advance.
    assert_eq!(
        shared
            .replace_policy_store(store_with(
                &schema,
                "other.tatarus.internal",
                9,
                9,
                "100.0000"
            ))
            .unwrap_err(),
        PolicyReloadError::TrustDomainMismatch
    );

    // Original store remains intact.
    assert_eq!(
        shared
            .inspect(|e| e.policy_store().floor_version())
            .unwrap(),
        BundleVersion(3)
    );
}

#[test]
fn hot_policy_reload_invalidates_in_flight_evaluation_started_under_stale_policy() {
    struct BlockingAdvisor {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }

    impl PolicyAdvisorPort for BlockingAdvisor {
        fn consult(&mut self, _: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
            self.entered.send(()).unwrap();
            self.release.recv_timeout(PATIENCE).unwrap();
            Ok(AdvisorVerdict::NoObjection)
        }
    }

    let schema = refund_schema();
    let shared = Arc::new(SharedEngine::new(
        DecisionEngine::new(
            store_with(&schema, "corp.example", 1, 1, "100.0000"),
            BudgetLedger::new(BudgetPolicy::default()),
        )
        .with_advisor(true),
    ));

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let worker_engine = Arc::clone(&shared);
    let worker = std::thread::spawn(move || {
        let schema = refund_schema();
        let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
        let tree = Txn::from_random([9; 16]);
        let mut advisor = BlockingAdvisor {
            entered: entered_tx,
            release: release_rx,
        };
        worker_engine
            .evaluate_call(
                &call_req(&schema, &trace, &tree, 9, br#"{"amount_usd": 50.00}"#, 10),
                &mut advisor,
                &ManualClock::new(T0),
            )
            .unwrap()
    });

    // Wait until the call has been judged under v1 ($50 allowed) and is waiting in advisor.
    entered_rx.recv_timeout(PATIENCE).unwrap();

    // Hot-swap policy to v2 while the call is in flight.
    shared
        .replace_policy_store(store_with(&schema, "corp.example", 2, 2, "10.0000"))
        .unwrap();

    // Release the advisor — commit MUST detect Arc<Rules> changed and deny fail-closed!
    release_tx.send(()).unwrap();
    let out = worker.join().unwrap();
    match out.decision {
        EngineDecision::Deny { refusal, .. } => {
            assert_eq!(refusal.reason, Reason::StaleBundle);
            assert_eq!(refusal.stage, Stage::Authorize);
        }
        EngineDecision::Allow(_)
        | EngineDecision::Hold { .. }
        | EngineDecision::BudgetDenied { .. }
        | EngineDecision::Outage { .. } => panic!(
            "stale in-flight permit must not commit after hot reload, got {:?}",
            out.record.outcome
        ),
    }
}
