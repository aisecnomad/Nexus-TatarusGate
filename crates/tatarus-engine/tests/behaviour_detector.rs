//! The fixed-threshold behaviour detector on the Engine's decision path
//! (`THR-050`, `OBS-144`, `OBS-145`): an otherwise-allowed call is denied once
//! its delegation tree breaks a threshold of the active profile, the deny
//! releases the budget reservation, counters advance on a deny, trees are
//! isolated from one another, and the per-tree state is bounded.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::time::Duration;

use support::{authority, build_policy_store, make_request, refund_schema, single_class};
use tatarus_behaviour_detector::{AnomalyKind, CallRecord, DEFAULT_PROFILE, Profile, ProfileError};
use tatarus_core::{
    ActionClass, Clock, Effect, GrantBound, GrantClause, GrantSelector, ManualClock, OperationId,
    Outcome, Reason, RouteId, Sha256Digest, Stage, Subject, ToolName, TraceId, TrustDomain, Txn,
    UnixMillis,
};
use tatarus_engine::{
    BehaviourMonitor, BehaviourMonitorError, BudgetKey, BudgetLedger, BudgetPolicy, DecisionEngine,
    EngineAllowed, EngineDecision, EvaluationOutput, MAX_TRACKED_TREES, NoOpAdvisor,
    RecordedOutcome, tree_identity,
};
use tatarus_registry::RouteBehaviour;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const UNITS: u64 = 100;

/// A profile with every threshold out of the way, so one test can lower one of them.
const OPEN: Profile = Profile {
    max_calls_per_tree: 10_000,
    max_calls_per_window: 10_000,
    frequency_window_ms: 10_000,
    max_consecutive_same_tool: 10_000,
    max_identical_calls: 10_000,
    max_concurrent_calls: 10_000,
};

fn engine_with(profile: Profile) -> DecisionEngine {
    let schema = refund_schema();
    DecisionEngine::new(
        build_policy_store(&schema),
        BudgetLedger::new(BudgetPolicy {
            unit_cap: u64::MAX,
            txn_call_cap: 10_000,
            window_secs: 60,
        }),
    )
    .with_behaviour_profile(profile)
    .unwrap()
}

fn key() -> BudgetKey {
    BudgetKey {
        tenant_id: "tenant-a".to_owned(),
        subject: Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
    }
}

fn txn(n: u64) -> Txn {
    Txn::parse(&format!("del-00000000-0000-4000-8000-{n:012x}")).unwrap()
}

fn op(n: u64) -> OperationId {
    OperationId::parse(&format!("op-00000000-0000-4000-8000-{n:012x}")).unwrap()
}

/// One small refund on `tree` with `args`, under operation `op_n`, optionally on a
/// tool other than the fixture's `issue_refund`.
fn call(
    engine: &mut DecisionEngine,
    tree: &Txn,
    args: &[u8],
    op_n: u64,
    tool: Option<&str>,
    now: UnixMillis,
) -> EvaluationOutput {
    let schema = refund_schema();
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let mut req = make_request(
        &schema,
        &trace,
        tree,
        "usr_0000000000000001",
        "tenant-a",
        args,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req.estimated_budget_units = UNITS;
    req.operation_id = op(op_n);
    if let Some(name) = tool {
        req.tool.name = ToolName::parse(name).unwrap();
        let (grant, registry) = authority::grant(
            tree,
            "usr_0000000000000001",
            now,
            &req.tool.classes,
            req.tool.effect,
            None,
            vec![GrantClause {
                selector: GrantSelector::Tool {
                    backend: req.tool.backend.clone(),
                    tool: req.tool.name.clone(),
                },
                argument: "amount_usd".to_owned(),
                bound: GrantBound::Unbounded,
            }],
        );
        req.registry = registry;
        req.task_grant = Some(grant);
    }
    engine.evaluate_call(&req, &mut NoOpAdvisor, now)
}

fn allowed(out: EvaluationOutput) -> Box<EngineAllowed> {
    assert_eq!(out.record.outcome, RecordedOutcome::Allow);
    assert_eq!(out.record.anomaly, None);
    let EngineDecision::Allow(allowed) = out.decision else {
        panic!("expected Allow");
    };
    allowed
}

/// Asserts a behaviour deny of `kind` with `reason`, returning the `Retry-After`.
fn denied_for(out: EvaluationOutput, kind: AnomalyKind, reason: Reason) -> Option<u32> {
    assert_eq!(out.record.outcome, RecordedOutcome::Deny);
    let anomaly = out
        .record
        .anomaly
        .expect("a behaviour deny records its anomaly");
    assert_eq!(anomaly.kind, kind);
    let EngineDecision::Deny {
        refusal,
        policy_denial,
    } = out.decision
    else {
        panic!("expected Deny");
    };
    assert!(policy_denial.is_none(), "Cedar did not decide this one");
    assert_eq!(refusal.reason, reason);
    assert_eq!(refusal.stage, Stage::Authorize);
    refusal.retry_after_secs
}

/// Allows one call and closes it at once, so only the lifetime counters move.
fn allow_and_close(engine: &mut DecisionEngine, tree: &Txn, args: &[u8], op_n: u64) {
    let a = allowed(call(engine, tree, args, op_n, None, T0));
    assert!(engine.close_operation(a.operation(), Outcome::Committed, Some(10)));
}

#[test]
fn the_step_budget_denies_the_call_after_max_calls_per_tree() {
    let mut engine = engine_with(Profile {
        max_calls_per_tree: 3,
        ..OPEN
    });
    let tree = txn(1);
    for n in 1..=3 {
        allow_and_close(&mut engine, &tree, br#"{"amount_usd": 5.00}"#, n);
    }
    let retry = denied_for(
        call(&mut engine, &tree, br#"{"amount_usd": 5.00}"#, 4, None, T0),
        AnomalyKind::StepBudgetExhausted,
        Reason::CallBudgetExhausted,
    );
    assert_eq!(retry, Some(1), "a throttle reason carries Retry-After");
    // Nothing more is reserved: the deny released what Gate 5c took.
    assert_eq!(engine.budgets().total_used(&key()), 30);
    assert_eq!(engine.budgets().txn_call_count("tenant-a", &tree), 3);
}

#[test]
fn the_frequency_cap_denies_within_the_window_and_allows_after_it_passes() {
    let mut engine = engine_with(Profile {
        max_calls_per_window: 2,
        frequency_window_ms: 10_000,
        ..OPEN
    });
    let clock = ManualClock::new(T0);
    let tree = txn(2);
    for n in 1..=2 {
        let a = allowed(call(
            &mut engine,
            &tree,
            br#"{"amount_usd": 5.00}"#,
            n,
            None,
            clock.now(),
        ));
        assert!(engine.close_operation(a.operation(), Outcome::Committed, None));
    }
    let retry = denied_for(
        call(
            &mut engine,
            &tree,
            br#"{"amount_usd": 5.00}"#,
            3,
            None,
            clock.now(),
        ),
        AnomalyKind::CallFrequencyExceeded,
        Reason::RateLimited,
    );
    assert_eq!(
        retry,
        Some(10),
        "Retry-After is the window, rounded up to seconds"
    );

    // Once every call of the burst is out of the window the tree may go on.
    clock.advance(Duration::from_millis(10_001));
    allowed(call(
        &mut engine,
        &tree,
        br#"{"amount_usd": 5.00}"#,
        4,
        None,
        clock.now(),
    ));
}

#[test]
fn the_same_tool_past_max_consecutive_is_denied_while_alternating_tools_are_not() {
    let mut engine = engine_with(Profile {
        max_consecutive_same_tool: 2,
        ..OPEN
    });

    // Three calls in a row to one tool: the third breaks the ceiling of two.
    let same = txn(3);
    allow_and_close(&mut engine, &same, br#"{"amount_usd": 1.00}"#, 1);
    allow_and_close(&mut engine, &same, br#"{"amount_usd": 2.00}"#, 2);
    let retry = denied_for(
        call(&mut engine, &same, br#"{"amount_usd": 3.00}"#, 3, None, T0),
        AnomalyKind::ToolRepetitionExceeded,
        Reason::PolicyDenied,
    );
    assert_eq!(retry, None, "a refusal carries no Retry-After");

    // Six calls alternating between two tools never repeat one more than once.
    let alternating = txn(4);
    for n in 1..=6_u64 {
        let tool = if n % 2 == 0 {
            Some("issue_credit")
        } else {
            None
        };
        let a = allowed(call(
            &mut engine,
            &alternating,
            br#"{"amount_usd": 1.00}"#,
            n,
            tool,
            T0,
        ));
        assert!(engine.close_operation(a.operation(), Outcome::Committed, Some(1)));
    }
}

#[test]
fn identical_tool_and_arguments_past_max_identical_calls_is_a_loop() {
    let mut engine = engine_with(Profile {
        max_identical_calls: 2,
        ..OPEN
    });

    let looping = txn(5);
    allow_and_close(&mut engine, &looping, br#"{"amount_usd": 7.00}"#, 1);
    allow_and_close(&mut engine, &looping, br#"{"amount_usd": 7.00}"#, 2);
    let retry = denied_for(
        call(
            &mut engine,
            &looping,
            br#"{"amount_usd": 7.00}"#,
            3,
            None,
            T0,
        ),
        AnomalyKind::LoopDetected,
        Reason::PolicyDenied,
    );
    assert_eq!(retry, None);

    // Different arguments on the same tool are different operations, not a loop.
    let varied = txn(6);
    allow_and_close(&mut engine, &varied, br#"{"amount_usd": 1.00}"#, 1);
    allow_and_close(&mut engine, &varied, br#"{"amount_usd": 2.00}"#, 2);
    allow_and_close(&mut engine, &varied, br#"{"amount_usd": 3.00}"#, 3);
    allow_and_close(&mut engine, &varied, br#"{"amount_usd": 4.00}"#, 4);
}

#[test]
fn the_signature_canonicalises_arguments_so_spelling_cannot_hide_a_loop() {
    let mut engine = engine_with(Profile {
        max_identical_calls: 2,
        ..OPEN
    });
    let tree = txn(7);
    // Three spellings of one canonical JSON value.
    allow_and_close(&mut engine, &tree, br#"{"amount_usd": 7.00}"#, 1);
    allow_and_close(&mut engine, &tree, br#"{"amount_usd":7.0}"#, 2);
    denied_for(
        call(&mut engine, &tree, br#"{ "amount_usd" : 7 }"#, 3, None, T0),
        AnomalyKind::LoopDetected,
        Reason::PolicyDenied,
    );
}

#[test]
fn max_concurrent_calls_in_flight_denies_the_next_until_close_operation_releases_one() {
    let mut engine = engine_with(Profile {
        max_concurrent_calls: 2,
        ..OPEN
    });
    let tree = txn(8);
    let first = allowed(call(
        &mut engine,
        &tree,
        br#"{"amount_usd": 1.00}"#,
        1,
        None,
        T0,
    ));
    let _second = allowed(call(
        &mut engine,
        &tree,
        br#"{"amount_usd": 2.00}"#,
        2,
        None,
        T0,
    ));
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 2);

    let retry = denied_for(
        call(&mut engine, &tree, br#"{"amount_usd": 3.00}"#, 3, None, T0),
        AnomalyKind::ConcurrencyExceeded,
        Reason::RateLimited,
    );
    assert_eq!(retry, Some(1));
    // The deny released its reservation: only the two in-flight calls hold units.
    assert_eq!(engine.budgets().total_used(&key()), 2 * UNITS);

    // Closing one in-flight call frees one slot.
    assert!(engine.close_operation(first.operation(), Outcome::Committed, Some(10)));
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 1);
    allowed(call(
        &mut engine,
        &tree,
        br#"{"amount_usd": 4.00}"#,
        4,
        None,
        T0,
    ));
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 2);
}

#[test]
fn settle_call_and_release_rejected_call_also_end_the_in_flight_call() {
    let mut engine = engine_with(OPEN);
    let tree = txn(9);
    let a = allowed(call(
        &mut engine,
        &tree,
        br#"{"amount_usd": 1.00}"#,
        1,
        None,
        T0,
    ));
    let b = allowed(call(
        &mut engine,
        &tree,
        br#"{"amount_usd": 2.00}"#,
        2,
        None,
        T0,
    ));
    let c = allowed(call(
        &mut engine,
        &tree,
        br#"{"amount_usd": 3.00}"#,
        3,
        None,
        T0,
    ));
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 3);

    assert!(engine.settle_call(a.reservation(), 10));
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 2);
    assert!(engine.release_rejected_call(b.reservation()));
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 1);

    // A refused settlement (zero units on a non-zero reservation) keeps the call open.
    assert!(!engine.settle_call(c.reservation(), 0));
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 1);
    // An unknown outcome without usage keeps it open too.
    assert!(engine.close_operation(c.operation(), Outcome::Unknown, None));
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 1);
    assert!(engine.close_operation(c.operation(), Outcome::Rejected, None));
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 0);

    // Closing again changes nothing: the count never goes below the open calls.
    assert!(!engine.close_operation(c.operation(), Outcome::Rejected, None));
    assert!(!engine.release_rejected_call(a.reservation()));
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 0);
}

#[test]
fn a_denied_call_still_advances_the_counters_so_a_retry_storm_cannot_reset_the_detector() {
    let mut engine = engine_with(Profile {
        max_calls_per_window: 2,
        frequency_window_ms: 10_000,
        ..OPEN
    });
    let clock = ManualClock::new(T0);
    let tree = txn(10);
    for n in 1..=2 {
        let a = allowed(call(
            &mut engine,
            &tree,
            br#"{"amount_usd": 5.00}"#,
            n,
            None,
            clock.now(),
        ));
        assert!(engine.close_operation(a.operation(), Outcome::Committed, None));
    }
    // A storm of retries inside the window: every one is denied and every one is counted.
    for n in 3..=7 {
        denied_for(
            call(
                &mut engine,
                &tree,
                br#"{"amount_usd": 5.00}"#,
                n,
                None,
                clock.now(),
            ),
            AnomalyKind::CallFrequencyExceeded,
            Reason::RateLimited,
        );
    }
    let counters = engine.behaviour().counters(&tree).unwrap();
    assert_eq!(counters.recent_timestamps.len(), 7);
    assert_eq!(
        counters.total_calls, 2,
        "only passes count toward the step budget"
    );

    // Nine seconds on, the two allowed calls alone would be out of the way of a
    // cap of two, but the denied retries are still in the window: still denied.
    clock.advance(Duration::from_secs(9));
    denied_for(
        call(
            &mut engine,
            &tree,
            br#"{"amount_usd": 5.00}"#,
            8,
            None,
            clock.now(),
        ),
        AnomalyKind::CallFrequencyExceeded,
        Reason::RateLimited,
    );
    // Only the two allowed calls were charged (settled at their estimate); no denied
    // call left a reservation behind.
    assert_eq!(engine.budgets().total_used(&key()), 2 * UNITS);
}

#[test]
fn trees_are_isolated_so_one_trees_burst_does_not_deny_another() {
    let mut engine = engine_with(Profile {
        max_calls_per_tree: 2,
        ..OPEN
    });
    let noisy = txn(11);
    let quiet = txn(12);
    allow_and_close(&mut engine, &noisy, br#"{"amount_usd": 1.00}"#, 1);
    allow_and_close(&mut engine, &noisy, br#"{"amount_usd": 2.00}"#, 2);
    denied_for(
        call(&mut engine, &noisy, br#"{"amount_usd": 3.00}"#, 3, None, T0),
        AnomalyKind::StepBudgetExhausted,
        Reason::CallBudgetExhausted,
    );
    // The same identity and tool on another tree starts from zero.
    allow_and_close(&mut engine, &quiet, br#"{"amount_usd": 1.00}"#, 4);
    allow_and_close(&mut engine, &quiet, br#"{"amount_usd": 2.00}"#, 5);
    assert_eq!(engine.behaviour().counters(&noisy).unwrap().total_calls, 2);
    assert_eq!(engine.behaviour().counters(&quiet).unwrap().total_calls, 2);
}

#[test]
fn the_tracked_tree_bound_evicts_the_least_recently_seen_tree_in_the_engine() {
    let monitor = BehaviourMonitor::with_bounds(OPEN, 3, Duration::from_secs(60)).unwrap();
    let schema = refund_schema();
    let mut engine = DecisionEngine::new(
        build_policy_store(&schema),
        BudgetLedger::new(BudgetPolicy {
            unit_cap: u64::MAX,
            txn_call_cap: 10_000,
            window_secs: 60,
        }),
    )
    .with_behaviour_monitor(monitor);
    assert_eq!(engine.behaviour().max_trees(), 3);

    for n in 1..=3 {
        allow_and_close(&mut engine, &txn(n), br#"{"amount_usd": 1.00}"#, n);
    }
    assert_eq!(engine.behaviour().tracked_trees(), 3);
    // Tree 1 is touched again, so tree 2 is now the least recent.
    allow_and_close(&mut engine, &txn(1), br#"{"amount_usd": 2.00}"#, 4);
    allow_and_close(&mut engine, &txn(4), br#"{"amount_usd": 1.00}"#, 5);
    assert_eq!(engine.behaviour().tracked_trees(), 3);
    assert!(
        engine.behaviour().counters(&txn(2)).is_none(),
        "LRU evicted"
    );
    assert!(engine.behaviour().counters(&txn(1)).is_some());
    assert!(engine.behaviour().counters(&txn(3)).is_some());
    assert!(engine.behaviour().counters(&txn(4)).is_some());
}

#[test]
fn the_full_bound_evicts_the_oldest_at_65_537_trees() {
    let mut monitor = BehaviourMonitor::new(DEFAULT_PROFILE).unwrap();
    assert_eq!(monitor.max_trees(), MAX_TRACKED_TREES);
    let td = TrustDomain::parse("corp.example").unwrap();
    let tool = ToolName::parse("issue_refund").unwrap();
    let clock = ManualClock::new(T0);
    let total = u64::try_from(MAX_TRACKED_TREES).unwrap() + 1;
    for n in 1..=total {
        let tree = txn(n);
        let record = CallRecord {
            tree_id: tree_identity(&td, &tree).unwrap(),
            backend: None,
            tool_name: tool.clone(),
            call_signature: Sha256Digest::from_bytes([1; 32]),
        };
        assert!(monitor.check(&tree, &record, &clock).is_pass());
        assert!(monitor.tracked_trees() <= MAX_TRACKED_TREES);
    }
    assert_eq!(monitor.tracked_trees(), MAX_TRACKED_TREES);
    assert!(
        monitor.counters(&txn(1)).is_none(),
        "the oldest tree is gone"
    );
    assert!(monitor.counters(&txn(2)).is_some());
    assert!(monitor.counters(&txn(total)).is_some());
}

#[test]
fn an_idle_tree_is_forgotten_on_the_next_access() {
    let monitor = BehaviourMonitor::with_bounds(OPEN, 100, Duration::from_secs(60)).unwrap();
    let schema = refund_schema();
    let mut engine = DecisionEngine::new(
        build_policy_store(&schema),
        BudgetLedger::new(BudgetPolicy {
            unit_cap: u64::MAX,
            txn_call_cap: 10_000,
            window_secs: 60,
        }),
    )
    .with_behaviour_monitor(monitor);
    let clock = ManualClock::new(T0);
    let idle = txn(20);
    let a = allowed(call(
        &mut engine,
        &idle,
        br#"{"amount_usd": 1.00}"#,
        1,
        None,
        clock.now(),
    ));
    assert!(engine.close_operation(a.operation(), Outcome::Committed, None));
    clock.advance(Duration::from_secs(60));
    let fresh = txn(21);
    let b = allowed(call(
        &mut engine,
        &fresh,
        br#"{"amount_usd": 1.00}"#,
        2,
        None,
        clock.now(),
    ));
    assert!(engine.close_operation(b.operation(), Outcome::Committed, None));
    assert!(engine.behaviour().counters(&idle).is_none());
    assert_eq!(engine.behaviour().tracked_trees(), 1);
}

#[test]
fn an_invalid_profile_is_refused_at_construction() {
    let schema = refund_schema();
    let zero_budget = Profile {
        max_calls_per_tree: 0,
        ..DEFAULT_PROFILE
    };
    let err = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default())
        .with_behaviour_profile(zero_budget.clone())
        .err()
        .expect("a zero step budget is refused");
    assert_eq!(
        err,
        BehaviourMonitorError::Profile(ProfileError::ZeroStepBudget(0))
    );
    assert!(BehaviourMonitor::new(zero_budget).is_err());

    let short_window = Profile {
        frequency_window_ms: 999,
        ..DEFAULT_PROFILE
    };
    assert_eq!(
        BehaviourMonitor::new(short_window).err(),
        Some(BehaviourMonitorError::Profile(
            ProfileError::WindowTooShort(999)
        ))
    );
}

#[test]
fn the_detector_is_on_by_default_with_the_default_profile() {
    let schema = refund_schema();
    let mut engine = DecisionEngine::new(
        build_policy_store(&schema),
        BudgetLedger::new(BudgetPolicy {
            unit_cap: u64::MAX,
            txn_call_cap: 10_000,
            window_secs: 60,
        }),
    );
    assert_eq!(engine.behaviour().profile(), &DEFAULT_PROFILE);
    let tree = txn(30);
    // The default allows three identical calls and denies the fourth as a loop.
    for n in 1..=3 {
        allow_and_close(&mut engine, &tree, br#"{"amount_usd": 9.00}"#, n);
    }
    denied_for(
        call(&mut engine, &tree, br#"{"amount_usd": 9.00}"#, 4, None, T0),
        AnomalyKind::LoopDetected,
        Reason::PolicyDenied,
    );
}

#[test]
fn a_held_or_policy_denied_call_never_reaches_the_detector() {
    let mut engine = engine_with(Profile {
        max_calls_per_tree: 1,
        ..OPEN
    });
    let tree = txn(31);
    // Over the floor: Cedar denies before the detector sees the call.
    let out = call(
        &mut engine,
        &tree,
        br#"{"amount_usd": 25000.00}"#,
        1,
        None,
        T0,
    );
    assert_eq!(out.record.outcome, RecordedOutcome::Deny);
    assert_eq!(out.record.anomaly, None);
    // Over the team rule: held for approval, not dispatched, not counted.
    let out = call(
        &mut engine,
        &tree,
        br#"{"amount_usd": 2500.00}"#,
        2,
        None,
        T0,
    );
    assert_eq!(out.record.outcome, RecordedOutcome::Hold);
    assert!(engine.behaviour().counters(&tree).is_none());
    // The one call the step budget allows is still available.
    allow_and_close(&mut engine, &tree, br#"{"amount_usd": 1.00}"#, 3);
}

#[test]
fn evicting_history_never_resets_open_call_limits() {
    let profile = Profile {
        max_concurrent_calls: 1,
        ..OPEN
    };
    let monitor =
        BehaviourMonitor::with_bounds(profile.clone(), 1, Duration::from_secs(60)).unwrap();
    let mut engine = engine_with(profile).with_behaviour_monitor(monitor);
    let tree = txn(55);
    let args = br#"{"amount_usd": 1.00}"#;
    let first = allowed(call(&mut engine, &tree, args, 1, None, T0));
    allow_and_close(&mut engine, &txn(56), args, 2);
    assert!(engine.behaviour().counters(&tree).is_none());
    for (id, time) in [(3, T0), (4, T0.plus(Duration::from_secs(61)))] {
        denied_for(
            call(&mut engine, &tree, args, id, None, time),
            AnomalyKind::ConcurrencyExceeded,
            Reason::RateLimited,
        );
        assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 1);
        assert!(
            engine
                .budgets()
                .reserved_units(first.reservation())
                .is_some()
        );
    }
    assert!(engine.close_operation(first.operation(), Outcome::Committed, Some(10)));
    let next = allowed(call(
        &mut engine,
        &tree,
        args,
        5,
        None,
        T0.plus(Duration::from_secs(62)),
    ));
    assert!(engine.release_rejected_call(next.reservation()));
}

#[test]
fn grant_denial_keeps_attempt_history_and_releases_the_slot_and_budget() {
    let mut engine = engine_with(Profile {
        max_concurrent_calls: 1,
        ..OPEN
    });
    engine.set_require_task_grants(true);
    let tree = txn(57);
    // Reuse the same signed grant and Registry snapshot for both evaluations.
    let schema = refund_schema();
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let req = make_request(
        &schema,
        &trace,
        &tree,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 1.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    let denied = engine.evaluate_call(&req, &mut NoOpAdvisor, T0);

    let EngineDecision::Deny {
        refusal,
        policy_denial,
    } = denied.decision
    else {
        panic!("expected task-grant denial");
    };
    assert_eq!(refusal.reason, Reason::PolicyDenied);
    assert_eq!(refusal.stage, Stage::Authorize);
    assert!(policy_denial.is_none());
    assert_eq!(denied.record.outcome, RecordedOutcome::Deny);
    assert_eq!(denied.record.anomaly, None);
    assert!(denied.record.input_digest.is_some());
    let counters = engine.behaviour().counters(&tree).unwrap();
    assert_eq!(counters.total_calls, 1);
    assert_eq!(counters.in_flight, 0);
    assert_eq!(engine.budgets().total_used(&key()), 0);
    assert_eq!(engine.budgets().txn_call_count("tenant-a", &tree), 0);
    assert!(!engine.close_operation(&req.operation_id, Outcome::NotSent, None));

    // No operation was opened. The same ID and sole slot are still available.
    engine.set_require_task_grants(false);
    let retry = engine.evaluate_call(&req, &mut NoOpAdvisor, T0);
    assert_eq!(denied.record.input_digest, retry.record.input_digest);
    let accepted = allowed(retry);
    assert_eq!(
        denied.record.task_grant_digest,
        accepted.task_grant_digest()
    );
    assert_eq!(engine.behaviour().counters(&tree).unwrap().in_flight, 1);
    assert!(engine.close_operation(accepted.operation(), Outcome::NotSent, None));
    assert_eq!(engine.budgets().total_used(&key()), 0);
}

/// A call that arrived on a route of the signed Registry. `batched` calls the
/// route's eligible read; otherwise the call is an ordinary refund.
fn routed_call(
    engine: &mut DecisionEngine,
    tree: &Txn,
    route: Option<&RouteId>,
    behaviour: RouteBehaviour,
    batched: bool,
    op_n: u64,
) -> EvaluationOutput {
    let schema = refund_schema();
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let mut req = make_request(
        &schema,
        &trace,
        tree,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 7.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req.estimated_budget_units = UNITS;
    req.operation_id = op(op_n);
    let (grant, registry) = authority::routed(tree, "usr_0000000000000001", T0, behaviour, batched);
    req.registry = registry;
    req.task_grant = Some(grant);
    req.route = route;
    if batched {
        let classes = single_class(ActionClass::InternalRecord);
        req.tool.classes = classes.clone();
        req.tool.effect = Effect::ReadOnly;
        req.target.classes = classes;
        req.target.effect = Effect::ReadOnly;
    }
    engine.evaluate_call(&req, &mut NoOpAdvisor, T0)
}

/// How many identical calls pass before the loop detector stops the next one.
fn identical_calls_allowed(
    engine: &mut DecisionEngine,
    tree: &Txn,
    behaviour: RouteBehaviour,
    batched: bool,
) -> u64 {
    for n in 1..=20 {
        let out = routed_call(
            engine,
            tree,
            Some(&authority::route_id()),
            behaviour,
            batched,
            n,
        );
        if let EngineDecision::Allow(allowed) = out.decision {
            assert!(engine.close_operation(allowed.operation(), Outcome::Committed, Some(10)));
            continue;
        }
        denied_for(out, AnomalyKind::LoopDetected, Reason::PolicyDenied);
        return n.saturating_sub(1);
    }
    panic!("twenty identical calls passed");
}

fn default_engine() -> DecisionEngine {
    let schema = refund_schema();
    DecisionEngine::new(
        build_policy_store(&schema),
        BudgetLedger::new(BudgetPolicy {
            unit_cap: u64::MAX,
            txn_call_cap: 10_000,
            window_secs: 60,
        }),
    )
}

#[test]
fn a_signed_route_raises_a_limit_only_for_an_opted_in_read() {
    let looser = RouteBehaviour {
        max_consecutive_same_tool: Some(20),
        max_identical_calls: Some(8),
        ..RouteBehaviour::default()
    };
    let mut engine = default_engine();
    assert_eq!(
        identical_calls_allowed(&mut engine, &txn(40), looser, true),
        8
    );
    // The same numbers leave a write on the default profile: three.
    assert_eq!(
        identical_calls_allowed(&mut engine, &txn(41), looser, false),
        3
    );
}

#[test]
fn a_signed_route_lowers_a_limit_for_any_call() {
    let stricter = RouteBehaviour {
        max_identical_calls: Some(1),
        ..RouteBehaviour::default()
    };
    let mut engine = default_engine();
    assert_eq!(
        identical_calls_allowed(&mut engine, &txn(42), stricter, false),
        1
    );
    assert_eq!(
        identical_calls_allowed(&mut engine, &txn(43), stricter, true),
        1
    );
    // A profile the operator gave the Engine stays the ceiling.
    let mut custom = engine_with(Profile {
        max_identical_calls: 2,
        ..OPEN
    });
    let looser = RouteBehaviour {
        max_identical_calls: Some(9),
        ..RouteBehaviour::default()
    };
    assert_eq!(
        identical_calls_allowed(&mut custom, &txn(44), looser, true),
        2
    );
}

#[test]
fn a_route_the_signed_registry_does_not_hold_is_refused() {
    let mut engine = default_engine();
    let unknown = RouteId::parse("another-route").unwrap();
    let behaviour = RouteBehaviour {
        max_identical_calls: Some(9),
        ..RouteBehaviour::default()
    };
    let out = routed_call(&mut engine, &txn(45), Some(&unknown), behaviour, false, 1);
    let EngineDecision::Deny { refusal, .. } = out.decision else {
        panic!("expected a refusal");
    };
    assert_eq!(refusal.reason, Reason::PolicyError);
    assert!(engine.behaviour().counters(&txn(45)).is_none());
}

#[test]
fn a_gateway_call_naming_no_route_is_refused_when_the_registry_routes_to_the_backend() {
    // Omitting the route must not drop a signed tightening: the fixture
    // Registry holds a route to this backend, and the request is a gateway
    // call, so `route: None` is refused before any counter is touched.
    let mut engine = default_engine();
    let behaviour = RouteBehaviour {
        max_identical_calls: Some(1),
        ..RouteBehaviour::default()
    };
    let out = routed_call(&mut engine, &txn(46), None, behaviour, false, 1);
    let EngineDecision::Deny { refusal, .. } = out.decision else {
        panic!("expected a refusal");
    };
    assert_eq!(refusal.reason, Reason::PolicyError);
    assert!(engine.behaviour().counters(&txn(46)).is_none());
}
