//! Reservation handles are unpredictable capabilities bound to their owner, and a node
//! that does not know the cluster size admits nothing while the shared store is down, and
//! says so as an outage (`TG-AUD-094`, `DEP-154`, `LIFE-147`, `MED-166`, `MED-167`,
//! `AG-AUD-013`).
//!
//! The owner of a reservation is the whole [`BudgetKey`] it was reserved under: tenant,
//! subject and pod. The Engine hands it back in `EngineAllowed::owner`. A handle presented
//! for any other key gets exactly the answer a handle that was never minted gets, and
//! changes nothing.
//!
//! The refusal paths of a failed or colliding random source cannot be reached through the
//! public API, whose only source is the real one; they are pinned by the unit tests in
//! `src/budget.rs`, and the reason, status, delay and recorded outcome of that refusal by
//! the mapping test here.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::collections::BTreeSet;

use proptest::prelude::*;
use support::{build_policy_store, make_request, refund_schema, single_class};
use tatarus_core::{
    ActionClass, Effect, OperationId, Outcome, PodUid, Reason, ReasonKind, Stage, Subject, TraceId,
    Txn, UnixMillis,
};
use tatarus_engine::{
    BudgetDenyReason, BudgetKey, BudgetLedger, BudgetPolicy, DecisionEngine, EngineAllowed,
    EngineDecision, EvaluationOutput, NoOpAdvisor, OutageShare, RecordedOutcome,
    StreamBudgetVerdict,
};
use tatarus_pep::{EchoedTag, EngineAnswer, Reservation};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const UNITS: u64 = 100;
const DEGRADED_UNKNOWN_SIZE: OutageShare = OutageShare {
    valkey_down: true,
    cluster_nodes: 0,
};

fn key(tenant: &str, subject: &str, pod: Option<&str>) -> BudgetKey {
    BudgetKey {
        tenant_id: tenant.to_owned(),
        subject: Subject::parse(subject).unwrap(),
        pod: pod.map(|p| PodUid::parse(p).unwrap()),
    }
}

/// The key the Engine fixture reserves under: `make_request` sets this tenant and subject
/// and no pod.
fn owner() -> BudgetKey {
    key("tenant-a", "usr_0000000000000001", None)
}

/// An owner and a key that shares part of it but is not it: another subject in the same
/// tenant, the same subject in another tenant, a pod of the owner, the owner's identity
/// scope for a pod reservation, and a sibling pod.
fn owner_and_stranger_pairs() -> Vec<(BudgetKey, BudgetKey)> {
    let ident = owner();
    let pod_a = key("tenant-a", "usr_0000000000000001", Some("pod-a"));
    let pod_b = key("tenant-a", "usr_0000000000000001", Some("pod-b"));
    vec![
        (ident.clone(), key("tenant-a", "usr_0000000000000002", None)),
        (ident.clone(), key("tenant-b", "usr_0000000000000001", None)),
        (ident.clone(), pod_a.clone()),
        (pod_a.clone(), ident),
        (pod_a, pod_b),
    ]
}

fn strangers_of_owner() -> Vec<BudgetKey> {
    owner_and_stranger_pairs()
        .into_iter()
        .filter(|(o, _)| *o == owner())
        .map(|(_, s)| s)
        .collect()
}

fn txn(n: u8) -> Txn {
    Txn::parse(&format!("del-00000000-0000-4000-8000-0000000009{n:02x}")).unwrap()
}

fn ledger() -> BudgetLedger {
    BudgetLedger::new(BudgetPolicy {
        unit_cap: 1_000,
        txn_call_cap: 10_000,
        window_secs: 60,
    })
}

/// Everything a refused call could have changed, as the ledger shows it to a caller.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    used: Vec<u64>,
    calls: Vec<u64>,
    held: Vec<Option<u64>>,
}

fn seen(l: &BudgetLedger, live: &[(BudgetKey, Reservation)]) -> Seen {
    let mut keys = vec![
        owner(),
        key("tenant-a", "usr_0000000000000002", None),
        key("tenant-b", "usr_0000000000000001", None),
        key("tenant-b", "usr_0000000000000002", None),
        key("tenant-a", "usr_0000000000000001", Some("pod-a")),
        key("tenant-a", "usr_0000000000000001", Some("pod-b")),
    ];
    keys.extend(live.iter().map(|(k, _)| k.clone()));
    let mut calls = Vec::new();
    for tenant in ["tenant-a", "tenant-b"] {
        for n in 0..4 {
            calls.push(l.txn_call_count(tenant, &txn(n)));
        }
    }
    Seen {
        used: keys.iter().map(|k| l.total_used(k)).collect(),
        calls,
        held: live.iter().map(|(k, r)| l.reserved_units(k, *r)).collect(),
    }
}

const fn unknown_stream_answer(consumed: u64) -> StreamBudgetVerdict {
    StreamBudgetVerdict::Cut { consumed, cap: 0 }
}

// ---- handles -----------------------------------------------------------------------

#[test]
fn handles_are_distinct_nonzero_and_never_a_neighbour_of_the_previous_one() {
    let mut l = ledger();
    let k = owner();
    let handles: Vec<u64> = (0..256)
        .map(|_| {
            l.reserve(&k, &txn(1), 0, OutageShare::CONNECTED, T0)
                .unwrap()
                .0
        })
        .collect();
    assert!(handles.iter().all(|&h| h != 0), "a handle is zero");
    assert_eq!(
        handles.iter().collect::<BTreeSet<_>>().len(),
        handles.len(),
        "two live reservations share a handle"
    );
    let mut strides = BTreeSet::new();
    for pair in handles.windows(2) {
        let &[prev, next] = pair else {
            panic!("windows(2) yields pairs");
        };
        assert_ne!(next, prev.wrapping_add(1), "{next:#x} follows {prev:#x}");
        assert_ne!(next, prev.wrapping_sub(1), "{next:#x} precedes {prev:#x}");
        strides.insert(next.wrapping_sub(prev));
    }
    // A counter with any fixed stride has one difference for every pair.
    assert!(strides.len() > 1, "handles advance by a fixed stride");
    // Every handle names its own live reservation.
    for h in &handles {
        assert_eq!(l.reserved_units(&k, Reservation(*h)), Some(0));
    }
}

/// A handle carries 64 random bits: across 256 handles every bit is seen both set and
/// clear. A source with fewer random bits, or a bit that never changes, fails this; a
/// 64-bit random source fails it with probability at most `64 * 2^-255`.
#[test]
fn every_bit_of_a_handle_is_seen_both_set_and_clear() {
    let mut l = ledger();
    let k = owner();
    let (mut set, mut clear) = (0_u64, 0_u64);
    for _ in 0..256 {
        let handle = l
            .reserve(&k, &txn(1), 0, OutageShare::CONNECTED, T0)
            .unwrap()
            .0;
        set |= handle;
        clear |= !handle;
    }
    assert_eq!(set, u64::MAX, "bits never set: {:#018x}", !set);
    assert_eq!(clear, u64::MAX, "bits never clear: {:#018x}", !clear);
}

#[test]
fn a_fresh_ledger_does_not_start_from_a_known_handle() {
    let k = owner();
    let firsts: BTreeSet<u64> = (0..8)
        .map(|_| {
            ledger()
                .reserve(&k, &txn(1), 0, OutageShare::CONNECTED, T0)
                .unwrap()
                .0
        })
        .collect();
    assert_eq!(
        firsts.len(),
        8,
        "fresh ledgers hand out the same first handle"
    );
    assert!(!firsts.contains(&1), "a fresh ledger starts at handle 1");
}

#[test]
fn a_guessed_neighbour_of_a_live_handle_is_not_live() {
    let mut l = ledger();
    let a = owner();
    let b = key("tenant-b", "usr_0000000000000002", None);
    let mine = l
        .reserve(&a, &txn(1), 1, OutageShare::CONNECTED, T0)
        .unwrap();
    let theirs = l
        .reserve(&b, &txn(2), UNITS, OutageShare::CONNECTED, T0)
        .unwrap();
    let live = [(a.clone(), mine), (b.clone(), theirs)];
    let before = seen(&l, &live);

    for (_, handle) in &live {
        for guess in [handle.0.wrapping_add(1), handle.0.wrapping_sub(1)] {
            let guess = Reservation(guess);
            for k in [&a, &b] {
                assert_eq!(l.reserved_units(k, guess), None, "{guess:?} is live");
                assert_eq!(
                    l.check_stream_usage(k, guess, 5, OutageShare::CONNECTED),
                    unknown_stream_answer(5)
                );
                assert!(!l.release(k, guess), "{guess:?} was released");
                assert!(!l.settle(k, guess, 1), "{guess:?} was settled");
            }
        }
    }
    assert_eq!(seen(&l, &live), before);
    assert!(l.settle(&b, theirs, 40));
    assert_eq!(l.total_used(&b), 40);
}

#[test]
fn a_forged_handle_is_refused_by_release_settle_and_stream_check_without_state_change() {
    let mut l = ledger();
    let k = owner();
    let live = l
        .reserve(&k, &txn(1), UNITS, OutageShare::CONNECTED, T0)
        .unwrap();
    let random = u64::from_be_bytes(tatarus_crypto::random::random_array::<8>().unwrap());
    let forged: Vec<Reservation> = [0, 1, 2, u64::MAX, random, live.0 ^ (1 << 63)]
        .into_iter()
        .filter(|h| *h != live.0)
        .map(Reservation)
        .collect();
    let before = seen(&l, &[(k.clone(), live)]);

    for f in forged {
        assert_eq!(l.reserved_units(&k, f), None);
        assert_eq!(
            l.check_stream_usage(&k, f, 7, OutageShare::CONNECTED),
            unknown_stream_answer(7)
        );
        assert!(!l.release(&k, f), "{f:?} was released");
        for units in [0, 1, UNITS] {
            assert!(!l.settle(&k, f, units), "{f:?} was settled at {units}");
        }
        assert_eq!(seen(&l, &[(k.clone(), live)]), before);
    }
    assert!(l.settle(&k, live, 60));
    assert_eq!(l.total_used(&k), 60);
}

// ---- owner binding in the ledger ----------------------------------------------------

#[test]
fn a_handle_presented_for_another_owner_is_answered_like_an_unknown_handle() {
    for (own, stranger) in owner_and_stranger_pairs() {
        let mut l = ledger();
        let r = l
            .reserve(&own, &txn(1), UNITS, OutageShare::CONNECTED, T0)
            .unwrap();
        // Only `r` is live, so any other value is a handle that was never minted.
        let unknown = Reservation(r.0 ^ 1);
        let live = [(own.clone(), r)];
        let before = seen(&l, &live);
        let ctx = format!("owner {own:?}, stranger {stranger:?}");

        assert_eq!(l.reserved_units(&stranger, r), None, "{ctx}");
        assert_eq!(
            l.reserved_units(&stranger, r),
            l.reserved_units(&stranger, unknown),
            "{ctx}"
        );
        for consumed in [0, 7, UNITS] {
            assert_eq!(
                l.check_stream_usage(&stranger, r, consumed, OutageShare::CONNECTED),
                unknown_stream_answer(consumed),
                "{ctx}"
            );
            assert_eq!(
                l.check_stream_usage(&stranger, r, consumed, OutageShare::CONNECTED),
                l.check_stream_usage(&stranger, unknown, consumed, OutageShare::CONNECTED),
                "{ctx}"
            );
        }
        assert!(!l.release(&stranger, r), "{ctx}");
        assert!(!l.release(&stranger, unknown), "{ctx}");
        for units in [0, 1, UNITS, 10_000] {
            assert!(!l.settle(&stranger, r, units), "{ctx}: settled at {units}");
            assert!(!l.settle(&stranger, unknown, units), "{ctx}");
        }
        assert_eq!(seen(&l, &live), before, "{ctx}");

        // The owner's reservation is untouched, and the owner can still use it.
        assert_eq!(l.reserved_units(&own, r), Some(UNITS), "{ctx}");
        assert_eq!(
            l.check_stream_usage(&own, r, 7, OutageShare::CONNECTED),
            StreamBudgetVerdict::Continue,
            "{ctx}"
        );
        assert!(l.settle(&own, r, 60), "{ctx}");
        assert_eq!(l.total_used(&own), 60, "{ctx}");
        assert_eq!(l.reserved_units(&own, r), None, "{ctx}");
    }
}

#[test]
fn a_stranger_cannot_release_a_reservation_the_owner_then_releases() {
    for (own, stranger) in owner_and_stranger_pairs() {
        let mut l = ledger();
        let r = l
            .reserve(&own, &txn(1), UNITS, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(!l.release(&stranger, r));
        assert_eq!(l.total_used(&own), UNITS);
        assert_eq!(l.txn_call_count(&own.tenant_id, &txn(1)), 1);
        assert!(l.release(&own, r));
        assert_eq!(l.total_used(&own), 0);
        assert_eq!(l.txn_call_count(&own.tenant_id, &txn(1)), 0);
        assert!(!l.release(&own, r), "release is idempotent");
    }
}

// ---- owner binding in the Engine ------------------------------------------------------

const OP_A: &str = "op-00000000-0000-4000-8000-0000000009a1";
const OP_UNKNOWN: &str = "op-00000000-0000-4000-8000-0000000009ff";

fn engine() -> DecisionEngine {
    let schema = refund_schema();
    DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default())
}

/// Evaluates the owner's refund call for `operation` in delegation tree `txn(tree)`.
fn evaluate(
    engine: &mut DecisionEngine,
    operation: &str,
    tree: u8,
    units: u64,
) -> EvaluationOutput {
    evaluate_from(engine, operation, tree, units, None, OutageShare::CONNECTED)
}

/// [`evaluate`] for the owner's subject calling from `pod`, on a node whose view of the
/// shared store is `outage`.
fn evaluate_from(
    engine: &mut DecisionEngine,
    operation: &str,
    tree: u8,
    units: u64,
    pod: Option<&str>,
    outage: OutageShare,
) -> EvaluationOutput {
    let schema = refund_schema();
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = txn(tree);
    let mut req = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req.estimated_budget_units = units;
    req.operation_id = OperationId::parse(operation).unwrap();
    req.pod = pod.map(|p| PodUid::parse(p).unwrap());
    req.outage_share = outage;
    engine.evaluate_call(&req, &mut NoOpAdvisor, T0)
}

fn allow(engine: &mut DecisionEngine, operation: &str) -> Box<EngineAllowed> {
    let allowed = allow_from(engine, operation, None);
    assert_eq!(allowed.owner, owner());
    allowed
}

/// The owner's subject's call from `pod`, allowed. The Engine hands back the key it
/// reserved under, built from the request.
fn allow_from(
    engine: &mut DecisionEngine,
    operation: &str,
    pod: Option<&str>,
) -> Box<EngineAllowed> {
    let out = evaluate_from(engine, operation, 0xc1, UNITS, pod, OutageShare::CONNECTED);
    let EngineDecision::Allow(allowed) = out.decision else {
        panic!("expected Allow");
    };
    assert_eq!(allowed.owner, key("tenant-a", "usr_0000000000000001", pod));
    allowed
}

/// The owner's reservation still holds its units, the operation is still open for the
/// owner, and nothing was charged to anyone else.
fn assert_untouched(engine: &DecisionEngine, allowed: &EngineAllowed, stranger: &BudgetKey) {
    assert_eq!(
        engine
            .budgets()
            .reserved_units(&owner(), allowed.reservation),
        Some(UNITS)
    );
    assert_eq!(engine.budgets().total_used(&owner()), UNITS);
    assert_eq!(engine.budgets().total_used(stranger), 0);
}

/// The owner can still close the operation by its id, and closing it frees the id.
fn assert_owner_closes(engine: &mut DecisionEngine, allowed: &EngineAllowed) {
    assert!(engine.close_operation(&owner(), &allowed.operation, Outcome::Unknown, None));
    assert!(engine.close_operation(&owner(), &allowed.operation, Outcome::Committed, Some(40)));
    assert_eq!(engine.budgets().total_used(&owner()), 40);
    assert_eq!(
        engine
            .budgets()
            .reserved_units(&owner(), allowed.reservation),
        None
    );
    assert!(!engine.close_operation(&owner(), &allowed.operation, Outcome::Unknown, None));
    // The mapping is gone, so the id may name a new call.
    allow(engine, OP_A);
}

#[test]
fn the_engine_refuses_another_owners_settle_call_without_dropping_the_operation() {
    for stranger in strangers_of_owner() {
        let mut engine = engine();
        let allowed = allow(&mut engine, OP_A);
        let unknown = Reservation(allowed.reservation.0 ^ 1);
        for units in [0, 1, 90, 10_000] {
            assert!(!engine.settle_call(&stranger, allowed.reservation, units));
            assert!(!engine.settle_call(&stranger, unknown, units));
        }
        assert_untouched(&engine, &allowed, &stranger);
        assert_owner_closes(&mut engine, &allowed);
    }
}

#[test]
fn the_engine_refuses_another_owners_release_without_dropping_the_operation() {
    for stranger in strangers_of_owner() {
        let mut engine = engine();
        let allowed = allow(&mut engine, OP_A);
        let unknown = Reservation(allowed.reservation.0 ^ 1);
        assert!(!engine.release_rejected_call(&stranger, allowed.reservation));
        assert!(!engine.release_rejected_call(&stranger, unknown));
        assert_untouched(&engine, &allowed, &stranger);
        assert_owner_closes(&mut engine, &allowed);
    }
}

#[test]
fn the_engine_answers_another_owners_close_operation_like_an_operation_that_is_not_open() {
    let unknown_op = OperationId::parse(OP_UNKNOWN).unwrap();
    for stranger in strangers_of_owner() {
        let mut engine = engine();
        let allowed = allow(&mut engine, OP_A);
        for (outcome, units) in [
            (Outcome::NotSent, None),
            (Outcome::Rejected, None),
            (Outcome::Committed, None),
            (Outcome::Committed, Some(0)),
            (Outcome::Committed, Some(40)),
            (Outcome::Unknown, None),
            (Outcome::Unknown, Some(40)),
        ] {
            let ctx = format!("{stranger:?} {outcome:?} {units:?}");
            assert!(
                !engine.close_operation(&stranger, &allowed.operation, outcome, units),
                "{ctx}"
            );
            assert!(
                !engine.close_operation(&stranger, &unknown_op, outcome, units),
                "{ctx}"
            );
            assert_untouched(&engine, &allowed, &stranger);
        }
        assert_owner_closes(&mut engine, &allowed);
    }
}

#[test]
fn the_engine_cuts_another_owners_stream_check_like_an_unknown_handle() {
    for stranger in strangers_of_owner() {
        let mut engine = engine();
        let allowed = allow(&mut engine, OP_A);
        let unknown = Reservation(allowed.reservation.0 ^ 1);
        for consumed in [0, 1, UNITS] {
            assert_eq!(
                engine.check_stream_usage(
                    &stranger,
                    allowed.reservation,
                    consumed,
                    OutageShare::CONNECTED
                ),
                unknown_stream_answer(consumed)
            );
            assert_eq!(
                engine.check_stream_usage(&stranger, unknown, consumed, OutageShare::CONNECTED),
                unknown_stream_answer(consumed)
            );
        }
        assert_eq!(
            engine.check_stream_usage(&owner(), allowed.reservation, 1, OutageShare::CONNECTED),
            StreamBudgetVerdict::Continue
        );
        assert_untouched(&engine, &allowed, &stranger);
        assert_owner_closes(&mut engine, &allowed);
    }
}

#[test]
fn the_owner_settles_and_releases_through_the_engine_and_frees_the_operation() {
    let mut engine = engine();
    let allowed = allow(&mut engine, OP_A);
    assert!(engine.settle_call(&owner(), allowed.reservation, 90));
    assert_eq!(engine.budgets().total_used(&owner()), 90);
    assert!(!engine.close_operation(&owner(), &allowed.operation, Outcome::Unknown, None));
    let again = allow(&mut engine, OP_A);
    assert!(engine.release_rejected_call(&owner(), again.reservation));
    assert_eq!(engine.budgets().total_used(&owner()), 90);
    assert!(!engine.close_operation(&owner(), &again.operation, Outcome::Unknown, None));
    allow(&mut engine, OP_A);
}

/// The Engine hands back the key it reserved a call under in `EngineAllowed::owner`. An
/// adapter that echoes it closes, settles and releases a call made from a pod. The key an
/// adapter would rebuild from the tenant and subject alone, with no pod, is not the
/// owner: it is answered as for an operation that is not open, and the units stay held.
#[test]
fn the_owner_the_engine_hands_back_closes_and_settles_a_call_from_a_pod() {
    let from_pod = key("tenant-a", "usr_0000000000000001", Some("pod-a"));
    let no_pod = owner();
    let mut engine = engine();
    let allowed = allow_from(&mut engine, OP_A, Some("pod-a"));
    assert_eq!(allowed.owner, from_pod);

    for (outcome, units) in [
        (Outcome::NotSent, None),
        (Outcome::Rejected, None),
        (Outcome::Committed, None),
        (Outcome::Committed, Some(40)),
        (Outcome::Unknown, Some(40)),
        (Outcome::Unknown, None),
    ] {
        assert!(
            !engine.close_operation(&no_pod, &allowed.operation, outcome, units),
            "{outcome:?} {units:?}"
        );
    }
    assert!(!engine.settle_call(&no_pod, allowed.reservation, 40));
    assert!(!engine.release_rejected_call(&no_pod, allowed.reservation));
    assert_eq!(
        engine.check_stream_usage(&no_pod, allowed.reservation, 1, OutageShare::CONNECTED),
        unknown_stream_answer(1)
    );
    assert_eq!(
        engine
            .budgets()
            .reserved_units(&allowed.owner, allowed.reservation),
        Some(UNITS)
    );

    // The echoed owner closes it at the actual usage, and the id is free again.
    assert_eq!(
        engine.check_stream_usage(
            &allowed.owner,
            allowed.reservation,
            1,
            OutageShare::CONNECTED
        ),
        StreamBudgetVerdict::Continue
    );
    assert!(engine.close_operation(&allowed.owner, &allowed.operation, Outcome::Unknown, None));
    assert!(engine.close_operation(
        &allowed.owner,
        &allowed.operation,
        Outcome::Committed,
        Some(40)
    ));
    assert_eq!(engine.budgets().total_used(&from_pod), 40);
    assert!(!engine.close_operation(&allowed.owner, &allowed.operation, Outcome::Unknown, None));

    // It settles and releases by handle as well.
    let settled = allow_from(&mut engine, OP_A, Some("pod-a"));
    assert!(!engine.settle_call(&no_pod, settled.reservation, 30));
    assert!(engine.settle_call(&settled.owner, settled.reservation, 30));
    assert_eq!(engine.budgets().total_used(&from_pod), 70);
    let released = allow_from(&mut engine, OP_A, Some("pod-a"));
    assert!(!engine.release_rejected_call(&no_pod, released.reservation));
    assert!(engine.release_rejected_call(&released.owner, released.reservation));
    assert_eq!(engine.budgets().total_used(&from_pod), 70);
    assert!(!engine.close_operation(&released.owner, &released.operation, Outcome::Unknown, None));
}

// ---- a handle that cannot be minted ---------------------------------------------------

/// The Engine takes the reason, delay and recorded outcome of every budget refusal from
/// `BudgetDenyReason`, the mapping the next test pins for every case. The two spent limits
/// are each told as their own limit (429), recorded as budget exhaustion; an unknown
/// cluster size, the outage the Engine can be driven into, is pinned further down.
#[test]
fn the_engine_reports_each_budget_refusal_with_its_own_reason() {
    const OP_B: &str = "op-00000000-0000-4000-8000-0000000009b1";
    let schema = refund_schema();
    let mut engine = DecisionEngine::new(
        build_policy_store(&schema),
        BudgetLedger::new(BudgetPolicy {
            unit_cap: 150,
            txn_call_cap: 1,
            window_secs: 60,
        }),
    );
    assert!(matches!(
        evaluate(&mut engine, OP_A, 1, UNITS).decision,
        EngineDecision::Allow(_)
    ));
    let cases = [
        // Same tree: its one call is spent.
        (1, 1, Reason::CallBudgetExhausted),
        // Another tree: 100 + 100 units is over the cap of 150.
        (2, UNITS, Reason::BudgetExhausted),
    ];
    for (tree, units, reason) in cases {
        let out = evaluate(&mut engine, OP_B, tree, units);
        assert_eq!(out.record.outcome, RecordedOutcome::BudgetExhausted);
        let EngineDecision::BudgetDenied { refusal, detail } = out.decision else {
            panic!("expected BudgetDenied for {reason:?}");
        };
        assert_eq!(out.record.outcome, detail.recorded_outcome());
        assert_eq!(detail.reason(), reason);
        assert_eq!(refusal.reason, reason);
        assert_eq!(refusal.stage, Stage::Authorize);
        assert_eq!(refusal.http_status(), 429);
        assert_eq!(refusal.retry_after_secs, Some(detail.retry_after_secs()));
    }
    assert_eq!(engine.budgets().total_used(&owner()), UNITS);
}

/// Every budget refusal has one reason, status, delay and recorded outcome. A spent limit
/// is a `429` recorded as budget exhaustion, with the delay the ledger computed (one
/// second at least). A handle that cannot be minted, or an unknown cluster size while
/// degraded, is a `503` with a one-second delay recorded as an outage: the caller did not
/// spend anything, and a retry may succeed.
#[test]
fn each_budget_refusal_has_its_own_reason_status_delay_and_recorded_outcome() {
    use BudgetDenyReason::{
        ClusterSizeUnknown, HandleUnavailable, IdentityBudgetExhausted, TxnCallCapExhausted,
    };
    let spent = RecordedOutcome::BudgetExhausted;
    let outage = RecordedOutcome::Outage;
    let cases = [
        (
            IdentityBudgetExhausted {
                retry_after_secs: 7,
            },
            Reason::BudgetExhausted,
            429,
            7,
            spent,
        ),
        (
            IdentityBudgetExhausted {
                retry_after_secs: 0,
            },
            Reason::BudgetExhausted,
            429,
            1,
            spent,
        ),
        (
            TxnCallCapExhausted {
                retry_after_secs: 7,
            },
            Reason::CallBudgetExhausted,
            429,
            7,
            spent,
        ),
        (
            TxnCallCapExhausted {
                retry_after_secs: 0,
            },
            Reason::CallBudgetExhausted,
            429,
            1,
            spent,
        ),
        (
            HandleUnavailable,
            Reason::DependencyUnavailable,
            503,
            1,
            outage,
        ),
        (
            ClusterSizeUnknown,
            Reason::DependencyUnavailable,
            503,
            1,
            outage,
        ),
    ];
    for (detail, reason, status, delay, recorded) in cases {
        let kind = if recorded == outage {
            ReasonKind::Outage
        } else {
            ReasonKind::Throttled
        };
        assert_eq!(detail.reason(), reason, "{detail:?}");
        assert_eq!(detail.reason().kind(), kind, "{detail:?}");
        assert_eq!(detail.http_status(), status, "{detail:?}");
        assert_eq!(
            detail.http_status(),
            detail.reason().http_status(),
            "{detail:?}"
        );
        assert_eq!(detail.retry_after_secs(), delay, "{detail:?}");
        assert!(detail.reason().carries_retry_after(), "{detail:?}");
        assert_eq!(detail.recorded_outcome(), recorded, "{detail:?}");
    }
}

// ---- an unknown cluster size ------------------------------------------------------------

#[test]
fn an_unknown_cluster_size_while_degraded_admits_nothing() {
    for cap in [0, 1, 1_000, u64::MAX] {
        assert_eq!(DEGRADED_UNKNOWN_SIZE.effective_cap(cap), 0);
    }
    let mut l = ledger();
    let k = owner();
    for units in [0, 1, 1_000] {
        // Refused as an outage before any limit is asked, though every limit is zero too.
        assert_eq!(
            l.reserve(&k, &txn(1), units, DEGRADED_UNKNOWN_SIZE, T0),
            Err(BudgetDenyReason::ClusterSizeUnknown)
        );
    }
    assert_eq!(seen(&l, &[]), seen(&ledger(), &[]));

    // A stream reserved while connected is cut once its node no longer knows the size.
    let r = l
        .reserve(&k, &txn(1), UNITS, OutageShare::CONNECTED, T0)
        .unwrap();
    assert_eq!(
        l.check_stream_usage(&k, r, 1, DEGRADED_UNKNOWN_SIZE),
        StreamBudgetVerdict::Cut {
            consumed: 1,
            cap: 0
        }
    );
    assert_eq!(
        l.check_stream_usage(&k, r, 1, OutageShare::CONNECTED),
        StreamBudgetVerdict::Continue
    );
}

/// The unknown size is told before any limit, even one that is spent: the node cannot
/// say what share of a limit is left, so naming the limit would blame the caller.
#[test]
fn an_unknown_cluster_size_is_refused_as_such_even_where_a_limit_is_spent() {
    let mut l = BudgetLedger::new(BudgetPolicy {
        unit_cap: UNITS,
        txn_call_cap: 1,
        window_secs: 60,
    });
    let k = owner();
    let r = l
        .reserve(&k, &txn(1), UNITS, OutageShare::CONNECTED, T0)
        .unwrap();
    // Connected, tree 1 has made its one call and the identity has no units left.
    assert!(matches!(
        l.reserve(&k, &txn(1), 0, OutageShare::CONNECTED, T0),
        Err(BudgetDenyReason::TxnCallCapExhausted { .. })
    ));
    assert!(matches!(
        l.reserve(&k, &txn(2), 1, OutageShare::CONNECTED, T0),
        Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
    ));
    let live = [(k.clone(), r)];
    let before = seen(&l, &live);
    for tree in [1, 2] {
        for units in [0, 1] {
            assert_eq!(
                l.reserve(&k, &txn(tree), units, DEGRADED_UNKNOWN_SIZE, T0),
                Err(BudgetDenyReason::ClusterSizeUnknown),
                "tree {tree}, {units} units"
            );
        }
    }
    assert_eq!(seen(&l, &live), before);
}

/// Through the Engine, a degraded node that does not know the cluster size refuses the
/// call as an outage (`503`, retry after one second, recorded as an outage), and not as
/// a spent delegation-tree call budget (`429`, retry after a whole window, recorded as
/// budget exhaustion), which would tell the agent its tree can make no more calls
/// (`DEP-154`).
#[test]
fn an_unknown_cluster_size_while_degraded_is_an_outage_and_not_a_spent_call_budget() {
    let schema = refund_schema();
    let mut engine = DecisionEngine::new(
        build_policy_store(&schema),
        BudgetLedger::new(BudgetPolicy {
            unit_cap: 1_000,
            txn_call_cap: 200,
            window_secs: 3_600,
        }),
    );
    let out = evaluate_from(&mut engine, OP_A, 1, UNITS, None, DEGRADED_UNKNOWN_SIZE);
    assert_eq!(out.record.outcome, RecordedOutcome::Outage);
    let EngineDecision::BudgetDenied { refusal, detail } = &out.decision else {
        panic!("expected BudgetDenied");
    };
    assert_eq!(*detail, BudgetDenyReason::ClusterSizeUnknown);
    assert_eq!(refusal.reason, Reason::DependencyUnavailable);
    assert_eq!(refusal.reason.kind(), ReasonKind::Outage);
    assert_eq!(refusal.stage, Stage::Authorize);
    assert_eq!(refusal.http_status(), 503);
    assert_eq!(refusal.retry_after_secs, Some(1));
    // Nothing was reserved or counted.
    assert_eq!(engine.budgets().total_used(&owner()), 0);
    assert_eq!(engine.budgets().txn_call_count("tenant-a", &txn(1)), 0);

    let EngineAnswer::Refuse(refused) = out.into_pep_reply(EchoedTag::from_wire(1)).answer else {
        panic!("expected Refuse");
    };
    assert_eq!(refused.reason, Reason::DependencyUnavailable);
    assert_eq!(refused.retry_after_secs, Some(1));

    // The operation was not opened: once the node knows the size, the same id is admitted.
    let one_node = OutageShare {
        valkey_down: true,
        cluster_nodes: 1,
    };
    assert!(matches!(
        evaluate_from(&mut engine, OP_A, 1, UNITS, None, one_node).decision,
        EngineDecision::Allow(_)
    ));
}

#[test]
fn connected_and_known_cluster_sizes_are_unchanged() {
    for nodes in [0, 1, 4, u64::MAX] {
        let connected = OutageShare {
            valkey_down: false,
            cluster_nodes: nodes,
        };
        assert_eq!(connected.effective_cap(1_000), 1_000);
        assert_eq!(connected.effective_cap(u64::MAX), u64::MAX);
    }
    assert_eq!(OutageShare::CONNECTED.effective_cap(1_000), 1_000);
    for (nodes, share) in [(1, 1_000), (3, 333), (4, 250), (1_001, 0), (u64::MAX, 0)] {
        let degraded = OutageShare {
            valkey_down: true,
            cluster_nodes: nodes,
        };
        assert_eq!(degraded.effective_cap(1_000), share, "{nodes} nodes");
    }

    // One known node while degraded still admits up to the whole cap.
    let one = OutageShare {
        valkey_down: true,
        cluster_nodes: 1,
    };
    let mut l = ledger();
    let k = owner();
    let r = l.reserve(&k, &txn(1), 1_000, one, T0).unwrap();
    assert!(l.reserve(&k, &txn(1), 1, one, T0).is_err());
    assert!(l.release(&k, r));

    // Connected, the cluster size is not asked, an unknown one included.
    let connected_unknown = OutageShare {
        valkey_down: false,
        cluster_nodes: 0,
    };
    let r = l
        .reserve(&k, &txn(2), 1_000, connected_unknown, T0)
        .unwrap();
    assert!(l.release(&k, r));
}

proptest! {
    /// While degraded, an unknown cluster size is a zero share of any cap (`DEP-154`).
    #[test]
    fn an_unknown_cluster_size_is_a_zero_share_of_any_cap(cap in any::<u64>()) {
        prop_assert_eq!(DEGRADED_UNKNOWN_SIZE.effective_cap(cap), 0);
    }

    /// A known cluster size gives the floor share, and connected mode the whole cap.
    #[test]
    fn a_known_cluster_size_gives_the_floor_share(cap in any::<u64>(), nodes in 1_u64..) {
        let share = OutageShare { valkey_down: true, cluster_nodes: nodes }.effective_cap(cap);
        prop_assert_eq!(Some(share), cap.checked_div(nodes));
        prop_assert!(share.checked_mul(nodes).is_some_and(|total| total <= cap));
        prop_assert_eq!(
            OutageShare { valkey_down: false, cluster_nodes: nodes }.effective_cap(cap),
            cap
        );
    }
}
