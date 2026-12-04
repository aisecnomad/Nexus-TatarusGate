//! Cumulative limits (spec: "Limits are cumulative", "Cumulative limits
//! restart conservatively"). Each test names the property it holds.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use tatarus_token::{
    Ceiling, ClusterRole, Counter, LimitError, LimitRule, RebuiltEntry, Reservation, Reserved,
    RunningTotals, Settlement,
};

const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;
const HOME: ClusterRole = ClusterRole::Home;

/// 1,000.00 per user and 5,000.00 per agent, each over 24 hours.
fn rule() -> LimitRule {
    LimitRule::new(
        "payments::daily",
        "EUR",
        Ceiling {
            amount: 100_000,
            window_ms: DAY,
        },
        Ceiling {
            amount: 500_000,
            window_ms: DAY,
        },
    )
    .unwrap()
}

fn res<'a>(op_id: &'a str, user: &'a str, agent: &'a str, amount: u64) -> Reservation<'a> {
    Reservation {
        op_id,
        tenant: "acme",
        user,
        agent,
        amount,
        currency: "EUR",
    }
}

fn user_total(t: &RunningTotals, user: &str, now: u64) -> u64 {
    t.running_total(&rule(), Counter::User, "acme", user, now)
        .unwrap()
}

#[test]
fn a_hundred_payments_just_under_the_threshold_do_not_pass() {
    let mut t = RunningTotals::new();
    let r = rule();
    // 99.99 each: under any sensible per-call approval threshold.
    let mut passed = 0_u64;
    for i in 0..100 {
        let op = format!("op-{i}");
        match t.reserve(&r, HOME, &res(&op, "usr_1", "agent:a", 9_999), T0 + i) {
            Ok(Reserved::New) => {
                t.settle(&op, Settlement::Committed).unwrap();
                passed += 1;
            }
            Err(LimitError::CeilingExceeded) => {}
            other => panic!("{other:?}"),
        }
    }
    // Ten fit under 1,000.00 (999.90); the eleventh would cross it.
    assert_eq!(passed, 10);
    assert_eq!(user_total(&t, "usr_1", T0 + 100), 99_990);
    // Exactly reaching the ceiling is allowed; one minor unit over is not.
    assert_eq!(
        t.reserve(&r, HOME, &res("op-x", "usr_1", "agent:a", 11), T0 + 200),
        Err(LimitError::CeilingExceeded)
    );
    assert_eq!(
        t.reserve(&r, HOME, &res("op-y", "usr_1", "agent:a", 10), T0 + 200),
        Ok(Reserved::New)
    );
    assert_eq!(user_total(&t, "usr_1", T0 + 200), 100_000);
}

#[test]
fn the_agent_counter_holds_across_users_and_nothing_is_half_reserved() {
    let mut t = RunningTotals::new();
    let r = rule();
    // Five users each spend their full 1,000.00 through one agent.
    for u in 0..5 {
        let (op, user) = (format!("op-{u}"), format!("usr_{u}"));
        t.reserve(&r, HOME, &res(&op, &user, "agent:a", 100_000), T0)
            .unwrap();
    }
    // A sixth user has room, but the agent is at 5,000.00.
    assert_eq!(
        t.reserve(&r, HOME, &res("op-5", "usr_5", "agent:a", 1), T0),
        Err(LimitError::CeilingExceeded)
    );
    // The refusal reserved nothing on the user's counter either.
    assert_eq!(user_total(&t, "usr_5", T0), 0);
    // Another agent is not affected.
    assert_eq!(
        t.reserve(&r, HOME, &res("op-6", "usr_5", "agent:b", 1), T0),
        Ok(Reserved::New)
    );
}

#[test]
fn only_rejected_and_not_sent_release_a_reservation() {
    let r = rule();
    for (settlement, released) in [
        (Settlement::Rejected, true),
        (Settlement::NotSent, true),
        (Settlement::Committed, false),
        // Sent with no answer: the money may have moved.
        (Settlement::Unknown, false),
    ] {
        let mut t = RunningTotals::new();
        t.reserve(&r, HOME, &res("op-1", "usr_1", "agent:a", 100_000), T0)
            .unwrap();
        t.settle("op-1", settlement).unwrap();
        let want = if released { 0 } else { 100_000 };
        assert_eq!(user_total(&t, "usr_1", T0), want, "{settlement:?}");
        assert_eq!(
            t.reserve(&r, HOME, &res("op-2", "usr_1", "agent:a", 1), T0)
                .is_ok(),
            released,
            "{settlement:?}"
        );
    }
}

#[test]
fn outcomes_move_one_way() {
    let r = rule();
    let reserved = || {
        let mut t = RunningTotals::new();
        t.reserve(&r, HOME, &res("op-1", "usr_1", "agent:a", 500), T0)
            .unwrap();
        t
    };
    // An unknown outcome is resolved to committed or rejected, never to
    // "not sent", because it was sent.
    let mut t = reserved();
    t.settle("op-1", Settlement::Unknown).unwrap();
    assert_eq!(
        t.settle("op-1", Settlement::NotSent),
        Err(LimitError::SettlementConflict)
    );
    t.settle("op-1", Settlement::Rejected).unwrap();
    assert_eq!(user_total(&t, "usr_1", T0), 0);

    // A committed action is never reported as failed.
    let mut t = reserved();
    t.settle("op-1", Settlement::Committed).unwrap();
    for s in [
        Settlement::Rejected,
        Settlement::NotSent,
        Settlement::Unknown,
    ] {
        assert_eq!(t.settle("op-1", s), Err(LimitError::SettlementConflict));
    }
    t.settle("op-1", Settlement::Committed).unwrap();
    assert_eq!(user_total(&t, "usr_1", T0), 500);

    // A released reservation is never counted again.
    let mut t = reserved();
    t.settle("op-1", Settlement::NotSent).unwrap();
    for s in [Settlement::Committed, Settlement::Unknown] {
        assert_eq!(t.settle("op-1", s), Err(LimitError::SettlementConflict));
    }
    assert_eq!(
        t.settle("op-2", Settlement::Committed),
        Err(LimitError::UnknownOp)
    );
}

#[test]
fn an_operation_reserves_once() {
    let mut t = RunningTotals::new();
    let r = rule();
    let a = res("op-1", "usr_1", "agent:a", 60_000);
    assert_eq!(t.reserve(&r, HOME, &a, T0), Ok(Reserved::New));
    // A retried mint holds what it holds; nothing is added.
    assert_eq!(t.reserve(&r, HOME, &a, T0 + 5), Ok(Reserved::AlreadyHeld));
    assert_eq!(user_total(&t, "usr_1", T0 + 5), 60_000);
    // The same id for another amount, user or agent is refused.
    for other in [
        res("op-1", "usr_1", "agent:a", 60_001),
        res("op-1", "usr_2", "agent:a", 60_000),
        res("op-1", "usr_1", "agent:b", 60_000),
    ] {
        assert_eq!(t.reserve(&r, HOME, &other, T0), Err(LimitError::OpConflict));
    }
    // Once sent or released, the id does not reserve again.
    t.settle("op-1", Settlement::NotSent).unwrap();
    assert_eq!(t.reserve(&r, HOME, &a, T0), Err(LimitError::OpConflict));
}

#[test]
fn the_window_slides_and_a_clock_that_goes_back_still_counts() {
    let mut t = RunningTotals::new();
    let r = rule();
    t.reserve(&r, HOME, &res("op-1", "usr_1", "agent:a", 100_000), T0)
        .unwrap();
    // Counted for the whole window.
    assert_eq!(user_total(&t, "usr_1", T0 + DAY - 1), 100_000);
    assert_eq!(
        t.reserve(&r, HOME, &res("op-2", "usr_1", "agent:a", 1), T0 + DAY - 1),
        Err(LimitError::CeilingExceeded)
    );
    // Out of the window exactly one window later.
    assert_eq!(user_total(&t, "usr_1", T0 + DAY), 0);
    assert_eq!(
        t.reserve(&r, HOME, &res("op-3", "usr_1", "agent:a", 1), T0 + DAY),
        Ok(Reserved::New)
    );
    // A reservation stamped after `now` (the clock went back) counts.
    assert_eq!(user_total(&t, "usr_1", T0), 100_001);
}

#[test]
fn a_cluster_share_is_divided_never_multiplied() {
    let r = rule();
    let shared = |n| ClusterRole::Shared {
        active_cluster_count: n,
    };
    // 1,000.00 over three clusters: 333.33 each.
    let mut t = RunningTotals::new();
    assert_eq!(
        t.reserve(&r, shared(3), &res("op-1", "usr_1", "agent:a", 33_334), T0),
        Err(LimitError::CeilingExceeded)
    );
    assert_eq!(
        t.reserve(&r, shared(3), &res("op-2", "usr_1", "agent:a", 33_333), T0),
        Ok(Reserved::New)
    );
    // An unknown count reserves nothing, and it is an outage, not a refusal.
    let e = t
        .reserve(&r, shared(0), &res("op-3", "usr_1", "agent:a", 1), T0)
        .unwrap_err();
    assert_eq!(e, LimitError::ClusterCountUnknown);
    assert!(e.is_dependency());
    // The shares never add up to more than the ceiling.
    for ceiling in [1, 2, 3, 99_999, 100_000, u64::MAX] {
        for n in 1..=64_u32 {
            let share = shared(n).share(ceiling).unwrap();
            assert!(u128::from(share) * u128::from(n) <= u128::from(ceiling));
        }
        assert_eq!(HOME.share(ceiling), Some(ceiling));
    }
}

fn entry(op: &str, amount: u64, at_ms: u64, settlement: Option<Settlement>) -> RebuiltEntry {
    RebuiltEntry {
        op_id: op.into(),
        tenant: "acme".into(),
        user: "usr_1".into(),
        agent: "agent:a".into(),
        rule_id: "payments::daily".into(),
        currency: "EUR".into(),
        amount,
        at_ms,
        settlement,
    }
}

#[test]
fn nothing_is_reserved_until_the_totals_are_rebuilt() {
    let r = rule();
    let mut t = RunningTotals::awaiting_rebuild();
    let e = t
        .reserve(&r, HOME, &res("op-9", "usr_1", "agent:a", 1), T0)
        .unwrap_err();
    assert_eq!(e, LimitError::NotRebuilt);
    assert!(e.is_dependency());
    assert_eq!(
        t.running_total(&r, Counter::User, "acme", "usr_1", T0),
        Err(LimitError::NotRebuilt)
    );

    // A bad receipt leaves the store refusing.
    let conflicting = [entry("op-1", 10, T0, None), entry("op-1", 11, T0, None)];
    assert_eq!(t.rebuild(conflicting), Err(LimitError::InvalidReservation));
    assert!(!t.is_serving());
    assert_eq!(
        t.rebuild([entry("op-1", 0, T0, None)]),
        Err(LimitError::InvalidReservation)
    );

    // Committed, unknown and intents with no outcome count; released ones
    // do not.
    t.rebuild([
        entry("op-1", 40_000, T0, Some(Settlement::Committed)),
        entry("op-2", 30_000, T0, Some(Settlement::Unknown)),
        entry("op-3", 20_000, T0, None),
        entry("op-4", 90_000, T0, Some(Settlement::Rejected)),
        entry("op-5", 90_000, T0, Some(Settlement::NotSent)),
    ])
    .unwrap();
    assert!(t.is_serving());
    assert_eq!(user_total(&t, "usr_1", T0), 90_000);
    assert_eq!(
        t.reserve(&r, HOME, &res("op-6", "usr_1", "agent:a", 10_001), T0),
        Err(LimitError::CeilingExceeded)
    );
    // A serving store is never overwritten by a rebuild.
    assert_eq!(t.rebuild([]), Err(LimitError::AlreadyServing));
    // Losing the home cluster again stops it serving.
    t.require_rebuild();
    assert_eq!(
        t.reserve(&r, HOME, &res("op-7", "usr_1", "agent:a", 1), T0),
        Err(LimitError::NotRebuilt)
    );
}

#[test]
fn rules_and_reservations_are_checked() {
    let c = Ceiling {
        amount: 1,
        window_ms: DAY,
    };
    for (id, cur, user, agent) in [
        ("", "EUR", c, c),
        ("r", "eur", c, c),
        ("r", "EURO", c, c),
        ("r", "EUR", Ceiling { amount: 0, ..c }, c),
        ("r", "EUR", c, Ceiling { window_ms: 0, ..c }),
        (
            "r",
            "EUR",
            c,
            Ceiling {
                window_ms: tatarus_token::limits::MAX_WINDOW_MS + 1,
                ..c
            },
        ),
        ("a rule", "EUR", c, c),
    ] {
        assert_eq!(
            LimitRule::new(id, cur, user, agent),
            Err(LimitError::InvalidRule),
            "{id:?} {cur:?}"
        );
    }

    let mut t = RunningTotals::new();
    let r = rule();
    for bad in [
        res("op-1", "usr_1", "agent:a", 0),
        res("", "usr_1", "agent:a", 1),
        res("op-1", "", "agent:a", 1),
        res("op-1", "usr_1", "", 1),
    ] {
        assert_eq!(
            t.reserve(&r, HOME, &bad, T0),
            Err(LimitError::InvalidReservation)
        );
    }
    let usd = Reservation {
        currency: "USD",
        ..res("op-1", "usr_1", "agent:a", 1)
    };
    assert_eq!(
        t.reserve(&r, HOME, &usd, T0),
        Err(LimitError::CurrencyMismatch)
    );

    // Sums that do not fit refuse rather than wrap.
    let huge = Ceiling {
        amount: u64::MAX,
        window_ms: DAY,
    };
    let big = LimitRule::new("big", "EUR", huge, huge).unwrap();
    let half = u64::MAX / 2 + 1;
    t.reserve(&big, HOME, &res("op-a", "usr_1", "agent:a", half), T0)
        .unwrap();
    assert_eq!(
        t.reserve(&big, HOME, &res("op-b", "usr_1", "agent:a", half), T0),
        Err(LimitError::Overflow)
    );
}

/// A fixed pseudo-random run of reserves and outcomes over several users,
/// agents and cluster roles. After every step, no counter's live total is
/// over its share of the ceiling, and the store agrees with a plain model.
#[test]
fn no_sequence_of_calls_crosses_a_ceiling() {
    let r = rule();
    let mut t = RunningTotals::new();
    struct Held {
        user: &'static str,
        agent: &'static str,
        amount: u64,
        at_ms: u64,
        counts: bool,
    }
    let mut model: Vec<Held> = Vec::new();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = |m: u64| {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (x >> 33) % m
    };
    let users = ["usr_1", "usr_2", "usr_3"];
    let agents = ["agent:a", "agent:b"];
    let role = ClusterRole::Shared {
        active_cluster_count: 2,
    };
    let mut now = T0;
    for step in 0..5_000 {
        now += next(3 * 60 * 60 * 1000);
        let op = format!("op-{step}");
        let user = users[usize::try_from(next(3)).unwrap()];
        let agent = agents[usize::try_from(next(2)).unwrap()];
        let amount = 1 + next(60_000);
        if t.reserve(&r, role, &res(&op, user, agent, amount), now) == Ok(Reserved::New) {
            model.push(Held {
                user,
                agent,
                amount,
                at_ms: now,
                counts: true,
            });
            // Settle about half of them at once.
            let s = match next(4) {
                0 => Some(Settlement::Committed),
                1 => Some(Settlement::NotSent),
                2 => Some(Settlement::Unknown),
                _ => None,
            };
            if let Some(s) = s {
                t.settle(&op, s).unwrap();
                if s == Settlement::NotSent {
                    model.last_mut().unwrap().counts = false;
                }
            }
        }
        let live = |pick: &dyn Fn(&Held) -> bool| -> u64 {
            model
                .iter()
                .filter(|m| m.counts && m.at_ms + DAY > now && pick(m))
                .map(|m| m.amount)
                .sum()
        };
        for u in users {
            let total = live(&|m| m.user == u);
            assert!(total <= 50_000, "user {u} at step {step}: {total}");
            assert_eq!(
                t.running_total(&r, Counter::User, "acme", u, now),
                Ok(total)
            );
        }
        for a in agents {
            let total = live(&|m| m.agent == a);
            assert!(total <= 250_000, "agent {a} at step {step}: {total}");
            assert_eq!(
                t.running_total(&r, Counter::Agent, "acme", a, now),
                Ok(total)
            );
        }
    }
    // The run exercised both outcomes of the ceiling check.
    assert!(model.len() > 100 && model.len() < 5_000);
}
