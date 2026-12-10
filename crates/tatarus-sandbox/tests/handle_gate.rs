//! The egress enforcement point's table of open calls: a credential is added
//! only while the call is open, its tree and pod are alive, and the gate can
//! vouch for the handle (`SBX-039`, `SBX-042`, `SBX-050` to `SBX-053`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::time::Duration;

use common::{T0, claims, key, op, pinned, pod, txn};
use proptest::prelude::*;
use tatarus_core::{SpiffeId, Txn, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_sandbox::gate::{GateLimits, HandleGate, KillView, Withheld};
use tatarus_sandbox::handle::{
    CallHandle, CallHandleClaims, HandleError, MAX_HANDLE_LIFETIME, MAX_ISSUE_SKEW, Presentation,
    mint,
};

#[derive(Default)]
struct Kills {
    txns: RefCell<BTreeSet<Txn>>,
    pods: RefCell<BTreeSet<SpiffeId>>,
}

impl KillView for Kills {
    fn txn_killed(&self, txn: &Txn) -> bool {
        self.txns.borrow().contains(txn)
    }
    fn workload_killed(&self, workload: &SpiffeId) -> bool {
        self.pods.borrow().contains(workload)
    }
}

struct World {
    key: SigningKey,
    gate: HandleGate,
    kills: Kills,
}

impl World {
    fn new(limits: GateLimits) -> Self {
        let key = key(SignatureAlgorithm::Ed25519);
        let gate = HandleGate::new(pinned(&key), limits);
        Self {
            key,
            gate,
            kills: Kills::default(),
        }
    }

    fn handle(&self, claims: &CallHandleClaims) -> CallHandle {
        mint(claims, &self.key).unwrap()
    }

    fn ask(
        &mut self,
        handle: &CallHandle,
        claims: &CallHandleClaims,
        now: UnixMillis,
    ) -> Result<u32, Withheld> {
        let presentation = Presentation {
            peer: &claims.pod,
            destination: &claims.origin,
            now,
        };
        self.gate
            .credential_for(Some(handle.expose()), &presentation, &self.kills)
            .map(|grant| grant.sequence())
    }
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[test]
fn a_request_with_no_handle_or_a_bad_one_gets_no_credential() {
    let mut world = World::new(GateLimits::DEFAULT);
    let claims = claims(1);
    let presentation = Presentation {
        peer: &claims.pod,
        destination: &claims.origin,
        now: T0,
    };
    assert_eq!(
        world.gate.credential_for(None, &presentation, &world.kills),
        Err(Withheld::NoHandle)
    );
    assert_eq!(
        world
            .gate
            .credential_for(Some("not.a.handle"), &presentation, &world.kills),
        Err(Withheld::Invalid(HandleError::Malformed))
    );
    assert_eq!(world.gate.tracked_calls(), 0);
}

#[test]
fn each_request_under_a_handle_is_counted_and_recorded_under_its_tree() {
    let mut world = World::new(GateLimits::DEFAULT);
    let claims = claims(7);
    let handle = world.handle(&claims);
    let presentation = Presentation {
        peer: &claims.pod,
        destination: &claims.origin,
        now: T0.plus(secs(1)),
    };
    let first = world
        .gate
        .credential_for(Some(handle.expose()), &presentation, &world.kills)
        .unwrap();
    assert_eq!(first.sequence(), 1);
    assert_eq!(first.handle().claims(), &claims);
    let record = first.record();
    assert_eq!(
        (&record.txn, &record.op, &record.sub, &record.tool),
        (&claims.txn, &claims.op, &claims.sub, &claims.tool)
    );
    assert_eq!((&record.pod, &record.origin), (&claims.pod, &claims.origin));
    assert_eq!((record.sequence, record.at), (1, T0.plus(secs(1))));
    assert_eq!(world.ask(&handle, &claims, T0.plus(secs(2))), Ok(2));
    assert_eq!(world.ask(&handle, &claims, T0.plus(secs(3))), Ok(3));
    assert_eq!(world.gate.tracked_calls(), 1);
}

#[test]
fn a_closed_call_gets_no_credential_though_its_deadline_has_not_passed() {
    let mut world = World::new(GateLimits::DEFAULT);
    let claims = claims(1);
    let handle = world.handle(&claims);
    assert_eq!(world.ask(&handle, &claims, T0), Ok(1));
    world.gate.close_call(&claims.op, T0.plus(secs(2)));
    for after in [2, 3, 29] {
        assert_eq!(
            world.ask(&handle, &claims, T0.plus(secs(after))),
            Err(Withheld::CallClosed)
        );
    }
}

#[test]
fn a_call_closed_before_its_first_outbound_request_stays_closed() {
    // A server that made no request while the call ran must not be able to
    // make one afterwards with the handle it kept.
    let mut world = World::new(GateLimits::DEFAULT);
    let claims = claims(1);
    let handle = world.handle(&claims);
    world.gate.close_call(&claims.op, T0.plus(secs(1)));
    assert_eq!(
        world.ask(&handle, &claims, T0.plus(secs(2))),
        Err(Withheld::CallClosed)
    );
    // Closing one call does not close another.
    let other = common::claims(2);
    let other_handle = world.handle(&other);
    assert_eq!(world.ask(&other_handle, &other, T0.plus(secs(2))), Ok(1));
}

#[test]
fn a_closure_is_remembered_for_as_long_as_any_handle_for_the_call_could_verify() {
    let mut world = World::new(GateLimits::DEFAULT);
    let mut claims = claims(1);
    claims.expires_at = claims.issued_at.plus(MAX_HANDLE_LIFETIME);
    let handle = world.handle(&claims);
    world.gate.close_call(&claims.op, T0);
    let last = UnixMillis(claims.expires_at.as_millis() - 1);
    world.gate.prune(last);
    assert_eq!(world.ask(&handle, &claims, last), Err(Withheld::CallClosed));
    // Once the handle cannot verify, the entry may go.
    world.gate.prune(claims.expires_at.plus(secs(10)));
    assert_eq!(world.gate.tracked_calls(), 0);
    assert_eq!(
        world.ask(&handle, &claims, claims.expires_at.plus(secs(10))),
        Err(Withheld::Invalid(HandleError::Expired))
    );
}

#[test]
fn killing_the_tree_voids_its_handles_at_once() {
    let mut world = World::new(GateLimits::DEFAULT);
    let claims = claims(1);
    let handle = world.handle(&claims);
    assert_eq!(world.ask(&handle, &claims, T0), Ok(1));
    world.kills.txns.borrow_mut().insert(txn(1));
    assert_eq!(world.ask(&handle, &claims, T0), Err(Withheld::TreeKilled));
    // Another tree's handle is untouched.
    let other = common::claims(2);
    let other_handle = world.handle(&other);
    assert_eq!(world.ask(&other_handle, &other, T0), Ok(1));
}

#[test]
fn killing_the_pod_voids_the_handles_it_holds() {
    let mut world = World::new(GateLimits::DEFAULT);
    let claims = claims(1);
    let handle = world.handle(&claims);
    world.kills.pods.borrow_mut().insert(pod("server-a"));
    assert_eq!(world.ask(&handle, &claims, T0), Err(Withheld::PodKilled));
    assert_eq!(world.gate.tracked_calls(), 0);
}

#[test]
fn a_handle_carries_a_bounded_number_of_requests() {
    let mut world = World::new(GateLimits {
        max_requests_per_handle: 3,
        ..GateLimits::DEFAULT
    });
    let claims = claims(1);
    let handle = world.handle(&claims);
    for expected in 1..=3 {
        assert_eq!(world.ask(&handle, &claims, T0), Ok(expected));
    }
    for _ in 0..3 {
        assert_eq!(
            world.ask(&handle, &claims, T0),
            Err(Withheld::RequestBudgetSpent)
        );
    }
}

#[test]
fn a_full_table_refuses_new_calls_until_old_ones_expire() {
    let mut world = World::new(GateLimits {
        max_tracked_calls: 2,
        ..GateLimits::DEFAULT
    });
    let (a, b, c) = (claims(1), claims(2), claims(3));
    let (ha, hb, hc) = (world.handle(&a), world.handle(&b), world.handle(&c));
    assert_eq!(world.ask(&ha, &a, T0), Ok(1));
    assert_eq!(world.ask(&hb, &b, T0), Ok(1));
    assert_eq!(world.ask(&hc, &c, T0), Err(Withheld::Saturated));
    // Calls already in the table are still served.
    assert_eq!(world.ask(&ha, &a, T0), Ok(2));
    // After the first two expire there is room again.
    let mut later = claims(4);
    later.issued_at = T0.plus(secs(31));
    later.expires_at = T0.plus(secs(61));
    let hl = world.handle(&later);
    assert_eq!(world.ask(&hl, &later, T0.plus(secs(31))), Ok(1));
    assert_eq!(world.gate.tracked_calls(), 1);
}

#[test]
fn a_closure_that_cannot_be_recorded_is_never_forgotten_in_the_unsafe_direction() {
    // The table is full of live calls when the gateway reports that call 9
    // ended. There is no room for the tombstone. The gate must not then
    // honour call 9's handle, now or after room appears.
    let mut world = World::new(GateLimits {
        max_tracked_calls: 2,
        ..GateLimits::DEFAULT
    });
    let (a, b) = (claims(1), claims(2));
    let (ha, hb) = (world.handle(&a), world.handle(&b));
    assert_eq!(world.ask(&ha, &a, T0), Ok(1));
    assert_eq!(world.ask(&hb, &b, T0), Ok(1));

    let mut closed = claims(9);
    closed.expires_at = closed.issued_at.plus(MAX_HANDLE_LIFETIME);
    let handle = world.handle(&closed);
    world.gate.close_call(&op(9), T0.plus(secs(1)));

    assert_eq!(
        world.ask(&handle, &closed, T0.plus(secs(2))),
        Err(Withheld::Saturated)
    );
    // Calls 1 and 2 expire and are pruned, so the table has room. Call 9's
    // handle is still inside its lifetime, and still refused.
    let later = T0.plus(secs(120));
    world.gate.prune(later);
    assert_eq!(world.gate.tracked_calls(), 0);
    assert_eq!(world.ask(&handle, &closed, later), Err(Withheld::Saturated));
    // Calls that were live in the table when it happened kept working.
    // A handle issued after the event is honoured again.
    let mut fresh = claims(10);
    fresh.issued_at = later;
    fresh.expires_at = later.plus(secs(30));
    let fresh_handle = world.handle(&fresh);
    assert_eq!(world.ask(&fresh_handle, &fresh, later), Ok(1));
    // The refused handle ends its life refused.
    let last = UnixMillis(closed.expires_at.as_millis() - 1);
    world.gate.prune(last);
    assert_eq!(world.ask(&handle, &closed, last), Err(Withheld::Saturated));
    assert_eq!(
        world.ask(&handle, &closed, closed.expires_at),
        Err(Withheld::Invalid(HandleError::Expired))
    );
}

#[test]
fn the_distrust_after_a_lost_closure_ends_exactly_where_a_handle_could_not_be_for_it() {
    // A closure at `t` that could not be recorded may belong to any handle
    // issued up to `t` plus the clock skew a verifier allows. One issued a
    // millisecond after that cannot be for the closed call.
    let mut world = World::new(GateLimits {
        max_tracked_calls: 2,
        ..GateLimits::DEFAULT
    });
    let (a, b) = (claims(1), claims(2));
    let (ha, hb) = (world.handle(&a), world.handle(&b));
    assert_eq!(world.ask(&ha, &a, T0), Ok(1));
    assert_eq!(world.ask(&hb, &b, T0), Ok(1));
    let closed_at = T0.plus(secs(1));
    world.gate.close_call(&op(9), closed_at);
    let through = closed_at.plus(MAX_ISSUE_SKEW);

    let later = T0.plus(secs(31));
    world.gate.prune(later);
    assert_eq!(world.gate.tracked_calls(), 0);
    let issued = |n: u32, at: UnixMillis| {
        let mut claims = claims(n);
        claims.issued_at = at;
        claims.expires_at = at.plus(secs(60));
        claims
    };
    let on_the_line = issued(9, through);
    let handle = world.handle(&on_the_line);
    assert_eq!(
        world.ask(&handle, &on_the_line, later),
        Err(Withheld::Saturated)
    );
    let past_it = issued(10, UnixMillis(through.as_millis() + 1));
    let handle = world.handle(&past_it);
    assert_eq!(world.ask(&handle, &past_it, later), Ok(1));
}

#[test]
fn a_later_lost_closure_is_not_shortened_by_an_earlier_one_reported_after_it() {
    // Closures reach the gate in no particular order. The distrust reaches
    // as far as the latest of them, whichever was reported last.
    let mut world = World::new(GateLimits {
        max_tracked_calls: 2,
        ..GateLimits::DEFAULT
    });
    let (a, b) = (claims(1), claims(2));
    let (ha, hb) = (world.handle(&a), world.handle(&b));
    assert_eq!(world.ask(&ha, &a, T0), Ok(1));
    assert_eq!(world.ask(&hb, &b, T0), Ok(1));
    world.gate.close_call(&op(9), T0.plus(secs(10)));
    world.gate.close_call(&op(8), T0.plus(secs(1)));

    let later = T0.plus(secs(31));
    world.gate.prune(later);
    let mut ninth = claims(9);
    ninth.issued_at = T0.plus(secs(12));
    ninth.expires_at = ninth.issued_at.plus(secs(60));
    let handle = world.handle(&ninth);
    assert_eq!(world.ask(&handle, &ninth, later), Err(Withheld::Saturated));
}

#[test]
fn a_second_handle_for_one_call_shares_its_state() {
    let mut world = World::new(GateLimits::DEFAULT);
    let first = claims(1);
    let mut second = claims(1);
    second.expires_at = second.expires_at.plus(secs(20));
    let (h1, h2) = (world.handle(&first), world.handle(&second));
    // The longer handle is seen first; the shorter must not shorten the
    // entry's life.
    assert_eq!(world.ask(&h2, &second, T0), Ok(1));
    assert_eq!(world.ask(&h1, &first, T0), Ok(2));
    // The entry lives as long as the longer handle, so its closure does too.
    world.gate.prune(T0.plus(secs(40)));
    assert_eq!(world.gate.tracked_calls(), 1);
    world.gate.close_call(&first.op, T0.plus(secs(40)));
    assert_eq!(
        world.ask(&h2, &second, T0.plus(secs(41))),
        Err(Withheld::CallClosed)
    );
}

#[test]
fn closing_a_call_closes_a_handle_for_it_that_the_gate_has_not_seen() {
    // Two handles exist for one call. The pod used the short one, the call
    // closed, and the short one expired. The long one, never presented
    // before, must still be refused.
    let mut world = World::new(GateLimits::DEFAULT);
    let short = claims(1);
    let mut long = claims(1);
    long.expires_at = long.issued_at.plus(MAX_HANDLE_LIFETIME);
    let (h_short, h_long) = (world.handle(&short), world.handle(&long));
    assert_eq!(world.ask(&h_short, &short, T0), Ok(1));
    world.gate.close_call(&short.op, T0.plus(secs(1)));
    let later = short.expires_at.plus(secs(60));
    world.gate.prune(later);
    assert_eq!(world.ask(&h_long, &long, later), Err(Withheld::CallClosed));
}

#[test]
fn rotating_out_the_signing_key_voids_handles_at_the_gate() {
    let mut world = World::new(GateLimits::DEFAULT);
    let claims = claims(1);
    let handle = world.handle(&claims);
    assert_eq!(world.ask(&handle, &claims, T0), Ok(1));
    let key_id = world.key.key_id();
    world.gate.keys_mut().unpin(&key_id);
    assert_eq!(
        world.ask(&handle, &claims, T0),
        Err(Withheld::Invalid(HandleError::UnknownKey))
    );
}

#[derive(Debug, Clone)]
enum Step {
    Ask(u32),
    Close(u32),
    KillTree(u32),
    Advance(u64),
    Prune,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (0u32..6).prop_map(Step::Ask),
        2 => (0u32..6).prop_map(Step::Close),
        1 => (0u32..6).prop_map(Step::KillTree),
        2 => (1u64..20).prop_map(Step::Advance),
        1 => Just(Step::Prune),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Whatever the order of requests, closures, kills and time, the gate
    /// never grants for a call that was closed, a tree that was killed or a
    /// handle past its deadline, and never grants more than the budget. The
    /// table is small, so the saturated paths are exercised too.
    #[test]
    fn no_sequence_gets_a_credential_after_close_kill_or_deadline(
        steps in prop::collection::vec(step(), 1..60),
        capacity in 1usize..5,
    ) {
        let budget = 4;
        let mut world = World::new(GateLimits {
            max_tracked_calls: capacity,
            max_requests_per_handle: budget,
        });
        let handles: Vec<(CallHandleClaims, CallHandle)> = (0..6)
            .map(|n| {
                let mut claims = claims(n);
                // Staggered deadlines, some as long as a handle may live.
                claims.expires_at = claims.issued_at.plus(secs(10 + 58 * u64::from(n)));
                let handle = world.handle(&claims);
                (claims, handle)
            })
            .collect();
        let mut now = T0;
        let mut closed = BTreeSet::new();
        let mut killed = BTreeSet::new();
        let mut granted = [0u32; 6];
        for step in steps {
            match step {
                Step::Ask(n) => {
                    let (claims, handle) = &handles[n as usize];
                    let result = world.ask(handle, claims, now);
                    if let Ok(sequence) = result {
                        prop_assert!(!closed.contains(&n), "granted after close");
                        prop_assert!(!killed.contains(&n), "granted after kill");
                        prop_assert!(now < claims.expires_at, "granted after deadline");
                        granted[n as usize] += 1;
                        prop_assert_eq!(sequence, granted[n as usize]);
                        prop_assert!(sequence <= budget);
                    }
                    prop_assert!(world.gate.tracked_calls() <= capacity);
                }
                Step::Close(n) => {
                    world.gate.close_call(&op(n), now);
                    closed.insert(n);
                    prop_assert!(world.gate.tracked_calls() <= capacity);
                }
                Step::KillTree(n) => {
                    world.kills.txns.borrow_mut().insert(txn(n));
                    killed.insert(n);
                }
                Step::Advance(seconds) => now = now.plus(secs(seconds)),
                Step::Prune => world.gate.prune(now),
            }
        }
    }
}
