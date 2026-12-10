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
        let gate = HandleGate::new(pinned(&key), limits, started());
        Self {
            key,
            gate,
            kills: Kills::default(),
        }
    }

    /// Replaces the gate with one that starts at `at` and knows nothing of
    /// what the old one saw, as a restarted egress point would.
    fn restart(&mut self, limits: GateLimits, at: UnixMillis) {
        self.gate = HandleGate::new(pinned(&self.key), limits, at);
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

/// When the gate in these tests started: long enough before `T0` that a
/// handle issued at `T0` is one it was running for.
fn started() -> UnixMillis {
    UnixMillis(T0.as_millis() - 10_000)
}

fn before(instant: UnixMillis) -> UnixMillis {
    UnixMillis(instant.as_millis() - 1)
}

fn after(instant: UnixMillis) -> UnixMillis {
    UnixMillis(instant.as_millis() + 1)
}

/// A handle for call `n` issued at `issued_at` that lives for `life`.
fn issued(n: u32, issued_at: UnixMillis, life: Duration) -> CallHandleClaims {
    let mut claims = claims(n);
    claims.issued_at = issued_at;
    claims.expires_at = issued_at.plus(life);
    claims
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
    world
        .gate
        .close_call(&claims.op, claims.expires_at, T0.plus(secs(2)));
    for later in [2, 3, 29] {
        assert_eq!(
            world.ask(&handle, &claims, T0.plus(secs(later))),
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
    world
        .gate
        .close_call(&claims.op, claims.expires_at, T0.plus(secs(1)));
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
fn a_closure_is_remembered_until_the_handle_could_no_longer_verify() {
    let mut world = World::new(GateLimits::DEFAULT);
    let claims = issued(1, T0, MAX_HANDLE_LIFETIME);
    let handle = world.handle(&claims);
    world.gate.close_call(&claims.op, claims.expires_at, T0);
    let last = before(claims.expires_at);
    world.gate.prune(last);
    assert_eq!(world.ask(&handle, &claims, last), Err(Withheld::CallClosed));
    // From the deadline on the handle does not verify, so the entry may go.
    world.gate.prune(claims.expires_at);
    assert_eq!(world.gate.tracked_calls(), 0);
    assert_eq!(
        world.ask(&handle, &claims, claims.expires_at),
        Err(Withheld::Invalid(HandleError::Expired))
    );
}

#[test]
fn a_closure_for_an_unseen_call_is_kept_no_longer_than_its_reported_deadline() {
    // The gateway reports the deadline with the closure. A call with the
    // usual thirty seconds costs the table thirty seconds, not the longest
    // life any handle could have, so closures alone cannot fill it at the
    // rate calls ordinarily end.
    let mut world = World::new(GateLimits::DEFAULT);
    let deadline = T0.plus(secs(30));
    world.gate.close_call(&op(1), deadline, T0);
    assert_eq!(world.gate.tracked_calls(), 1);
    world.gate.prune(before(deadline));
    assert_eq!(world.gate.tracked_calls(), 1);
    world.gate.prune(deadline);
    assert_eq!(world.gate.tracked_calls(), 0);

    // A deadline that has already passed needs no record at all.
    world.gate.close_call(&op(2), T0, T0);
    world.gate.close_call(&op(3), before(T0), T0);
    assert_eq!(world.gate.tracked_calls(), 0);
    world.gate.close_call(&op(4), after(T0), T0);
    assert_eq!(world.gate.tracked_calls(), 1);
}

#[test]
fn a_reported_deadline_no_handle_could_have_is_cut_to_the_longest_one() {
    // A closure that names a deadline an hour away must not hold its place
    // in the table for an hour: no handle issued by now lives that long.
    let mut world = World::new(GateLimits::DEFAULT);
    world.gate.close_call(&op(1), T0.plus(secs(3600)), T0);
    let longest = T0.plus(MAX_ISSUE_SKEW).plus(MAX_HANDLE_LIFETIME);
    world.gate.prune(before(longest));
    assert_eq!(world.gate.tracked_calls(), 1);
    world.gate.prune(longest);
    assert_eq!(world.gate.tracked_calls(), 0);
}

#[test]
fn closing_a_call_the_gate_has_seen_never_shortens_what_it_remembers() {
    // The handle the pod used lives for five minutes. A closure that
    // reports a shorter deadline must not let the entry go while that
    // handle still verifies.
    let mut world = World::new(GateLimits::DEFAULT);
    let claims = issued(1, T0, MAX_HANDLE_LIFETIME);
    let handle = world.handle(&claims);
    assert_eq!(world.ask(&handle, &claims, T0), Ok(1));
    world
        .gate
        .close_call(&claims.op, T0.plus(secs(30)), T0.plus(secs(1)));
    let last = before(claims.expires_at);
    world.gate.prune(last);
    assert_eq!(world.ask(&handle, &claims, last), Err(Withheld::CallClosed));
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
fn a_call_has_one_handle_and_another_for_it_is_refused() {
    // The Token Service issues one handle for one call. A second handle
    // that names the same call and says anything else is not a second key
    // to the same door: it gets nothing while the gate remembers the call.
    let mut world = World::new(GateLimits {
        max_requests_per_handle: 2,
        ..GateLimits::DEFAULT
    });
    let first = claims(1);
    let handle = world.handle(&first);
    assert_eq!(world.ask(&handle, &first, T0), Ok(1));

    let mut longer = first.clone();
    longer.expires_at = longer.expires_at.plus(secs(20));
    let mut other_tree = first.clone();
    other_tree.txn = txn(2);
    let mut other_pod = first.clone();
    other_pod.pod = pod("server-b");
    let mut other_origin = first.clone();
    other_origin.origin = common::origin("api.other.example");
    let mut other_subject = first.clone();
    other_subject.sub = tatarus_core::Subject::parse("usr_0000000000000001").unwrap();
    for (what, second) in [
        ("deadline", &longer),
        ("tree", &other_tree),
        ("pod", &other_pod),
        ("origin", &other_origin),
        ("subject", &other_subject),
    ] {
        let second_handle = world.handle(second);
        assert_eq!(
            world.ask(&second_handle, second, T0),
            Err(Withheld::AnotherHandle),
            "{what}"
        );
    }
    // The refused handles changed nothing: the call's own handle goes on
    // counting from where it was, and the table still holds one call.
    assert_eq!(world.ask(&handle, &first, T0), Ok(2));
    assert_eq!(world.gate.tracked_calls(), 1);

    // A second handle is not a second budget.
    assert_eq!(
        world.ask(&handle, &first, T0),
        Err(Withheld::RequestBudgetSpent)
    );
    let longer_handle = world.handle(&longer);
    assert_eq!(
        world.ask(&longer_handle, &longer, T0),
        Err(Withheld::AnotherHandle)
    );
}

#[test]
fn a_second_handle_cannot_carry_a_call_out_of_a_killed_tree() {
    // The call's tree is killed. A handle that names the same call under a
    // tree that is alive must not be honoured in its place.
    let mut world = World::new(GateLimits::DEFAULT);
    let first = claims(1);
    let handle = world.handle(&first);
    assert_eq!(world.ask(&handle, &first, T0), Ok(1));
    world.kills.txns.borrow_mut().insert(txn(1));
    assert_eq!(world.ask(&handle, &first, T0), Err(Withheld::TreeKilled));
    let mut moved = first.clone();
    moved.txn = txn(2);
    let moved_handle = world.handle(&moved);
    assert_eq!(
        world.ask(&moved_handle, &moved, T0),
        Err(Withheld::AnotherHandle)
    );
}

#[test]
fn the_same_handle_presented_again_shares_the_calls_state() {
    // Two mints of the same claims are the same handle to the gate, whether
    // or not the signatures are the same bytes.
    let mut world = World::new(GateLimits::DEFAULT);
    let claims = claims(1);
    let (first, again) = (world.handle(&claims), world.handle(&claims));
    assert_eq!(world.ask(&first, &claims, T0), Ok(1));
    assert_eq!(world.ask(&again, &claims, T0), Ok(2));
    assert_eq!(world.gate.tracked_calls(), 1);
}

#[test]
fn a_closed_call_stays_closed_to_a_second_handle_for_it() {
    // Two handles exist for one call. The pod used the short one and the
    // call closed. The gateway reports the latest deadline it forwarded, so
    // the long one is refused after the short one has expired.
    let mut world = World::new(GateLimits::DEFAULT);
    let short = claims(1);
    let long = issued(1, T0, MAX_HANDLE_LIFETIME);
    let (h_short, h_long) = (world.handle(&short), world.handle(&long));
    assert_eq!(world.ask(&h_short, &short, T0), Ok(1));
    world
        .gate
        .close_call(&short.op, long.expires_at, T0.plus(secs(1)));
    assert_eq!(
        world.ask(&h_long, &long, T0.plus(secs(2))),
        Err(Withheld::CallClosed)
    );
    let later = short.expires_at.plus(secs(60));
    world.gate.prune(later);
    assert_eq!(world.ask(&h_long, &long, later), Err(Withheld::CallClosed));
}

#[test]
fn a_gate_that_has_just_started_does_not_honour_handles_from_before_it() {
    // The call ran, used its handle and was closed. Then the egress point
    // restarted and lost its table. The pod still holds the handle, which
    // verifies for another four minutes. The new gate cannot know the call
    // was closed, so it must not honour it, nor give it a fresh budget.
    let limits = GateLimits {
        max_requests_per_handle: 1,
        ..GateLimits::DEFAULT
    };
    let mut world = World::new(limits);
    let closed = issued(1, T0, MAX_HANDLE_LIFETIME);
    let spent = issued(2, T0, MAX_HANDLE_LIFETIME);
    let (h_closed, h_spent) = (world.handle(&closed), world.handle(&spent));
    assert_eq!(world.ask(&h_closed, &closed, T0), Ok(1));
    assert_eq!(world.ask(&h_spent, &spent, T0), Ok(1));
    world
        .gate
        .close_call(&closed.op, closed.expires_at, T0.plus(secs(1)));
    assert_eq!(
        world.ask(&h_spent, &spent, T0.plus(secs(1))),
        Err(Withheld::RequestBudgetSpent)
    );

    let restarted_at = T0.plus(secs(60));
    world.restart(limits, restarted_at);
    for now in [
        restarted_at,
        restarted_at.plus(secs(120)),
        before(closed.expires_at),
    ] {
        assert_eq!(
            world.ask(&h_closed, &closed, now),
            Err(Withheld::PredatesGate)
        );
        assert_eq!(
            world.ask(&h_spent, &spent, now),
            Err(Withheld::PredatesGate)
        );
    }
    assert_eq!(world.gate.tracked_calls(), 0);
    // A closure the new gate is told about still closes.
    world
        .gate
        .close_call(&spent.op, spent.expires_at, restarted_at.plus(secs(121)));
    assert_eq!(
        world.ask(&h_spent, &spent, restarted_at.plus(secs(122))),
        Err(Withheld::CallClosed)
    );
}

#[test]
fn the_distrust_after_a_start_ends_exactly_where_a_handle_could_not_predate_it() {
    // A closure made before the gate started may belong to any handle
    // issued up to the start plus the clock skew a verifier allows. One
    // issued a millisecond after that cannot have been closed before the
    // gate was there to hear of it.
    let mut world = World::new(GateLimits::DEFAULT);
    let line = started().plus(MAX_ISSUE_SKEW);
    let now = line.plus(secs(1));
    let on_the_line = issued(1, line, secs(30));
    let handle = world.handle(&on_the_line);
    assert_eq!(
        world.ask(&handle, &on_the_line, now),
        Err(Withheld::PredatesGate)
    );
    let long_before = issued(2, before(started()), secs(30));
    let handle = world.handle(&long_before);
    assert_eq!(
        world.ask(&handle, &long_before, now),
        Err(Withheld::PredatesGate)
    );
    let past_it = issued(3, after(line), secs(30));
    let handle = world.handle(&past_it);
    assert_eq!(world.ask(&handle, &past_it, now), Ok(1));
    assert_eq!(world.gate.tracked_calls(), 1);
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
    let later = issued(4, T0.plus(secs(31)), secs(30));
    let hl = world.handle(&later);
    assert_eq!(world.ask(&hl, &later, T0.plus(secs(31))), Ok(1));
    assert_eq!(world.gate.tracked_calls(), 1);
}

/// A world whose two-entry table is full of live calls, so that the next
/// closure reported for an unseen call cannot be recorded.
fn full_world() -> World {
    let mut world = World::new(GateLimits {
        max_tracked_calls: 2,
        ..GateLimits::DEFAULT
    });
    let (a, b) = (claims(1), claims(2));
    let (ha, hb) = (world.handle(&a), world.handle(&b));
    assert_eq!(world.ask(&ha, &a, T0), Ok(1));
    assert_eq!(world.ask(&hb, &b, T0), Ok(1));
    world
}

#[test]
fn a_closure_that_cannot_be_recorded_is_never_forgotten_in_the_unsafe_direction() {
    // The table is full of live calls when the gateway reports that call 9
    // ended. There is no room for the record. The gate must not then honour
    // call 9's handle, now or after room appears.
    let mut world = full_world();
    let closed = issued(9, T0, MAX_HANDLE_LIFETIME);
    let handle = world.handle(&closed);
    world
        .gate
        .close_call(&op(9), closed.expires_at, T0.plus(secs(1)));
    assert_eq!(world.gate.tracked_calls(), 2);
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
    // A handle that outlives the lost closure's deadline cannot be the
    // closed call's, and is honoured again.
    let fresh = issued(10, later, secs(181));
    assert!(fresh.expires_at > closed.expires_at);
    let fresh_handle = world.handle(&fresh);
    assert_eq!(world.ask(&fresh_handle, &fresh, later), Ok(1));
    // The refused handle ends its life refused.
    let last = before(closed.expires_at);
    world.gate.prune(last);
    assert_eq!(world.ask(&handle, &closed, last), Err(Withheld::Saturated));
    assert_eq!(
        world.ask(&handle, &closed, closed.expires_at),
        Err(Withheld::Invalid(HandleError::Expired))
    );
}

#[test]
fn the_distrust_after_a_lost_closure_ends_exactly_at_its_deadline() {
    // A closure that could not be recorded may belong to any handle whose
    // deadline is no later than the one reported with it. A handle that
    // lives a millisecond longer is some other call's.
    let mut world = full_world();
    let deadline = T0.plus(secs(90));
    world.gate.close_call(&op(9), deadline, T0.plus(secs(1)));

    let later = T0.plus(secs(31));
    world.gate.prune(later);
    assert_eq!(world.gate.tracked_calls(), 0);
    let ends_at = |n: u32, expires_at: UnixMillis| {
        let mut claims = claims(n);
        claims.issued_at = later;
        claims.expires_at = expires_at;
        claims
    };
    let on_the_line = ends_at(9, deadline);
    let handle = world.handle(&on_the_line);
    assert_eq!(
        world.ask(&handle, &on_the_line, later),
        Err(Withheld::Saturated)
    );
    let inside_it = ends_at(8, before(deadline));
    let handle = world.handle(&inside_it);
    assert_eq!(
        world.ask(&handle, &inside_it, later),
        Err(Withheld::Saturated)
    );
    let past_it = ends_at(10, after(deadline));
    let handle = world.handle(&past_it);
    assert_eq!(world.ask(&handle, &past_it, later), Ok(1));
}

#[test]
fn a_lost_closure_with_a_later_deadline_is_not_shortened_by_one_reported_after_it() {
    // Closures reach the gate in no particular order. The distrust reaches
    // as far as the latest deadline among them, whichever was reported last.
    let mut world = full_world();
    world
        .gate
        .close_call(&op(9), T0.plus(secs(90)), T0.plus(secs(1)));
    world
        .gate
        .close_call(&op(8), T0.plus(secs(40)), T0.plus(secs(2)));

    let later = T0.plus(secs(31));
    world.gate.prune(later);
    let ninth = issued(9, T0.plus(secs(30)), secs(60));
    let handle = world.handle(&ninth);
    assert_eq!(world.ask(&handle, &ninth, later), Err(Withheld::Saturated));
}

#[test]
fn a_lost_closure_whose_deadline_has_passed_leaves_no_distrust() {
    // Nothing needs remembering for a handle that no longer verifies, so a
    // late report against a full table costs later calls nothing.
    let mut world = full_world();
    world.gate.close_call(&op(9), T0, T0.plus(secs(1)));
    let later = T0.plus(secs(31));
    let fresh = issued(10, later, secs(30));
    let handle = world.handle(&fresh);
    assert_eq!(world.ask(&handle, &fresh, later), Ok(1));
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
    Restart,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        8 => (0u32..6).prop_map(Step::Ask),
        4 => (0u32..6).prop_map(Step::Close),
        2 => (0u32..6).prop_map(Step::KillTree),
        4 => (1u64..20).prop_map(Step::Advance),
        2 => Just(Step::Prune),
        1 => Just(Step::Restart),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever the order of requests, closures, kills, restarts and time,
    /// the gate never grants for a call that was closed, a tree that was
    /// killed, a handle past its deadline or a handle that predates the
    /// gate, and never grants more than the budget, across restarts too.
    /// The table is small, so the saturated paths are exercised.
    #[test]
    fn no_sequence_gets_a_credential_after_close_kill_deadline_or_restart(
        steps in prop::collection::vec(step(), 1..80),
        capacity in 1usize..5,
    ) {
        let budget = 4;
        let limits = GateLimits {
            max_tracked_calls: capacity,
            max_requests_per_handle: budget,
        };
        let mut world = World::new(limits);
        let handles: Vec<(CallHandleClaims, CallHandle)> = (0..6)
            .map(|n| {
                // Staggered issue times and deadlines, the longest as long
                // as a handle may live.
                let claims = issued(
                    n,
                    T0.plus(secs(7 * u64::from(n))),
                    secs(10 + 58 * u64::from(n)),
                );
                let handle = world.handle(&claims);
                (claims, handle)
            })
            .collect();
        let mut now = T0;
        let mut gate_started = started();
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
                        prop_assert!(
                            claims.issued_at > gate_started.plus(MAX_ISSUE_SKEW),
                            "granted to a handle from before the gate"
                        );
                        granted[n as usize] += 1;
                        prop_assert_eq!(sequence, granted[n as usize]);
                        prop_assert!(sequence <= budget);
                    }
                    prop_assert!(world.gate.tracked_calls() <= capacity);
                }
                Step::Close(n) => {
                    let claims = &handles[n as usize].0;
                    // A call is closed after its handle was issued. The
                    // issuer's clock may run ahead by the allowed skew.
                    if claims.issued_at <= now.plus(MAX_ISSUE_SKEW) {
                        world.gate.close_call(&op(n), claims.expires_at, now);
                        closed.insert(n);
                    }
                    prop_assert!(world.gate.tracked_calls() <= capacity);
                }
                Step::KillTree(n) => {
                    world.kills.txns.borrow_mut().insert(txn(n));
                    killed.insert(n);
                }
                Step::Advance(seconds) => now = now.plus(secs(seconds)),
                Step::Prune => world.gate.prune(now),
                Step::Restart => {
                    world.restart(limits, now);
                    gate_started = now;
                }
            }
        }
    }
}
