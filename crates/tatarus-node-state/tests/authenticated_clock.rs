//! The node's own clock cannot keep it fresh (`RMP-040`; `CCA-020`, `CCA-021`
//! from the `swarm-audit-6975c446` audit of the closed PRs).
//!
//! Before the fix the ladder aged only by the wall clock the caller passed in.
//! A host clock held just after a verified statement kept the node `Fresh`,
//! even while every newer heartbeat was refused for skew. The refusal did not
//! mark the node stale either. The default skew bound was 2 s, against the
//! specification's 500 ms.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tatarus_core::KeyId;
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_node_state::time::MonotonicClock;
use tatarus_node_state::{AuthenticatedTimeGuard, MAX_AUTH_TIME_SKEW, TimeError, TimeSourceKind};
use tatarus_revocation::{Freshness, Operation};

mod common;

use common::{Authority, CLUSTER, SECOND, seconds_after_now, t_now};

fn millis(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn nts_key() -> KeyId {
    SigningKey::generate(SignatureAlgorithm::Ed25519)
        .unwrap()
        .public_key()
        .key_id()
}

/// A monotonic clock the test moves by hand.
#[derive(Clone)]
struct ManualClock {
    base: Instant,
    elapsed_ms: Arc<AtomicU64>,
}

impl ManualClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            elapsed_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn advance(&self, by: Duration) {
        let ms = u64::try_from(by.as_millis()).unwrap();
        self.elapsed_ms.fetch_add(ms, Ordering::SeqCst);
    }

    fn clock(&self) -> MonotonicClock {
        let this = self.clone();
        MonotonicClock::from_fn(move || {
            this.base
                .checked_add(Duration::from_millis(
                    this.elapsed_ms.load(Ordering::SeqCst),
                ))
                .unwrap()
        })
    }
}

/// A guard on a manual monotonic clock that has accepted the statement at
/// `t_now` with the host clock reading `t_now`.
fn fresh_guard(authority: &Authority) -> (AuthenticatedTimeGuard, ManualClock) {
    let monotonic = ManualClock::new();
    let mut guard = AuthenticatedTimeGuard::new(CLUSTER, MAX_AUTH_TIME_SKEW)
        .with_monotonic_clock(monotonic.clock());
    let statement = authority.statement(t_now(), 500, 7);
    guard
        .accept_freshness_statement(&statement, &authority.roots, t_now())
        .unwrap();
    assert_eq!(guard.freshness_at(t_now()), Freshness::Fresh);
    (guard, monotonic)
}

#[test]
fn the_default_skew_is_the_specifications_500_ms() {
    assert_eq!(MAX_AUTH_TIME_SKEW, millis(500));
    let mut guard = AuthenticatedTimeGuard::new(CLUSTER, MAX_AUTH_TIME_SKEW);
    let key = nts_key();
    guard.register_nts_key(key.clone());
    let kind = TimeSourceKind::AuthenticatedNts { server_key_id: key };
    let local = t_now();
    assert!(matches!(
        guard.accept_time_sample(&kind, local.plus(millis(501)), local),
        Err(TimeError::ExcessiveSkew { .. })
    ));
    guard
        .accept_time_sample(&kind, local.plus(millis(500)), local)
        .unwrap();
}

#[test]
fn a_wall_clock_held_still_does_not_keep_the_node_fresh() {
    let authority = Authority::new();
    let (guard, monotonic) = fresh_guard(&authority);
    let held = t_now().plus(SECOND);

    for (elapsed, expected) in [
        (millis(1_000), Freshness::Fresh),
        (millis(2_000), Freshness::Warning),
        (millis(3_000), Freshness::Restricted),
        (millis(25_000), Freshness::SustainedPartition),
        (Duration::from_secs(15 * 60), Freshness::Contained),
    ] {
        monotonic.advance(elapsed);
        let ladder = guard.freshness_at(held);
        assert_eq!(
            ladder, expected,
            "the wall clock held at +1 s, monotonic time moved on by {elapsed:?}"
        );
    }
    assert!(
        !guard
            .freshness_at(held)
            .permits(Operation::HighImpact, true)
    );
}

#[test]
fn a_heartbeat_that_refutes_the_local_clock_marks_the_node_stale() {
    let authority = Authority::new();
    let (mut guard, _monotonic) = fresh_guard(&authority);
    let held = t_now().plus(millis(200));

    // The next heartbeat is 1 s later; the host clock still reads +200 ms.
    let next = authority.statement(seconds_after_now(1), 501, 7);
    let refused = guard.accept_freshness_statement(&next, &authority.roots, held);
    assert!(
        matches!(refused, Err(TimeError::ExcessiveSkew { .. })),
        "{refused:?}"
    );
    assert!(guard.clock_stale());
    assert_eq!(guard.freshness_at(held), Freshness::Restricted);
    assert!(
        !guard
            .freshness_at(held)
            .permits(Operation::HighImpact, true)
    );

    // A heartbeat that agrees with the clock again clears the mark.
    guard
        .accept_freshness_statement(&next, &authority.roots, seconds_after_now(1))
        .unwrap();
    assert!(!guard.clock_stale());
    assert_eq!(guard.freshness_at(seconds_after_now(1)), Freshness::Fresh);
}

#[test]
fn a_replayed_older_statement_does_not_mark_the_node_stale() {
    // Otherwise anyone holding an old heartbeat could degrade every node.
    let authority = Authority::new();
    let (mut guard, _monotonic) = fresh_guard(&authority);
    let captured = authority.statement(t_now().minus(Duration::from_secs(60)), 500, 7);
    let refused = guard.accept_freshness_statement(&captured, &authority.roots, t_now());
    assert!(refused.is_err());
    assert!(!guard.clock_stale());
    assert_eq!(guard.freshness_at(t_now()), Freshness::Fresh);
}

#[test]
fn only_an_authenticated_time_sample_can_mark_the_node_stale() {
    let authority = Authority::new();
    let (mut guard, _monotonic) = fresh_guard(&authority);
    let unregistered = TimeSourceKind::AuthenticatedNts {
        server_key_id: nts_key(),
    };
    let far = seconds_after_now(5);
    for kind in [TimeSourceKind::UnauthenticatedNtp, unregistered] {
        assert!(guard.accept_time_sample(&kind, far, t_now()).is_err());
        assert!(!guard.clock_stale(), "{kind:?} marked the node stale");
    }

    let key = nts_key();
    guard.register_nts_key(key.clone());
    let registered = TimeSourceKind::AuthenticatedNts { server_key_id: key };
    assert!(matches!(
        guard.accept_time_sample(&registered, far, t_now()),
        Err(TimeError::ExcessiveSkew { .. })
    ));
    assert!(guard.clock_stale());
    assert_eq!(guard.freshness_at(t_now()), Freshness::Restricted);
}

/// A bare time labelled as a signed statement is the caller's word, not a
/// verified statement. It is refused, so it neither marks the node stale nor
/// counts as authority contact that would keep a real heartbeat from marking
/// it.
#[test]
fn a_bare_sample_labelled_as_a_signed_statement_is_refused() {
    let authority = Authority::new();
    let (mut guard, _monotonic) = fresh_guard(&authority);
    let kind = TimeSourceKind::SignedFreshnessStatement;
    assert!(matches!(
        guard.accept_time_sample(&kind, seconds_after_now(5), t_now()),
        Err(TimeError::UnauthenticatedSource)
    ));
    assert!(
        !guard.clock_stale(),
        "a mislabelled sample marked the node stale"
    );

    // A host clock ten minutes ahead, and a mislabelled sample that agrees
    // with it. A real heartbeat then refutes that clock and marks it stale.
    let ahead = seconds_after_now(600);
    assert!(matches!(
        guard.accept_time_sample(&kind, ahead, ahead),
        Err(TimeError::UnauthenticatedSource)
    ));
    let next = authority.statement(seconds_after_now(1), 501, 7);
    assert!(matches!(
        guard.accept_freshness_statement(&next, &authority.roots, ahead),
        Err(TimeError::ExcessiveSkew { .. })
    ));
    assert!(
        guard.clock_stale(),
        "a mislabelled sample kept a real heartbeat from marking the clock stale"
    );
}

#[test]
fn a_stale_node_still_steps_down_the_rest_of_the_ladder() {
    let authority = Authority::new();
    let (mut guard, monotonic) = fresh_guard(&authority);
    let next = authority.statement(seconds_after_now(1), 501, 7);
    let refused = guard.accept_freshness_statement(&next, &authority.roots, t_now());
    assert!(matches!(refused, Err(TimeError::ExcessiveSkew { .. })));
    assert!(guard.clock_stale());
    monotonic.advance(Duration::from_secs(16 * 60));
    assert_eq!(guard.freshness_at(t_now()), Freshness::Contained);
}

#[test]
fn each_accepted_heartbeat_restarts_the_monotonic_age() {
    let authority = Authority::new();
    let (mut guard, monotonic) = fresh_guard(&authority);
    monotonic.advance(Duration::from_secs(4));
    let next = authority.statement(seconds_after_now(4), 501, 7);
    guard
        .accept_freshness_statement(&next, &authority.roots, seconds_after_now(4))
        .unwrap();
    assert_eq!(guard.freshness_at(seconds_after_now(4)), Freshness::Fresh);
}

/// Re-presents the statement `fresh_guard` accepted, every 2 s of monotonic
/// time for 20 minutes, with the host clock held at `held`.
fn replay_newest_for_twenty_minutes(
    guard: &mut AuthenticatedTimeGuard,
    monotonic: &ManualClock,
    authority: &Authority,
    held: tatarus_core::UnixMillis,
) {
    let replayed = authority.statement(t_now(), 500, 7);
    for _ in 0..600 {
        monotonic.advance(millis(2_000));
        guard
            .accept_freshness_statement(&replayed, &authority.roots, held)
            .unwrap();
    }
}

/// A heartbeat carries no nonce, so a captured copy of the newest accepted
/// statement replays freely. Re-presenting it proves no new contact with the
/// authority: it must not restart the monotonic age, or a host clock held
/// still stays `Fresh` for as long as the copy is replayed (`CCA-020`).
#[test]
fn a_replayed_newest_statement_does_not_restart_the_age() {
    let authority = Authority::new();
    let (mut guard, monotonic) = fresh_guard(&authority);
    let held = t_now();
    replay_newest_for_twenty_minutes(&mut guard, &monotonic, &authority, held);
    assert_eq!(guard.freshness_at(held), Freshness::Contained);
}

/// Once a newer heartbeat has refuted the host clock, replaying the statement
/// the node already holds must not clear the mark (`CCA-020`). Only a
/// statement newer than every time the node holds clears it.
#[test]
fn a_replayed_newest_statement_does_not_clear_a_refuted_clock() {
    let authority = Authority::new();
    let (mut guard, monotonic) = fresh_guard(&authority);
    let held = t_now();
    let newer = authority.statement(seconds_after_now(10), 501, 7);
    assert!(matches!(
        guard.accept_freshness_statement(&newer, &authority.roots, held),
        Err(TimeError::ExcessiveSkew { .. })
    ));
    assert!(guard.clock_stale());

    replay_newest_for_twenty_minutes(&mut guard, &monotonic, &authority, held);
    assert!(guard.clock_stale(), "a replay cleared the refuted clock");
    assert_eq!(guard.freshness_at(held), Freshness::Contained);

    // A statement that is newer, and agrees with the host clock, is real
    // contact: it restarts the age and clears the mark.
    let next = authority.statement(t_now().plus(millis(400)), 502, 7);
    guard
        .accept_freshness_statement(&next, &authority.roots, held)
        .unwrap();
    assert!(!guard.clock_stale());
    assert_eq!(guard.freshness_at(held), Freshness::Fresh);

    // That statement was accepted while the host clock lagged it by 400 ms,
    // so the verified time is the host's, not the statement's. Replaying it
    // still proves nothing new.
    for _ in 0..600 {
        monotonic.advance(millis(2_000));
        guard
            .accept_freshness_statement(&next, &authority.roots, held)
            .unwrap();
    }
    assert_eq!(guard.freshness_at(held), Freshness::Contained);
}
