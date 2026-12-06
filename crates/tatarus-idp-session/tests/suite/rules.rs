//! The edges of each rule.

use std::sync::atomic::Ordering;
use std::time::Duration;

use tatarus_idp_session::{
    Answer, Basis, Ceiling, CheckFailure, Effect, MAX_LIVE_TREES, NoAnswer, PolicyError, Refusal,
    SessionKey, SessionPolicy, Signals, check_session, retry_ending,
};

use crate::common::*;

fn polled() -> SessionPolicy {
    SessionPolicy::with_defaults(Signals::IntrospectionOnly)
}

#[test]
fn an_answer_stands_for_one_interval_plus_the_timeout_and_no_longer() {
    let policy = polled();
    assert_eq!(policy.proof_lifetime(), Duration::from_secs(70));
    let mut s = session(Duration::from_secs(30));
    s.start_tree(txn(1), T0, &policy).unwrap();
    s.record(Answer::Active, at(100));
    assert_eq!(
        s.ceiling(at(170), &policy),
        Ok(Ceiling::Until {
            at: at(170),
            basis: Basis::SessionCheck { at: at(100) }
        })
    );
    // One millisecond past the horizon the answer is overdue, and with the
    // edge token long expired the expiry rule refuses, naming the overdue
    // check.
    let just_after = at(170).plus(Duration::from_millis(1));
    assert_eq!(
        s.ceiling(just_after, &policy),
        Err(Refusal::EdgeTokenExpired {
            expired_at: at(30),
            failed_check: Some(CheckFailure::Overdue)
        })
    );
}

#[test]
fn a_live_session_is_never_held_to_less_than_its_edge_token() {
    // A check proves the session alive; the edge token's own expiry is also
    // a proof. The ceiling is the later of the two.
    let policy = polled();
    let mut s = session(Duration::from_secs(3600));
    s.record(Answer::Active, at(10));
    assert_eq!(
        s.ceiling(at(20), &policy),
        Ok(Ceiling::Until {
            at: at(3600),
            basis: Basis::EdgeToken
        })
    );
}

#[test]
fn before_any_check_the_edge_token_carries_the_session() {
    let policy = polled();
    let s = session(Duration::from_secs(300));
    assert_eq!(
        s.ceiling(at(10), &policy),
        Ok(Ceiling::Until {
            at: at(300),
            basis: Basis::EdgeToken
        })
    );
    assert_eq!(
        s.ceiling(at(300), &policy),
        Err(Refusal::EdgeTokenExpired {
            expired_at: at(300),
            failed_check: None
        })
    );
}

#[test]
fn a_good_answer_after_a_failure_restores_the_session() {
    let policy = polled();
    let mut s = session(Duration::from_secs(30));
    s.record(Answer::Failed(CheckFailure::NoAnswer), at(40));
    assert!(s.ceiling(at(41), &policy).is_err());
    s.record(Answer::Active, at(100));
    assert!(s.ceiling(at(101), &policy).is_ok());
}

#[test]
fn an_ended_session_stays_ended() {
    let policy = polled();
    let mut s = session(Duration::from_secs(3600));
    s.start_tree(txn(1), T0, &policy).unwrap();
    assert_eq!(
        s.record(Answer::Inactive, at(5)),
        Effect::EndTrees(vec![txn(1)])
    );
    // A later good answer, a new edge token and a new tree change nothing.
    assert_eq!(s.record(Answer::Active, at(6)), Effect::None);
    s.present_edge_token(at(7200));
    assert_eq!(
        s.ceiling(at(10), &policy),
        Err(Refusal::SessionEnded { at: at(5) })
    );
    assert_eq!(
        s.start_tree(txn(2), at(10), &policy),
        Err(Refusal::SessionEnded { at: at(5) })
    );
    assert!(s.live_trees().is_empty());
    // Even a provider kind that sets no bound refuses an ended session.
    assert_eq!(
        s.ceiling(at(10), &SessionPolicy::with_defaults(Signals::PushOnly)),
        Err(Refusal::SessionEnded { at: at(5) })
    );
}

#[test]
fn a_tree_cannot_start_when_a_renewal_could_not() {
    let policy = SessionPolicy::with_defaults(Signals::Neither);
    let mut s = session(Duration::from_secs(60));
    assert!(s.start_tree(txn(1), at(59), &policy).is_ok());
    assert!(s.start_tree(txn(2), at(60), &policy).is_err());
    assert_eq!(s.live_trees().len(), 1);
    s.end_tree(&txn(1));
    assert!(s.live_trees().is_empty());
}

#[test]
fn the_number_of_live_trees_is_bounded() {
    let policy = SessionPolicy::with_defaults(Signals::PushOnly);
    let mut s = session(Duration::from_secs(60));
    for n in 0..MAX_LIVE_TREES {
        let mut bytes = [0_u8; 16];
        bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
        s.start_tree(tatarus_core::Txn::from_random(bytes), T0, &policy)
            .unwrap();
    }
    assert_eq!(
        s.start_tree(txn(0xff), T0, &policy),
        Err(Refusal::TooManyTrees)
    );
    // A tree already held may be started again (a repeated call).
    let first = s.live_trees().iter().next().cloned().unwrap();
    assert!(s.start_tree(first, T0, &policy).is_ok());
}

#[test]
fn an_ending_the_list_could_not_take_is_retried_and_the_session_refuses_meanwhile() {
    let policy = polled();
    let provider = Provider::default();
    let ends = Ends::default();
    let mut s = session(Duration::from_secs(3600));
    s.start_tree(txn(1), T0, &policy).unwrap();
    s.start_tree(txn(2), T0, &policy).unwrap();
    ends.down.store(true, Ordering::SeqCst);
    provider.then(Ok(inactive()));
    let report = check_session(&mut s, &provider, &ends, at(1));
    assert_eq!(report.answer, Answer::Inactive);
    assert_eq!(report.trees_ended, 2);
    assert!(report.ending_pending);
    assert_eq!(s.trees_to_end().len(), 2);
    assert!(s.ceiling(at(2), &policy).is_err());

    ends.down.store(false, Ordering::SeqCst);
    assert!(!retry_ending(&mut s, &ends));
    assert!(s.trees_to_end().is_empty());
    assert_eq!(ends.trees(), [txn(1), txn(2)]);
    // Nothing more to write.
    assert!(!retry_ending(&mut s, &ends));
    assert_eq!(ends.written.lock().unwrap().len(), 1);
}

#[test]
fn an_unanswered_call_is_a_failed_check() {
    let policy = polled();
    let provider = Provider::default();
    provider.then(Err(NoAnswer));
    let mut s = session(Duration::from_secs(30));
    s.start_tree(txn(1), T0, &policy).unwrap();
    let report = check_session(&mut s, &provider, &Ends::default(), at(1));
    assert_eq!(report.answer, Answer::Failed(CheckFailure::NoAnswer));
    assert_eq!(report.trees_ended, 0);
    assert!(!report.ending_pending);
}

#[test]
fn a_check_follows_the_last_attempt_whatever_it_showed() {
    let policy = polled();
    let mut s = session(Duration::from_secs(3600));
    s.start_tree(txn(1), T0, &policy).unwrap();
    assert_eq!(s.next_check(&policy), Some(T0));
    s.record(Answer::Failed(CheckFailure::Status), at(5));
    assert_eq!(s.next_check(&policy), Some(at(65)));
    s.record(Answer::Active, at(65));
    assert_eq!(s.next_check(&policy), Some(at(125)));
}

#[test]
fn the_policy_bounds_its_interval_and_timeout() {
    let ok = |interval: u64, timeout: u64| {
        SessionPolicy::new(
            Signals::IntrospectionOnly,
            Duration::from_secs(interval),
            Duration::from_secs(timeout),
        )
    };
    assert!(ok(15, 1).is_ok());
    assert!(ok(300, 30).is_ok());
    assert_eq!(ok(14, 1), Err(PolicyError::Interval));
    assert_eq!(ok(301, 1), Err(PolicyError::Interval));
    assert_eq!(ok(60, 0), Err(PolicyError::Timeout));
    assert_eq!(ok(60, 31), Err(PolicyError::Timeout));
    assert_eq!(ok(15, 15), Err(PolicyError::Timeout));
    let policy = ok(30, 5).unwrap();
    assert_eq!(policy.check_interval(), Duration::from_secs(30));
    assert_eq!(policy.check_timeout(), Duration::from_secs(5));
    assert_eq!(policy.proof_lifetime(), Duration::from_secs(35));
    assert_eq!(policy.signals(), Signals::IntrospectionOnly);
    let defaults = SessionPolicy::with_defaults(Signals::Neither);
    assert_eq!(defaults.check_interval(), Duration::from_secs(60));
    assert_eq!(defaults.check_timeout(), Duration::from_secs(10));
}

#[test]
fn signals_say_what_is_polled_and_what_pushes() {
    assert!(Signals::PushAndIntrospection.polls() && Signals::PushAndIntrospection.pushes());
    assert!(Signals::IntrospectionOnly.polls() && !Signals::IntrospectionOnly.pushes());
    assert!(!Signals::PushOnly.polls() && Signals::PushOnly.pushes());
    assert!(!Signals::Neither.polls() && !Signals::Neither.pushes());
}

#[test]
fn a_session_key_is_short_visible_ascii() {
    assert!(SessionKey::parse("sid-1").is_ok());
    assert!(SessionKey::parse(&"k".repeat(128)).is_ok());
    for bad in ["", "has space", "tab\t", &"k".repeat(129), "é"] {
        assert!(SessionKey::parse(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        format!("{:?}", SessionKey::parse("sid-1").unwrap()),
        "SessionKey(sid-1)"
    );
}

#[test]
fn every_failure_has_a_stable_name() {
    let names: Vec<&str> = [
        CheckFailure::NoAnswer,
        CheckFailure::Status,
        CheckFailure::NotJson,
        CheckFailure::Malformed,
        CheckFailure::Disagrees,
        CheckFailure::Expired,
        CheckFailure::Overdue,
    ]
    .iter()
    .map(|f| f.as_str())
    .collect();
    assert_eq!(
        names,
        [
            "session_check_no_answer",
            "session_check_status",
            "session_check_not_json",
            "session_check_malformed",
            "session_check_disagrees",
            "session_check_expired",
            "session_check_overdue",
        ]
    );
}
