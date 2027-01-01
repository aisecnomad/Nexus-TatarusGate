//! The register's verifications for the second and third signals, each
//! written as its text describes.

use std::time::Duration;

use tatarus_core::UnixMillis;
use tatarus_idp_session::{
    Answer, Basis, Ceiling, CheckFailure, NoAnswer, Refusal, SessionPolicy, Signals, check_session,
};

use crate::common::*;

const HOUR: Duration = Duration::from_secs(3600);

/// Drives the checks of `session` from `from` to `to` as a scheduler would:
/// whenever a check is due, it runs. Returns the times the checks ran.
fn run_schedule(
    session: &mut tatarus_idp_session::Session,
    policy: &SessionPolicy,
    provider: &Provider,
    ends: &Ends,
    from: UnixMillis,
    to: UnixMillis,
) -> Vec<UnixMillis> {
    let mut ran = Vec::new();
    let mut now = from;
    while now <= to {
        if let Some(due) = session.next_check(policy)
            && due <= now
        {
            check_session(session, provider, ends, now);
            ran.push(now);
        }
        now = now.plus(Duration::from_secs(1));
    }
    ran
}

/// IDN-148: "hold a tree open for 10 minutes and count introspection calls
/// for its session: one arrives every 60 seconds. Make the fixture answer
/// inactive; the tree's next renewal is refused. A session with no live tree
/// is not polled."
#[test]
fn idn_148_a_session_with_a_live_tree_is_checked_every_interval() {
    let policy = SessionPolicy::with_defaults(Signals::IntrospectionOnly);
    let provider = Provider::always_active();
    let ends = Ends::default();
    let mut s = session(HOUR);

    // No live tree: not polled at all.
    assert_eq!(s.next_check(&policy), None);
    assert!(run_schedule(&mut s, &policy, &provider, &ends, T0, at(120)).is_empty());

    s.start_tree(txn(1), at(120), &policy).unwrap();
    let ran = run_schedule(&mut s, &policy, &provider, &ends, at(120), at(720));
    // The first check runs at once, then one every 60 seconds: 11 in the
    // 10 minutes from 120 s to 720 s inclusive.
    assert_eq!(ran.len(), 11, "{ran:?}");
    for pair in ran.windows(2) {
        assert_eq!(pair[1].since(pair[0]), Duration::from_secs(60));
    }
    assert_eq!(provider.calls(), 11);

    // The provider ends the session: the next renewal is refused.
    provider.then(Ok(inactive()));
    let report = check_session(&mut s, &provider, &ends, at(780));
    assert_eq!(report.answer, Answer::Inactive);
    assert_eq!(
        s.ceiling(at(781), &policy),
        Err(Refusal::SessionEnded { at: at(780) })
    );
    // And the ended session is not polled again.
    assert_eq!(s.next_check(&policy), None);
}

/// IDN-149 and REV-139: "With an IdP that offers neither signal, present an
/// access token that expires at T, start a tree and request renewals; a
/// renewal before T succeeds and every renewal after T is refused until the
/// session presents a newer access token at the edge." REV-139: an access
/// token that expires in 10 minutes; a renewal at 9 minutes succeeds and one
/// at 11 minutes is refused.
#[test]
fn idn_149_with_neither_signal_no_renewal_outlives_the_last_edge_token() {
    let policy = SessionPolicy::with_defaults(Signals::Neither);
    let mut s = session(Duration::from_secs(600));
    s.start_tree(txn(1), T0, &policy).unwrap();
    assert_eq!(s.next_check(&policy), None, "nothing to poll");

    assert_eq!(
        s.ceiling(at(540), &policy),
        Ok(Ceiling::Until {
            at: at(600),
            basis: Basis::EdgeToken
        })
    );
    assert_eq!(
        s.ceiling(at(660), &policy),
        Err(Refusal::EdgeTokenExpired {
            expired_at: at(600),
            failed_check: None
        })
    );
    // The token's expiry itself is not a time a tree may run to.
    assert!(s.ceiling(at(600), &policy).is_err());

    s.present_edge_token(at(660 + 600));
    assert_eq!(
        s.ceiling(at(660), &policy),
        Ok(Ceiling::Until {
            at: at(1260),
            basis: Basis::EdgeToken
        })
    );
}

/// IDN-150: "Make the introspection endpoint time out and return 5xx for a
/// session whose last edge access token expires at T; renewals after T are
/// refused, and the receipt names the failed session check."
#[test]
fn idn_150_a_failing_check_is_never_proof_and_the_refusal_names_it() {
    let policy = SessionPolicy::with_defaults(Signals::PushAndIntrospection);
    let ends = Ends::default();
    for (failure, answer) in [
        (CheckFailure::NoAnswer, Err(NoAnswer)),
        (
            CheckFailure::Status,
            Ok(reply(503, r#"{"error":"temporarily_unavailable"}"#)),
        ),
        (CheckFailure::Status, Ok(reply(500, ""))),
    ] {
        let provider = Provider::default();
        let mut s = session(Duration::from_secs(300));
        s.start_tree(txn(1), T0, &policy).unwrap();
        // A first, good check, then the endpoint fails.
        provider.then(Ok(active()));
        check_session(&mut s, &provider, &ends, at(1));
        provider.then(answer);
        let report = check_session(&mut s, &provider, &ends, at(61));
        assert_eq!(report.answer, Answer::Failed(failure));

        // Before T the edge token still carries the session.
        assert_eq!(
            s.ceiling(at(299), &policy),
            Ok(Ceiling::Until {
                at: at(300),
                basis: Basis::EdgeToken
            })
        );
        // After T every renewal is refused, naming the failed check.
        assert_eq!(
            s.ceiling(at(301), &policy),
            Err(Refusal::EdgeTokenExpired {
                expired_at: at(300),
                failed_check: Some(failure)
            })
        );
        assert_eq!(failure.as_str().split('_').next(), Some("session"));
    }
}

/// REV-138: "revoke a session at the provider. The Token Service's log shows
/// one introspection per live session per 60 seconds, and the user's trees
/// are ended no later than the check that follows the revocation."
#[test]
fn rev_138_the_check_after_a_revocation_ends_the_trees() {
    let policy = SessionPolicy::with_defaults(Signals::IntrospectionOnly);
    let provider = Provider::always_active();
    let ends = Ends::default();
    let mut s = session(HOUR);
    for n in 1..=3 {
        s.start_tree(txn(n), T0, &policy).unwrap();
    }
    run_schedule(&mut s, &policy, &provider, &ends, T0, at(120));
    assert!(ends.trees().is_empty());

    // Revoked at the provider at 130 s; the next check is due at 180 s.
    provider
        .fallback_active
        .store(false, std::sync::atomic::Ordering::SeqCst);
    provider.then(Ok(inactive()));
    let ran = run_schedule(&mut s, &policy, &provider, &ends, at(121), at(200));
    assert_eq!(ran, [at(180)]);
    let mut ended = ends.trees();
    ended.sort();
    assert_eq!(ended, [txn(1), txn(2), txn(3)]);
    assert!(s.live_trees().is_empty());
    assert!(s.is_ended());
}

/// IDN-143 and REV-134, as far as these two signals go: with push only, the
/// session is never polled, and a lost push cannot renew past the last edge
/// token. With introspection, a live session renews past its edge token on
/// the strength of its checks.
#[test]
fn each_provider_kind_gets_its_rule() {
    let push_only = SessionPolicy::with_defaults(Signals::PushOnly);
    let mut s = session(Duration::from_secs(60));
    s.start_tree(txn(1), T0, &push_only).unwrap();
    assert_eq!(s.next_check(&push_only), None);
    assert_eq!(
        s.ceiling(at(30), &push_only),
        Ok(Ceiling::Until {
            at: at(60),
            basis: Basis::EdgeToken
        })
    );
    assert_eq!(
        s.ceiling(at(60), &push_only),
        Err(Refusal::EdgeTokenExpired {
            expired_at: at(60),
            failed_check: None
        })
    );
    assert_eq!(
        s.ceiling(at(3600), &push_only),
        Err(Refusal::EdgeTokenExpired {
            expired_at: at(60),
            failed_check: None
        })
    );

    let polled = SessionPolicy::with_defaults(Signals::IntrospectionOnly);
    let provider = Provider::always_active();
    let ends = Ends::default();
    let mut s = session(Duration::from_secs(60));
    s.start_tree(txn(1), T0, &polled).unwrap();
    // Checks keep the session renewable long after its edge token expired.
    let ran = run_schedule(&mut s, &polled, &provider, &ends, T0, at(3600));
    let last = *ran.last().unwrap();
    assert_eq!(
        s.ceiling(at(3600), &polled),
        Ok(Ceiling::Until {
            at: last.plus(polled.proof_lifetime()),
            basis: Basis::SessionCheck { at: last }
        })
    );
}

#[test]
fn check_session_passes_generation_and_enforces_jti_correlation() {
    use std::sync::Mutex;
    use tatarus_idp_session::{IntrospectionReply, Introspector, SessionKey};

    struct GenProvider(Mutex<Vec<u64>>);

    impl Introspector for GenProvider {
        fn introspect(&self, _: &SessionKey) -> Result<IntrospectionReply, NoAnswer> {
            Err(NoAnswer)
        }

        fn introspect_generation(
            &self,
            _: &SessionKey,
            generation: u64,
        ) -> Result<IntrospectionReply, NoAnswer> {
            self.0.lock().unwrap().push(generation);
            let jti = format!("jti-{generation}");
            let exp = at(120).as_secs();
            Ok(reply(
                200,
                &format!(
                    r#"{{"active":true,"sub":"{SUBJECT}","iss":"{IDP}","client_id":"{CLIENT}","sid":"sid-1","jti":"{jti}","exp":{exp}}}"#
                ),
            ))
        }
    }

    let policy = SessionPolicy::with_defaults(Signals::IntrospectionOnly);
    let provider = GenProvider(Mutex::new(Vec::new()));
    let ends = Ends::default();
    let mut s = session(Duration::from_secs(30));
    s.present_edge_token_claims(at(30), Some("sid-1"), Some("jti-2"))
        .unwrap();
    s.start_tree(txn(1), T0, &policy).unwrap();

    let report = check_session(&mut s, &provider, &ends, at(1));
    assert_eq!(report.answer, Answer::Active { exp: Some(at(120)) });
    assert_eq!(*provider.0.lock().unwrap(), vec![2]);
}
