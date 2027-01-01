//! Invariants over random histories of answers, edge tokens and time.

use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::UnixMillis;
use tatarus_idp_session::{Answer, Ceiling, CheckFailure, Refusal, SessionPolicy, Signals};

use crate::common::*;

#[derive(Debug, Clone)]
enum Step {
    Wait(u64),
    Answer(Answer),
    Token(u64),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (1_u64..400).prop_map(Step::Wait),
        Just(Step::Answer(Answer::Active { exp: None })),
        Just(Step::Answer(Answer::Failed(CheckFailure::NoAnswer))),
        Just(Step::Answer(Answer::Failed(CheckFailure::Disagrees))),
        (0_u64..1).prop_map(|_| Step::Answer(Answer::Inactive)),
        (0_u64..900).prop_map(Step::Token),
    ]
}

fn signals() -> impl Strategy<Value = Signals> {
    prop_oneof![
        Just(Signals::PushAndIntrospection),
        Just(Signals::IntrospectionOnly),
        Just(Signals::PushOnly),
        Just(Signals::Neither),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// "It never renews a tree past the last proof that the session was
    /// alive": whatever happens, the ceiling is never later than the later
    /// of the last edge token's expiry and the last `active` answer plus its
    /// lifetime; a failed check never extends it; an ended session refuses
    /// for good; and a ceiling is always in the future.
    #[test]
    fn no_renewal_outlives_the_last_proof_of_life(
        signals in signals(),
        token_life in 0_u64..900,
        steps in proptest::collection::vec(step(), 1..60),
    ) {
        let policy = SessionPolicy::with_defaults(signals);
        let mut s = session(Duration::from_secs(token_life));
        let mut now = T0;
        let mut edge = T0.plus(Duration::from_secs(token_life));
        let mut last_active: Option<UnixMillis> = None;
        let mut last_failed = false;
        let mut ended = false;
        for step in steps {
            match step {
                Step::Wait(secs) => now = now.plus(Duration::from_secs(secs)),
                Step::Token(secs) => {
                    s.present_edge_token(now.plus(Duration::from_secs(secs)));
                    if !ended {
                        edge = now.plus(Duration::from_secs(secs));
                    }
                }
                Step::Answer(answer) => {
                    s.record(answer, now);
                    if !ended {
                        match answer {
                            Answer::Active { .. } => {
                                last_active = Some(now);
                                last_failed = false;
                            }
                            Answer::Failed(_) => last_failed = true,
                            Answer::Inactive => ended = true,
                        }
                    }
                }
            }
            let ceiling = s.ceiling(now, &policy);
            if ended {
                let refused_as_ended = matches!(ceiling, Err(Refusal::SessionEnded { .. }));
                prop_assert!(refused_as_ended);
                continue;
            }
            match ceiling {
                Ok(Ceiling::Unbounded) => {
                    prop_assert!(false, "the expiry rule applies to every provider kind");
                }
                Ok(Ceiling::Until { at, .. }) => {
                    prop_assert!(at > now, "a ceiling in the past: {:?} at {:?}", at, now);
                    let proof = if signals.polls() && !last_failed {
                        last_active.map(|t| t.plus(policy.proof_lifetime()))
                    } else {
                        None
                    };
                    let bound = proof.map_or(edge, |p| p.max(edge));
                    prop_assert!(at <= bound, "{:?} is past the last proof {:?}", at, bound);
                    if !signals.polls() || last_failed {
                        prop_assert_eq!(at, edge);
                    }
                }
                Err(Refusal::EdgeTokenExpired { expired_at, .. }) => {
                    prop_assert_eq!(expired_at, edge);
                    prop_assert!(now >= edge);
                }
                Err(other) => prop_assert!(false, "unexpected refusal {:?}", other),
            }
        }
    }

    /// An introspection `exp` always clamps the proof-of-life horizon, and a
    /// stale-generation reply never alters a rotated session.
    #[test]
    fn active_exp_clamps_horizon_and_stale_generation_cannot_mutate(
        exp_secs in 1_u64..120,
        wait_secs in 1_u64..150,
    ) {
        let policy = SessionPolicy::with_defaults(Signals::IntrospectionOnly);
        let mut s = session(Duration::from_secs(0));
        let gen1 = s.token_generation();
        let reported_exp = T0.plus(Duration::from_secs(exp_secs));
        s.record_for_generation(gen1, Answer::Active { exp: Some(reported_exp) }, T0);
        let now = T0.plus(Duration::from_secs(wait_secs));
        let expected_horizon = T0.plus(policy.proof_lifetime()).min(reported_exp);
        match s.ceiling(now, &policy) {
            Ok(Ceiling::Until { at, .. }) => {
                prop_assert!(now < expected_horizon);
                prop_assert!(at <= reported_exp);
                prop_assert_eq!(at, expected_horizon);
            }
            Err(Refusal::EdgeTokenExpired { .. }) => {
                prop_assert!(now >= expected_horizon);
            }
            other => prop_assert!(false, "unexpected result: {:?}", other),
        }

        // Rotate token; stale Inactive for gen1 cannot end gen2.
        s.present_edge_token(now.plus(Duration::from_secs(60)));
        prop_assert_ne!(s.token_generation(), gen1);
        s.record_for_generation(gen1, Answer::Inactive, now);
        prop_assert!(!s.is_ended());
        prop_assert!(s.ceiling(now, &policy).is_ok());
    }
}
