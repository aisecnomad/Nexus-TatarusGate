//! Gateway freshness and permission conformance for the shared policy.

use std::time::Duration;

use tatarus_revocation::{Freshness, HARD_STALE_AT, Operation};

#[test]
fn gateway_freshness_changes_at_the_specified_boundaries() {
    assert_eq!(Freshness::at_gateway(None), Freshness::Unverified);
    for (millis, expected) in [
        (0, Freshness::Fresh),
        (2_499, Freshness::Fresh),
        (2_500, Freshness::Warning),
        (4_999, Freshness::Warning),
        (5_000, Freshness::Restricted),
        (29_999, Freshness::Restricted),
        (30_000, Freshness::SustainedPartition),
        (899_999, Freshness::SustainedPartition),
        (900_000, Freshness::Contained),
        (u64::MAX, Freshness::Contained),
    ] {
        assert_eq!(
            Freshness::at_gateway(Some(Duration::from_millis(millis))),
            expected,
            "heartbeat age {millis} ms"
        );
    }
}

#[test]
fn the_hard_stale_age_is_the_tree_ceiling_and_the_ladder_itself_stays_the_specification() {
    // The verifier that holds a copy applies `HARD_STALE_AT`; the shared ladder does not
    // change, so an enforcement point that classifies an age it was handed sees the
    // specification's states only.
    assert_eq!(HARD_STALE_AT, Duration::from_secs(8 * 60 * 60));
    assert_eq!(
        Freshness::at_gateway(Some(HARD_STALE_AT)),
        Freshness::Contained
    );
    assert!(Freshness::at_gateway(Some(HARD_STALE_AT)).permits(Operation::ReadOnly, true));
    assert!(!Freshness::Unverified.permits(Operation::ReadOnly, true));
}

#[test]
fn the_shared_policy_pins_every_operation_and_tree_state() {
    let operations = [
        Operation::ReadOnly,
        Operation::AdditiveInternalWrite,
        Operation::DestructiveWrite,
        Operation::HighImpact,
        Operation::NewDelegation,
    ];
    // Each pair gives the expected result for an existing live tree and a new tree.
    let partition = [
        (true, false),
        (true, false),
        (false, false),
        (false, false),
        (false, false),
    ];
    for (freshness, expected) in [
        (Freshness::Fresh, [(true, true); 5]),
        (Freshness::Warning, [(true, true); 5]),
        (Freshness::Restricted, partition),
        (Freshness::SustainedPartition, partition),
        (
            Freshness::Contained,
            [
                (true, false),
                (false, false),
                (false, false),
                (false, false),
                (false, false),
            ],
        ),
        (Freshness::Unverified, [(false, false); 5]),
    ] {
        for (operation, (live, new)) in operations.into_iter().zip(expected) {
            assert_eq!(
                freshness.permits(operation, true),
                live,
                "{freshness:?} {operation:?} on a live tree"
            );
            assert_eq!(
                freshness.permits(operation, false),
                new,
                "{freshness:?} {operation:?} on a new tree"
            );
        }
    }
}
