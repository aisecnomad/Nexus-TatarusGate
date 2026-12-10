//! Gateway freshness and permission conformance for the shared policy.

use std::time::Duration;

use tatarus_revocation::{Freshness, Operation};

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
    ] {
        assert_eq!(
            Freshness::at_gateway(Some(Duration::from_millis(millis))),
            expected,
            "heartbeat age {millis} ms"
        );
    }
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

/// A path with no partition mode writes nothing on a stale heartbeat. The
/// rule is the ladder with one more condition: it agrees with the ladder
/// while the heartbeat is fresh, permits only a read on a live tree once it
/// is not, and never permits what the ladder refuses.
#[test]
fn without_stale_writes_only_a_read_on_a_live_tree_survives_a_stale_heartbeat() {
    let operations = [
        Operation::ReadOnly,
        Operation::AdditiveInternalWrite,
        Operation::DestructiveWrite,
        Operation::HighImpact,
        Operation::NewDelegation,
    ];
    for freshness in [
        Freshness::Fresh,
        Freshness::Warning,
        Freshness::Restricted,
        Freshness::SustainedPartition,
        Freshness::Contained,
        Freshness::Unverified,
    ] {
        for operation in operations {
            for live_tree in [true, false] {
                let expected = match freshness {
                    Freshness::Fresh | Freshness::Warning => true,
                    Freshness::Restricted
                    | Freshness::SustainedPartition
                    | Freshness::Contained => live_tree && operation == Operation::ReadOnly,
                    Freshness::Unverified => false,
                };
                let strict = freshness.permits_without_stale_writes(operation, live_tree);
                assert_eq!(
                    strict, expected,
                    "{freshness:?} {operation:?} live={live_tree}"
                );
                assert!(
                    !strict || freshness.permits(operation, live_tree),
                    "{freshness:?} {operation:?} live={live_tree}: wider than the ladder"
                );
            }
        }
    }
    // The one place the two rules differ: the additive internal write that the
    // ladder lets a partitioned node keep making for 15 minutes.
    for freshness in [Freshness::Restricted, Freshness::SustainedPartition] {
        assert!(freshness.permits(Operation::AdditiveInternalWrite, true));
        assert!(!freshness.permits_without_stale_writes(Operation::AdditiveInternalWrite, true));
    }
}
