//! Behaviour detection with fixed thresholds (`OBS-143..151`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use proptest::prelude::*;
use tatarus_audit_ledger::ReceiptBody;
use tatarus_behaviour::{
    Alert, CallFacts, Decision, Detector, Finding, MAX_THRESHOLD_COUNT, Observation, Pattern,
    ProposedRevocation, Threshold, ThresholdError, Thresholds, Watched,
};
use tatarus_core::{Effect, Sha256Digest, SpiffeId, Subject, ToolName, Txn, UnixMillis};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

fn after(ms: u64) -> UnixMillis {
    T0.plus(Duration::from_millis(ms))
}

fn actor(name: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://prod.example.org/ns/agents/sa/{name}")).unwrap()
}

fn identity(name: &str) -> Subject {
    Subject::Service(actor(name))
}

fn tree(n: u8) -> Txn {
    Txn::from_random([n; 16])
}

fn arguments(n: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([n; 32])
}

/// An allowed write by `planner` in tree 1, at `at`.
fn seen(at: UnixMillis) -> Observation {
    Observation {
        at,
        txn: tree(1),
        sub: identity("scheduler"),
        actor: actor("planner"),
        tool: Some(ToolName::parse("crm.update_record").unwrap()),
        arguments_keyed_hash: arguments(0),
        decision: Decision::Allowed,
        read_only: false,
        to_agent: false,
    }
}

/// Thresholds small enough to read in a test. Every pattern: 3 in 60 s.
fn small() -> Thresholds {
    let three = Threshold {
        count: 3,
        window: Duration::from_secs(60),
    };
    Thresholds {
        runaway_recursion: three,
        repeated_identical_call: three,
        denial_spike: three,
        bulk_reads: three,
        approval_burst: three,
        proposal_stands_for: Duration::from_secs(600),
    }
}

/// Feeds observations one second apart, each with distinct arguments unless
/// `shape` says otherwise, and returns everything found.
fn feed(
    detector: &mut Detector,
    start_ms: u64,
    count: u8,
    shape: impl Fn(u8, Observation) -> Observation,
) -> Vec<Finding> {
    let mut found = Vec::new();
    for i in 0..count {
        let at = after(start_ms + u64::from(i) * 1_000);
        let mut base = seen(at);
        base.arguments_keyed_hash = arguments(i);
        found.extend(detector.observe(at, &shape(i, base)));
    }
    found
}

fn alerts(found: &[Finding]) -> Vec<&Alert> {
    found
        .iter()
        .filter_map(|finding| match finding {
            Finding::Alert(alert) => Some(alert),
            Finding::Proposal(_) | Finding::Saturated { .. } => None,
        })
        .collect()
}

fn proposals(found: &[Finding]) -> Vec<&ProposedRevocation> {
    found
        .iter()
        .filter_map(|finding| match finding {
            Finding::Proposal(proposal) => Some(proposal),
            Finding::Alert(_) | Finding::Saturated { .. } => None,
        })
        .collect()
}

#[test]
fn ordinary_traffic_below_every_threshold_raises_nothing() {
    let mut detector = Detector::new(small()).unwrap();
    // Two of each kind of event: one short of every threshold.
    let found = feed(&mut detector, 0, 2, |_, o| Observation {
        to_agent: true,
        decision: Decision::Denied,
        ..o
    });
    assert!(found.is_empty(), "{found:?}");
    let found = feed(&mut detector, 2_000, 2, |i, o| Observation {
        read_only: true,
        arguments_keyed_hash: arguments(10 + i),
        ..o
    });
    assert!(found.is_empty(), "{found:?}");
    let found = feed(&mut detector, 4_000, 2, |i, o| Observation {
        decision: Decision::HeldForApproval,
        arguments_keyed_hash: arguments(20 + i),
        ..o
    });
    assert!(found.is_empty(), "{found:?}");
    // And the same call twice.
    let found = feed(&mut detector, 6_000, 2, |_, o| Observation {
        arguments_keyed_hash: arguments(30),
        ..o
    });
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn agents_of_one_tree_that_keep_calling_one_another_raise_an_alert_that_names_the_tree() {
    // OBS-144.
    let mut detector = Detector::new(small()).unwrap();
    let found = feed(&mut detector, 0, 3, |_, o| Observation {
        to_agent: true,
        ..o
    });
    let alerts = alerts(&found);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].pattern, Pattern::RunawayRecursion);
    assert_eq!(alerts[0].subject, Watched::Tree(tree(1)));
    assert_eq!(alerts[0].txn, tree(1));
    assert_eq!(alerts[0].at, after(2_000));
    assert_eq!(alerts[0].threshold, small().runaway_recursion);

    // The same number of agent calls spread over three trees raises none.
    let mut detector = Detector::new(small()).unwrap();
    let found = feed(&mut detector, 0, 3, |i, o| Observation {
        to_agent: true,
        txn: tree(i),
        ..o
    });
    assert!(found.is_empty(), "{found:?}");
    // Nor do calls to tools.
    let found = feed(&mut detector, 5_000, 6, |_, o| o);
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn one_actor_making_the_same_call_with_the_same_arguments_raises_an_alert() {
    // OBS-145.
    let same = |_, o: Observation| Observation {
        arguments_keyed_hash: arguments(7),
        ..o
    };
    let mut detector = Detector::new(small()).unwrap();
    let found = feed(&mut detector, 0, 3, same);
    let alerts = alerts(&found);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].pattern, Pattern::RepeatedIdenticalCall);
    assert_eq!(
        alerts[0].subject,
        Watched::Call {
            actor: actor("planner"),
            tool: ToolName::parse("crm.update_record").unwrap(),
            arguments_keyed_hash: arguments(7),
        }
    );

    // Different arguments, a different tool or a different actor each time
    // is not the same call.
    for vary in 0..3u8 {
        let mut detector = Detector::new(small()).unwrap();
        let found = feed(&mut detector, 0, 3, |i, o| match vary {
            0 => o,
            1 => Observation {
                arguments_keyed_hash: arguments(7),
                tool: Some(ToolName::parse(&format!("crm.tool_{i}")).unwrap()),
                ..o
            },
            _ => Observation {
                arguments_keyed_hash: arguments(7),
                actor: actor(&format!("worker-{i}")),
                ..o
            },
        });
        assert!(found.is_empty(), "{vary}: {found:?}");
    }
}

#[test]
fn a_spike_in_denials_of_one_actors_calls_raises_an_alert_and_proposes_nothing() {
    // OBS-146.
    let mut detector = Detector::new(small()).unwrap();
    let found = feed(&mut detector, 0, 3, |_, o| Observation {
        decision: Decision::Denied,
        ..o
    });
    let alerts = alerts(&found);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].pattern, Pattern::DenialSpike);
    assert_eq!(alerts[0].subject, Watched::Actor(actor("planner")));
    // A caller can provoke denials on purpose, so this pattern alerts only.
    assert!(proposals(&found).is_empty());

    // Denials at a steady rate below the threshold raise none: one every
    // 31 seconds is never three inside a minute.
    let mut detector = Detector::new(small()).unwrap();
    for i in 0..40u64 {
        let at = after(i * 31_000);
        let mut denied = seen(at);
        denied.decision = Decision::Denied;
        denied.arguments_keyed_hash = arguments(u8::try_from(i).unwrap());
        assert!(detector.observe(at, &denied).is_empty(), "denial {i}");
    }
    // Denials spread over three actors are not one actor's spike.
    let mut detector = Detector::new(small()).unwrap();
    let found = feed(&mut detector, 0, 3, |i, o| Observation {
        decision: Decision::Denied,
        actor: actor(&format!("worker-{i}")),
        ..o
    });
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn one_identity_reading_in_bulk_raises_an_alert() {
    // OBS-147.
    let mut detector = Detector::new(small()).unwrap();
    // The reads go through three different agents and three trees: it is
    // the identity whose authority they use that is counted.
    let found = feed(&mut detector, 0, 3, |i, o| Observation {
        read_only: true,
        actor: actor(&format!("worker-{i}")),
        txn: tree(i),
        ..o
    });
    let raised = alerts(&found);
    assert_eq!(raised.len(), 1);
    assert_eq!(raised[0].pattern, Pattern::BulkReads);
    assert_eq!(raised[0].subject, Watched::Identity(identity("scheduler")));
    assert!(proposals(&found).is_empty());

    // Writes, denied reads and reads under three identities raise none.
    for vary in 0..3u8 {
        let mut detector = Detector::new(small()).unwrap();
        let found = feed(&mut detector, 0, 3, |i, o| match vary {
            0 => o,
            1 => Observation {
                read_only: true,
                decision: Decision::HeldForApproval,
                ..o
            },
            _ => Observation {
                read_only: true,
                sub: identity(&format!("owner-{i}")),
                ..o
            },
        });
        let bulk: Vec<_> = alerts(&found)
            .into_iter()
            .filter(|alert| alert.pattern == Pattern::BulkReads)
            .collect();
        assert!(bulk.is_empty(), "{vary}: {bulk:?}");
    }
}

#[test]
fn a_burst_of_approval_requests_from_one_actor_raises_an_alert() {
    // OBS-148.
    let mut detector = Detector::new(small()).unwrap();
    let found = feed(&mut detector, 0, 3, |_, o| Observation {
        decision: Decision::HeldForApproval,
        ..o
    });
    let alerts = alerts(&found);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].pattern, Pattern::ApprovalBurst);
    assert_eq!(alerts[0].subject, Watched::Actor(actor("planner")));
    assert!(proposals(&found).is_empty());
}

#[test]
fn recursion_and_repetition_propose_revoking_the_tree_and_the_proposal_only_waits() {
    // OBS-149.
    let mut detector = Detector::new(small()).unwrap();
    let found = feed(&mut detector, 0, 3, |_, o| Observation {
        to_agent: true,
        ..o
    });
    assert_eq!(
        found,
        [
            Finding::Alert(Alert {
                pattern: Pattern::RunawayRecursion,
                subject: Watched::Tree(tree(1)),
                txn: tree(1),
                at: after(2_000),
                threshold: small().runaway_recursion,
            }),
            Finding::Proposal(ProposedRevocation {
                tree: tree(1),
                because: Pattern::RunawayRecursion,
                proposed_at: after(2_000),
                stands_until: after(2_000 + 600_000),
            }),
        ]
    );

    let mut detector = Detector::new(small()).unwrap();
    let found = feed(&mut detector, 0, 3, |_, o| Observation {
        arguments_keyed_hash: arguments(9),
        txn: tree(4),
        ..o
    });
    let proposals = proposals(&found);
    assert_eq!(proposals.len(), 1);
    // The proposal names the tree, never the workload or the user.
    assert_eq!(proposals[0].tree, tree(4));
    assert_eq!(proposals[0].because, Pattern::RepeatedIdenticalCall);

    // OBS-150, as far as a library can show it: after a proposal the
    // detector goes on counting the flagged tree's calls like any other, and
    // nothing it returns is anything but a value.
    let more = feed(&mut detector, 3_000, 2, |_, o| Observation {
        txn: tree(4),
        ..o
    });
    assert!(more.is_empty(), "{more:?}");
}

#[test]
fn a_pattern_that_goes_on_alerts_once_a_window_and_stops_counting_what_has_aged_out() {
    let mut detector = Detector::new(small()).unwrap();
    // 120 denials, one a second: two minutes of the same spike.
    let mut alert_times = Vec::new();
    for i in 0..120u64 {
        let at = after(i * 1_000);
        let mut denied = seen(at);
        denied.decision = Decision::Denied;
        denied.arguments_keyed_hash = arguments(u8::try_from(i).unwrap());
        for finding in detector.observe(at, &denied) {
            let Finding::Alert(alert) = finding else {
                panic!("{finding:?}");
            };
            alert_times.push(alert.at);
        }
    }
    assert_eq!(alert_times, [after(2_000), after(62_000)]);

    // Two denials, then nothing for longer than the window, then one more:
    // the first two have aged out.
    let mut detector = Detector::new(small()).unwrap();
    for at_ms in [0, 1_000, 61_000] {
        let mut denied = seen(after(at_ms));
        denied.decision = Decision::Denied;
        denied.arguments_keyed_hash = arguments(u8::try_from(at_ms / 1_000).unwrap());
        assert!(detector.observe(after(at_ms), &denied).is_empty());
    }
    // An event exactly one window old has aged out; one a millisecond
    // younger has not.
    let mut detector = Detector::new(small()).unwrap();
    let denied = |at_ms: u64, n: u8| Observation {
        decision: Decision::Denied,
        arguments_keyed_hash: arguments(n),
        ..seen(after(at_ms))
    };
    assert!(detector.observe(after(0), &denied(0, 0)).is_empty());
    assert!(detector.observe(after(1), &denied(1, 1)).is_empty());
    assert!(
        detector
            .observe(after(60_000), &denied(60_000, 2))
            .is_empty()
    );
    let mut detector = Detector::new(small()).unwrap();
    assert!(detector.observe(after(1), &denied(1, 0)).is_empty());
    assert!(detector.observe(after(2), &denied(2, 1)).is_empty());
    assert_eq!(detector.observe(after(60_000), &denied(60_000, 2)).len(), 1);
}

#[test]
fn receipts_that_arrive_late_or_out_of_order_are_counted_by_their_own_time() {
    let denied = |at_ms: u64, n: u8| Observation {
        decision: Decision::Denied,
        arguments_keyed_hash: arguments(n),
        ..seen(after(at_ms))
    };
    // Three denials inside a minute, delivered newest first.
    let mut detector = Detector::new(small()).unwrap();
    assert!(
        detector
            .observe(after(50_000), &denied(40_000, 0))
            .is_empty()
    );
    assert!(
        detector
            .observe(after(50_000), &denied(20_000, 1))
            .is_empty()
    );
    assert_eq!(detector.observe(after(50_000), &denied(10_000, 2)).len(), 1);

    // A denial that is already older than the window when it arrives is not
    // counted.
    let mut detector = Detector::new(small()).unwrap();
    assert!(
        detector
            .observe(after(100_000), &denied(90_000, 0))
            .is_empty()
    );
    assert!(
        detector
            .observe(after(100_000), &denied(95_000, 1))
            .is_empty()
    );
    assert!(
        detector
            .observe(after(100_000), &denied(40_000, 2))
            .is_empty()
    );
    assert_eq!(detector.tracked(Pattern::DenialSpike), 1);

    // A receipt dated in the future is counted now, not kept for later.
    let mut detector = Detector::new(small()).unwrap();
    assert!(detector.observe(after(0), &denied(3_600_000, 0)).is_empty());
    assert!(
        detector
            .observe(after(1_000), &denied(3_600_000, 1))
            .is_empty()
    );
    assert!(
        detector
            .observe(after(61_000), &denied(61_000, 2))
            .is_empty()
    );
}

#[test]
fn the_same_observations_give_the_same_findings_on_every_run() {
    // OBS-151: no training step and no stored baseline.
    let run = || {
        let mut detector = Detector::new(Thresholds::RELEASE).unwrap();
        let mut found = Vec::new();
        for i in 0..4_000u64 {
            let at = after(i * 100);
            let n = u8::try_from(i % 7).unwrap();
            let observation = Observation {
                arguments_keyed_hash: arguments(n),
                decision: [
                    Decision::Allowed,
                    Decision::Denied,
                    Decision::HeldForApproval,
                ][usize::try_from(i % 3).unwrap()],
                read_only: i % 2 == 0,
                to_agent: i % 5 == 0,
                ..seen(at)
            };
            found.extend(detector.observe(at, &observation));
        }
        found
    };
    let first = run();
    assert!(!first.is_empty());
    assert_eq!(first, run());
    // Each pattern is in the stream past its release threshold.
    let seen_patterns: BTreeSet<Pattern> = alerts(&first).iter().map(|a| a.pattern).collect();
    assert_eq!(seen_patterns.len(), 5, "{seen_patterns:?}");
}

#[test]
fn the_release_thresholds_are_fixed_numbers_below_the_limits_enforcement_applies() {
    let release = Thresholds::RELEASE;
    assert!(Detector::new(release).is_ok());
    assert!(release.runaway_recursion.count < tatarus_core::limits::delegation::CALLS_PER_TREE);
    assert!(
        release.repeated_identical_call.count < tatarus_core::limits::delegation::CALLS_PER_TREE
    );
    assert!(release.approval_burst.count < tatarus_core::limits::approval::REQUESTS_PER_AGENT_HOUR);
    for pattern in Pattern::ALL {
        assert_eq!(release.of(pattern), Thresholds::RELEASE.of(pattern));
        assert!(
            release.of(pattern).count >= 2,
            "{pattern:?} would alert on one event"
        );
    }
}

#[test]
fn thresholds_that_would_alert_on_nothing_or_hold_without_bound_are_refused() {
    let with = |change: &dyn Fn(&mut Thresholds)| {
        let mut thresholds = small();
        change(&mut thresholds);
        Detector::new(thresholds).map(|_| ())
    };
    assert_eq!(
        with(&|t| t.denial_spike.count = 0),
        Err(ThresholdError::Count(Pattern::DenialSpike))
    );
    assert_eq!(
        with(&|t| t.bulk_reads.count = MAX_THRESHOLD_COUNT + 1),
        Err(ThresholdError::Count(Pattern::BulkReads))
    );
    assert_eq!(with(&|t| t.bulk_reads.count = MAX_THRESHOLD_COUNT), Ok(()));
    assert_eq!(
        with(&|t| t.approval_burst.window = Duration::ZERO),
        Err(ThresholdError::Window(Pattern::ApprovalBurst))
    );
    assert_eq!(
        with(&|t| t.runaway_recursion.window = Duration::from_secs(86_401)),
        Err(ThresholdError::Window(Pattern::RunawayRecursion))
    );
    assert_eq!(
        with(&|t| t.proposal_stands_for = Duration::ZERO),
        Err(ThresholdError::ProposalLife)
    );
}

#[test]
fn a_flood_of_keys_fills_a_rule_and_the_detector_says_so_once_a_window() {
    let mut detector = Detector::new(small()).unwrap().with_max_keys(4);
    let denied_by = |at_ms: u64, who: &str| Observation {
        decision: Decision::Denied,
        actor: actor(who),
        tool: None,
        ..seen(after(at_ms))
    };
    for i in 0..4u64 {
        assert!(
            detector
                .observe(after(i), &denied_by(i, &format!("flood-{i}")))
                .is_empty()
        );
    }
    assert_eq!(detector.tracked(Pattern::DenialSpike), 4);

    // A fifth key is not tracked, and the detector says the rule is full.
    let found = detector.observe(after(10), &denied_by(10, "victim"));
    assert_eq!(
        found,
        [Finding::Saturated {
            pattern: Pattern::DenialSpike,
            at: after(10),
        }]
    );
    // It says so once a window, not once an observation.
    assert!(
        detector
            .observe(after(11), &denied_by(11, "victim"))
            .is_empty()
    );
    assert_eq!(detector.tracked(Pattern::DenialSpike), 4);
    // A key already tracked still counts and still alerts.
    assert!(
        detector
            .observe(after(12), &denied_by(12, "flood-0"))
            .is_empty()
    );
    assert_eq!(
        alerts(&detector.observe(after(13), &denied_by(13, "flood-0"))).len(),
        1
    );

    // When the flood's keys have aged out the table makes room by itself.
    let later = 70_000;
    assert!(
        detector
            .observe(after(later), &denied_by(later, "victim"))
            .is_empty()
    );
    // The key that alerted is kept for its window so it cannot alert twice;
    // the rest are gone.
    assert!(detector.tracked(Pattern::DenialSpike) <= 2);
    assert!(
        detector
            .observe(after(later + 1), &denied_by(later + 1, "victim"))
            .is_empty()
    );
    assert_eq!(
        alerts(&detector.observe(after(later + 2), &denied_by(later + 2, "victim"))).len(),
        1
    );

    // `prune` drops what has aged out without waiting for a full table.
    detector.prune(after(later + 200_000));
    assert_eq!(detector.tracked(Pattern::DenialSpike), 0);
}

#[test]
fn a_key_that_alerted_is_not_dropped_from_a_full_table_to_alert_again_inside_its_window() {
    let denied_by = |at_ms: u64, who: &str| Observation {
        decision: Decision::Denied,
        actor: actor(who),
        tool: None,
        ..seen(after(at_ms))
    };
    let mut detector = Detector::new(small()).unwrap().with_max_keys(2);
    // Three denials of `late`, dated 10, 20 and 30 seconds, all delivered at
    // 50 seconds: the alert is raised at 50.
    assert!(
        detector
            .observe(after(50_000), &denied_by(10_000, "late"))
            .is_empty()
    );
    assert!(
        detector
            .observe(after(50_000), &denied_by(20_000, "late"))
            .is_empty()
    );
    assert_eq!(
        alerts(&detector.observe(after(50_000), &denied_by(30_000, "late"))).len(),
        1
    );
    assert!(
        detector
            .observe(after(50_000), &denied_by(50_000, "other"))
            .is_empty()
    );

    // At 95 seconds `late` has no event left inside the window, and its
    // alert is 45 seconds old. A new key finds the table full: `late` is
    // kept, so the table stays full and says so.
    let found = detector.observe(after(95_000), &denied_by(95_000, "new"));
    assert_eq!(
        found,
        [Finding::Saturated {
            pattern: Pattern::DenialSpike,
            at: after(95_000),
        }]
    );
    assert_eq!(detector.tracked(Pattern::DenialSpike), 2);
    // More late denials of `late` do not raise its alert a second time
    // inside the window.
    for at_ms in [40_000, 45_000, 50_000] {
        assert!(
            detector
                .observe(after(95_000), &denied_by(at_ms, "late"))
                .is_empty()
        );
    }

    // The cap on keys cannot be raised past the crate's own.
    let capped = Detector::new(small()).unwrap().with_max_keys(usize::MAX);
    assert_eq!(capped.max_keys(), tatarus_behaviour::MAX_TRACKED_KEYS);
    assert_eq!(detector.max_keys(), 2);
}

fn receipt(decision: &str) -> ReceiptBody {
    serde_json::from_value(serde_json::json!({
        "schema": "nexus-symbiote/runtime-receipt/v1",
        "node_id": "spiffe://prod.example.org/ns/gateway/sa/engine",
        "seq": 7,
        "timestamp": 1_800_000_000_123_i64,
        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        "txn": tree(3),
        "sub": identity("scheduler"),
        "actor": actor("planner"),
        "mode": "gateway",
        "lower_assurance": false,
        "tool": "crm.update_record",
        "arguments_keyed_hash": arguments(5),
        "policy_bundle_version": 12,
        "decision": decision,
        "partition_mode": false,
    }))
    .unwrap()
}

#[test]
fn an_observation_is_read_from_a_stored_receipt_and_from_nothing_an_agent_wrote() {
    // OBS-143: the detector's input is the receipt.
    let facts = CallFacts {
        effect: Effect::ReadOnly,
        to_agent: true,
    };
    let observation = Observation::from_receipt(&receipt("allow"), facts).unwrap();
    assert_eq!(
        observation,
        Observation {
            at: UnixMillis(1_800_000_000_123),
            txn: tree(3),
            sub: identity("scheduler"),
            actor: actor("planner"),
            tool: Some(ToolName::parse("crm.update_record").unwrap()),
            arguments_keyed_hash: arguments(5),
            decision: Decision::Allowed,
            read_only: true,
            to_agent: true,
        }
    );
    assert_eq!(
        Observation::from_receipt(&receipt("deny"), facts)
            .unwrap()
            .decision,
        Decision::Denied
    );
    assert_eq!(
        Observation::from_receipt(&receipt("require_approval"), facts)
            .unwrap()
            .decision,
        Decision::HeldForApproval
    );
    // A tool with no recorded effect is not counted as a read.
    let unrecorded = CallFacts {
        effect: Effect::from_recorded(None),
        to_agent: false,
    };
    assert!(
        !Observation::from_receipt(&receipt("allow"), unrecorded)
            .unwrap()
            .read_only
    );
    // Receipts that record no call decision are not observations.
    for other in ["token_mint", "revocation", "admin_action"] {
        assert_eq!(
            Observation::from_receipt(&receipt(other), facts),
            None,
            "{other}"
        );
    }
}

/// The packages `root` depends on, directly or not, by the workspace
/// lockfile.
fn dependency_closure(lock: &str, root: &str) -> BTreeSet<String> {
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for package in lock.split("[[package]]").skip(1) {
        let name = package
            .lines()
            .find_map(|line| line.strip_prefix("name = \""))
            .and_then(|rest| rest.strip_suffix('"'))
            .expect("a package has a name")
            .to_owned();
        let dependencies = package
            .split_once("dependencies = [")
            .map(|(_, rest)| rest.split(']').next().unwrap_or(""))
            .unwrap_or("")
            .lines()
            .filter_map(|line| line.trim().strip_prefix('"'))
            .filter_map(|entry| entry.split([' ', '"']).next())
            .map(str::to_owned)
            .collect();
        graph
            .entry(name)
            .or_default()
            .extend::<Vec<String>>(dependencies);
    }
    assert!(graph.contains_key(root), "{root} is not in the lockfile");
    let mut closure = BTreeSet::new();
    let mut queue = vec![root.to_owned()];
    while let Some(package) = queue.pop() {
        for dependency in graph.get(&package).into_iter().flatten() {
            if closure.insert(dependency.clone()) {
                queue.push(dependency.clone());
            }
        }
    }
    closure
}

#[test]
fn the_detector_cannot_reach_code_that_writes_a_revocation_and_no_request_path_crate_reaches_it() {
    // OBS-150 and OBS-143, as far as the build graph shows them.
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
        .expect("the workspace lockfile");
    let reaches = dependency_closure(&lock, "tatarus-behaviour");
    assert!(
        reaches.contains("tatarus-core"),
        "the parser found nothing: {reaches:?}"
    );
    assert!(reaches.contains("tatarus-audit-ledger"));
    let forbidden: Vec<&String> = reaches
        .iter()
        .filter(|name| {
            name.starts_with("tatarus-revocation")
                || [
                    "tatarus-token-service",
                    "tatarus-engine",
                    "tatarus-pep",
                    "tatarus-registry",
                ]
                .contains(&name.as_str())
        })
        .collect();
    assert!(
        forbidden.is_empty(),
        "the detector depends on {forbidden:?}"
    );

    // Nothing on the request path calls the detector.
    for on_path in [
        "tatarus-pep",
        "tatarus-engine",
        "tatarus-extproc",
        "tatarus-envoy",
        "tatarus-token-service",
        "tatarus-inspection",
    ] {
        assert!(
            !dependency_closure(&lock, on_path).contains("tatarus-behaviour"),
            "{on_path} depends on the detector"
        );
    }
}

// --- Against a model that keeps every event ---------------------------------

#[derive(Debug, Clone)]
struct Step {
    advance_ms: u64,
    lag_ms: u64,
    actor: u8,
    tree: u8,
    arguments: u8,
    decision: u8,
    read_only: bool,
    to_agent: bool,
}

fn step() -> impl Strategy<Value = Step> {
    (
        0u64..4_000,
        prop_oneof![4 => Just(0u64), 1 => 0u64..20_000],
        0u8..2,
        0u8..2,
        0u8..2,
        0u8..3,
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(advance_ms, lag_ms, actor, tree, arguments, decision, read_only, to_agent)| Step {
                advance_ms,
                lag_ms,
                actor,
                tree,
                arguments,
                decision,
                read_only,
                to_agent,
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn an_alert_is_raised_exactly_when_a_key_has_its_threshold_of_events_inside_the_window(
        steps in prop::collection::vec(step(), 1..200)
    ) {
        let window = Duration::from_secs(10);
        let four = Threshold { count: 4, window };
        let thresholds = Thresholds {
            runaway_recursion: four,
            repeated_identical_call: four,
            denial_spike: four,
            bulk_reads: four,
            approval_burst: four,
            proposal_stands_for: Duration::from_secs(60),
        };
        let mut detector = Detector::new(thresholds).unwrap();
        // The model: every counted event of every key, and when each key
        // last alerted.
        let mut events: BTreeMap<(Pattern, Watched), Vec<UnixMillis>> = BTreeMap::new();
        let mut alerted: BTreeMap<(Pattern, Watched), UnixMillis> = BTreeMap::new();
        let mut now_ms = 0u64;
        for step in steps {
            now_ms += step.advance_ms;
            let now = after(now_ms);
            let at = after(now_ms.saturating_sub(step.lag_ms));
            let decision = [Decision::Allowed, Decision::Denied, Decision::HeldForApproval]
                [usize::from(step.decision)];
            let observation = Observation {
                txn: tree(step.tree),
                actor: actor(&format!("worker-{}", step.actor)),
                arguments_keyed_hash: arguments(step.arguments),
                decision,
                read_only: step.read_only,
                to_agent: step.to_agent,
                ..seen(at)
            };
            let keys: Vec<(Pattern, Watched)> = [
                step.to_agent.then(|| (Pattern::RunawayRecursion, Watched::Tree(observation.txn.clone()))),
                Some((Pattern::RepeatedIdenticalCall, Watched::Call {
                    actor: observation.actor.clone(),
                    tool: observation.tool.clone().unwrap(),
                    arguments_keyed_hash: observation.arguments_keyed_hash,
                })),
                (decision == Decision::Denied)
                    .then(|| (Pattern::DenialSpike, Watched::Actor(observation.actor.clone()))),
                (decision == Decision::Allowed && step.read_only)
                    .then(|| (Pattern::BulkReads, Watched::Identity(observation.sub.clone()))),
                (decision == Decision::HeldForApproval)
                    .then(|| (Pattern::ApprovalBurst, Watched::Actor(observation.actor.clone()))),
            ]
            .into_iter()
            .flatten()
            .collect();

            let mut expected = BTreeSet::new();
            for key in keys {
                if now.since(at) >= window {
                    continue;
                }
                let times = events.entry(key.clone()).or_default();
                times.push(at);
                let inside = times.iter().filter(|time| now.since(**time) < window).count();
                let quiet = alerted.get(&key).is_none_or(|last| now.since(*last) >= window);
                if inside >= 4 && quiet {
                    alerted.insert(key.clone(), now);
                    expected.insert(key);
                }
            }

            let found = detector.observe(now, &observation);
            let raised: BTreeSet<(Pattern, Watched)> = alerts(&found)
                .into_iter()
                .map(|alert| (alert.pattern, alert.subject.clone()))
                .collect();
            prop_assert_eq!(&raised, &expected);
            // A proposal always follows its own alert, names the tree of
            // the observation, and comes only from the two patterns that
            // propose.
            for proposal in proposals(&found) {
                prop_assert_eq!(&proposal.tree, &observation.txn);
                prop_assert!(matches!(
                    proposal.because,
                    Pattern::RunawayRecursion | Pattern::RepeatedIdenticalCall
                ));
                prop_assert!(raised.iter().any(|(pattern, _)| *pattern == proposal.because));
                prop_assert_eq!(proposal.stands_until, now.plus(Duration::from_secs(60)));
            }
            let proposing = raised
                .iter()
                .filter(|(pattern, _)| {
                    matches!(pattern, Pattern::RunawayRecursion | Pattern::RepeatedIdenticalCall)
                })
                .count();
            prop_assert_eq!(proposals(&found).len(), proposing);
        }
    }
}
