//! A cluster in the global tier grades every call against the age of its last
//! full sync with the global list (`RMP-059`, `DEP-268`, `OBS-161`, `OPS-026`;
//! `CC-SWARM-014`, independent audit of the closed PRs).
//!
//! Before the fix a cluster answered `is_revoked == false` for a kill committed
//! elsewhere however long it had been cut off, and a cluster that had never
//! synced answered the same. Partition mode gated nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tatarus_core::{PersonId, SpiffeId, Txn, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_revocation_global::{
    ClusterAdmission, ClusterCall, ClusterRevocationNode, Freshness, GlobalRevocationTier,
    KillPropagationStatus, MonotonicClock, Operation, PartitionDeclaration,
    PartitionModeController, RevocationTarget, TreeFacts, sign_partition_declaration,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const HERE: &str = "cluster-ap";
const ELSEWHERE: &str = "cluster-eu";

fn after(at: UnixMillis, seconds: u64) -> UnixMillis {
    at.plus(Duration::from_secs(seconds))
}

fn tier(signer: &SigningKey) -> GlobalRevocationTier {
    GlobalRevocationTier::new(
        ["r1".to_owned(), "r2".to_owned(), "r3".to_owned()],
        signer.public_key().clone(),
    )
    .unwrap()
}

fn workload(name: &str) -> RevocationTarget {
    RevocationTarget::Workload(
        SpiffeId::parse(&format!("spiffe://corp.example/ns/agents/sa/{name}")).unwrap(),
    )
}

fn tree(id: &str) -> RevocationTarget {
    RevocationTarget::Tree(Txn::parse(id).unwrap())
}

/// A call by `who`, of class `operation`, on a tree that started in
/// `origin_cluster` at `started_at`. `None` for `origin_cluster` is a call that
/// starts a new tree here.
fn admit(
    node: &ClusterRevocationNode,
    partitions: &PartitionModeController,
    who: &RevocationTarget,
    operation: Operation,
    origin: Option<(&str, UnixMillis)>,
    now: UnixMillis,
) -> ClusterAdmission {
    let targets = [who.clone()];
    node.admit(
        &ClusterCall {
            targets: &targets,
            operation,
            tree: origin.map(|(origin_cluster, started_at)| TreeFacts {
                origin_cluster,
                started_at: Some(started_at),
            }),
        },
        partitions,
        now,
    )
}

/// Partition mode for `cluster`, declared by two people at `at` for an hour.
fn declared(cluster: &str, at: UnixMillis) -> PartitionModeController {
    let alice_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let bob_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let alice = PersonId::parse("person_alice").unwrap();
    let bob = PersonId::parse("person_bob").unwrap();
    let mut partitions = PartitionModeController::new();
    partitions.register_operator(alice.clone(), alice_key.public_key().clone());
    partitions.register_operator(bob.clone(), bob_key.public_key().clone());
    let declaration = PartitionDeclaration {
        incident_id: "INC-2026-077".to_owned(),
        cluster_id: cluster.to_owned(),
        reason: "Region link to the global tier is down".to_owned(),
        declared_at: at,
        expires_at: after(at, 3_600),
    };
    let signatures = [
        sign_partition_declaration(alice, &alice_key, &declaration).unwrap(),
        sign_partition_declaration(bob, &bob_key, &declaration).unwrap(),
    ];
    partitions
        .activate_partition_mode(declaration, &signatures, at)
        .unwrap();
    partitions
}

#[test]
fn a_cluster_that_has_never_synced_admits_nothing() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut tier = tier(&signer);
    let mut elsewhere = ClusterRevocationNode::new(ELSEWHERE);
    let compromised = workload("compromised");
    let receipt = elsewhere.issue_kill(&mut tier, &signer, compromised.clone(), T0);
    assert!(matches!(
        receipt.status,
        KillPropagationStatus::GlobalCommitted { .. }
    ));

    let fresh_node = ClusterRevocationNode::new(HERE);
    let now = after(T0, 1);
    assert_eq!(fresh_node.last_global_sync(), None);
    assert_eq!(fresh_node.global_freshness(now), Freshness::Unverified);
    // The kill is not on its list, yet it must not answer "not revoked".
    assert!(!fresh_node.is_listed(&compromised));
    for operation in [
        Operation::ReadOnly,
        Operation::AdditiveInternalWrite,
        Operation::DestructiveWrite,
        Operation::HighImpact,
        Operation::NewDelegation,
    ] {
        assert_eq!(
            admit(
                &fresh_node,
                &PartitionModeController::new(),
                &compromised,
                operation,
                Some((HERE, T0)),
                now,
            ),
            ClusterAdmission::Stale(Freshness::Unverified),
            "{operation:?}"
        );
        // Partition mode never stands in for a list the cluster has never had.
        assert_eq!(
            admit(
                &fresh_node,
                &declared(HERE, now),
                &compromised,
                operation,
                None,
                now,
            ),
            ClusterAdmission::Stale(Freshness::Unverified),
            "{operation:?} in partition mode"
        );
    }
}

#[test]
fn committing_a_kill_is_not_contact_with_the_global_list() {
    // A cluster that only pushed its own kill has not seen anyone else's.
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut tier = tier(&signer);
    let mut here = ClusterRevocationNode::new(HERE);
    let receipt = here.issue_kill(&mut tier, &signer, workload("own-kill"), T0);
    assert!(matches!(
        receipt.status,
        KillPropagationStatus::GlobalCommitted { .. }
    ));
    assert_eq!(here.last_global_sync(), None);
    assert_eq!(
        admit(
            &here,
            &PartitionModeController::new(),
            &workload("caller"),
            Operation::ReadOnly,
            Some((HERE, T0)),
            after(T0, 1),
        ),
        ClusterAdmission::Stale(Freshness::Unverified)
    );
}

#[test]
fn a_partitioned_cluster_follows_the_degradation_ladder() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut tier = tier(&signer);
    let mut here = ClusterRevocationNode::new(HERE);
    let mut elsewhere = ClusterRevocationNode::new(ELSEWHERE);
    let none = PartitionModeController::new();

    let synced = after(T0, 10);
    here.sync_from_global(&tier, synced).unwrap();
    assert_eq!(here.last_global_sync(), Some(synced));
    here.set_global_connectivity(false);

    // A kill committed elsewhere while this cluster is cut off.
    let compromised = workload("compromised");
    let _ = elsewhere.issue_kill(&mut tier, &signer, compromised.clone(), after(synced, 1));
    assert!(here.sync_from_global(&tier, after(synced, 2)).is_err());
    assert_eq!(here.last_global_sync(), Some(synced));

    let live = Some((HERE, T0)); // started before the last sync
    let young = Some((HERE, after(synced, 1))); // started after it

    // Inside the 5-second budget the cluster is current enough for anything.
    let now = after(synced, 2);
    assert_eq!(here.global_freshness(now), Freshness::Fresh);
    assert_eq!(
        admit(&here, &none, &compromised, Operation::HighImpact, live, now),
        ClusterAdmission::Allowed
    );

    // Past 5 seconds: no high-impact work, no new delegation, no tree born
    // after the last sync; read-only and additive internal writes on live trees.
    let now = after(synced, 6);
    assert_eq!(here.global_freshness(now), Freshness::Restricted);
    for (operation, origin, expected) in [
        (
            Operation::HighImpact,
            live,
            ClusterAdmission::Stale(Freshness::Restricted),
        ),
        (
            Operation::DestructiveWrite,
            live,
            ClusterAdmission::Stale(Freshness::Restricted),
        ),
        (
            Operation::NewDelegation,
            None,
            ClusterAdmission::Stale(Freshness::Restricted),
        ),
        (
            Operation::ReadOnly,
            young,
            ClusterAdmission::Stale(Freshness::Restricted),
        ),
        (Operation::ReadOnly, live, ClusterAdmission::Allowed),
        (
            Operation::AdditiveInternalWrite,
            live,
            ClusterAdmission::Allowed,
        ),
    ] {
        assert_eq!(
            admit(&here, &none, &compromised, operation, origin, now),
            expected,
            "{operation:?} on {origin:?}"
        );
    }

    // Past 15 minutes: read-only on live trees only.
    let now = after(synced, 15 * 60);
    assert_eq!(here.global_freshness(now), Freshness::Contained);
    assert_eq!(
        admit(
            &here,
            &none,
            &compromised,
            Operation::AdditiveInternalWrite,
            live,
            now
        ),
        ClusterAdmission::Stale(Freshness::Contained)
    );
    assert_eq!(
        admit(&here, &none, &compromised, Operation::ReadOnly, live, now),
        ClusterAdmission::Allowed
    );

    // Contact returns: the missed kill applies and refuses the call.
    here.set_global_connectivity(true);
    let now = after(synced, 16 * 60);
    assert_eq!(here.sync_from_global(&tier, now).unwrap(), 1);
    assert_eq!(here.global_head(), 1);
    assert_eq!(here.global_freshness(now), Freshness::Fresh);
    assert_eq!(
        admit(&here, &none, &compromised, Operation::ReadOnly, live, now),
        ClusterAdmission::Revoked
    );
}

#[test]
fn partition_mode_restores_local_trees_only_and_never_lifts_a_kill() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut tier = tier(&signer);
    let mut here = ClusterRevocationNode::new(HERE);
    let synced = after(T0, 10);
    here.sync_from_global(&tier, synced).unwrap();
    here.set_global_connectivity(false);

    // A kill issued here while cut off is enforced here at once.
    let killed_here = workload("killed-here");
    let receipt = here.issue_kill(&mut tier, &signer, killed_here.clone(), after(synced, 1));
    assert_eq!(receipt.status, KillPropagationStatus::LocalOnlyNotYetGlobal);

    let declared_at = after(synced, 40 * 60);
    let partitions = declared(HERE, declared_at);
    let now = after(declared_at, 60);
    assert_eq!(here.global_freshness(now), Freshness::Contained);
    let caller = workload("caller");

    // Trees that start here, and new trees here, get their work back.
    assert_eq!(
        admit(
            &here,
            &partitions,
            &caller,
            Operation::HighImpact,
            Some((HERE, after(synced, 5))),
            now
        ),
        ClusterAdmission::AllowedInPartitionMode
    );
    assert_eq!(
        admit(
            &here,
            &partitions,
            &caller,
            Operation::NewDelegation,
            None,
            now
        ),
        ClusterAdmission::AllowedInPartitionMode
    );
    // What the ladder already allows needs no partition-mode flag.
    assert_eq!(
        admit(
            &here,
            &partitions,
            &caller,
            Operation::ReadOnly,
            Some((ELSEWHERE, T0)),
            now
        ),
        ClusterAdmission::Allowed
    );
    // A tree from another cluster still follows the ladder.
    assert_eq!(
        admit(
            &here,
            &partitions,
            &caller,
            Operation::HighImpact,
            Some((ELSEWHERE, T0)),
            now
        ),
        ClusterAdmission::Stale(Freshness::Contained)
    );
    // Nothing lifts a kill on the list, partition mode included (`OPS-026`).
    assert_eq!(
        admit(
            &here,
            &partitions,
            &killed_here,
            Operation::ReadOnly,
            Some((HERE, T0)),
            now
        ),
        ClusterAdmission::Revoked
    );
    let tree_killed = tree("del-00000000-0000-4000-8000-00000000000a");
    let _ = here.issue_kill(&mut tier, &signer, tree_killed.clone(), now);
    let targets = [caller.clone(), tree_killed];
    assert_eq!(
        here.admit(
            &ClusterCall {
                targets: &targets,
                operation: Operation::HighImpact,
                tree: Some(TreeFacts {
                    origin_cluster: HERE,
                    started_at: Some(T0),
                }),
            },
            &partitions,
            now,
        ),
        ClusterAdmission::Revoked
    );

    // Partition mode declared for another cluster restores nothing here.
    assert_eq!(
        admit(
            &here,
            &declared(ELSEWHERE, declared_at),
            &caller,
            Operation::HighImpact,
            Some((HERE, T0)),
            now
        ),
        ClusterAdmission::Stale(Freshness::Contained)
    );
    // And it ends when the declaration expires.
    assert_eq!(
        admit(
            &here,
            &partitions,
            &caller,
            Operation::HighImpact,
            Some((HERE, T0)),
            after(declared_at, 3_600),
        ),
        ClusterAdmission::Stale(Freshness::Contained)
    );
}

#[test]
fn a_tree_without_a_start_time_or_a_clock_behind_the_last_sync_is_not_trusted() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let tier = tier(&signer);
    let mut here = ClusterRevocationNode::new(HERE);
    let none = PartitionModeController::new();
    let synced = after(T0, 10);
    here.sync_from_global(&tier, synced).unwrap();
    let caller = workload("caller");

    // A clock that reads earlier than the last sync cannot measure its age.
    let before = UnixMillis(synced.0 - 1);
    assert_eq!(here.global_freshness(before), Freshness::Unverified);
    assert_eq!(
        admit(
            &here,
            &none,
            &caller,
            Operation::ReadOnly,
            Some((HERE, T0)),
            before
        ),
        ClusterAdmission::Stale(Freshness::Unverified)
    );

    // Restricted, and the tree record carries no start time: not live.
    let now = after(synced, 6);
    let targets = [caller];
    assert_eq!(
        here.admit(
            &ClusterCall {
                targets: &targets,
                operation: Operation::ReadOnly,
                tree: Some(TreeFacts {
                    origin_cluster: HERE,
                    started_at: None,
                }),
            },
            &none,
            now,
        ),
        ClusterAdmission::Stale(Freshness::Restricted)
    );
    // A start time of zero, or the very instant of the sync, is not before it.
    for started_at in [UnixMillis(0), synced] {
        assert_eq!(
            admit(
                &here,
                &none,
                &targets[0],
                Operation::ReadOnly,
                Some((HERE, started_at)),
                now
            ),
            ClusterAdmission::Stale(Freshness::Restricted),
            "{started_at:?}"
        );
    }
}

/// Partition mode ends as soon as contact returns: once the cluster has
/// completed a full sync after the mode was activated, its admission no longer
/// honours the mode, and a later cut needs a new declaration.
#[test]
fn partition_mode_ends_when_contact_returns() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let tier = tier(&signer);
    let mut here = ClusterRevocationNode::new(HERE);
    let synced = after(T0, 10);
    here.sync_from_global(&tier, synced).unwrap();

    let declared_at = after(synced, 40 * 60);
    let mut partitions = declared(HERE, declared_at);
    let caller = workload("caller");
    let local_write =
        |node: &ClusterRevocationNode, partitions: &PartitionModeController, now: UnixMillis| {
            admit(
                node,
                partitions,
                &caller,
                Operation::HighImpact,
                Some((HERE, after(synced, 5))),
                now,
            )
        };
    assert_eq!(
        local_write(&here, &partitions, after(declared_at, 60)),
        ClusterAdmission::AllowedInPartitionMode
    );
    assert_eq!(
        partitions.partition_active_since(HERE, after(declared_at, 60)),
        Some(declared_at)
    );

    // Contact returns ten minutes in, and the cluster syncs in full.
    let contact = after(declared_at, 600);
    here.sync_from_global(&tier, contact).unwrap();
    // A second cut: twenty minutes after that sync, the hour-long declaration
    // has not expired, but it no longer stands in for the ladder.
    let second_cut = after(contact, 20 * 60);
    assert!(partitions.is_in_partition_mode(HERE, second_cut));
    assert_eq!(
        local_write(&here, &partitions, second_cut),
        ClusterAdmission::Stale(here.global_freshness(second_cut))
    );
    assert_eq!(here.global_freshness(second_cut), Freshness::Contained);

    // Ending the mode records the end and frees the cluster for a new one.
    partitions.end_partition_mode(HERE, contact).unwrap();
    assert!(!partitions.is_in_partition_mode(HERE, contact));
    assert_eq!(partitions.partition_active_since(HERE, contact), None);
    let rec = partitions.review_records()[0];
    assert_eq!(rec.ended_at, Some(contact));
    assert_eq!(rec.mode_ended_at(), contact);
    assert_eq!(
        partitions.end_partition_mode(HERE, contact),
        Err(tatarus_revocation_global::PartitionModeError::NotInPartitionMode)
    );
}

/// A full sync at the very instant partition mode was activated is contact:
/// the mode is not in force for it (the stricter reading of a tie).
#[test]
fn a_sync_at_the_instant_of_activation_counts_as_contact() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let tier = tier(&signer);
    let mut here = ClusterRevocationNode::new(HERE);
    let declared_at = after(T0, 10);
    here.sync_from_global(&tier, declared_at).unwrap();
    let partitions = declared(HERE, declared_at);
    let caller = workload("caller");
    let now = after(declared_at, 60);
    assert_eq!(
        admit(
            &here,
            &partitions,
            &caller,
            Operation::HighImpact,
            Some((HERE, after(declared_at, 1))),
            now,
        ),
        ClusterAdmission::Stale(Freshness::SustainedPartition)
    );
}

/// A tree is live only if it started before the full sync as the sync's age
/// dates it. A sync stamped on a clock 600 s ahead does not make a tree that
/// started after the sync, in fact, count as live once the clock is
/// corrected (independent review 6235687472).
#[test]
fn a_sync_stamped_on_a_clock_that_ran_ahead_does_not_make_a_later_tree_live() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let tier = tier(&signer);
    let elapsed_ms = Arc::new(AtomicU64::new(0));
    let reading = Arc::clone(&elapsed_ms);
    let mut here =
        ClusterRevocationNode::new(HERE).with_monotonic_clock(MonotonicClock::from_fn(move || {
            Duration::from_millis(reading.load(Ordering::SeqCst))
        }));
    // The sync happens at T0 in fact, on a clock that reads T0 + 600 s.
    here.sync_from_global(&tier, after(T0, 600)).unwrap();
    // The clock is corrected; 700 s pass with the link cut.
    elapsed_ms.store(700_000, Ordering::SeqCst);
    let now = after(T0, 700);
    assert_eq!(here.global_freshness(now), Freshness::SustainedPartition);

    let caller = workload("caller");
    let partitions = PartitionModeController::new();
    let started_after_the_sync = Some((ELSEWHERE, after(T0, 300)));
    let started_before_the_sync = Some((ELSEWHERE, T0.minus(Duration::from_secs(10))));
    for operation in [Operation::ReadOnly, Operation::AdditiveInternalWrite] {
        assert_eq!(
            admit(
                &here,
                &partitions,
                &caller,
                operation,
                started_after_the_sync,
                now
            ),
            ClusterAdmission::Stale(Freshness::SustainedPartition),
            "{operation:?} on a tree that started after the sync"
        );
        assert_eq!(
            admit(
                &here,
                &partitions,
                &caller,
                operation,
                started_before_the_sync,
                now
            ),
            ClusterAdmission::Allowed,
            "{operation:?} on a tree that started before the sync"
        );
    }
}

/// A read below quorum is not contact: the kills it holds are applied, but
/// partition mode stays in force, as it does with no read at all.
#[test]
fn an_incomplete_read_does_not_end_partition_mode() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut tier = tier(&signer);
    let mut here = ClusterRevocationNode::new(HERE);
    let synced = after(T0, 10);
    here.sync_from_global(&tier, synced).unwrap();
    let declared_at = after(synced, 60);
    let partitions = declared(HERE, declared_at);

    tier.simulate_region_loss("r1").unwrap();
    tier.simulate_region_loss("r2").unwrap();
    let read_at = after(declared_at, 60);
    assert!(!tier.authoritative_read().unwrap().is_complete());
    here.sync_from_global(&tier, read_at).unwrap();
    assert_eq!(here.last_global_sync(), Some(synced));

    let caller = workload("caller");
    assert_eq!(
        admit(
            &here,
            &partitions,
            &caller,
            Operation::HighImpact,
            Some((HERE, after(synced, 5))),
            after(read_at, 1),
        ),
        ClusterAdmission::AllowedInPartitionMode
    );
}

/// A call that names no target cannot be checked against any kill, so it is
/// refused even on a cluster that is current.
#[test]
fn a_call_that_names_no_target_is_refused() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let tier = tier(&signer);
    let mut here = ClusterRevocationNode::new(HERE);
    here.sync_from_global(&tier, T0).unwrap();
    assert_eq!(here.global_freshness(T0), Freshness::Fresh);
    let partitions = declared(HERE, T0);
    for operation in [Operation::ReadOnly, Operation::HighImpact] {
        assert_eq!(
            here.admit(
                &ClusterCall {
                    targets: &[],
                    operation,
                    tree: None,
                },
                &partitions,
                T0,
            ),
            ClusterAdmission::NoTargets
        );
    }
}
