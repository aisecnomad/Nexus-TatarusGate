//! CR-16: the kill switch has a lifecycle. Bounded kills expire at the bound
//! the token system already guarantees, persistent kills never do, capacity
//! counts entries in force, a signed snapshot states the effective set at a
//! head, a replica resumes from one, and the authority compacts its journal
//! into a new segment anchored to one without rewriting the chain.

use std::fs;
use std::time::{Duration, Instant};

use anyhow::Result;
use tatarus_crypto::PublicKey;
use tatarus_revocation_state::revocation::{
    Authority, AuthorityCapacity, Block, EXPIRY_SAFETY_MARGIN_MS, Freshness, Head, Kill,
    KillRequest, Kind, Operation, Replica, SESSION_KILL_LIFETIME_MS, Selector, Snapshot,
    TREE_CEILING_MS, anchor_path, read_snapshot_file, unix_ms,
};
use tatarus_revocation_state::signing_key_from_seed;

const CLUSTER: &str = "cluster-cr16";
const ENTRY_SEED: [u8; 32] = [0x16; 32];
const FRESHNESS_SEED: [u8; 32] = [0x61; 32];
/// A plausible authority clock, well after every cutoff used below.
const T0: u64 = 1_796_309_511_000;

fn pins() -> Result<(PublicKey, PublicKey)> {
    Ok((
        signing_key_from_seed(&ENTRY_SEED)?.public_key(),
        signing_key_from_seed(&FRESHNESS_SEED)?.public_key(),
    ))
}

fn open(path: &std::path::Path, capacity: AuthorityCapacity) -> Result<Authority> {
    Authority::open_with_checkpoint_and_capacity(
        path,
        CLUSTER,
        signing_key_from_seed(&ENTRY_SEED)?,
        signing_key_from_seed(&FRESHNESS_SEED)?,
        None,
        capacity,
    )
}

fn user(value: &str) -> Selector {
    Selector {
        tenant: "acme".into(),
        kind: Kind::User,
        value: value.into(),
    }
}

fn transaction(value: &str) -> Selector {
    Selector {
        tenant: "acme".into(),
        kind: Kind::Transaction,
        value: value.into(),
    }
}

fn replica() -> Result<Replica> {
    let (entry, freshness) = pins()?;
    Replica::new(CLUSTER, entry, freshness)
}

/// Prove the replica's head at the authority's time `at`, observed at `now`.
fn prove(replica: &mut Replica, authority: &Authority, at: u64, now: Instant) -> Result<()> {
    replica.apply_heartbeat(&authority.heartbeat(at)?, at, now)
}

#[test]
fn the_expiry_rule_derives_from_the_tree_ceiling_and_the_margin() {
    assert_eq!(TREE_CEILING_MS, 8 * 60 * 60 * 1_000);
    assert_eq!(EXPIRY_SAFETY_MARGIN_MS, 5 * 60 * 1_000);
    assert_eq!(
        SESSION_KILL_LIFETIME_MS,
        TREE_CEILING_MS + EXPIRY_SAFETY_MARGIN_MS
    );
    let cutoff = Kill::session_cutoff("acme", "alice", "idp:okta", "session_revoked", 5_000);
    assert_eq!(
        cutoff.effective_until_unix_ms(),
        Some(5_000 + SESSION_KILL_LIFETIME_MS)
    );
    let tree = Kill::tree("acme", "txn-1", "token-service", "tree_killed", 9_000);
    assert_eq!(
        tree.effective_until_unix_ms(),
        Some(9_000 + EXPIRY_SAFETY_MARGIN_MS)
    );
    assert_eq!(
        Kill::operator(user("bob"), "operator-1", "drill").effective_until_unix_ms(),
        None
    );
    assert_eq!(
        Kill::automated(user("bob"), "idp:okta", "disabled").effective_until_unix_ms(),
        None
    );
}

#[test]
fn a_session_cutoff_leaves_the_effective_set_at_its_bound_and_not_before() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = open(&path, AuthorityCapacity::DEFAULT)?;
    let cutoff_at = T0 - 1_000;
    let record = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "session_revoked",
        cutoff_at,
    ))?;
    let until = cutoff_at + SESSION_KILL_LIFETIME_MS;
    let alice = [user("alice")];
    let old_tree = Some(cutoff_at - 1);

    let mut replica = replica()?;
    replica.apply_entry(&record)?;
    let observed = Instant::now();
    // No heartbeat: nothing expires, and the gate is unavailable anyway.
    assert!(replica.authority_time(observed).is_none());
    assert!(replica.view(&alice, old_tree, observed)?.listed);

    // Heartbeat at T0: the cutoff is in force for the rest of its lifetime.
    prove(&mut replica, &authority, T0, observed)?;
    assert_eq!(replica.authority_time(observed), Some(T0));
    assert!(replica.view(&alice, old_tree, observed)?.listed);
    assert_eq!(
        replica.check_with_tree_start(&alice, old_tree, Operation::ReadOnly, observed),
        Err(Block::Revoked)
    );
    // One millisecond before the bound it still matches; at the bound it does not.
    let just_before = observed + Duration::from_millis(until - T0 - 1);
    assert_eq!(replica.authority_time(just_before), Some(until - 1));
    assert!(replica.view(&alice, old_tree, just_before)?.listed);
    let at_bound = observed + Duration::from_millis(until - T0);
    assert_eq!(replica.authority_time(at_bound), Some(until));
    assert!(!replica.view(&alice, old_tree, at_bound)?.listed);
    assert!(!replica.view(&alice, None, at_bound)?.listed);
    // The chain was not rewritten: the record is still the replica's head.
    assert_eq!(replica.head().hash.as_deref(), Some(record.hash.as_str()));

    // The authority agrees, and a cutoff after expiry must still advance monotonically.
    assert_eq!(authority.in_force(until - 1).total, 1);
    assert_eq!(authority.in_force(until - 1).expiring, 1);
    assert_eq!(authority.in_force(until).total, 0);
    let stale_retry = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "session_revoked",
        cutoff_at - 5,
    ))?;
    assert_eq!(stale_retry.body.sequence, record.body.sequence);
    let later = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "session_revoked",
        cutoff_at + 5,
    ))?;
    assert_eq!(later.body.sequence, 2);
    Ok(())
}

#[test]
fn a_tree_kill_expires_at_its_bound_and_a_persistent_kill_never_does() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = open(&path, AuthorityCapacity::DEFAULT)?;
    let tree_ends = T0 + 60_000;
    let bounded = authority.kill(Kill::tree(
        "acme",
        "txn-1",
        "token-service",
        "tree_killed",
        tree_ends,
    ))?;
    let persistent = authority.kill(Kill::operator(user("mallory"), "operator-1", "drill"))?;
    let forever = authority.kill(Kill::operator(transaction("txn-2"), "operator-1", "drill"))?;

    let mut replica = replica()?;
    for record in [&bounded, &persistent, &forever] {
        replica.apply_entry(record)?;
    }
    let observed = Instant::now();
    prove(&mut replica, &authority, T0, observed)?;
    let until = tree_ends + EXPIRY_SAFETY_MARGIN_MS;
    let far = observed + Duration::from_secs(365 * 24 * 60 * 60);
    for (now, tree_listed) in [
        (observed, true),
        (observed + Duration::from_millis(until - T0 - 1), true),
        (observed + Duration::from_millis(until - T0), false),
        (far, false),
    ] {
        assert_eq!(
            replica
                .view(&[transaction("txn-1")], Some(T0 - 1), now)?
                .listed,
            tree_listed
        );
        assert!(replica.view(&[user("mallory")], Some(T0 - 1), now)?.listed);
        assert!(replica.view(&[transaction("txn-2")], None, now)?.listed);
        assert!(replica.view(&[user("mallory")], None, now)?.listed);
    }
    let counts = authority.in_force(until);
    assert_eq!(
        (counts.total, counts.persistent, counts.expiring),
        (2, 2, 0)
    );
    let counts = authority.in_force(until - 1);
    assert_eq!(
        (counts.total, counts.persistent, counts.expiring),
        (3, 2, 1)
    );

    // A tree kill may be extended, not shortened, and an operator kill upgrades it for good.
    let shorter = authority.kill(Kill::tree(
        "acme",
        "txn-1",
        "token-service",
        "tree_killed",
        tree_ends - 1,
    ))?;
    assert_eq!(shorter.body.sequence, bounded.body.sequence);
    let longer = authority.kill(Kill::tree(
        "acme",
        "txn-1",
        "token-service",
        "tree_killed",
        tree_ends + 1,
    ))?;
    assert_eq!(longer.body.sequence, 4);
    let upgraded = authority.kill(Kill::operator(transaction("txn-1"), "operator-1", "drill"))?;
    assert_eq!(upgraded.body.sequence, 5);
    assert_eq!(upgraded.body.payload.effective_until_unix_ms, None);
    let again = authority.kill(Kill::tree(
        "acme",
        "txn-1",
        "token-service",
        "tree_killed",
        tree_ends + 99,
    ))?;
    assert_eq!(again.body.sequence, 5);

    // A bound is only valid on a transaction, and never together with a cutoff.
    let mut bad = Kill::operator(user("bob"), "operator-1", "drill");
    bad.effective_until_unix_ms = Some(T0);
    assert!(authority.kill(bad).is_err());
    let mut both = Kill::session_cutoff("acme", "bob", "idp:okta", "session_revoked", T0);
    both.effective_until_unix_ms = Some(T0);
    assert!(authority.kill(both).is_err());
    Ok(())
}

#[test]
fn capacity_counts_entries_in_force_and_recovers_after_expiry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    // 4 slots: 1 reserved for operators, 3 automated, 3 per tenant. Admission reads the
    // host clock, so the cutoffs here are placed relative to it.
    let now = unix_ms()?;
    let mut authority = open(&path, AuthorityCapacity::new(4, 1, 3)?)?;
    let cutoff_at = now - 1_000;
    for name in ["u1", "u2", "u3"] {
        authority.kill(Kill::session_cutoff(
            "acme",
            name,
            "idp:okta",
            "session_revoked",
            cutoff_at,
        ))?;
    }
    let counts = authority.in_force(now);
    assert_eq!(counts.total, 3);
    assert_eq!(counts.automated, 3);
    assert_eq!(counts.operator, 0);
    assert_eq!(counts.automated_by_tenant.get("acme"), Some(&3));
    assert_eq!(counts.segment_records, 3);
    assert_eq!(
        authority.remaining_automated_slots_for_tenant("acme", now),
        0
    );
    assert_eq!(authority.remaining_operator_slots(now), 1);

    // The automated pool is full while the cutoffs are in force; the reserve still serves
    // an operator, and then the total is exhausted.
    assert!(
        authority
            .kill(Kill::automated(user("u4"), "idp:okta", "disabled"))
            .is_err()
    );
    let operator = authority.kill(Kill::operator(user("mallory"), "operator-1", "drill"))?;
    assert_eq!(operator.body.sequence, 4);
    assert!(
        authority
            .kill(Kill::operator(user("eve"), "operator-1", "drill"))
            .is_err()
    );

    // Once the cutoffs expire their slots are free again and the persistent operator kill
    // still holds its slot; the counts say so for any clock reading.
    let expired_at = cutoff_at + SESSION_KILL_LIFETIME_MS;
    assert_eq!(authority.in_force(expired_at - 1).total, 4);
    assert_eq!(authority.in_force(expired_at).total, 1);
    assert_eq!(authority.in_force(expired_at).persistent, 1);
    assert_eq!(authority.remaining_operator_slots(expired_at), 3);
    assert_eq!(
        authority.remaining_automated_slots_for_tenant("acme", expired_at),
        3
    );
    drop(authority);

    // Reopening replays the whole segment and reaches the same counts.
    let reopened = open(&path, AuthorityCapacity::new(4, 1, 3)?)?;
    assert_eq!(reopened.in_force(now).total, 4);
    assert_eq!(reopened.in_force(expired_at).total, 1);
    assert_eq!(reopened.in_force(expired_at).segment_records, 4);
    drop(reopened);

    // Admission on a journal whose cutoffs have expired by the host clock: the three records
    // are in the chain, count for nothing, and the pool admits new kills past them. The chain
    // itself is not rewritten and the records keep their numbers.
    let recovered_path = dir.path().join("recovered");
    Authority::initialize(&recovered_path)?;
    let mut recovered = open(&recovered_path, AuthorityCapacity::new(4, 1, 3)?)?;
    let long_ago = now - SESSION_KILL_LIFETIME_MS - 60_000;
    for name in ["u1", "u2", "u3"] {
        recovered.kill(Kill::session_cutoff(
            "acme",
            name,
            "idp:okta",
            "session_revoked",
            long_ago,
        ))?;
    }
    assert_eq!(recovered.in_force(long_ago).total, 3);
    assert_eq!(recovered.in_force(now).total, 0);
    assert_eq!(
        recovered.remaining_automated_slots_for_tenant("acme", now),
        3
    );
    for (name, sequence) in [("u4", 4), ("u5", 5), ("u6", 6)] {
        let record = recovered.kill(Kill::automated(user(name), "idp:okta", "disabled"))?;
        assert_eq!(record.body.sequence, sequence);
    }
    assert!(
        recovered
            .kill(Kill::automated(user("u7"), "idp:okta", "disabled"))
            .is_err()
    );
    assert_eq!(recovered.in_force(now).total, 3);
    assert_eq!(recovered.in_force(now).segment_records, 6);
    Ok(())
}

#[test]
fn a_snapshot_verifies_standalone_and_a_tampered_one_is_refused() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = open(&path, AuthorityCapacity::DEFAULT)?;
    let (entry, freshness) = pins()?;

    let empty = authority.sign_snapshot(T0)?;
    empty.verify(CLUSTER, &entry)?;
    assert_eq!(empty.head(), &Head::default());
    assert!(empty.entries().is_empty());

    let expired = authority.kill(Kill::session_cutoff(
        "acme",
        "old",
        "idp:okta",
        "session_revoked",
        T0 - SESSION_KILL_LIFETIME_MS,
    ))?;
    let live_cutoff = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "session_revoked",
        T0 - 1,
    ))?;
    let first_bob = authority.kill(Kill::automated(user("bob"), "idp:okta", "disabled"))?;
    let upgraded_alice = authority.kill(Kill::operator(user("alice"), "operator-1", "drill"))?;
    let head = Head {
        sequence: 4,
        hash: Some(upgraded_alice.hash.clone()),
    };

    let snapshot = authority.sign_snapshot(T0)?;
    snapshot.verify(CLUSTER, &entry)?;
    assert_eq!(snapshot.head(), &head);
    assert_eq!(snapshot.issued_unix_ms(), T0);
    // Expired and superseded records are left out; the latest record per selector in force
    // is carried, sorted by selector.
    let carried: Vec<u64> = snapshot
        .entries()
        .iter()
        .map(|record| record.body.sequence)
        .collect();
    assert_eq!(
        carried,
        vec![upgraded_alice.body.sequence, first_bob.body.sequence]
    );
    assert!(!carried.contains(&expired.body.sequence));
    assert!(!carried.contains(&live_cutoff.body.sequence));

    // Wrong cluster, wrong key, and every kind of tampering.
    assert!(snapshot.verify("other-cluster", &entry).is_err());
    assert!(snapshot.verify(CLUSTER, &freshness).is_err());
    let json = serde_json::to_value(&snapshot)?;
    let mut tampered = Vec::new();
    let mut dropped_entry = json.clone();
    dropped_entry["body"]["entries"]
        .as_array_mut()
        .unwrap()
        .pop();
    tampered.push(dropped_entry);
    let mut moved_head = json.clone();
    moved_head["body"]["head"]["sequence"] = 5.into();
    tampered.push(moved_head);
    let mut other_time = json.clone();
    other_time["body"]["issued_unix_ms"] = (T0 + 1).into();
    tampered.push(other_time);
    let mut forged = json.clone();
    forged["signature"] = "00".repeat(64).into();
    tampered.push(forged);
    let mut swapped = json.clone();
    let entries = swapped["body"]["entries"].as_array_mut().unwrap();
    entries.swap(0, 1);
    tampered.push(swapped);
    let mut extra = json.clone();
    extra["body"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::to_value(&expired)?);
    tampered.push(extra);
    for value in tampered {
        let parsed: Snapshot = serde_json::from_value(value)?;
        assert!(parsed.verify(CLUSTER, &entry).is_err());
        assert!(replica()?.install_snapshot(&parsed).is_err());
    }

    // The cached snapshot follows the cadence and the head.
    authority.set_snapshot_cadence(Duration::from_secs(10))?;
    let first = authority.current_snapshot(T0)?;
    assert_eq!(first.issued_unix_ms(), T0);
    assert_eq!(authority.current_snapshot(T0 + 9_999)?.issued_unix_ms(), T0);
    assert_eq!(
        authority.current_snapshot(T0 + 10_000)?.issued_unix_ms(),
        T0 + 10_000
    );
    authority.kill(Kill::operator(user("carol"), "operator-1", "drill"))?;
    let moved = authority.current_snapshot(T0 + 10_001)?;
    assert_eq!(moved.head().sequence, 5);
    assert_eq!(moved.issued_unix_ms(), T0 + 10_001);
    assert!(authority.set_snapshot_cadence(Duration::ZERO).is_err());
    Ok(())
}

#[test]
fn a_replica_resumes_from_a_snapshot_and_applies_later_entries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = open(&path, AuthorityCapacity::DEFAULT)?;
    let (entry, _) = pins()?;
    let first = authority.kill(Kill::operator(user("alice"), "operator-1", "drill"))?;
    authority.kill(Kill::session_cutoff(
        "acme",
        "bob",
        "idp:okta",
        "session_revoked",
        T0 - 1,
    ))?;
    let snapshot = authority.sign_snapshot(T0)?;

    // A fresh replica installs the snapshot and continues from its head.
    let mut fresh = replica()?;
    fresh.install_snapshot(&snapshot)?;
    assert_eq!(fresh.head(), snapshot.head());
    assert_eq!(fresh.base(), snapshot.head());
    assert!(fresh.contains_head(snapshot.head()));
    assert!(!fresh.contains_head(&Head::default()));
    assert!(!fresh.contains_head(&Head {
        sequence: 1,
        hash: Some(first.hash.clone()),
    }));
    let observed = Instant::now();
    assert_eq!(fresh.freshness(observed), Freshness::Unverified);
    assert!(fresh.view(&[user("alice")], None, observed)?.listed);
    assert!(fresh.view(&[user("bob")], Some(T0 - 2), observed)?.listed);
    assert!(!fresh.view(&[user("bob")], Some(T0), observed)?.listed);
    assert!(authority.can_resume(fresh.head()));
    prove(&mut fresh, &authority, T0 + 1, observed)?;
    assert_eq!(fresh.freshness(observed), Freshness::Fresh);

    // Later entries continue the chain from the snapshot head.
    let third = authority.kill(Kill::operator(user("carol"), "operator-1", "drill"))?;
    assert_eq!(third.body.previous_hash, snapshot.head().hash);
    assert_eq!(fresh.freshness(observed), Freshness::Fresh);
    assert!(prove(&mut fresh, &authority, T0 + 2, observed).is_err());
    assert_eq!(fresh.freshness(observed), Freshness::Fresh);
    fresh.apply_entry(&third)?;
    prove(&mut fresh, &authority, T0 + 3, observed)?;
    assert_eq!(
        fresh.check(&[user("carol")], Operation::ReadOnly, observed),
        Err(Block::Revoked)
    );
    assert_eq!(fresh.head().sequence, 3);
    assert!(fresh.contains_head(snapshot.head()));
    assert!(fresh.contains_head(&Head {
        sequence: 3,
        hash: Some(third.hash.clone()),
    }));

    // A replica that is behind the snapshot moves forward onto it; one at the same head
    // rebases onto it; one ahead refuses to roll back.
    let mut behind = replica()?;
    behind.apply_entry(&first)?;
    behind.install_snapshot(&snapshot)?;
    assert_eq!(behind.head(), snapshot.head());
    let mut same = replica()?;
    same.install_snapshot(&snapshot)?;
    same.install_snapshot(&snapshot)?;
    assert_eq!(same.base(), snapshot.head());
    assert!(fresh.install_snapshot(&snapshot).is_err());
    assert_eq!(fresh.head().sequence, 3);
    let newer = authority.sign_snapshot(T0 + 4)?;
    fresh.install_snapshot(&newer)?;
    assert_eq!(fresh.base().sequence, 3);
    assert_eq!(fresh.freshness(observed), Freshness::Unverified);
    assert!(fresh.view(&[user("carol")], None, observed)?.listed);

    // A snapshot at the same sequence from another history is refused.
    let fork_path = dir.path().join("fork");
    Authority::initialize(&fork_path)?;
    let mut fork = open(&fork_path, AuthorityCapacity::DEFAULT)?;
    fork.kill(Kill::operator(user("alice"), "operator-1", "drill"))?;
    fork.kill(Kill::operator(user("zed"), "operator-1", "drill"))?;
    let forked = fork.sign_snapshot(T0)?;
    forked.verify(CLUSTER, &entry)?;
    assert_eq!(forked.head().sequence, snapshot.head().sequence);
    assert!(behind.install_snapshot(&forked).is_err());
    assert_eq!(behind.head(), snapshot.head());

    // A retained checkpoint governs what a snapshot may skip.
    let checkpoint_before = Head {
        sequence: 1,
        hash: Some(first.hash.clone()),
    };
    let (entry, freshness) = pins()?;
    let mut pinned = Replica::with_checkpoint(
        CLUSTER,
        entry.clone(),
        freshness.clone(),
        Some(checkpoint_before),
    )?;
    assert!(pinned.install_snapshot(&snapshot).is_err());
    assert_eq!(pinned.head(), &Head::default());
    let mut pinned_at = Replica::with_checkpoint(
        CLUSTER,
        entry.clone(),
        freshness.clone(),
        Some(snapshot.head().clone()),
    )?;
    pinned_at.install_snapshot(&snapshot)?;
    prove(&mut pinned_at, &authority, T0 + 5, observed).ok();
    let mut pinned_after = Replica::with_checkpoint(
        CLUSTER,
        entry,
        freshness,
        Some(Head {
            sequence: 3,
            hash: Some(third.hash.clone()),
        }),
    )?;
    pinned_after.install_snapshot(&snapshot)?;
    assert!(prove(&mut pinned_after, &authority, T0 + 6, observed).is_err());
    pinned_after.apply_entry(&third)?;
    prove(&mut pinned_after, &authority, T0 + 7, observed)?;
    assert_eq!(pinned_after.freshness(observed), Freshness::Fresh);
    Ok(())
}

#[test]
fn compaction_starts_a_segment_at_the_snapshot_head_and_keeps_the_chain_verifiable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let (entry, _) = pins()?;
    let mut authority = open(&path, AuthorityCapacity::new(4, 1, 3)?)?;
    let expired = authority.kill(Kill::session_cutoff(
        "acme",
        "old",
        "idp:okta",
        "session_revoked",
        T0 - SESSION_KILL_LIFETIME_MS,
    ))?;
    let alice = authority.kill(Kill::operator(user("alice"), "operator-1", "drill"))?;
    let bob_first = authority.kill(Kill::automated(user("bob"), "idp:okta", "disabled"))?;
    let before = fs::read(&path)?;
    let head_before = authority.head().clone();
    assert_eq!(head_before.sequence, 3);
    assert_eq!(authority.in_force(T0).total, 2);

    // Nothing to compact in an empty segment is an error, not a no-op with files moved.
    let empty_path = dir.path().join("empty");
    Authority::initialize(&empty_path)?;
    assert!(
        open(&empty_path, AuthorityCapacity::DEFAULT)?
            .compact(T0)
            .is_err()
    );

    let report = authority.compact(T0)?;
    assert_eq!(report.anchor, head_before);
    assert_eq!(report.retained, 2);
    assert_eq!(report.dropped, 1);
    assert_eq!(report.archived_anchor, None);
    assert_eq!(fs::read(&report.archived_journal)?, before);
    assert!(fs::read(&path)?.is_empty());
    let anchor = read_snapshot_file(&anchor_path(&path)?)?;
    anchor.verify(CLUSTER, &entry)?;
    assert_eq!(anchor.head(), &head_before);
    assert_eq!(authority.base(), &head_before);
    assert_eq!(authority.head(), &head_before);
    assert_eq!(authority.in_force(T0).total, 2);
    assert_eq!(authority.in_force(T0).segment_records, 0);

    // The chain continues: the next record is numbered after the anchor and links to it.
    // The idempotent answer for an anchored selector is its original record.
    assert_eq!(
        authority
            .kill(Kill::automated(user("bob"), "idp:okta", "disabled"))?
            .hash,
        bob_first.hash
    );
    let carol = authority.kill(Kill::operator(user("carol"), "operator-1", "drill"))?;
    assert_eq!(carol.body.sequence, 4);
    assert_eq!(carol.body.previous_hash, head_before.hash);
    // The expired cutoff is gone from the segment's state, and a new one for that user must
    // still advance past the old cutoff only if the chain says so: the anchor dropped it, so
    // a new cutoff is admitted on its own merits.
    let old_again = authority.kill(Kill::session_cutoff(
        "acme",
        "old",
        "idp:okta",
        "session_revoked",
        T0 - 1,
    ))?;
    assert_eq!(old_again.body.sequence, 5);
    let request = KillRequest {
        cluster: CLUSTER.into(),
        authority_key: entry.as_bytes().try_into()?,
        kill: Kill::operator(user("alice"), "operator-1", "drill"),
        challenge: [9; 32],
    };
    let acknowledged = authority
        .commit(request.clone())?
        .verify(&request, &entry)?;
    assert_eq!(acknowledged.hash, alice.hash);

    // Resume rules at the authority: the anchor and records after it, nothing before.
    assert!(authority.can_resume(&head_before));
    assert!(authority.can_resume(&Head {
        sequence: 4,
        hash: Some(carol.hash.clone()),
    }));
    assert!(!authority.can_resume(&Head::default()));
    assert!(!authority.can_resume(&Head {
        sequence: 1,
        hash: Some(expired.hash.clone()),
    }));
    assert!(authority.entry_after(2).is_err());
    assert_eq!(authority.entry_after(3)?.map(|r| r.body.sequence), Some(4));

    // A replica follows from the snapshot head through the new segment.
    let mut replica = replica()?;
    replica.install_snapshot(&anchor)?;
    replica.apply_entry(&carol)?;
    replica.apply_entry(&old_again)?;
    let observed = Instant::now();
    prove(&mut replica, &authority, T0 + 1, observed)?;
    assert_eq!(replica.freshness(observed), Freshness::Fresh);
    assert!(replica.view(&[user("alice")], None, observed)?.listed);
    assert!(replica.view(&[user("carol")], None, observed)?.listed);
    assert!(!replica.view(&[user("old")], Some(T0), observed)?.listed);
    assert!(replica.view(&[user("old")], Some(T0 - 2), observed)?.listed);
    drop(authority);

    // Reopening the segment verifies the anchor and the chain after it; a checkpoint at or
    // after the anchor is honoured, one before it cannot be confirmed here.
    let reopened = Authority::open_with_checkpoint_and_capacity(
        &path,
        CLUSTER,
        signing_key_from_seed(&ENTRY_SEED)?,
        signing_key_from_seed(&FRESHNESS_SEED)?,
        Some(&head_before),
        AuthorityCapacity::new(4, 1, 3)?,
    )?;
    assert_eq!(reopened.head().sequence, 5);
    assert_eq!(reopened.in_force(T0).total, 4);
    drop(reopened);
    assert!(
        Authority::open_with_checkpoint_and_capacity(
            &path,
            CLUSTER,
            signing_key_from_seed(&ENTRY_SEED)?,
            signing_key_from_seed(&FRESHNESS_SEED)?,
            Some(&Head {
                sequence: 2,
                hash: Some(alice.hash.clone()),
            }),
            AuthorityCapacity::new(4, 1, 3)?,
        )
        .is_err()
    );
    // Repair of the segment anchors at the snapshot head and finds the retained checkpoint.
    let repair = Authority::repair_torn_tail(&path, CLUSTER, &entry, &head_before)?;
    assert_eq!(repair.head.sequence, 5);
    assert_eq!(repair.removed_bytes, 0);
    assert!(Authority::repair_torn_tail(&path, CLUSTER, &entry, &Head::default()).is_err());

    // The archived file still opens as a whole chain and ends at the anchor; the archived
    // name is never overwritten, and a tampered anchor refuses the segment.
    let archived = open(&report.archived_journal, AuthorityCapacity::DEFAULT)?;
    assert_eq!(archived.head(), &head_before);
    drop(archived);
    let mut second = open(&path, AuthorityCapacity::new(4, 1, 3)?)?;
    let again = second.compact(T0 + 1)?;
    assert_eq!(again.anchor.sequence, 5);
    assert_eq!(again.retained, 4);
    assert_eq!(again.dropped, 0);
    assert!(again.archived_anchor.is_some());
    assert_eq!(
        read_snapshot_file(again.archived_anchor.as_deref().unwrap())?.head(),
        &head_before
    );
    drop(second);
    let anchor_file = anchor_path(&path)?;
    let good = fs::read(&anchor_file)?;
    let mut json: serde_json::Value = serde_json::from_slice(&good)?;
    json["body"]["entries"].as_array_mut().unwrap().pop();
    fs::write(&anchor_file, serde_json::to_vec(&json)?)?;
    assert!(open(&path, AuthorityCapacity::new(4, 1, 3)?).is_err());
    fs::write(&anchor_file, &good)?;
    // The whole chain does not continue the anchor: a half-finished compaction fails closed.
    fs::copy(&report.archived_journal, &path)?;
    assert!(open(&path, AuthorityCapacity::new(4, 1, 3)?).is_err());
    Ok(())
}
