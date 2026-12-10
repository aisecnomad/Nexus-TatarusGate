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
    KillAlreadyExpired, KillRequest, Kind, Operation, Replica, SESSION_KILL_LIFETIME_MS, Selector,
    Snapshot, TREE_CEILING_MS, anchor_path, read_snapshot_file, unix_ms,
};
use tatarus_revocation_state::signing_key_from_seed;

const CLUSTER: &str = "cluster-cr16";
const ENTRY_SEED: [u8; 32] = [0x16; 32];
const FRESHNESS_SEED: [u8; 32] = [0x61; 32];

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

/// Wait until the host clock (which the authority commits and compacts by)
/// reads at least `at`.
fn wait_until(at: u64) -> Result<()> {
    loop {
        let now = unix_ms()?;
        if now >= at {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(at.saturating_sub(now)));
    }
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
    // The authority refuses a kill already past its bound, so the cutoff is recent.
    let t0 = unix_ms()?;
    let cutoff_at = t0 - 1_000;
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

    // Heartbeat at t0: the cutoff is in force for the rest of its lifetime.
    prove(&mut replica, &authority, t0, observed)?;
    assert_eq!(replica.authority_time(observed), Some(t0));
    assert!(replica.view(&alice, old_tree, observed)?.listed);
    assert_eq!(
        replica.check_with_tree_start(&alice, old_tree, Operation::ReadOnly, observed),
        Err(Block::Revoked)
    );
    // One millisecond before the bound it still matches; at the bound it does not.
    let just_before = observed + Duration::from_millis(until - t0 - 1);
    assert_eq!(replica.authority_time(just_before), Some(until - 1));
    assert!(replica.view(&alice, old_tree, just_before)?.listed);
    let at_bound = observed + Duration::from_millis(until - t0);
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
    let t0 = unix_ms()?;
    let tree_ends = t0 + 60_000;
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
    prove(&mut replica, &authority, t0, observed)?;
    let until = tree_ends + EXPIRY_SAFETY_MARGIN_MS;
    let far = observed + Duration::from_secs(365 * 24 * 60 * 60);
    for (now, tree_listed) in [
        (observed, true),
        (observed + Duration::from_millis(until - t0 - 1), true),
        (observed + Duration::from_millis(until - t0), false),
        (far, false),
    ] {
        assert_eq!(
            replica
                .view(&[transaction("txn-1")], Some(t0 - 1), now)?
                .listed,
            tree_listed
        );
        assert!(replica.view(&[user("mallory")], Some(t0 - 1), now)?.listed);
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
    bad.effective_until_unix_ms = Some(t0 + 60_000);
    assert!(authority.kill(bad).is_err());
    let mut both = Kill::session_cutoff("acme", "bob", "idp:okta", "session_revoked", t0);
    both.effective_until_unix_ms = Some(t0 + 60_000);
    assert!(authority.kill(both).is_err());
    Ok(())
}

#[test]
fn a_bounded_kill_already_past_its_bound_is_refused_unless_a_record_covers_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = open(&path, AuthorityCapacity::DEFAULT)?;
    let now = unix_ms()?;

    // A tree that ended an hour ago (and its margin with it) and a cutoff past its
    // lifetime revoke nothing: neither is written, and the error says why.
    let dead_tree = Kill::tree(
        "acme",
        "txn-1",
        "token-service",
        "tree_killed",
        now - 3_600_000,
    );
    let refused = authority.kill(dead_tree.clone()).unwrap_err();
    let expired = refused.downcast_ref::<KillAlreadyExpired>().unwrap();
    assert_eq!(
        expired.until_unix_ms,
        now - 3_600_000 + EXPIRY_SAFETY_MARGIN_MS
    );
    assert!(expired.now_unix_ms >= now);
    let old_cutoff = Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "session_revoked",
        now - SESSION_KILL_LIFETIME_MS,
    );
    assert!(
        authority
            .kill(old_cutoff)
            .unwrap_err()
            .downcast_ref::<KillAlreadyExpired>()
            .is_some()
    );
    let (entry, _) = pins()?;
    let request = KillRequest {
        cluster: CLUSTER.into(),
        authority_key: entry.as_bytes().try_into()?,
        kill: dead_tree.clone(),
        challenge: [7; 32],
    };
    assert!(
        authority
            .commit(request)
            .unwrap_err()
            .downcast_ref::<KillAlreadyExpired>()
            .is_some()
    );
    assert_eq!(authority.head(), &Head::default());

    // A record that covers it answers a retry as before, even once it has expired.
    let soon = Kill::tree(
        "acme",
        "txn-2",
        "token-service",
        "tree_killed",
        now - EXPIRY_SAFETY_MARGIN_MS + 300,
    );
    let first = authority.kill(soon.clone())?;
    wait_until(now + 400)?;
    assert_eq!(authority.in_force(unix_ms()?).total, 0);
    assert_eq!(authority.kill(soon.clone())?.hash, first.hash);
    // A wider bound that has also passed adds nothing either, and is refused.
    let mut wider = soon;
    wider.effective_until_unix_ms = wider.effective_until_unix_ms.map(|until| until + 1);
    assert!(
        authority
            .kill(wider)
            .unwrap_err()
            .downcast_ref::<KillAlreadyExpired>()
            .is_some()
    );
    assert_eq!(authority.head().sequence, 1);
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
    // The authority refuses a cutoff already past its lifetime, so these are written
    // while in force and left to expire.
    let committed_at = unix_ms()?;
    let short_lived = committed_at - SESSION_KILL_LIFETIME_MS + 300;
    for name in ["u1", "u2", "u3"] {
        recovered.kill(Kill::session_cutoff(
            "acme",
            name,
            "idp:okta",
            "session_revoked",
            short_lived,
        ))?;
    }
    assert_eq!(recovered.in_force(committed_at).total, 3);
    wait_until(committed_at + 400)?;
    let now = unix_ms()?;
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
    // Kills are written while in force by the host clock; snapshots are signed at `ts`,
    // when the first cutoff below has expired.
    let t0 = unix_ms()?;
    let ts = t0 + 5_000;

    let empty = authority.sign_snapshot(ts)?;
    empty.verify(CLUSTER, &entry)?;
    assert_eq!(empty.head(), &Head::default());
    assert!(empty.entries().is_empty());

    let expired = authority.kill(Kill::session_cutoff(
        "acme",
        "old",
        "idp:okta",
        "session_revoked",
        ts - SESSION_KILL_LIFETIME_MS,
    ))?;
    let live_cutoff = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "session_revoked",
        t0 - 1,
    ))?;
    let first_bob = authority.kill(Kill::automated(user("bob"), "idp:okta", "disabled"))?;
    let upgraded_alice = authority.kill(Kill::operator(user("alice"), "operator-1", "drill"))?;
    let head = Head {
        sequence: 4,
        hash: Some(upgraded_alice.hash.clone()),
    };

    let snapshot = authority.sign_snapshot(ts)?;
    snapshot.verify(CLUSTER, &entry)?;
    assert_eq!(snapshot.head(), &head);
    assert_eq!(snapshot.issued_unix_ms(), ts);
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
    other_time["body"]["issued_unix_ms"] = (ts + 1).into();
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
        assert!(replica()?.install_snapshot_at(&parsed, ts).is_err());
    }

    // The cached snapshot follows the cadence and the head.
    authority.set_snapshot_cadence(Duration::from_secs(10))?;
    let first = authority.current_snapshot(ts)?;
    assert_eq!(first.issued_unix_ms(), ts);
    assert_eq!(authority.current_snapshot(ts + 9_999)?.issued_unix_ms(), ts);
    assert_eq!(
        authority.current_snapshot(ts + 10_000)?.issued_unix_ms(),
        ts + 10_000
    );
    authority.kill(Kill::operator(user("carol"), "operator-1", "drill"))?;
    let moved = authority.current_snapshot(ts + 10_001)?;
    assert_eq!(moved.head().sequence, 5);
    assert_eq!(moved.issued_unix_ms(), ts + 10_001);
    // A held snapshot dated after the clock (which has gone back) is signed again
    // rather than served, since replicas refuse a snapshot dated ahead of them.
    assert_eq!(authority.current_snapshot(ts)?.issued_unix_ms(), ts);
    // The bytes served are the canonical encoding of the held snapshot.
    assert!(
        authority.current_snapshot_bytes(ts)?.as_ref()
            == tatarus_canon::canonical_bytes_of(&authority.current_snapshot(ts)?)?.as_slice()
    );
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
    let t0 = unix_ms()?;
    let first = authority.kill(Kill::operator(user("alice"), "operator-1", "drill"))?;
    authority.kill(Kill::session_cutoff(
        "acme",
        "bob",
        "idp:okta",
        "session_revoked",
        t0 - 1,
    ))?;
    let snapshot = authority.sign_snapshot(t0)?;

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
    assert!(fresh.view(&[user("bob")], Some(t0 - 2), observed)?.listed);
    assert!(!fresh.view(&[user("bob")], Some(t0), observed)?.listed);
    assert!(authority.can_resume(fresh.head()));
    prove(&mut fresh, &authority, t0 + 1, observed)?;
    assert_eq!(fresh.freshness(observed), Freshness::Fresh);

    // Later entries continue the chain from the snapshot head.
    let third = authority.kill(Kill::operator(user("carol"), "operator-1", "drill"))?;
    assert_eq!(third.body.previous_hash, snapshot.head().hash);
    assert_eq!(fresh.freshness(observed), Freshness::Fresh);
    assert!(prove(&mut fresh, &authority, t0 + 2, observed).is_err());
    assert_eq!(fresh.freshness(observed), Freshness::Fresh);
    fresh.apply_entry(&third)?;
    prove(&mut fresh, &authority, t0 + 3, observed)?;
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
    let newer = authority.sign_snapshot(t0 + 4)?;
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
    let forked = fork.sign_snapshot(t0)?;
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
    prove(&mut pinned_at, &authority, t0 + 5, observed).ok();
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
    assert!(prove(&mut pinned_after, &authority, t0 + 6, observed).is_err());
    pinned_after.apply_entry(&third)?;
    prove(&mut pinned_after, &authority, t0 + 7, observed)?;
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
    // Compaction reads the authority's own clock, so the cutoff that it drops is written
    // in force and left to expire first.
    let committed_at = unix_ms()?;
    let expired = authority.kill(Kill::session_cutoff(
        "acme",
        "old",
        "idp:okta",
        "session_revoked",
        committed_at - SESSION_KILL_LIFETIME_MS + 300,
    ))?;
    let alice = authority.kill(Kill::operator(user("alice"), "operator-1", "drill"))?;
    let bob_first = authority.kill(Kill::automated(user("bob"), "idp:okta", "disabled"))?;
    let before = fs::read(&path)?;
    let head_before = authority.head().clone();
    assert_eq!(head_before.sequence, 3);
    wait_until(committed_at + 400)?;
    let t0 = unix_ms()?;
    assert_eq!(authority.in_force(t0).total, 2);

    // Nothing to compact in an empty segment is an error, not a no-op with files moved.
    let empty_path = dir.path().join("empty");
    Authority::initialize(&empty_path)?;
    assert!(
        open(&empty_path, AuthorityCapacity::DEFAULT)?
            .compact()
            .is_err()
    );

    let report = authority.compact()?;
    let compacted_by = unix_ms()?;
    assert_eq!(report.anchor, head_before);
    assert_eq!(report.retained, 2);
    assert_eq!(report.dropped, 1);
    assert_eq!(report.archived_anchor, None);
    assert_eq!(fs::read(&report.archived_journal)?, before);
    assert!(fs::read(&path)?.is_empty());
    let anchor = read_snapshot_file(&anchor_path(&path)?)?;
    anchor.verify(CLUSTER, &entry)?;
    assert_eq!(anchor.head(), &head_before);
    // The anchor is dated by the authority's clock at compaction.
    assert!((t0..=compacted_by).contains(&anchor.issued_unix_ms()));
    assert_eq!(authority.base(), &head_before);
    assert_eq!(authority.head(), &head_before);
    assert_eq!(authority.in_force(t0).total, 2);
    assert_eq!(authority.in_force(t0).segment_records, 0);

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
        t0 - 1,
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
    prove(&mut replica, &authority, t0 + 1, observed)?;
    assert_eq!(replica.freshness(observed), Freshness::Fresh);
    assert!(replica.view(&[user("alice")], None, observed)?.listed);
    assert!(replica.view(&[user("carol")], None, observed)?.listed);
    assert!(!replica.view(&[user("old")], Some(t0), observed)?.listed);
    assert!(replica.view(&[user("old")], Some(t0 - 2), observed)?.listed);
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
    assert_eq!(reopened.in_force(t0).total, 4);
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
    let again = second.compact()?;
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

/// Finding: after compaction the authority no longer holds an expired statement that a
/// replica which followed the chain still does. Replay takes the wider statement whatever
/// the order, so a narrower record for that selector does not stop the replica.
#[test]
fn a_replica_keeps_the_wider_statement_when_a_later_record_is_narrower() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut first = open(&path, AuthorityCapacity::DEFAULT)?;
    let now = unix_ms()?;
    let wide_tree = first.kill(Kill::tree(
        "acme",
        "txn-1",
        "token-service",
        "tree_killed",
        now + 2 * 3_600_000 - EXPIRY_SAFETY_MARGIN_MS,
    ))?;
    let late_cutoff = first.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "session_revoked",
        now - 1_000,
    ))?;
    // An anchor that left both out, as one signed by a clock ten hours ahead would, and a
    // segment that continues it: the writer of that segment holds neither statement.
    let anchor = first.sign_snapshot(now + 10 * 3_600_000)?;
    assert!(anchor.entries().is_empty());
    drop(first);
    let segment = dir.path().join("segment");
    Authority::initialize(&segment)?;
    fs::write(
        anchor_path(&segment)?,
        tatarus_canon::canonical_bytes_of(&anchor)?,
    )?;
    let mut second = open(&segment, AuthorityCapacity::DEFAULT)?;
    assert_eq!(second.base(), anchor.head());
    let narrow_tree = second.kill(Kill::tree(
        "acme",
        "txn-1",
        "token-service",
        "tree_killed",
        now + 3_600_000 - EXPIRY_SAFETY_MARGIN_MS,
    ))?;
    let early_cutoff = second.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "session_revoked",
        now - 2_000,
    ))?;
    assert_eq!(
        narrow_tree.body.previous_hash.as_deref(),
        Some(late_cutoff.hash.as_str())
    );

    // The replica that followed the whole chain applies both narrower records.
    let mut follower = replica()?;
    for record in [&wide_tree, &late_cutoff, &narrow_tree, &early_cutoff] {
        follower.apply_entry(record)?;
    }
    assert!(!follower.needs_snapshot());
    assert_eq!(follower.head(), second.head());
    let observed = Instant::now();
    // After the narrower bound, before the wider one: the tree is still revoked.
    let between = now + 3_600_000 + 1;
    prove(&mut follower, &second, between, observed)?;
    assert!(
        follower
            .view(&[transaction("txn-1")], None, observed)?
            .listed
    );
    // A session begun between the two cutoffs is still cut off by the later one.
    assert!(
        follower
            .view(&[user("alice")], Some(now - 1_500), observed)?
            .listed
    );
    assert!(
        !follower
            .view(&[user("alice")], Some(now - 999), observed)?
            .listed
    );
    // A replica that started from the anchor holds the narrower statements only.
    let mut rebased = replica()?;
    rebased.install_snapshot_at(&anchor, anchor.issued_unix_ms())?;
    rebased.apply_entry(&narrow_tree)?;
    rebased.apply_entry(&early_cutoff)?;
    prove(&mut rebased, &second, between, observed)?;
    assert!(
        !rebased
            .view(&[transaction("txn-1")], None, observed)?
            .listed
    );
    // The writer of the segment replays it again on restart.
    drop(second);
    let reopened = open(&segment, AuthorityCapacity::DEFAULT)?;
    assert_eq!(reopened.head(), follower.head());
    Ok(())
}

/// Finding: a kill resubmitted after compaction (a retry, a redelivery) must not put a
/// record in the chain that a caught-up replica refuses. An expired one is refused at the
/// authority, and the replica goes on with the next kill.
#[test]
fn a_kill_resubmitted_after_compaction_does_not_stop_a_caught_up_replica() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = open(&path, AuthorityCapacity::DEFAULT)?;
    let now = unix_ms()?;
    let tree = Kill::tree(
        "acme",
        "txn-1",
        "token-service",
        "tree_killed",
        now - EXPIRY_SAFETY_MARGIN_MS + 300,
    );
    let cutoff = Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "session_revoked",
        now - SESSION_KILL_LIFETIME_MS + 300,
    );
    let mut follower = replica()?;
    follower.apply_entry(&authority.kill(tree.clone())?)?;
    follower.apply_entry(&authority.kill(cutoff.clone())?)?;
    wait_until(now + 400)?;
    let report = authority.compact()?;
    assert_eq!((report.retained, report.dropped), (0, 2));

    // Both retried kills are past their bounds: refused, nothing written.
    for retry in [tree.clone(), cutoff] {
        let error = authority.kill(retry).unwrap_err();
        assert!(error.downcast_ref::<KillAlreadyExpired>().is_some());
    }
    assert_eq!(authority.head(), follower.head());

    // The next kills reach the follower, which stays fresh.
    let operator = authority.kill(Kill::operator(user("mallory"), "operator-1", "drill"))?;
    follower.apply_entry(&operator)?;
    let mut extended = tree;
    extended.effective_until_unix_ms = Some(unix_ms()? + 60_000);
    follower.apply_entry(&authority.kill(extended)?)?;
    let observed = Instant::now();
    let at = unix_ms()?;
    prove(&mut follower, &authority, at, observed)?;
    assert_eq!(follower.freshness(observed), Freshness::Fresh);
    assert!(
        follower
            .view(&[transaction("txn-1")], None, observed)?
            .listed
    );
    assert!(follower.view(&[user("mallory")], None, observed)?.listed);
    Ok(())
}

/// Finding: a replica that cannot apply the next entry must not retry it forever while
/// the authority keeps accepting its head; it asks for a snapshot until it installs one.
#[test]
fn a_replica_that_refuses_an_entry_asks_for_a_snapshot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    let fork_path = dir.path().join("fork");
    Authority::initialize(&path)?;
    Authority::initialize(&fork_path)?;
    let mut authority = open(&path, AuthorityCapacity::DEFAULT)?;
    let mut fork = open(&fork_path, AuthorityCapacity::DEFAULT)?;
    let first = authority.kill(Kill::operator(user("alice"), "operator-1", "drill"))?;
    authority.kill(Kill::operator(user("bob"), "operator-1", "drill"))?;
    fork.kill(Kill::operator(user("zed"), "operator-1", "drill"))?;
    let forked = fork.kill(Kill::operator(user("yan"), "operator-1", "drill"))?;

    let mut replica = replica()?;
    replica.apply_entry(&first)?;
    assert!(!replica.needs_snapshot());
    assert!(replica.apply_entry(&forked).is_err());
    assert!(replica.needs_snapshot());
    assert_eq!(replica.head().sequence, 1);
    // It stays asking until a snapshot is installed, then follows the chain again.
    replica.install_snapshot(&authority.sign_snapshot(unix_ms()?)?)?;
    assert!(!replica.needs_snapshot());
    assert_eq!(replica.head(), authority.head());
    replica.apply_entry(&authority.kill(Kill::operator(
        user("carol"),
        "operator-1",
        "drill",
    ))?)?;
    assert!(replica.view(&[user("carol")], None, Instant::now())?.listed);
    Ok(())
}

/// Finding: a compaction that stopped after installing the anchor left the writer healthy,
/// and the kills it acknowledged afterwards were lost by the documented recovery. Every
/// name it moves a file to is now checked first, so a taken one refuses with nothing moved.
#[test]
fn compaction_refuses_before_moving_anything_when_an_archive_name_is_taken() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = open(&path, AuthorityCapacity::DEFAULT)?;
    authority.kill(Kill::operator(user("alice"), "operator-1", "drill"))?;
    let taken = dir.path().join("kills.archived-1");
    fs::write(&taken, b"someone else's file")?;
    let before = fs::read(&path)?;
    assert!(authority.compact().is_err());
    assert_eq!(fs::read(&path)?, before);
    assert_eq!(fs::read(&taken)?, b"someone else's file");
    for absent in ["kills.anchor", "kills.anchor.tmp", "kills.segment.tmp"] {
        assert!(!dir.path().join(absent).exists(), "{absent}");
    }
    // The writer carries on, and what it acknowledges survives a restart.
    let later = authority.kill(Kill::operator(user("bob"), "operator-1", "drill"))?;
    authority.heartbeat(unix_ms()?)?;
    drop(authority);
    let mut reopened = open(&path, AuthorityCapacity::DEFAULT)?;
    assert_eq!(reopened.head().hash.as_deref(), Some(later.hash.as_str()));

    // The same for a segment that already has an anchor to archive.
    fs::remove_file(&taken)?;
    reopened.compact()?;
    reopened.kill(Kill::operator(user("carol"), "operator-1", "drill"))?;
    let taken_anchor = dir.path().join("kills.anchor.archived-3");
    fs::write(&taken_anchor, b"someone else's anchor")?;
    let anchor_before = fs::read(anchor_path(&path)?)?;
    let segment_before = fs::read(&path)?;
    assert!(reopened.compact().is_err());
    assert_eq!(fs::read(anchor_path(&path)?)?, anchor_before);
    assert_eq!(fs::read(&path)?, segment_before);
    assert!(!dir.path().join("kills.archived-3").exists());
    let last = reopened.kill(Kill::operator(user("dave"), "operator-1", "drill"))?;
    drop(reopened);
    assert_eq!(
        open(&path, AuthorityCapacity::DEFAULT)?
            .head()
            .hash
            .as_deref(),
        Some(last.hash.as_str())
    );
    Ok(())
}

/// Finding: a snapshot was installed whatever its date, so an authority whose clock ran
/// ahead had its heartbeats refused but its snapshots (which leave out kills that are
/// still in force) installed. A replica now holds a snapshot to the heartbeat's 500 ms.
#[test]
fn a_replica_refuses_a_snapshot_dated_ahead_of_its_clock() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = open(&path, AuthorityCapacity::DEFAULT)?;
    let now = unix_ms()?;
    authority.kill(Kill::tree(
        "acme",
        "txn-1",
        "token-service",
        "tree_killed",
        now + 60_000,
    ))?;
    // Ten minutes ahead, the tree kill has expired and the snapshot leaves it out.
    let ahead = authority.sign_snapshot(now + 600_000)?;
    assert!(ahead.entries().is_empty());
    let mut replica = replica()?;
    assert!(replica.install_snapshot(&ahead).is_err());
    assert_eq!(replica.head(), &Head::default());
    // The bound is the heartbeat's clock agreement, 500 ms.
    let snapshot = authority.sign_snapshot(now)?;
    assert!(replica.install_snapshot_at(&snapshot, now - 501).is_err());
    replica.install_snapshot_at(&snapshot, now - 500)?;
    assert_eq!(replica.head(), authority.head());
    assert!(
        replica
            .view(&[transaction("txn-1")], None, Instant::now())?
            .listed
    );
    Ok(())
}
