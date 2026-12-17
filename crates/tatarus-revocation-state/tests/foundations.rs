//! Journal, subscriber and wire-compatibility tests for the local rig.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::time::{Duration, Instant};

use anyhow::Result;
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_revocation_state::receipt::{self, Decision, DecisionReceipt, Spool};
use tatarus_revocation_state::revocation::{
    Authority, Block, Freshness, Head, Kill, KillAcknowledgment, KillRequest, Kind, Operation,
    Record, Replica, Selector, monotonic_ns,
};
use tatarus_revocation_state::signing_key_from_seed;

const TIME: u64 = 1_796_309_511_000;

fn freshness_signer() -> Result<SigningKey> {
    Ok(signing_key_from_seed(&[83; 32])?)
}

/// A selector for a short test name, spelled as its kind is spelled.
fn selector(tenant: &str, kind: Kind, value: &str) -> Selector {
    let value = match kind {
        Kind::Transaction => txn(value),
        Kind::User => user(value),
        Kind::Tool => format!("backend-1/{value}"),
        Kind::Tenant | Kind::Workload | Kind::Instance | Kind::LogicalAgent | Kind::Backend => {
            value.to_owned()
        }
    };
    Selector {
        tenant: tenant.into(),
        kind,
        value,
    }
}

/// Identifiers in the form the authority admits, from the short names the
/// tests use: a kill names a real identifier of its kind.
fn hex_of(name: &str, width: usize) -> String {
    let mut hex: String = name.bytes().map(|b| format!("{b:02x}")).collect();
    assert!(
        hex.len() <= width,
        "{name} is too long for a test identifier"
    );
    while hex.len() < width {
        hex.push('0');
    }
    hex
}

fn user(name: &str) -> String {
    format!("usr_{}", hex_of(name, 16))
}

fn txn(name: &str) -> String {
    let h = hex_of(name, 32);
    format!(
        "del-{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

fn kill(selector: Selector) -> Kill {
    Kill::operator(selector, "operator-1", "drill")
}

#[test]
fn kill_acknowledgment_authenticates_the_request_and_the_durable_record() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    let key = signing_key_from_seed(&[47; 32])?;
    let public = key.public_key();
    let other_key = signing_key_from_seed(&[48; 32])?.public_key();
    Authority::initialize(&path)?;
    let mut authority = Authority::open(&path, "cluster-a", key, freshness_signer()?)?;
    let request = KillRequest {
        cluster: "cluster-a".into(),
        authority_key: public.as_bytes().try_into()?,
        kill: kill(selector("finance", Kind::Transaction, "txn-1")),
        challenge: [1; 32],
    };
    let mut wrong_target = request.clone();
    wrong_target.cluster = "cluster-b".into();
    assert!(authority.commit(wrong_target).is_err());
    let mut wrong_key = request.clone();
    wrong_key.authority_key = other_key.as_bytes().try_into()?;
    assert!(authority.commit(wrong_key).is_err());
    assert!(fs::read(&path)?.is_empty());

    let submit = monotonic_ns().unwrap();
    let (first, timing) = authority.commit_with_timing(request.clone(), true)?;
    let timing = timing.unwrap();
    assert!((submit..=monotonic_ns().unwrap()).contains(&timing.monotonic_ns));
    let committed = first.clone().verify(&request, &public)?;
    assert_eq!(committed.body.sequence, 1);
    assert_eq!(timing.head.sequence, committed.body.sequence);
    assert_eq!(timing.head.hash.as_deref(), Some(committed.hash.as_str()));
    assert!(first.clone().verify(&request, &other_key).is_err());
    assert!(
        first
            .clone()
            .verify(&request, &freshness_signer()?.public_key())
            .is_err()
    );
    let mut changed = request.clone();
    changed.kill.reason_code = "different-reason".into();
    assert!(first.clone().verify(&changed, &public).is_err());

    let mut forged = serde_json::to_value(&first)?;
    forged["signature"] = "00".repeat(64).into();
    let forged: KillAcknowledgment = serde_json::from_value(forged)?;
    assert!(forged.verify(&request, &public).is_err());

    let mut serialized = serde_json::to_value(&first)?;
    serialized["record"]["signature"] = "00".repeat(64).into();
    let altered_record: KillAcknowledgment = serde_json::from_value(serialized)?;
    assert!(altered_record.verify(&request, &public).is_err());

    // A retry uses a fresh challenge even when it returns the original kill record.
    let retry = KillRequest {
        challenge: [2; 32],
        ..changed
    };
    assert!(first.verify(&retry, &public).is_err());
    drop(authority);
    let mut recovered = Authority::open(
        &path,
        "cluster-a",
        signing_key_from_seed(&[47; 32])?,
        freshness_signer()?,
    )?;
    let (repeated, timing) = recovered.commit_with_timing(retry.clone(), true)?;
    assert!(timing.is_none());
    let repeated = repeated.verify(&retry, &public)?;
    assert_eq!(repeated.hash, committed.hash);
    assert_eq!(repeated.body.payload.reason_code, "drill");
    assert!(recovered.entry_after(1)?.is_none());
    Ok(())
}

#[test]
fn both_key_roles_require_distinct_ed25519_pins() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let journal = dir.path().join("kills");
    let entry_seed = [84; 32];
    let entry = signing_key_from_seed(&entry_seed)?;
    let entry_pin = entry.public_key();
    let freshness = freshness_signer()?;
    let freshness_pin = freshness.public_key();
    Authority::initialize(&journal)?;

    assert!(
        Authority::open(
            &journal,
            "cluster-a",
            signing_key_from_seed(&entry_seed)?,
            signing_key_from_seed(&entry_seed)?,
        )
        .is_err()
    );
    assert!(Replica::new("cluster-a", entry_pin.clone(), entry_pin.clone()).is_err());

    let es256 = SigningKey::generate(SignatureAlgorithm::Es256)?;
    assert!(Replica::new("cluster-a", entry_pin.clone(), es256.public_key()).is_err());
    assert!(Replica::new("cluster-a", es256.public_key(), freshness_pin.clone()).is_err());
    assert!(
        Authority::open(
            &journal,
            "cluster-a",
            signing_key_from_seed(&entry_seed)?,
            es256
        )
        .is_err()
    );
    assert!(fs::read(&journal)?.is_empty());

    let authority = Authority::open(&journal, "cluster-a", entry, freshness)?;
    let mut replica = Replica::new("cluster-a", entry_pin, freshness_pin)?;
    let now = Instant::now();
    replica.apply_heartbeat(&authority.heartbeat(TIME)?, TIME, now)?;
    assert_eq!(replica.freshness(now), Freshness::Fresh);
    Ok(())
}

#[test]
fn neither_key_can_verify_statements_for_the_other_role() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let journal = dir.path().join("kills");
    let other_journal = dir.path().join("other");
    let entry_seed = [85; 32];
    let entry = signing_key_from_seed(&entry_seed)?;
    let freshness = freshness_signer()?;
    let mut replica = Replica::new("cluster-a", entry.public_key(), freshness.public_key())?;
    Authority::initialize(&journal)?;
    Authority::initialize(&other_journal)?;
    let mut authority = Authority::open(&journal, "cluster-a", entry, freshness)?;
    let mut other = Authority::open(
        &other_journal,
        "cluster-a",
        freshness_signer()?,
        signing_key_from_seed(&entry_seed)?,
    )?;

    // The two authorities independently sign fixtures with the same scope and head.
    let now = Instant::now();
    let challenge = [8; 32];
    assert!(
        replica
            .apply_heartbeat(&other.heartbeat(TIME)?, TIME, now)
            .is_err()
    );
    assert!(
        replica
            .apply_pull_heartbeat(
                &other.pull_heartbeat(TIME, challenge)?,
                TIME,
                now,
                challenge
            )
            .is_err()
    );
    assert_eq!(replica.freshness(now), Freshness::Unverified);
    let heartbeat = authority.heartbeat(TIME)?;
    let mut changed = serde_json::to_value(&heartbeat)?;
    changed["body"]["issued_unix_ms"] = (TIME + 1).into();
    assert!(
        replica
            .apply_heartbeat(&serde_json::from_value(changed)?, TIME + 1, now)
            .is_err()
    );
    replica.apply_heartbeat(&heartbeat, TIME, now)?;
    replica.apply_pull_heartbeat(
        &authority.pull_heartbeat(TIME + 1, challenge)?,
        TIME + 1,
        now,
        challenge,
    )?;
    assert_eq!(replica.freshness(now), Freshness::Fresh);

    let target = selector("finance", Kind::Transaction, "txn-1");
    assert!(
        replica
            .apply_entry(&other.kill(kill(target.clone()))?)
            .is_err()
    );
    assert_eq!(replica.head(), &Head::default());
    replica.apply_entry(&authority.kill(kill(target.clone()))?)?;
    replica.apply_heartbeat(&authority.heartbeat(TIME + 2)?, TIME + 2, now)?;
    assert_eq!(
        replica.check(&[target], Operation::ReadOnly, now),
        Err(Block::Revoked)
    );
    Ok(())
}

#[test]
fn journal_restart_recovers_kills_and_does_not_duplicate_retries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    let key = signing_key_from_seed(&[17; 32])?;
    let target = selector("finance", Kind::Transaction, "txn-1");
    assert!(
        Authority::open(
            &path,
            "cluster-a",
            signing_key_from_seed(&[17; 32])?,
            freshness_signer()?
        )
        .is_err()
    );
    Authority::initialize(&path)?;
    assert!(Authority::initialize(&path).is_err());
    let mut authority = Authority::open(
        &path,
        "cluster-a",
        signing_key_from_seed(&[17; 32])?,
        freshness_signer()?,
    )?;
    let first = authority.kill(kill(target.clone()))?;
    assert_eq!(authority.kill(kill(target.clone()))?.hash, first.hash);
    assert!(
        Authority::open(
            &path,
            "cluster-a",
            signing_key_from_seed(&[17; 32])?,
            freshness_signer()?
        )
        .is_err()
    );
    drop(authority);
    let mut authority = Authority::open(
        &path,
        "cluster-a",
        signing_key_from_seed(&[17; 32])?,
        freshness_signer()?,
    )?;
    let second = authority.kill(kill(selector("finance", Kind::Tenant, "finance")))?;
    assert_eq!(
        second.body.previous_hash.as_deref(),
        Some(first.hash.as_str())
    );

    let mut replica = Replica::new(
        "cluster-a",
        key.public_key(),
        freshness_signer()?.public_key(),
    )?;
    replica.apply_entry(authority.entry_after(0)?.unwrap())?;
    replica.apply_entry(authority.entry_after(1)?.unwrap())?;
    let now = Instant::now();
    replica.apply_heartbeat(&authority.heartbeat(TIME)?, TIME, now)?;

    for denied in [target, selector("finance", Kind::Transaction, "other")] {
        assert_eq!(
            replica.check(&[denied], Operation::ReadOnly, now),
            Err(Block::Revoked)
        );
    }
    assert!(
        replica
            .check(
                &[selector("research", Kind::Transaction, "txn-1")],
                Operation::HighImpact,
                now
            )
            .is_ok()
    );
    assert!(authority.entry_after(3).is_err());
    Ok(())
}

#[test]
fn checkpoint_refuses_signed_rollback_and_rewrite() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let journal = dir.path().join("revocations");
    let fork = dir.path().join("fork");
    let key = signing_key_from_seed(&[41; 32])?;
    let target = selector("finance", Kind::User, "user-2");
    let public = key.public_key();

    Authority::initialize(&journal)?;
    let mut authority = Authority::open(
        &journal,
        "cluster-a",
        signing_key_from_seed(&[41; 32])?,
        freshness_signer()?,
    )?;
    let first = authority.kill(kill(selector("finance", Kind::User, "user-1")))?;
    let prefix = fs::read(&journal)?;
    let second = authority.kill(kill(target.clone()))?;
    let checkpoint = Head {
        sequence: second.body.sequence,
        hash: Some(second.hash.clone()),
    };
    authority.kill(kill(selector("finance", Kind::User, "user-3")))?;
    drop(authority);

    let recovered = Authority::open_with_checkpoint(
        &journal,
        "cluster-a",
        signing_key_from_seed(&[41; 32])?,
        freshness_signer()?,
        Some(&checkpoint),
    )?;
    assert!(recovered.can_resume(&Head::default()));
    assert!(recovered.can_resume(&checkpoint));
    assert!(!recovered.can_resume(&Head {
        sequence: checkpoint.sequence,
        hash: None,
    }));
    assert!(!recovered.can_resume(&Head {
        sequence: 0,
        hash: checkpoint.hash.clone(),
    }));
    let mut replica = Replica::with_checkpoint(
        "cluster-a",
        public.clone(),
        freshness_signer()?.public_key(),
        Some(checkpoint.clone()),
    )?;
    let now = Instant::now();
    for cursor in 0..3 {
        replica.apply_entry(recovered.entry_after(cursor)?.unwrap())?;
    }
    replica.apply_heartbeat(&recovered.heartbeat(TIME)?, TIME, now)?;
    assert_eq!(replica.freshness(now), Freshness::Fresh);
    assert_eq!(
        replica.check(std::slice::from_ref(&target), Operation::ReadOnly, now),
        Err(Block::Revoked)
    );
    let known_head = replica.head().clone();
    replica.require_fresh_heartbeat();
    assert_eq!(replica.head(), &known_head);
    assert_eq!(replica.freshness(now), Freshness::Unverified);
    assert_eq!(
        replica.check(std::slice::from_ref(&target), Operation::HighImpact, now),
        Err(Block::Revoked)
    );
    assert!(
        replica
            .apply_heartbeat(&recovered.heartbeat(TIME)?, TIME, now)
            .is_err()
    );
    replica.apply_heartbeat(&recovered.heartbeat(TIME + 1)?, TIME + 1, now)?;
    assert_eq!(replica.freshness(now), Freshness::Fresh);

    // Restore a fully valid signed prefix and emulate an authority without the checkpoint.
    fs::write(&fork, prefix)?;
    assert!(
        Authority::open_with_checkpoint(
            &fork,
            "cluster-a",
            signing_key_from_seed(&[41; 32])?,
            freshness_signer()?,
            Some(&checkpoint)
        )
        .is_err()
    );
    let mut rolled_back = Authority::open(
        &fork,
        "cluster-a",
        signing_key_from_seed(&[41; 32])?,
        freshness_signer()?,
    )?;
    assert!(!rolled_back.can_resume(&checkpoint));
    let mut guarded = Replica::with_checkpoint(
        "cluster-a",
        public,
        freshness_signer()?.public_key(),
        Some(checkpoint.clone()),
    )?;
    guarded.apply_entry(&first)?;
    assert!(
        guarded
            .apply_heartbeat(&rolled_back.heartbeat(TIME)?, TIME, now)
            .is_err()
    );
    assert_eq!(
        guarded.check(std::slice::from_ref(&target), Operation::HighImpact, now),
        Err(Block::Unavailable)
    );
    assert_eq!(
        guarded.check(&[first.body.payload.selector], Operation::ReadOnly, now),
        Err(Block::Revoked)
    );

    // A competing entry made with the same key at the same sequence also fails.
    let replacement = rolled_back.kill(kill(selector("finance", Kind::User, "replaced")))?;
    assert_eq!(replacement.body.sequence, checkpoint.sequence);
    assert!(!rolled_back.can_resume(&checkpoint));
    assert!(guarded.apply_entry(&replacement).is_err());
    assert_eq!(guarded.head().sequence, 1);
    assert!(
        guarded
            .apply_heartbeat(&rolled_back.heartbeat(TIME + 1)?, TIME + 1, now)
            .is_err()
    );
    drop(rolled_back);
    assert!(
        Authority::open_with_checkpoint(
            &fork,
            "cluster-a",
            key,
            freshness_signer()?,
            Some(&checkpoint)
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn gap_tampering_and_wrong_scope_cannot_establish_freshness() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = signing_key_from_seed(&[18; 32])?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = Authority::open(
        &path,
        "cluster-a",
        signing_key_from_seed(&[18; 32])?,
        freshness_signer()?,
    )?;
    let mut first = authority.kill(kill(selector("finance", Kind::User, "user-1")))?;
    let second = authority.kill(kill(selector("finance", Kind::User, "user-2")))?;
    let heartbeat = authority.heartbeat(TIME)?;
    let now = Instant::now();
    let mut replica = Replica::new(
        "cluster-a",
        key.public_key(),
        freshness_signer()?.public_key(),
    )?;
    assert!(replica.apply_entry(&second).is_err());
    assert!(replica.apply_heartbeat(&heartbeat, TIME, now).is_err());
    first.body.payload.selector.value = "user-3".into();
    assert!(replica.apply_entry(&first).is_err());
    assert_eq!(replica.head().sequence, 0);

    replica.apply_entry(authority.entry_after(0)?.unwrap())?;
    replica.apply_entry(&second)?;
    assert!(
        replica
            .apply_heartbeat(&heartbeat, TIME + 501, now)
            .is_err()
    );
    replica.apply_heartbeat(&heartbeat, TIME, now)?;
    // A replayed heartbeat is refused and leaves the accepted proof in place.
    assert!(replica.apply_heartbeat(&heartbeat, TIME, now).is_err());
    assert_eq!(replica.freshness(now), Freshness::Fresh);
    let mut foreign = Replica::new(
        "cluster-b",
        key.public_key(),
        freshness_signer()?.public_key(),
    )?;
    assert!(
        foreign
            .apply_entry(authority.entry_after(0)?.unwrap())
            .is_err()
    );
    let other_key = signing_key_from_seed(&[19; 32])?;
    let mut impostor = Replica::new(
        "cluster-a",
        other_key.public_key(),
        freshness_signer()?.public_key(),
    )?;
    assert!(
        impostor
            .apply_entry(authority.entry_after(0)?.unwrap())
            .is_err()
    );
    Ok(())
}

#[test]
fn freshness_view_uses_the_verified_heartbeat_for_tree_liveness() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let journal = dir.path().join("kills");
    let key = signing_key_from_seed(&[41; 32])?;
    Authority::initialize(&journal)?;
    let mut authority = Authority::open(
        &journal,
        "cluster-a",
        signing_key_from_seed(&[41; 32])?,
        freshness_signer()?,
    )?;
    let mut replica = Replica::new(
        "cluster-a",
        key.public_key(),
        freshness_signer()?.public_key(),
    )?;
    let target = [selector("finance", Kind::Transaction, "txn-1")];
    let observed = Instant::now();
    let tree_start = Some(TIME - 1);

    let initial = replica.view(&target, tree_start, observed)?;
    assert_eq!(initial.freshness, Freshness::Unverified);
    assert!(!initial.tree_predates_heartbeat);
    replica.apply_heartbeat(&authority.heartbeat(TIME)?, TIME + 125, observed)?;
    let restricted_at = observed + Duration::from_millis(4_875);
    let established = replica.view(&target, tree_start, restricted_at)?;
    assert_eq!(established.freshness, Freshness::Restricted);
    assert!(established.tree_predates_heartbeat);
    assert!(!established.listed);
    assert!(established.freshness.permits(Operation::ReadOnly, true));
    assert!(
        !established
            .freshness
            .permits(Operation::DestructiveWrite, true)
    );

    for start in [None, Some(0), Some(TIME), Some(TIME + 1)] {
        let view = replica.view(&target, start, restricted_at)?;
        assert!(!view.tree_predates_heartbeat);
        assert!(
            !view
                .freshness
                .permits(Operation::ReadOnly, view.tree_predates_heartbeat)
        );
    }
    let impossible_observation = observed - Duration::from_millis(1);
    let early = replica.view(&target, tree_start, impossible_observation)?;
    assert_eq!(early.freshness, Freshness::Unverified);
    assert!(!early.tree_predates_heartbeat);
    assert_eq!(
        replica.view(&[], tree_start, observed),
        Err(Block::Unavailable)
    );

    let entry = authority.kill(kill(selector("finance", Kind::Tenant, "finance")))?;
    replica.apply_entry(&entry)?;
    let newer_head = replica.view(&target, tree_start, restricted_at)?;
    assert!(newer_head.listed);
    assert_eq!(newer_head.freshness, Freshness::Unverified);
    assert!(!newer_head.tree_predates_heartbeat);
    replica.apply_heartbeat(&authority.heartbeat(TIME + 1)?, TIME + 1, observed)?;
    replica.require_fresh_heartbeat();
    let invalidated = replica.view(&target, tree_start, observed)?;
    assert!(invalidated.listed);
    assert_eq!(invalidated.freshness, Freshness::Unverified);
    assert!(!invalidated.tree_predates_heartbeat);
    Ok(())
}

#[test]
fn freshness_ladder_restricts_at_each_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = signing_key_from_seed(&[20; 32])?;
    let public = key.public_key();
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let authority = Authority::open(&path, "cluster-a", key, freshness_signer()?)?;
    let mut replica = Replica::new("cluster-a", public, freshness_signer()?.public_key())?;
    let target = [selector("finance", Kind::Transaction, "txn-1")];
    let now = Instant::now();
    assert_eq!(
        replica.check(&target, Operation::ReadOnly, now),
        Err(Block::Unavailable)
    );
    replica.apply_heartbeat(&authority.heartbeat(TIME)?, TIME, now)?;
    for (ms, expected) in [
        (2499, Freshness::Fresh),
        (2500, Freshness::Warning),
        (4999, Freshness::Warning),
        (5000, Freshness::Restricted),
        (29999, Freshness::Restricted),
        (30000, Freshness::SustainedPartition),
        (899999, Freshness::SustainedPartition),
        (900000, Freshness::Contained),
    ] {
        assert_eq!(replica.freshness(now + Duration::from_millis(ms)), expected);
    }
    for operation in [Operation::HighImpact, Operation::NewDelegation] {
        assert_eq!(
            replica.check(&target, operation, now + Duration::from_secs(5)),
            Err(Block::Unavailable)
        );
    }
    assert!(
        replica
            .check_with_tree_start(
                &target,
                Some(TIME - 1),
                Operation::AdditiveInternalWrite,
                now + Duration::from_secs(5)
            )
            .is_ok()
    );
    assert_eq!(
        replica.check(
            &target,
            Operation::AdditiveInternalWrite,
            now + Duration::from_secs(900)
        ),
        Err(Block::Unavailable)
    );
    assert!(
        replica
            .check_with_tree_start(
                &target,
                Some(TIME - 1),
                Operation::ReadOnly,
                now + Duration::from_secs(900)
            )
            .is_ok()
    );
    assert_eq!(
        replica.check(&target, Operation::ReadOnly, now + Duration::from_secs(5)),
        Err(Block::Unavailable)
    );
    Ok(())
}

#[test]
fn check_with_tree_start_refuses_a_stale_tree_without_a_caller_claim() -> Result<()> {
    // LA-8-H1: `check`/`check_with_tree_start` used to trust a caller-supplied
    // `live_tree` flag. A tree that started after the last trusted heartbeat
    // must be refused once the freshness budget has elapsed, even though a
    // caller would previously have claimed it live.
    let dir = tempfile::tempdir()?;
    let key = signing_key_from_seed(&[21; 32])?;
    let public = key.public_key();
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let authority = Authority::open(&path, "cluster-a", key, freshness_signer()?)?;
    let mut replica = Replica::new("cluster-a", public, freshness_signer()?.public_key())?;
    let target = [selector("finance", Kind::Transaction, "txn-1")];
    let now = Instant::now();
    replica.apply_heartbeat(&authority.heartbeat(TIME)?, TIME, now)?;
    let restricted = now + Duration::from_secs(5);
    assert_eq!(replica.freshness(restricted), Freshness::Restricted);
    // Tree started before the heartbeat: live, so a read is permitted.
    assert_eq!(
        replica.check_with_tree_start(&target, Some(TIME - 1), Operation::ReadOnly, restricted),
        Ok(())
    );
    // Tree started after the heartbeat: stale, so the same read is refused.
    // Before this fix a caller passing `live_tree = true` got `Ok(())` here.
    assert_eq!(
        replica.check_with_tree_start(&target, Some(TIME + 1), Operation::ReadOnly, restricted),
        Err(Block::Unavailable)
    );
    // No tree start at all: liveness cannot be established, same refusal.
    assert_eq!(
        replica.check(&target, Operation::ReadOnly, restricted),
        Err(Block::Unavailable)
    );
    Ok(())
}

#[test]
fn repairs_only_a_torn_tail_and_preserves_complete_records_after_the_checkpoint() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    let seed = [33; 32];
    let public = signing_key_from_seed(&seed)?.public_key();
    Authority::initialize(&path)?;
    let mut authority = Authority::open(
        &path,
        "cluster-a",
        signing_key_from_seed(&seed)?,
        freshness_signer()?,
    )?;
    let first = authority.kill(kill(selector("finance", Kind::Transaction, "txn-1")))?;
    let second = authority.kill(kill(selector("finance", Kind::Transaction, "txn-2")))?;
    let retained = Head {
        sequence: first.body.sequence,
        hash: Some(first.hash),
    };
    let latest = Head {
        sequence: second.body.sequence,
        hash: Some(second.hash),
    };
    drop(authority);
    let complete = fs::read(&path)?;
    let torn = b"{\"body\":";
    OpenOptions::new()
        .append(true)
        .open(&path)?
        .write_all(torn)?;
    assert!(
        Authority::open(
            &path,
            "cluster-a",
            signing_key_from_seed(&seed)?,
            freshness_signer()?
        )
        .is_err()
    );

    let repaired = Authority::repair_torn_tail(&path, "cluster-a", &public, &retained)?;
    assert_eq!(repaired.head, latest);
    assert_eq!(repaired.removed_bytes, torn.len() as u64);
    assert_eq!(fs::read(&path)?, complete);
    let retried = Authority::repair_torn_tail(&path, "cluster-a", &public, &retained)?;
    assert_eq!(retried.head, latest);
    assert_eq!(retried.removed_bytes, 0);

    let mut resumed = Authority::open_with_checkpoint(
        &path,
        "cluster-a",
        signing_key_from_seed(&seed)?,
        freshness_signer()?,
        Some(&latest),
    )?;
    let next = resumed.kill(kill(selector("finance", Kind::Transaction, "txn-3")))?;
    assert_eq!(next.body.sequence, 3);
    assert_eq!(next.body.previous_hash, latest.hash);
    Ok(())
}

#[test]
fn repair_refuses_corrupted_records_unknown_history_and_a_locked_writer() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    let seed = [34; 32];
    let public = signing_key_from_seed(&seed)?.public_key();
    Authority::initialize(&path)?;
    let mut authority = Authority::open(
        &path,
        "cluster-a",
        signing_key_from_seed(&seed)?,
        freshness_signer()?,
    )?;
    let first = authority.kill(kill(selector("finance", Kind::Transaction, "txn-1")))?;
    let prefix = fs::read(&path)?;
    let retained = Head {
        sequence: first.body.sequence,
        hash: Some(first.hash),
    };
    assert!(Authority::repair_torn_tail(&path, "cluster-a", &public, &retained).is_err());
    assert_eq!(fs::read(&path)?, prefix);

    authority.kill(kill(selector("finance", Kind::Transaction, "txn-2")))?;
    drop(authority);
    let complete = fs::read(&path)?;
    let suffix = complete.strip_prefix(prefix.as_slice()).unwrap();
    for remainder in [
        b"{}\n".to_vec(),
        [b"{}\n".as_slice(), suffix].concat(),
        vec![b'x'; 8192],
    ] {
        let damaged = [&prefix[..], &remainder].concat();
        fs::write(&path, &damaged)?;
        assert!(Authority::repair_torn_tail(&path, "cluster-a", &public, &retained).is_err());
        assert_eq!(fs::read(&path)?, damaged);
    }
    let interrupted = [&prefix[..], b"{\"body\":"].concat();
    fs::write(&path, &interrupted)?;
    for wrong in [
        Head::default(),
        Head {
            sequence: 1,
            hash: Some("a".repeat(64)),
        },
        Head {
            sequence: 2,
            hash: retained.hash.clone(),
        },
    ] {
        assert!(Authority::repair_torn_tail(&path, "cluster-a", &public, &wrong).is_err());
        assert_eq!(fs::read(&path)?, interrupted);
    }
    Ok(())
}

#[test]
fn repairs_the_first_append_with_an_independently_recorded_empty_head() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    let key = signing_key_from_seed(&[35; 32])?;
    let retained = Head::default();
    Authority::initialize(&path)?;
    fs::write(&path, b"{\"body\":")?;
    let repaired = Authority::repair_torn_tail(&path, "cluster-a", &key.public_key(), &retained)?;
    assert_eq!(repaired.head, retained);
    assert_eq!(repaired.removed_bytes, 8);
    assert!(fs::read(&path)?.is_empty());
    Authority::open(&path, "cluster-a", key, freshness_signer()?)?;
    Ok(())
}

fn decision() -> DecisionReceipt {
    DecisionReceipt {
        time_unix_ms: TIME,
        trace_id: "a".repeat(32),
        txn: "txn-1".into(),
        target: "target-1".into(),
        decision: Decision::Deny,
        reason_code: "revoked".into(),
        arguments_hmac: Some(receipt::arguments_hmac(&[2; 32], br#"{"value":7}"#)),
    }
}

#[test]
fn journals_and_retained_inputs_require_operator_write_control() -> Result<()> {
    use tatarus_revocation_state::local_file::open_trusted_read;

    let dir = tempfile::tempdir()?;
    let journal = dir.path().join("kills");
    let pin = dir.path().join("checkpoint.json");
    let spool = dir.path().join("receipts");
    let seed = [36; 32];
    let public = signing_key_from_seed(&seed)?.public_key();
    Authority::initialize(&journal)?;
    fs::write(&pin, b"{\"sequence\":0,\"hash\":null}")?;
    let mut writer = Spool::open(&spool, "node-a", signing_key_from_seed(&seed)?)?;
    writer.append(decision())?;
    drop(writer);

    for path in [&journal, &spool, &pin] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o662))?;
        assert!(open_trusted_read(path).is_err());
    }
    assert!(
        Authority::open(
            &journal,
            "cluster-a",
            signing_key_from_seed(&seed)?,
            freshness_signer()?
        )
        .is_err()
    );
    assert!(Authority::repair_torn_tail(&journal, "cluster-a", &public, &Head::default()).is_err());
    assert!(Spool::open(&spool, "node-a", signing_key_from_seed(&seed)?).is_err());
    assert!(receipt::verify(&spool, "node-a", &public, None).is_err());
    Ok(())
}

#[test]
fn a_private_file_is_one_only_its_owner_can_use() -> Result<()> {
    use std::os::unix::fs::symlink;
    use tatarus_revocation_state::local_file::{open_private_read, open_trusted_read};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("secret");
    fs::write(&path, b"key")?;

    // The owner alone, whatever the owner may do with it.
    for mode in [0o600, 0o400, 0o700] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        assert!(open_private_read(&path).is_ok(), "mode {mode:o}");
    }
    // Anything for group or other, read included: a secret that another account can read is one
    // it can use. The same files are fine to trust as a public file when only reads are open.
    for mode in [0o640, 0o604, 0o644, 0o660, 0o606, 0o601, 0o610, 0o666] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        assert!(open_private_read(&path).is_err(), "mode {mode:o}");
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert!(open_trusted_read(&path).is_ok());

    // A link to a good file, and something that is not a file, are not a private file.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let link = dir.path().join("link");
    symlink(&path, &link)?;
    assert!(open_private_read(&link).is_err());
    assert!(open_private_read(dir.path()).is_err());
    Ok(())
}

#[test]
fn journals_refuse_filesystem_aliases_before_appending() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let journal = dir.path().join("receipts");
    let symbolic_link = dir.path().join("symbolic");
    let hard_link = dir.path().join("hard");
    let key = signing_key_from_seed(&[39; 32])?;
    let mut spool = Spool::open(&journal, "node-a", signing_key_from_seed(&[39; 32])?)?;
    spool.append(decision())?;
    drop(spool);
    let initial = fs::read(&journal)?;

    symlink(&journal, &symbolic_link)?;
    assert!(Spool::open(&symbolic_link, "node-a", signing_key_from_seed(&[39; 32])?).is_err());
    assert!(receipt::verify(&symbolic_link, "node-a", &key.public_key(), None).is_err());

    let kills = dir.path().join("kills");
    let kills_alias = dir.path().join("kills-alias");
    Authority::initialize(&kills)?;
    symlink(&kills, &kills_alias)?;
    assert!(
        Authority::open(
            &kills_alias,
            "cluster-a",
            signing_key_from_seed(&[39; 32])?,
            freshness_signer()?
        )
        .is_err()
    );
    assert!(fs::read(&kills)?.is_empty());

    fs::hard_link(&journal, &hard_link)?;
    assert!(Spool::open(&journal, "node-a", signing_key_from_seed(&[39; 32])?).is_err());
    assert!(Spool::open(&hard_link, "node-a", signing_key_from_seed(&[39; 32])?).is_err());
    assert_eq!(fs::read(&journal)?, initial);
    assert_eq!(
        receipt::verify(&journal, "node-a", &key.public_key(), None)?.sequence,
        1
    );
    Ok(())
}

#[test]
fn receipt_writer_requires_the_retained_prefix_before_appending() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let journal = dir.path().join("receipts");
    let fork = dir.path().join("fork");
    let corrupt = dir.path().join("corrupt");
    let key = signing_key_from_seed(&[37; 32])?;
    let mut spool = Spool::open(&journal, "node-a", signing_key_from_seed(&[37; 32])?)?;
    spool.append(decision())?;
    let prefix = fs::read(&journal)?;
    let retained = spool.append(decision())?;
    let checkpoint = receipt::Head {
        sequence: retained.body.sequence,
        hash: Some(retained.hash),
    };
    spool.append(decision())?;
    drop(spool);

    let mut recovered = Spool::open_with_checkpoint(
        &journal,
        "node-a",
        signing_key_from_seed(&[37; 32])?,
        Some(&checkpoint),
    )?;
    let next = recovered.append(decision())?;
    assert_eq!(next.body.sequence, 4);
    drop(recovered);
    let current = receipt::verify(&journal, "node-a", &key.public_key(), None)?;
    assert_eq!(current.hash.as_deref(), Some(next.hash.as_str()));

    let mut corrupt_suffix = fs::read(&journal)?;
    let offset = corrupt_suffix
        .windows(b"revoked".len())
        .rposition(|window| window == b"revoked")
        .unwrap();
    corrupt_suffix[offset] = b'b';
    fs::write(&corrupt, &corrupt_suffix)?;
    assert!(
        Spool::open_with_checkpoint(
            &corrupt,
            "node-a",
            signing_key_from_seed(&[37; 32])?,
            Some(&checkpoint)
        )
        .is_err()
    );
    assert_eq!(fs::read(&corrupt)?, corrupt_suffix);

    assert!(
        Spool::open_with_checkpoint(
            &fork,
            "node-a",
            signing_key_from_seed(&[37; 32])?,
            Some(&checkpoint)
        )
        .is_err()
    );
    assert!(!fork.exists());
    fs::write(&fork, &prefix)?;
    assert!(
        Spool::open_with_checkpoint(
            &fork,
            "node-a",
            signing_key_from_seed(&[37; 32])?,
            Some(&checkpoint)
        )
        .is_err()
    );
    assert_eq!(fs::read(&fork)?, prefix);

    let mut writer = Spool::open(&fork, "node-a", signing_key_from_seed(&[37; 32])?)?;
    let mut other = decision();
    other.txn = "other-transaction".into();
    let replacement = writer.append(other)?;
    assert_eq!(replacement.body.sequence, checkpoint.sequence);
    drop(writer);
    let fork_bytes = fs::read(&fork)?;
    assert!(Spool::open_with_checkpoint(&fork, "node-a", key, Some(&checkpoint)).is_err());
    assert_eq!(fs::read(&fork)?, fork_bytes);
    Ok(())
}

#[test]
fn receipt_verifier_detects_mutation_suffix_loss_and_torn_write() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("receipts");
    let key = signing_key_from_seed(&[21; 32])?;
    let mut spool = Spool::open(&path, "node-a", signing_key_from_seed(&[21; 32])?)?;
    spool.append(decision())?;
    drop(spool);
    let prefix = fs::read(&path)?;

    let mut spool = Spool::open(&path, "node-a", signing_key_from_seed(&[21; 32])?)?;
    let last = spool.append(decision())?;
    let expected = receipt::Head {
        sequence: 2,
        hash: Some(last.hash),
    };
    drop(spool);
    let public = key.public_key();
    assert_eq!(
        receipt::verify(&path, "node-a", &public, Some(&expected))?,
        expected
    );
    assert!(receipt::verify(&path, "node-b", &public, None).is_err());

    let modified = fs::read_to_string(&path)?.replace("revoked", "different");
    fs::write(&path, modified)?;
    assert!(receipt::verify(&path, "node-a", &public, None).is_err());
    fs::write(&path, prefix)?;
    assert_eq!(receipt::verify(&path, "node-a", &public, None)?.sequence, 1);
    assert!(receipt::verify(&path, "node-a", &public, Some(&expected)).is_err());
    OpenOptions::new()
        .append(true)
        .open(&path)?
        .write_all(b"{\"torn\":")?;
    assert!(Spool::open(&path, "node-a", key).is_err());
    Ok(())
}

#[test]
fn accepts_a_receipt_from_the_previous_provider() -> Result<()> {
    use tatarus_crypto::{PublicKey, SignatureAlgorithm};

    // Recorded by the pre-migration local CLI using a disposable Ed25519 key.
    let dir = tempfile::tempdir()?;
    let log = dir.path().join("legacy.jsonl");
    fs::write(&log, include_bytes!("fixtures/legacy-receipt.jsonl"))?;
    let public_bytes = hex::decode(include_str!("fixtures/legacy-receipt.pub.hex").trim())?;
    let key = PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &public_bytes)?;
    let expected = Head {
        sequence: 1,
        hash: Some("513dd167679425be8300c5032b0fb108dd86cc82e966a4dfdaf2de070aea562a".into()),
    };
    assert_eq!(
        receipt::verify(&log, "node-legacy", &key, Some(&expected))?,
        expected
    );
    Ok(())
}

#[test]
fn replays_and_extends_the_previous_clis_revocation_journal() -> Result<()> {
    // The PR #8 binary at cd46ccb recorded these with a test-only seed.
    let dir = tempfile::tempdir()?;
    let log = dir.path().join("legacy-revocations.jsonl");
    let raw = include_str!("fixtures/legacy-revocations.jsonl");
    fs::write(&log, raw)?;
    let retained: Head =
        serde_json::from_str(include_str!("fixtures/legacy-revocations.checkpoint.json"))?;
    let key = signing_key_from_seed(&[0x5a; 32])?;
    let mut replica = Replica::with_checkpoint(
        "legacy",
        key.public_key(),
        freshness_signer()?.public_key(),
        Some(retained.clone()),
    )?;
    let records: Vec<Record<Kill>> = raw
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    assert_eq!(records.len(), 3);
    for record in &records {
        replica.apply_entry(record)?;
        assert_eq!(
            replica.check(
                std::slice::from_ref(&record.body.payload.selector),
                Operation::ReadOnly,
                Instant::now(),
            ),
            Err(Block::Revoked)
        );
    }
    assert_eq!(replica.head(), &retained);

    let mut authority =
        Authority::open_with_checkpoint(&log, "legacy", key, freshness_signer()?, Some(&retained))?;
    let original = records.first().unwrap();
    let retried = authority.kill(kill(original.body.payload.selector.clone()))?;
    assert_eq!(retried.hash, original.hash);
    assert_eq!(fs::read_to_string(&log)?, raw);
    let new_record = authority.kill(kill(selector("legacy-tenant", Kind::Tool, "tool-1")))?;
    assert_eq!(new_record.body.sequence, 4);
    assert_eq!(new_record.body.previous_hash, retained.hash);
    replica.apply_entry(&new_record)?;
    let now = Instant::now();
    replica.apply_heartbeat(&authority.heartbeat(TIME)?, TIME, now)?;
    assert_eq!(replica.head().hash.as_ref(), Some(&new_record.hash));
    assert_eq!(replica.freshness(now), Freshness::Fresh);
    Ok(())
}

#[test]
fn argument_hmac_keeps_its_wire_profile() {
    // Python's standard-library HMAC over the V1 domain and canonical object.
    let digest = receipt::arguments_hmac(&[0xa5; 32], br#"{"name":"test"}"#);
    assert_eq!(
        digest,
        "615e97727db368f81f3d7fe85e0b417677002f40844cf55e66560c9e518e1f0e"
    );
}

/// An entry is permanent, the gateway matches it by exact text and the Token
/// Service stops minting at one it cannot read. A misspelt value must not get
/// into the journal: it would match nothing, or stop every mint for good.
#[test]
fn a_kill_whose_value_is_not_an_identifier_of_its_kind_is_refused_at_admission() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = Authority::open(
        &path,
        "cluster-a",
        signing_key_from_seed(&[47; 32])?,
        freshness_signer()?,
    )?;
    let raw = |kind, value: &str| Selector {
        tenant: "finance".into(),
        kind,
        value: value.into(),
    };

    let misspelt = [
        (Kind::Tenant, "Finance"),
        (Kind::Transaction, "txn-1"),
        (Kind::Workload, "payments-agent"),
        (Kind::Instance, "Pod_1"),
        (Kind::User, "alice"),
        (Kind::Backend, "Payments_MCP"),
        // A tool is killed on its backend. The bare name is what stopped the
        // Token Service, and a second separator is not a tool name either.
        (Kind::Tool, "refund.create"),
        (Kind::Tool, "payments-mcp/"),
        (Kind::Tool, "/refund.create"),
        (Kind::Tool, "payments-mcp/refund/create"),
        (Kind::Tool, "Payments/refund.create"),
    ];
    for (kind, value) in misspelt {
        let refused = authority.kill(kill(raw(kind, value)));
        assert!(refused.is_err(), "{kind:?} {value} was admitted");
    }
    assert!(authority.entry_after(0)?.is_none(), "nothing was appended");

    let spelled = [
        raw(Kind::Tenant, "finance"),
        raw(
            Kind::Transaction,
            "del-00000000-0000-4000-8000-000000000001",
        ),
        raw(
            Kind::Workload,
            "spiffe://test.example/ns/finance/sa/payments-agent",
        ),
        raw(Kind::Instance, "pod-1"),
        raw(Kind::User, "usr_0123456789abcdef"),
        raw(Kind::User, "spiffe://test.example/ns/finance/sa/scheduler"),
        raw(Kind::LogicalAgent, "refund-agent"),
        raw(Kind::Backend, "payments-mcp"),
        raw(Kind::Tool, "payments-mcp/refund.create"),
    ];
    for (n, selector) in spelled.into_iter().enumerate() {
        let record = authority.kill(kill(selector))?;
        assert_eq!(record.body.sequence, u64::try_from(n)?.saturating_add(1));
    }
    Ok(())
}

/// The tool selector is built and read in one place, so the enforcement point
/// that matches a call and the Token Service that refuses a mint cannot come
/// to mean different tools by one entry.
#[test]
fn a_tool_selector_names_the_tool_on_its_backend_and_reads_back() -> Result<()> {
    use tatarus_core::{BackendName, ToolName};

    let backend = BackendName::parse("payments-mcp")?;
    let tool = ToolName::parse("refund.create")?;
    let built = Selector::tool("finance", &backend, &tool);
    assert_eq!(built.kind, Kind::Tool);
    assert_eq!(built.tenant, "finance");
    assert_eq!(built.value, "payments-mcp/refund.create");
    assert_eq!(built.tool_parts(), Some((backend, tool)));
    built.check_readable()?;

    let mut other_kind = built.clone();
    other_kind.kind = Kind::Backend;
    assert_eq!(other_kind.tool_parts(), None);
    Ok(())
}
