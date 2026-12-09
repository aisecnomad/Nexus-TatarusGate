//! A replica keeps its accepted freshness proof through forged, replayed and mismatched
//! heartbeats alike; only a protocol failure withdraws it at once, and a copy the authority
//! has moved past ages through the ladder until the replica catches up.

use std::time::{Duration, Instant};

use anyhow::Result;
use tatarus_revocation_state::revocation::{
    Authority, Block, Freshness, HARD_STALE_AT, Heartbeat, Kill, Kind, Operation, Replica, Selector,
};
use tatarus_revocation_state::signing_key_from_seed;

const TIME: u64 = 1_796_309_511_000;
const CLUSTER: &str = "cluster-a";
const ENTRY_SEED: [u8; 32] = [21; 32];
const FRESHNESS_SEED: [u8; 32] = [22; 32];

fn authority(
    dir: &tempfile::TempDir,
    journal: &str,
    freshness_seed: [u8; 32],
) -> Result<Authority> {
    let path = dir.path().join(journal);
    Authority::initialize(&path)?;
    Authority::open(
        &path,
        CLUSTER,
        signing_key_from_seed(&ENTRY_SEED)?,
        signing_key_from_seed(&freshness_seed)?,
    )
}

fn fresh_replica(authority: &Authority, now: Instant) -> Result<Replica> {
    let mut replica = Replica::new(
        CLUSTER,
        signing_key_from_seed(&ENTRY_SEED)?.public_key(),
        signing_key_from_seed(&FRESHNESS_SEED)?.public_key(),
    )?;
    replica.apply_heartbeat(&authority.heartbeat(TIME)?, TIME, now)?;
    assert_eq!(replica.freshness(now), Freshness::Fresh);
    Ok(replica)
}

fn kill_user(value: &str) -> Kill {
    Kill::operator(
        Selector {
            tenant: "finance".into(),
            kind: Kind::User,
            value: value.into(),
        },
        "operator-1",
        "drill",
    )
}

#[test]
fn a_heartbeat_the_authority_did_not_sign_leaves_freshness_intact() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let genuine = authority(&dir, "kills", FRESHNESS_SEED)?;
    let forger = authority(&dir, "forged", [99; 32])?;
    let now = Instant::now();
    let mut replica = fresh_replica(&genuine, now)?;

    // Signed by a key the replica does not pin.
    assert!(
        replica
            .apply_heartbeat(&forger.heartbeat(TIME + 1)?, TIME + 1, now)
            .is_err()
    );
    assert_eq!(replica.freshness(now), Freshness::Fresh);

    // A genuine heartbeat altered in transit.
    let mut altered = serde_json::to_value(genuine.heartbeat(TIME + 1)?)?;
    altered["body"]["issued_unix_ms"] = (TIME + 2).into();
    let altered: Heartbeat = serde_json::from_value(altered)?;
    assert!(replica.apply_heartbeat(&altered, TIME + 2, now).is_err());
    assert_eq!(replica.freshness(now), Freshness::Fresh);

    // The refusals did not advance the replay floor: the next genuine heartbeat is accepted.
    replica.apply_heartbeat(&genuine.heartbeat(TIME + 1)?, TIME + 1, now)?;
    assert_eq!(replica.freshness(now), Freshness::Fresh);
    Ok(())
}

#[test]
fn a_refused_genuine_heartbeat_leaves_freshness_intact() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let genuine = authority(&dir, "kills", FRESHNESS_SEED)?;
    let now = Instant::now();
    let mut replica = fresh_replica(&genuine, now)?;

    // Replayed.
    assert!(
        replica
            .apply_heartbeat(&genuine.heartbeat(TIME)?, TIME, now)
            .is_err()
    );
    // Answering a pull challenge the replica did not issue.
    assert!(
        replica
            .apply_pull_heartbeat(
                &genuine.pull_heartbeat(TIME + 1, [7; 32])?,
                TIME + 1,
                now,
                [8; 32]
            )
            .is_err()
    );
    // A pull answer delivered as a push.
    assert!(
        replica
            .apply_heartbeat(&genuine.pull_heartbeat(TIME + 1, [7; 32])?, TIME + 1, now)
            .is_err()
    );
    // Outside the permitted clock skew.
    assert!(
        replica
            .apply_heartbeat(&genuine.heartbeat(TIME + 60_000)?, TIME, now)
            .is_err()
    );
    assert_eq!(replica.freshness(now), Freshness::Fresh);
    Ok(())
}

#[test]
fn a_signed_heartbeat_for_a_newer_head_leaves_the_copy_ageing_on_the_ladder() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut genuine = authority(&dir, "kills", FRESHNESS_SEED)?;
    let now = Instant::now();
    let mut replica = fresh_replica(&genuine, now)?;
    let target = [kill_user("user-2").selector];

    // The authority records a kill the replica has not replayed, then proves its new head.
    // The replica refuses that proof, keeps its last verified copy and its last accepted
    // heartbeat, and the ladder grades the copy by that heartbeat's age from here on.
    let entry = genuine.kill(kill_user("user-1"))?;
    assert!(
        replica
            .apply_heartbeat(&genuine.heartbeat(TIME + 1)?, TIME + 1, now)
            .is_err()
    );
    assert_eq!(replica.freshness(now), Freshness::Fresh);
    assert_eq!(replica.check(&target, Operation::HighImpact, now), Ok(()));
    let warning = now + Duration::from_millis(2_500);
    assert_eq!(replica.freshness(warning), Freshness::Warning);
    let restricted = now + Duration::from_secs(5);
    assert_eq!(replica.freshness(restricted), Freshness::Restricted);
    assert_eq!(
        replica.check(&target, Operation::HighImpact, restricted),
        Err(Block::Unavailable)
    );
    assert_eq!(
        replica.check_with_tree_start(&target, Some(TIME - 1), Operation::ReadOnly, restricted),
        Ok(())
    );
    let contained = now + Duration::from_secs(15 * 60);
    assert_eq!(replica.freshness(contained), Freshness::Contained);
    assert_eq!(
        replica.check_with_tree_start(
            &target,
            Some(TIME - 1),
            Operation::AdditiveInternalWrite,
            contained
        ),
        Err(Block::Unavailable)
    );
    // Past the hard-stale threshold the copy permits nothing, live tree or not.
    let hard_stale = now + HARD_STALE_AT;
    assert_eq!(replica.freshness(hard_stale), Freshness::Unverified);
    assert_eq!(
        replica.check_with_tree_start(&target, Some(TIME - 1), Operation::ReadOnly, hard_stale),
        Err(Block::Unavailable)
    );
    // The refused heartbeat did not advance the replay floor, so a heartbeat it would have
    // superseded is still refused for its timestamp alone, and the kill the replica did not
    // see is not enforced until it catches up.
    assert_eq!(
        replica.check(&[kill_user("user-1").selector], Operation::ReadOnly, now),
        Ok(())
    );

    // Catching up restores freshness and enforces the kill.
    replica.apply_entry(&entry)?;
    assert_eq!(replica.freshness(now), Freshness::Unverified);
    replica.apply_heartbeat(&genuine.heartbeat(TIME + 2)?, TIME + 2, now)?;
    assert_eq!(replica.freshness(now), Freshness::Fresh);
    assert_eq!(
        replica.check(&[kill_user("user-1").selector], Operation::ReadOnly, now),
        Err(Block::Revoked)
    );
    Ok(())
}

#[test]
fn a_protocol_failure_still_withdraws_the_proof_at_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let genuine = authority(&dir, "kills", FRESHNESS_SEED)?;
    let now = Instant::now();
    let mut replica = fresh_replica(&genuine, now)?;
    replica.require_fresh_heartbeat();
    assert_eq!(replica.freshness(now), Freshness::Unverified);
    assert_eq!(
        replica.check(&[kill_user("user-2").selector], Operation::ReadOnly, now),
        Err(Block::Unavailable)
    );
    Ok(())
}
