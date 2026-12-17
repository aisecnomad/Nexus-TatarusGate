//! A replica keeps its accepted freshness proof unless the authority itself signs evidence that
//! the proof is out of date.

use std::time::Instant;

use anyhow::Result;
use tatarus_revocation_state::revocation::{
    Authority, Freshness, Heartbeat, Kill, Kind, Replica, Selector,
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

fn kill_user(value: &str) -> Kill {
    Kill::operator(
        Selector {
            tenant: "finance".into(),
            kind: Kind::User,
            value: user(value),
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
fn a_signed_heartbeat_for_a_newer_head_withdraws_freshness() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut genuine = authority(&dir, "kills", FRESHNESS_SEED)?;
    let now = Instant::now();
    let mut replica = fresh_replica(&genuine, now)?;

    // The authority records a kill the replica has not replayed, then proves its new head.
    let entry = genuine.kill(kill_user("user-1"))?;
    assert!(
        replica
            .apply_heartbeat(&genuine.heartbeat(TIME + 1)?, TIME + 1, now)
            .is_err()
    );
    assert_eq!(replica.freshness(now), Freshness::Unverified);

    // Catching up restores freshness.
    replica.apply_entry(&entry)?;
    replica.apply_heartbeat(&genuine.heartbeat(TIME + 2)?, TIME + 2, now)?;
    assert_eq!(replica.freshness(now), Freshness::Fresh);
    Ok(())
}
