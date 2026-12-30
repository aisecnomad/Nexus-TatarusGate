//! A fresh journal must fit a full production drill series and further operator kills.

use std::time::Instant;

use anyhow::{Result, anyhow};
use tatarus_revocation_state::revocation::{
    Authority, Block, DEFAULT_OPERATOR_RESERVE, EMERGENCY_RESERVE, Head, Kill, Kind, MAX_ENTRIES,
    Operation, Replica, Selector, unix_ms,
};
use tatarus_revocation_state::signing_key_from_seed;

const PRODUCTION_DRILL_MINUTES: usize = 30 * 24 * 60;
const OLD_REPLICA_LIMIT: usize = 10_000;
const DEFAULT_AUTOMATED_POOL: usize = MAX_ENTRIES - DEFAULT_OPERATOR_RESERVE;
const _: () =
    assert!(MAX_ENTRIES >= PRODUCTION_DRILL_MINUTES + DEFAULT_AUTOMATED_POOL + EMERGENCY_RESERVE);

fn selector(index: usize) -> Selector {
    Selector {
        tenant: "qualification".into(),
        kind: Kind::User,
        value: format!("usr_{index:016x}"),
    }
}

#[test]
fn thirty_day_series_replays_and_has_budgeted_operator_headroom() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    let entry_seed = [0x51; 32];
    let freshness_seed = [0x52; 32];
    let entry_key = signing_key_from_seed(&entry_seed)?;
    let freshness_key = signing_key_from_seed(&freshness_seed)?;
    let entry_public = entry_key.public_key();
    let freshness_public = freshness_key.public_key();
    let mut authority = Authority::open(&path, "qualification-cluster", entry_key, freshness_key)?;

    let mut old_checkpoint = Head::default();
    for index in 0..PRODUCTION_DRILL_MINUTES {
        let record = authority.kill(Kill::operator(selector(index), "qualify", "drill"))?;
        if index + 1 == OLD_REPLICA_LIMIT {
            old_checkpoint = Head {
                sequence: record.body.sequence,
                hash: Some(record.hash.clone()),
            };
        }
    }
    assert_eq!(old_checkpoint.sequence, OLD_REPLICA_LIMIT as u64);
    assert_eq!(
        authority.remaining_operator_slots(),
        MAX_ENTRIES - PRODUCTION_DRILL_MINUTES
    );
    assert!(authority.remaining_operator_slots() >= EMERGENCY_RESERVE);
    assert_eq!(
        authority.remaining_automated_pool_slots(),
        DEFAULT_AUTOMATED_POOL
    );

    // The authority can still accept a real operator kill after the drill window.
    let emergency = authority.kill(Kill::operator(
        selector(PRODUCTION_DRILL_MINUTES),
        "oncall",
        "emergency_kill",
    ))?;
    assert_eq!(
        emergency.body.sequence,
        (PRODUCTION_DRILL_MINUTES + 1) as u64
    );
    drop(authority);

    // A previously retained head remains valid across the old 10,000-record boundary.
    let mut reopened = Authority::open_with_checkpoint(
        &path,
        "qualification-cluster",
        signing_key_from_seed(&entry_seed)?,
        signing_key_from_seed(&freshness_seed)?,
        Some(&old_checkpoint),
    )?;
    assert!(reopened.can_resume(&old_checkpoint));
    assert_eq!(
        reopened.remaining_operator_slots(),
        MAX_ENTRIES - PRODUCTION_DRILL_MINUTES - 1
    );
    let after_restart = reopened.kill(Kill::operator(
        selector(PRODUCTION_DRILL_MINUTES + 1),
        "oncall",
        "post_restart_kill",
    ))?;
    assert_eq!(
        after_restart.body.sequence,
        (PRODUCTION_DRILL_MINUTES + 2) as u64
    );
    let automated = reopened.kill(Kill::automated(
        selector(PRODUCTION_DRILL_MINUTES + 2),
        "idp:qualification",
        "account_disabled",
    ))?;
    assert_eq!(
        automated.body.sequence,
        (PRODUCTION_DRILL_MINUTES + 3) as u64
    );
    assert_eq!(
        reopened.remaining_automated_pool_slots(),
        DEFAULT_AUTOMATED_POOL - 1
    );

    // A new replica verifies the complete signed prefix before accepting freshness.
    let mut replica = Replica::with_checkpoint(
        "qualification-cluster",
        entry_public,
        freshness_public,
        Some(old_checkpoint.clone()),
    )?;
    for cursor in 0..(PRODUCTION_DRILL_MINUTES + 3) {
        let record = reopened
            .entry_after(cursor as u64)?
            .ok_or_else(|| anyhow!("missing journal record at {cursor}"))?;
        replica.apply_entry(record)?;
    }
    assert!(replica.contains_head(&old_checkpoint));
    assert_eq!(replica.head().sequence, automated.body.sequence);
    let now = unix_ms()?;
    replica.apply_heartbeat(&reopened.heartbeat(now)?, now, Instant::now())?;
    assert_eq!(
        replica.check(
            &[selector(PRODUCTION_DRILL_MINUTES)],
            Operation::ReadOnly,
            Instant::now(),
        ),
        Err(Block::Revoked)
    );
    assert_eq!(
        replica.check(
            &[selector(PRODUCTION_DRILL_MINUTES + 1)],
            Operation::ReadOnly,
            Instant::now(),
        ),
        Err(Block::Revoked)
    );
    assert_eq!(
        replica.check(
            &[selector(PRODUCTION_DRILL_MINUTES + 2)],
            Operation::ReadOnly,
            Instant::now(),
        ),
        Err(Block::Revoked)
    );
    assert!(
        replica
            .check(
                &[selector(PRODUCTION_DRILL_MINUTES + 3)],
                Operation::ReadOnly,
                Instant::now(),
            )
            .is_ok()
    );
    Ok(())
}
