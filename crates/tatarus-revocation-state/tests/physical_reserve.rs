//! Automated deliveries must leave real journal capacity for the on-call operator.

use tatarus_revocation_state::revocation::{
    Authority, AuthorityCapacity, Kill, Kind, Selector, unix_ms,
};
use tatarus_revocation_state::signing_key_from_seed;

/// A user handle: the authority admits a kill that names a real identifier.
const ALICE: &str = "usr_616c696365000000";

#[test]
fn superseded_entries_cannot_spend_the_last_operator_slot() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal");
    Authority::initialize(&path)?;
    let open = || {
        Authority::open_with_checkpoint_and_capacity(
            &path,
            "local",
            signing_key_from_seed(&[16; 32])?,
            signing_key_from_seed(&[17; 32])?,
            None,
            AuthorityCapacity::new(3, 1, 2)?,
        )
    };
    let mut authority = open()?;
    let start = unix_ms()?;
    let cutoff =
        |when| Kill::session_cutoff("acme", ALICE, "idp:acme", "idp_session_revoked", when);
    authority.kill(cutoff(start))?;
    let latest = cutoff(start.saturating_add(1));
    authority.kill(latest.clone())?;
    drop(authority);

    let mut restored = open()?;
    restored.kill(latest)?;
    assert!(restored.kill(cutoff(start.saturating_add(2))).is_err());
    assert_eq!(restored.remaining_automated_pool_slots(), 0);
    assert_eq!(restored.remaining_automated_slots_for_tenant("other"), 0);
    assert!(restored.automated_quota_alert());
    assert!(restored.entry_after(2)?.is_none());
    assert_eq!(restored.remaining_operator_slots(), 1);
    restored.kill(Kill::operator(
        Selector {
            tenant: "other".into(),
            kind: Kind::User,
            value: "usr_626f620000000000".into(),
        },
        "operator:alice",
        "manual_kill",
    ))?;
    drop(restored);
    assert_eq!(open()?.remaining_operator_slots(), 0);
    Ok(())
}

fn transaction(index: u64) -> Selector {
    Selector {
        tenant: "finance".into(),
        kind: Kind::Transaction,
        value: format!("del-00000000-0000-4000-8000-{index:012x}"),
    }
}

#[test]
fn a_drill_accounts_for_physical_rows_across_restart() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal");
    Authority::initialize(&path)?;
    let open = || {
        Authority::open(
            &path,
            "local",
            signing_key_from_seed(&[16; 32])?,
            signing_key_from_seed(&[17; 32])?,
        )
    };
    let mut authority = open()?;
    assert_eq!(authority.remaining_drill_slots(), 53_200);
    let earlier = Kill::automated(transaction(1), "issuer", "disabled");
    authority.kill(earlier.clone())?;
    authority.kill(earlier)?;
    assert_eq!(authority.remaining_drill_slots(), 53_200);
    assert_eq!(authority.remaining_automated_pool_slots(), 7_999);
    authority.kill(Kill::operator(transaction(2), "qualify", "drill"))?;
    authority.kill(Kill::operator(transaction(3), "on-call", "emergency"))?;
    drop(authority);

    let restored = open()?;
    assert_eq!(restored.remaining_drill_slots(), 53_198);
    assert_eq!(restored.remaining_automated_pool_slots(), 7_999);
    assert_eq!(restored.remaining_operator_slots(), 63_197);
    Ok(())
}

/// Exercise a full month of distinct durable commits without waiting a month.
/// This checks the journal and replica only. No production timing is inferred.
#[test]
fn full_drill_window_survives_signed_replay_and_protects_emergencies() -> anyhow::Result<()> {
    use tatarus_revocation_state::revocation::{Head, Replica};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal");
    Authority::initialize(&path)?;
    let open = |checkpoint: Option<&Head>| {
        Authority::open_with_checkpoint(
            &path,
            "local",
            signing_key_from_seed(&[19; 32])?,
            signing_key_from_seed(&[20; 32])?,
            checkpoint,
        )
    };
    let mut authority = open(None)?;
    let mut replica = Replica::new(
        "local",
        signing_key_from_seed(&[19; 32])?.public_key(),
        signing_key_from_seed(&[20; 32])?.public_key(),
    )?;
    // Worst case for the drill allowance is an old journal full of operator rows.
    for n in 1..=10_000 {
        let record = authority.kill(Kill::operator(transaction(n), "ops", "incident"))?;
        replica.apply_entry(&record)?;
    }
    assert_eq!(authority.remaining_drill_slots(), 43_200);
    let old = replica.head().clone();
    for n in 10_001..=53_200 {
        let record = authority.kill(Kill::operator(transaction(n), "qualify", "drill"))?;
        replica.apply_entry(&record)?;
    }
    assert_eq!(replica.head().sequence, 53_200);
    drop(authority);

    let mut restored = open(Some(replica.head()))?;
    assert!(restored.can_resume(&old));
    assert_eq!(restored.remaining_drill_slots(), 0);
    assert_eq!(restored.remaining_automated_pool_slots(), 8_000);
    assert_eq!(restored.remaining_operator_slots(), 10_000);
    let retry = restored.kill(Kill::operator(transaction(1), "qualify", "drill"))?;
    assert_eq!(retry.body.sequence, 1);
    let next = transaction(53_201);
    let extra = Kill::operator(next.clone(), "qualify", "drill");
    assert!(restored.kill(extra).is_err());
    let emergency = restored.kill(Kill::operator(next, "ops", "incident"))?;
    replica.apply_entry(&emergency)?;
    assert_eq!(replica.head().sequence, 53_201);
    Ok(())
}
