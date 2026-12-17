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
