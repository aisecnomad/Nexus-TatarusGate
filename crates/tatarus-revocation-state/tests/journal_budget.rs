//! Retain complete histories under explicitly provisioned finite resource plans.

use std::fs::OpenOptions;
use std::io::{BufWriter, Write};

use tatarus_canon::canonical_bytes_of;
use tatarus_crypto::sha256;
use tatarus_revocation_state::revocation::{
    Authority, AuthorityCapacity, Head, JOURNAL_BYTES_PER_ENTRY, JournalBudget, Kill, Kind,
    MAX_ENTRIES, MAX_JOURNAL_RESERVATION_BYTES, Record, Replica, Selector,
};
use tatarus_revocation_state::signing_key_from_seed;

fn plan(entries: usize) -> anyhow::Result<JournalBudget> {
    let bytes = u64::try_from(entries)?
        .checked_mul(JOURNAL_BYTES_PER_ENTRY)
        .ok_or_else(|| anyhow::anyhow!("journal reservation overflow"))?;
    JournalBudget::new(entries, bytes)
}

#[test]
fn a_large_history_requires_an_explicit_sufficient_finite_reservation() -> anyhow::Result<()> {
    assert_eq!(JournalBudget::DEFAULT.max_entries, MAX_ENTRIES);
    assert!(AuthorityCapacity::new(MAX_ENTRIES + 1, 2_000, 1_000).is_err());
    assert!(JournalBudget::new(0, JOURNAL_BYTES_PER_ENTRY).is_err());
    assert!(JournalBudget::new(2, JOURNAL_BYTES_PER_ENTRY).is_err());
    assert!(JournalBudget::new(1, MAX_JOURNAL_RESERVATION_BYTES + 1).is_err());
    assert!(JournalBudget::new(usize::MAX, MAX_JOURNAL_RESERVATION_BYTES).is_err());
    assert_eq!(
        AuthorityCapacity::for_journal(JournalBudget::DEFAULT)?,
        AuthorityCapacity::DEFAULT
    );
    let extended = AuthorityCapacity::for_journal(plan(MAX_ENTRIES + 1)?)?;
    assert_eq!(extended.automated_pool_limit(), 8_000);
    assert_eq!(extended.per_tenant_automated_cap, 1_000);
    assert!(AuthorityCapacity::for_journal(plan(9_999)?).is_err());
    let budget = plan(45_200)?;
    assert_eq!(budget.reserved_bytes, 370_278_400);
    assert_eq!(
        AuthorityCapacity::with_budget(budget, 2_000, 1_000)?.max_entries,
        45_200
    );
    // A document can be deserialized only to be revalidated at every consuming API.
    let invalid = JournalBudget {
        max_entries: 45_200,
        reserved_bytes: 1,
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal");
    Authority::initialize(&path)?;
    assert!(
        Authority::open_with_checkpoint_and_capacity(
            &path,
            "budget",
            signing_key_from_seed(&[31; 32])?,
            signing_key_from_seed(&[32; 32])?,
            None,
            AuthorityCapacity {
                max_entries: invalid.max_entries,
                reserved_bytes: invalid.reserved_bytes,
                operator_reserve: 2_000,
                per_tenant_automated_cap: 1_000
            },
        )
        .is_err()
    );
    assert!(
        Replica::with_checkpoint_and_budget(
            "budget",
            signing_key_from_seed(&[31; 32])?.public_key(),
            signing_key_from_seed(&[32; 32])?.public_key(),
            None,
            invalid
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn custom_cli_journals_keep_unused_automation_and_emergency_slots_after_restart()
-> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal");
    Authority::initialize(&path)?;
    let open = || {
        Authority::open_with_checkpoint_and_capacity(
            &path,
            "budget",
            signing_key_from_seed(&[61; 32])?,
            signing_key_from_seed(&[62; 32])?,
            None,
            AuthorityCapacity::for_journal(plan(10_001)?)?,
        )
    };
    let kill = |name: &str, reason: &str| {
        Kill::operator(
            Selector {
                tenant: "acme".into(),
                kind: Kind::Backend,
                value: name.into(),
            },
            "operator",
            reason,
        )
    };
    let mut authority = open()?;
    assert_eq!(authority.remaining_drill_slots(), 1);
    authority.kill(kill("records", "drill"))?;
    drop(authority);
    let mut restored = open()?;
    assert_eq!(restored.remaining_drill_slots(), 0);
    assert_eq!(restored.remaining_automated_pool_slots(), 8_000);
    assert_eq!(restored.remaining_operator_slots(), 10_000);
    let refusal = restored.kill(kill("ledger", "drill")).unwrap_err();
    assert!(refusal.to_string().contains("drill budget exhausted"));
    restored.kill(kill("ledger", "incident"))?;
    assert_eq!(restored.remaining_operator_slots(), 9_999);
    Ok(())
}

#[test]
fn an_explicit_boundary_refuses_new_entries_but_preserves_old_kills_after_restart()
-> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal");
    Authority::initialize(&path)?;
    let budget = plan(2)?;
    let open = || {
        Authority::open_with_checkpoint_and_capacity(
            &path,
            "budget",
            signing_key_from_seed(&[41; 32])?,
            signing_key_from_seed(&[42; 32])?,
            None,
            AuthorityCapacity::with_budget(budget, 1, 1)?,
        )
    };
    let kill = |name: &str| {
        Kill::operator(
            Selector {
                tenant: "acme".into(),
                kind: Kind::Backend,
                value: name.into(),
            },
            "operator",
            "test",
        )
    };
    let mut authority = open()?;
    let first = authority.kill(kill("records"))?;
    let second = authority.kill(kill("ledger"))?;
    assert!(authority.kill(kill("other")).is_err());
    drop(authority);
    let mut restored = open()?;
    assert_eq!(restored.kill(kill("records"))?.hash, first.hash);
    assert_eq!(restored.remaining_operator_slots(), 0);
    let mut replica = Replica::with_checkpoint_and_budget(
        "budget",
        signing_key_from_seed(&[41; 32])?.public_key(),
        signing_key_from_seed(&[42; 32])?.public_key(),
        None,
        plan(1)?,
    )?;
    replica.apply_entry(&first)?;
    assert!(replica.apply_entry(&second).is_err());
    assert_eq!(replica.head().sequence, 1);
    Ok(())
}

#[test]
fn a_thirty_day_history_replays_without_truncation_and_keeps_an_operator_reserve()
-> anyhow::Result<()> {
    const COUNT: u64 = 43_200;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal");
    Authority::initialize(&path)?;
    let key = signing_key_from_seed(&[51; 32])?;
    let freshness = signing_key_from_seed(&[52; 32])?;
    let budget = plan(45_200)?;
    let capacity = AuthorityCapacity::with_budget(budget, 2_000, 1_000)?;
    // Fixture generation uses one final sync, not 43,200 durable appends. Replay
    // verifies the exact same canonical signed chain the authority appends.
    let mut writer = BufWriter::new(OpenOptions::new().append(true).open(&path)?);
    let mut head = Head::default();
    for sequence in 1..=COUNT {
        let payload = Kill::operator(
            Selector {
                tenant: "acme".into(),
                kind: Kind::Workload,
                value: format!("spiffe://budget.example/workload/{sequence}"),
            },
            "operator",
            "qualification",
        );
        let body = serde_json::json!({"domain":"nexus-tatarusgate/revocation-entry/v1", "stream":"budget", "sequence":sequence,
            "previous_hash":head.hash, "payload":payload});
        let bytes = canonical_bytes_of(&body)?;
        let hash = sha256(&bytes).to_hex();
        let record =
            serde_json::json!({"body":body,"hash":hash,"signature":hex::encode(key.sign(&bytes)?)});
        let encoded = canonical_bytes_of(&record)?;
        assert!(encoded.len() < usize::try_from(JOURNAL_BYTES_PER_ENTRY)?);
        writer.write_all(&encoded)?;
        writer.write_all(b"\n")?;
        head = Head {
            sequence,
            hash: Some(hash),
        };
    }
    writer.flush()?;
    writer.get_ref().sync_all()?;
    drop(writer);
    let open = || {
        Authority::open_with_checkpoint_and_capacity(
            &path,
            "budget",
            signing_key_from_seed(&[51; 32])?,
            signing_key_from_seed(&[52; 32])?,
            Some(&head),
            capacity,
        )
    };
    let authority = open()?;
    assert_eq!(authority.remaining_operator_slots(), 2_000);
    let mut replica = Replica::with_checkpoint_and_budget(
        "budget",
        key.public_key(),
        freshness.public_key(),
        Some(head.clone()),
        budget,
    )?;
    for cursor in 0..COUNT {
        let record: &Record<Kill> = authority
            .entry_after(cursor)?
            .ok_or_else(|| anyhow::anyhow!("missing retained kill"))?;
        replica.apply_entry(record)?;
    }
    assert_eq!(replica.head(), &head);
    drop(authority);
    let restored = open()?;
    assert!(restored.can_resume(&head));
    assert!(restored.entry_after(COUNT)?.is_none());
    assert_eq!(restored.remaining_operator_slots(), 2_000);
    // Downgrading to the old plan must refuse, never silently drop history.
    drop(restored);
    assert!(
        Authority::open_with_checkpoint_and_capacity(
            &path,
            "budget",
            signing_key_from_seed(&[51; 32])?,
            signing_key_from_seed(&[52; 32])?,
            None,
            AuthorityCapacity::for_journal(plan(10_000)?)?,
        )
        .is_err()
    );
    Ok(())
}
