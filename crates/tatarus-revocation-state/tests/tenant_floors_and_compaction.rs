//! Positive and adversarial tests for provisioned-tenant automated revocation
//! floors (`TenantFloorPolicy`) and signed generation compaction
//! (`Authority::compact_generation`), addressing known limit `I8`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::MetadataExt;

use anyhow::Result;
use tatarus_revocation_state::revocation::{
    Authority, AuthorityCapacity, Kill, Kind, MAX_TREE_LIFE_MS, Selector, TenantFloorPolicy,
};
use tatarus_revocation_state::signing_key_from_seed;
use tempfile::tempdir;

const CLUSTER: &str = "cluster-i8-hardening";

fn user(n: usize) -> String {
    format!("usr_{n:016x}")
}

fn user_selector(tenant: &str, n: usize) -> Selector {
    Selector {
        tenant: tenant.to_owned(),
        kind: Kind::User,
        value: user(n),
    }
}

fn open_authority(
    path: &std::path::Path,
    cap: AuthorityCapacity,
) -> Result<(
    Authority,
    tatarus_crypto::PublicKey,
    tatarus_crypto::PublicKey,
)> {
    let entry_key = signing_key_from_seed(&[0x41; 32])?;
    let freshness_key = signing_key_from_seed(&[0x72; 32])?;
    let entry_pub = entry_key.public_key();
    let freshness_pub = freshness_key.public_key();
    let authority = Authority::open_with_checkpoint_and_capacity(
        path,
        CLUSTER,
        entry_key,
        freshness_key,
        None,
        cap,
    )?;
    Ok((authority, entry_pub, freshness_pub))
}

#[test]
fn provisioned_tenant_floors_prevent_eight_noisy_tenants_from_starving_a_ninth() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.ndjson");
    Authority::initialize(&path)?;

    // 100 total rows: 20 operator reserve, 80 automated pool, 10 per-tenant cap.
    // 9 provisioned tenants with floor = 4 (36 reserved, 44 shared burst).
    let cap = AuthorityCapacity::new(100, 20, 10)?;
    let tenants: Vec<String> = (1..=9).map(|i| format!("tenant-{i}")).collect();
    let policy = TenantFloorPolicy::new(tenants, 4)?;
    let (mut auth, _, _) = open_authority(&path, cap)?;
    auth = auth.with_tenant_floor(policy)?;

    // Unprovisioned tenant is refused outright.
    assert_eq!(auth.remaining_automated_slots_for_tenant("rogue-tenant"), 0);
    assert!(
        auth.kill(Kill::automated(
            user_selector("rogue-tenant", 1),
            "idp",
            "account_disabled"
        ))
        .is_err()
    );

    // Tenants 1..=7 each burst to their full cap of 10 (70 physical rows).
    for t in 1..=7 {
        let tenant = format!("tenant-{t}");
        for u in 1..=10 {
            auth.kill(Kill::automated(
                user_selector(&tenant, u),
                "idp",
                "account_disabled",
            ))?;
        }
    }
    assert_eq!(auth.remaining_automated_pool_slots(), 10);
    // Both tenant-8 and tenant-9 hold 4 reserved slots; neither may take the other's 4!
    assert_eq!(auth.remaining_automated_slots_for_tenant("tenant-8"), 6);
    assert_eq!(auth.remaining_automated_slots_for_tenant("tenant-9"), 6);

    for u in 1..=6 {
        auth.kill(Kill::automated(
            user_selector("tenant-8", u),
            "idp",
            "account_disabled",
        ))?;
    }
    assert_eq!(auth.remaining_automated_slots_for_tenant("tenant-8"), 0);
    let starved_err = auth
        .kill(Kill::automated(
            user_selector("tenant-8", 7),
            "idp",
            "account_disabled",
        ))
        .unwrap_err();
    assert!(
        starved_err.to_string().contains("reserved"),
        "expected floor reservation refusal, got: {starved_err}"
    );

    // Tenant 9 still gets ALL 4 of its guaranteed floor slots!
    assert_eq!(auth.remaining_automated_slots_for_tenant("tenant-9"), 4);
    for u in 1..=4 {
        auth.kill(Kill::automated(
            user_selector("tenant-9", u),
            "idp",
            "account_disabled",
        ))?;
    }
    assert_eq!(auth.remaining_automated_pool_slots(), 0);

    // Operator kills still succeed from the 20-slot operator reserve.
    auth.kill(Kill::operator(
        user_selector("tenant-9", 999),
        "ops-oncall",
        "emergency_incident",
    ))?;
    assert_eq!(auth.remaining_operator_slots(), 19);
    Ok(())
}

#[test]
fn tenant_floor_rejects_oversubscribed_or_invalid_configurations() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.ndjson");
    Authority::initialize(&path)?;

    assert!(TenantFloorPolicy::new(Vec::<String>::new(), 1).is_err());
    assert!(TenantFloorPolicy::new(vec!["tenant-1".to_owned()], 0).is_err());

    let cap = AuthorityCapacity::new(40, 20, 10)?; // automated pool = 20
    let (auth, _, _) = open_authority(&path, cap)?;

    // Floor > per_tenant_automated_cap refused.
    let too_high_per_tenant = TenantFloorPolicy::new(vec!["tenant-1".to_owned()], 11)?;
    assert!(auth.with_tenant_floor(too_high_per_tenant).is_err());

    // Combined floors (3 * 7 = 21 > 20) refused.
    let (auth, _, _) = open_authority(&path, cap)?;
    let oversubscribed = TenantFloorPolicy::new(
        vec![
            "tenant-1".to_owned(),
            "tenant-2".to_owned(),
            "tenant-3".to_owned(),
        ],
        7,
    )?;
    assert!(auth.with_tenant_floor(oversubscribed).is_err());
    Ok(())
}

#[test]
fn compact_generation_reclaims_superseded_and_expired_cutoffs_while_preserving_live_kills_and_signing_lineage()
-> Result<()> {
    let dir = tempdir()?;
    let gen0 = dir.path().join("revocations-gen0.ndjson");
    let gen1 = dir.path().join("revocations-gen1.ndjson");
    Authority::initialize(&gen0)?;

    let cap = AuthorityCapacity::new(50, 20, 20)?; // automated pool = 30
    let (mut auth, entry_pub, _) = open_authority(&gen0, cap)?;

    let now_ms = 1_800_000_000_000_u64;
    let expired_base = now_ms - MAX_TREE_LIFE_MS - 60_000;
    let live_base = now_ms - 60_000;

    // 1. Persistent operator kill (must survive).
    auth.kill(Kill::operator(
        user_selector("tenant-a", 1),
        "ops",
        "compromised_user",
    ))?;
    // 2. Persistent automated kill (must survive).
    auth.kill(Kill::automated(
        user_selector("tenant-a", 2),
        "idp",
        "account_disabled",
    ))?;
    // 3..=6. Four escalating session cutoffs for user 3 (3 superseded, 1 live must survive).
    for step in 0..4_u64 {
        auth.kill(Kill::session_cutoff(
            "tenant-a",
            user(3),
            "idp",
            "logout",
            live_base + step * 1_000,
        ))?;
    }
    // 7..=9. Three expired session cutoffs for users 4..=6 (all older than MAX_TREE_LIFE_MS -> reclaimed).
    for u in 4..=6_usize {
        auth.kill(Kill::session_cutoff(
            "tenant-a",
            user(u),
            "idp",
            "logout",
            expired_base,
        ))?;
    }

    // 9 physical entries total: 1 operator + 8 automated.
    assert_eq!(auth.remaining_operator_slots(), 41);
    assert_eq!(auth.remaining_automated_pool_slots(), 22);

    // Invalid timestamp (0) refused without mutating authority.
    assert!(auth.compact_generation(&gen1, 0).is_err());
    assert!(!gen1.exists());

    // Compact into generation 1.
    let report = auth.compact_generation(&gen1, now_ms)?;
    assert_eq!(report.previous_head.sequence, 9);
    assert_eq!(report.next_head.sequence, 3);
    assert_eq!(report.records_retained, 3);
    assert_eq!(report.records_reclaimed, 6);

    // Verify signed rollover certificate under pinned entry key, and reject wrong key/cluster.
    report.certificate.verify(CLUSTER, &entry_pub)?;
    assert!(
        report
            .certificate
            .verify("other-cluster", &entry_pub)
            .is_err()
    );
    let wrong_key = signing_key_from_seed(&[0x99; 32])?.public_key();
    assert!(report.certificate.verify(CLUSTER, &wrong_key).is_err());

    // Physical pool and operator headroom rebounded by all 6 reclaimed automated rows!
    assert_eq!(auth.remaining_operator_slots(), 47);
    assert_eq!(auth.remaining_automated_pool_slots(), 28);

    // Compacted journal file is owner-private 0600.
    assert_eq!(fs::symlink_metadata(&gen1)?.mode() & 0o777, 0o600);

    // Reopening gen1 from disk verifies every retained signature and hash chain.
    drop(auth);
    let (mut reopened, _, _) = open_authority(&gen1, cap)?;
    assert_eq!(reopened.remaining_operator_slots(), 47);
    assert_eq!(reopened.remaining_automated_pool_slots(), 28);
    // Persistent kill and live cutoff are still idempotently covered; expired user 4 is cleared.
    let covered_persistent = reopened.kill(Kill::automated(
        user_selector("tenant-a", 2),
        "idp",
        "account_disabled",
    ))?;
    assert_eq!(covered_persistent.body.sequence, 2);
    let covered_live = reopened.kill(Kill::session_cutoff(
        "tenant-a",
        user(3),
        "idp",
        "logout",
        live_base + 2_000,
    ))?;
    assert_eq!(covered_live.body.sequence, 3);
    // Existing target path is refused on subsequent rollover without clobbering or leaking staging files.
    let sentinel = dir.path().join("existing-gen2.ndjson");
    fs::write(&sentinel, b"do-not-overwrite\n")?;
    assert!(reopened.compact_generation(&sentinel, now_ms).is_err());
    assert_eq!(fs::read(&sentinel)?, b"do-not-overwrite\n");
    assert!(reopened.compact_generation(&gen0, now_ms).is_err());
    let stray_tmps: Vec<_> = fs::read_dir(dir.path())?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".rollover."))
        .collect();
    assert!(
        stray_tmps.is_empty(),
        "staging rollover temp files must be cleaned up on failure"
    );
    Ok(())
}

#[test]
fn tenant_floor_rejects_unmet_floors_exceeding_remaining_physical_pool() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations-nonempty.ndjson");
    Authority::initialize(&path)?;

    // Automated pool = 50 - 20 = 30; per-tenant cap = 25.
    let cap = AuthorityCapacity::new(50, 20, 25)?;
    let (mut auth, _, _) = open_authority(&path, cap)?;

    // Fill 25 of the 30 automated slots with tenant-a -> only 5 physical pool slots remain.
    for u in 1..=25 {
        auth.kill(Kill::automated(
            user_selector("tenant-a", u),
            "idp",
            "account_disabled",
        ))?;
    }
    assert_eq!(auth.remaining_automated_pool_slots(), 5);
    drop(auth);

    // Nominally 2 * 10 = 20 <= 30, but tenant-b still needs 10 physical slots while only 5 remain.
    let (reopened, _, _) = open_authority(&path, cap)?;
    let impossible =
        TenantFloorPolicy::new(vec!["tenant-a".to_owned(), "tenant-b".to_owned()], 10)?;
    assert!(reopened.with_tenant_floor(impossible).is_err());

    // Installing floor = 5 fits the 5 remaining physical slots and guarantees tenant-b all 5.
    let (reopened, _, _) = open_authority(&path, cap)?;
    let feasible = TenantFloorPolicy::new(vec!["tenant-a".to_owned(), "tenant-b".to_owned()], 5)?;
    let mut auth = reopened.with_tenant_floor(feasible)?;
    assert_eq!(auth.remaining_automated_slots_for_tenant("tenant-b"), 5);
    for u in 1..=5 {
        auth.kill(Kill::automated(
            user_selector("tenant-b", u),
            "idp",
            "account_disabled",
        ))?;
    }
    assert_eq!(auth.remaining_automated_pool_slots(), 0);
    Ok(())
}
