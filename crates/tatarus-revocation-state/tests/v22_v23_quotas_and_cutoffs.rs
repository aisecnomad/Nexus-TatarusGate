//! Round 13 V22 (operator reserve & per-tenant isolation) and V23 (session cutoff) tests.

use std::time::Instant;

use anyhow::Result;
use tatarus_revocation_state::revocation::{
    Authority, AuthorityCapacity, Block, Kill, KillOrigin, KillRequest, Kind, Operation, Replica,
    Selector,
};
use tatarus_revocation_state::signing_key_from_seed;
use tempfile::tempdir;

const CLUSTER: &str = "cluster-v22-v23";

fn user_selector(tenant: &str, user: &str) -> Selector {
    Selector {
        tenant: tenant.to_owned(),
        kind: Kind::User,
        value: user.to_owned(),
    }
}

fn workload_selector(tenant: &str, workload: &str) -> Selector {
    Selector {
        tenant: tenant.to_owned(),
        kind: Kind::Workload,
        value: workload.to_owned(),
    }
}

fn open_with_cap(
    path: &std::path::Path,
    cap: AuthorityCapacity,
) -> Result<(
    Authority,
    tatarus_crypto::PublicKey,
    tatarus_crypto::PublicKey,
)> {
    let entry_key = signing_key_from_seed(&[0x31; 32])?;
    let freshness_key = signing_key_from_seed(&[0x62; 32])?;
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
fn v22_per_tenant_isolation_and_operator_reserve_survive_bursts_and_reopen() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;

    // 8 total slots: 3 reserved for operators, 5 automated pool, max 2 automated per tenant.
    let cap = AuthorityCapacity::new(8, 3, 2)?;
    assert_eq!(cap.automated_pool_limit(), 5);

    {
        let (mut authority, _, _) = open_with_cap(&path, cap)?;

        // Tenant A fills its per-tenant automated cap (2).
        let a1 = authority.kill(Kill::automated(
            user_selector("tenant-a", "u1"),
            "idp:okta",
            "idp_user_disabled",
        ))?;
        let _a2 = authority.kill(Kill::automated(
            user_selector("tenant-a", "u2"),
            "idp:okta",
            "idp_user_disabled",
        ))?;
        assert_eq!(
            authority.remaining_automated_slots_for_tenant("tenant-a"),
            0
        );

        // Tenant A's 3rd automated kill is refused (per-tenant isolation).
        assert!(
            authority
                .kill(Kill::automated(
                    user_selector("tenant-a", "u3"),
                    "idp:okta",
                    "idp_user_disabled",
                ))
                .is_err()
        );

        // Idempotent retry of an existing Tenant A kill still succeeds without consuming a slot.
        let retry = authority.kill(Kill::automated(
            user_selector("tenant-a", "u1"),
            "idp:okta",
            "idp_user_disabled",
        ))?;
        assert_eq!(retry.body.sequence, a1.body.sequence);

        // Tenant B and Tenant C are unaffected by Tenant A's cap and fill the remaining 3 automated pool slots.
        authority.kill(Kill::automated(
            user_selector("tenant-b", "u1"),
            "idp:entra",
            "idp_user_disabled",
        ))?;
        authority.kill(Kill::automated(
            user_selector("tenant-b", "u2"),
            "idp:entra",
            "idp_user_disabled",
        ))?;
        authority.kill(Kill::automated(
            user_selector("tenant-c", "u1"),
            "idp:keycloak",
            "idp_user_disabled",
        ))?;

        // Automated pool (5/5) is now exhausted: even a brand-new Tenant D automated write is refused.
        assert_eq!(
            authority.remaining_automated_slots_for_tenant("tenant-d"),
            0
        );
        assert!(
            authority
                .kill(Kill::automated(
                    user_selector("tenant-d", "u1"),
                    "idp:okta",
                    "idp_user_disabled",
                ))
                .is_err()
        );
        assert_eq!(authority.remaining_operator_slots(), 3);
    }

    // Reopen from disk: V22 counters must reconstruct accurately so restart cannot bypass quotas.
    let (mut reopened, _, _) = open_with_cap(&path, cap)?;
    assert_eq!(reopened.remaining_automated_slots_for_tenant("tenant-a"), 0);
    assert_eq!(reopened.remaining_automated_slots_for_tenant("tenant-d"), 0);
    assert!(
        reopened
            .kill(Kill::automated(
                user_selector("tenant-d", "u1"),
                "idp:okta",
                "idp_user_disabled",
            ))
            .is_err()
    );

    // Operator kills MUST succeed across all 3 reserved operator slots even when automated pool is full.
    for idx in 1..=3 {
        let record = reopened.kill(Kill::operator(
            workload_selector("tenant-a", &format!("agent-{idx}")),
            "oncall-operator",
            "emergency_kill",
        ))?;
        assert_eq!(record.body.payload.origin, KillOrigin::Operator);
    }
    assert_eq!(reopened.remaining_operator_slots(), 0);

    // Once all 8 total slots are consumed, a 9th distinct kill is refused.
    assert!(
        reopened
            .kill(Kill::operator(
                workload_selector("tenant-a", "agent-4"),
                "oncall-operator",
                "emergency_kill",
            ))
            .is_err()
    );
    Ok(())
}

#[test]
fn v23_session_cutoff_scopes_pre_cutoff_trees_and_never_downgrades_persistent_kills() -> Result<()>
{
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;

    let (mut authority, entry_pub, freshness_pub) =
        open_with_cap(&path, AuthorityCapacity::DEFAULT)?;
    let alice = user_selector("acme", "alice");

    // 1. Initial session cutoff at T = 5_000 ms.
    let r1 = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "idp_session_revoked",
        5_000,
    ))?;
    assert_eq!(r1.body.sequence, 1);

    let mut replica = Replica::new(CLUSTER, entry_pub.clone(), freshness_pub.clone())?;
    replica.apply_entry(&r1)?;
    let now = Instant::now();
    let hb1 = authority.heartbeat(10_000)?;
    replica.apply_heartbeat(&hb1, 10_000, now)?;

    // Trees started before or exactly at cutoff (<= 5_000) are revoked.
    assert!(
        replica
            .view(std::slice::from_ref(&alice), Some(4_999), now)?
            .listed
    );
    assert!(
        replica
            .view(std::slice::from_ref(&alice), Some(5_000), now)?
            .listed
    );
    assert_eq!(
        replica.check_with_tree_start(
            std::slice::from_ref(&alice),
            Some(5_000),
            Operation::ReadOnly,
            now,
        ),
        Err(Block::Revoked)
    );

    // Missing or zero tree start time fails closed.
    assert!(
        replica
            .view(std::slice::from_ref(&alice), None, now)?
            .listed
    );
    assert!(
        replica
            .view(std::slice::from_ref(&alice), Some(0), now)?
            .listed
    );
    assert_eq!(
        replica.check(std::slice::from_ref(&alice), Operation::ReadOnly, now),
        Err(Block::Revoked)
    );

    // Freshly re-authenticated session started strictly after cutoff (> 5_000) is NOT revoked.
    assert!(
        !replica
            .view(std::slice::from_ref(&alice), Some(5_001), now)?
            .listed
    );
    assert_eq!(
        replica.check_with_tree_start(
            std::slice::from_ref(&alice),
            Some(5_001),
            Operation::ReadOnly,
            now,
        ),
        Ok(())
    );

    // 2. Older or equal cutoff is idempotent and does not append a new journal entry.
    let stale = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "idp_session_revoked",
        4_500,
    ))?;
    assert_eq!(stale.body.sequence, 1);

    // 3. Strictly newer cutoff at T = 7_000 advances the watermark monotonically.
    let r2 = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "idp_session_revoked",
        7_000,
    ))?;
    assert_eq!(r2.body.sequence, 2);
    replica.apply_entry(&r2)?;
    let hb2 = authority.heartbeat(10_500)?;
    replica.apply_heartbeat(&hb2, 10_500, now)?;
    assert!(
        replica
            .view(std::slice::from_ref(&alice), Some(6_500), now)?
            .listed
    );
    assert!(
        !replica
            .view(std::slice::from_ref(&alice), Some(7_001), now)?
            .listed
    );

    // 4. Account deactivation / manual kill upgrades monotonically to persistent.
    let r3 = authority.kill(Kill::automated(
        alice.clone(),
        "idp:okta",
        "idp_user_disabled",
    ))?;
    assert_eq!(r3.body.sequence, 3);
    assert_eq!(r3.body.payload.session_cutoff_unix_ms, None);
    replica.apply_entry(&r3)?;
    let hb3 = authority.heartbeat(11_000)?;
    replica.apply_heartbeat(&hb3, 11_000, now)?;

    // Persistent kill blocks EVEN sessions started far in the future.
    assert!(
        replica
            .view(std::slice::from_ref(&alice), Some(9_999_999), now)?
            .listed
    );

    // 5. Later session-cutoff event NEVER downgrades a persistent kill.
    let no_downgrade = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "idp_session_revoked",
        99_999,
    ))?;
    assert_eq!(no_downgrade.body.sequence, 3);
    assert_eq!(no_downgrade.body.payload.session_cutoff_unix_ms, None);

    // 6. Signed KillAcknowledgment for a session cutoff request when persistent kill exists
    //    succeeds because persistent strictly covers session cutoff.
    let req_cutoff = KillRequest {
        cluster: CLUSTER.to_owned(),
        authority_key: entry_pub.as_bytes().try_into()?,
        kill: Kill::session_cutoff("acme", "alice", "idp:okta", "idp_session_revoked", 8_000),
        challenge: [0x77; 32],
    };
    let ack = authority.commit(req_cutoff.clone())?;
    let verified = ack.verify(&req_cutoff, &entry_pub)?;
    assert_eq!(verified.body.sequence, 3);
    assert_eq!(verified.body.payload.session_cutoff_unix_ms, None);

    // 7. Reopening the journal preserves the full monotonic transition history.
    drop(authority);
    let (reopened, _, _) = open_with_cap(&path, AuthorityCapacity::DEFAULT)?;
    assert!(reopened.entry_after(2)?.is_some());
    assert!(reopened.entry_after(3)?.is_none());
    Ok(())
}

#[test]
fn v23_rejects_session_cutoff_on_non_user_selectors_and_invalid_timestamps() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    let (mut authority, _, _) = open_with_cap(&path, AuthorityCapacity::DEFAULT)?;

    // Session cutoff on a non-User selector (Workload / Tenant) must be rejected.
    let mut bad_workload = Kill::automated(
        workload_selector("acme", "worker-1"),
        "idp:okta",
        "idp_session_revoked",
    );
    bad_workload.session_cutoff_unix_ms = Some(5_000);
    assert!(authority.kill(bad_workload).is_err());

    // Zero timestamp must be rejected.
    let zero_cutoff = Kill::session_cutoff("acme", "bob", "idp:okta", "idp_session_revoked", 0);
    assert!(authority.kill(zero_cutoff).is_err());

    // Timestamp beyond MAX_SAFE_INTEGER must be rejected.
    let huge_cutoff =
        Kill::session_cutoff("acme", "bob", "idp:okta", "idp_session_revoked", 1u64 << 54);
    assert!(authority.kill(huge_cutoff).is_err());
    Ok(())
}

fn automated(tenant: &str, n: usize) -> Kill {
    Kill::automated(
        user_selector(tenant, &format!("u{n}")),
        "idp:okta",
        "idp_user_disabled",
    )
}

/// Writes automated kills for `tenant` until one is refused, and says how many landed.
fn fill(authority: &mut Authority, tenant: &str) -> usize {
    (0..)
        .take_while(|n| authority.kill(automated(tenant, *n)).is_ok())
        .count()
}

fn operator(n: usize) -> Kill {
    Kill::operator(
        workload_selector("ops", &format!("w{n}")),
        "operator:alice",
        "manual_kill",
    )
}

/// How many automated writes each tenant name gets when one name after another writes until it
/// is refused, by the rule alone: under its cap, and holding fewer than are free. The names
/// that got none are left out.
fn fills_by_the_rule(mut free: usize, cap: usize) -> Vec<usize> {
    let mut fills = Vec::new();
    while free > 0 {
        let mut held = 0;
        while held < cap && held < free {
            held = held.saturating_add(1);
            free = free.saturating_sub(1);
        }
        fills.push(held);
    }
    fills
}

/// `CC-SWARM-013`: the tenants that hold entries do not take the whole automated pool between
/// them. A tenant is admitted while it holds fewer automated entries than the pool has free, so
/// the last of the pool goes to the tenants that hold least, and one that has written nothing
/// is admitted while a slot is free. Each new name halves what is left, until nothing is.
#[test]
fn the_last_of_the_pool_goes_to_the_tenants_that_hold_least() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;

    // 100 slots: 20 for operators, 80 for automated writes, at most 10 for one tenant. Eight
    // tenants at their cap are the whole pool.
    let cap = AuthorityCapacity::new(100, 20, 10)?;
    assert_eq!(cap.automated_pool_limit(), 80);
    let (mut authority, _, _) = open_with_cap(&path, cap)?;

    // Seven tenants reach their cap: the pool has room, so the cap is what stops each.
    for t in 0..7 {
        assert_eq!(fill(&mut authority, &format!("tenant-{t}")), 10);
    }
    // The eighth is stopped when it holds as much as is left: five of the last ten.
    assert_eq!(fill(&mut authority, "tenant-7"), 5);
    assert_eq!(
        authority.remaining_automated_slots_for_tenant("tenant-7"),
        0
    );

    // A revocation it already made is still answered, with the record it was given then:
    // a refused tenant can send again what it sent before.
    let room = authority.remaining_operator_slots();
    let again = authority.kill(automated("tenant-7", 0))?;
    assert_eq!(again.body.payload.selector, user_selector("tenant-7", "u0"));
    assert_eq!(authority.remaining_operator_slots(), room);

    // A tenant that has written nothing still has room, and its deactivations land: as many
    // as it was told.
    assert_eq!(authority.remaining_automated_slots_for_tenant("victim"), 3);
    assert_eq!(fill(&mut authority, "victim"), 3);
    // So does the next one, while a slot is free. Each takes half of what is left, and the
    // one that comes when nothing is left gets nothing: the rule is no floor for a tenant.
    assert_eq!(fill(&mut authority, "late"), 1);
    assert_eq!(fill(&mut authority, "later"), 1);
    assert_eq!(authority.remaining_automated_pool_slots(), 0);
    assert_eq!(authority.remaining_automated_slots_for_tenant("last"), 0);
    assert_eq!(fill(&mut authority, "last"), 0);

    // The rule holds after a restart: it reads only what the journal holds.
    drop(authority);
    let (mut reopened, _, _) = open_with_cap(&path, cap)?;
    assert_eq!(reopened.remaining_automated_slots_for_tenant("tenant-7"), 0);
    assert!(reopened.kill(automated("tenant-7", 99)).is_err());
    // Operator kills are not part of this: the reserve is theirs.
    assert_eq!(reopened.remaining_operator_slots(), 20);
    reopened.kill(Kill::operator(
        workload_selector("victim", "w1"),
        "operator:alice",
        "manual_kill",
    ))?;
    Ok(())
}

/// The rule, for any order of writes: an automated write lands exactly when its tenant is under
/// its cap and holds fewer entries than the pool has free; what a tenant is told it has left is
/// what it gets; and a tenant that holds nothing is admitted for as long as a slot is free.
#[test]
fn the_fair_share_rule_holds_for_any_order_of_writes() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    // Eight tenants at their cap are the whole pool.
    let cap = AuthorityCapacity::new(240, 40, 25)?;
    let pool = cap.automated_pool_limit();
    assert_eq!(pool, 8 * cap.per_tenant_automated_cap);
    let (mut authority, _, _) = open_with_cap(&path, cap)?;

    // A fixed sequence, so that a failure repeats. Eight tenants write, far more often than
    // their caps allow, and unevenly: low numbers write more often than high ones.
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = |bound: u64| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) % bound
    };
    let mut held = [0_usize; 8];
    let mut total = 0_usize;
    for write in 0..4_000 {
        let tenant = usize::try_from(next(8).min(next(8)))?;
        let name = format!("tenant-{tenant}");
        let free = pool - total;
        let expected = held[tenant] < cap.per_tenant_automated_cap && held[tenant] < free;
        // What the tenant is told is how far it would get alone: each of its writes adds
        // one to what it holds and takes one from what is free.
        let alone = (0..)
            .take_while(|more| {
                held[tenant] + more < cap.per_tenant_automated_cap
                    && held[tenant] + more < free - more
            })
            .count();
        assert_eq!(alone > 0, expected, "write {write}, {name}");
        let told = authority.remaining_automated_slots_for_tenant(&name);
        assert_eq!(told, alone, "write {write}, {name}");
        let landed = authority.kill(automated(&name, write)).is_ok();
        assert_eq!(landed, expected, "write {write}, {name}");
        if landed {
            held[tenant] += 1;
            total += 1;
        }
        assert_eq!(authority.remaining_automated_pool_slots(), pool - total);
    }

    // The eight did not take the pool: something is left, and none of them may have it,
    // because each holds at least as much as is left.
    let free = authority.remaining_automated_pool_slots();
    assert!(free > 0, "the pool was taken whole");
    for (tenant, held) in held.iter().enumerate() {
        assert!(*held <= cap.per_tenant_automated_cap);
        assert!(*held >= free, "tenant-{tenant} holds {held}, {free} free");
        assert_eq!(
            authority.remaining_automated_slots_for_tenant(&format!("tenant-{tenant}")),
            0
        );
    }
    // A tenant that has written nothing is told it has room, and gets what it was told.
    let told = authority.remaining_automated_slots_for_tenant("newcomer");
    assert_eq!(told, free.div_ceil(2));
    assert_eq!(fill(&mut authority, "newcomer"), told);
    // The operator reserve was never touched.
    assert_eq!(authority.remaining_operator_slots(), 240 - total - told);
    assert!(authority.remaining_operator_slots() >= 40);
    Ok(())
}

/// What the rule does not give. A tenant that has written nothing may take half of what is
/// free, so enough tenant names use up the pool, and the one after them is refused its first
/// revocation: fourteen names here, seventeen with the default numbers, where the cap alone
/// allowed it with eight. The authority is not told which tenants exist.
#[test]
fn enough_tenant_names_use_up_the_pool() -> Result<()> {
    // The default numbers, by the rule alone: seven tenants at their cap, then halves.
    let default = AuthorityCapacity::DEFAULT;
    let by_default = fills_by_the_rule(
        default.automated_pool_limit(),
        default.per_tenant_automated_cap,
    );
    assert_eq!(
        by_default,
        [
            1_000, 1_000, 1_000, 1_000, 1_000, 1_000, 1_000, 500, 250, 125, 63, 31, 16, 8, 4, 2, 1
        ]
    );
    assert_eq!(by_default.len(), 17);

    // The same shape at a tenth of the size, written to a journal.
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    let cap = AuthorityCapacity::new(1_000, 200, 100)?;
    let (mut authority, _, _) = open_with_cap(&path, cap)?;
    let expected = fills_by_the_rule(cap.automated_pool_limit(), cap.per_tenant_automated_cap);
    assert_eq!(
        expected,
        [100, 100, 100, 100, 100, 100, 100, 50, 25, 13, 6, 3, 2, 1]
    );
    for (name, fills) in expected.iter().enumerate() {
        assert_eq!(fill(&mut authority, &format!("name-{name}")), *fills);
    }
    assert_eq!(authority.remaining_automated_pool_slots(), 0);

    // The tenant after them has never written, and its first revocation is refused, also
    // after a restart. Nothing is released, so it stays refused.
    let refused = authority.kill(automated("victim", 0)).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("automated revocation pool exhausted"),
        "{refused}"
    );
    drop(authority);
    let (mut reopened, _, _) = open_with_cap(&path, cap)?;
    assert!(reopened.kill(automated("victim", 0)).is_err());
    // An operator's kill for that tenant still lands, from the reserve.
    reopened.kill(Kill::operator(
        user_selector("victim", "u0"),
        "operator:alice",
        "manual_kill",
    ))?;
    Ok(())
}

/// The reserve is a number of operator kills, not a part of the journal that stays free.
/// Operator kills past the reserve take from what automated writes could have had, and the
/// rule then shares what is left of the journal. Once operators have used the reserve and
/// automated writes the rest, the journal is full for everyone.
#[test]
fn operator_kills_past_the_reserve_leave_less_for_automated_writes() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    let cap = AuthorityCapacity::new(100, 20, 10)?;
    let (mut authority, _, _) = open_with_cap(&path, cap)?;

    // Sixty operator kills: forty more than the reserve. Forty slots are left, not eighty.
    for n in 0..60 {
        authority.kill(operator(n))?;
    }
    assert_eq!(authority.remaining_operator_slots(), 40);
    assert_eq!(authority.remaining_automated_pool_slots(), 40);
    assert_eq!(
        authority.remaining_automated_slots_for_tenant("tenant-0"),
        10
    );

    let fills: Vec<usize> = (0..7)
        .map(|t| fill(&mut authority, &format!("tenant-{t}")))
        .collect();
    assert_eq!(fills, fills_by_the_rule(40, 10));
    assert_eq!(fills, [10, 10, 10, 5, 3, 1, 1]);
    assert_eq!(fill(&mut authority, "tenant-7"), 0);

    // The journal is full: an operator's kill is refused too.
    assert_eq!(authority.remaining_operator_slots(), 0);
    let refused = authority.kill(operator(60)).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("revocation journal capacity exhausted"),
        "{refused}"
    );
    Ok(())
}

/// Automated writes never take a slot of the reserve, so operators always get as many kills
/// as the reserve over the life of a journal, and no more once automated writes have the rest.
#[test]
fn the_reserve_is_the_operator_kills_a_journal_is_sure_to_take() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    let cap = AuthorityCapacity::new(100, 20, 10)?;
    let (mut authority, _, _) = open_with_cap(&path, cap)?;

    // Automated writes take their whole pool first.
    let taken: usize = (0..)
        .map(|t| fill(&mut authority, &format!("tenant-{t}")))
        .take_while(|fills| *fills > 0)
        .sum();
    assert_eq!(taken, cap.automated_pool_limit());
    assert_eq!(authority.remaining_operator_slots(), 20);

    // The reserve is still there, whole, and it is all there is.
    for n in 0..20 {
        authority.kill(operator(n))?;
    }
    assert!(authority.kill(operator(20)).is_err());
    Ok(())
}

/// When enrolled tenants are pinned, invented Sybil tenant names cannot consume automated
/// pool slots, while operator kills remain unrestricted and `automated_pool_telemetry`
/// exposes deterministic occupancy basis points for `I8` saturation alerting.
#[test]
fn enrolled_tenants_block_sybil_exhaustion_and_telemetry_tracks_occupancy() -> Result<()> {
    use std::collections::BTreeSet;

    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    let cap = AuthorityCapacity::new(100, 20, 40)?;
    let (mut authority, _, _) = open_with_cap(&path, cap)?;

    let initial = authority.automated_pool_telemetry();
    assert_eq!(initial.automated_total, 0);
    assert_eq!(initial.automated_pool_limit, 80);
    assert_eq!(initial.remaining_automated_pool_slots, 80);
    assert_eq!(initial.active_automated_tenants, 0);
    assert_eq!(initial.operator_reserve_remaining, 100);
    assert_eq!(initial.occupancy_bps, 0);

    authority.set_enrolled_tenants(BTreeSet::from(["acme".to_owned(), "beta".to_owned()]));
    assert_eq!(authority.remaining_automated_slots_for_tenant("sybil-1"), 0);
    assert!(authority.kill(automated("sybil-1", 0)).is_err());
    assert_eq!(authority.automated_pool_telemetry().automated_total, 0);

    // Operator kills for an unenrolled tenant name still succeed.
    authority.kill(Kill::operator(
        workload_selector("sybil-1", "w0"),
        "operator:alice",
        "manual_kill",
    ))?;

    // Enrolled tenant fills half the automated pool (40 / 80 = 5_000 bps).
    assert_eq!(fill(&mut authority, "acme"), 40);
    let mid = authority.automated_pool_telemetry();
    assert_eq!(mid.automated_total, 40);
    assert_eq!(mid.remaining_automated_pool_slots, 40);
    assert_eq!(mid.active_automated_tenants, 1);
    assert_eq!(mid.occupancy_bps, 5_000);

    // Sybil tenants still cannot touch the remaining 40 slots; enrolled `beta` can.
    for i in 0..25 {
        assert!(authority.kill(automated(&format!("sybil-{i}"), 0)).is_err());
    }
    assert_eq!(authority.remaining_automated_pool_slots(), 40);
    assert!(authority.kill(automated("beta", 0)).is_ok());
    assert_eq!(
        authority
            .automated_pool_telemetry()
            .active_automated_tenants,
        2
    );
    Ok(())
}
