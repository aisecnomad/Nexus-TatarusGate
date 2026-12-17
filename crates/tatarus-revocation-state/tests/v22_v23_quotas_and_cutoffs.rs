//! Round 13 V22 (operator reserve & per-tenant isolation) and V23 (session cutoff) tests.

use std::time::Instant;

use anyhow::Result;
use serde_json::json;
use tatarus_revocation_state::revocation::{
    Authority, AuthorityCapacity, Block, Kill, KillOrigin, KillRequest, Kind, MAX_TREE_LIFE_MS,
    Operation, Replica, Selector, unix_ms,
};
use tatarus_revocation_state::signing_key_from_seed;
use tempfile::tempdir;

const CLUSTER: &str = "cluster-v22-v23";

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

fn workload(name: &str) -> String {
    format!("spiffe://test.example/ns/default/sa/{name}")
}

fn user_selector(tenant: &str, user: &str) -> Selector {
    Selector {
        tenant: tenant.to_owned(),
        kind: Kind::User,
        value: self::user(user),
    }
}

fn workload_selector(tenant: &str, workload: &str) -> Selector {
    Selector {
        tenant: tenant.to_owned(),
        kind: Kind::Workload,
        value: self::workload(workload),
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
        user("alice"),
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
        user("alice"),
        "idp:okta",
        "idp_session_revoked",
        4_500,
    ))?;
    assert_eq!(stale.body.sequence, 1);

    // 3. Strictly newer cutoff at T = 7_000 advances the watermark monotonically.
    let r2 = authority.kill(Kill::session_cutoff(
        "acme",
        user("alice"),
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
        user("alice"),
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
        kill: Kill::session_cutoff(
            "acme",
            user("alice"),
            "idp:okta",
            "idp_session_revoked",
            8_000,
        ),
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
    let zero_cutoff =
        Kill::session_cutoff("acme", user("bob"), "idp:okta", "idp_session_revoked", 0);
    assert!(authority.kill(zero_cutoff).is_err());

    // Timestamp beyond MAX_SAFE_INTEGER must be rejected.
    let huge_cutoff = Kill::session_cutoff(
        "acme",
        user("bob"),
        "idp:okta",
        "idp_session_revoked",
        1u64 << 54,
    );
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

/// Known limit I8, pinned as it stands on `main`. The automated pool is one pool for every
/// tenant, so tenants that each stay within their own cap leave nothing for a tenant that has
/// written nothing. The gauge reads zero at that point, the state is the same after a restart
/// because the journal releases no entry, and an operator can still kill for the refused
/// tenant out of the reserve.
///
/// PR 208 measured a fair-share admission rule against this case and it was not adopted: see
/// the I8 row of `docs/kernel/known-limits.md`. A change to the admission rule must change
/// this test.
#[test]
fn known_limit_i8_tenants_within_their_caps_leave_nothing_for_another() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    // 100 slots, 20 reserved for operators, so a pool of 80, and a cap of 10 per tenant.
    let cap = AuthorityCapacity::new(100, 20, 10)?;

    {
        let (mut authority, _, _) = open_with_cap(&path, cap)?;
        assert_eq!(authority.remaining_automated_pool_slots(), 80);

        // Eight tenants, each exactly at its cap and none over it.
        for t in 0..8 {
            assert_eq!(fill(&mut authority, &format!("tenant-{t}")), 10);
        }
        assert_eq!(authority.remaining_automated_pool_slots(), 0);

        // A ninth tenant has written nothing and is refused its first revocation.
        assert_eq!(
            authority.remaining_automated_slots_for_tenant("tenant-8"),
            0
        );
        let refused = authority.kill(automated("tenant-8", 0)).unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("automated revocation pool exhausted"),
            "{refused}"
        );
    }

    // Nothing is released: the same after a restart.
    let (mut authority, _, _) = open_with_cap(&path, cap)?;
    assert_eq!(authority.remaining_automated_pool_slots(), 0);
    assert!(authority.kill(automated("tenant-8", 0)).is_err());

    // The reserve is untouched, so an operator can still kill for the refused tenant.
    assert_eq!(authority.remaining_operator_slots(), 20);
    authority.kill(Kill::operator(
        user_selector("tenant-8", "u0"),
        "operator:alice",
        "manual_kill",
    ))?;
    Ok(())
}

/// The gauge is what an automated write can still take: the rest of the pool, or the rest of
/// the journal once operator kills have gone past their reserve.
#[test]
fn the_pool_gauge_counts_what_an_automated_write_can_still_take() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    let cap = AuthorityCapacity::new(100, 20, 10)?;
    let (mut authority, _, _) = open_with_cap(&path, cap)?;

    // Operator kills inside the reserve take nothing from the pool.
    for n in 0..20 {
        authority.kill(operator(n))?;
    }
    assert_eq!(authority.remaining_automated_pool_slots(), 80);

    // Forty more are past the reserve. Forty slots are left in the journal, not eighty.
    for n in 20..60 {
        authority.kill(operator(n))?;
    }
    assert_eq!(authority.remaining_operator_slots(), 40);
    assert_eq!(authority.remaining_automated_pool_slots(), 40);
    assert_eq!(
        authority.remaining_automated_slots_for_tenant("tenant-0"),
        10
    );

    // Each automated write takes one, and the gauge says exactly how many still land.
    assert_eq!(fill(&mut authority, "tenant-0"), 10);
    assert_eq!(authority.remaining_automated_pool_slots(), 30);
    let landed: usize = (1..)
        .map(|t| fill(&mut authority, &format!("tenant-{t}")))
        .take_while(|fills| *fills > 0)
        .sum();
    assert_eq!(landed, 30);
    assert_eq!(authority.remaining_automated_pool_slots(), 0);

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

/// Repeated logouts for one user must not spend the tenant's automated cap.
#[test]
fn logout_churn_for_one_user_uses_one_automated_slot() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    let cap = AuthorityCapacity::new(8, 3, 2)?;
    {
        let (mut authority, _, _) = open_with_cap(&path, cap)?;
        let now = unix_ms()?;
        for step in 1..=3 {
            authority.kill(Kill::session_cutoff(
                "tenant-a",
                user("alice"),
                "idp:okta",
                "idp_session_revoked",
                now.saturating_add(step * 1_000),
            ))?;
        }
        assert_eq!(
            authority.remaining_automated_slots_for_tenant("tenant-a"),
            1,
            "three cutoffs for one user occupy one slot"
        );
        authority.kill(Kill::automated(
            user_selector("tenant-a", "bob"),
            "idp:okta",
            "idp_user_disabled",
        ))?;
        assert_eq!(
            authority.remaining_automated_slots_for_tenant("tenant-a"),
            0
        );
        assert!(
            authority
                .kill(Kill::automated(
                    user_selector("tenant-a", "carol"),
                    "idp:okta",
                    "idp_user_disabled",
                ))
                .is_err()
        );
    }

    let (reopened, _, _) = open_with_cap(&path, cap)?;
    assert_eq!(reopened.remaining_automated_slots_for_tenant("tenant-a"), 0);
    Ok(())
}

/// A cutoff that can no longer cover a live tree leaves the automated quota.
#[test]
fn a_cutoff_older_than_the_longest_tree_leaves_the_automated_quota() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    let cap = AuthorityCapacity::new(6, 1, 2)?;
    let (mut authority, _, _) = open_with_cap(&path, cap)?;
    let now = unix_ms()?;
    let expired = now
        .saturating_sub(MAX_TREE_LIFE_MS.saturating_add(1))
        .max(1);
    authority.kill(Kill::session_cutoff(
        "tenant-a",
        user("alice"),
        "idp:okta",
        "idp_session_revoked",
        expired,
    ))?;
    assert_eq!(
        authority.remaining_automated_slots_for_tenant("tenant-a"),
        2
    );
    authority.kill(Kill::automated(
        user_selector("tenant-a", "bob"),
        "idp:okta",
        "idp_user_disabled",
    ))?;
    authority.kill(Kill::automated(
        user_selector("tenant-a", "carol"),
        "idp:okta",
        "idp_user_disabled",
    ))?;
    assert_eq!(
        authority.remaining_automated_slots_for_tenant("tenant-a"),
        0
    );
    // The cap is full, which is past the 80% alert.
    assert!(authority.automated_quota_alert());
    Ok(())
}

/// A kill request that omits origin draws the automated quota, not the operator reserve.
#[test]
fn an_omitted_origin_on_a_kill_request_is_automated() -> Result<()> {
    let selector = user_selector("tenant-a", "alice");
    let authority_key = vec![7_u8; 32];
    let challenge = vec![9_u8; 32];
    let body = json!({
        "cluster": CLUSTER,
        "authority_key": authority_key.clone(),
        "kill": {
            "selector": {
                "tenant": selector.tenant,
                "kind": "user",
                "value": selector.value,
            },
            "owner": "idp:okta",
            "reason_code": "idp_user_disabled",
        },
        "challenge": challenge.clone(),
    });
    let request: KillRequest = serde_json::from_value(body)?;
    assert_eq!(request.kill.origin, KillOrigin::Automated);
    let explicit = json!({
        "cluster": CLUSTER,
        "authority_key": authority_key.clone(),
        "kill": {
            "selector": {
                "tenant": selector.tenant,
                "kind": "user",
                "value": selector.value,
            },
            "owner": "oncall",
            "reason_code": "emergency_kill",
            "origin": "operator",
        },
        "challenge": challenge.clone(),
    });
    let operator: KillRequest = serde_json::from_value(explicit)?;
    assert_eq!(operator.kill.origin, KillOrigin::Operator);

    // The CLI sends `Kill::operator`, which must still be operator after the
    // authority reads it. Omitting the field on that path used to change the
    // acknowledgment hash and the SPIRE revocation drill failed closed.
    let sent = KillRequest {
        cluster: CLUSTER.to_owned(),
        authority_key: [7; 32],
        kill: Kill::operator(selector, "oncall", "emergency_kill"),
        challenge: [9; 32],
    };
    let wire = serde_json::to_value(&sent)?;
    assert_eq!(wire["kill"]["origin"], "operator");
    let stored = serde_json::to_value(&sent.kill)?;
    assert!(stored.get("origin").is_none());
    let mut malformed = wire.clone();
    malformed["kill"]["origin"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<KillRequest>(malformed).is_err());
    let received: KillRequest = serde_json::from_value(wire)?;
    assert_eq!(serde_json::to_value(&received.kill)?, stored);
    assert_eq!(serde_json::to_value(&request.kill)?["origin"], "automated");
    assert_eq!(
        serde_json::to_value(&request)?["kill"]["origin"],
        "automated"
    );
    assert_eq!(received.kill.origin, KillOrigin::Operator);
    Ok(())
}

/// Crossing 80% of a tenant cap raises the quota alert.
#[test]
fn automated_quota_alerts_at_eighty_percent_of_a_tenant_cap() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path)?;
    // Pool of 8, per-tenant cap of 5: four of five is 80%, three of five is not.
    let cap = AuthorityCapacity::new(10, 2, 5)?;
    let (mut authority, _, _) = open_with_cap(&path, cap)?;
    for user in ["u1", "u2", "u3"] {
        authority.kill(Kill::automated(
            user_selector("tenant-a", user),
            "idp:okta",
            "idp_user_disabled",
        ))?;
    }
    assert!(!authority.automated_quota_alert());
    authority.kill(Kill::automated(
        user_selector("tenant-a", "u4"),
        "idp:okta",
        "idp_user_disabled",
    ))?;
    assert!(authority.automated_quota_alert());
    Ok(())
}
