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
/// A clock reading at which none of the persistent entries below has expired.
const NOW: u64 = 1_796_309_511_000;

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
            authority.remaining_automated_slots_for_tenant("tenant-a", NOW),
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
            authority.remaining_automated_slots_for_tenant("tenant-d", NOW),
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
        assert_eq!(authority.remaining_operator_slots(NOW), 3);
    }

    // Reopen from disk: V22 counters must reconstruct accurately so restart cannot bypass quotas.
    let (mut reopened, _, _) = open_with_cap(&path, cap)?;
    assert_eq!(
        reopened.remaining_automated_slots_for_tenant("tenant-a", NOW),
        0
    );
    assert_eq!(
        reopened.remaining_automated_slots_for_tenant("tenant-d", NOW),
        0
    );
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
    assert_eq!(reopened.remaining_operator_slots(NOW), 0);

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
    // The authority refuses a cutoff already past its lifetime, so every time here is
    // within the last minute of the host clock.
    let base = tatarus_revocation_state::revocation::unix_ms()? - 60_000;

    // 1. Initial session cutoff at T = base + 5_000 ms.
    let r1 = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "idp_session_revoked",
        base + 5_000,
    ))?;
    assert_eq!(r1.body.sequence, 1);

    let mut replica = Replica::new(CLUSTER, entry_pub.clone(), freshness_pub.clone())?;
    replica.apply_entry(&r1)?;
    let now = Instant::now();
    let hb1 = authority.heartbeat(base + 10_000)?;
    replica.apply_heartbeat(&hb1, base + 10_000, now)?;

    // Trees started before or exactly at cutoff (<= base + 5_000) are revoked.
    assert!(
        replica
            .view(std::slice::from_ref(&alice), Some(base + 4_999), now)?
            .listed
    );
    assert!(
        replica
            .view(std::slice::from_ref(&alice), Some(base + 5_000), now)?
            .listed
    );
    assert_eq!(
        replica.check_with_tree_start(
            std::slice::from_ref(&alice),
            Some(base + 5_000),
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

    // Freshly re-authenticated session started strictly after cutoff (> base + 5_000) is NOT revoked.
    assert!(
        !replica
            .view(std::slice::from_ref(&alice), Some(base + 5_001), now)?
            .listed
    );
    assert_eq!(
        replica.check_with_tree_start(
            std::slice::from_ref(&alice),
            Some(base + 5_001),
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
        base + 4_500,
    ))?;
    assert_eq!(stale.body.sequence, 1);

    // 3. Strictly newer cutoff at T = base + 7_000 advances the watermark monotonically.
    let r2 = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "idp_session_revoked",
        base + 7_000,
    ))?;
    assert_eq!(r2.body.sequence, 2);
    replica.apply_entry(&r2)?;
    let hb2 = authority.heartbeat(base + 10_500)?;
    replica.apply_heartbeat(&hb2, base + 10_500, now)?;
    assert!(
        replica
            .view(std::slice::from_ref(&alice), Some(base + 6_500), now)?
            .listed
    );
    assert!(
        !replica
            .view(std::slice::from_ref(&alice), Some(base + 7_001), now)?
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
    let hb3 = authority.heartbeat(base + 11_000)?;
    replica.apply_heartbeat(&hb3, base + 11_000, now)?;

    // Persistent kill blocks EVEN sessions started far in the future.
    assert!(
        replica
            .view(std::slice::from_ref(&alice), Some(base + 9_999_999), now)?
            .listed
    );

    // 5. Later session-cutoff event NEVER downgrades a persistent kill.
    let no_downgrade = authority.kill(Kill::session_cutoff(
        "acme",
        "alice",
        "idp:okta",
        "idp_session_revoked",
        base + 99_999,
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
            "alice",
            "idp:okta",
            "idp_session_revoked",
            base + 8_000,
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
    let zero_cutoff = Kill::session_cutoff("acme", "bob", "idp:okta", "idp_session_revoked", 0);
    assert!(authority.kill(zero_cutoff).is_err());

    // Timestamp beyond MAX_SAFE_INTEGER must be rejected.
    let huge_cutoff =
        Kill::session_cutoff("acme", "bob", "idp:okta", "idp_session_revoked", 1u64 << 54);
    assert!(authority.kill(huge_cutoff).is_err());
    Ok(())
}
