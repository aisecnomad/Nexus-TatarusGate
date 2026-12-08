//! Property-based invariants for `tatarus-state-store`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{Sha256Digest, SpiffeId, TaintFlags, Txn, UnixMillis};
use tatarus_state_store::{
    FencedTokenDatabase, MintTransaction, ReplayCacheError, StateStoreError, TxnRecord,
    VolatileReplayCache,
};

fn replay_actor() -> SpiffeId {
    SpiffeId::parse("spiffe://corp.example/ns/agents/sa/exchanger").unwrap()
}

proptest! {
    /// After any sequence of K >= 1 failovers, EVERY superseded lease epoch is
    /// permanently rejected and can never mutate running totals (`RMP-038`, `DEP-078`).
    #[test]
    fn every_superseded_epoch_is_permanently_fenced(failovers in 1_usize..8) {
        let (mut db, first_lease) = FencedTokenDatabase::new(
            ["z1".to_owned(), "z2".to_owned(), "z3".to_owned()],
            "primary-0",
        )
        .unwrap();
        let txn = Txn::parse("del-00000000-0000-4000-8000-000000000299").unwrap();
        db.open_txn(
            &first_lease,
            TxnRecord {
                txn: txn.clone(),
                tenant_id: "t-prop".to_owned(),
                taint_watermark: TaintFlags::CLEAN,
                remaining_calls: 200,
                remaining_hops: 2,
                created_at: UnixMillis(1_800_000_000_000),
            },
            Duration::from_millis(5),
        )
        .unwrap();

        db.configure_bucket_limit(&first_lease, "t-prop", "limit", 1_000, Duration::from_millis(5))
            .unwrap();

        let mut old_leases = vec![first_lease];
        for i in 1..=failovers {
            let zone = match i.checked_rem(3).unwrap_or(0) {
                0 => "z1",
                1 => "z2",
                _ => "z3",
            };
            let next = db.complete_failover(format!("primary-{i}"), zone).unwrap();
            old_leases.push(next);
        }
        let active = old_leases.pop().unwrap();

        for stale in &old_leases {
            let res = db.commit_mint_tx(
                stale,
                &MintTransaction {
                    tenant_id: "t-prop".to_owned(),
                    txn: txn.clone(),
                    limit_bucket: "limit".to_owned(),
                    spend_amount: 10,
                    hard_limit: 1_000,
                    consume_approval: None,
                    raise_taint: TaintFlags::CLEAN,
                },
                Duration::from_millis(5),
                UnixMillis(1_800_000_000_000),
            );
            let is_fenced = matches!(res, Err(StateStoreError::FencedStalePrimary { .. }));
            prop_assert!(is_fenced);
        }
        prop_assert_eq!(db.running_total("t-prop", "limit"), 0);
        let active_ok = db
            .commit_mint_tx(
                &active,
                &MintTransaction {
                    tenant_id: "t-prop".to_owned(),
                    txn,
                    limit_bucket: "limit".to_owned(),
                    spend_amount: 10,
                    hard_limit: 1_000,
                    consume_approval: None,
                    raise_taint: TaintFlags::CLEAN,
                },
                Duration::from_millis(5),
                UnixMillis(1_800_000_000_000),
            )
            .is_ok();
        prop_assert!(active_ok);
    }

    /// Any proof created strictly before `rebuild_after_failover(rebuild_ts)` is
    /// ALWAYS refused (`DEP-093`).
    #[test]
    fn any_proof_before_cache_rebuild_is_refused(
        delta_before_ms in 1_u64..60_000,
        byte_seed in any::<u8>(),
    ) {
        let t0 = UnixMillis(1_800_000_000_000);
        let rebuild_ts = t0.plus(Duration::from_millis(120_000));
        let created_ts = UnixMillis(rebuild_ts.0.saturating_sub(i64::try_from(delta_before_ms).unwrap_or(1)));
        let mut cache = VolatileReplayCache::new(t0);
        cache.rebuild_after_failover(rebuild_ts);
        let digest = Sha256Digest::from_bytes([byte_seed; 32]);
        prop_assert_eq!(
            cache.check_and_record(
                &replay_actor(),
                digest,
                created_ts,
                rebuild_ts.plus(Duration::from_secs(60)),
                Duration::from_millis(2),
                rebuild_ts.plus(Duration::from_secs(1)),
            ),
            Err(ReplayCacheError::PredatesFailoverRebuild)
        );
    }
}
