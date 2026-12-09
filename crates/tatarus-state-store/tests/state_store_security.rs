//! Phase 1 durable state-store conformance and adversarial security tests
//! (`RMP-037`, `RMP-038`, `RMP-041`, `RMP-042`, `DEP-063`, `DEP-076`,
//! `DEP-077`, `DEP-078`, `DEP-086`, `DEP-087`, `DEP-092`, `DEP-093`,
//! `DEP-097`, `DEP-153`, `DEP-155`, `DEP-165`, `DEP-166`, `DEP-168`,
//! `DEP-171`, `DEP-172`, `CMP-067`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tatarus_core::{
    PersonId, Sha256Digest, SpiffeId, Subject, TaintFlags, TicketId, Txn, UnixMillis,
};
use tatarus_state_store::{
    ClusterDbState, ErasableSubjectDirectory, FencedTokenDatabase, MAX_REPLAY_CLOCK_SKEW,
    MintTransaction, PRIMARY_LOSS_TREE_SURVIVAL, ReplayCacheError, StateStoreError,
    StoreDeploymentConfig, StoreEncryptionConfig, TopologyError, TxnRecord, VolatileReplayCache,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

fn replay_actor() -> SpiffeId {
    SpiffeId::parse("spiffe://corp.example/ns/agents/sa/exchanger").unwrap()
}

fn valid_deployment() -> StoreDeploymentConfig {
    StoreDeploymentConfig {
        postgres: StoreEncryptionConfig {
            store_name: "postgres-token-db".to_owned(),
            endpoint: "pg.internal:5432".to_owned(),
            encryption_at_rest: true,
            tls_in_transit: true,
        },
        postgres_zones: vec![
            "us-east-1a".to_owned(),
            "us-east-1b".to_owned(),
            "us-east-1c".to_owned(),
        ],
        valkey_security: StoreEncryptionConfig {
            store_name: "valkey-security".to_owned(),
            endpoint: "valkey-sec.internal:6379".to_owned(),
            encryption_at_rest: true,
            tls_in_transit: true,
        },
        valkey_volatile: StoreEncryptionConfig {
            store_name: "valkey-volatile".to_owned(),
            endpoint: "valkey-vol.internal:6379".to_owned(),
            encryption_at_rest: true,
            tls_in_transit: true,
        },
        object_lock_receipts: StoreEncryptionConfig {
            store_name: "receipts-object-lock".to_owned(),
            endpoint: "s3-lock.internal".to_owned(),
            encryption_at_rest: true,
            tls_in_transit: true,
        },
    }
}

#[test]
fn enforces_three_zone_postgres_day_zero_encryption_and_valkey_separation() {
    // Valid 3-zone fully encrypted config passes (`RMP-041`, `RMP-042`, `DEP-063`).
    valid_deployment().validate().unwrap();

    // Any store reporting encryption_at_rest = false fails (`RMP-042`).
    let mut unenc = valid_deployment();
    unenc.postgres.encryption_at_rest = false;
    assert_eq!(
        unenc.validate().unwrap_err(),
        TopologyError::UnencryptedStore {
            store: "postgres-token-db".to_owned()
        }
    );

    // Any store reporting tls_in_transit = false fails (`RMP-042`).
    let mut no_tls = valid_deployment();
    no_tls.valkey_security.tls_in_transit = false;
    assert_eq!(
        no_tls.validate().unwrap_err(),
        TopologyError::UnencryptedStore {
            store: "valkey-security".to_owned()
        }
    );

    // Fewer than 3 distinct PostgreSQL zones fails (`RMP-041`).
    let mut two_zones = valid_deployment();
    two_zones.postgres_zones = vec!["us-east-1a".to_owned(), "us-east-1b".to_owned()];
    assert_eq!(
        two_zones.validate().unwrap_err(),
        TopologyError::InsufficientPostgresZones { found: 2 }
    );

    // Sharing Valkey instance between security state and volatile caches fails (`DEP-063`).
    let mut shared_valkey = valid_deployment();
    shared_valkey.valkey_volatile.endpoint = shared_valkey.valkey_security.endpoint.clone();
    assert_eq!(
        shared_valkey.validate().unwrap_err(),
        TopologyError::SharedValkeyInstance
    );
}

#[test]
fn concurrent_spending_from_multiple_nodes_sums_atomically_and_refuses_over_limit() {
    let (mut db, lease) = FencedTokenDatabase::new(
        ["az-1".to_owned(), "az-2".to_owned(), "az-3".to_owned()],
        "pg-primary-1",
    )
    .unwrap();
    // A bucket has no limit until it is given one, and a mint into it is refused
    // until then (`F111-1`).
    db.configure_bucket_limit(
        &lease,
        "tenant-a",
        "daily_wire",
        1_000,
        Duration::from_millis(5),
    )
    .unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000201").unwrap();
    db.open_txn(
        &lease,
        TxnRecord {
            txn: txn.clone(),
            tenant_id: "tenant-a".to_owned(),
            taint_watermark: TaintFlags::CLEAN,
            remaining_calls: 200,
            remaining_hops: 3,
            created_at: T0,
        },
        Duration::from_millis(5),
    )
    .unwrap();

    // Two concurrent nodes spend against a 1,000 hard limit (`RMP-037`, `DEP-097`, `DEP-155`).
    let shared_db = Arc::new(Mutex::new(db));
    let lease_a = lease.clone();
    let lease_b = lease;
    let txn_a = txn.clone();
    let txn_b = txn;

    let db1 = Arc::clone(&shared_db);
    let h1 = thread::spawn(move || {
        let mut accepted = 0_u64;
        for _ in 0..8 {
            let tx = MintTransaction {
                tenant_id: "tenant-a".to_owned(),
                txn: txn_a.clone(),
                limit_bucket: "daily_wire".to_owned(),
                spend_amount: 100,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            };
            if db1
                .lock()
                .unwrap()
                .commit_mint_tx(&lease_a, &tx, Duration::from_millis(8), T0)
                .is_ok()
            {
                accepted = accepted.saturating_add(100);
            }
        }
        accepted
    });

    let db2 = Arc::clone(&shared_db);
    let h2 = thread::spawn(move || {
        let mut accepted = 0_u64;
        for _ in 0..8 {
            let tx = MintTransaction {
                tenant_id: "tenant-a".to_owned(),
                txn: txn_b.clone(),
                limit_bucket: "daily_wire".to_owned(),
                spend_amount: 100,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            };
            if db2
                .lock()
                .unwrap()
                .commit_mint_tx(&lease_b, &tx, Duration::from_millis(8), T0)
                .is_ok()
            {
                accepted = accepted.saturating_add(100);
            }
        }
        accepted
    });

    let sum_a = h1.join().unwrap();
    let sum_b = h2.join().unwrap();
    let total_recorded = shared_db
        .lock()
        .unwrap()
        .running_total("tenant-a", "daily_wire");

    // Exact sum of both nodes == recorded total == hard limit (zero over-spend, zero lost updates).
    assert_eq!(sum_a.saturating_add(sum_b), 1_000);
    assert_eq!(total_recorded, 1_000);
}

#[test]
fn fenced_failover_rejects_former_primary_preserves_state_across_zone_loss_and_enforces_deadlines()
{
    let (mut db, old_lease) = FencedTokenDatabase::new(
        ["az-1".to_owned(), "az-2".to_owned(), "az-3".to_owned()],
        "pg-primary-az1",
    )
    .unwrap();
    // A bucket has no limit until it is given one, and a mint into it is refused
    // until then (`F111-1`).
    db.configure_bucket_limit(
        &old_lease,
        "tenant-a",
        "refunds",
        1_000,
        Duration::from_millis(5),
    )
    .unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000202").unwrap();
    let ticket = TicketId::parse("apr-00000000-0000-4000-8000-000000000202").unwrap();

    db.open_txn(
        &old_lease,
        TxnRecord {
            txn: txn.clone(),
            tenant_id: "tenant-a".to_owned(),
            taint_watermark: TaintFlags::CLEAN,
            remaining_calls: 200,
            remaining_hops: 2,
            created_at: T0,
        },
        Duration::from_millis(5),
    )
    .unwrap();

    // 1. Atomic mint commits running total + consumed approval + raised taint together (`DEP-076`).
    let receipt = db
        .commit_mint_tx(
            &old_lease,
            &MintTransaction {
                tenant_id: "tenant-a".to_owned(),
                txn: txn.clone(),
                limit_bucket: "refunds".to_owned(),
                spend_amount: 400,
                hard_limit: 1_000,
                consume_approval: Some(ticket.clone()),
                raise_taint: TaintFlags {
                    untrusted_content: true,
                    sensitive_data: false,
                },
            },
            Duration::from_millis(12),
            T0,
        )
        .unwrap();
    assert_eq!(receipt.new_running_total, 400);
    assert_eq!(receipt.replicated_zones, 3);
    assert!(db.is_approval_consumed(&ticket));

    // Reusing the same approval ticket fails closed (`DEP-076`).
    assert_eq!(
        db.commit_mint_tx(
            &old_lease,
            &MintTransaction {
                tenant_id: "tenant-a".to_owned(),
                txn: txn.clone(),
                limit_bucket: "refunds".to_owned(),
                spend_amount: 100,
                hard_limit: 1_000,
                consume_approval: Some(ticket.clone()),
                raise_taint: TaintFlags::CLEAN,
            },
            Duration::from_millis(10),
            T0,
        )
        .unwrap_err(),
        StateStoreError::ApprovalAlreadyConsumed
    );

    // Primary deadline > 50 ms is rejected (`DEP-165`).
    assert_eq!(
        db.commit_mint_tx(
            &old_lease,
            &MintTransaction {
                tenant_id: "tenant-a".to_owned(),
                txn: txn.clone(),
                limit_bucket: "refunds".to_owned(),
                spend_amount: 100,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            },
            Duration::from_millis(55),
            T0,
        )
        .unwrap_err(),
        StateStoreError::DeadlineExceeded
    );

    // 2. Lose AZ-1 (where the primary lived) -> FailoverInProgress (`RMP-041`, `DEP-166`, `DEP-168`).
    db.simulate_zone_loss("az-1").unwrap();
    assert_eq!(db.online_zone_count(), 2);

    // Live trees STILL read from surviving replica during failover (`DEP-166`, `DEP-087`).
    let live = db.read_live_txn(&txn, T0).unwrap();
    assert!(live.taint_watermark.untrusted_content);

    // New trees and mints WAIT during failover (`DEP-168`).
    assert_eq!(
        db.commit_mint_tx(
            &old_lease,
            &MintTransaction {
                tenant_id: "tenant-a".to_owned(),
                txn: txn.clone(),
                limit_bucket: "refunds".to_owned(),
                spend_amount: 50,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            },
            Duration::from_millis(5),
            T0,
        )
        .unwrap_err(),
        StateStoreError::FailoverWait
    );

    // 3. Complete fenced failover to AZ-2 -> epoch increments (`RMP-038`, `DEP-078`).
    let new_lease = db.complete_failover("pg-primary-az2", "az-2").unwrap();
    assert!(new_lease.epoch() > old_lease.epoch());

    // Partitioned-but-alive former primary attempts a write -> REJECTED (`RMP-038`, `DEP-078`)!
    assert!(matches!(
        db.commit_mint_tx(
            &old_lease,
            &MintTransaction {
                tenant_id: "tenant-a".to_owned(),
                txn: txn.clone(),
                limit_bucket: "refunds".to_owned(),
                spend_amount: 50,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            },
            Duration::from_millis(5),
            T0,
        ),
        Err(StateStoreError::FencedStalePrimary { .. })
    ));

    // Running total and consumed approval survived AZ-1 loss intact (`DEP-077`).
    assert_eq!(db.running_total("tenant-a", "refunds"), 400);
    assert!(db.is_approval_consumed(&ticket));

    // New primary commits cleanly (`RMP-038`).
    let r2 = db
        .commit_mint_tx(
            &new_lease,
            &MintTransaction {
                tenant_id: "tenant-a".to_owned(),
                txn: txn.clone(),
                limit_bucket: "refunds".to_owned(),
                spend_amount: 250,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            },
            Duration::from_millis(10),
            T0,
        )
        .unwrap();
    assert_eq!(r2.new_running_total, 650);

    // 4. Whole-region primary loss: live trees survive <= 60 s and end after 60 s (`DEP-171`),
    //    governed writes stop immediately (`DEP-172`).
    let lost_at = T0.plus(Duration::from_secs(100));
    db.simulate_primary_loss(lost_at);
    assert!(
        db.read_live_txn(&txn, lost_at.plus(PRIMARY_LOSS_TREE_SURVIVAL))
            .is_ok()
    );
    assert_eq!(
        db.read_live_txn(&txn, lost_at.plus(Duration::from_secs(61)))
            .unwrap_err(),
        StateStoreError::LiveTreeExpiredAfterPrimaryLoss
    );
    assert_eq!(
        db.commit_mint_tx(
            &new_lease,
            &MintTransaction {
                tenant_id: "tenant-a".to_owned(),
                txn,
                limit_bucket: "refunds".to_owned(),
                spend_amount: 10,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            },
            Duration::from_millis(5),
            T0,
        )
        .unwrap_err(),
        StateStoreError::PrimaryLostStopped
    );
}

#[test]
fn volatile_replay_cache_returns_503_when_unreachable_rejects_pre_rebuild_proofs_and_subject_erases()
 {
    let mut cache = VolatileReplayCache::new(T0);
    let d1 = Sha256Digest::from_bytes([0x11; 32]);
    let d2 = Sha256Digest::from_bytes([0x22; 32]);

    // Normal proof accepted once, replay rejected.
    cache
        .check_and_record(
            &replay_actor(),
            d1,
            T0.plus(Duration::from_secs(1)),
            T0.plus(Duration::from_secs(60)),
            Duration::from_millis(4),
            T0.plus(Duration::from_secs(2)),
        )
        .unwrap();
    assert_eq!(
        cache.check_and_record(
            &replay_actor(),
            d1,
            T0.plus(Duration::from_secs(1)),
            T0.plus(Duration::from_secs(60)),
            Duration::from_millis(4),
            T0.plus(Duration::from_secs(3)),
        ),
        Err(ReplayCacheError::ReplayDetected)
    );

    // > 10 ms deadline -> HTTP 503 (`DEP-153`, `DEP-092`).
    let late = cache
        .check_and_record(
            &replay_actor(),
            d2,
            T0.plus(Duration::from_secs(5)),
            T0.plus(Duration::from_secs(60)),
            Duration::from_millis(12),
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap_err();
    assert_eq!(late.http_status(), 503);

    // Unreachable replay cache -> HTTP 503 (`DEP-092`).
    cache.set_reachable(false);
    assert_eq!(
        cache.check_and_record(
            &replay_actor(),
            d2,
            T0.plus(Duration::from_secs(5)),
            T0.plus(Duration::from_secs(60)),
            Duration::from_millis(2),
            T0.plus(Duration::from_secs(5)),
        ),
        Err(ReplayCacheError::Unavailable503)
    );

    // A rebuild does not make an unreachable cache reachable (`F111-6`): it still answers
    // 503, for a proof made after the rebuild too, until a health check has passed.
    let rebuild_ts = T0.plus(Duration::from_secs(10));
    cache.rebuild_after_failover(rebuild_ts);
    assert_eq!(
        cache.check_and_record(
            &replay_actor(),
            d2,
            T0.plus(Duration::from_secs(11)),
            T0.plus(Duration::from_secs(60)),
            Duration::from_millis(2),
            T0.plus(Duration::from_secs(11)),
        ),
        Err(ReplayCacheError::Unavailable503)
    );
    cache.set_reachable(true);

    // Rebuild after failover at T0 + 10s -> proof created at T0 + 9s is REFUSED (`DEP-093`)!
    assert_eq!(
        cache.check_and_record(
            &replay_actor(),
            d1,
            T0.plus(Duration::from_secs(9)),
            T0.plus(Duration::from_secs(60)),
            Duration::from_millis(2),
            T0.plus(Duration::from_secs(11)),
        ),
        Err(ReplayCacheError::PredatesFailoverRebuild)
    );
    // A proof created at the rebuild could have been accepted up to the skew before
    // it, in the cache the rebuild cleared, so it is refused too; one created a skew
    // after the rebuild succeeds.
    assert_eq!(
        cache.check_and_record(
            &replay_actor(),
            d2,
            rebuild_ts,
            T0.plus(Duration::from_secs(60)),
            Duration::from_millis(2),
            T0.plus(Duration::from_secs(11)),
        ),
        Err(ReplayCacheError::PredatesFailoverRebuild)
    );
    cache
        .check_and_record(
            &replay_actor(),
            d2,
            rebuild_ts.plus(MAX_REPLAY_CLOCK_SKEW),
            T0.plus(Duration::from_secs(60)),
            Duration::from_millis(2),
            T0.plus(Duration::from_secs(11)),
        )
        .unwrap();

    // Single-record erasable subject-to-person mapping (`CMP-067`).
    let mut dir = ErasableSubjectDirectory::new();
    let sub = Subject::parse("usr_0000000000000077").unwrap();
    let person = PersonId::parse("person_erasure_test").unwrap();
    dir.bind(sub.clone(), person.clone());
    assert_eq!(dir.resolve(&sub), Some(&person));
    assert!(dir.erase(&sub));
    assert_eq!(dir.resolve(&sub), None);
}

#[test]
fn cross_tenant_mint_mismatched_lease_and_recovered_zone_resync_fail_closed() {
    let (mut db, lease) = FencedTokenDatabase::new(
        ["az-1".to_owned(), "az-2".to_owned(), "az-3".to_owned()],
        "pg-primary-az1",
    )
    .unwrap();
    // A bucket has no limit until it is given one, and a mint into it is refused
    // until then (`F111-1`).
    db.configure_bucket_limit(
        &lease,
        "tenant-a",
        "refunds",
        1_000,
        Duration::from_millis(5),
    )
    .unwrap();
    let txn_a = Txn::parse("del-00000000-0000-4000-8000-000000000701").unwrap();
    let ticket = TicketId::parse("apr-00000000-0000-4000-8000-000000000701").unwrap();

    db.open_txn(
        &lease,
        TxnRecord {
            txn: txn_a.clone(),
            tenant_id: "tenant-a".to_owned(),
            taint_watermark: TaintFlags::CLEAN,
            remaining_calls: 50,
            remaining_hops: 2,
            created_at: T0,
        },
        Duration::from_millis(4),
    )
    .unwrap();

    // 1. Cross-tenant Txn confusion (`tenant-a` Txn used to charge `tenant-b`) MUST fail closed.
    assert_eq!(
        db.commit_mint_tx(
            &lease,
            &MintTransaction {
                tenant_id: "tenant-b".to_owned(),
                txn: txn_a.clone(),
                limit_bucket: "refunds".to_owned(),
                spend_amount: 500,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            },
            Duration::from_millis(5),
            T0,
        ),
        Err(StateStoreError::TenantMismatch)
    );
    assert_eq!(db.running_total("tenant-b", "refunds"), 0);

    // 2. A lease is good for the database that issued it and for no other (`F111-3`). A
    //    second database created with the same zones and the same primary name issues a
    //    lease that names what this one's names, and this database refuses it. A lease
    //    cannot be written down or edited: see the `compile_fail` example on the type.
    let (_, foreign_lease) = FencedTokenDatabase::new(
        ["az-1".to_owned(), "az-2".to_owned(), "az-3".to_owned()],
        "pg-primary-az1",
    )
    .unwrap();
    assert_eq!(
        (
            foreign_lease.primary_id(),
            foreign_lease.zone(),
            foreign_lease.epoch()
        ),
        (lease.primary_id(), lease.zone(), lease.epoch())
    );
    assert_ne!(foreign_lease, lease);
    let refund = MintTransaction {
        tenant_id: "tenant-a".to_owned(),
        txn: txn_a.clone(),
        limit_bucket: "refunds".to_owned(),
        spend_amount: 100,
        hard_limit: 1_000,
        consume_approval: None,
        raise_taint: TaintFlags::CLEAN,
    };
    assert!(matches!(
        db.commit_mint_tx(&foreign_lease, &refund, Duration::from_millis(5), T0),
        Err(StateStoreError::FencedStalePrimary { .. })
    ));
    assert!(matches!(
        db.configure_bucket_limit(
            &foreign_lease,
            "tenant-a",
            "refunds",
            u64::MAX,
            Duration::from_millis(5)
        ),
        Err(StateStoreError::FencedStalePrimary { .. })
    ));
    assert_eq!(db.running_total("tenant-a", "refunds"), 0);
    // A copy of the lease is the lease.
    db.commit_mint_tx(&lease.clone(), &refund, Duration::from_millis(5), T0)
        .unwrap();
    assert_eq!(db.running_total("tenant-a", "refunds"), 100);

    // 3. Losing az-1, failing over to az-2, committing state, and recovering az-1 never
    //    re-exposes stale lower-named zone data.
    db.simulate_zone_loss("az-1").unwrap();
    let new_lease = db.complete_failover("pg-primary-az2", "az-2").unwrap();
    db.commit_mint_tx(
        &new_lease,
        &MintTransaction {
            tenant_id: "tenant-a".to_owned(),
            txn: txn_a,
            limit_bucket: "refunds".to_owned(),
            spend_amount: 600,
            hard_limit: 1_000,
            consume_approval: Some(ticket.clone()),
            raise_taint: TaintFlags::CLEAN,
        },
        Duration::from_millis(5),
        T0,
    )
    .unwrap();

    // The 100 spent under the first lease and the 600 spent after the failover.
    db.recover_zone("az-1").unwrap();
    assert_eq!(db.running_total("tenant-a", "refunds"), 700);
    assert!(db.is_approval_consumed(&ticket));
}

#[test]
fn enforces_quorum_unavailable_call_budget_exhaustion_replay_bounds_and_valkey_canonicalization() {
    use tatarus_core::Sha256Digest;
    use tatarus_state_store::MAX_REPLAY_PROOF_TTL;

    // 1. `AG-AUD-035`: Call budget exhaustion and 2-of-3 quorum loss fail closed.
    let (mut db, lease) = FencedTokenDatabase::new(
        ["az-1".to_owned(), "az-2".to_owned(), "az-3".to_owned()],
        "pg-primary-az1",
    )
    .unwrap();
    // A bucket has no limit until it is given one, and a mint into it is refused
    // until then (`F111-1`).
    db.configure_bucket_limit(&lease, "tenant-b", "ops", 1_000, Duration::from_millis(5))
        .unwrap();
    let txn_id = Txn::parse("del-00000000-0000-4000-8000-0000000000b1").unwrap();
    db.open_txn(
        &lease,
        TxnRecord {
            txn: txn_id.clone(),
            tenant_id: "tenant-b".to_owned(),
            taint_watermark: TaintFlags::CLEAN,
            remaining_calls: 2,
            remaining_hops: 2,
            created_at: T0,
        },
        Duration::from_millis(5),
    )
    .unwrap();

    for _ in 0..2 {
        db.commit_mint_tx(
            &lease,
            &MintTransaction {
                tenant_id: "tenant-b".to_owned(),
                txn: txn_id.clone(),
                limit_bucket: "ops".to_owned(),
                spend_amount: 10,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            },
            Duration::from_millis(5),
            T0,
        )
        .unwrap();
    }
    let exhausted = db
        .commit_mint_tx(
            &lease,
            &MintTransaction {
                tenant_id: "tenant-b".to_owned(),
                txn: txn_id.clone(),
                limit_bucket: "ops".to_owned(),
                spend_amount: 10,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            },
            Duration::from_millis(5),
            T0,
        )
        .unwrap_err();
    assert_eq!(exhausted, StateStoreError::CallBudgetExhausted);

    // Losing two standby zones leaves < 2 online zones -> QuorumUnavailable even while primary is up.
    let (mut db_q, q_lease) = FencedTokenDatabase::new(
        ["az-1".to_owned(), "az-2".to_owned(), "az-3".to_owned()],
        "pg-primary-az1",
    )
    .unwrap();
    db_q.simulate_zone_loss("az-2").unwrap();
    db_q.simulate_zone_loss("az-3").unwrap();
    assert_eq!(
        db_q.open_txn(
            &q_lease,
            TxnRecord {
                txn: Txn::parse("del-00000000-0000-4000-8000-0000000000b2").unwrap(),
                tenant_id: "tenant-b".to_owned(),
                taint_watermark: TaintFlags::CLEAN,
                remaining_calls: 1,
                remaining_hops: 1,
                created_at: T0,
            },
            Duration::from_millis(5),
        )
        .unwrap_err(),
        StateStoreError::QuorumUnavailable
    );

    // 2. `NTG-SWARM-025`: Replay proof window validation (inverted, far-future, oversized TTL).
    let mut cache = VolatileReplayCache::new(T0);
    let latency = Duration::from_millis(2);
    assert_eq!(
        cache
            .check_and_record(
                &replay_actor(),
                Sha256Digest::from_bytes([1; 32]),
                T0.plus(Duration::from_secs(10)),
                T0.plus(Duration::from_secs(5)),
                latency,
                T0,
            )
            .unwrap_err(),
        ReplayCacheError::InvalidProofWindow
    );
    assert_eq!(
        cache
            .check_and_record(
                &replay_actor(),
                Sha256Digest::from_bytes([2; 32]),
                T0.plus(MAX_REPLAY_CLOCK_SKEW + Duration::from_secs(1)),
                T0.plus(MAX_REPLAY_CLOCK_SKEW + Duration::from_secs(60)),
                latency,
                T0,
            )
            .unwrap_err(),
        ReplayCacheError::InvalidProofWindow
    );
    assert_eq!(
        cache
            .check_and_record(
                &replay_actor(),
                Sha256Digest::from_bytes([3; 32]),
                T0,
                T0.plus(MAX_REPLAY_PROOF_TTL + Duration::from_secs(1)),
                latency,
                T0,
            )
            .unwrap_err(),
        ReplayCacheError::InvalidProofWindow
    );

    // 3. `AG-AUD-062`: Canonical Valkey endpoint separation catches DB-path, scheme, dot, IPv6 aliasing.
    for (sec, vol) in [
        (
            "rediss://valkey.internal:6379/0",
            "valkey://valkey.internal./1",
        ),
        ("valkeys://[::1]:6379/0", "redis://[::1]/2"),
    ] {
        let mut cfg = valid_deployment();
        cfg.valkey_security.endpoint = sec.to_owned();
        cfg.valkey_volatile.endpoint = vol.to_owned();
        assert_eq!(
            cfg.validate().unwrap_err(),
            TopologyError::SharedValkeyInstance
        );
    }
    let mut bad_ep = valid_deployment();
    bad_ep.valkey_volatile.endpoint = "https://user:pass@valkey.internal:0".to_owned();
    assert!(matches!(
        bad_ep.validate().unwrap_err(),
        TopologyError::InvalidEndpoint { .. }
    ));
}

#[test]
fn authoritative_bucket_limit_refuses_caller_inflation_and_measures_monotonic_deadline() {
    let (mut db, lease) = FencedTokenDatabase::new(
        ["az-1".to_owned(), "az-2".to_owned(), "az-3".to_owned()],
        "pg-primary-az1",
    )
    .unwrap();
    let txn_id = Txn::parse("del-00000000-0000-4000-8000-0000000000c9").unwrap();
    db.open_txn(
        &lease,
        TxnRecord {
            txn: txn_id.clone(),
            tenant_id: "tenant-limit".to_owned(),
            taint_watermark: TaintFlags::CLEAN,
            remaining_calls: 10,
            remaining_hops: 2,
            created_at: T0,
        },
        Duration::from_millis(3),
    )
    .unwrap();

    db.configure_bucket_limit(
        &lease,
        "tenant-limit",
        "daily_refunds",
        1_000,
        Duration::from_millis(3),
    )
    .unwrap();

    db.commit_mint_tx_measured(
        &lease,
        &MintTransaction {
            tenant_id: "tenant-limit".to_owned(),
            txn: txn_id.clone(),
            limit_bucket: "daily_refunds".to_owned(),
            spend_amount: 700,
            hard_limit: 1_000,
            consume_approval: None,
            raise_taint: TaintFlags::CLEAN,
        },
        T0,
        || Ok(()),
    )
    .unwrap();

    // `F111-1` / `TG-AUD-061`: Caller supplying `hard_limit: u64::MAX` cannot bypass the pinned 1,000 cap.
    assert_eq!(
        db.commit_mint_tx(
            &lease,
            &MintTransaction {
                tenant_id: "tenant-limit".to_owned(),
                txn: txn_id.clone(),
                limit_bucket: "daily_refunds".to_owned(),
                spend_amount: 500,
                hard_limit: u64::MAX,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            },
            Duration::from_millis(3),
            T0,
        ),
        Err(StateStoreError::HardLimitTampered {
            configured: 1_000,
            requested: u64::MAX,
        })
    );
    assert_eq!(db.running_total("tenant-limit", "daily_refunds"), 700);

    // Wall-clock deadline breach (> 50 ms) fails closed without mutating running_total.
    assert_eq!(
        db.commit_mint_tx_measured(
            &lease,
            &MintTransaction {
                tenant_id: "tenant-limit".to_owned(),
                txn: txn_id,
                limit_bucket: "daily_refunds".to_owned(),
                spend_amount: 100,
                hard_limit: 1_000,
                consume_approval: None,
                raise_taint: TaintFlags::CLEAN,
            },
            T0,
            || {
                std::thread::sleep(Duration::from_millis(55));
                Ok(())
            },
        ),
        Err(StateStoreError::DeadlineExceeded)
    );
    assert_eq!(db.running_total("tenant-limit", "daily_refunds"), 700);
}

/// `F111-1`: the limit of a bucket is the one that was stored for it. A mint cannot bring
/// one, so the first mint into a bucket cannot name any number and have it kept.
#[test]
fn a_mint_into_a_bucket_with_no_stored_limit_is_refused_and_leaves_nothing_behind() {
    let (mut db, lease) = FencedTokenDatabase::new(
        ["az-1".to_owned(), "az-2".to_owned(), "az-3".to_owned()],
        "pg-primary-az1",
    )
    .unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-0000000000d1").unwrap();
    db.open_txn(
        &lease,
        TxnRecord {
            txn: txn.clone(),
            tenant_id: "tenant-limit".to_owned(),
            taint_watermark: TaintFlags::CLEAN,
            remaining_calls: 10,
            remaining_hops: 2,
            created_at: T0,
        },
        Duration::from_millis(3),
    )
    .unwrap();
    let ticket = TicketId::parse("apr-00000000-0000-4000-8000-0000000000d1").unwrap();
    let spend =
        |amount: u64, hard_limit: u64, consume_approval: Option<TicketId>| MintTransaction {
            tenant_id: "tenant-limit".to_owned(),
            txn: txn.clone(),
            limit_bucket: "daily_refunds".to_owned(),
            spend_amount: amount,
            hard_limit,
            consume_approval,
            raise_taint: TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
        };
    let latency = Duration::from_millis(3);

    // No limit is stored: refused whatever limit the mint names, the largest included.
    for named in [1_000, u64::MAX] {
        assert_eq!(
            db.commit_mint_tx(&lease, &spend(1, named, Some(ticket.clone())), latency, T0),
            Err(StateStoreError::BucketLimitNotConfigured)
        );
    }
    // The refusal spent nothing, consumed no approval, raised no taint and charged no call.
    assert_eq!(db.running_total("tenant-limit", "daily_refunds"), 0);
    assert!(!db.is_approval_consumed(&ticket));
    let record = db.read_live_txn(&txn, T0).unwrap();
    assert_eq!(record.taint_watermark, TaintFlags::CLEAN);
    assert_eq!(record.remaining_calls, 10);

    // It also kept nothing: the limit stored afterwards is the limit, and the `u64::MAX`
    // that was named first is not.
    db.configure_bucket_limit(&lease, "tenant-limit", "daily_refunds", 1_000, latency)
        .unwrap();
    assert_eq!(
        db.commit_mint_tx(&lease, &spend(1_001, 1_000, None), latency, T0),
        Err(StateStoreError::HighImpactLimitExceeded {
            current: 0,
            requested: 1_001,
            limit: 1_000,
        })
    );

    // A mint may name less than the stored limit. That holds for that mint and no longer.
    assert_eq!(
        db.commit_mint_tx(&lease, &spend(200, 100, None), latency, T0),
        Err(StateStoreError::HighImpactLimitExceeded {
            current: 0,
            requested: 200,
            limit: 100,
        })
    );
    db.commit_mint_tx(&lease, &spend(100, 100, None), latency, T0)
        .unwrap();
    db.commit_mint_tx(&lease, &spend(900, 1_000, None), latency, T0)
        .unwrap();
    assert_eq!(db.running_total("tenant-limit", "daily_refunds"), 1_000);

    // Another bucket of the same tenant, and the same bucket of another tenant, have none.
    let elsewhere = MintTransaction {
        limit_bucket: "daily_wires".to_owned(),
        ..spend(1, 1_000, None)
    };
    assert_eq!(
        db.commit_mint_tx(&lease, &elsewhere, latency, T0),
        Err(StateStoreError::BucketLimitNotConfigured)
    );
}

/// A primary is promoted only where a majority of the zones can elect it
/// (`AG-AUD-035`). Before this check a failover onto the one zone left online
/// advanced the epoch, fenced the former primary and reported `Healthy`,
/// although no write could commit there.
#[test]
fn a_failover_onto_the_only_zone_left_is_refused_and_changes_nothing() {
    let (mut db, lease) = FencedTokenDatabase::new(
        ["az-1".to_owned(), "az-2".to_owned(), "az-3".to_owned()],
        "pg-primary-az1",
    )
    .unwrap();

    // The primary's zone and one more go: one zone of three is left.
    db.simulate_zone_loss("az-1").unwrap();
    db.simulate_zone_loss("az-2").unwrap();
    assert_eq!(db.online_zone_count(), 1);
    assert_eq!(db.db_state(), ClusterDbState::FailoverInProgress);

    assert_eq!(
        db.complete_failover("pg-primary-az3", "az-3"),
        Err(StateStoreError::QuorumUnavailable)
    );
    // Nothing moved: the region still says it is failing over, and the epoch
    // the former primary holds is still the current one.
    assert_eq!(db.db_state(), ClusterDbState::FailoverInProgress);
    assert_eq!(db.current_epoch(), lease.epoch());

    // The same refusal while the primary is recorded as lost: a failover is
    // the way out of that state, and it needs the majority too.
    db.simulate_primary_loss(T0);
    assert_eq!(
        db.complete_failover("pg-primary-az3", "az-3"),
        Err(StateStoreError::QuorumUnavailable)
    );
    assert!(matches!(
        db.db_state(),
        ClusterDbState::PrimaryLost { lost_at } if lost_at == T0
    ));
    assert_eq!(db.current_epoch(), lease.epoch());

    // A zone that is offline is still named first, as before.
    assert_eq!(
        db.complete_failover("pg-primary-az2", "az-2"),
        Err(StateStoreError::ZoneUnavailable)
    );

    // With a second zone back there is a majority, and the failover goes through.
    db.recover_zone("az-2").unwrap();
    let promoted = db.complete_failover("pg-primary-az3", "az-3").unwrap();
    assert!(promoted.epoch() > lease.epoch());
    assert_eq!(db.db_state(), ClusterDbState::Healthy);
}

#[test]
fn a_forward_dated_proof_seen_before_a_rebuild_is_not_accepted_again_after_it() {
    // Review finding: the failover guard compared a proof's claimed creation time with
    // the rebuild, but a proof dated up to the skew ahead is accepted that much before
    // its creation time. Seen, then a rebuild before its creation time, then replayed:
    // the replay was accepted (`DEP-093`).
    let mut cache = VolatileReplayCache::new(T0);
    let latency = Duration::from_millis(2);
    let first_seen = T0.plus(Duration::from_secs(10));
    let created = first_seen.plus(MAX_REPLAY_CLOCK_SKEW);
    let expires = created.plus(Duration::from_secs(60));
    let digest = Sha256Digest::from_bytes([0x5a; 32]);
    cache
        .check_and_record(
            &replay_actor(),
            digest,
            created,
            expires,
            latency,
            first_seen,
        )
        .unwrap();
    assert_eq!(
        cache.check_and_record(
            &replay_actor(),
            digest,
            created,
            expires,
            latency,
            first_seen.plus(Duration::from_millis(100)),
        ),
        Err(ReplayCacheError::ReplayDetected)
    );

    let rebuild = first_seen.plus(Duration::from_millis(500));
    assert!(
        rebuild < created,
        "the rebuild precedes the claimed creation time"
    );
    cache.rebuild_after_failover(rebuild);
    assert_eq!(
        cache.check_and_record(
            &replay_actor(),
            digest,
            created,
            expires,
            latency,
            rebuild.plus(Duration::from_millis(100)),
        ),
        Err(ReplayCacheError::PredatesFailoverRebuild)
    );
}
