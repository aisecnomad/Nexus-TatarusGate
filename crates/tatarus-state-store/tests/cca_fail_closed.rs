//! `CCA-019`, `CCA-024`, `CCA-056`: the state store fails closed after a primary
//! loss, counts failure domains by one spelling, and lets no single workload
//! exhaust the replay cache.
//!
//! On `main` before these fixes: `begin_failover` and `complete_failover`
//! overwrote `PrimaryLost`, so a tree that `DEP-171` had ended read and minted
//! again after a failover, and a clock earlier than `lost_at` never expired it
//! (the first fix judged trees by their `created_at` and the caller's `now`;
//! the review on the PR showed both could be argued with, so a loss now records
//! the trees the replicas hold, and a caught tree takes no mint at all);
//! `FencedTokenDatabase::new` counted `"A"`, `"a"` and `"A "` as three zones
//! while the topology guard folded them to one; and `VolatileReplayCache` let
//! one workload fill the global 65,536-entry bound and refuse every other
//! workload with `503`, scanning every live entry on each call.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{Sha256Digest, SpiffeId, TaintFlags, Txn, UnixMillis};
use tatarus_state_store::{
    ClusterDbState, FencedTokenDatabase, MAX_REPLAY_CACHE_ENTRIES, MAX_REPLAY_ENTRIES_PER_WORKLOAD,
    MAX_ZONE_NAME_LEN, MintTransaction, PRIMARY_LOSS_TREE_SURVIVAL, PrimaryLease,
    REPLAY_FAIR_SHARE_ENTRIES, REPLAY_RESERVED_ENTRIES, ReplayCacheError, StateStoreError,
    StoreDeploymentConfig, StoreEncryptionConfig, TopologyError, TxnRecord, VolatileReplayCache,
    normalize_zone_name,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn zones(names: &[&str]) -> Vec<String> {
    names.iter().map(|z| (*z).to_owned()).collect()
}

fn record(txn: &Txn, created_at: UnixMillis) -> TxnRecord {
    TxnRecord {
        txn: txn.clone(),
        tenant_id: "tenant-a".to_owned(),
        taint_watermark: TaintFlags::CLEAN,
        remaining_calls: 100,
        remaining_hops: 3,
        created_at,
    }
}

fn mint(txn: &Txn) -> MintTransaction {
    MintTransaction {
        tenant_id: "tenant-a".to_owned(),
        txn: txn.clone(),
        limit_bucket: "refunds".to_owned(),
        spend_amount: 1,
        hard_limit: 1_000,
        consume_approval: None,
        raise_taint: TaintFlags::CLEAN,
    }
}

/// A three-zone database in which the bucket [`mint`] spends from has its limit. A mint
/// into a bucket with no stored limit is refused (`F111-1`).
fn database() -> (FencedTokenDatabase, PrimaryLease) {
    let (mut db, lease) =
        FencedTokenDatabase::new(zones(&["az-1", "az-2", "az-3"]), "pg-primary-az1").unwrap();
    db.configure_bucket_limit(
        &lease,
        "tenant-a",
        "refunds",
        1_000,
        Duration::from_millis(3),
    )
    .unwrap();
    (db, lease)
}

fn workload(name: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://corp.example/ns/agents/sa/{name}")).unwrap()
}

fn digest(seed: u32) -> Sha256Digest {
    let mut bytes = [0_u8; 32];
    bytes[..4].copy_from_slice(&seed.to_be_bytes());
    Sha256Digest::from_bytes(bytes)
}

fn encrypted(store: &str) -> StoreEncryptionConfig {
    StoreEncryptionConfig {
        store_name: store.to_owned(),
        endpoint: format!("{store}.internal:5432"),
        encryption_at_rest: true,
        tls_in_transit: true,
    }
}

fn deployment(postgres_zones: &[&str]) -> StoreDeploymentConfig {
    StoreDeploymentConfig {
        postgres: encrypted("postgres-token-db"),
        postgres_zones: zones(postgres_zones),
        valkey_security: StoreEncryptionConfig {
            endpoint: "rediss://valkey-security.internal:6379/0".to_owned(),
            ..encrypted("valkey-security")
        },
        valkey_volatile: StoreEncryptionConfig {
            endpoint: "rediss://valkey-volatile.internal:6379/0".to_owned(),
            ..encrypted("valkey-volatile")
        },
        object_lock_receipts: encrypted("object-lock-receipts"),
    }
}

// ---------------------------------------------------------------------------
// CCA-019
// ---------------------------------------------------------------------------

#[test]
fn a_tree_ended_by_primary_loss_stays_ended_after_a_failover_restores_the_primary() {
    let (mut db, lease) = database();
    let old_tree = Txn::parse("del-00000000-0000-4000-8000-000000000019").unwrap();
    db.open_txn(&lease, record(&old_tree, T0), Duration::from_millis(3))
        .unwrap();

    // The primary is lost. Live trees survive 60 s (`DEP-171`) and governed
    // writes stop at once (`DEP-172`).
    let lost_at = T0.plus(secs(100));
    db.simulate_primary_loss(lost_at);
    assert_eq!(db.db_state(), ClusterDbState::PrimaryLost { lost_at });
    assert!(
        db.read_live_txn(&old_tree, lost_at.plus(PRIMARY_LOSS_TREE_SURVIVAL))
            .is_ok()
    );
    assert_eq!(
        db.read_live_txn(&old_tree, lost_at.plus(secs(61))),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );
    // A clock that reads earlier than the loss is not trusted either.
    assert_eq!(
        db.read_live_txn(&old_tree, lost_at.minus(secs(1))),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );

    // Neither beginning a failover nor losing a zone on top relabels the outage.
    db.begin_failover();
    assert_eq!(db.db_state(), ClusterDbState::PrimaryLost { lost_at });
    db.simulate_zone_loss("az-1").unwrap();
    assert_eq!(db.db_state(), ClusterDbState::PrimaryLost { lost_at });
    let an_hour_later = lost_at.plus(secs(3_600));
    assert_eq!(
        db.read_live_txn(&old_tree, an_hour_later),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );
    assert_eq!(
        db.commit_mint_tx(
            &lease,
            &mint(&old_tree),
            Duration::from_millis(3),
            an_hour_later
        ),
        Err(StateStoreError::PrimaryLostStopped)
    );

    // A fenced failover restores the primary. The loss stays on record: the old
    // tree is still ended, for reads and for mints, under the new lease too.
    let new_lease = db.complete_failover("pg-primary-az2", "az-2").unwrap();
    assert_eq!(db.db_state(), ClusterDbState::Healthy);
    assert!(new_lease.epoch() > lease.epoch());
    assert_eq!(db.tree_ended_at(&old_tree), Some(lost_at));
    assert_eq!(
        db.read_live_txn(&old_tree, an_hour_later),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );
    assert_eq!(
        db.commit_mint_tx(
            &new_lease,
            &mint(&old_tree),
            Duration::from_millis(3),
            an_hour_later
        ),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );
    assert_eq!(
        db.read_live_txn(&old_tree, lost_at.minus(secs(1))),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );

    // A tree opened on the restored primary is unaffected: no loss caught it.
    let new_tree = Txn::parse("del-00000000-0000-4000-8000-000000000020").unwrap();
    db.open_txn(
        &new_lease,
        record(&new_tree, an_hour_later),
        Duration::from_millis(3),
    )
    .unwrap();
    assert!(
        db.read_live_txn(&new_tree, an_hour_later.plus(secs(5)))
            .is_ok()
    );
    assert_eq!(db.tree_ended_at(&new_tree), None);
    let receipt = db
        .commit_mint_tx(
            &new_lease,
            &mint(&new_tree),
            Duration::from_millis(3),
            an_hour_later.plus(secs(5)),
        )
        .unwrap();
    assert_eq!(receipt.epoch, new_lease.epoch());

    // A second loss ends the new tree from its own instant; the old tree keeps
    // the instant of the loss that caught it first.
    let second_loss = an_hour_later.plus(secs(600));
    db.simulate_primary_loss(second_loss);
    assert_eq!(
        db.db_state(),
        ClusterDbState::PrimaryLost {
            lost_at: second_loss
        }
    );
    assert!(
        db.read_live_txn(&new_tree, second_loss.plus(secs(60)))
            .is_ok()
    );
    assert_eq!(
        db.read_live_txn(&new_tree, second_loss.plus(secs(61))),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );
    assert_eq!(db.tree_ended_at(&old_tree), Some(lost_at));
    assert_eq!(db.tree_ended_at(&new_tree), Some(second_loss));
    // Reporting the loss again while it is in force keeps the earlier `lost_at`.
    db.simulate_primary_loss(second_loss.plus(secs(10)));
    assert_eq!(
        db.db_state(),
        ClusterDbState::PrimaryLost {
            lost_at: second_loss
        }
    );
    assert_eq!(db.tree_ended_at(&new_tree), Some(second_loss));
}

#[test]
fn a_tree_whose_record_claims_a_later_creation_is_still_ended_by_the_loss() {
    // The node that opened the tree ran ahead of the node that reported the
    // loss, or the loss was reported with an estimated earlier instant. The
    // tree was in the replicas when the primary went, so the loss caught it.
    let (mut db, lease) = database();
    let lost_at = T0.plus(secs(100));
    let skewed = Txn::parse("del-00000000-0000-4000-8000-000000000031").unwrap();
    db.open_txn(
        &lease,
        record(&skewed, lost_at.plus(secs(2))),
        Duration::from_millis(3),
    )
    .unwrap();
    db.simulate_primary_loss(lost_at);
    assert_eq!(db.tree_ended_at(&skewed), Some(lost_at));
    assert!(db.read_live_txn(&skewed, lost_at.plus(secs(30))).is_ok());
    assert_eq!(
        db.read_live_txn(&skewed, lost_at.plus(secs(3_600))),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );

    // After the failover the tree takes no mint, whatever clock the caller
    // presents: the refusal does not read `now`.
    let new_lease = db.complete_failover("pg-primary-az2", "az-2").unwrap();
    for now in [lost_at, lost_at.plus(secs(1)), lost_at.plus(secs(3_600))] {
        assert_eq!(
            db.commit_mint_tx(&new_lease, &mint(&skewed), Duration::from_millis(3), now),
            Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss),
            "{now:?}"
        );
    }
    assert_eq!(db.running_total("tenant-a", "refunds"), 0);
}

#[test]
fn a_loss_reported_again_moves_lost_at_earlier_never_later_and_adds_no_record() {
    let (mut db, lease) = database();
    let tree = Txn::parse("del-00000000-0000-4000-8000-000000000032").unwrap();
    db.open_txn(&lease, record(&tree, T0), Duration::from_millis(3))
        .unwrap();

    let first_report = T0.plus(secs(1_000));
    db.simulate_primary_loss(first_report);
    assert_eq!(
        db.db_state(),
        ClusterDbState::PrimaryLost {
            lost_at: first_report
        }
    );
    // A later report that the loss began earlier moves the instant back, for
    // the state and for the tree, because trees end from when the loss began.
    let earlier = T0.plus(secs(500));
    db.simulate_primary_loss(earlier);
    assert_eq!(
        db.db_state(),
        ClusterDbState::PrimaryLost { lost_at: earlier }
    );
    assert_eq!(db.tree_ended_at(&tree), Some(earlier));
    assert_eq!(
        db.read_live_txn(&tree, earlier.plus(secs(61))),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );
    // Any number of later reports leaves the instant and the record where they are.
    for i in 1..=1_000_u64 {
        db.simulate_primary_loss(first_report.plus(secs(i)));
    }
    assert_eq!(
        db.db_state(),
        ClusterDbState::PrimaryLost { lost_at: earlier }
    );
    assert_eq!(db.tree_ended_at(&tree), Some(earlier));
    let unknown = Txn::parse("del-00000000-0000-4000-8000-000000000033").unwrap();
    assert_eq!(db.tree_ended_at(&unknown), None);
}

#[test]
fn a_replayed_early_clock_cannot_reopen_a_survival_window_the_database_saw_close() {
    let (mut db, lease) = database();
    let old_tree = Txn::parse("del-00000000-0000-4000-8000-000000000034").unwrap();
    db.open_txn(&lease, record(&old_tree, T0), Duration::from_millis(3))
        .unwrap();
    let lost_at = T0.plus(secs(100));
    db.simulate_primary_loss(lost_at);
    let new_lease = db.complete_failover("pg-primary-az3", "az-3").unwrap();
    let inside = lost_at.plus(secs(30));
    assert!(db.read_live_txn(&old_tree, inside).is_ok());

    // A mint on a fresh tree tells the database that time has reached +120 s.
    let new_tree = Txn::parse("del-00000000-0000-4000-8000-000000000035").unwrap();
    let later = lost_at.plus(secs(120));
    db.open_txn(
        &new_lease,
        record(&new_tree, later),
        Duration::from_millis(3),
    )
    .unwrap();
    db.commit_mint_tx(
        &new_lease,
        &mint(&new_tree),
        Duration::from_millis(3),
        later,
    )
    .unwrap();

    // The same `inside` timestamp no longer reads the old tree: the window
    // closed at +60 s and the database has seen +120 s.
    assert_eq!(
        db.read_live_txn(&old_tree, inside),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );
    // The fresh tree is unaffected by the old clock.
    assert!(db.read_live_txn(&new_tree, inside).is_ok());
}

#[test]
fn a_restored_primary_within_the_survival_window_still_ends_the_old_trees_on_time() {
    let (mut db, lease) = database();
    let tree = Txn::parse("del-00000000-0000-4000-8000-000000000021").unwrap();
    db.open_txn(&lease, record(&tree, T0), Duration::from_millis(3))
        .unwrap();
    let lost_at = T0.plus(secs(10));
    db.simulate_primary_loss(lost_at);
    let new_lease = db.complete_failover("pg-primary-az3", "az-3").unwrap();
    // Inside the window the tree still reads; it takes no mint on the new
    // primary, since the loss caught it and the refusal does not consult `now`.
    let inside = lost_at.plus(secs(30));
    assert!(db.read_live_txn(&tree, inside).is_ok());
    assert_eq!(
        db.commit_mint_tx(&new_lease, &mint(&tree), Duration::from_millis(3), inside),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );
    // At the end of the window it has ended for reads too, restored primary or not.
    let after = lost_at.plus(secs(61));
    assert_eq!(
        db.read_live_txn(&tree, after),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );
    assert_eq!(
        db.commit_mint_tx(&new_lease, &mint(&tree), Duration::from_millis(3), after),
        Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss)
    );
}

// ---------------------------------------------------------------------------
// CCA-024
// ---------------------------------------------------------------------------

#[test]
fn zone_names_are_counted_by_one_spelling_at_every_layer() {
    // Three case variants of one identifier are one zone, not three.
    assert_eq!(
        FencedTokenDatabase::new(zones(&["A", "a", "A "]), "pg").unwrap_err(),
        StateStoreError::InsufficientZones
    );
    assert_eq!(
        FencedTokenDatabase::new(zones(&["AZ-1", "az-1", " Az-1"]), "pg").unwrap_err(),
        StateStoreError::InsufficientZones
    );
    assert_eq!(
        deployment(&["AZ-1", "az-1", " Az-1"])
            .validate()
            .unwrap_err(),
        TopologyError::InsufficientPostgresZones { found: 1 }
    );

    // Names that are not DNS labels are refused rather than folded.
    for bad in [
        "az_1",
        "az.1",
        "-az1",
        "az1-",
        "",
        "   ",
        "ÄZ-1",
        "az\u{200b}1",
    ] {
        assert_eq!(normalize_zone_name(bad), None, "{bad:?}");
        assert_eq!(
            FencedTokenDatabase::new(zones(&[bad, "az-2", "az-3"]), "pg").unwrap_err(),
            StateStoreError::InvalidZoneName,
            "{bad:?}"
        );
        assert_eq!(
            deployment(&[bad, "az-2", "az-3"]).validate().unwrap_err(),
            TopologyError::InvalidPostgresZoneName {
                zone: bad.to_owned()
            },
            "{bad:?}"
        );
    }
    let too_long = "a".repeat(MAX_ZONE_NAME_LEN + 1);
    assert_eq!(normalize_zone_name(&too_long), None);
    assert_eq!(
        normalize_zone_name(&"a".repeat(MAX_ZONE_NAME_LEN)).as_deref(),
        Some("a".repeat(MAX_ZONE_NAME_LEN).as_str())
    );
    assert_eq!(
        normalize_zone_name(" US-East-1A ").as_deref(),
        Some("us-east-1a")
    );

    // Three distinct zones in any spelling are accepted, and every lookup uses
    // the same spelling, so an operator's `AZ-1` is the stored `az-1`.
    let (mut db, lease) =
        FencedTokenDatabase::new(zones(&["AZ-1", "Az-2", "az-3 "]), "pg-primary").unwrap();
    assert_eq!(lease.zone(), "az-1");
    assert_eq!(db.online_zone_count(), 3);
    db.simulate_zone_loss("AZ-1").unwrap();
    assert_eq!(db.online_zone_count(), 2);
    assert_eq!(db.db_state(), ClusterDbState::FailoverInProgress);
    let new_lease = db.complete_failover("pg-primary-2", " AZ-2").unwrap();
    assert_eq!(new_lease.zone(), "az-2");
    db.recover_zone("az-1").unwrap();
    assert_eq!(db.online_zone_count(), 3);
    assert_eq!(
        db.simulate_zone_loss("az_1").unwrap_err(),
        StateStoreError::ZoneUnavailable
    );
    assert!(deployment(&["AZ-1", "az-2", "Az-3"]).validate().is_ok());
}

#[test]
fn a_blank_or_underscored_zone_name_is_a_configuration_error_not_a_skipped_entry() {
    // Before `CCA-024` a blank entry among four names was skipped and three zones
    // remained; now the list is refused whole, so a mangled configuration is
    // seen rather than silently narrowed. Underscores are not DNS labels: cloud
    // zone names are spelt with hyphens (`us-east-1a`).
    assert_eq!(
        FencedTokenDatabase::new(zones(&["az-1", "", "az-2", "az-3"]), "pg").unwrap_err(),
        StateStoreError::InvalidZoneName
    );
    assert_eq!(
        deployment(&["az-1", "", "az-2", "az-3"])
            .validate()
            .unwrap_err(),
        TopologyError::InvalidPostgresZoneName {
            zone: String::new()
        }
    );
    assert_eq!(
        FencedTokenDatabase::new(zones(&["us_east_1a", "us_east_1b", "us_east_1c"]), "pg")
            .unwrap_err(),
        StateStoreError::InvalidZoneName
    );
    assert!(
        FencedTokenDatabase::new(zones(&["us-east-1a", "us-east-1b", "us-east-1c"]), "pg").is_ok()
    );
}

// ---------------------------------------------------------------------------
// CCA-056
// ---------------------------------------------------------------------------

#[test]
fn one_workload_at_its_quota_is_refused_alone_and_others_still_exchange() {
    let mut cache = VolatileReplayCache::new(T0);
    let flooder = workload("flooder");
    let bystander = workload("bystander");
    let latency = Duration::from_millis(2);
    let created = T0.plus(secs(1));
    let expires = T0.plus(secs(200));
    let now = T0.plus(secs(2));

    for i in 0..MAX_REPLAY_ENTRIES_PER_WORKLOAD {
        cache
            .check_and_record(
                &flooder,
                digest(u32::try_from(i).unwrap()),
                created,
                expires,
                latency,
                now,
            )
            .unwrap();
    }
    assert_eq!(
        cache.live_entries_for(&flooder),
        MAX_REPLAY_ENTRIES_PER_WORKLOAD
    );
    assert_eq!(cache.live_entries(), MAX_REPLAY_ENTRIES_PER_WORKLOAD);

    // The flooder's next distinct proof is refused with 429; a replay of one of
    // its proofs is still reported as a replay, not as a quota refusal.
    let refused = cache
        .check_and_record(
            &flooder,
            digest(0x00ff_ffff),
            created,
            expires,
            latency,
            now,
        )
        .unwrap_err();
    assert_eq!(refused, ReplayCacheError::WorkloadQuotaExhausted);
    assert_eq!(refused.http_status(), 429);
    assert_eq!(
        cache.check_and_record(&flooder, digest(7), created, expires, latency, now),
        Err(ReplayCacheError::ReplayDetected)
    );

    // Another workload is unaffected.
    cache
        .check_and_record(
            &bystander,
            digest(0x0100_0000),
            created,
            expires,
            latency,
            now,
        )
        .unwrap();
    assert_eq!(cache.live_entries_for(&bystander), 1);

    // Expiry frees the flooder's slots in expiry order, without touching the
    // bystander's later entry.
    let bystander_expires = T0.plus(secs(250));
    cache
        .check_and_record(
            &bystander,
            digest(0x0100_0001),
            created,
            bystander_expires,
            latency,
            now,
        )
        .unwrap();
    let after_flood_expiry = expires;
    cache
        .check_and_record(
            &flooder,
            digest(0x00ff_fffe),
            after_flood_expiry,
            after_flood_expiry.plus(secs(60)),
            latency,
            after_flood_expiry,
        )
        .unwrap();
    assert_eq!(cache.live_entries_for(&flooder), 1);
    assert_eq!(cache.live_entries_for(&bystander), 1);
    assert_eq!(cache.live_entries(), 2);

    // A rebuild clears everything, quotas included.
    cache.rebuild_after_failover(after_flood_expiry.plus(secs(1)));
    assert_eq!(cache.live_entries(), 0);
    assert_eq!(cache.live_entries_for(&flooder), 0);
}

#[test]
fn heavy_workloads_cannot_take_the_reserve_kept_for_light_ones() {
    let mut cache = VolatileReplayCache::new(T0);
    let latency = Duration::from_millis(1);
    let created = T0.plus(secs(1));
    let expires = T0.plus(secs(200));
    let now = T0.plus(secs(2));
    let mut seed = 0_u32;
    let mut record = |cache: &mut VolatileReplayCache, who: &SpiffeId| {
        let result = cache.check_and_record(who, digest(seed), created, expires, latency, now);
        seed = seed.checked_add(1).unwrap();
        result
    };

    // Heavy workloads at their full quota fill the cache up to the reserve.
    let heavy_slots = MAX_REPLAY_CACHE_ENTRIES - REPLAY_RESERVED_ENTRIES;
    let heavy_count = heavy_slots / MAX_REPLAY_ENTRIES_PER_WORKLOAD;
    for w in 0..heavy_count {
        let who = workload(&format!("heavy-{w}"));
        for _ in 0..MAX_REPLAY_ENTRIES_PER_WORKLOAD {
            record(&mut cache, &who).unwrap();
        }
    }
    assert_eq!(cache.live_entries(), heavy_slots);

    // Inside the reserve a further workload gets its fair share and no more,
    // with 429, however far below its quota it is.
    let late_heavy = workload("heavy-late");
    for _ in 0..REPLAY_FAIR_SHARE_ENTRIES {
        record(&mut cache, &late_heavy).unwrap();
    }
    let refused = record(&mut cache, &late_heavy).unwrap_err();
    assert_eq!(refused, ReplayCacheError::WorkloadQuotaExhausted);
    assert_eq!(refused.http_status(), 429);
    assert_eq!(
        cache.live_entries_for(&late_heavy),
        REPLAY_FAIR_SHARE_ENTRIES
    );

    // Light workloads keep exchanging until the reserve itself is full.
    let light_count = REPLAY_RESERVED_ENTRIES / REPLAY_FAIR_SHARE_ENTRIES - 1;
    for w in 0..light_count {
        let who = workload(&format!("light-{w}"));
        for _ in 0..REPLAY_FAIR_SHARE_ENTRIES {
            record(&mut cache, &who).unwrap();
        }
    }
    assert_eq!(cache.live_entries(), MAX_REPLAY_CACHE_ENTRIES);
    let one_more = workload("light-late");
    assert_eq!(
        record(&mut cache, &one_more),
        Err(ReplayCacheError::Unavailable503)
    );

    // Once the flood expires the latecomer is admitted.
    assert!(
        cache
            .check_and_record(
                &one_more,
                digest(seed),
                expires,
                expires.plus(secs(60)),
                latency,
                expires
            )
            .is_ok()
    );
    assert_eq!(cache.live_entries(), 1);
}
