//! Monotonic prefix compaction (`W7`) and base-marker tamper resistance tests
//! for [`WalStore`] and [`FramedLog`].

use std::fs;
use std::path::Path;

use tatarus_core::{KeyCustody, Outcome};
use tatarus_wal::framed::LogError;
use tatarus_wal::statement::{DispatchOutcome, Resolution, Statement};
use tatarus_wal::store::default_log_options;
use tatarus_wal::{StoreError, VerifiedRecord, WalStore};
use tempfile::TempDir;

use crate::common::{NOW, Pki, engine, intent, mint, op, outcome, token_service};

struct World {
    pki: Pki,
    engine: crate::common::Node,
    tokens: crate::common::Node,
}

fn world() -> World {
    let pki = Pki::new(KeyCustody::Hardware);
    let engine = pki.node(&engine());
    let tokens = pki.node(&token_service());
    World {
        pki,
        engine,
        tokens,
    }
}

impl World {
    fn intent(&self, n: u8) -> VerifiedRecord {
        self.pki
            .verified(&self.engine, &Statement::Intent(intent(&engine(), n, NOW)))
    }

    fn mint(&self, token: u8, operation: u8) -> VerifiedRecord {
        self.pki.verified(
            &self.tokens,
            &Statement::Mint(mint(&token_service(), token, Some(operation), NOW)),
        )
    }

    fn outcome(&self, n: u8, result: Outcome) -> VerifiedRecord {
        self.pki.verified(
            &self.engine,
            &Statement::Outcome(outcome(&engine(), n, NOW, result)),
        )
    }

    fn resolved_outcome(&self, n: u8, result: Outcome) -> VerifiedRecord {
        self.resolution(n, result, Resolution::StatusLookup)
    }

    fn resolution(&self, n: u8, result: Outcome, way: Resolution) -> VerifiedRecord {
        let mut out = outcome(&engine(), n, NOW, result);
        out.resolved_by = Some(way);
        self.pki
            .verified(&self.engine, &Statement::Outcome(DispatchOutcome { ..out }))
    }
}

fn open(dir: &Path) -> WalStore {
    WalStore::open(dir, default_log_options()).unwrap().0
}

#[tokio::test]
async fn compact_through_reclaims_resolved_prefix_and_preserves_monotonic_positions_across_reopen()
{
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let store = open(&path);

    // Op 1: fully resolved (pos 1..=3).
    assert_eq!(store.append(&w.intent(1)).await.unwrap().position, 1);
    assert_eq!(store.append(&w.mint(10, 1)).await.unwrap().position, 2);
    assert_eq!(
        store
            .append(&w.outcome(1, Outcome::Committed))
            .await
            .unwrap()
            .position,
        3
    );

    // Op 2: unresolved (Unknown is NOT terminal) at pos 4..=5.
    assert_eq!(store.append(&w.intent(2)).await.unwrap().position, 4);
    assert_eq!(
        store
            .append(&w.outcome(2, Outcome::Unknown))
            .await
            .unwrap()
            .position,
        5
    );

    // Op 3: resolved behind op 2 (pos 6..=7).
    assert_eq!(store.append(&w.intent(3)).await.unwrap().position, 6);
    assert_eq!(
        store
            .append(&w.outcome(3, Outcome::Committed))
            .await
            .unwrap()
            .position,
        7
    );

    let before = store.index_stats();
    assert_eq!(before.indexed_records, 7);
    assert_eq!(before.tracked_operations, 3);
    assert_eq!(before.tracked_jtis, 1);
    assert_eq!(before.first_position, 1);
    assert_eq!(before.last_position, 7);

    // Compaction through 7 MUST stop before unresolved op 2 (at position 3).
    let report = store.compact_through(7).await.unwrap();
    assert_eq!(report.compacted_through, 3);
    assert_eq!(report.records_removed, 3);
    assert_eq!(report.records_retained, 4);
    assert_eq!(report.first_position, 4);
    assert_eq!(report.last_position, 7);

    // Memory indexes reclaimed op 1 and its mint jti while keeping exact positions 4..=7.
    let mid = store.index_stats();
    assert_eq!(mid.indexed_records, 4);
    assert_eq!(mid.tracked_operations, 2);
    assert_eq!(mid.tracked_jtis, 0);
    assert_eq!(mid.first_position, 4);
    assert_eq!(mid.last_position, 7);
    assert!(store.get(1).await.unwrap().is_none());
    assert!(store.get(3).await.unwrap().is_none());
    assert_eq!(store.get(4).await.unwrap().unwrap().position, 4);
    assert_eq!(store.get(7).await.unwrap().unwrap().position, 7);
    assert_eq!(store.positions_for_operation(&op(2)), vec![4, 5]);

    // Resolving op 2 appends at exact monotonic position 8.
    let pos8 = store
        .append(&w.resolved_outcome(2, Outcome::Committed))
        .await
        .unwrap();
    assert_eq!(pos8.position, 8);

    // Now compaction through 8 reclaims everything cleanly without regressing last_position!
    let full = store.compact_through(8).await.unwrap();
    assert_eq!(full.compacted_through, 8);
    assert_eq!(full.records_removed, 5);
    assert_eq!(full.records_retained, 0);
    assert_eq!(full.first_position, 9);
    assert_eq!(full.last_position, 8);
    assert_eq!(store.index_stats().indexed_records, 0);
    drop(store);

    // Reopening recovers exact compacted watermark and continues monotonically at 9.
    let (reopened, open_report) = WalStore::open(&path, default_log_options()).unwrap();
    assert_eq!(open_report.log.records, 0);
    assert_eq!(reopened.first_position(), 9);
    assert_eq!(reopened.last_position(), 8);
    let pos9 = reopened.append(&w.intent(4)).await.unwrap();
    assert_eq!(pos9.position, 9);
    assert_eq!(reopened.last_position(), 9);
    assert_eq!(reopened.get(9).await.unwrap().unwrap().position, 9);
}

#[tokio::test]
async fn compact_through_rechecks_spans_after_protecting_an_interleaved_operation() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let store = open(&path);

    // A intent, unresolved B, then A's committed outcome. Compacting through 3
    // must not drop A's intent while retaining A's outcome.
    assert_eq!(store.append(&w.intent(1)).await.unwrap().position, 1);
    assert_eq!(store.append(&w.intent(2)).await.unwrap().position, 2);
    assert_eq!(
        store
            .append(&w.outcome(1, Outcome::Committed))
            .await
            .unwrap()
            .position,
        3
    );

    let report = store.compact_through(3).await.unwrap();
    assert_eq!(report.records_removed, 0);
    assert_eq!(store.positions_for_operation(&op(1)), vec![1, 3]);
    assert_eq!(store.positions_for_operation(&op(2)), vec![2]);
}

#[tokio::test]
async fn compact_through_keeps_conflicting_terminal_resolutions() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let store = open(&path);

    assert_eq!(store.append(&w.intent(1)).await.unwrap().position, 1);
    assert_eq!(
        store
            .append(&w.outcome(1, Outcome::Unknown))
            .await
            .unwrap()
            .position,
        2
    );
    assert_eq!(
        store
            .append(&w.resolution(1, Outcome::Committed, Resolution::StatusLookup))
            .await
            .unwrap()
            .position,
        3
    );
    assert_eq!(
        store
            .append(&w.resolution(1, Outcome::NotSent, Resolution::Resend))
            .await
            .unwrap()
            .position,
        4
    );

    let report = store.compact_through(4).await.unwrap();
    assert_eq!(report.records_removed, 0);
    assert_eq!(store.positions_for_operation(&op(1)), vec![1, 2, 3, 4]);
}

#[tokio::test]
async fn compact_through_never_splits_an_operation_across_the_checkpoint_boundary() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let store = open(&path);

    assert_eq!(store.append(&w.intent(1)).await.unwrap().position, 1);
    assert_eq!(store.append(&w.mint(11, 1)).await.unwrap().position, 2);
    assert_eq!(
        store
            .append(&w.outcome(1, Outcome::Committed))
            .await
            .unwrap()
            .position,
        3
    );

    // Checkpoint 2 sits mid-operation; compaction must retain all 3 records.
    let blocked = store.compact_through(2).await.unwrap();
    assert_eq!(blocked.records_removed, 0);
    assert_eq!(blocked.records_retained, 3);
    assert_eq!(blocked.first_position, 1);

    // Once checkpoint covers the full operation (3), all 3 records reclaim cleanly.
    let done = store.compact_through(3).await.unwrap();
    assert_eq!(done.compacted_through, 3);
    assert_eq!(done.records_removed, 3);
    assert_eq!(done.records_retained, 0);
    assert_eq!(done.first_position, 4);
}

#[tokio::test]
async fn tampering_with_or_deleting_compacted_base_marker_fails_closed() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let store = open(&path);

    store.append(&w.intent(1)).await.unwrap();
    store
        .append(&w.outcome(1, Outcome::Committed))
        .await
        .unwrap();
    store.append(&w.intent(2)).await.unwrap();
    let report = store.compact_through(3).await.unwrap();
    assert_eq!(report.first_position, 3);
    drop(store);

    let base_path = path.join("0000000001.base");
    let original_base = fs::read(&base_path).unwrap();
    assert_eq!(original_base.len(), 24);

    // 1. Corrupting a byte in the CRC-protected base marker fails closed as Corrupt.
    let mut bad = original_base.clone();
    bad[12] ^= 0xff;
    fs::write(&base_path, &bad).unwrap();
    let err = WalStore::open(&path, default_log_options()).unwrap_err();
    assert!(
        matches!(err, StoreError::Log(LogError::Corrupt { .. })),
        "expected Corrupt on tampered base marker, got {err:?}"
    );

    // 2. Deleting the base marker causes sequence mismatch against 1 -> fails closed as Gap.
    fs::remove_file(&base_path).unwrap();
    let err = WalStore::open(&path, default_log_options()).unwrap_err();
    assert!(
        matches!(err, StoreError::Log(LogError::Gap)),
        "expected Gap on deleted base marker, got {err:?}"
    );

    // 3. A group/world-readable base marker fails closed as InsecurePermissions;
    //    restoring mode 0600 with the segment deleted still fails closed as Gap.
    fs::write(&base_path, &original_base).unwrap();
    fs::set_permissions(
        &base_path,
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o644),
    )
    .unwrap();
    let err = WalStore::open(&path, default_log_options()).unwrap_err();
    assert!(
        matches!(err, StoreError::Log(LogError::InsecurePermissions)),
        "expected InsecurePermissions on 0644 base marker, got {err:?}"
    );
    fs::set_permissions(
        &base_path,
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    )
    .unwrap();
    let seg_path = path.join("0000000001-00000000000000000003.log");
    fs::remove_file(&seg_path).unwrap();
    let err = WalStore::open(&path, default_log_options()).unwrap_err();
    assert!(
        matches!(err, StoreError::Log(LogError::Gap)),
        "expected Gap when committed base marker exists with no segment, got {err:?}"
    );
}
