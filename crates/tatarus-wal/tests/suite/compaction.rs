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

    fn resolution(&self, n: u8, result: Outcome, way: Resolution) -> VerifiedRecord {
        let mut out = outcome(&engine(), n, NOW, result);
        out.resolved_by = Some(way);
        self.pki
            .verified(&self.engine, &Statement::Outcome(DispatchOutcome { ..out }))
    }

    fn resolved_outcome(&self, n: u8, result: Outcome) -> VerifiedRecord {
        let mut out = outcome(&engine(), n, NOW, result);
        out.resolved_by = Some(Resolution::StatusLookup);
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

#[tokio::test]
async fn compact_through_fixed_point_prevents_splitting_interleaved_operations() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let store = open(&path);

    // Op A spans 1..=4 (resolved), while unresolved Op B occupies 2..=3.
    // Narrowing for unresolved B yields candidate cutoff 1, which sits inside A's
    // [1, 4] span; fixed-point recheck must tighten cutoff to 0 so A is never split.
    assert_eq!(store.append(&w.intent(1)).await.unwrap().position, 1);
    assert_eq!(store.append(&w.intent(2)).await.unwrap().position, 2);
    assert_eq!(
        store
            .append(&w.outcome(2, Outcome::Unknown))
            .await
            .unwrap()
            .position,
        3
    );
    assert_eq!(
        store
            .append(&w.outcome(1, Outcome::Committed))
            .await
            .unwrap()
            .position,
        4
    );

    let report = store.compact_through(4).await.unwrap();
    assert_eq!(report.records_removed, 0);
    assert_eq!(report.records_retained, 4);
    assert_eq!(report.first_position, 1);
    assert_eq!(store.positions_for_operation(&op(1)), vec![1, 4]);
    assert_eq!(store.positions_for_operation(&op(2)), vec![2, 3]);

    // Once Op B finishes at 5, compacting through 5 reclaims both complete operations cleanly.
    assert_eq!(
        store
            .append(&w.resolved_outcome(2, Outcome::Committed))
            .await
            .unwrap()
            .position,
        5
    );
    let done = store.compact_through(5).await.unwrap();
    assert_eq!(done.records_removed, 5);
    assert_eq!(done.records_retained, 0);
    assert_eq!(done.first_position, 6);
}

#[tokio::test]
async fn compact_through_preserves_earliest_partner_of_non_operation_conflict() {
    use tatarus_canon::canonical_bytes_of;
    use tatarus_core::UnixMillis;
    use tatarus_wal::framed::FramedLog;

    #[derive(serde::Serialize)]
    struct Stored<'a> {
        envelope: &'a tatarus_crypto::dsse::Envelope,
        node_chain: &'a tatarus_trust::NodeChain,
    }

    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");

    // Two conflicting root Mint records (no OperationId!) sharing the same JTI at
    // positions 1 and 3, with a resolved operation at position 2? Even simpler:
    // put a resolved op at 1..=2, root Mint 1 (jti=7) at 3, root Mint 2 (jti=7, different exp) at 4.
    let mint_a = w.pki.verified(
        &w.tokens,
        &Statement::Mint(mint(&token_service(), 7, None, NOW)),
    );
    let mut mint_b_stmt = mint(&token_service(), 7, None, NOW);
    mint_b_stmt.time = UnixMillis(mint_b_stmt.time.0 + 1_000);
    let mint_b = w.pki.verified(&w.tokens, &Statement::Mint(mint_b_stmt));

    {
        let (log, _) = FramedLog::open(&path, default_log_options(), &mut |_, _| {}).unwrap();
        for rec in [
            w.intent(1),
            w.outcome(1, Outcome::Committed),
            mint_a.clone(),
            mint_b.clone(),
        ] {
            let bytes = canonical_bytes_of(&Stored {
                envelope: rec.record().envelope(),
                node_chain: rec.record().chain().unwrap(),
            })
            .unwrap();
            log.append(bytes).await.unwrap();
        }
    }

    let (store, open_report) = WalStore::open(&path, default_log_options()).unwrap();
    assert_eq!(open_report.conflicting_entries, 1);

    // Compacting through 4 may reclaim resolved op 1 (positions 1..=2) but MUST
    // keep BOTH pos 3 (original root mint) and pos 4 (contradicting root mint).
    let report = store.compact_through(4).await.unwrap();
    assert_eq!(report.compacted_through, 2);
    assert_eq!(report.records_removed, 2);
    assert_eq!(report.records_retained, 2);
    assert_eq!(report.first_position, 3);
    drop(store);

    // Reopening after compaction STILL detects the contradiction and refuses to drop it on a second pass!
    let (reopened, second_open) = WalStore::open(&path, default_log_options()).unwrap();
    assert_eq!(second_open.conflicting_entries, 1);
    let second_compact = reopened.compact_through(4).await.unwrap();
    assert_eq!(second_compact.records_removed, 0);
    assert_eq!(second_compact.records_retained, 2);
    assert_eq!(second_compact.first_position, 3);
}

#[tokio::test]
async fn dropping_compaction_future_keeps_disk_and_index_consistent() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let store = open(&path);

    let r1 = w.intent(1);
    let r2 = w.outcome(1, Outcome::Committed);
    let r3 = w.intent(2);
    let r4 = w.outcome(2, Outcome::Committed);
    let r5 = w.intent(3);
    store.append(&r1).await.unwrap();
    store.append(&r2).await.unwrap();
    store.append(&r3).await.unwrap();
    store.append(&r4).await.unwrap();
    store.append(&r5).await.unwrap();

    // Poll compact_through once (spawning the shielded task) then drop the caller future immediately.
    {
        let compact_fut = store.compact_through(4);
        tokio::pin!(compact_fut);
        let noop_waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(noop_waker);
        if let std::task::Poll::Ready(res) =
            std::future::Future::poll(compact_fut.as_mut(), &mut cx)
        {
            res.unwrap();
        }
    }

    // Follow with a concurrent append: the shielded compaction holds the write guard
    // until BOTH disk and index have committed, so pos 6 lands cleanly after compaction
    // and the compacted records (1..=4) are no longer falsely acknowledged as duplicates.
    let r6 = w.outcome(3, Outcome::Committed);
    let appended = store.append(&r6).await.unwrap();
    assert_eq!(appended.position, 6);
    assert!(!appended.duplicate);

    // Disk and in-memory index agree identically.
    assert_eq!(store.first_position(), 5);
    assert_eq!(store.last_position(), 6);
    assert_eq!(store.position_of(&r1.digest()), None);
    assert_eq!(store.position_of(&r5.digest()), Some(5));
    assert_eq!(store.position_of(&r6.digest()), Some(6));
    drop(store);

    let (reopened, _) = WalStore::open(&path, default_log_options()).unwrap();
    assert_eq!(reopened.first_position(), 5);
    assert_eq!(reopened.last_position(), 6);
    assert_eq!(reopened.position_of(&r5.digest()), Some(5));
    assert_eq!(reopened.position_of(&r6.digest()), Some(6));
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
async fn compact_through_reclaims_settled_operation_with_repeated_outcome_copies() {
    #[derive(serde::Serialize)]
    struct RawStoredEntry<'a> {
        envelope: &'a tatarus_crypto::dsse::Envelope,
        node_chain: &'a tatarus_trust::NodeChain,
    }

    fn raw_entry_bytes(record: &VerifiedRecord) -> Vec<u8> {
        let chain = record.record().chain().unwrap();
        tatarus_canon::canonical_bytes_of(&RawStoredEntry {
            envelope: record.record().envelope(),
            node_chain: chain,
        })
        .unwrap()
    }

    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");

    let r1 = w.intent(1);
    let r2 = w.outcome(1, Outcome::Unknown);
    let r3 = w.resolution(1, Outcome::Committed, Resolution::StatusLookup);
    let r5 = w.intent(2);

    {
        let (log, _) =
            tatarus_wal::framed::FramedLog::open(&path, default_log_options(), &mut |_, _| {})
                .unwrap();
        log.append(raw_entry_bytes(&r1)).await.unwrap();
        log.append(raw_entry_bytes(&r2)).await.unwrap();
        log.append(raw_entry_bytes(&r3)).await.unwrap();
        // Second physical copy of the identical StatusLookup(Committed) outcome record.
        log.append(raw_entry_bytes(&r3)).await.unwrap();
        log.append(raw_entry_bytes(&r5)).await.unwrap();
    }

    let (store, open_report) = WalStore::open(&path, default_log_options()).unwrap();
    assert_eq!(open_report.repeated_entries, 1);
    assert_eq!(open_report.conflicting_entries, 0);

    let report = store.compact_through(4).await.unwrap();
    assert_eq!(report.compacted_through, 4);
    assert_eq!(report.records_removed, 4);
    assert_eq!(report.first_position, 5);
    assert_eq!(report.last_position, 5);
    assert!(store.positions_for_operation(&op(1)).is_empty());
    assert_eq!(store.positions_for_operation(&op(2)), vec![5]);
}
