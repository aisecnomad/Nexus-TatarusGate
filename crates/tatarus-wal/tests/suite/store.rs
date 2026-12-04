//! The replica's store: durability across a reopen, the digest rule, the
//! indexes, damaged tails, contradicting statements and file modes.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::Serialize;
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{KeyCustody, Outcome, Reason};
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::{NodeChain, verify_node_chain};
use tatarus_wal::framed::{FRAME_HEADER_LEN, FramedLog, LogError};
use tatarus_wal::statement::{
    DispatchOutcome, MintRecord, Resolution, RevocationAccepted, Statement,
};
use tatarus_wal::store::{MAX_PAGE_RECORDS, StoreOpenReport, default_log_options};
use tatarus_wal::{StatementKind, StoreError, VerifiedRecord, WalRecord, WalStore};
use tempfile::TempDir;

use crate::common::{
    HOUR, NOW, Pki, approval_use, digest, engine, intent, jti, key_id, mint, op, outcome, pod,
    revocation, token_service,
};

fn open(dir: &Path) -> (WalStore, StoreOpenReport) {
    WalStore::open(dir, default_log_options()).unwrap()
}

fn segment(dir: &Path) -> PathBuf {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files.pop().unwrap()
}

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
}

// ---- Durability and the indexes ------------------------------------------

#[tokio::test]
async fn an_appended_record_survives_a_reopen_and_is_found_by_digest_operation_and_token() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, report) = open(&path);
    assert_eq!(report.log.records, 0);

    let intent = w.intent(1);
    let mint = w.mint(5, 1);
    let outcome = w.outcome(1, Outcome::Committed);
    let a = store.append(&intent).await.unwrap();
    let b = store.append(&mint).await.unwrap();
    let c = store.append(&outcome).await.unwrap();
    assert_eq!([a.position, b.position, c.position], [1, 2, 3]);
    assert!(!a.duplicate && !b.duplicate && !c.duplicate);
    drop(store);

    let (store, report) = open(&path);
    assert_eq!(report.log.records, 3);
    assert_eq!(report.log.dropped_bytes, 0);
    assert_eq!(report.repeated_entries, 0);
    assert_eq!(report.conflicting_entries, 0);
    assert_eq!(store.last_position(), 3);
    assert_eq!(store.position_of(&intent.digest()), Some(1));
    assert_eq!(store.position_of(&digest(1)), None);
    assert_eq!(store.positions_for_operation(&op(1)), vec![1, 2, 3]);
    assert_eq!(store.positions_for_operation(&op(2)), Vec::<u64>::new());
    assert_eq!(store.positions_for_jti(&jti(5)), vec![2]);
    assert_eq!(store.positions_for_jti(&jti(6)), Vec::<u64>::new());

    let records = store.records_for_operation(&op(1)).await.unwrap();
    assert_eq!(records.len(), 3);
    assert_eq!(records[1].record.digest(), mint.digest());
    assert!(store.get(4).await.unwrap().is_none());
    assert_eq!(
        store.get(2).await.unwrap().unwrap().record.digest(),
        mint.digest()
    );
}

#[tokio::test]
async fn records_read_back_still_verify_through_the_chain_they_were_stored_with() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    store.append(&w.intent(1)).await.unwrap();
    let page = store.read_after(0, 10).await.unwrap();
    let stored = &page.records[0];
    let chain = stored
        .record
        .chain()
        .expect("a stored record keeps its chain");
    let verified = stored
        .record
        .verify_with_chain(chain, &w.pki.roots, NOW)
        .unwrap();
    assert_eq!(verified.subject(), &engine());
}

#[tokio::test]
async fn read_after_pages_through_the_records_in_position_order() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    for n in 1..=7_u8 {
        store.append(&w.intent(n)).await.unwrap();
    }
    let first = store.read_after(0, 3).await.unwrap();
    assert_eq!(
        first.records.iter().map(|r| r.position).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(first.next_after, 3);
    assert_eq!(first.last_position, 7);
    assert!(first.has_more());

    let second = store.read_after(first.next_after, 100).await.unwrap();
    assert_eq!(
        second
            .records
            .iter()
            .map(|r| r.position)
            .collect::<Vec<_>>(),
        vec![4, 5, 6, 7]
    );
    assert!(!second.has_more());

    let past = store.read_after(7, 10).await.unwrap();
    assert!(past.records.is_empty());
    assert_eq!(past.next_after, 7);
    assert!(!past.has_more());
    assert!(
        store
            .read_after(1_000, 10)
            .await
            .unwrap()
            .records
            .is_empty()
    );
}

#[tokio::test]
async fn a_page_is_never_larger_than_the_limit_the_store_allows() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    for n in 1..=3_u8 {
        store.append(&w.intent(n)).await.unwrap();
    }
    // A limit of zero reads one record; one above the maximum is lowered.
    assert_eq!(store.read_after(0, 0).await.unwrap().records.len(), 1);
    assert_eq!(
        store
            .read_after(0, MAX_PAGE_RECORDS.saturating_add(1))
            .await
            .unwrap()
            .records
            .len(),
        3
    );
}

// ---- The digest rule ------------------------------------------------------

#[tokio::test]
async fn appending_a_record_that_is_already_stored_writes_nothing() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);
    let record = w.intent(1);
    let first = store.append(&record).await.unwrap();
    let size = fs::metadata(segment(&path)).unwrap().len();

    let again = store.append(&record).await.unwrap();
    assert!(again.duplicate);
    assert_eq!(again.position, first.position);
    assert_eq!(fs::metadata(segment(&path)).unwrap().len(), size);
    assert_eq!(store.last_position(), 1);

    // A retry after a restart is still recognised.
    drop(store);
    let (store, _) = open(&path);
    let after_restart = store.append(&record).await.unwrap();
    assert!(after_restart.duplicate);
    assert_eq!(fs::metadata(segment(&path)).unwrap().len(), size);
}

#[tokio::test]
async fn a_record_signed_again_is_the_same_record_and_is_not_written_twice() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    store.append(&w.intent(1)).await.unwrap();
    let again = store.append(&w.intent(1)).await.unwrap();
    assert!(again.duplicate);
    assert_eq!(store.last_position(), 1);
}

#[tokio::test]
async fn concurrent_appends_of_one_record_write_it_once() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    let record = w.intent(1);
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let store = store.clone();
        let record = record.clone();
        tasks.push(tokio::spawn(
            async move { store.append(&record).await.unwrap() },
        ));
    }
    let mut written = 0;
    for task in tasks {
        let appended = task.await.unwrap();
        assert_eq!(appended.position, 1);
        if !appended.duplicate {
            written += 1;
        }
    }
    assert_eq!(written, 1, "exactly one append wrote the record");
    assert_eq!(store.last_position(), 1);
}

// ---- Damage ---------------------------------------------------------------

#[tokio::test]
async fn a_torn_final_frame_is_cut_and_reported() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);
    store.append(&w.intent(1)).await.unwrap();
    store.append(&w.intent(2)).await.unwrap();
    drop(store);
    // The start of a frame that a crash cut short.
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(segment(&path))
        .unwrap();
    file.write_all(&[200, 3, 0, 0, 9, 9, 9, 9, 1, 2, 3])
        .unwrap();
    drop(file);

    let (store, report) = open(&path);
    assert_eq!(report.log.records, 2);
    assert_eq!(report.log.dropped_bytes, 11);
    assert_eq!(store.last_position(), 2);
    // The store carries on after the cut.
    assert_eq!(store.append(&w.intent(3)).await.unwrap().position, 3);
}

#[tokio::test]
async fn a_flipped_byte_stops_the_scan_and_the_indexes_follow() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);
    let kept = w.intent(1);
    let damaged = w.intent(2);
    let lost = w.intent(3);
    store.append(&kept).await.unwrap();
    store.append(&damaged).await.unwrap();
    store.append(&lost).await.unwrap();
    drop(store);

    let file = segment(&path);
    let mut bytes = fs::read(&file).unwrap();
    // A byte inside the second entry: after the first frame and its header.
    let first_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let second_body = usize::try_from(first_len)
        .unwrap()
        .saturating_add(FRAME_HEADER_LEN)
        .saturating_add(FRAME_HEADER_LEN)
        .saturating_add(30);
    bytes[second_body] ^= 0x01;
    fs::write(&file, &bytes).unwrap();

    let (store, report) = open(&path);
    assert_eq!(report.log.records, 1);
    assert!(report.log.dropped_bytes > 0);
    assert_eq!(store.position_of(&kept.digest()), Some(1));
    // What was cut is not indexed, so writing it again writes it.
    assert_eq!(store.position_of(&damaged.digest()), None);
    assert_eq!(store.position_of(&lost.digest()), None);
    assert!(store.positions_for_operation(&op(2)).is_empty());
    let again = store.append(&damaged).await.unwrap();
    assert!(!again.duplicate);
    assert_eq!(again.position, 2);
}

/// What the store writes for a record, written by hand so that a test can put
/// on the log what a store would not.
#[derive(Serialize)]
struct EntryOnDisk<'a> {
    envelope: &'a Envelope,
    node_chain: &'a NodeChain,
}

fn entry_bytes(record: &VerifiedRecord) -> Vec<u8> {
    let chain = record.record().chain().unwrap();
    canonical_bytes_of(&EntryOnDisk {
        envelope: record.record().envelope(),
        node_chain: chain,
    })
    .unwrap()
}

async fn write_raw_entries(path: &Path, entries: Vec<Vec<u8>>) {
    let (log, _) = FramedLog::open(path, default_log_options(), &mut |_, _| {}).unwrap();
    for entry in entries {
        log.append(entry).await.unwrap();
    }
}

#[tokio::test]
async fn the_hand_written_entry_is_what_the_store_writes() {
    // The tests below depend on this: an entry written by hand is read as a
    // record by the store.
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let record = w.intent(1);
    write_raw_entries(&path, vec![entry_bytes(&record)]).await;
    let (store, report) = open(&path);
    assert_eq!(report.log.records, 1);
    assert_eq!(store.position_of(&record.digest()), Some(1));
}

#[tokio::test]
async fn an_entry_that_passed_its_checksum_and_is_not_a_record_stops_the_store_opening() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    write_raw_entries(
        &path,
        vec![entry_bytes(&w.intent(1)), b"this is not a record".to_vec()],
    )
    .await;
    let error = WalStore::open(&path, default_log_options()).unwrap_err();
    assert!(
        matches!(error, StoreError::Damaged { position: 2 }),
        "{error:?}"
    );
    assert_eq!(error.reason(), Reason::RecordUnavailable);
}

#[tokio::test]
async fn an_entry_whose_envelope_is_of_an_unknown_payload_type_stops_the_store_opening() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let record = w.intent(1);
    let mut envelope = record.record().envelope().clone();
    envelope.payload_type = "application/vnd.tatarusgate.unknown.v1+json".to_owned();
    let entry = canonical_bytes_of(&EntryOnDisk {
        envelope: &envelope,
        node_chain: record.record().chain().unwrap(),
    })
    .unwrap();
    write_raw_entries(&path, vec![entry]).await;
    assert!(matches!(
        WalStore::open(&path, default_log_options()).unwrap_err(),
        StoreError::Damaged { position: 1 }
    ));
}

#[tokio::test]
async fn repeated_and_contradicting_entries_already_on_the_log_are_counted_and_kept() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let first = w.intent(1);
    let rival = w.pki.verified(
        &w.engine,
        &Statement::Intent(tatarus_wal::statement::DispatchIntent {
            registry_version: 99,
            ..intent(&engine(), 1, NOW)
        }),
    );
    write_raw_entries(
        &path,
        vec![
            entry_bytes(&first),
            entry_bytes(&first),
            entry_bytes(&rival),
        ],
    )
    .await;
    let (store, report) = open(&path);
    assert_eq!(report.log.records, 3);
    assert_eq!(report.repeated_entries, 1);
    assert_eq!(report.conflicting_entries, 1);
    // Both are indexed under the operation, so reconciliation sees both.
    assert_eq!(store.positions_for_operation(&op(1)), vec![1, 3]);
    assert_eq!(store.position_of(&first.digest()), Some(1));
    assert_eq!(store.position_of(&rival.digest()), Some(3));
}

// ---- Contradicting statements ---------------------------------------------

fn different_intent(w: &World, n: u8) -> VerifiedRecord {
    w.pki.verified(
        &w.engine,
        &Statement::Intent(tatarus_wal::statement::DispatchIntent {
            registry_version: 99,
            ..intent(&engine(), n, NOW)
        }),
    )
}

#[tokio::test]
async fn a_different_intent_for_the_same_operation_is_refused_and_not_written() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    let first = w.intent(1);
    store.append(&first).await.unwrap();

    let error = store.append(&different_intent(&w, 1)).await.unwrap_err();
    assert!(matches!(error, StoreError::Conflict { .. }), "{error:?}");
    assert_eq!(error.reason(), Reason::PolicyDenied);
    assert_eq!(store.last_position(), 1, "nothing was written");
    assert_eq!(store.conflicts_refused(), 1);
    // The retry of the first intent is still acknowledged.
    assert!(store.append(&first).await.unwrap().duplicate);
    // And another operation is unaffected.
    assert_eq!(store.append(&w.intent(2)).await.unwrap().position, 2);
}

#[tokio::test]
async fn a_conflict_is_refused_after_a_restart_too() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);
    store.append(&w.intent(1)).await.unwrap();
    drop(store);
    let (store, _) = open(&path);
    assert!(matches!(
        store.append(&different_intent(&w, 1)).await.unwrap_err(),
        StoreError::Conflict { .. }
    ));
}

#[tokio::test]
async fn two_outcomes_conflict_but_a_resolution_is_a_second_statement() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    store.append(&w.outcome(1, Outcome::Unknown)).await.unwrap();

    assert!(matches!(
        store
            .append(&w.outcome(1, Outcome::Committed))
            .await
            .unwrap_err(),
        StoreError::Conflict { .. }
    ));

    let resolution = w.pki.verified(
        &w.engine,
        &Statement::Outcome(DispatchOutcome {
            resolved_by: Some(Resolution::StatusLookup),
            ..outcome(&engine(), 1, NOW, Outcome::Committed)
        }),
    );
    assert!(!store.append(&resolution).await.unwrap().duplicate);
    // A second, different resolution of the same operation is a conflict.
    let other = w.pki.verified(
        &w.engine,
        &Statement::Outcome(DispatchOutcome {
            resolved_by: Some(Resolution::Person),
            ..outcome(&engine(), 1, NOW, Outcome::Rejected)
        }),
    );
    assert!(matches!(
        store.append(&other).await.unwrap_err(),
        StoreError::Conflict { .. }
    ));
}

// ---- One writer for an operation's intent and first outcome -----------------

/// Another pod of the Engine deployment: the same workload identity as
/// [`World::engine`], and a key of its own that is certified for its own pod.
fn another_pod(w: &World) -> crate::common::Node {
    w.pki.node_with(
        &engine(),
        Some(pod(2)),
        NOW.minus(HOUR),
        NOW.plus(HOUR.saturating_mul(9)),
    )
}

fn outcome_by(w: &World, node: &crate::common::Node, n: u8, result: Outcome) -> VerifiedRecord {
    w.pki.verified(
        node,
        &Statement::Outcome(outcome(&engine(), n, NOW, result)),
    )
}

#[tokio::test]
async fn another_pod_cannot_record_the_first_outcome_of_a_call_it_did_not_dispatch() {
    let w = world();
    let pod_b = another_pod(&w);
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    store.append(&w.intent(1)).await.unwrap();

    // Pod B holds a valid key for the Engine's workload, and it has learned
    // the ID of an operation that pod A is dispatching. `not_sent` tells the
    // caller that it may retry.
    let forged = outcome_by(&w, &pod_b, 1, Outcome::NotSent);
    let error = store.append(&forged).await.unwrap_err();
    assert!(
        matches!(
            error,
            StoreError::OtherWriter {
                kind: StatementKind::DispatchOutcome
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.reason(), Reason::PolicyDenied);
    assert_eq!(store.last_position(), 1, "nothing was written");
    assert_eq!(store.conflicts_refused(), 1);
    assert_eq!(store.position_of(&forged.digest()), None);

    // Pod A's true outcome is recorded, and sending it again is a duplicate.
    let committed = w.outcome(1, Outcome::Committed);
    assert_eq!(store.append(&committed).await.unwrap().position, 2);
    assert!(store.append(&committed).await.unwrap().duplicate);
}

#[tokio::test]
async fn whichever_of_the_intent_and_the_first_outcome_comes_first_names_the_writer() {
    let w = world();
    let pod_b = another_pod(&w);
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));

    // This replica never received pod A's intent. Pod B's outcome is stored,
    // and then A's intent is refused: the call is not dispatched on a record
    // that the true outcome could not follow.
    store
        .append(&outcome_by(&w, &pod_b, 1, Outcome::NotSent))
        .await
        .unwrap();
    let error = store.append(&w.intent(1)).await.unwrap_err();
    assert!(
        matches!(
            error,
            StoreError::OtherWriter {
                kind: StatementKind::DispatchIntent
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.reason(), Reason::PolicyDenied);
    assert_eq!(store.conflicts_refused(), 1);
    // Pod B's own intent for the operation agrees with its outcome, and
    // another operation is not affected.
    let by_b = w
        .pki
        .verified(&pod_b, &Statement::Intent(intent(&engine(), 1, NOW)));
    store.append(&by_b).await.unwrap();
    store.append(&w.intent(2)).await.unwrap();
    store
        .append(&w.outcome(2, Outcome::Committed))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_resolution_is_the_one_outcome_that_another_key_may_write() {
    let w = world();
    let resolver = another_pod(&w);
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    store.append(&w.intent(1)).await.unwrap();
    store.append(&w.outcome(1, Outcome::Unknown)).await.unwrap();

    // A re-send, a status call or a person closes an unknown outcome, and
    // the dispatching node may be gone by then.
    let resolution = w.pki.verified(
        &resolver,
        &Statement::Outcome(DispatchOutcome {
            resolved_by: Some(Resolution::Person),
            ..outcome(&engine(), 1, NOW, Outcome::Committed)
        }),
    );
    assert!(!store.append(&resolution).await.unwrap().duplicate);
}

#[tokio::test]
async fn the_writer_of_an_operation_is_known_again_after_a_restart() {
    let w = world();
    let pod_b = another_pod(&w);
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);
    // Operation 1 begins with its intent, operation 2 with an outcome.
    store.append(&w.intent(1)).await.unwrap();
    store
        .append(&outcome_by(&w, &pod_b, 2, Outcome::Rejected))
        .await
        .unwrap();
    drop(store);

    let (store, report) = open(&path);
    assert_eq!(report.conflicting_entries, 0);
    assert!(matches!(
        store
            .append(&outcome_by(&w, &pod_b, 1, Outcome::NotSent))
            .await
            .unwrap_err(),
        StoreError::OtherWriter { .. }
    ));
    let by_a = w
        .pki
        .verified(&w.engine, &Statement::Intent(intent(&engine(), 2, NOW)));
    assert!(matches!(
        store.append(&by_a).await.unwrap_err(),
        StoreError::OtherWriter { .. }
    ));
    // Each operation's own writer is still accepted.
    store
        .append(&w.outcome(1, Outcome::Committed))
        .await
        .unwrap();
}

#[tokio::test]
async fn entries_of_two_keys_for_one_operation_already_on_the_log_are_counted_and_kept() {
    let w = world();
    let pod_b = another_pod(&w);
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let intent = w.intent(1);
    let foreign = outcome_by(&w, &pod_b, 1, Outcome::NotSent);
    write_raw_entries(&path, vec![entry_bytes(&intent), entry_bytes(&foreign)]).await;

    let (store, report) = open(&path);
    assert_eq!(report.log.records, 2);
    assert_eq!(report.conflicting_entries, 1);
    // Both are indexed under the operation, so reconciliation sees both.
    assert_eq!(store.positions_for_operation(&op(1)), vec![1, 2]);
    // Both are durable, so a writer that missed the acknowledgement of
    // either is told that it is held and not refused.
    assert!(store.append(&intent).await.unwrap().duplicate);
    assert!(store.append(&foreign).await.unwrap().duplicate);
}

#[tokio::test]
async fn mints_conflict_by_token_and_not_by_operation() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    store.append(&w.mint(1, 1)).await.unwrap();
    // Another token for the same operation is a different mint: a call can
    // have a mint, a renewal and a re-send.
    assert!(!store.append(&w.mint(2, 1)).await.unwrap().duplicate);
    // The same token with other content is a contradiction.
    let changed = w.pki.verified(
        &w.tokens,
        &Statement::Mint(MintRecord {
            hops_left: 0,
            ..mint(&token_service(), 1, Some(1), NOW)
        }),
    );
    assert!(matches!(
        store.append(&changed).await.unwrap_err(),
        StoreError::Conflict { .. }
    ));
    assert_eq!(store.positions_for_jti(&jti(1)), vec![1]);
}

#[tokio::test]
async fn approval_uses_and_revocations_have_their_own_keys() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    let approver = key_id();
    let first = w.pki.verified(
        &w.tokens,
        &Statement::ApprovalUse(approval_use(1, NOW, approver.clone())),
    );
    store.append(&first).await.unwrap();
    let later = w.pki.verified(
        &w.tokens,
        &Statement::ApprovalUse(approval_use(
            1,
            NOW.plus(std::time::Duration::from_secs(1)),
            approver,
        )),
    );
    assert!(matches!(
        store.append(&later).await.unwrap_err(),
        StoreError::Conflict { .. }
    ));

    // An acceptance with the database down and the same entry with the
    // database up are two statements; two of the first are a contradiction.
    let down = w
        .pki
        .verified(&w.tokens, &Statement::RevocationAccepted(revocation(NOW)));
    store.append(&down).await.unwrap();
    let up = w.pki.verified(
        &w.tokens,
        &Statement::RevocationAccepted(RevocationAccepted {
            stored_in_database: true,
            ..revocation(NOW)
        }),
    );
    assert!(!store.append(&up).await.unwrap().duplicate);
    let down_again = w.pki.verified(
        &w.tokens,
        &Statement::RevocationAccepted(revocation(NOW.plus(std::time::Duration::from_secs(1)))),
    );
    assert!(matches!(
        store.append(&down_again).await.unwrap_err(),
        StoreError::Conflict { .. }
    ));
}

// ---- Refusals -------------------------------------------------------------

#[tokio::test]
async fn a_record_with_no_chain_is_not_stored() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    let key = verify_node_chain(&w.engine.chain, &w.pki.roots, NOW).unwrap();
    let bare = WalRecord::sign(
        &Statement::Intent(intent(&engine(), 1, NOW)),
        w.engine.key.as_ref(),
    )
    .unwrap();
    let verified = bare.verify(&key).unwrap();
    let error = store.append(&verified).await.unwrap_err();
    assert!(matches!(error, StoreError::NoChain));
    assert_eq!(error.reason(), Reason::MalformedRequest);
    assert_eq!(store.last_position(), 0);
    // The refused record does not hold up a good one.
    assert_eq!(store.append(&w.intent(1)).await.unwrap().position, 1);
}

#[tokio::test]
async fn a_refused_record_does_not_hold_its_subject_against_a_different_statement() {
    // The claim on an operation is made before the write and given back when
    // the write fails. If it stayed, a statement that was never stored would
    // keep a different one for the same operation out, as a contradiction
    // of nothing, until the replica restarted.
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    let key = verify_node_chain(&w.engine.chain, &w.pki.roots, NOW).unwrap();
    let bare = WalRecord::sign(
        &Statement::Intent(intent(&engine(), 1, NOW)),
        w.engine.key.as_ref(),
    )
    .unwrap();
    let error = store.append(&bare.verify(&key).unwrap()).await.unwrap_err();
    assert!(matches!(error, StoreError::NoChain));

    let mut other = intent(&engine(), 1, NOW);
    other.request_digest = crate::common::digest(99);
    let other = w.pki.verified(&w.engine, &Statement::Intent(other));
    assert_eq!(store.append(&other).await.unwrap().position, 1);
}

#[test]
fn every_store_error_maps_to_a_reason() {
    assert_eq!(StoreError::Log(LogError::Busy).reason(), Reason::Overloaded);
    assert_eq!(
        StoreError::Log(LogError::Poisoned).reason(),
        Reason::RecordUnavailable
    );
    assert_eq!(
        StoreError::Log(LogError::Closed).reason(),
        Reason::RecordUnavailable
    );
    assert_eq!(StoreError::TooLarge.reason(), Reason::TooLarge);
    assert_eq!(StoreError::Encode.reason(), Reason::RecordUnavailable);
    assert_eq!(
        StoreError::Conflict {
            kind: StatementKind::DispatchOutcome
        }
        .reason(),
        Reason::PolicyDenied
    );
    assert_eq!(
        StoreError::OtherWriter {
            kind: StatementKind::DispatchOutcome
        }
        .reason(),
        Reason::PolicyDenied
    );
    assert_eq!(
        StoreError::Damaged { position: 1 }.reason(),
        Reason::RecordUnavailable
    );
}

// ---- File modes -----------------------------------------------------------

#[tokio::test]
async fn the_store_directory_is_mode_0700_and_its_files_0600() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);
    store.append(&w.intent(1)).await.unwrap();
    drop(store);
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o700);
    for entry in fs::read_dir(&path).unwrap() {
        assert_eq!(mode(&entry.unwrap().path()), 0o600);
    }
}

#[tokio::test]
async fn a_store_directory_that_others_can_read_is_refused() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    drop(open(&path));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let error = WalStore::open(&path, default_log_options()).unwrap_err();
    assert!(matches!(
        error,
        StoreError::Log(LogError::InsecurePermissions)
    ));
}
