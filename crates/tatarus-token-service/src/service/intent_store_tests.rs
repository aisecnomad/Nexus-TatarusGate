//! Capacity, expiry and consistency of the two intent indexes.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tatarus_core::{
    BackendName, Namespace, OperationId, ResourceUri, Sha256Digest, SpiffeId, Subject, ToolName,
    Txn, UnixMillis,
};
use tatarus_token::Intent;
use tatarus_wal::server::MAX_STATEMENT_SKEW;

use super::store::{IntentRefused, contradiction_kept_until};
use super::{
    IntentDecision, IntentRegistration, MAX_INTENT_CALL_WINDOW, OfferedIntent, TransactionalStore,
};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);
const MINUTE: Duration = Duration::from_secs(60);
const MILLISECOND: Duration = Duration::from_millis(1);

fn operation(n: u8) -> OperationId {
    OperationId::parse(&format!("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a{n:04x}"))
        .unwrap_or_else(|error| panic!("{error}"))
}

/// An intent for operation `n`, written at `written_at`, whose call must end at
/// `deadline`, as the record with digest `[record; 32]` carries it.
fn offered(n: u8, record: u8, written_at: UnixMillis, deadline: UnixMillis) -> OfferedIntent {
    let parse = |error: &dyn std::fmt::Display| -> ! { panic!("{error}") };
    OfferedIntent {
        decision: IntentDecision {
            tool_pin: Sha256Digest::from_bytes([n; 32]),
            idempotency_key_digest: None,
            registry_version: 1,
            policy_bundle_versions: BTreeMap::from([(
                Namespace::parse("platform").unwrap_or_else(|err| parse(&err)),
                1,
            )]),
        },
        intent: Intent {
            operation: operation(n),
            txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001")
                .unwrap_or_else(|error| parse(&error)),
            sub: Subject::parse("usr_0123456789abcdef").unwrap_or_else(|error| parse(&error)),
            actor: SpiffeId::parse("spiffe://dev.example/ns/finance/sa/agent")
                .unwrap_or_else(|error| parse(&error)),
            target: ResourceUri::parse("https://payments.internal/mcp")
                .unwrap_or_else(|error| parse(&error)),
            request: Sha256Digest::from_bytes([n; 32]),
            high_impact: true,
            call_deadline: deadline,
            approval: None,
        },
        backend: BackendName::parse("payments-mcp").unwrap_or_else(|error| parse(&error)),
        tool: ToolName::parse("refund.create").unwrap_or_else(|error| parse(&error)),
        record: Sha256Digest::from_bytes([record; 32]),
        writer: None,
        written_at,
    }
}

/// The first record for operation `n`, written at `NOW` for a call that ends a minute
/// later.
fn first(n: u8) -> OfferedIntent {
    offered(n, n, NOW, NOW.plus(MINUTE))
}

/// The two indexes of the intents name the same entries at the same times.
fn assert_indexes_agree(store: &TransactionalStore) {
    let by_operation: BTreeSet<(UnixMillis, OperationId)> = store
        .intents
        .iter()
        .map(|(operation, held)| (held.forgotten_at, operation.clone()))
        .collect();
    assert_eq!(by_operation, store.intents_forgotten_at);
}

fn replica(n: u8) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://dev.example/ns/audit/sa/wal-{n}"))
        .unwrap_or_else(|error| panic!("{error}"))
}

#[test]
fn only_distinct_replicas_confirm_the_intent_and_repeats_do_not_restore_it() {
    let mut store = TransactionalStore::default();
    for n in [2, 2, 1, 1] {
        assert_eq!(
            store.hold_observation(first(1), NOW, 1, Some((&replica(n), 3))),
            Ok(None)
        );
        assert!(store.intent_for(&operation(1)).is_none());
    }
    // A pending observation consumes capacity. Another holder of the same
    // digest can still confirm it even at capacity.
    assert_eq!(
        store.hold_observation(first(2), NOW, 1, Some((&replica(0), 3))),
        Err(IntentRefused::Full)
    );
    assert_eq!(
        store.hold_observation(first(1), NOW, 1, Some((&replica(0), 3))),
        Ok(Some(IntentRegistration::Stored))
    );
    assert!(store.intent_for(&operation(1)).is_some());
    if let Some(held) = store.intents.get_mut(&operation(1)) {
        held.minted = true;
    }
    for n in 0..10 {
        assert_eq!(
            store.hold_observation(first(1), NOW, 1, Some((&replica(n), 3))),
            Ok(Some(IntentRegistration::AlreadyHeld))
        );
    }
    assert!(store.intent_for(&operation(1)).is_some_and(|held| {
        held.minted
            && held
                .witnesses
                .as_ref()
                .is_some_and(|w| w.quorum == 3 && w.pending.is_none())
    }));
    assert_indexes_agree(&store);
}

#[test]
fn expired_confirmations_cannot_supply_a_vote_for_a_new_digest() {
    let mut store = TransactionalStore::default();
    let observe = |store: &mut TransactionalStore, n| {
        store.hold_observation(first(1), NOW, 1, Some((&replica(n), 2)))
    };
    assert_eq!(observe(&mut store, 0), Ok(None));
    assert_eq!(observe(&mut store, 1), Ok(Some(IntentRegistration::Stored)));
    let later = NOW.plus(MINUTE).plus(MAX_INTENT_CALL_WINDOW);
    let other = offered(1, 9, later, later.plus(MINUTE));
    assert_eq!(
        store.hold_observation(other, later, 1, Some((&replica(2), 2))),
        Ok(None)
    );
    assert!(store.intent_for(&operation(1)).is_none());
    assert_eq!(store.intents.len(), 1);
    assert_indexes_agree(&store);
}

#[test]
fn quorum_changes_and_direct_reads_cannot_complete_a_pending_observation() {
    let mut store = TransactionalStore::default();
    for quorum in [0, 1, tatarus_wal::client::MAX_REPLICAS.saturating_add(1)] {
        assert_eq!(
            store.hold_observation(first(1), NOW, 3, Some((&replica(0), quorum))),
            Err(IntentRefused::InvalidQuorum)
        );
        assert!(store.intents.is_empty());
    }
    for n in 1..=2 {
        assert_eq!(
            store.hold_observation(first(n), NOW, 3, Some((&replica(0), 3))),
            Ok(None)
        );
    }
    assert_eq!(
        store.hold_observation(first(1), NOW, 3, Some((&replica(1), 2))),
        Err(IntentRefused::Conflicting)
    );
    assert_eq!(
        store.hold_intent(first(2), NOW, 3),
        Err(IntentRefused::Conflicting)
    );
    assert_eq!(
        store.hold_intent(first(3), NOW, 3),
        Ok(IntentRegistration::Stored)
    );
    for n in 1..=3 {
        assert_eq!(
            store.hold_observation(first(n), NOW, 3, Some((&replica(1), 3))),
            Err(IntentRefused::Conflicting)
        );
        assert!(store.intent_for(&operation(n)).is_none());
    }
    assert_indexes_agree(&store);
}

#[test]
fn an_expired_minority_record_still_prevents_conflicting_quorum_during_retention() {
    let mut store = TransactionalStore::default();
    let deadline = NOW.plus(MINUTE);
    assert_eq!(
        store.hold_observation(first(1), NOW, 1, Some((&replica(0), 2))),
        Ok(None)
    );
    assert_eq!(
        store.hold_observation(first(1), deadline, 1, Some((&replica(1), 2))),
        Ok(Some(IntentRegistration::Expired))
    );
    assert!(store.intent_for(&operation(1)).is_none());
    for n in [1, 2] {
        let rival = offered(1, 99, NOW, NOW.plus(MAX_INTENT_CALL_WINDOW));
        assert_eq!(
            store.hold_observation(rival, deadline, 1, Some((&replica(n), 2))),
            Err(IntentRefused::Conflicting)
        );
        assert!(store.intent_for(&operation(1)).is_none());
    }
    let later = contradiction_kept_until(deadline);
    let next = offered(1, 2, later, later.plus(MINUTE));
    assert_eq!(
        store.hold_observation(next, later, 1, Some((&replica(2), 2))),
        Ok(None)
    );
    assert!(store.intent_for(&operation(1)).is_none());
    assert_indexes_agree(&store);
}

#[test]
fn no_more_intents_are_taken_than_the_store_keeps_and_room_returns_as_they_age_out() {
    let mut store = TransactionalStore::default();
    for n in 0..3 {
        assert_eq!(
            store.hold_intent(first(n), NOW, 3),
            Ok(IntentRegistration::Stored)
        );
    }
    // A fourth is refused, and is not on record. One that is on record is still answered.
    assert_eq!(
        store.hold_intent(first(3), NOW, 3),
        Err(IntentRefused::Full)
    );
    assert!(store.intent_for(&operation(3)).is_none());
    assert_eq!(
        store.hold_intent(first(0), NOW, 3),
        Ok(IntentRegistration::AlreadyHeld)
    );

    // One call window after their deadline the three go, and there is room again.
    let later = NOW.plus(MINUTE).plus(MAX_INTENT_CALL_WINDOW);
    assert_eq!(
        store.hold_intent(offered(3, 3, later, later.plus(MINUTE)), later, 3),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(store.intents.len(), 1);
    assert_indexes_agree(&store);
}

#[test]
fn once_two_records_were_read_for_an_operation_every_record_for_it_is_refused() {
    let mut store = TransactionalStore::default();
    assert_eq!(
        store.hold_intent(first(1), NOW, 8),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(
        store.intent_for(&operation(1)).map(|held| &held.intent),
        Some(&first(1).intent)
    );

    // Another record for the operation: the same words under another digest are enough.
    let other_record = offered(1, 200, NOW, NOW.plus(MINUTE));
    assert_eq!(
        store.hold_intent(other_record, NOW, 8),
        Err(IntentRefused::Conflicting)
    );
    assert!(store.intent_for(&operation(1)).is_none());
    // The first record read again does not undo it, and is not answered as held: nothing
    // is held for a mint.
    assert_eq!(
        store.hold_intent(first(1), NOW, 8),
        Err(IntentRefused::Conflicting)
    );
    assert!(store.intent_for(&operation(1)).is_none());
    // Another operation is untouched.
    assert_eq!(
        store.hold_intent(first(2), NOW, 8),
        Ok(IntentRegistration::Stored)
    );
    assert!(store.intent_for(&operation(2)).is_some());
    assert_indexes_agree(&store);
}

/// The first intent's call ends a minute from `NOW`, so it would go off the record an hour
/// after that. A second intent written half an hour in, with the longest window, is still
/// live then. It was refused once, so it is never taken.
#[test]
fn a_record_refused_as_a_second_intent_is_not_taken_once_the_first_has_aged_out() {
    let mut store = TransactionalStore::default();
    assert_eq!(
        store.hold_intent(first(1), NOW, 8),
        Ok(IntentRegistration::Stored)
    );
    let half_past = NOW.plus(MINUTE.saturating_mul(30));
    let rival = || offered(1, 200, half_past, half_past.plus(MAX_INTENT_CALL_WINDOW));
    assert_eq!(
        store.hold_intent(rival(), half_past, 8),
        Err(IntentRefused::Conflicting)
    );
    assert_indexes_agree(&store);

    // When the first alone would have gone, the rival's call could still run.
    let first_alone_gone = NOW.plus(MINUTE).plus(MAX_INTENT_CALL_WINDOW);
    assert!(rival().intent.call_deadline > first_alone_gone);
    assert_eq!(
        store.hold_intent(rival(), first_alone_gone, 8),
        Err(IntentRefused::Conflicting)
    );
    assert!(store.intent_for(&operation(1)).is_none());

    // The operation stays until the rival has aged out too. That offer above was the
    // last, so the operation goes two call windows and the skew after it, and by then
    // the rival is past the time it would have been kept for.
    let gone = contradiction_kept_until(first_alone_gone);
    assert_eq!(
        store.hold_intent(first(2), gone.minus(MILLISECOND), 8),
        Ok(IntentRegistration::Expired)
    );
    assert!(store.intents.contains_key(&operation(1)));
    assert_eq!(
        store.hold_intent(rival(), gone, 8),
        Ok(IntentRegistration::Expired)
    );
    assert!(store.intents.is_empty());
    assert_indexes_agree(&store);
}

/// A second record is a second record whatever it says. One with a call window no
/// enforcement point writes used to be refused for its window, and left the first good
/// for a mint.
#[test]
fn a_second_record_with_a_window_nobody_writes_still_contradicts_the_first() {
    let too_long = NOW.plus(MAX_INTENT_CALL_WINDOW).plus(MILLISECOND);
    let from_the_future = NOW.plus(MAX_STATEMENT_SKEW).plus(MILLISECOND);
    let rivals = [
        offered(1, 200, NOW, too_long),
        offered(1, 201, NOW, NOW),
        offered(1, 202, from_the_future, from_the_future.plus(MINUTE)),
    ];
    for rival in rivals {
        let mut store = TransactionalStore::default();
        // Alone, it is refused for its window and leaves nothing on record.
        let alone = offered(
            2,
            rival.record.as_bytes()[0],
            rival.written_at,
            rival.intent.call_deadline,
        );
        assert_eq!(
            store.hold_intent(alone, NOW, 8),
            Err(IntentRefused::OutsideCallWindow)
        );
        assert!(store.intents.is_empty());

        assert_eq!(
            store.hold_intent(first(1), NOW, 8),
            Ok(IntentRegistration::Stored)
        );
        assert_eq!(
            store.hold_intent(rival, NOW, 8),
            Err(IntentRefused::Conflicting)
        );
        assert!(store.intent_for(&operation(1)).is_none());
        assert_indexes_agree(&store);
    }
}

#[test]
fn an_intent_on_record_past_its_deadline_is_one_a_mint_refuses() {
    // The record is kept so that a second intent is refused. What stops a mint is the
    // deadline the mint itself checks, which this pins the store does not hide.
    let mut store = TransactionalStore::default();
    let deadline = NOW.plus(MINUTE);
    assert_eq!(
        store.hold_intent(first(1), NOW, 8),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(
        store.hold_intent(first(1), deadline, 8),
        Ok(IntentRegistration::Expired)
    );
    let on_record = store.intent_for(&operation(1));
    assert_eq!(
        on_record.map(|held| held.intent.call_deadline),
        Some(deadline)
    );
}
