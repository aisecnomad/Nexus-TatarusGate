//! Rebuilding running totals from verified records (`DEP-081`).

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_core::{BackendName, Outcome, ToolName, UnixMillis};
use tatarus_restore::{
    AmountFault, Coverage, EntryLimits, Evidence, HoldReason, Rebuilt, RegistrySnapshot,
    SnapshotError, Unavailable, rebuild,
};
use tatarus_token::Standing;
use tatarus_wal::VerifiedRecord;
use tatarus_wal::reconcile::{FindingKind, ReceiptSummary, reconcile};
use tatarus_wal::statement::Resolution;

use super::common::{
    Archive, Call, HOUR, NOW, SECOND, WINDOW, World, agent_key, assistant, assistant_entry,
    backend, canonical_call, entry, limit_id, refund_limit_id, registry, registry_with_refunds,
    spec, user, user_key,
};

fn before(by: Duration) -> UnixMillis {
    NOW.minus(by)
}

/// The intent and the exchange mint of `call`.
fn minted(w: &World, call: &Call) -> Vec<VerifiedRecord> {
    vec![w.intent(call), w.mint(call)]
}

fn run(
    w: &World,
    records: Vec<VerifiedRecord>,
    archive: &Archive,
    registry: &RegistrySnapshot,
) -> Rebuilt {
    rebuild(&w.evidence(records, NOW), registry, archive, NOW).unwrap()
}

fn only(limit: &tatarus_token::LimitId) -> BTreeSet<tatarus_token::LimitId> {
    BTreeSet::from([limit.clone()])
}

#[test]
fn a_minted_call_reserves_its_amount_under_the_users_and_the_agents_totals() {
    let w = World::new();
    let call = Call::new(1, 1_500, before(HOUR));
    let rebuilt = run(
        &w,
        minted(&w, &call),
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );

    assert!(rebuilt.held().is_empty());
    assert!(rebuilt.held_all().is_empty());
    assert_eq!(rebuilt.served(), &only(&limit_id()));
    assert_eq!(rebuilt.reservations().len(), 2);
    let expected = vec![call.reservation(Standing::Reserved)];
    assert_eq!(rebuilt.reservations().get(&user_key(1)), Some(&expected));
    assert_eq!(rebuilt.reservations().get(&agent_key()), Some(&expected));
    assert_eq!(rebuilt.as_of(), NOW);
}

#[test]
fn the_reservation_is_made_at_the_time_of_the_mint() {
    let w = World::new();
    let call = Call::new(1, 700, before(HOUR));
    let rebuilt = run(
        &w,
        minted(&w, &call),
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    let kept = &rebuilt.reservations()[&user_key(1)][0];
    assert_eq!(
        kept.at,
        before(HOUR).plus(SECOND),
        "the mint, a second after the intent"
    );
}

#[test]
fn each_user_has_a_total_of_their_own_and_the_agent_has_one_for_all() {
    let w = World::new();
    let one = Call::new(1, 400, before(HOUR)).by(1);
    let two = Call::new(2, 600, before(HOUR)).by(2);
    let mut records = minted(&w, &one);
    records.extend(minted(&w, &two));
    let rebuilt = run(
        &w,
        records,
        &Archive::of(&[one.clone(), two.clone()]),
        &registry(),
    );

    assert_eq!(
        rebuilt.reservations()[&user_key(1)],
        vec![one.reservation(Standing::Reserved)]
    );
    assert_eq!(
        rebuilt.reservations()[&user_key(2)],
        vec![two.reservation(Standing::Reserved)]
    );
    let agent: Vec<u64> = rebuilt.reservations()[&agent_key()]
        .iter()
        .map(|r| r.amount)
        .collect();
    assert_eq!(
        agent,
        vec![400, 600],
        "the agent's total holds both users' calls"
    );
}

#[test]
fn an_intent_without_a_mint_or_an_outcome_reserves_nothing() {
    let w = World::new();
    let call = Call::new(1, 900, before(HOUR));
    let rebuilt = run(
        &w,
        vec![w.intent(&call)],
        &Archive::of(&[call]),
        &registry(),
    );
    assert!(rebuilt.reservations().is_empty());
    assert_eq!(rebuilt.served(), &only(&limit_id()), "and holds nothing");
}

#[test]
fn a_call_that_is_not_high_impact_is_not_under_a_cumulative_limit() {
    let w = World::new();
    let call = Call::new(1, 900, before(HOUR)).not_high_impact();
    let rebuilt = run(&w, minted(&w, &call), &Archive::of(&[call]), &registry());
    assert!(rebuilt.reservations().is_empty());
    assert!(rebuilt.held().is_empty());
}

#[test]
fn a_call_to_a_tool_with_no_limit_reserves_nothing() {
    let w = World::new();
    let call = Call::new(1, 900, before(HOUR)).tool("pay.read");
    let rebuilt = run(&w, minted(&w, &call), &Archive::of(&[call]), &registry());
    assert!(rebuilt.reservations().is_empty());
    assert!(rebuilt.held().is_empty());
    assert!(rebuilt.held_all().is_empty());
}

#[test]
fn a_renewal_a_resend_and_a_status_lookup_are_not_reservations() {
    use tatarus_wal::statement::MintKind;
    let w = World::new();
    let call = Call::new(1, 900, before(HOUR));
    for kind in [MintKind::Renewal, MintKind::Resend, MintKind::StatusLookup] {
        let mut mint = call.mint();
        mint.kind = kind;
        let rebuilt = run(
            &w,
            vec![w.intent(&call), w.mint_of(mint)],
            &Archive::of(std::slice::from_ref(&call)),
            &registry(),
        );
        assert!(
            rebuilt.reservations().is_empty(),
            "a {kind:?} reserves nothing"
        );
    }
}

#[test]
fn a_call_handle_mint_reserves_like_an_exchange_mint() {
    // Gate 7 reserves in the transaction that mints the delegation token or
    // the call handle. A call in flight with a handle and no outcome yet is
    // the riskiest kind to forget.
    use tatarus_wal::statement::MintKind;
    let w = World::new();
    let call = Call::new(1, 9_000, NOW.minus(Duration::from_secs(30)));
    let mut handle = call.mint();
    handle.kind = MintKind::CallHandle;
    let rebuilt = run(
        &w,
        vec![w.intent(&call), w.mint_of(handle)],
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    let kept = &rebuilt.reservations()[&user_key(1)];
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].amount, 9_000);
    assert_eq!(kept[0].standing, Standing::Reserved);
}

// ---- Where a reservation stands -------------------------------------------

fn standing_after(outcomes: &[(Outcome, u64, Option<Resolution>)]) -> (Standing, Rebuilt) {
    let w = World::new();
    let call = Call::new(1, 800, before(HOUR));
    let mut records = minted(&w, &call);
    for (result, seconds, via) in outcomes {
        let at = call.at.plus(Duration::from_secs(*seconds));
        records.push(match via {
            Some(way) => w.resolved(&call, *result, at, *way),
            None => w.outcome(&call, *result, at),
        });
    }
    let rebuilt = run(&w, records, &Archive::of(&[call]), &registry());
    (rebuilt.reservations()[&user_key(1)][0].standing, rebuilt)
}

#[test]
fn a_committed_call_is_committed() {
    let (standing, _) = standing_after(&[(Outcome::Committed, 10, None)]);
    assert_eq!(standing, Standing::Committed);
}

#[test]
fn a_rejected_call_is_released_and_stays_in_the_result() {
    // It stays, so that a verified outcome can override a backup that still
    // has the reservation counting.
    let (standing, rebuilt) = standing_after(&[(Outcome::Rejected, 10, None)]);
    assert_eq!(standing, Standing::Released);
    assert!(rebuilt.contradicted().is_empty());
}

#[test]
fn a_call_that_was_never_sent_is_released() {
    let (standing, _) = standing_after(&[(Outcome::NotSent, 10, None)]);
    assert_eq!(standing, Standing::Released);
}

#[test]
fn an_unknown_outcome_counts() {
    let (standing, _) = standing_after(&[(Outcome::Unknown, 10, None)]);
    assert_eq!(standing, Standing::Unknown);
    assert!(standing.counts());
}

#[test]
fn an_unknown_outcome_that_a_later_status_lookup_rejects_is_released() {
    let (standing, rebuilt) = standing_after(&[
        (Outcome::Unknown, 10, None),
        (Outcome::Rejected, 20, Some(Resolution::StatusLookup)),
    ]);
    assert_eq!(standing, Standing::Released);
    assert!(rebuilt.contradicted().is_empty());
}

#[test]
fn outcomes_are_applied_in_the_order_of_their_times_not_the_order_they_were_read() {
    let w = World::new();
    let call = Call::new(1, 800, before(HOUR));
    let mut records = minted(&w, &call);
    // The resolution is read first, the unknown after it.
    records.push(w.resolved(
        &call,
        Outcome::Committed,
        call.at.plus(Duration::from_secs(20)),
        Resolution::StatusLookup,
    ));
    records.push(w.outcome(
        &call,
        Outcome::Unknown,
        call.at.plus(Duration::from_secs(10)),
    ));
    let rebuilt = run(&w, records, &Archive::of(&[call]), &registry());
    assert_eq!(
        rebuilt.reservations()[&user_key(1)][0].standing,
        Standing::Committed
    );
    assert!(rebuilt.contradicted().is_empty());
}

#[test]
fn a_committed_call_later_reported_as_failed_stays_committed_and_is_reported() {
    let (standing, rebuilt) = standing_after(&[
        (Outcome::Committed, 10, None),
        (Outcome::Rejected, 20, Some(Resolution::StatusLookup)),
    ]);
    assert_eq!(
        standing,
        Standing::Committed,
        "a contradiction never lowers a total"
    );
    assert_eq!(
        rebuilt.contradicted(),
        &BTreeSet::from([super::common::op(1)])
    );
}

#[test]
fn a_released_call_later_reported_as_confirmed_counts_as_unknown() {
    let (standing, rebuilt) = standing_after(&[
        (Outcome::NotSent, 10, None),
        (Outcome::Committed, 20, Some(Resolution::StatusLookup)),
    ]);
    assert_eq!(
        standing,
        Standing::Unknown,
        "released cannot be trusted once contradicted"
    );
    assert!(standing.counts());
    assert_eq!(rebuilt.contradicted().len(), 1);
}

#[test]
fn a_committed_outcome_with_no_mint_record_still_counts() {
    let w = World::new();
    let call = Call::new(1, 800, before(HOUR));
    let records = vec![
        w.intent(&call),
        w.outcome(&call, Outcome::Committed, call.at.plus(SECOND)),
    ];
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    let kept = &rebuilt.reservations()[&user_key(1)];
    assert_eq!(
        kept.len(),
        1,
        "a call that may have spent is never forgotten"
    );
    assert_eq!(kept[0].amount, 800);
    assert_eq!(
        kept[0].at,
        call.at.plus(Duration::from_secs(60)),
        "the call's deadline, the latest time a mint could have been made"
    );
    assert_eq!(kept[0].standing, Standing::Committed);
}

#[test]
fn without_a_mint_record_a_call_just_outside_the_window_still_counts_if_its_deadline_is_inside() {
    // The mint, which is not in the records, may have been made up to the
    // call's deadline, so up to a minute after the intent.
    let w = World::new();
    let at = before(WINDOW).minus(Duration::from_secs(10));
    let call = Call::new(1, 4_000, at);
    let records = vec![
        w.intent(&call),
        w.outcome(&call, Outcome::Committed, at.plus(Duration::from_secs(50))),
    ];
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_eq!(rebuilt.reservations()[&user_key(1)][0].amount, 4_000);
}

#[test]
fn without_a_mint_record_the_reservation_is_never_dated_in_the_future() {
    let w = World::new();
    let call = Call::new(1, 100, NOW.minus(Duration::from_secs(5)));
    let records = vec![
        w.intent(&call),
        w.outcome(&call, Outcome::Unknown, NOW.minus(Duration::from_secs(1))),
    ];
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_eq!(rebuilt.reservations()[&user_key(1)][0].at, NOW);
}

#[test]
fn an_unknown_outcome_with_no_mint_record_still_counts() {
    let w = World::new();
    let call = Call::new(1, 800, before(HOUR));
    let records = vec![
        w.intent(&call),
        w.outcome(&call, Outcome::Unknown, call.at.plus(SECOND)),
    ];
    let rebuilt = run(&w, records, &Archive::of(&[call]), &registry());
    assert_eq!(
        rebuilt.reservations()[&user_key(1)][0].standing,
        Standing::Unknown
    );
}

#[test]
fn a_rejected_outcome_with_no_mint_record_reserves_nothing() {
    let w = World::new();
    let call = Call::new(1, 800, before(HOUR));
    let records = vec![
        w.intent(&call),
        w.outcome(&call, Outcome::Rejected, call.at.plus(SECOND)),
    ];
    let rebuilt = run(&w, records, &Archive::of(&[call]), &registry());
    assert!(rebuilt.reservations().is_empty());
}

/// Two outcomes of one call, the earlier one's record digest larger than the
/// later one's, so that an order by digest is the opposite of the order by
/// time. The outcomes differ in the backend reference they carry, which is
/// part of the record and so of its digest.
fn outcomes_in_opposite_digest_order(
    w: &World,
    call: &Call,
    earlier: (Outcome, Option<Resolution>, u64),
    later: (Outcome, Option<Resolution>, u64),
) -> (VerifiedRecord, VerifiedRecord) {
    use tatarus_wal::statement::BackendReference;
    let make = |(result, via, seconds): (Outcome, Option<Resolution>, u64), reference: u32| {
        let mut statement = call.outcome(result, call.at.plus(Duration::from_secs(seconds)));
        statement.resolved_by = via;
        statement.backend_reference =
            Some(BackendReference::parse(&format!("pay_{reference:04}")).unwrap());
        w.outcome_of(statement)
    };
    for reference in 1..400_u32 {
        let first = make(earlier, reference);
        let second = make(later, reference);
        if first.digest() > second.digest() {
            return (first, second);
        }
    }
    panic!("no pair of records in the opposite order was found");
}

#[test]
fn outcomes_are_applied_by_time_even_when_their_digests_say_otherwise() {
    let w = World::new();
    let call = Call::new(1, 800, before(HOUR));
    // Unknown at ten seconds, then a status lookup says rejected at twenty.
    // Applied in the other order, the rejection would come first and the
    // unknown after it would contradict it.
    let (unknown, rejected) = outcomes_in_opposite_digest_order(
        &w,
        &call,
        (Outcome::Unknown, None, 10),
        (Outcome::Rejected, Some(Resolution::StatusLookup), 20),
    );
    assert!(unknown.digest() > rejected.digest());
    let mut records = minted(&w, &call);
    records.push(unknown);
    records.push(rejected);
    let rebuilt = run(&w, records, &Archive::of(&[call]), &registry());
    assert_eq!(
        rebuilt.reservations()[&user_key(1)][0].standing,
        Standing::Released
    );
    assert!(rebuilt.contradicted().is_empty());
}

#[test]
fn outcomes_made_at_one_time_give_one_result_whatever_the_order_they_were_read() {
    let w = World::new();
    let call = Call::new(1, 800, before(HOUR));
    let at = call.at.plus(Duration::from_secs(10));
    let unknown = w.outcome(&call, Outcome::Unknown, at);
    let confirmed = w.resolved(&call, Outcome::Committed, at, Resolution::StatusLookup);
    let archive = Archive::of(std::slice::from_ref(&call));

    let mut forward = minted(&w, &call);
    forward.push(unknown.clone());
    forward.push(confirmed.clone());
    let mut backward = minted(&w, &call);
    backward.push(confirmed);
    backward.push(unknown);

    let a = run(&w, forward, &archive, &registry());
    let b = run(&w, backward, &archive, &registry());
    assert_eq!(
        a, b,
        "ties are broken by the record digest, not by the order of reading"
    );
}

#[test]
fn two_agents_have_totals_of_their_own() {
    let w = World::new();
    let other = super::common::spiffe("agents", "reviewer");
    let reviewer = tatarus_core::BackendName::parse("reviewer").unwrap();
    let registry = RegistrySnapshot::new(
        vec![entry(3, &["pay.create"])],
        [
            (assistant(), assistant_entry()),
            (other.clone(), reviewer.clone()),
        ],
    )
    .unwrap();
    let mine = Call::new(1, 100, before(HOUR));
    let theirs = Call::new(2, 200, before(HOUR)).acting_as(other);
    let mut records = minted(&w, &mine);
    records.extend(minted(&w, &theirs));
    let rebuilt = run(
        &w,
        records,
        &Archive::of(&[mine.clone(), theirs.clone()]),
        &registry,
    );
    let under = |key: &tatarus_token::TotalKey| -> Vec<u64> {
        rebuilt.reservations()[key]
            .iter()
            .map(|r| r.amount)
            .collect()
    };
    assert_eq!(under(&agent_key()), vec![100]);
    assert_eq!(under(&super::common::agent_key_of(&reviewer)), vec![200]);
    assert_eq!(
        under(&user_key(1)),
        vec![100, 200],
        "the user's total holds both"
    );
}

// ---- The window -----------------------------------------------------------

/// A call whose mint is `age` before now.
fn minted_at_age(age: Duration) -> Call {
    // The mint is a second after the intent.
    Call::new(1, 500, before(age).minus(SECOND))
}

#[test]
fn a_reservation_exactly_one_window_old_no_longer_counts() {
    let w = World::new();
    let call = minted_at_age(WINDOW);
    let rebuilt = run(&w, minted(&w, &call), &Archive::of(&[call]), &registry());
    assert!(rebuilt.reservations().is_empty());
}

#[test]
fn a_reservation_ages_out_by_its_own_time_not_by_the_time_of_what_was_recorded_after_it() {
    // The call's latest record is newer than the window, so the call as a
    // whole is not skipped as old: the reservation's own age decides.
    let w = World::new();
    let later = before(WINDOW).plus(SECOND.saturating_mul(2));

    let at_the_boundary = minted_at_age(WINDOW);
    let mut records = minted(&w, &at_the_boundary);
    records.push(w.outcome(&at_the_boundary, Outcome::Committed, later));
    let rebuilt = run(&w, records, &Archive::of(&[at_the_boundary]), &registry());
    assert!(rebuilt.reservations().is_empty());

    let inside = minted_at_age(WINDOW.saturating_sub(Duration::from_millis(1)));
    let mut records = minted(&w, &inside);
    records.push(w.outcome(&inside, Outcome::Committed, later));
    let rebuilt = run(&w, records, &Archive::of(&[inside]), &registry());
    assert_eq!(rebuilt.reservations()[&user_key(1)].len(), 1);
}

#[test]
fn a_reservation_a_millisecond_inside_the_window_counts() {
    let w = World::new();
    let call = minted_at_age(WINDOW.saturating_sub(Duration::from_millis(1)));
    let rebuilt = run(&w, minted(&w, &call), &Archive::of(&[call]), &registry());
    assert_eq!(rebuilt.reservations()[&user_key(1)].len(), 1);
}

#[test]
fn a_reservation_stamped_after_now_counts() {
    let w = World::new();
    let call = Call::new(1, 500, NOW.plus(HOUR));
    let rebuilt = run(&w, minted(&w, &call), &Archive::of(&[call]), &registry());
    assert_eq!(rebuilt.reservations()[&user_key(1)].len(), 1);
}

#[test]
fn a_call_outside_the_window_is_not_looked_up_in_the_archive() {
    // An archive that cannot answer must not stop a rebuild that has nothing
    // to ask it.
    let w = World::new();
    let call = minted_at_age(WINDOW.saturating_mul(2));
    let archive = Archive::unavailable();
    let rebuilt = run(&w, minted(&w, &call), &archive, &registry());
    assert!(rebuilt.reservations().is_empty());
    assert!(rebuilt.held().is_empty());
}

#[test]
fn reservations_are_in_the_order_they_were_made() {
    let w = World::new();
    let late = Call::new(1, 100, before(HOUR));
    let early = Call::new(2, 200, before(HOUR.saturating_mul(5)));
    let middle = Call::new(3, 300, before(HOUR.saturating_mul(3)));
    let mut records = Vec::new();
    for call in [&late, &early, &middle] {
        records.extend(minted(&w, call));
    }
    let archive = Archive::of(&[late.clone(), early.clone(), middle.clone()]);
    let rebuilt = run(&w, records, &archive, &registry());
    let amounts: Vec<u64> = rebuilt.reservations()[&user_key(1)]
        .iter()
        .map(|r| r.amount)
        .collect();
    assert_eq!(amounts, vec![200, 300, 100]);
}

// ---- What holds a limit ---------------------------------------------------

fn held(rebuilt: &Rebuilt) -> Vec<HoldReason> {
    rebuilt
        .held()
        .get(&limit_id())
        .map(|reasons| reasons.iter().cloned().collect())
        .unwrap_or_default()
}

#[test]
fn a_request_the_archive_did_not_keep_holds_the_limit() {
    let w = World::new();
    let kept = Call::new(1, 100, before(HOUR));
    let lost = Call::new(2, 200, before(HOUR));
    let mut records = minted(&w, &kept);
    records.extend(minted(&w, &lost));
    let rebuilt = run(&w, records, &Archive::of(&[kept]), &registry());

    assert_eq!(
        held(&rebuilt),
        vec![HoldReason::RequestNotKept {
            operation: lost.operation()
        }]
    );
    assert!(
        rebuilt.served().is_empty(),
        "no high-impact call under the limit is served"
    );
    assert!(
        rebuilt.reservations().is_empty(),
        "a total that is known to be short is not offered"
    );
    assert!(rebuilt.held_all().is_empty());
}

#[test]
fn an_archive_that_answers_with_other_bytes_holds_the_limit_and_cannot_change_a_total() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let archive = Archive::lying();
    let rebuilt = run(&w, minted(&w, &call), &archive, &registry());
    assert_eq!(
        held(&rebuilt),
        vec![HoldReason::RequestDoesNotMatch {
            operation: call.operation()
        }]
    );
    assert!(rebuilt.reservations().is_empty());
}

#[test]
fn an_archive_that_cannot_answer_is_an_outage_and_rebuilds_nothing() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let archive = Archive::unavailable();
    let evidence = w.evidence(minted(&w, &call), NOW);
    assert_eq!(
        rebuild(&evidence, &registry(), &archive, NOW),
        Err(Unavailable)
    );
}

fn amount_fault(bytes: &str) -> AmountFault {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR)).with_request(bytes.as_bytes());
    let rebuilt = run(
        &w,
        minted(&w, &call),
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    let reasons = held(&rebuilt);
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    let HoldReason::AmountUnreadable { operation, fault } = &reasons[0] else {
        panic!("held for another reason: {:?}", reasons[0]);
    };
    assert_eq!(operation, &call.operation());
    *fault
}

#[test]
fn an_amount_that_cannot_be_read_holds_the_limit_and_says_why() {
    let no_amount = r#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"pay.create"}}"#;
    assert_eq!(amount_fault(no_amount), AmountFault::NoAmount);
    assert_eq!(
        amount_fault(&canonical_call(1, "pay.create", "0")),
        AmountFault::NotAnAmount
    );
    assert_eq!(
        amount_fault(&canonical_call(1, "pay.create", "\"5\"")),
        AmountFault::NotAnAmount
    );
    assert_eq!(
        amount_fault(&canonical_call(1, "pay.create", "-5")),
        AmountFault::NotAnAmount
    );
    assert_eq!(
        amount_fault(&canonical_call(1, "refund.create", "5")),
        AmountFault::NotThisTool
    );
    let spaced = r#"{"id":1, "jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amountMinor":5},"name":"pay.create"}}"#;
    assert_eq!(amount_fault(spaced), AmountFault::NotCanonical);
    let twice = r#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"AMOUNTMINOR":9,"amountMinor":5},"name":"pay.create"}}"#;
    assert_eq!(amount_fault(twice), AmountFault::Ambiguous);
}

#[test]
fn a_caller_the_snapshot_does_not_map_holds_the_limit() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let without_agents =
        RegistrySnapshot::new(vec![entry(3, &["pay.create"])], std::iter::empty()).unwrap();
    let rebuilt = run(
        &w,
        minted(&w, &call),
        &Archive::of(std::slice::from_ref(&call)),
        &without_agents,
    );
    assert_eq!(
        held(&rebuilt),
        vec![HoldReason::AgentUnknown {
            operation: call.operation()
        }]
    );
    assert!(rebuilt.reservations().is_empty());
}

#[test]
fn a_mint_that_is_not_for_the_call_its_intent_names_holds_the_limit() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let archive = Archive::of(std::slice::from_ref(&call));
    let mut other_tree = call.mint();
    other_tree.txn = super::common::txn(9);
    let mut other_user = call.mint();
    other_user.sub = user(9);
    let mut other_workload = call.mint();
    other_workload.actor = super::common::spiffe("agents", "intruder");
    let mut other_request = call.mint();
    other_request.request_digest = Some(super::common::digest(1));
    let mut no_request = call.mint();
    no_request.request_digest = None;

    for mint in [
        other_tree,
        other_user,
        other_workload,
        other_request,
        no_request,
    ] {
        let rebuilt = run(
            &w,
            vec![w.intent(&call), w.mint_of(mint.clone())],
            &archive,
            &registry(),
        );
        assert_eq!(
            held(&rebuilt),
            vec![HoldReason::RecordsDisagree {
                operation: call.operation()
            }],
            "{mint:?}"
        );
        assert!(rebuilt.reservations().is_empty());
    }
}

#[test]
fn a_hold_on_one_limit_leaves_another_limit_served() {
    let w = World::new();
    let pay = Call::new(1, 100, before(HOUR));
    let refund = Call::new(2, 200, before(HOUR)).tool("refund.create");
    let mut records = minted(&w, &pay);
    records.extend(minted(&w, &refund));
    // Only the refund's request is gone.
    let rebuilt = run(&w, records, &Archive::of(&[pay]), &registry_with_refunds());
    assert_eq!(rebuilt.served(), &only(&limit_id()));
    assert_eq!(
        rebuilt.held().keys().cloned().collect::<Vec<_>>(),
        vec![refund_limit_id()]
    );
    assert_eq!(rebuilt.reservations()[&user_key(1)].len(), 1);
    assert!(
        !rebuilt
            .reservations()
            .keys()
            .any(|k| k.limit == refund_limit_id()),
        "a held limit's reservations are dropped"
    );
}

fn assert_held_all(rebuilt: &Rebuilt, reason: &HoldReason) {
    assert!(
        rebuilt.held_all().contains(reason),
        "{:?}",
        rebuilt.held_all()
    );
    assert!(rebuilt.served().is_empty(), "no limit is served");
    assert!(rebuilt.reservations().is_empty());
}

#[test]
fn a_mint_with_no_intent_holds_every_limit() {
    let w = World::new();
    let ordinary = Call::new(1, 100, before(HOUR));
    let orphan = Call::new(2, 200, before(HOUR));
    let mut records = minted(&w, &ordinary);
    records.push(w.mint(&orphan));
    let archive = Archive::of(&[ordinary, orphan.clone()]);
    let rebuilt = run(&w, records, &archive, &registry_with_refunds());
    assert_held_all(
        &rebuilt,
        &HoldReason::RecordsWithoutIntent {
            operation: orphan.operation(),
        },
    );
}

#[test]
fn a_committed_outcome_with_no_intent_holds_every_limit() {
    let w = World::new();
    let orphan = Call::new(2, 200, before(HOUR));
    let records = vec![w.outcome(&orphan, Outcome::Committed, orphan.at.plus(SECOND))];
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&orphan)),
        &registry(),
    );
    assert_held_all(
        &rebuilt,
        &HoldReason::RecordsWithoutIntent {
            operation: orphan.operation(),
        },
    );
}

#[test]
fn a_rejected_outcome_with_no_intent_holds_nothing() {
    let w = World::new();
    let orphan = Call::new(2, 200, before(HOUR));
    let records = vec![w.outcome(&orphan, Outcome::Rejected, orphan.at.plus(SECOND))];
    let rebuilt = run(&w, records, &Archive::of(&[orphan]), &registry());
    assert!(rebuilt.held_all().is_empty(), "it cannot have spent");
    assert_eq!(rebuilt.served(), &only(&limit_id()));
}

#[test]
fn two_different_intents_for_one_operation_hold_every_limit() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let mut later = call.intent();
    later.time = later.time.plus(SECOND);
    let records = vec![w.intent(&call), w.intent_of(later), w.mint(&call)];
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_held_all(
        &rebuilt,
        &HoldReason::ConflictingRecords {
            operation: call.operation(),
        },
    );
}

#[test]
fn two_different_mints_for_one_operation_hold_every_limit() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let mut again = call.mint();
    again.jti = super::common::jti(999);
    let records = vec![w.intent(&call), w.mint(&call), w.mint_of(again)];
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_held_all(
        &rebuilt,
        &HoldReason::ConflictingRecords {
            operation: call.operation(),
        },
    );
}

#[test]
fn a_call_to_a_backend_the_snapshot_lacks_holds_every_limit() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let elsewhere = RegistrySnapshot::new(
        vec![tatarus_restore::EntryLimits {
            backend: tatarus_core::BackendName::parse("ledger").unwrap(),
            ..entry(3, &["pay.create"])
        }],
        [(assistant(), assistant_entry())],
    )
    .unwrap();
    let rebuilt = run(
        &w,
        minted(&w, &call),
        &Archive::of(std::slice::from_ref(&call)),
        &elsewhere,
    );
    assert_held_all(
        &rebuilt,
        &HoldReason::RegistryEntryMissing {
            operation: call.operation(),
            backend: super::common::backend(),
        },
    );
}

#[test]
fn a_call_decided_under_a_newer_entry_than_the_snapshot_holds_every_limit() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR)).decided_under(4);
    let rebuilt = run(
        &w,
        minted(&w, &call),
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_held_all(
        &rebuilt,
        &HoldReason::RegistryEntryOlder {
            operation: call.operation(),
            backend: super::common::backend(),
            have: 3,
            needed: 4,
        },
    );
}

#[test]
fn a_snapshot_at_the_version_of_the_decision_or_a_later_one_serves() {
    let w = World::new();
    for decided in [1, 2, 3] {
        let call = Call::new(1, 100, before(HOUR)).decided_under(decided);
        let rebuilt = run(&w, minted(&w, &call), &Archive::of(&[call]), &registry());
        assert!(rebuilt.held_all().is_empty(), "decided under {decided}");
        assert_eq!(rebuilt.served(), &only(&limit_id()));
    }
}

/// Version `version` of `payments`, whose limit sums `argument` and has done
/// since `unchanged_since`.
fn entry_summing(version: u64, unchanged_since: u64, argument: &str) -> RegistrySnapshot {
    let mut limits = EntryLimits {
        limits_unchanged_since: unchanged_since,
        ..entry(version, &["pay.create"])
    };
    limits.tools[0].argument = argument.to_owned();
    RegistrySnapshot::new(vec![limits], [(assistant(), assistant_entry())]).unwrap()
}

const TWO_AMOUNTS: &[u8] = br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amountMinor":5000,"feeMinor":10},"name":"pay.create"}}"#;

#[test]
fn a_call_decided_before_the_limits_last_changed_holds_the_limits_of_its_entry() {
    // Version 3 summed `amountMinor` and version 4 sums `feeMinor`. The call
    // was decided under version 3 and reserved 5,000; read under version 4's
    // argument it would reserve 10, and the total would be too low.
    let w = World::new();
    let call = Call::new(1, 5_000, before(HOUR))
        .decided_under(3)
        .with_request(TWO_AMOUNTS);
    let mut records = minted(&w, &call);
    records.push(w.outcome(&call, Outcome::Committed, call.at.plus(SECOND)));
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &entry_summing(4, 4, "feeMinor"),
    );
    assert_eq!(
        held(&rebuilt),
        vec![HoldReason::RegistryLimitsChanged {
            operation: call.operation(),
            backend: backend(),
            decided_under: 3,
            unchanged_since: 4,
        }]
    );
    assert!(rebuilt.served().is_empty());
    assert!(rebuilt.reservations().is_empty());
}

#[test]
fn a_call_decided_since_the_limits_last_changed_is_read_under_them() {
    let w = World::new();
    let call = Call::new(1, 5_000, before(HOUR))
        .decided_under(4)
        .with_request(TWO_AMOUNTS);
    let rebuilt = run(
        &w,
        minted(&w, &call),
        &Archive::of(std::slice::from_ref(&call)),
        &entry_summing(5, 4, "feeMinor"),
    );
    assert!(rebuilt.held().is_empty() && rebuilt.held_all().is_empty());
    assert_eq!(rebuilt.reservations()[&user_key(1)][0].amount, 10);
}

#[test]
fn an_entry_that_does_not_say_when_its_limits_changed_holds_every_older_call() {
    // `limits_unchanged_since: version` is the answer for a caller that does
    // not know: it is never wrong, only strict.
    let w = World::new();
    let call = Call::new(1, 5_000, before(HOUR)).decided_under(3);
    let rebuilt = run(
        &w,
        minted(&w, &call),
        &Archive::of(std::slice::from_ref(&call)),
        &entry_summing(4, 4, "amountMinor"),
    );
    assert_eq!(rebuilt.held().len(), 1);
    assert!(rebuilt.served().is_empty());
}

#[test]
fn an_entry_cannot_say_its_limits_are_unchanged_since_a_version_it_has_not_reached() {
    let limits = EntryLimits {
        limits_unchanged_since: 5,
        ..entry(4, &["pay.create"])
    };
    assert_eq!(
        RegistrySnapshot::new(vec![limits], []),
        Err(SnapshotError::LimitsChangeAfterVersion(backend()))
    );
}

#[test]
fn a_call_that_could_not_have_spent_does_not_look_up_the_registry() {
    // An intent that was never minted, to a backend the snapshot has not
    // heard of, spent nothing and holds nothing.
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR)).decided_under(99);
    let rebuilt = run(
        &w,
        vec![w.intent(&call)],
        &Archive::of(&[call]),
        &registry(),
    );
    assert!(rebuilt.held_all().is_empty());
    assert_eq!(rebuilt.served(), &only(&limit_id()));
}

#[test]
fn records_older_than_every_window_hold_nothing_whatever_is_wrong_with_them() {
    let w = World::new();
    let age = WINDOW.saturating_mul(2);
    // A mint with no intent, and two intents for one operation: either would
    // hold every limit if it could still count.
    let orphan = Call::new(1, 100, before(age));
    let doubled = Call::new(2, 100, before(age));
    let mut again = doubled.intent();
    again.time = again.time.plus(SECOND);
    let records = vec![
        w.mint(&orphan),
        w.intent(&doubled),
        w.intent_of(again),
        w.mint(&doubled),
    ];
    let rebuilt = run(&w, records, &Archive::default(), &registry());
    assert!(rebuilt.held_all().is_empty(), "{:?}", rebuilt.held_all());
    assert!(rebuilt.held().is_empty());
    assert_eq!(rebuilt.served(), &only(&limit_id()));
}

#[test]
fn an_orphan_mint_holds_every_limit_until_the_longest_window_has_passed_since_it() {
    let w = World::new();
    let hold = |age: Duration| {
        let call = minted_at_age(age);
        let rebuilt = run(&w, vec![w.mint(&call)], &Archive::default(), &registry());
        rebuilt.held_all().len()
    };
    assert_eq!(hold(WINDOW), 0, "exactly one window old");
    assert_eq!(hold(WINDOW.saturating_sub(Duration::from_millis(1))), 1);
}

#[test]
fn the_longest_window_of_the_snapshot_decides_when_an_orphan_stops_mattering() {
    // One limit of an hour and one of a day: a mint three hours old with no
    // intent could still be under the day's.
    let w = World::new();
    let mut both = entry(3, &["pay.create"]);
    both.tools.push(tatarus_restore::ToolLimitSpec {
        tool: tatarus_core::ToolName::parse("refund.create").unwrap(),
        argument: "amountMinor".to_owned(),
        ceiling: 100,
        window: HOUR,
    });
    let registry = RegistrySnapshot::new(vec![both], [(assistant(), assistant_entry())]).unwrap();
    let orphan = minted_at_age(HOUR.saturating_mul(3));
    let rebuilt = run(&w, vec![w.mint(&orphan)], &Archive::default(), &registry);
    assert_eq!(rebuilt.held_all().len(), 1);

    // A snapshot whose only window is an hour has nothing left to protect.
    let mut short = entry(3, &[]);
    short.tools.push(tatarus_restore::ToolLimitSpec {
        tool: tatarus_core::ToolName::parse("refund.create").unwrap(),
        argument: "amountMinor".to_owned(),
        ceiling: 100,
        window: HOUR,
    });
    let registry = RegistrySnapshot::new(vec![short], [(assistant(), assistant_entry())]).unwrap();
    let rebuilt = run(&w, vec![w.mint(&orphan)], &Archive::default(), &registry);
    assert!(rebuilt.held_all().is_empty());
}

// ---- Coverage -------------------------------------------------------------

fn run_covering(from: UnixMillis, through: UnixMillis, registry: &RegistrySnapshot) -> Rebuilt {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let (sorted, refused) = w.sort(minted(&w, &call));
    assert!(refused.is_empty());
    let evidence = Evidence::from_verified(&sorted, Coverage::new(from, through).unwrap());
    rebuild(&evidence, registry, &Archive::of(&[call]), NOW).unwrap()
}

#[test]
fn the_windows_are_read_at_the_end_of_the_coverage_when_that_is_before_now() {
    // Records read six hours before the rebuild say nothing of the six hours
    // since. A total read at the later time would be a guess.
    let w = World::new();
    let call = Call::new(1, 9_000, before(HOUR));
    let through = before(HOUR.saturating_mul(6));
    let evidence = w.evidence(minted(&w, &call), through);
    let rebuilt = rebuild(
        &evidence,
        &registry(),
        &Archive::of(std::slice::from_ref(&call)),
        NOW,
    )
    .unwrap();
    assert_eq!(rebuilt.as_of(), through, "as old as the records are");
}

#[test]
fn a_now_far_ahead_of_the_records_cannot_age_a_reservation_out() {
    // A clock fault, or a caller that passes a wrong time, must not empty
    // every total before the archive is even asked.
    let w = World::new();
    let call = Call::new(1, 9_000, before(HOUR));
    let evidence = w.evidence(minted(&w, &call), NOW);
    let three_days = HOUR.saturating_mul(72);
    let rebuilt = rebuild(
        &evidence,
        &registry(),
        &Archive::of(std::slice::from_ref(&call)),
        NOW.plus(three_days),
    )
    .unwrap();
    assert_eq!(rebuilt.as_of(), NOW);
    assert!(rebuilt.held().is_empty() && rebuilt.held_all().is_empty());
    let kept = &rebuilt.reservations()[&user_key(1)];
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].amount, 9_000);
}

#[test]
fn a_now_before_the_end_of_the_coverage_is_the_time_the_windows_are_read_at() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let evidence = w.evidence(minted(&w, &call), NOW);
    let earlier = NOW.minus(Duration::from_secs(30));
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[call]), earlier).unwrap();
    assert_eq!(rebuilt.as_of(), earlier);
}

#[test]
fn records_that_start_where_the_window_starts_are_enough() {
    let rebuilt = run_covering(before(WINDOW), NOW, &registry());
    assert!(rebuilt.held().is_empty());
    assert_eq!(rebuilt.served(), &only(&limit_id()));
}

#[test]
fn records_that_start_a_millisecond_inside_the_window_hold_the_limit() {
    let from = before(WINDOW).plus(Duration::from_millis(1));
    let rebuilt = run_covering(from, NOW, &registry());
    assert_eq!(
        held(&rebuilt),
        vec![HoldReason::CoverageStartsTooLate {
            covered_from: from,
            needed_from: before(WINDOW),
        }]
    );
    assert!(rebuilt.served().is_empty());
    assert!(rebuilt.reservations().is_empty());
}

#[test]
fn coverage_is_checked_against_the_window_of_each_limit() {
    // Records that reach back three hours cover a one-hour limit and not a
    // one-day one.
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let (sorted, _) = w.sort(minted(&w, &call));
    let evidence = Evidence::from_verified(
        &sorted,
        Coverage::new(before(HOUR.saturating_mul(3)), NOW).unwrap(),
    );
    let mut both = entry(3, &["pay.create"]);
    both.tools.push(tatarus_restore::ToolLimitSpec {
        tool: tatarus_core::ToolName::parse("refund.create").unwrap(),
        argument: "amountMinor".to_owned(),
        ceiling: 100,
        window: HOUR,
    });
    let registry = RegistrySnapshot::new(vec![both], [(assistant(), assistant_entry())]).unwrap();
    let rebuilt = rebuild(&evidence, &registry, &Archive::of(&[call]), NOW).unwrap();
    assert_eq!(rebuilt.served(), &only(&refund_limit_id()));
    assert_eq!(
        rebuilt.held().keys().cloned().collect::<Vec<_>>(),
        vec![limit_id()]
    );
}

// ---- Records that were refused --------------------------------------------

#[test]
fn a_forged_mint_adds_nothing_to_a_total() {
    let w = World::new();
    let real = Call::new(1, 100, before(HOUR));
    let forged = Call::new(2, 9_000, before(HOUR));
    let mut records = minted(&w, &real);
    records.push(w.intent(&forged));
    records.push(w.forged_mint(&forged));
    let (sorted, refused) = w.sort(records);
    assert_eq!(
        refused.len(),
        1,
        "the reader refuses the mint: its writer has no grant"
    );
    let evidence = Evidence::from_verified(&sorted, super::common::covering(NOW));
    let archive = Archive::of(&[real.clone(), forged]);
    let rebuilt = rebuild(&evidence, &registry(), &archive, NOW).unwrap();
    let amounts: Vec<u64> = rebuilt.reservations()[&user_key(1)]
        .iter()
        .map(|r| r.amount)
        .collect();
    assert_eq!(amounts, vec![100]);
}

#[test]
fn a_forged_intent_adds_nothing_and_holds_nothing_for_a_call_that_was_minted() {
    let w = World::new();
    let real = Call::new(1, 100, before(HOUR));
    let forged = Call::new(2, 9_000, before(HOUR));
    let mut records = minted(&w, &real);
    records.push(w.forged_intent(&forged));
    let (sorted, refused) = w.sort(records);
    assert_eq!(refused.len(), 1);
    let evidence = Evidence::from_verified(&sorted, super::common::covering(NOW));
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[real, forged]), NOW).unwrap();
    assert_eq!(rebuilt.reservations()[&user_key(1)].len(), 1);
    assert!(rebuilt.held_all().is_empty());
}

#[test]
fn a_forged_outcome_cannot_release_a_reservation() {
    let w = World::new();
    let call = Call::new(1, 4_000, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.forged_outcome(
        &call,
        Outcome::Rejected,
        call.at.plus(Duration::from_secs(5)),
    ));
    let (sorted, refused) = w.sort(records);
    assert_eq!(refused.len(), 1);
    let evidence = Evidence::from_verified(&sorted, super::common::covering(NOW));
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[call]), NOW).unwrap();
    assert_eq!(
        rebuilt.reservations()[&user_key(1)][0].standing,
        Standing::Reserved
    );
}

// ---- An outcome from a writer that may not say how the call ended ---------

/// What the Receipt WAL's own reconciliation finds in `records`, as kinds.
fn wal_findings(w: &World, records: &[VerifiedRecord]) -> Vec<FindingKind> {
    let (sorted, refused) = w.sort(records.to_vec());
    assert!(refused.is_empty(), "a writer has no grant: {refused:?}");
    reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &sorted.mints,
        &sorted.approval_uses,
        &ReceiptSummary::default(),
        &[],
        NOW,
    )
    .into_iter()
    .map(|finding| finding.kind)
    .collect()
}

fn operation_set(call: &Call) -> BTreeSet<tatarus_core::OperationId> {
    BTreeSet::from([call.operation()])
}

#[test]
fn an_outcome_from_another_instance_of_the_engine_cannot_release_a_call_in_flight() {
    let w = World::new();
    let call = Call::new(1, 9_000, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.outcome_by_other_instance(
        &call,
        Outcome::NotSent,
        call.at.plus(SECOND.saturating_mul(2)),
    ));
    // The Receipt WAL refuses the same outcome: it closes no intent.
    assert!(wal_findings(&w, &records).contains(&FindingKind::OutcomeNodeDisagreement));

    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    let kept = &rebuilt.reservations()[&user_key(1)];
    assert_eq!(kept[0].standing, Standing::Reserved);
    assert_eq!(rebuilt.contradicted(), &operation_set(&call));
    assert!(rebuilt.held().is_empty() && rebuilt.held_all().is_empty());
    let user = tatarus_token::Total {
        key: user_key(1),
        version: tatarus_token::Version(1),
        reservations: kept.clone(),
    };
    assert_eq!(
        super::common::user_limit().running_total(&user, NOW),
        Some(9_000)
    );
}

#[test]
fn an_unknown_call_that_another_instance_rejects_still_counts() {
    let w = World::new();
    let call = Call::new(1, 9_000, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.outcome(
        &call,
        Outcome::Unknown,
        call.at.plus(SECOND.saturating_mul(2)),
    ));
    records.push(w.outcome_by_other_instance(
        &call,
        Outcome::Rejected,
        call.at.plus(SECOND.saturating_mul(3)),
    ));
    assert!(wal_findings(&w, &records).contains(&FindingKind::OutcomeNodeDisagreement));

    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_eq!(
        rebuilt.reservations()[&user_key(1)][0].standing,
        Standing::Unknown
    );
    assert_eq!(rebuilt.contradicted(), &operation_set(&call));
}

#[test]
fn a_release_the_dispatching_instance_wrote_counts_again_when_another_instance_also_writes_one() {
    // The foreign record should not exist at all, so it is reported and the
    // call counts; whether it agrees with the dispatcher does not matter.
    let w = World::new();
    let call = Call::new(1, 9_000, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.outcome(
        &call,
        Outcome::NotSent,
        call.at.plus(SECOND.saturating_mul(2)),
    ));
    let rebuilt = run(
        &w,
        records.clone(),
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_eq!(
        rebuilt.reservations()[&user_key(1)][0].standing,
        Standing::Released,
        "the dispatching instance's own release stands"
    );
    records.push(w.outcome_by_other_instance(
        &call,
        Outcome::NotSent,
        call.at.plus(SECOND.saturating_mul(3)),
    ));
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_eq!(
        rebuilt.reservations()[&user_key(1)][0].standing,
        Standing::Unknown
    );
    assert_eq!(rebuilt.contradicted(), &operation_set(&call));
}

#[test]
fn a_persons_decision_on_an_unknown_outcome_resolves_it() {
    let w = World::new();
    let call = Call::new(1, 800, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.outcome(
        &call,
        Outcome::Unknown,
        call.at.plus(SECOND.saturating_mul(2)),
    ));
    records.push(w.resolved(
        &call,
        Outcome::Rejected,
        call.at.plus(SECOND.saturating_mul(30)),
        Resolution::Person,
    ));
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_eq!(
        rebuilt.reservations()[&user_key(1)][0].standing,
        Standing::Released
    );
    assert!(rebuilt.contradicted().is_empty());
}

#[test]
fn a_persons_decision_may_stand_alone_when_the_dispatching_instance_recorded_no_outcome() {
    // The instance that dispatched the call is gone: it never recorded how
    // the dispatch ended, and a person decides. The Receipt WAL accepts that.
    let w = World::new();
    let call = Call::new(1, 800, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.resolved(
        &call,
        Outcome::Rejected,
        call.at.plus(SECOND.saturating_mul(30)),
        Resolution::Person,
    ));
    assert!(!wal_findings(&w, &records).contains(&FindingKind::ResolutionWithoutUnknown));
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_eq!(
        rebuilt.reservations()[&user_key(1)][0].standing,
        Standing::Released
    );
    assert!(rebuilt.contradicted().is_empty());
}

#[test]
fn a_persons_decision_cannot_release_a_call_the_engine_says_was_committed() {
    // The Receipt WAL reports it as a resolution without an unknown outcome.
    let w = World::new();
    let call = Call::new(1, 800, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.outcome(
        &call,
        Outcome::Committed,
        call.at.plus(SECOND.saturating_mul(2)),
    ));
    records.push(w.resolved(
        &call,
        Outcome::Rejected,
        call.at.plus(SECOND.saturating_mul(30)),
        Resolution::Person,
    ));
    assert!(wal_findings(&w, &records).contains(&FindingKind::ResolutionWithoutUnknown));
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert_eq!(
        rebuilt.reservations()[&user_key(1)][0].standing,
        Standing::Committed
    );
    assert_eq!(rebuilt.contradicted(), &operation_set(&call));
}

#[test]
fn the_same_record_read_from_two_replicas_is_one_record() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let mut records = minted(&w, &call);
    records.extend(minted(&w, &call));
    let evidence = w.evidence(records, NOW);
    assert!(
        evidence.conflicts().is_empty(),
        "{:?}",
        evidence.conflicts()
    );
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[call]), NOW).unwrap();
    assert_eq!(rebuilt.reservations()[&user_key(1)].len(), 1);
    assert!(rebuilt.held_all().is_empty());
}

#[test]
fn an_outcome_read_from_two_replicas_is_one_outcome() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let outcome = w.outcome(
        &call,
        Outcome::Unknown,
        call.at.plus(SECOND.saturating_mul(2)),
    );
    let mut records = minted(&w, &call);
    records.push(outcome.clone());
    records.push(outcome);
    let rebuilt = run(
        &w,
        records,
        &Archive::of(std::slice::from_ref(&call)),
        &registry(),
    );
    assert!(rebuilt.contradicted().is_empty());
    assert_eq!(
        rebuilt.reservations()[&user_key(1)],
        vec![call.reservation(Standing::Unknown)]
    );
}

// ---- The Registry snapshot ------------------------------------------------

fn pay_create() -> ToolName {
    ToolName::parse("pay.create").unwrap()
}

#[test]
fn a_snapshot_names_each_backend_once() {
    let twice = RegistrySnapshot::new(
        vec![entry(3, &["pay.create"]), entry(4, &["refund.create"])],
        [(assistant(), assistant_entry())],
    );
    assert_eq!(twice, Err(SnapshotError::DuplicateBackend(backend())));

    let mut other = entry(4, &["refund.create"]);
    other.backend = BackendName::parse("ledger").unwrap();
    assert!(
        RegistrySnapshot::new(vec![entry(3, &["pay.create"]), other], []).is_ok(),
        "two backends are two entries"
    );
}

#[test]
fn a_snapshot_has_one_limit_for_a_tool() {
    let mut twice = entry(3, &["pay.create", "refund.create"]);
    twice.tools.push(spec("pay.create"));
    assert_eq!(
        RegistrySnapshot::new(vec![twice], []),
        Err(SnapshotError::DuplicateTool {
            backend: backend(),
            tool: pay_create(),
        })
    );
    assert!(
        RegistrySnapshot::new(vec![entry(3, &["pay.create", "refund.create"])], []).is_ok(),
        "two tools are two limits"
    );
}

#[test]
fn a_limit_with_no_window_is_refused() {
    // A reservation would never count under it, so every total would read
    // zero.
    let mut empty = entry(3, &["pay.create"]);
    empty.tools[0].window = Duration::ZERO;
    assert_eq!(
        RegistrySnapshot::new(vec![empty], []),
        Err(SnapshotError::InvalidLimit {
            backend: backend(),
            tool: pay_create(),
        })
    );
}

#[test]
fn a_workload_is_one_registry_entry() {
    let other = BackendName::parse("ledger").unwrap();
    let twice = RegistrySnapshot::new(
        vec![entry(3, &["pay.create"])],
        [(assistant(), assistant_entry()), (assistant(), other)],
    );
    assert_eq!(twice, Err(SnapshotError::DuplicateAgent(assistant())));
}

#[test]
fn the_user_charged_is_the_one_the_intent_names() {
    // The holder of a user total is the intent's subject, and no snapshot has
    // a say in it.
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR)).by(5);
    let rebuilt = run(&w, minted(&w, &call), &Archive::of(&[call]), &registry());
    assert!(rebuilt.reservations().contains_key(&user_key(5)));
    assert!(!rebuilt.reservations().contains_key(&user_key(1)));
}
