//! Deep-path capacity (`INS-198..207`): reservation by reason, reserved
//! concurrency per tenant with reclaim, weighted sharing of spare capacity,
//! admission control and the `audit_pending` share.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::UnixMillis;
use tatarus_inspection::capacity::{
    DEFAULT_MAX_AUDIT_RUNTIME, MAX_CAPACITY_TENANT_BYTES, RefuseCause, ShedCause,
};
use tatarus_inspection::{
    Admission, AuditId, AuditPhase, AuditReason, CapacityConfig, CapacityConfigError,
    CapacityError, CapacityEvent, DEFAULT_HOLD_DEADLINE, DEFAULT_INLINE_DEADLINE,
    DEFAULT_PENDING_TICKET_TTL, DeepPathCapacity, DeepPathMode, EscalationTrigger,
    InspectionAction, PerReason, Submitted, TenantAuditStats, TenantShare, handle_deep_path_outage,
    handle_inline_timeout_or_shed,
};

use AuditReason::{HighImpact, TaintedTree, UncertainBand};
use DeepPathMode::{Hold, Inline};

const T0: UnixMillis = UnixMillis(1_000_000);

fn after(ms: u64) -> UnixMillis {
    T0.plus(Duration::from_millis(ms))
}

const fn share(
    high_impact: u32,
    tainted_tree: u32,
    uncertain_band: u32,
    weight: u16,
) -> TenantShare {
    TenantShare {
        reserved: PerReason {
            high_impact,
            tainted_tree,
            uncertain_band,
        },
        weight,
    }
}

fn config(total_slots: u32, expected_ms: u64, tenants: &[(&str, TenantShare)]) -> CapacityConfig {
    let mut config = CapacityConfig::new(total_slots, Duration::from_millis(expected_ms));
    for (name, share) in tenants {
        config.tenants.insert((*name).to_owned(), *share);
    }
    config
}

fn capacity(
    total_slots: u32,
    expected_ms: u64,
    tenants: &[(&str, TenantShare)],
) -> DeepPathCapacity {
    DeepPathCapacity::new(config(total_slots, expected_ms, tenants)).unwrap()
}

/// The id of an audit that was told to run at once, with what the
/// submission did to other audits.
fn ran(submitted: Submitted) -> (AuditId, Vec<CapacityEvent>) {
    let Admission::Run(id) = submitted.admission else {
        panic!("expected the audit to run at once, got {submitted:?}");
    };
    (id, submitted.events)
}

fn waits(submitted: Submitted) -> AuditId {
    let Admission::Wait(id) = submitted.admission else {
        panic!("expected the audit to wait, got {submitted:?}");
    };
    id
}

fn run_now(cap: &mut DeepPathCapacity, tenant: &str, reason: AuditReason) -> AuditId {
    let (id, events) = ran(cap.submit(T0, tenant, reason, Inline));
    assert!(
        events.is_empty(),
        "nothing else should be disturbed: {events:?}"
    );
    id
}

fn started(events: &[CapacityEvent]) -> Vec<AuditId> {
    events
        .iter()
        .filter_map(|event| {
            if let CapacityEvent::Start(id) = event {
                Some(*id)
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn a_reserved_high_impact_audit_starts_at_once_when_lower_reasons_hold_every_slot() {
    // INS-198. Tenant `pay` is guaranteed two high-impact audits. `noisy` has
    // no reservation and has taken every slot with lower reasons.
    let mut cap = capacity(4, 500, &[("pay", share(2, 0, 0, 1))]);
    let tainted_1 = run_now(&mut cap, "noisy", TaintedTree);
    let uncertain_1 = run_now(&mut cap, "noisy", UncertainBand);
    let tainted_2 = run_now(&mut cap, "noisy", TaintedTree);
    let uncertain_2 = run_now(&mut cap, "noisy", UncertainBand);
    assert_eq!(cap.in_flight(), 4);

    // Each reserved audit starts at once. The slot comes from the uncertain
    // band, the audit started last first, and the tainted audits keep theirs.
    let (_, events) = ran(cap.submit(T0, "pay", HighImpact, Hold));
    assert_eq!(events, [CapacityEvent::Preempted(uncertain_2)]);
    let (_, events) = ran(cap.submit(T0, "pay", HighImpact, Hold));
    assert_eq!(events, [CapacityEvent::Preempted(uncertain_1)]);
    assert_eq!(cap.phase(tainted_1), Some(AuditPhase::Running));
    assert_eq!(cap.phase(tainted_2), Some(AuditPhase::Running));
    assert_eq!(cap.phase(uncertain_1), Some(AuditPhase::Queued));

    // A third is beyond the reservation: it waits and takes nobody's slot.
    let third = cap.submit(T0, "pay", HighImpact, Hold);
    assert!(third.events.is_empty());
    let third = waits(third);

    // A tainted audit queued after the two uncertain ones goes before them.
    let tainted_3 = waits(cap.submit(T0, "noisy", TaintedTree, Inline));

    // `noisy` has had four spare starts and `pay` none, so the next spare
    // slot is `pay`'s. The one after is `noisy`'s, and its tainted audit
    // takes it ahead of the older uncertain ones.
    let freed = cap.complete(T0, tainted_1).unwrap();
    assert_eq!(freed.events, [CapacityEvent::Start(third)]);
    let freed = cap.complete(T0, tainted_2).unwrap();
    assert_eq!(freed.events, [CapacityEvent::Start(tainted_3)]);
}

#[test]
fn a_slot_is_reclaimed_from_the_lowest_reason_first_and_a_high_impact_borrower_is_queued_not_shed()
{
    let mut cap = capacity(3, 500, &[("owner", share(3, 0, 0, 1))]);
    let (high, _) = ran(cap.submit(T0, "guest", HighImpact, Hold));
    let (tainted, _) = ran(cap.submit(T0, "guest", TaintedTree, Inline));
    let (uncertain, _) = ran(cap.submit(T0, "guest", UncertainBand, Inline));

    let mut reclaimed = Vec::new();
    for _ in 0..3 {
        let (_, events) = ran(cap.submit(T0, "owner", HighImpact, Hold));
        reclaimed.extend(events);
    }
    assert_eq!(
        reclaimed,
        [
            CapacityEvent::Preempted(uncertain),
            CapacityEvent::Preempted(tainted),
            CapacityEvent::Preempted(high),
        ]
    );
    // The borrower's high-impact audit lost its slot and is still owed a
    // verdict: it is queued, and nothing of the guest's was shed.
    assert_eq!(cap.phase(high), Some(AuditPhase::Queued));
    let guest = cap.stats("guest").unwrap();
    assert_eq!(guest.shed, PerReason::default());
    assert_eq!(guest.preempted, 3);
}

#[test]
fn a_full_queue_sheds_the_tenants_lower_reasons_and_never_a_high_impact_audit() {
    // INS-199. One slot, and room for two queued audits per tenant.
    let mut config = config(1, 500, &[]);
    config.max_queued_per_tenant = 2;
    let mut cap = DeepPathCapacity::new(config).unwrap();
    let _running = run_now(&mut cap, "t", UncertainBand);
    let uncertain = waits(cap.submit(T0, "t", UncertainBand, Inline));
    let tainted = waits(cap.submit(T0, "t", TaintedTree, Inline));

    // An audit of the lowest reason finds nothing lower to displace: it is
    // the one that is shed.
    let turned = cap.submit(T0, "t", UncertainBand, Inline);
    assert_eq!(turned.admission, Admission::Shed(ShedCause::QueueFull));
    assert!(turned.events.is_empty());

    // A high-impact audit displaces the uncertain one, then the tainted one.
    let first = cap.submit(T0, "t", HighImpact, Hold);
    assert_eq!(
        first.events,
        [CapacityEvent::Shed {
            id: uncertain,
            cause: ShedCause::QueueFull
        }]
    );
    let _first = waits(first);
    let second = cap.submit(T0, "t", HighImpact, Hold);
    assert_eq!(
        second.events,
        [CapacityEvent::Shed {
            id: tainted,
            cause: ShedCause::QueueFull
        }]
    );
    let _second = waits(second);
    assert_eq!(cap.phase(uncertain), None);
    assert_eq!(cap.phase(tainted), None);

    // With only high-impact audits queued there is nothing to shed. The new
    // one is refused, which is an outage to its caller and never a pass.
    let third = cap.submit(T0, "t", HighImpact, Hold);
    assert_eq!(third.admission, Admission::Refused(RefuseCause::QueueFull));
    assert!(third.events.is_empty());
    assert_eq!(cap.tenant_queued("t").high_impact, 2);

    let stats = cap.stats("t").unwrap();
    assert_eq!(
        stats.shed,
        PerReason {
            high_impact: 0,
            tainted_tree: 1,
            uncertain_band: 2
        }
    );
    assert_eq!(stats.refused, 1);
}

#[test]
fn an_audit_whose_caller_was_promised_a_verdict_is_not_displaced() {
    // One slot, one queued audit per tenant, and an audit time that makes
    // every queued hold call pending at once.
    let mut config = config(1, 1_500, &[]);
    config.max_queued_per_tenant = 1;
    let mut cap = DeepPathCapacity::new(config).unwrap();
    let _running = run_now(&mut cap, "t", UncertainBand);
    let promised = cap.submit(T0, "t", UncertainBand, Hold);
    let Admission::PendingNow(promised) = promised.admission else {
        panic!("expected a pending ticket at once, got {promised:?}");
    };

    // Its caller holds a ticket that this audit resolves, so a high-impact
    // audit does not push it out. The new one is refused.
    let turned = cap.submit(T0, "t", HighImpact, Hold);
    assert_eq!(turned.admission, Admission::Refused(RefuseCause::QueueFull));
    assert!(turned.events.is_empty());
    assert_eq!(cap.phase(promised), Some(AuditPhase::Queued));
}

#[test]
fn one_tenant_cannot_spend_another_tenants_place_in_the_queue() {
    let mut config = config(1, 500, &[]);
    config.max_queued = 1;
    let mut cap = DeepPathCapacity::new(config).unwrap();
    let _running = run_now(&mut cap, "x", UncertainBand);
    let theirs = waits(cap.submit(T0, "x", UncertainBand, Inline));

    // The queue of all tenants is full. `y` has nothing queued to give up,
    // and `x`'s uncertain audit is not `y`'s to shed.
    let turned = cap.submit(T0, "y", HighImpact, Hold);
    assert_eq!(turned.admission, Admission::Refused(RefuseCause::QueueFull));
    assert!(turned.events.is_empty());
    assert_eq!(cap.phase(theirs), Some(AuditPhase::Queued));
    assert_eq!(
        cap.submit(T0, "y", TaintedTree, Inline).admission,
        Admission::Shed(ShedCause::QueueFull)
    );
}

#[test]
fn a_slot_is_reclaimed_from_the_tenant_that_borrowed_most_for_its_weight() {
    // `big` holds three borrowed slots at weight 4 and `small` one at weight
    // 1: for its weight `small` holds more, so its slot goes back first.
    let mut cap = capacity(
        4,
        500,
        &[
            ("owner", share(2, 0, 0, 1)),
            ("big", share(0, 0, 0, 4)),
            ("small", share(0, 0, 0, 1)),
        ],
    );
    let big: Vec<AuditId> = (0..3)
        .map(|_| run_now(&mut cap, "big", UncertainBand))
        .collect();
    let small = run_now(&mut cap, "small", UncertainBand);

    let (_, events) = ran(cap.submit(T0, "owner", HighImpact, Hold));
    assert_eq!(events, [CapacityEvent::Preempted(small)]);
    // Now only `big` borrows: its audit started last gives way.
    let (_, events) = ran(cap.submit(T0, "owner", HighImpact, Hold));
    assert_eq!(events, [CapacityEvent::Preempted(big[2])]);
}

#[test]
fn what_a_caller_does_with_a_shed_audit_taints_the_tree_and_a_refusal_is_never_a_pass() {
    // INS-200 and INS-186: the two outcomes this module hands back map onto
    // the crate's restrict-only outcomes. A shed item continues with the
    // tree tainted. A refused high-impact audit is held for approval or
    // answered 503.
    let shed = handle_inline_timeout_or_shed();
    assert_eq!(shed.action, InspectionAction::TaintOnly);
    assert!(shed.taint_delta.untrusted_content);
    for (approver, queue_has_room) in [(true, true), (true, false), (false, false)] {
        let refused = handle_deep_path_outage(true, approver, queue_has_room);
        assert!(matches!(
            refused.action,
            InspectionAction::RequireApproval | InspectionAction::Block
        ));
    }
}

#[test]
fn every_reserved_audit_of_a_tenant_starts_at_once_while_another_tenant_saturates_the_service() {
    // INS-202 and INS-203.
    let mut cap = capacity(6, 500, &[("b", share(2, 1, 1, 1))]);
    let burst: Vec<AuditId> = (0..6)
        .map(|_| ran(cap.submit(T0, "a", HighImpact, Hold)).0)
        .collect();
    // While `b` is idle, `a` runs on `b`'s reservation.
    assert_eq!(cap.tenant_in_flight("a").high_impact, 6);

    for reason in [HighImpact, HighImpact, TaintedTree, UncertainBand] {
        let (_, events) = ran(cap.submit(T0, "b", reason, Inline));
        assert!(
            matches!(events.as_slice(), [CapacityEvent::Preempted(id)] if burst.contains(id)),
            "{reason:?} should start at once on a reclaimed slot: {events:?}"
        );
    }
    // `a` has fallen back to what is not reserved, and its four audits wait.
    assert_eq!(cap.tenant_in_flight("a").high_impact, 2);
    assert_eq!(cap.tenant_queued("a").high_impact, 4);
    assert_eq!(
        cap.tenant_in_flight("b"),
        PerReason {
            high_impact: 2,
            tainted_tree: 1,
            uncertain_band: 1
        }
    );

    // Beyond its reservation `b` waits like anyone else.
    let extra = cap.submit(T0, "b", HighImpact, Hold);
    assert!(extra.events.is_empty());
    assert!(matches!(
        extra.admission,
        Admission::Wait(_) | Admission::PendingNow(_)
    ));
}

#[test]
fn a_reclaimed_slot_is_lent_again_when_its_owner_is_done_with_it() {
    // INS-203.
    let mut cap = capacity(1, 500, &[("owner", share(1, 0, 0, 1))]);
    let (guest, _) = ran(cap.submit(T0, "guest", TaintedTree, Hold));
    let (owner, events) = ran(cap.submit(T0, "owner", HighImpact, Hold));
    assert_eq!(events, [CapacityEvent::Preempted(guest)]);

    let freed = cap.complete(after(300), owner).unwrap();
    assert_eq!(freed.events, [CapacityEvent::Start(guest)]);
    assert_eq!(cap.phase(guest), Some(AuditPhase::Running));
    let stats = cap.stats("guest").unwrap();
    assert_eq!((stats.started, stats.preempted), (2, 1));
    assert_eq!(cap.complete(after(600), guest).unwrap().events, []);
    assert_eq!(cap.stats("guest").unwrap().completed, 1);
}

#[test]
fn spare_capacity_is_shared_in_the_ratio_of_the_weights() {
    // INS-204. One spare slot, two tenants that always have audits waiting,
    // weights 1 and 3.
    let mut cap = capacity(
        1,
        500,
        &[("light", share(0, 0, 0, 1)), ("heavy", share(0, 0, 0, 3))],
    );
    let mut owner: BTreeMap<AuditId, &str> = BTreeMap::new();
    let (mut running, _) = ran(cap.submit(T0, "light", UncertainBand, Hold));
    let mut starts: BTreeMap<&str, u32> = BTreeMap::new();
    for _ in 0..400 {
        for tenant in ["light", "heavy"] {
            while cap.tenant_queued(tenant).uncertain_band < 2 {
                let submitted = cap.submit(T0, tenant, UncertainBand, Hold);
                let (Admission::Wait(id) | Admission::PendingNow(id)) = submitted.admission else {
                    panic!("a queue with room must take the audit: {submitted:?}");
                };
                owner.insert(id, tenant);
            }
        }
        let freed = cap.complete(T0, running).unwrap();
        let next = started(&freed.events);
        assert_eq!(next.len(), 1, "one slot, one start");
        running = next[0];
        *starts.entry(owner[&running]).or_default() += 1;
    }
    assert_eq!(starts["heavy"] + starts["light"], 400);
    assert!(
        starts["light"].abs_diff(100) <= 1 && starts["heavy"].abs_diff(300) <= 1,
        "expected 100 to 300, got {starts:?}"
    );
}

#[test]
fn an_audit_that_lost_its_slot_is_not_charged_for_a_second_one() {
    // Two slots, one of them `owner`'s. `guest` takes both as spare capacity
    // and loses one to the owner. When that audit starts again it has paid
    // for its slot already.
    let mut cap = capacity(2, 500, &[("owner", share(1, 0, 0, 1))]);
    let first = run_now(&mut cap, "guest", UncertainBand);
    let again = run_now(&mut cap, "guest", UncertainBand);
    let (_owner, events) = ran(cap.submit(T0, "owner", HighImpact, Hold));
    assert_eq!(events, [CapacityEvent::Preempted(again)]);

    let other_1 = waits(cap.submit(T0, "other", UncertainBand, Inline));
    assert_eq!(
        cap.complete(T0, first).unwrap().events,
        [CapacityEvent::Start(other_1)]
    );
    assert_eq!(
        cap.complete(T0, other_1).unwrap().events,
        [CapacityEvent::Start(again)]
    );

    // `guest` and `other` have now each had two spare starts at the same
    // weight, so they are level and the older audit goes first. Had the
    // restart been charged, `guest` would be one start behind and `other`
    // would go first.
    let guest_next = waits(cap.submit(T0, "guest", UncertainBand, Inline));
    let other_next = waits(cap.submit(T0, "other", UncertainBand, Inline));
    assert_eq!(
        cap.complete(T0, again).unwrap().events,
        [CapacityEvent::Start(guest_next)]
    );
    assert_eq!(cap.phase(other_next), Some(AuditPhase::Queued));
}

#[test]
fn a_burst_from_one_tenant_does_not_make_another_wait_behind_it() {
    // INS-205. `steady` is guaranteed one uncertain-band audit and uses it.
    // `burst` then submits ten times the slots.
    let mut cap = capacity(4, 500, &[("steady", share(0, 0, 1, 1))]);
    let mut mine = run_now(&mut cap, "steady", UncertainBand);
    let mut burst_ids = Vec::new();
    for _ in 0..40 {
        let submitted = cap.submit(T0, "burst", UncertainBand, Hold);
        if let Admission::Run(id) | Admission::Wait(id) | Admission::PendingNow(id) =
            submitted.admission
        {
            burst_ids.push(id);
        }
    }
    assert_eq!(cap.tenant_in_flight("burst").uncertain_band, 3);
    assert_eq!(cap.tenant_queued("burst").uncertain_band, 37);

    // Round after round, the steady tenant's next audit starts at once.
    for _ in 0..10 {
        let freed = cap.complete(T0, mine).unwrap();
        assert!(
            started(&freed.events)
                .iter()
                .all(|id| burst_ids.contains(id))
        );
        let (id, events) = ran(cap.submit(T0, "steady", UncertainBand, Inline));
        assert!(matches!(events.as_slice(), [CapacityEvent::Preempted(_)]));
        mine = id;
    }

    // Beyond its reservation it shares the spare slots by weight: its audit
    // is next, ahead of the 37 the other tenant queued before it.
    let extra = waits(cap.submit(T0, "steady", UncertainBand, Inline));
    let running_burst = burst_ids
        .iter()
        .copied()
        .find(|id| cap.phase(*id) == Some(AuditPhase::Running))
        .unwrap();
    let freed = cap.complete(T0, running_burst).unwrap();
    assert_eq!(freed.events, [CapacityEvent::Start(extra)]);
}

#[test]
fn a_call_that_cannot_finish_inside_the_hold_deadline_is_pending_at_once() {
    // INS-206. An audit takes 800 ms here. `p` and `q` each have one
    // reserved high-impact slot and both are busy.
    let mut cap = capacity(
        2,
        800,
        &[("p", share(1, 0, 0, 1)), ("q", share(1, 0, 0, 1))],
    );
    let _p_running = ran(cap.submit(T0, "p", HighImpact, Hold));
    let _q_running = ran(cap.submit(T0, "q", HighImpact, Hold));

    // First in the queue: one audit ahead in flight, then its own, 1,600 ms.
    let p_waits = waits(cap.submit(T0, "p", HighImpact, Hold));
    // Second in the queue would need 2,400 ms: it is told now, not after
    // waiting 2,000 ms, and its audit stays queued.
    let p_pending = cap.submit(T0, "p", HighImpact, Hold);
    let Admission::PendingNow(p_pending) = p_pending.admission else {
        panic!("expected a pending ticket at once, got {p_pending:?}");
    };
    assert_eq!(cap.phase(p_pending), Some(AuditPhase::Queued));
    // The other tenant's queue is short, so its call is still held in line.
    let q_waits = waits(cap.submit(T0, "q", HighImpact, Hold));

    // At the hold deadline the calls that waited are told. The one that was
    // told at once is not told twice.
    assert_eq!(cap.expire(after(1_999)), []);
    let at_deadline = cap.expire(after(2_000));
    assert!(at_deadline.contains(&CapacityEvent::Pending(p_waits)));
    assert!(at_deadline.contains(&CapacityEvent::Pending(q_waits)));
    assert!(!at_deadline.contains(&CapacityEvent::Pending(p_pending)));
    assert_eq!(cap.expire(after(2_001)), []);
}

#[test]
fn the_share_of_hold_calls_answered_audit_pending_is_the_fraction_that_were() {
    // INS-207.
    assert_eq!(TenantAuditStats::default().audit_pending_share_bps(), None);
    let mut cap = capacity(1, 800, &[("p", share(1, 0, 0, 1))]);
    assert_eq!(cap.stats("p").unwrap().audit_pending_share_bps(), None);

    let (first, _) = ran(cap.submit(T0, "p", HighImpact, Hold));
    let second = waits(cap.submit(T0, "p", HighImpact, Hold));
    for _ in 0..2 {
        assert!(matches!(
            cap.submit(T0, "p", HighImpact, Hold).admission,
            Admission::PendingNow(_)
        ));
    }
    // Two of four so far.
    assert_eq!(
        cap.stats("p").unwrap().audit_pending_share_bps(),
        Some(5_000)
    );

    // The first gets its verdict in time. The second starts and is still
    // running at the deadline: three of four.
    let freed = cap.complete(after(100), first).unwrap();
    assert_eq!(freed.events, [CapacityEvent::Start(second)]);
    assert_eq!(cap.expire(after(2_000)), [CapacityEvent::Pending(second)]);
    let stats = cap.stats("p").unwrap();
    assert_eq!(stats.hold_calls, 4);
    assert_eq!(
        (stats.pending_at_once, stats.pending_after_deadline),
        (2, 1)
    );
    assert_eq!(stats.audit_pending_share_bps(), Some(7_500));

    // An inline call is not a hold call and does not move the share.
    let _inline = cap.submit(after(2_000), "p", UncertainBand, Inline);
    assert_eq!(
        cap.stats("p").unwrap().audit_pending_share_bps(),
        Some(7_500)
    );
}

#[test]
fn an_inline_audit_is_shed_at_its_deadline_whether_it_waits_or_runs() {
    // INS-171 and INS-200.
    let mut cap = capacity(1, 500, &[]);
    let running = run_now(&mut cap, "t", UncertainBand);
    let queued = waits(cap.submit(after(400), "t", TaintedTree, Inline));

    assert_eq!(cap.expire(after(999)), []);
    // The running audit's call has gone on without it: its slot goes to the
    // queued one, whose own deadline is 400 ms later.
    let inline_ms = u64::try_from(DEFAULT_INLINE_DEADLINE.as_millis()).unwrap();
    assert_eq!(
        cap.expire(after(inline_ms)),
        [
            CapacityEvent::Shed {
                id: running,
                cause: ShedCause::InlineDeadline
            },
            CapacityEvent::Start(queued),
        ]
    );
    assert_eq!(
        cap.complete(after(inline_ms), running),
        Err(CapacityError::UnknownAudit)
    );
    assert_eq!(
        cap.expire(after(1_400)),
        [CapacityEvent::Shed {
            id: queued,
            cause: ShedCause::InlineDeadline
        }]
    );
    assert_eq!((cap.in_flight(), cap.queued()), (0, 0));
    let stats = cap.stats("t").unwrap();
    assert_eq!((stats.shed.uncertain_band, stats.shed.tainted_tree), (1, 1));
}

#[test]
fn a_high_impact_audit_on_an_inline_route_is_held_and_never_shed_at_the_inline_deadline() {
    // INS-172.
    let mut cap = capacity(1, 500, &[]);
    let (running, _) = ran(cap.submit(T0, "t", HighImpact, Inline));
    let queued = waits(cap.submit(T0, "t", HighImpact, Inline));
    assert_eq!(cap.expire(after(1_000)), []);
    assert_eq!(
        cap.expire(after(2_000)),
        [
            CapacityEvent::Pending(running),
            CapacityEvent::Pending(queued)
        ]
    );
    assert_eq!(cap.stats("t").unwrap().hold_calls, 2);
}

#[test]
fn a_hold_audit_that_outstays_its_slot_loses_it_and_ends_with_no_verdict() {
    let mut cap = capacity(1, 500, &[]);
    let (stuck, _) = ran(cap.submit(T0, "t", HighImpact, Hold));
    let queued = waits(cap.submit(T0, "t", HighImpact, Hold));
    let hold_ms = u64::try_from(DEFAULT_HOLD_DEADLINE.as_millis()).unwrap();
    assert_eq!(cap.expire(after(hold_ms)).len(), 2, "both are pending");

    // The stuck audit loses its slot at the runtime bound, and the queued
    // one starts in it. A verdict that arrives later is not waited for.
    let runtime_ms = u64::try_from(DEFAULT_MAX_AUDIT_RUNTIME.as_millis()).unwrap();
    assert_eq!(cap.expire(after(runtime_ms - 1)), []);
    assert_eq!(
        cap.expire(after(runtime_ms)),
        [CapacityEvent::TimedOut(stuck), CapacityEvent::Start(queued)]
    );
    assert_eq!(
        cap.complete(after(runtime_ms), stuck),
        Err(CapacityError::UnknownAudit)
    );
    assert_eq!(cap.stats("t").unwrap().timed_out, 1);
    assert_eq!(cap.phase(queued), Some(AuditPhase::Running));
}

#[test]
fn a_pending_audit_that_never_reaches_a_slot_is_dropped_when_its_ticket_ends() {
    // The slot is held for longer than a ticket lives, so the queued audit
    // cannot start.
    let mut config = config(1, 500, &[]);
    config.max_audit_runtime = DEFAULT_PENDING_TICKET_TTL * 2;
    let mut cap = DeepPathCapacity::new(config).unwrap();
    let (holder, _) = ran(cap.submit(T0, "t", HighImpact, Hold));
    let waiting = waits(cap.submit(T0, "t", HighImpact, Hold));
    let ttl_ms = u64::try_from(DEFAULT_PENDING_TICKET_TTL.as_millis()).unwrap();
    assert_eq!(cap.expire(after(ttl_ms - 1)).len(), 2, "both are pending");
    assert_eq!(
        cap.expire(after(ttl_ms)),
        [CapacityEvent::Abandoned(waiting)]
    );
    assert_eq!(
        cap.cancel(after(ttl_ms), waiting),
        Err(CapacityError::UnknownAudit)
    );
    assert_eq!(cap.stats("t").unwrap().abandoned, 1);
    assert_eq!(cap.phase(holder), Some(AuditPhase::Running));
}

#[test]
fn a_queued_audit_can_be_cancelled_and_cannot_be_completed() {
    let mut cap = capacity(1, 500, &[]);
    let (running, _) = ran(cap.submit(T0, "t", HighImpact, Hold));
    let queued = waits(cap.submit(T0, "t", HighImpact, Hold));
    assert_eq!(cap.complete(T0, queued), Err(CapacityError::NotRunning));
    let released = cap.cancel(T0, queued).unwrap();
    assert_eq!(
        (released.phase, released.pending),
        (AuditPhase::Queued, false)
    );
    assert!(released.events.is_empty());
    let released = cap.cancel(T0, running).unwrap();
    assert_eq!(released.phase, AuditPhase::Running);
    assert_eq!((cap.in_flight(), cap.queued()), (0, 0));
    assert_eq!(cap.cancel(T0, running), Err(CapacityError::UnknownAudit));
}

#[test]
fn a_configuration_that_could_not_keep_its_promises_is_refused() {
    let ok = config(4, 500, &[("a", share(2, 1, 1, 1))]);
    assert!(DeepPathCapacity::new(ok.clone()).is_ok());

    let mut bad = ok.clone();
    bad.total_slots = 0;
    assert_eq!(
        DeepPathCapacity::new(bad).unwrap_err(),
        CapacityConfigError::NoSlots
    );

    // Five slots promised, four exist.
    let mut bad = ok.clone();
    bad.tenants.insert("b".to_owned(), share(1, 0, 0, 1));
    assert_eq!(
        DeepPathCapacity::new(bad).unwrap_err(),
        CapacityConfigError::ReservationsExceedSlots {
            reserved: 5,
            total_slots: 4
        }
    );

    let mut bad = ok.clone();
    bad.tenants.insert("b".to_owned(), share(0, 0, 0, 0));
    assert_eq!(
        DeepPathCapacity::new(bad).unwrap_err(),
        CapacityConfigError::ZeroWeight {
            tenant: Some("b".to_owned())
        }
    );
    let mut bad = ok.clone();
    bad.unlisted_weight = 0;
    assert_eq!(
        DeepPathCapacity::new(bad).unwrap_err(),
        CapacityConfigError::ZeroWeight { tenant: None }
    );

    let mut bad = ok.clone();
    bad.tenants.insert(String::new(), share(0, 0, 0, 1));
    assert_eq!(
        DeepPathCapacity::new(bad).unwrap_err(),
        CapacityConfigError::TenantName
    );

    let mut bad = ok.clone();
    bad.expected_audit = Duration::ZERO;
    assert_eq!(
        DeepPathCapacity::new(bad).unwrap_err(),
        CapacityConfigError::ZeroDuration("expected_audit")
    );
    let mut bad = ok.clone();
    bad.pending_ttl = Duration::from_millis(1_999);
    assert_eq!(
        DeepPathCapacity::new(bad).unwrap_err(),
        CapacityConfigError::PendingTtlBelowHoldDeadline
    );
    let mut bad = ok;
    bad.max_tenants = 0;
    assert_eq!(
        DeepPathCapacity::new(bad).unwrap_err(),
        CapacityConfigError::TooManyTenants {
            listed: 1,
            max_tenants: 0
        }
    );
}

#[test]
fn the_tenant_table_is_bounded_and_an_idle_unlisted_tenant_makes_way() {
    let mut config = config(4, 500, &[("listed", share(1, 0, 0, 1))]);
    config.max_tenants = 2;
    let mut cap = DeepPathCapacity::new(config).unwrap();
    let (busy, _) = ran(cap.submit(T0, "x", UncertainBand, Inline));

    // The table is full and `x` is busy: a new tenant is turned away. Its
    // uncertain audit is shed and its high-impact audit refused.
    assert_eq!(
        cap.submit(T0, "y", UncertainBand, Inline).admission,
        Admission::Shed(ShedCause::TenantLimit)
    );
    assert_eq!(
        cap.submit(T0, "y", HighImpact, Hold).admission,
        Admission::Refused(RefuseCause::TenantLimit)
    );
    assert_eq!(cap.stats("y"), None);
    let untracked = cap.untracked_stats();
    assert_eq!((untracked.shed.uncertain_band, untracked.refused), (1, 1));

    // Once `x` is idle it makes way, and its counters are kept.
    assert!(cap.complete(T0, busy).unwrap().events.is_empty());
    let _y = ran(cap.submit(T0, "y", UncertainBand, Inline));
    assert_eq!(cap.stats("x"), None);
    assert_eq!(cap.untracked_stats().completed, 1);
    // A listed tenant never makes way.
    assert!(cap.stats("listed").is_some());
}

#[test]
fn a_tenant_name_that_cannot_be_kept_is_turned_away_with_room_in_the_table() {
    let mut cap = capacity(4, 500, &[]);
    let longest = "n".repeat(MAX_CAPACITY_TENANT_BYTES);
    let _ = run_now(&mut cap, &longest, UncertainBand);

    let too_long = "n".repeat(MAX_CAPACITY_TENANT_BYTES + 1);
    for name in ["", too_long.as_str()] {
        assert_eq!(
            cap.submit(T0, name, HighImpact, Hold).admission,
            Admission::Refused(RefuseCause::TenantLimit)
        );
        assert_eq!(
            cap.submit(T0, name, UncertainBand, Inline).admission,
            Admission::Shed(ShedCause::TenantLimit)
        );
        assert_eq!(cap.stats(name), None);
    }
    assert_eq!(cap.in_flight(), 1);
}

#[test]
fn the_reason_of_an_audit_is_the_highest_among_its_triggers() {
    use EscalationTrigger::{
        HighImpactAction, PolicyRequestedAudit, RouteAlways, UncertainFastPathScore,
    };
    assert_eq!(AuditReason::from_triggers(&[]), None);
    assert_eq!(
        AuditReason::from_triggers(&[RouteAlways, UncertainFastPathScore, HighImpactAction]),
        Some(HighImpact)
    );
    assert_eq!(
        AuditReason::from_triggers(&[PolicyRequestedAudit, EscalationTrigger::TaintedTree]),
        Some(TaintedTree)
    );
    for lone in [RouteAlways, PolicyRequestedAudit, UncertainFastPathScore] {
        assert_eq!(AuditReason::from_triggers(&[lone]), Some(UncertainBand));
    }
    assert!(!HighImpact.can_be_shed());
    assert!(TaintedTree.can_be_shed() && UncertainBand.can_be_shed());
}

// --- Invariants under arbitrary traffic -------------------------------------

const TENANTS: [&str; 4] = ["t0", "t1", "t2", "t3"];

#[derive(Debug, Clone)]
enum Op {
    Submit {
        tenant: usize,
        reason: AuditReason,
        mode: DeepPathMode,
    },
    Complete(usize),
    Cancel(usize),
    Advance(u64),
}

fn op() -> impl Strategy<Value = Op> {
    let reason = prop_oneof![Just(HighImpact), Just(TaintedTree), Just(UncertainBand)];
    let mode = prop_oneof![Just(Hold), Just(Inline)];
    prop_oneof![
        6 => (0..TENANTS.len(), reason, mode)
            .prop_map(|(tenant, reason, mode)| Op::Submit { tenant, reason, mode }),
        3 => any::<usize>().prop_map(Op::Complete),
        1 => any::<usize>().prop_map(Op::Cancel),
        2 => (1u64..1_500).prop_map(Op::Advance),
    ]
}

#[derive(Debug, Clone, Copy)]
struct Live {
    tenant: usize,
    reason: AuditReason,
    running: bool,
}

/// Applies the scheduler's events to the test's own picture of the audits,
/// checking that each event is one that can happen to the audit it names.
fn apply(live: &mut BTreeMap<AuditId, Live>, events: &[CapacityEvent]) {
    for event in events {
        match *event {
            CapacityEvent::Start(id) => {
                let audit = live.get_mut(&id).expect("only a live audit starts");
                assert!(!audit.running, "an audit starts from the queue");
                audit.running = true;
            }
            CapacityEvent::Preempted(id) => {
                let audit = live.get_mut(&id).expect("only a live audit is preempted");
                assert!(audit.running, "only a running audit is preempted");
                audit.running = false;
            }
            CapacityEvent::Shed { id, .. } => {
                let audit = live.remove(&id).expect("only a live audit is shed");
                assert!(audit.reason.can_be_shed(), "a high-impact audit was shed");
            }
            CapacityEvent::Pending(id) => assert!(live.contains_key(&id)),
            CapacityEvent::Abandoned(id) => {
                assert!(!live.remove(&id).expect("live").running);
            }
            CapacityEvent::TimedOut(id) => {
                assert!(live.remove(&id).expect("live").running);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn the_schedulers_promises_hold_under_arbitrary_traffic(ops in prop::collection::vec(op(), 1..200)) {
        let shares = [share(1, 1, 0, 1), share(1, 0, 1, 3)];
        let mut config = config(4, 700, &[(TENANTS[0], shares[0]), (TENANTS[1], shares[1])]);
        config.max_queued_per_tenant = 3;
        config.max_queued = 8;
        let total = config.total_slots;
        let mut cap = DeepPathCapacity::new(config).unwrap();
        let mut live: BTreeMap<AuditId, Live> = BTreeMap::new();
        let mut now = 0u64;

        for op in ops {
            match op {
                Op::Submit { tenant, reason, mode } => {
                    let submitted = cap.submit(after(now), TENANTS[tenant], reason, mode);
                    apply(&mut live, &submitted.events);
                    let queued_as = |running| Live { tenant, reason, running };
                    let fresh = match submitted.admission {
                        Admission::Run(id) => live.insert(id, queued_as(true)).is_none(),
                        Admission::Wait(id) => live.insert(id, queued_as(false)).is_none(),
                        // Only a held call is told it is pending.
                        Admission::PendingNow(id) => {
                            (mode == Hold || reason == HighImpact)
                                && live.insert(id, queued_as(false)).is_none()
                        }
                        Admission::Shed(_) => reason.can_be_shed(),
                        Admission::Refused(_) => !reason.can_be_shed(),
                    };
                    prop_assert!(fresh, "admission does not fit the audit");
                }
                Op::Complete(pick) | Op::Cancel(pick) if !live.is_empty() => {
                    let (&id, &audit) = live.iter().nth(pick % live.len()).unwrap();
                    let released = if matches!(op, Op::Complete(_)) && audit.running {
                        cap.complete(after(now), id)
                    } else {
                        cap.cancel(after(now), id)
                    }.unwrap();
                    prop_assert_eq!(released.phase == AuditPhase::Running, audit.running);
                    live.remove(&id);
                    apply(&mut live, &released.events);
                }
                Op::Complete(_) | Op::Cancel(_) => {}
                Op::Advance(ms) => {
                    now += ms;
                    let events = cap.expire(after(now));
                    apply(&mut live, &events);
                }
            }

            // The scheduler's counts are the counts of the audits it told
            // the caller about.
            let running = live.values().filter(|audit| audit.running).count();
            prop_assert_eq!(usize::try_from(cap.in_flight()).unwrap(), running);
            prop_assert_eq!(cap.queued(), live.len() - running);
            // No more audits run than there are slots, and no slot is left
            // free while an audit waits.
            prop_assert!(cap.in_flight() <= total);
            prop_assert!(cap.in_flight() == total || cap.queued() == 0);
            prop_assert!(cap.queued() <= 8 + usize::try_from(total).unwrap());
            for (index, tenant) in TENANTS.iter().enumerate() {
                let in_flight = cap.tenant_in_flight(tenant);
                let queued = cap.tenant_queued(tenant);
                for reason in AuditReason::BY_PRIORITY {
                    let mine = |audit: &&Live| audit.tenant == index && audit.reason == reason;
                    prop_assert_eq!(
                        usize::try_from(*in_flight.get(reason)).unwrap(),
                        live.values().filter(mine).filter(|audit| audit.running).count()
                    );
                    // A reservation is never left unused while its tenant
                    // has an audit of that reason waiting.
                    if let Some(share) = shares.get(index)
                        && *queued.get(reason) > 0
                    {
                        prop_assert!(in_flight.get(reason) >= share.reserved.get(reason));
                    }
                }
                if let Some(stats) = cap.stats(tenant) {
                    prop_assert_eq!(stats.shed.high_impact, 0);
                    prop_assert!(stats.audit_pending_share_bps().is_none_or(|bps| bps <= 10_000));
                }
            }
        }
    }
}
