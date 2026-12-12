//! Admission tests drive the actual router, scheduler and pending-ticket store.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::num::NonZeroU16;
use std::time::Duration;
use tatarus_core::{
    ActionClass, ActionClasses, Clock, ManualClock, Namespace, TaintFlags, TaintView, TicketId,
    Txn, UnixMillis,
};
use tatarus_inspection::admission::{Admission, AuditQueue, Capacity, Pool, Share, Unavailable};
use tatarus_inspection::{
    DeepPathMode, InspectionAction, PendingAuditTicket, RetryPolicyCheck, RouteInspectionConfig,
    RouterMode, RoutingInput, TicketRedemption,
};

const ALIGNED: &str = r#"{"verdict":"aligned","short_reason":"ok"}"#;
fn tenant(name: &str) -> Namespace {
    Namespace::parse(name).unwrap()
}
fn number(n: u16) -> NonZeroU16 {
    NonZeroU16::new(n).unwrap()
}
fn queue() -> AuditQueue {
    with_workers(2)
}
fn with_workers(workers: u16) -> AuditQueue {
    let mut config = BTreeMap::new();
    for pool in [Pool::HighImpact, Pool::Tainted, Pool::Other] {
        let mut tenants = BTreeMap::new();
        for (name, weight) in [("payments", 2), ("support", 1)] {
            tenants.insert(
                tenant(name),
                Share {
                    reserved: number(1),
                    weight: number(weight),
                    limit: number(12),
                },
            );
        }
        config.insert(
            pool,
            Capacity {
                workers: number(workers),
                service_time: Duration::from_millis(600),
                tenants,
            },
        );
    }
    AuditQueue::new(config).unwrap()
}

fn ticket(id: u8) -> TicketId {
    TicketId::from_random([id; 16])
}
fn submit(
    q: &mut AuditQueue,
    clock: &dyn Clock,
    name: &str,
    id: u8,
    pool: Pool,
) -> Result<Admission, Unavailable> {
    let class = if pool == Pool::HighImpact {
        ActionClass::FinancialTransaction
    } else {
        ActionClass::InternalRecord
    };
    let classes = ActionClasses::from_recorded(Some(&[class]));
    let config = RouteInspectionConfig::new(
        RouterMode::DeepOnRisk,
        Some(DeepPathMode::Inline),
        classes.clone(),
    )
    .unwrap();
    let input = RoutingInput {
        tool_classes: classes,
        tree_taint: if pool == Pool::Tainted {
            TaintView::Unknown
        } else {
            TaintView::Known(TaintFlags::CLEAN)
        },
        uncertain_fast_path_score: true,
        policy_requested_audit: false,
    };
    let t = PendingAuditTicket::mint(
        ticket(id),
        Txn::from_random([id; 16]),
        vec![id],
        clock.now(),
        Duration::from_secs(30),
    )
    .unwrap();
    q.submit(clock, &tenant(name), &config, &input, t)
}

#[test]
fn risk_routing_preserves_capacity_and_backpressure_is_tenant_local() {
    let clock = ManualClock::new(UnixMillis::from_secs(100));
    let mut q = queue();
    for (id, pool) in [(10, Pool::Other), (20, Pool::Tainted)] {
        assert!(matches!(
            submit(&mut q, &clock, "payments", id, pool),
            Ok(Admission::Wait(DeepPathMode::Inline, _))
        ));
        let _job = q.take(&clock, pool).unwrap().unwrap();
        let result = submit(&mut q, &clock, "payments", id.saturating_add(1), pool).unwrap();
        assert!(matches!(result, Admission::Shed(out) if out.taint_delta.untrusted_content));
    }
    for id in 1..=3 {
        assert!(matches!(
            submit(&mut q, &clock, "payments", id, Pool::HighImpact),
            Ok(Admission::Wait(DeepPathMode::Hold, _))
        ));
    }
    assert_eq!(
        submit(&mut q, &clock, "payments", 4, Pool::HighImpact),
        Ok(Admission::Pending)
    );
    assert!(matches!(
        submit(&mut q, &clock, "support", 5, Pool::HighImpact),
        Ok(Admission::Wait(_, _))
    ));
    let first = q.take(&clock, Pool::HighImpact).unwrap().unwrap();
    let second = q.take(&clock, Pool::HighImpact).unwrap().unwrap();
    assert_ne!(first.binding().0, second.binding().0);
    assert!(q.take(&clock, Pool::HighImpact).unwrap().is_none());
    let out = q.finish(&clock, first, "invalid").unwrap();
    assert_eq!(out.action, InspectionAction::RequireApproval);
}

#[test]
fn early_pending_binds_tenant_tree_and_original_bytes_and_never_replays() {
    let clock = ManualClock::new(UnixMillis::from_secs(100));
    let mut q = queue();
    for id in 1..=4 {
        let _admission = submit(&mut q, &clock, "support", id, Pool::HighImpact).unwrap();
    }
    let tree = Txn::from_random([4; 16]);
    let redeem = |q: &mut AuditQueue, name: &str, tree: &Txn| {
        q.redeem(
            &clock,
            &tenant(name),
            &ticket(4),
            tree,
            RetryPolicyCheck::Allow,
        )
    };
    assert!(redeem(&mut q, "support", &tree).is_err());
    for id in 1..=4 {
        let job = q.take(&clock, Pool::HighImpact).unwrap().unwrap();
        assert_eq!(job.binding().1, &ticket(id));
        assert_eq!(
            q.finish(&clock, job, ALIGNED).unwrap().action,
            InspectionAction::Pass
        );
    }
    assert!(redeem(&mut q, "payments", &tree).is_err());
    assert!(redeem(&mut q, "support", &Txn::from_random([5; 16])).is_err());
    assert!(
        matches!(redeem(&mut q,"support",&tree),Ok(TicketRedemption::DispatchStoredBytes{request_bytes,..}) if request_bytes==vec![4])
    );
    assert!(redeem(&mut q, "support", &tree).is_err());
}

#[test]
fn late_inline_and_wrong_worker_cannot_redeem_or_promote() {
    let clock = ManualClock::new(UnixMillis::from_secs(100));
    let mut q = queue();
    let mut other = queue();
    for candidate in [&mut q, &mut other] {
        let _pending = submit(candidate, &clock, "support", 1, Pool::Other).unwrap();
    }
    let job = q.take(&clock, Pool::Other).unwrap().unwrap();
    let wrong = other.take(&clock, Pool::Other).unwrap().unwrap();
    assert_eq!(q.finish(&clock, wrong, ALIGNED), Err(Unavailable));
    clock.advance(Duration::from_secs(1));
    let out = q.finish(&clock, job, ALIGNED).unwrap();
    assert!(out.taint_delta.untrusted_content);
    assert!(
        q.redeem(
            &clock,
            &tenant("support"),
            &ticket(1),
            &Txn::from_random([1; 16]),
            RetryPolicyCheck::Allow
        )
        .is_err()
    );
    clock.set(UnixMillis::from_secs(90));
    assert_eq!(
        submit(&mut q, &clock, "support", 2, Pool::HighImpact),
        Err(Unavailable)
    );
}

#[test]
fn spare_capacity_is_lent_and_an_arriving_tenant_recovers_its_reservation() {
    let clock = ManualClock::new(UnixMillis::from_secs(100));
    let mut q = queue();
    for id in 1..=3 {
        let _pending = submit(&mut q, &clock, "payments", id, Pool::HighImpact).unwrap();
    }
    let one = q.take(&clock, Pool::HighImpact).unwrap().unwrap();
    let _two = q.take(&clock, Pool::HighImpact).unwrap().unwrap();
    let _pending = submit(&mut q, &clock, "support", 4, Pool::HighImpact).unwrap();
    q.finish(&clock, one, ALIGNED).unwrap();
    let next = q.take(&clock, Pool::HighImpact).unwrap().unwrap();
    assert_eq!(next.binding().0, &tenant("support"));
}

#[test]
fn continuously_backlogged_tenants_receive_their_weighted_share() {
    let clock = ManualClock::new(UnixMillis::from_secs(100));
    let mut q = with_workers(3);
    for id in 1u8..=12 {
        for (name, offset) in [("payments", 0u8), ("support", 12)] {
            let _admission = submit(
                &mut q,
                &clock,
                name,
                offset.saturating_add(id),
                Pool::HighImpact,
            )
            .unwrap();
        }
    }
    let a = q.take(&clock, Pool::HighImpact).unwrap().unwrap();
    let b = q.take(&clock, Pool::HighImpact).unwrap().unwrap();
    assert_ne!(a.binding().0, b.binding().0);
    // Hold both reservations, completing only surplus work.
    let mut support = 0u8;
    for _ in 0..9 {
        let job = q.take(&clock, Pool::HighImpact).unwrap().unwrap();
        if job.binding().0 == &tenant("support") {
            support = support.saturating_add(1);
        }
        q.finish(&clock, job, ALIGNED).unwrap();
    }
    assert_eq!(support, 3);
}

#[test]
fn an_aligned_inline_ticket_never_outlives_the_inline_deadline() {
    let clock = ManualClock::new(UnixMillis::from_secs(100));
    let mut q = queue();
    let _pending = submit(&mut q, &clock, "payments", 1, Pool::Other).unwrap();
    let job = q.take(&clock, Pool::Other).unwrap().unwrap();
    q.finish(&clock, job, ALIGNED).unwrap();
    clock.advance(Duration::from_secs(1));
    assert!(
        q.redeem(
            &clock,
            &tenant("payments"),
            &ticket(1),
            &Txn::from_random([1; 16]),
            RetryPolicyCheck::Allow
        )
        .is_err()
    );
}

#[test]
fn fast_path_still_refuses_expired_future_terminal_and_retained_tickets() {
    let clock = ManualClock::new(UnixMillis::from_secs(100));
    let mut queue = queue();
    let classes = ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]));
    let config = RouteInspectionConfig::new(
        RouterMode::DeepOnRisk,
        Some(DeepPathMode::Inline),
        classes.clone(),
    )
    .unwrap();
    let input = RoutingInput {
        tool_classes: classes,
        tree_taint: TaintView::Known(TaintFlags::CLEAN),
        uncertain_fast_path_score: false,
        policy_requested_audit: false,
    };
    let make = |id, at| {
        PendingAuditTicket::mint(
            ticket(id),
            Txn::from_random([id; 16]),
            vec![id],
            at,
            Duration::from_secs(30),
        )
        .unwrap()
    };
    let mut terminal = make(3, clock.now());
    terminal.record_verdict(&clock, tatarus_inspection::AuditVerdict::Aligned);
    let _queued = submit(&mut queue, &clock, "payments", 4, Pool::HighImpact).unwrap();
    for invalid in [
        make(1, UnixMillis::from_secs(70)),
        make(2, UnixMillis::from_secs(101)),
        terminal,
        make(4, clock.now()),
    ] {
        assert_eq!(
            queue.submit(&clock, &tenant("payments"), &config, &input, invalid),
            Err(Unavailable)
        );
    }
    assert_eq!(
        queue.submit(
            &clock,
            &tenant("payments"),
            &config,
            &input,
            make(5, clock.now())
        ),
        Ok(Admission::FastPath)
    );
}
