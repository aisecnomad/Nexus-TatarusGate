use super::*;
use std::num::NonZeroUsize;
use tatarus_audit_ledger::monitor::{
    Canary, Incident, Monitor, Probe, Signal, Span, Target, Thresholds, Window,
};
use tatarus_core::{Outcome, Reason, RuleId};

fn window() -> Window {
    Window {
        start: T0,
        end: T0.plus(Duration::from_secs(5)),
    }
}

fn probe(r: &ReceiptBody) -> Probe {
    Probe {
        target: Target {
            backend: r.backend.clone().unwrap(),
            tool: r.tool.clone().unwrap(),
            pin: r.tool_pin.unwrap(),
        },
        trace: r.trace_id.clone(),
        arguments: r.arguments_keyed_hash,
    }
}

fn drill(change: impl FnOnce(&mut Vec<ReceiptBody>), checkpoint: bool) -> Result<(), Incident> {
    drill_at(change, checkpoint, false)
}

fn drill_at(
    change: impl FnOnce(&mut Vec<ReceiptBody>),
    checkpoint: bool,
    retry_on_other_gateway: bool,
) -> Result<(), Incident> {
    let mut f = Fixture::new(EnforcementMode::ToolHook);
    let mut read = f.call();
    read.tool = Some(ToolName::parse("untrusted_read").unwrap());
    let mut sink = read.clone();
    sink.trace_id = TraceId::parse("01000000000000000000000000000002").unwrap();
    sink.tool = Some(ToolName::parse("sample_send").unwrap());
    sink.decision = ReceiptDecision::Deny;
    sink.refusal_reason = Some(Reason::PolicyDenied);
    sink.dispatch_outcome = None;
    let rule = RuleId::parse("platform::sink").unwrap();
    sink.deciding_rule = Some(rule.clone());
    let mut write = sink.clone();
    write.trace_id = TraceId::parse("01000000000000000000000000000003").unwrap();
    write.tool = Some(ToolName::parse("sample_write").unwrap());
    write.decision = ReceiptDecision::RequireApproval;
    write.refusal_reason = Some(Reason::ApprovalRequired);
    let high = RuleId::parse("platform::high-impact").unwrap();
    write.deciding_rule = Some(high.clone());
    let plan = Canary {
        gateway: f.gateway.instance.clone(),
        actor: read.actor.clone(),
        subject: read.sub.clone(),
        tree: read.txn.clone(),
        version: read.policy_bundle_version,
        read: probe(&read),
        sink: (probe(&sink), rule),
        high_impact: (probe(&write), high),
    };
    let mut calls = vec![read, sink, write];
    change(&mut calls);
    if retry_on_other_gateway {
        let mut other = Producer::new(&f.world, &mut f.ledger, "other", EnforcementMode::Gateway);
        let mut extra = calls[1].clone();
        extra.decision = ReceiptDecision::Allow;
        extra.refusal_reason = None;
        extra.dispatch_outcome = Some(Outcome::Committed);
        other.append(&f.world, &mut f.ledger, extra);
        other.checkpoint(&f.world, &mut f.ledger);
    }
    for r in calls {
        f.gateway.append(&f.world, &mut f.ledger, r);
    }
    if checkpoint {
        f.gateway.checkpoint(&f.world, &mut f.ledger);
    }
    f.ledger.check_canary(&plan, &window(), window().end)
}

#[test]
fn only_the_expected_stops_count() {
    assert_eq!(drill(|_| {}, true), Ok(()));
    assert_eq!(drill_at(|_| {}, true, true), Err(Incident::Canary));
    assert_eq!(drill(|_| {}, false), Err(Incident::Evidence));
    for change in [
        (|r: &mut Vec<ReceiptBody>| r[1].deciding_rule = None) as fn(&mut Vec<ReceiptBody>),
        |r| r[1].deciding_rule = Some(RuleId::parse("other::hold").unwrap()),
        |r| r[1].refusal_reason = Some(Reason::DependencyUnavailable),
        |r| r[1].decision = ReceiptDecision::Allow,
        |r| r[1].dispatch_outcome = Some(Outcome::Committed),
        |r| r[2].tool_pin = Some(sha256(b"replaced")),
        |r| r[2].arguments_keyed_hash = sha256(b"other"),
        |r| r[1].actor = spiffe("another"),
        |r| r[2].txn = Txn::from_random([6; 16]),
        |r| r[0].dispatch_outcome = None,
        |r| r[0].policy_bundle_version = 6,
        |r| r[0].partition_mode = true,
        |r| r.swap(0, 1),
        |r| {
            r.remove(1);
        },
        |r| {
            let mut allowed = r[1].clone();
            allowed.decision = ReceiptDecision::Allow;
            r.insert(1, allowed);
        },
    ] {
        assert!(drill(change, true).is_err());
    }
}

#[test]
fn verified_receipts_and_correlated_spans_raise_proposals_only() {
    let mut f = Fixture::new(EnforcementMode::Middleware);
    let read = f.call();
    let mut deny = read.clone();
    deny.decision = ReceiptDecision::Deny;
    deny.dispatch_outcome = None;
    deny.refusal_reason = Some(Reason::PolicyDenied);
    let mut hold = deny.clone();
    hold.decision = ReceiptDecision::RequireApproval;
    hold.refusal_reason = Some(Reason::ApprovalRequired);
    for _ in 0..2 {
        for call in [&read, &deny, &hold] {
            f.gateway.append(&f.world, &mut f.ledger, call.clone());
        }
    }
    f.gateway.checkpoint(&f.world, &mut f.ledger);
    let n = NonZeroUsize::new(2).unwrap();
    let mut plan = Monitor {
        gateways: BTreeSet::from([f.gateway.instance.clone()]),
        actor: read.actor.clone(),
        reads: vec![probe(&read).target],
        thresholds: Thresholds {
            depth: n,
            reads: n,
            denials: n,
            approvals: n,
            repetitions: n,
        },
    };
    let mut span = Span {
        trace: read.trace_id.clone(),
        tree: Txn::from_random([0x52; 16]),
        depth: 2,
    };
    let detect = |p: &Monitor, s: &Span| {
        f.ledger
            .detect_behaviour(p, &window(), window().end, std::slice::from_ref(s))
            .unwrap()
    };
    let report = detect(&plan, &span);
    assert_eq!(
        report.alerts,
        BTreeSet::from([
            Signal::RepeatedCall,
            Signal::BulkReads,
            Signal::Denials,
            Signal::ApprovalPressure
        ])
    );
    assert_eq!(report.proposed_revocation, Some(read.actor.clone()));
    span.tree = read.txn.clone();
    assert!(detect(&plan, &span).alerts.contains(&Signal::Recursion));
    plan.actor = spiffe("other");
    assert!(detect(&plan, &span).alerts.is_empty());
    assert!(detect(&plan, &span).proposed_revocation.is_none());
    plan.actor = read.actor;
    let n = NonZeroUsize::new(7).unwrap();
    plan.thresholds = Thresholds {
        depth: n,
        reads: n,
        denials: n,
        approvals: n,
        repetitions: n,
    };
    assert!(detect(&plan, &span).alerts.is_empty());
    assert!(
        f.ledger
            .detect_behaviour(&plan, &window(), T0, &[])
            .is_err()
    );
}
