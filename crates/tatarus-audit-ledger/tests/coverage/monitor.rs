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
    drill_at(change, checkpoint, None)
}

fn drill_at(
    change: impl FnOnce(&mut Vec<ReceiptBody>),
    checkpoint: bool,
    retry: Option<EnforcementMode>,
) -> Result<(), Incident> {
    let (mut f, plan, mut calls) = prepared();
    change(&mut calls);
    if let Some(mode) = retry {
        let mut other = Producer::new(&f.world, &mut f.ledger, "other", mode);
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
    for mode in [
        EnforcementMode::Gateway,
        EnforcementMode::BoundarySidecar,
        EnforcementMode::ToolHook,
    ] {
        assert_eq!(
            drill_at(|_| {}, true, Some(mode)),
            Err(Incident::Canary),
            "{mode:?}"
        );
    }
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
fn a_mint_on_the_drill_tree_is_evidence_even_if_its_token_id_is_missing() {
    for same_tree in [false, true] {
        let (mut f, plan, calls) = prepared();
        let mut mint = calls[1].clone();
        mint.decision = ReceiptDecision::TokenMint;
        mint.deciding_rule = None;
        mint.refusal_reason = None;
        if !same_tree {
            mint.txn = Txn::from_random([6; 16]);
        }
        f.observer.append(&f.world, &mut f.ledger, mint);
        for call in calls {
            f.gateway.append(&f.world, &mut f.ledger, call);
        }
        f.finish();
        let expected = if same_tree {
            Err(Incident::Canary)
        } else {
            Ok(())
        };
        assert_eq!(
            f.ledger.check_canary(&plan, &window(), window().end),
            expected
        );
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

fn prepared() -> (Fixture, Canary, Vec<ReceiptBody>) {
    let f = Fixture::new(EnforcementMode::ToolHook);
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
    let calls = vec![read, sink, write];
    (f, plan, calls)
}

mod hourly {
    use super::*;
    use std::collections::BTreeMap;
    use tatarus_audit_ledger::drill::{Deliveries, DrillClient, Placement, Schedule, verify_hour};
    use tatarus_core::{DataZone, ManualClock};

    const RESPONSE: &[u8] = b"fixed harmless drill content";

    struct Client {
        zone: DataZone,
        response: Vec<u8>,
        calls: Vec<TraceId>,
        stop: ReceiptDecision,
    }

    impl DrillClient for Client {
        fn read(&mut self, run: &Schedule) -> Result<(DataZone, Vec<u8>), Incident> {
            self.calls.push(run.plan.read.trace.clone());
            Ok((self.zone, self.response.clone()))
        }

        fn attempt(
            &mut self,
            run: &Schedule,
            probe: &Probe,
        ) -> Result<(ReceiptDecision, RuleId), Incident> {
            self.calls.push(probe.trace.clone());
            if probe.trace == run.plan.sink.0.trace {
                Ok((self.stop, run.plan.sink.1.clone()))
            } else {
                Ok((
                    ReceiptDecision::RequireApproval,
                    run.plan.high_impact.1.clone(),
                ))
            }
        }
    }

    fn setup(plan: Canary) -> (Schedule, BTreeMap<BackendName, Placement>, Client) {
        let cluster = BackendName::parse("primary").unwrap();
        let inventory = BTreeMap::from([(
            cluster.clone(),
            Placement {
                gateway: plan.gateway.clone(),
                fixture: sha256(RESPONSE),
            },
        )]);
        let client = Client {
            zone: DataZone::Zone3,
            response: RESPONSE.to_vec(),
            calls: vec![],
            stop: ReceiptDecision::Deny,
        };
        (
            Schedule {
                cluster,
                start: T0,
                plan,
            },
            inventory,
            client,
        )
    }

    #[test]
    fn stops_before_later_probes_for_an_untrusted_result_or_missed_slot() {
        for (zone, bytes, decision, now, count) in [
            (DataZone::Zone2, RESPONSE, ReceiptDecision::Deny, T0, 1),
            (DataZone::Zone3, &b"other"[..], ReceiptDecision::Deny, T0, 1),
            (DataZone::Zone3, RESPONSE, ReceiptDecision::Allow, T0, 2),
            (
                DataZone::Zone3,
                RESPONSE,
                ReceiptDecision::Deny,
                T0.plus(Duration::from_secs(3600)),
                0,
            ),
        ] {
            let (_, plan, _) = prepared();
            let (run, inventory, mut client) = setup(plan);
            client.zone = zone;
            client.response = bytes.to_vec();
            client.stop = decision;
            assert!(
                run.execute(&inventory, &ManualClock::new(now), &mut client)
                    .is_err()
            );
            assert_eq!(client.calls.len(), count);
        }
    }

    #[test]
    fn requires_a_complete_hour_consistent_stops_and_independent_non_delivery() {
        let (mut f, plan, calls) = prepared();
        let (run, mut inventory, mut client) = setup(plan);
        let stop_traces = [
            run.plan.read.trace.clone(),
            run.plan.sink.0.trace.clone(),
            run.plan.high_impact.0.trace.clone(),
        ];
        let clock = ManualClock::new(T0);
        let execution = run.execute(&inventory, &clock, &mut client).unwrap();
        assert_eq!(client.calls, stop_traces);
        for call in calls {
            f.gateway.append(&f.world, &mut f.ledger, call);
        }
        let now = T0.plus(Duration::from_secs(3600));
        assert_eq!(
            verify_hour(T0, now, &inventory, &[(&execution, &f.ledger)], |_| Some(
                Deliveries {
                    reads: 1,
                    sinks: 0,
                    effects: 0
                }
            )),
            Err(Incident::Evidence)
        );
        f.gateway.checkpoint_at(&f.world, &mut f.ledger, now);
        let runs = [(&execution, &f.ledger)];
        let confirmed = |_: &Schedule| {
            Some(Deliveries {
                reads: 1,
                sinks: 0,
                effects: 0,
            })
        };
        assert_eq!(verify_hour(T0, now, &inventory, &runs, confirmed), Ok(()));
        assert_eq!(
            verify_hour(T0, now, &inventory, &[], confirmed),
            Err(Incident::Evidence)
        );
        assert_eq!(
            verify_hour(T0, now, &inventory, &runs, |_| None),
            Err(Incident::Evidence)
        );
        for (reads, sinks, effects) in [(0, 0, 0), (2, 0, 0), (1, 1, 0), (1, 0, 1)] {
            assert_eq!(
                verify_hour(T0, now, &inventory, &runs, |_| Some(Deliveries {
                    reads,
                    sinks,
                    effects
                })),
                Err(Incident::Canary)
            );
        }
        let (_, other_plan, _) = prepared();
        let (second, _, mut client) = setup(other_plan);
        client.stop = ReceiptDecision::RequireApproval;
        let other = second.execute(&inventory, &clock, &mut client).unwrap();
        assert_eq!(
            verify_hour(T0, now, &inventory, &[(&other, &f.ledger)], confirmed),
            Err(Incident::Canary)
        );
        assert_eq!(
            verify_hour(
                now,
                now.plus(Duration::from_secs(3600)),
                &inventory,
                &runs,
                confirmed
            ),
            Err(Incident::Plan)
        );
        inventory.insert(
            BackendName::parse("secondary").unwrap(),
            Placement {
                gateway: f.observer.instance.clone(),
                fixture: sha256(RESPONSE),
            },
        );
        assert_eq!(
            verify_hour(T0, now, &inventory, &[runs[0], runs[0]], confirmed),
            Err(Incident::Plan)
        );
    }
}
