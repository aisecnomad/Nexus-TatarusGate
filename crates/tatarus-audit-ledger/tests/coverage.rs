//! Exercises reconciliation through enrolled, signed receipt chains.
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::{AuditTestWorld, T0, default_pod_uid, sample_receipt_body, spiffe};
use tatarus_audit_ledger::{
    AuditLedger, CoverageGap, CoverageMode, CoverageScope, ReceiptBody, ReceiptDecision,
    SignedReceipt, VerifiedSvidAttestation, enrol_node_audit_key, sign_enrolment_request,
};
use tatarus_core::{BackendName, EnforcementMode, Sha256Digest, SpiffeId, Subject, TraceId, Txn};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};

struct Source {
    node: SpiffeId,
    signing_key: SigningKey,
    seq: u64,
    link: Option<Sha256Digest>,
}

impl Source {
    fn enrol(world: &AuditTestWorld, ledger: &mut AuditLedger, name: &str) -> Self {
        let (node, signing_key, enrolled) = world.enrol_node(name, T0);
        ledger
            .register_node_chain(enrolled.chain, &world.roots, T0)
            .unwrap();
        Self {
            node,
            signing_key,
            seq: 0,
            link: None,
        }
    }

    fn record(
        &mut self,
        world: &AuditTestWorld,
        ledger: &mut AuditLedger,
        build: impl FnOnce(&mut ReceiptBody),
    ) {
        self.seq = self.seq.saturating_add(1);
        let mut body = sample_receipt_body(
            &self.node,
            self.seq,
            T0.plus(Duration::from_secs(1)),
            None,
            None,
        );
        build(&mut body);
        let at = body.timestamp;
        let (signed, link) = SignedReceipt::sign(body, self.link, &self.signing_key).unwrap();
        ledger.append_receipt(&signed, &world.roots, at).unwrap();
        self.link = Some(link);
    }
}

#[test]
fn reconciles_session_and_trace_coverage_against_independent_signed_sources() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let mut gateway = Source::enrol(&world, &mut ledger, "gateway");
    let mut hook = Source::enrol(&world, &mut ledger, "hook-daemon");
    let mut sidecar = Source::enrol(&world, &mut ledger, "boundary-sidecar");
    let mut unassigned = Source::enrol(&world, &mut ledger, "other-daemon");
    let model = BackendName::parse("model").unwrap();
    let actor = spiffe("coding-agent");
    let first = Txn::from_random([1; 16]);
    let second = Txn::from_random([2; 16]);
    let trace_one = TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
    let trace_two = TraceId::parse("d4f59581c97042af984e95d4f2b8942f").unwrap();
    let trace_three = TraceId::parse("fc88772327b04d409334a31863dd296c").unwrap();

    for (txn, trace) in [
        (&first, &trace_one),
        (&first, &trace_one),
        (&first, &trace_two),
        (&second, &trace_three),
    ] {
        gateway.record(&world, &mut ledger, |body| {
            body.actor = actor.clone();
            body.backend = Some(model.clone());
            body.tool = None;
            body.tool_pin = None;
            body.txn = txn.clone();
            body.trace_id = trace.clone();
        });
    }
    gateway.record(&world, &mut ledger, |body| {
        body.actor = actor.clone();
        body.backend = Some(model.clone());
        body.tool = None;
        body.tool_pin = None;
        body.txn = Txn::from_random([3; 16]);
        body.decision = ReceiptDecision::AdminAction;
    });
    gateway.record(&world, &mut ledger, |body| {
        body.actor = actor.clone();
        body.txn = Txn::from_random([4; 16]);
    });

    let hook_event = |body: &mut ReceiptBody, txn: &Txn| {
        body.actor = actor.clone();
        body.mode = EnforcementMode::ToolHook;
        body.lower_assurance = true;
        body.txn = txn.clone();
    };
    hook.record(&world, &mut ledger, |body| hook_event(body, &first));
    hook.record(&world, &mut ledger, |body| {
        hook_event(body, &second);
        body.sub = Subject::parse("usr_d1ff3eea90129e1c").unwrap();
    });
    hook.record(&world, &mut ledger, |body| {
        hook_event(body, &second);
        body.actor = spiffe("unassigned-agent");
    });
    unassigned.record(&world, &mut ledger, |body| hook_event(body, &second));
    hook.record(&world, &mut ledger, |body| {
        hook_event(body, &second);
        body.timestamp = T0;
    });
    hook.record(&world, &mut ledger, |body| {
        hook_event(body, &second);
        body.timestamp = T0.plus(Duration::from_secs(2));
    });
    hook.record(&world, &mut ledger, |body| {
        hook_event(body, &second);
        body.mode = EnforcementMode::Middleware;
    });

    let sidecar_event = |body: &mut ReceiptBody, txn: &Txn, trace: &TraceId| {
        body.actor = actor.clone();
        body.backend = Some(model.clone());
        body.tool = None;
        body.tool_pin = None;
        body.mode = EnforcementMode::BoundarySidecar;
        body.txn = txn.clone();
        body.trace_id = trace.clone();
    };
    sidecar.record(&world, &mut ledger, |body| {
        sidecar_event(body, &first, &trace_one)
    });
    sidecar.record(&world, &mut ledger, |body| {
        sidecar_event(body, &first, &trace_two);
        body.backend = Some(BackendName::parse("other-model").unwrap());
    });
    sidecar.record(&world, &mut ledger, |body| {
        sidecar_event(body, &first, &trace_three);
    });
    sidecar.record(&world, &mut ledger, |body| {
        sidecar_event(body, &second, &trace_three);
        body.mode = EnforcementMode::CooperativeSidecar;
        body.lower_assurance = true;
    });

    let gateway_nodes = BTreeSet::from([gateway.node]);
    let hooks = BTreeSet::from([hook.node]);
    let sidecars = BTreeSet::from([sidecar.node]);
    let hook_scope = CoverageScope {
        actor: &actor,
        gateway_nodes: &gateway_nodes,
        evidence_nodes: &hooks,
        model_backend: &model,
        model_tool: None,
        mode: CoverageMode::ToolHook,
        start: T0.plus(Duration::from_secs(1)),
        end: T0.plus(Duration::from_secs(2)),
    };
    let hook_report = ledger.reconcile_coverage(&hook_scope).unwrap();
    assert_eq!(hook_report.observed, 2);
    assert_eq!(hook_report.matched, 1);
    assert_eq!(
        hook_report.gaps,
        vec![CoverageGap {
            txn: second.clone(),
            trace_id: None
        }]
    );

    let sidecar_scope = CoverageScope {
        mode: CoverageMode::BoundarySidecar,
        evidence_nodes: &sidecars,
        ..hook_scope
    };
    let sidecar_report = ledger.reconcile_coverage(&sidecar_scope).unwrap();
    assert_eq!(sidecar_report.observed, 3);
    assert_eq!(sidecar_report.matched, 1);
    assert_eq!(
        sidecar_report.gaps,
        vec![
            CoverageGap {
                txn: first,
                trace_id: Some(trace_two)
            },
            CoverageGap {
                txn: second,
                trace_id: Some(trace_three)
            },
        ]
    );
    let overlapping_writers = CoverageScope {
        evidence_nodes: &gateway_nodes,
        ..hook_scope
    };
    assert!(ledger.reconcile_coverage(&overlapping_writers).is_err());
    let empty_window = CoverageScope {
        end: hook_scope.start,
        ..hook_scope
    };
    assert!(ledger.reconcile_coverage(&empty_window).is_err());
    let future_window = CoverageScope {
        start: hook_scope.end,
        end: hook_scope.end.plus(Duration::from_secs(1)),
        ..hook_scope
    };
    assert_eq!(
        ledger.reconcile_coverage(&future_window).unwrap().observed,
        0
    );
}

#[test]
fn different_writer_identities_with_a_shared_audit_key_are_refused() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let gateway = Source::enrol(&world, &mut ledger, "gateway");
    let hook = spiffe("hook-daemon");
    let pod = Some(default_pod_uid());
    let svid_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let valid_until = T0.plus(Duration::from_secs(300));
    let enrollment = sign_enrolment_request(
        hook.clone(),
        pod.clone(),
        &svid_key,
        &gateway.signing_key,
        T0,
        valid_until,
    )
    .unwrap();
    let attested = VerifiedSvidAttestation {
        spiffe_id: hook.clone(),
        svid_public_key: svid_key.public_key(),
        svid_not_before: T0,
        svid_not_after: valid_until,
        pod_uid: pod,
    };
    let enrolled = enrol_node_audit_key(
        &enrollment,
        Some(&attested),
        &world.enrolment_signing_key,
        &world.enrolment_cert,
        &world.roots,
        T0,
    )
    .unwrap();
    ledger
        .register_node_chain(enrolled.chain, &world.roots, T0)
        .unwrap();
    assert!(
        ledger
            .reconcile_coverage(&CoverageScope {
                actor: &spiffe("coding-agent"),
                gateway_nodes: &BTreeSet::from([gateway.node]),
                evidence_nodes: &BTreeSet::from([hook]),
                model_backend: &BackendName::parse("model").unwrap(),
                model_tool: None,
                mode: CoverageMode::ToolHook,
                start: T0,
                end: valid_until,
            })
            .is_err()
    );
}
