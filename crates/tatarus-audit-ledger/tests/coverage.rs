//! Coverage is measured through the normal authenticated ledger ingestion path.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;
#[path = "coverage/monitor.rs"]
mod monitor;

use std::collections::BTreeSet;
use std::time::Duration;

use common::{AuditTestWorld, T0, default_pod_uid, sample_receipt_body, spiffe};
use tatarus_audit_ledger::coverage::{
    CoverageCorrelation, CoverageError, CoverageObserver, CoveragePlan, CoverageStreamProblem,
};
use tatarus_audit_ledger::{
    AuditLedger, CHECKPOINT_SCHEMA, CheckpointPayload, MerkleTree, NodeInstanceId, ReceiptBody,
    ReceiptDecision, SignedCheckpoint, SignedReceipt, VerifiedSvidAttestation,
    enrol_node_audit_key, sign_enrolment_request,
};
use tatarus_core::{
    BackendName, EnforcementMode, PodUid, Sha256Digest, Subject, ToolName, TraceId, Txn,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};

#[test]
fn shared_historical_audit_keys_cannot_establish_independent_coverage() {
    let mut f = Fixture::new(EnforcementMode::ToolHook);
    let call = f.call();
    f.gateway.append(&f.world, &mut f.ledger, call.clone());
    f.observer.append(&f.world, &mut f.ledger, call);
    f.finish();
    let rotate_at = T0.plus(Duration::from_secs(6));
    let svid_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let valid_until = T0.plus(Duration::from_secs(300));
    let request = sign_enrolment_request(
        f.observer.instance.node_id.clone(),
        f.observer.instance.pod_uid.clone(),
        &svid_key,
        &f.gateway.key,
        rotate_at,
        valid_until,
    )
    .unwrap();
    let svid = VerifiedSvidAttestation {
        spiffe_id: f.observer.instance.node_id.clone(),
        svid_public_key: svid_key.public_key(),
        svid_not_before: rotate_at,
        svid_not_after: valid_until,
        pod_uid: f.observer.instance.pod_uid.clone(),
    };
    let enrolled = enrol_node_audit_key(
        &request,
        Some(&svid),
        &f.world.enrolment_signing_key,
        &f.world.enrolment_cert,
        &f.world.roots,
        rotate_at,
    )
    .unwrap();
    f.ledger
        .register_node_chain(enrolled.chain, &f.world.roots, rotate_at)
        .unwrap();
    let next_rotation = T0.plus(Duration::from_secs(7));
    let (_, _, fresh) = f.world.enrol_node_pod(
        "observer",
        f.observer.instance.pod_uid.clone(),
        next_rotation,
    );
    f.ledger
        .register_node_chain(fresh.chain, &f.world.roots, next_rotation)
        .unwrap();
    let end = T0.plus(Duration::from_secs(5));
    assert_eq!(
        f.ledger
            .reconcile_coverage(&f.plan(CoverageCorrelation::Call), T0, end, next_rotation),
        Err(CoverageError::SharedAuditKey)
    );
}

#[test]
fn model_route_selection_preserves_local_hook_events_and_ignores_other_routes() {
    let mut f = Fixture::new(EnforcementMode::ToolHook);
    let mut call = f.call();
    let model = BackendName::parse("model").unwrap();
    call.backend = Some(model.clone());
    call.tool = None;
    f.gateway.append(&f.world, &mut f.ledger, call.clone());
    call.backend = Some(BackendName::parse("local-files").unwrap());
    call.tool = Some(ToolName::parse("read").unwrap());
    f.observer.append(&f.world, &mut f.ledger, call.clone());
    call.txn = Txn::from_random([99; 16]);
    f.gateway.append(&f.world, &mut f.ledger, call);
    f.finish();
    let plan = f.plan(CoverageCorrelation::Session).for_route(model, None);
    let end = T0.plus(Duration::from_secs(5));
    let report = f.ledger.reconcile_coverage(&plan, T0, end, end).unwrap();
    assert!(report.is_reconciled(), "{report:?}");
    assert_eq!(report.gateway_calls, 1);
    assert_eq!(report.observers[0].matched_gateway_calls, 1);
    assert_eq!(
        f.report(CoverageCorrelation::Session).observers[0]
            .missing
            .len(),
        1
    );
}

struct Producer {
    instance: NodeInstanceId,
    key: SigningKey,
    mode: EnforcementMode,
    sequence: u64,
    previous: Option<Sha256Digest>,
    tree: MerkleTree,
}

impl Producer {
    fn new(
        world: &AuditTestWorld,
        ledger: &mut AuditLedger,
        name: &str,
        mode: EnforcementMode,
    ) -> Self {
        Self::with_pod(world, ledger, name, mode, default_pod_uid())
    }

    fn with_pod(
        world: &AuditTestWorld,
        ledger: &mut AuditLedger,
        name: &str,
        mode: EnforcementMode,
        pod: PodUid,
    ) -> Self {
        let (id, key, enrolled) = world.enrol_node_pod(name, Some(pod.clone()), T0);
        ledger
            .register_node_chain(enrolled.chain, &world.roots, T0)
            .unwrap();
        Self {
            instance: NodeInstanceId::new(id, Some(pod)),
            key,
            mode,
            sequence: 0,
            previous: None,
            tree: MerkleTree::new(),
        }
    }

    fn append(&mut self, world: &AuditTestWorld, ledger: &mut AuditLedger, mut call: ReceiptBody) {
        self.sequence = self.sequence.checked_add(1).unwrap();
        call.node_id = self.instance.node_id.clone();
        call.pod_uid = self.instance.pod_uid.clone();
        call.seq = self.sequence;
        call.mode = self.mode;
        call.lower_assurance = !self.mode.is_boundary();
        let (signed, link) = SignedReceipt::sign(call, self.previous, &self.key).unwrap();
        ledger.append_receipt(&signed, &world.roots, T0).unwrap();
        self.previous = Some(link);
        self.tree.push_leaf(&signed.envelope.payload);
    }

    fn checkpoint(&self, world: &AuditTestWorld, ledger: &mut AuditLedger) {
        self.checkpoint_at(world, ledger, T0.plus(Duration::from_secs(5)));
    }

    fn checkpoint_at(
        &self,
        world: &AuditTestWorld,
        ledger: &mut AuditLedger,
        end: tatarus_core::UnixMillis,
    ) {
        let checkpoint = SignedCheckpoint::sign(
            CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.to_owned(),
                node_id: self.instance.node_id.clone(),
                pod_uid: self.instance.pod_uid.clone(),
                checkpoint_seq: 1,
                tree_size: self.sequence,
                merkle_root: self.tree.root(),
                last_receipt_link_hash: self.previous,
                signed_at: end,
            },
            &self.key,
        )
        .unwrap();
        ledger
            .submit_checkpoint(&checkpoint, &world.roots, &world.km, end)
            .unwrap();
    }
}

struct Fixture {
    world: AuditTestWorld,
    ledger: AuditLedger,
    gateway: Producer,
    observer: Producer,
}

impl Fixture {
    fn new(mode: EnforcementMode) -> Self {
        let world = AuditTestWorld::new();
        let mut ledger = AuditLedger::new(world.ledger_id.clone());
        let gateway = Producer::new(&world, &mut ledger, "gateway", EnforcementMode::Gateway);
        let observer = Producer::new(&world, &mut ledger, "observer", mode);
        Self {
            world,
            ledger,
            gateway,
            observer,
        }
    }

    fn call(&self) -> ReceiptBody {
        sample_receipt_body(&self.gateway.instance.node_id, 1, T0, None, None)
    }

    fn plan(&self, correlation: CoverageCorrelation) -> CoveragePlan {
        CoveragePlan::new(
            spiffe("refund-agent"),
            BTreeSet::from([self.gateway.instance.clone()]),
            vec![CoverageObserver {
                instances: BTreeSet::from([self.observer.instance.clone()]),
                mode: self.observer.mode,
                correlation,
            }],
        )
        .unwrap()
    }

    fn finish(&mut self) {
        self.gateway.checkpoint(&self.world, &mut self.ledger);
        self.observer.checkpoint(&self.world, &mut self.ledger);
    }

    fn report(
        &self,
        correlation: CoverageCorrelation,
    ) -> tatarus_audit_ledger::coverage::CoverageReport {
        let end = T0.plus(Duration::from_secs(5));
        self.ledger
            .reconcile_coverage(&self.plan(correlation), T0, end, end)
            .unwrap()
    }
}

#[test]
fn exact_calls_reconcile_for_each_observer_mode_and_repeated_calls_keep_multiplicity() {
    for mode in [
        EnforcementMode::BoundarySidecar,
        EnforcementMode::CooperativeSidecar,
        EnforcementMode::Middleware,
        EnforcementMode::ToolHook,
    ] {
        let mut f = Fixture::new(mode);
        let call = f.call();
        for _ in 0..2 {
            f.gateway.append(&f.world, &mut f.ledger, call.clone());
            f.observer.append(&f.world, &mut f.ledger, call.clone());
        }
        f.finish();
        let report = f.report(CoverageCorrelation::Call);
        assert!(report.is_reconciled(), "{report:?}");
        assert_eq!(report.gateway_calls, 2);
        assert_eq!(report.observers[0].matched_gateway_calls, 2);
    }
}

#[test]
fn one_observation_cannot_cover_two_gateway_calls() {
    let mut f = Fixture::new(EnforcementMode::ToolHook);
    let call = f.call();
    f.gateway.append(&f.world, &mut f.ledger, call.clone());
    f.gateway.append(&f.world, &mut f.ledger, call.clone());
    f.observer.append(&f.world, &mut f.ledger, call);
    f.finish();
    let report = f.report(CoverageCorrelation::Call);
    assert!(!report.is_reconciled());
    assert_eq!(report.observers[0].matched_gateway_calls, 1);
    assert_eq!(report.observers[0].missing[0].sequence, 2);
}

#[test]
fn every_call_binding_is_checked_even_under_valid_signatures() {
    let changes: [fn(&mut ReceiptBody); 10] = [
        |r| r.txn = Txn::from_random([99; 16]),
        |r| r.sub = Subject::parse("usr_fedcba9876543210").unwrap(),
        |r| r.actor = spiffe("other-agent"),
        |r| r.trace_id = TraceId::parse("ffffffffffffffffffffffffffffffff").unwrap(),
        |r| r.backend = Some(BackendName::parse("other-backend").unwrap()),
        |r| r.tool = Some(ToolName::parse("other_tool").unwrap()),
        |r| r.tool_pin = Some(sha256(b"other-pin")),
        |r| r.arguments_keyed_hash = sha256(b"other-arguments"),
        |r| r.timestamp = T0.plus(Duration::from_secs(6)),
        |r| r.decision = ReceiptDecision::AdminAction,
    ];
    for change in changes {
        let mut f = Fixture::new(EnforcementMode::BoundarySidecar);
        let mut call = f.call();
        f.gateway.append(&f.world, &mut f.ledger, call.clone());
        change(&mut call);
        f.observer.append(&f.world, &mut f.ledger, call);
        f.finish();
        let report = f.report(CoverageCorrelation::Call);
        assert!(!report.is_reconciled());
        assert_eq!(report.observers[0].missing.len(), 1, "{report:?}");
        assert_eq!(report.observers[0].matched_gateway_calls, 0);
    }
}

#[test]
fn hook_events_cover_only_the_same_session_principal_and_actor() {
    let mut f = Fixture::new(EnforcementMode::ToolHook);
    let mut call = f.call();
    f.gateway.append(&f.world, &mut f.ledger, call.clone());
    call.tool = Some(ToolName::parse("local_read").unwrap());
    call.trace_id = TraceId::parse("ffffffffffffffffffffffffffffffff").unwrap();
    f.observer.append(&f.world, &mut f.ledger, call.clone());
    f.observer.append(&f.world, &mut f.ledger, call.clone());
    call.txn = Txn::from_random([99; 16]);
    f.gateway.append(&f.world, &mut f.ledger, call);
    f.finish();
    let report = f.report(CoverageCorrelation::Session);
    assert_eq!(report.observers[0].matched_gateway_calls, 1);
    assert_eq!(report.observers[0].missing.len(), 1);
    assert_eq!(report.observers[0].missing[0].sequence, 2);
    assert!(report.observers[0].unmatched.is_empty());
    assert!(!report.is_reconciled());
    assert_eq!(
        f.report(CoverageCorrelation::Call).observers[0].matched_gateway_calls,
        0
    );
}

#[test]
fn extra_observer_calls_are_reported_and_administrative_receipts_do_not_count() {
    let mut f = Fixture::new(EnforcementMode::Middleware);
    let call = f.call();
    f.gateway.append(&f.world, &mut f.ledger, call.clone());
    f.observer.append(&f.world, &mut f.ledger, call.clone());
    f.observer.append(&f.world, &mut f.ledger, call.clone());
    let mut administrative = call;
    administrative.decision = ReceiptDecision::AdminAction;
    f.gateway.append(&f.world, &mut f.ledger, administrative);
    f.finish();
    let report = f.report(CoverageCorrelation::Call);
    assert_eq!(report.gateway_calls, 1);
    assert_eq!(report.observers[0].unmatched.len(), 1);
    assert_eq!(report.observers[0].unmatched[0].sequence, 2);
    assert!(!report.is_reconciled());
}

#[test]
fn an_unassigned_pod_cannot_supply_the_missing_observation() {
    let mut f = Fixture::new(EnforcementMode::ToolHook);
    let call = f.call();
    let mut impostor = Producer::with_pod(
        &f.world,
        &mut f.ledger,
        "observer",
        EnforcementMode::ToolHook,
        PodUid::parse("pod-00000000-0000-4000-8000-000000000099").unwrap(),
    );
    f.gateway.append(&f.world, &mut f.ledger, call.clone());
    impostor.append(&f.world, &mut f.ledger, call);
    f.finish();
    let report = f.report(CoverageCorrelation::Call);
    assert_eq!(report.observers[0].missing.len(), 1);
    assert!(
        report
            .stream_findings
            .iter()
            .any(|finding| finding.instance == impostor.instance
                && finding.problem == CoverageStreamProblem::UnassignedProducer)
    );
}

#[test]
fn signed_receipt_cannot_promote_its_producer_to_gateway() {
    for claimed_mode in [EnforcementMode::Gateway, EnforcementMode::Middleware] {
        let mut f = Fixture::new(EnforcementMode::ToolHook);
        let plan = f.plan(CoverageCorrelation::Call);
        let call = f.call();
        f.gateway.append(&f.world, &mut f.ledger, call.clone());
        f.observer.mode = claimed_mode;
        f.observer.append(&f.world, &mut f.ledger, call);
        f.finish();
        let end = T0.plus(Duration::from_secs(5));
        let report = f.ledger.reconcile_coverage(&plan, T0, end, end).unwrap();
        assert_eq!(report.observers[0].missing.len(), 1);
        assert!(
            report
                .stream_findings
                .iter()
                .any(|finding| finding.problem == CoverageStreamProblem::InvalidMode)
        );
    }
}

#[test]
fn checkpoint_and_gap_evidence_are_required_even_when_every_call_matches() {
    let mut f = Fixture::new(EnforcementMode::BoundarySidecar);
    let call = f.call();
    f.gateway.append(&f.world, &mut f.ledger, call.clone());
    f.observer.append(&f.world, &mut f.ledger, call);
    assert!(!f.report(CoverageCorrelation::Call).is_reconciled());
    assert_eq!(f.report(CoverageCorrelation::Call).stream_findings.len(), 2);
    f.finish();
    assert!(f.report(CoverageCorrelation::Call).is_reconciled());
    f.ledger
        .mark_unflushed_disconnect_instance(&f.observer.instance, T0.plus(Duration::from_secs(1)))
        .unwrap();
    let report = f.report(CoverageCorrelation::Call);
    assert!(!report.is_reconciled());
    assert!(
        report
            .stream_findings
            .iter()
            .any(|finding| finding.problem == CoverageStreamProblem::OpenGap)
    );
}

#[test]
fn empty_traffic_and_invalid_windows_cannot_establish_coverage() {
    let mut f = Fixture::new(EnforcementMode::ToolHook);
    f.finish();
    let report = f.report(CoverageCorrelation::Call);
    assert!(report.stream_findings.is_empty());
    assert!(!report.is_reconciled());
    let plan = f.plan(CoverageCorrelation::Call);
    let later = T0.plus(Duration::from_secs(1));
    assert_eq!(
        f.ledger.reconcile_coverage(&plan, later, T0, later),
        Err(CoverageError::InvalidWindow)
    );
    assert_eq!(
        f.ledger.reconcile_coverage(&plan, T0, later, T0),
        Err(CoverageError::InvalidWindow)
    );
}

#[test]
fn deployment_roles_must_be_disjoint_and_nonempty() {
    let f = Fixture::new(EnforcementMode::ToolHook);
    let gateways = BTreeSet::from([f.gateway.instance.clone()]);
    for (instances, mode) in [
        (BTreeSet::new(), EnforcementMode::ToolHook),
        (gateways.clone(), EnforcementMode::ToolHook),
        (
            BTreeSet::from([f.observer.instance.clone()]),
            EnforcementMode::Gateway,
        ),
    ] {
        assert_eq!(
            CoveragePlan::new(
                spiffe("refund-agent"),
                gateways.clone(),
                vec![CoverageObserver {
                    instances,
                    mode,
                    correlation: CoverageCorrelation::Call,
                }]
            )
            .unwrap_err(),
            CoverageError::InvalidPlan
        );
    }
    assert_eq!(
        CoveragePlan::new(spiffe("refund-agent"), gateways, vec![]).unwrap_err(),
        CoverageError::InvalidPlan
    );
}
