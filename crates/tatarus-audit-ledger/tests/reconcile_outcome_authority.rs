//! The outcome an Audit Ledger receipt states is checked against the Receipt WAL's
//! authoritative outcome for its operation, chosen deterministically, and an empty set
//! of outcomes never agrees by default (`OBS-076`, `OBS-080`).
//!
//! The authority is the dispatch-ended outcome the dispatching instance signed; failing
//! that, a resolution that settles the operation; failing both, nothing, which is
//! tolerated only until the WAL itself reports the intent as having no outcome.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::{AuditTestWorld, T0, sample_receipt_body, spiffe};
use tatarus_audit_ledger::{
    AuditAlertKind, AuditLedger, LedgerReconciliationReport, SignedReceipt,
    reconcile_ledger_and_wal,
};
use tatarus_core::limits::audit::INTENT_WITHOUT_OUTCOME_AFTER;
use tatarus_core::{
    BackendName, Namespace, OperationId, Outcome, PodUid, ResourceUri, SpiffeId, Subject, ToolName,
    Txn, UnixMillis,
};
use tatarus_crypto::{SigningKey, sha256};
use tatarus_trust::NodeChain;
use tatarus_wal::statement::{
    BundleVersions, DispatchIntent, DispatchOutcome, Resolution, Statement,
};
use tatarus_wal::{StatementKind, WalAccess, WalRecord};

/// The summary of the ledger's own per-receipt consistency alert.
const RECEIPT_DISAGREES: &str = "An Audit Ledger receipt disagrees with the Receipt WAL intent, outcome, or minted token for its operation.";

const TXN: [u8; 16] = [0x22; 16];

struct Signer {
    node: SpiffeId,
    key: SigningKey,
    chain: Arc<NodeChain>,
}

impl Signer {
    fn sign(&self, statement: &Statement) -> WalRecord {
        WalRecord::sign(statement, &self.key)
            .unwrap()
            .with_chain(Arc::clone(&self.chain))
    }

    fn outcome(
        &self,
        op: &OperationId,
        outcome: Outcome,
        resolved_by: Option<Resolution>,
    ) -> WalRecord {
        self.sign(&Statement::Outcome(DispatchOutcome {
            operation_id: op.clone(),
            node: self.node.clone(),
            time: T0.plus(Duration::from_secs(1)),
            outcome,
            backend_reference: None,
            response_withheld: false,
            resolved_by,
        }))
    }
}

struct Scenario {
    world: AuditTestWorld,
    gateway: Signer,
    other_pod: Signer,
    resolver: Signer,
    writers: WalAccess,
    op: OperationId,
}

impl Scenario {
    fn new() -> Self {
        let world = AuditTestWorld::new();
        let enrol = |name: &str, pod: Option<PodUid>| {
            let (node, key, enrolled) = world.enrol_node_pod(name, pod, T0);
            Signer {
                node,
                key,
                chain: Arc::new(enrolled.chain),
            }
        };
        let gateway = enrol("gateway-outcome", Some(common::default_pod_uid()));
        // A second pod of the same workload: granted the same kinds, but not the
        // instance that dispatched the call.
        let other_pod = enrol(
            "gateway-outcome",
            Some(PodUid::parse("pod-00000000-0000-4000-8000-000000000002").unwrap()),
        );
        let resolver = enrol("outcome-resolver", None);
        let writers = WalAccess::new()
            .allow_writer(
                gateway.node.clone(),
                [
                    StatementKind::DispatchIntent,
                    StatementKind::DispatchOutcome,
                ],
            )
            .allow_resolver(resolver.node.clone());
        Self {
            world,
            gateway,
            other_pod,
            resolver,
            writers,
            op: OperationId::from_random([0x6c; 16]),
        }
    }

    fn intent(&self) -> DispatchIntent {
        let mut versions = BTreeMap::new();
        versions.insert(Namespace::parse("platform").unwrap(), 5);
        DispatchIntent {
            operation_id: self.op.clone(),
            node: self.gateway.node.clone(),
            time: T0,
            txn: Txn::from_random(TXN),
            sub: Subject::parse("usr_0123456789abcdef").unwrap(),
            actor: spiffe("refund-agent"),
            backend: BackendName::parse("payments-mcp").unwrap(),
            tool: ToolName::parse("issue_refund").unwrap(),
            target: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
            request_digest: sha256(b"canonical-req"),
            idempotency_key_digest: Some(sha256(b"idem-1")),
            tool_pin: sha256(b"pinned-tool-def"),
            registry_version: 2,
            task_grant_digest: None,
            policy_bundle_versions: BundleVersions::new(versions).unwrap(),
            revocation_seq: 10,
            call_deadline: T0.plus(Duration::from_secs(30)),
            // A call that needs no mint, so that the only evidence is the intent,
            // its outcomes and the receipt.
            high_impact: false,
            approval_h: None,
        }
    }

    /// The moment after which the WAL reports the intent as having no outcome.
    fn overdue(&self) -> UnixMillis {
        self.intent()
            .call_deadline
            .plus(INTENT_WITHOUT_OUTCOME_AFTER)
    }

    /// Reconciles one receipt stating `receipt_outcome`, signed by the dispatching
    /// gateway, against the intent and `outcomes`, at `now`.
    fn reconcile(
        &self,
        receipt_outcome: Outcome,
        outcomes: &[WalRecord],
        now: UnixMillis,
    ) -> LedgerReconciliationReport {
        let mut ledger = AuditLedger::new(self.world.ledger_id.clone());
        ledger
            .register_node_chain((*self.gateway.chain).clone(), &self.world.roots, T0)
            .unwrap();
        let at = T0.plus(Duration::from_secs(2));
        let mut body = sample_receipt_body(&self.gateway.node, 1, at, Some(self.op.clone()), None);
        body.txn = Txn::from_random(TXN);
        body.dispatch_outcome = Some(receipt_outcome);
        let (receipt, _) = SignedReceipt::sign(body, None, &self.gateway.key).unwrap();
        ledger
            .append_receipt(&receipt, &self.world.roots, at)
            .unwrap();

        let mut wal = vec![self.gateway.sign(&Statement::Intent(self.intent()))];
        wal.extend_from_slice(outcomes);
        reconcile_ledger_and_wal(
            &ledger,
            &wal,
            &self.writers,
            |r| r.verify_with_chain(r.chain().unwrap(), &self.world.roots, now),
            now,
        )
    }

    fn disagrees(&self, report: &LedgerReconciliationReport) -> bool {
        report.alerts.iter().any(|a| {
            a.kind == AuditAlertKind::StructuralDiscrepancy
                && a.operation_id.as_ref() == Some(&self.op)
                && a.summary == RECEIPT_DISAGREES
        })
    }
}

fn late() -> UnixMillis {
    T0.plus(Duration::from_secs(60 * 60))
}

#[test]
fn a_receipt_that_matches_the_dispatch_ended_outcome_is_clean() {
    let s = Scenario::new();
    let ended = s.gateway.outcome(&s.op, Outcome::Committed, None);
    let report = s.reconcile(Outcome::Committed, &[ended], late());
    assert!(report.is_clean(), "{report:?}");
}

#[test]
fn a_receipt_that_contradicts_the_dispatch_ended_outcome_is_a_discrepancy() {
    let s = Scenario::new();
    let ended = s.gateway.outcome(&s.op, Outcome::Committed, None);
    let report = s.reconcile(Outcome::Rejected, &[ended], late());
    assert!(s.disagrees(&report), "{report:?}");
}

#[test]
fn a_resolution_does_not_replace_the_dispatch_ended_outcome() {
    let s = Scenario::new();
    let wal = [
        s.gateway.outcome(&s.op, Outcome::Unknown, None),
        s.gateway
            .outcome(&s.op, Outcome::Rejected, Some(Resolution::StatusLookup)),
    ];
    // The dispatch ended unknown and a status call found it rejected: a receipt of
    // `unknown` is the legitimate flow.
    let report = s.reconcile(Outcome::Unknown, &wal, late());
    assert!(!s.disagrees(&report), "{report:?}");
    assert!(report.is_clean(), "{report:?}");
    // A receipt that says the dispatch ended rejected contradicts the outcome the
    // same instance signed for how it ended, whatever was resolved later.
    let report = s.reconcile(Outcome::Rejected, &wal, late());
    assert!(s.disagrees(&report), "{report:?}");
}

#[test]
fn a_persons_decision_alone_is_compared_and_never_matches_vacuously() {
    let s = Scenario::new();
    // The dispatch-ended outcome was set aside as undeliverable and a person decided.
    let decided = s
        .resolver
        .outcome(&s.op, Outcome::Rejected, Some(Resolution::Person));

    // Before: every outcome had `resolved_by`, the filtered set was empty and any
    // receipt agreed with it.
    let report = s.reconcile(Outcome::Committed, std::slice::from_ref(&decided), late());
    assert!(s.disagrees(&report), "{report:?}");

    // The person's decision agrees with a receipt that says the same...
    let report = s.reconcile(Outcome::Rejected, std::slice::from_ref(&decided), late());
    assert!(!s.disagrees(&report), "{report:?}");
    // ...and with one that says the dispatch ended unknown, which it settles.
    let report = s.reconcile(Outcome::Unknown, std::slice::from_ref(&decided), late());
    assert!(!s.disagrees(&report), "{report:?}");
}

#[test]
fn a_missing_outcome_is_tolerated_only_until_the_wal_reports_it() {
    let s = Scenario::new();
    let deadline = s.overdue();

    // The outcome is still in its journal's retry: no discrepancy yet.
    let in_flight = s.reconcile(
        Outcome::Committed,
        &[],
        deadline.minus(Duration::from_millis(1)),
    );
    assert!(!s.disagrees(&in_flight), "{in_flight:?}");

    // From the moment the WAL reports the intent without outcome, the receipt names
    // an outcome the WAL does not hold, and both are reported.
    for now in [deadline, late()] {
        let report = s.reconcile(Outcome::Committed, &[], now);
        assert!(s.disagrees(&report), "{report:?}");
        assert!(
            report.alerts.iter().any(|a| {
                a.kind == AuditAlertKind::IntentWithoutOutcome
                    && a.operation_id.as_ref() == Some(&s.op)
            }),
            "{report:?}"
        );
    }
}

#[test]
fn an_outcome_signed_by_another_instance_cannot_vouch_for_the_receipt() {
    let s = Scenario::new();
    // Another pod of the same workload signs a matching outcome for the operation the
    // dispatching pod's receipt names. It closes nothing, so it supports nothing.
    let foreign = s.other_pod.outcome(&s.op, Outcome::Committed, None);
    let report = s.reconcile(Outcome::Committed, std::slice::from_ref(&foreign), late());
    assert!(s.disagrees(&report), "{report:?}");

    // The dispatching pod's own outcome, beside it, is the authority again.
    let own = s.gateway.outcome(&s.op, Outcome::Committed, None);
    let report = s.reconcile(Outcome::Committed, &[foreign, own], late());
    assert!(!s.disagrees(&report), "{report:?}");
}
