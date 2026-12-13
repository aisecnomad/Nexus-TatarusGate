//! Three-way completeness reconciliation tests across Audit Ledger receipts, Token Service
//! mint records, and Receipt WAL dispatch intents (`OBS-051`, `OBS-076..081`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use common::{AuditTestWorld, T0, sample_receipt_body, spiffe};
use tatarus_audit_ledger::{AuditAlertKind, AuditLedger, SignedReceipt, reconcile_ledger_and_wal};
use tatarus_core::{
    BackendName, Jti, Namespace, OperationId, Outcome, ResourceUri, ScopeName, Subject, ToolName,
    Txn, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_trust::verify_node_chain;
use tatarus_wal::statement::{
    BundleVersions, DispatchIntent, DispatchOutcome, MintKind, MintRecord, Scopes, Statement,
};
use tatarus_wal::{StatementKind, WalAccess, WalRecord};

fn make_intent(node: &tatarus_core::SpiffeId, op: &OperationId, at: UnixMillis) -> DispatchIntent {
    let mut versions = BTreeMap::new();
    versions.insert(Namespace::parse("platform").unwrap(), 5);
    DispatchIntent {
        operation_id: op.clone(),
        node: node.clone(),
        time: at,
        txn: Txn::from_random([0x22; 16]),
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
        call_deadline: at.plus(Duration::from_secs(30)),
        high_impact: true,
        approval_h: None,
    }
}

/// The grants the WAL replicas of a deployment are configured with, and the ledger applies
/// again: an enforcement point writes intents and outcomes, and the Token Service writes mint
/// records and approval uses.
fn wal_writers(
    gateways: &[&tatarus_core::SpiffeId],
    token_service: &tatarus_core::SpiffeId,
) -> WalAccess {
    let access = WalAccess::new().allow_writer(
        token_service.clone(),
        [StatementKind::MintRecord, StatementKind::ApprovalUse],
    );
    gateways.iter().fold(access, |access, gateway| {
        access.allow_writer(
            (*gateway).clone(),
            [
                StatementKind::DispatchIntent,
                StatementKind::DispatchOutcome,
            ],
        )
    })
}

fn make_mint(
    token_node: &tatarus_core::SpiffeId,
    op: Option<OperationId>,
    jti: Jti,
    at: UnixMillis,
) -> MintRecord {
    MintRecord {
        operation_id: op,
        jti,
        txn: Txn::from_random([0x22; 16]),
        node: token_node.clone(),
        time: at,
        kind: MintKind::Exchange,
        sub: Subject::parse("usr_0123456789abcdef").unwrap(),
        actor: spiffe("refund-agent"),
        audience: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
        scope: Scopes::new(BTreeSet::from([
            ScopeName::parse("payments:refund").unwrap()
        ]))
        .unwrap(),
        hops_left: 1,
        approval_h: None,
        request_digest: Some(sha256(b"canonical-req")),
    }
}

#[test]
fn three_way_completeness_reconciliation_catches_orphan_tokens_missing_receipts_open_intents_and_forged_records()
 {
    let world = AuditTestWorld::new();
    let (gw_node, gw_key, gw_enrolled) = world.enrol_node("gateway-reconcile", T0);
    let (ts_node, ts_key, ts_enrolled) = world.enrol_node("token-service", T0);
    let writers = wal_writers(&[&gw_node], &ts_node);

    let gw_chain = Arc::new(gw_enrolled.chain);
    let ts_chain = Arc::new(ts_enrolled.chain);

    let mut ledger = AuditLedger::new(world.ledger_id);
    ledger
        .register_node_chain((*gw_chain).clone(), &world.roots, T0)
        .unwrap();
    ledger
        .register_node_chain((*ts_chain).clone(), &world.roots, T0)
        .unwrap();

    let op1 = OperationId::from_random([0x01; 16]);
    let jti1 = Jti::from_random([0xa1; 16]);

    let intent1 = WalRecord::sign(&Statement::Intent(make_intent(&gw_node, &op1, T0)), &gw_key)
        .unwrap()
        .with_chain(Arc::clone(&gw_chain));

    let mint1 = WalRecord::sign(
        &Statement::Mint(make_mint(&ts_node, Some(op1.clone()), jti1.clone(), T0)),
        &ts_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&ts_chain));

    let outcome1 = WalRecord::sign(
        &Statement::Outcome(DispatchOutcome {
            operation_id: op1.clone(),
            node: gw_node.clone(),
            time: T0.plus(Duration::from_secs(1)),
            outcome: Outcome::Committed,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        }),
        &gw_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&gw_chain));

    let verify_fn = |rec: &WalRecord, as_of: UnixMillis| {
        let chain = rec.chain().ok_or(tatarus_wal::RecordError::UnknownKey)?;
        let cert = verify_node_chain(chain, &world.roots, as_of)?;
        rec.verify(&cert)
    };

    // 1. `OBS-076`, `OBS-077`: Complete set of WAL records + matching AuditLedger receipt -> CLEAN!
    let mut r1_body = sample_receipt_body(
        &gw_node,
        1,
        T0.plus(Duration::from_secs(2)),
        Some(op1.clone()),
        Some(jti1),
    );
    r1_body.txn = Txn::from_random([0x22; 16]);
    let (r1, _link1) = SignedReceipt::sign(r1_body, None, &gw_key).unwrap();
    ledger
        .append_receipt(&r1, &world.roots, T0.plus(Duration::from_secs(2)))
        .unwrap();

    let check_time = T0.plus(Duration::from_secs(10 * 60));
    let clean_report = reconcile_ledger_and_wal(
        &ledger,
        &[intent1.clone(), mint1.clone(), outcome1.clone()],
        &writers,
        |r| verify_fn(r, check_time),
        check_time,
    );
    assert!(
        clean_report.is_clean(),
        "expected clean report, got: {clean_report:?}"
    );

    // 2. `OBS-076`, `OBS-078`, `OBS-079`, `OBS-080`, `OBS-081`, `OBS-051`:
    //    - Empty ledger (receipt removed) -> `RequestWithoutReceipt` (`OBS-079`)!
    //    - Orphan token in mint log (`op_orphan` with no intent, plus `jti_renewal` with no receipt)
    //      -> `TokenWithoutMatchingRequest` (`OBS-078`)!
    //    - Mid-call node kill leaving intent + mint (`op_crashed`) with no outcome past 5 min
    //      -> `IntentWithoutOutcome` (`OBS-080`, `OBS-051`: mint joins to intent, zero orphan mints)!
    //    - Forged intent signed by an unenrolled key -> `InvalidRecordSignature` (`OBS-081`)!
    let empty_ledger = AuditLedger::new(spiffe("audit-ledger"));

    let op_orphan = OperationId::from_random([0x02; 16]);
    let orphan_mint_dispatch = WalRecord::sign(
        &Statement::Mint(make_mint(
            &ts_node,
            Some(op_orphan.clone()),
            Jti::from_random([0xa2; 16]),
            T0,
        )),
        &ts_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&ts_chain));

    let jti_unreceipted = Jti::from_random([0xa3; 16]);
    let orphan_mint_non_dispatch = WalRecord::sign(
        &Statement::Mint(make_mint(&ts_node, None, jti_unreceipted.clone(), T0)),
        &ts_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&ts_chain));

    let op_crashed = OperationId::from_random([0x03; 16]);
    let crashed_intent = WalRecord::sign(
        &Statement::Intent(make_intent(&gw_node, &op_crashed, T0)),
        &gw_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&gw_chain));
    let crashed_mint = WalRecord::sign(
        &Statement::Mint(make_mint(
            &ts_node,
            Some(op_crashed.clone()),
            Jti::from_random([0xa4; 16]),
            T0,
        )),
        &ts_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&ts_chain));

    let rogue_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let op_forged = OperationId::from_random([0x04; 16]);
    let forged_intent = WalRecord::sign(
        &Statement::Intent(make_intent(&gw_node, &op_forged, T0)),
        &rogue_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&gw_chain)); // `rogue_key` != certified `gw_key`!

    let discrepancy_report = reconcile_ledger_and_wal(
        &empty_ledger,
        &[
            intent1,
            mint1,
            outcome1,
            orphan_mint_dispatch,
            orphan_mint_non_dispatch,
            crashed_intent,
            crashed_mint,
            forged_intent,
        ],
        &writers,
        |r| verify_fn(r, check_time),
        check_time,
    );

    assert!(discrepancy_report.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::RequestWithoutReceipt && a.operation_id.as_ref() == Some(&op1)
    }));
    assert!(discrepancy_report.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::TokenWithoutMatchingRequest
            && a.operation_id.as_ref() == Some(&op_orphan)
    }));
    assert!(discrepancy_report.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::TokenWithoutMatchingRequest
            && a.jti.as_ref() == Some(&jti_unreceipted)
    }));
    assert!(discrepancy_report.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::IntentWithoutOutcome
            && a.operation_id.as_ref() == Some(&op_crashed)
    }));
    // `OBS-051`: `crashed_mint` joined cleanly to `crashed_intent` — NOT reported as an unexplained token!
    assert!(!discrepancy_report.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::TokenWithoutMatchingRequest
            && a.operation_id.as_ref() == Some(&op_crashed)
    }));
    assert!(discrepancy_report.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::InvalidRecordSignature
            && a.operation_id.as_ref() == Some(&op_forged)
    }));
}

#[test]
fn reconciliation_catches_field_mismatches_denied_receipts_and_phantom_jtis() {
    use tatarus_audit_ledger::ReceiptDecision;

    let world = AuditTestWorld::new();
    let (gw_node, gw_key, gw_enrolled) = world.enrol_node("gateway-mismatch", T0);
    let (ts_node, ts_key, ts_enrolled) = world.enrol_node("token-svc-mismatch", T0);
    let writers = wal_writers(&[&gw_node], &ts_node);
    let gw_chain = Arc::new(gw_enrolled.chain);
    let ts_chain = Arc::new(ts_enrolled.chain);

    let op1 = OperationId::from_random([0x31; 16]);
    let jti1 = Jti::from_random([0xb1; 16]);
    let phantom_jti = Jti::from_random([0xfe; 16]);

    let intent1 = WalRecord::sign(&Statement::Intent(make_intent(&gw_node, &op1, T0)), &gw_key)
        .unwrap()
        .with_chain(Arc::clone(&gw_chain));
    let mint1 = WalRecord::sign(
        &Statement::Mint(make_mint(&ts_node, Some(op1.clone()), jti1.clone(), T0)),
        &ts_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&ts_chain));
    let outcome1 = WalRecord::sign(
        &Statement::Outcome(DispatchOutcome {
            operation_id: op1.clone(),
            node: gw_node.clone(),
            time: T0.plus(Duration::from_secs(1)),
            outcome: Outcome::Committed,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        }),
        &gw_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&gw_chain));

    let verify_fn = |rec: &WalRecord, as_of: UnixMillis| {
        let chain = rec.chain().ok_or(tatarus_wal::RecordError::UnknownKey)?;
        let cert = verify_node_chain(chain, &world.roots, as_of)?;
        rec.verify(&cert)
    };
    let check_time = T0.plus(Duration::from_secs(10 * 60));

    // Case A: Receipt with `Deny` / `NotSent` cannot mask a WAL-committed operation.
    let mut denied_ledger = AuditLedger::new(world.ledger_id.clone());
    denied_ledger
        .register_node_chain((*gw_chain).clone(), &world.roots, T0)
        .unwrap();
    let mut deny_body = sample_receipt_body(
        &gw_node,
        1,
        T0.plus(Duration::from_secs(2)),
        Some(op1.clone()),
        Some(jti1),
    );
    deny_body.txn = Txn::from_random([0x22; 16]);
    deny_body.decision = ReceiptDecision::Deny;
    deny_body.dispatch_outcome = Some(Outcome::NotSent);
    let (deny_r, _) = SignedReceipt::sign(deny_body, None, &gw_key).unwrap();
    denied_ledger
        .append_receipt(&deny_r, &world.roots, T0.plus(Duration::from_secs(2)))
        .unwrap();
    let deny_rep = reconcile_ledger_and_wal(
        &denied_ledger,
        &[intent1.clone(), mint1.clone(), outcome1.clone()],
        &writers,
        |r| verify_fn(r, check_time),
        check_time,
    );
    assert!(deny_rep.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::RequestWithoutReceipt && a.operation_id.as_ref() == Some(&op1)
    }));
    assert!(deny_rep.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::StructuralDiscrepancy && a.operation_id.as_ref() == Some(&op1)
    }));

    // Case B: Receipt with mismatched `txn` and phantom `minted_jti` is caught.
    let mut mismatch_ledger = AuditLedger::new(world.ledger_id);
    mismatch_ledger
        .register_node_chain((*gw_chain).clone(), &world.roots, T0)
        .unwrap();
    let mut bad_body = sample_receipt_body(
        &gw_node,
        1,
        T0.plus(Duration::from_secs(2)),
        Some(op1.clone()),
        Some(phantom_jti.clone()),
    );
    bad_body.txn = Txn::from_random([0x99; 16]); // disagrees with intent1/mint1 txn ([0x22; 16])
    let (bad_r, _) = SignedReceipt::sign(bad_body, None, &gw_key).unwrap();
    mismatch_ledger
        .append_receipt(&bad_r, &world.roots, T0.plus(Duration::from_secs(2)))
        .unwrap();
    let mismatch_rep = reconcile_ledger_and_wal(
        &mismatch_ledger,
        &[intent1, mint1, outcome1],
        &writers,
        |r| verify_fn(r, check_time),
        check_time,
    );
    assert!(mismatch_rep.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::RequestWithoutReceipt && a.operation_id.as_ref() == Some(&op1)
    }));
    assert!(mismatch_rep.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::StructuralDiscrepancy && a.jti.as_ref() == Some(&phantom_jti)
    }));
}

#[test]
fn cross_node_receipt_laundering_cannot_suppress_missing_receipt_or_mint_alerts() {
    let world = AuditTestWorld::new();
    let (honest_node, honest_key, honest_enrolled) = world.enrol_node("gateway-honest", T0);
    let (rogue_node, rogue_key, rogue_enrolled) = world.enrol_node("gateway-rogue", T0);
    let (ts_node, ts_key, ts_enrolled) = world.enrol_node("token-svc-attrib", T0);
    let writers = wal_writers(&[&honest_node, &rogue_node], &ts_node);

    let honest_chain = Arc::new(honest_enrolled.chain);
    let rogue_chain = Arc::new(rogue_enrolled.chain);
    let ts_chain = Arc::new(ts_enrolled.chain);

    let mut ledger = AuditLedger::new(world.ledger_id);
    ledger
        .register_node_chain((*honest_chain).clone(), &world.roots, T0)
        .unwrap();
    ledger
        .register_node_chain((*rogue_chain).clone(), &world.roots, T0)
        .unwrap();
    ledger
        .register_node_chain((*ts_chain).clone(), &world.roots, T0)
        .unwrap();

    let op_id = OperationId::from_random([0x77; 16]);
    let jti_op = Jti::from_random([0xc1; 16]);
    let jti_non_dispatch = Jti::from_random([0xc2; 16]);

    let intent = WalRecord::sign(
        &Statement::Intent(make_intent(&honest_node, &op_id, T0)),
        &honest_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&honest_chain));
    let mint = WalRecord::sign(
        &Statement::Mint(make_mint(&ts_node, Some(op_id.clone()), jti_op.clone(), T0)),
        &ts_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&ts_chain));
    let outcome = WalRecord::sign(
        &Statement::Outcome(DispatchOutcome {
            operation_id: op_id.clone(),
            node: honest_node,
            time: T0.plus(Duration::from_secs(1)),
            outcome: Outcome::Committed,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        }),
        &honest_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&honest_chain));
    let non_dispatch_mint = WalRecord::sign(
        &Statement::Mint(make_mint(&ts_node, None, jti_non_dispatch.clone(), T0)),
        &ts_key,
    )
    .unwrap()
    .with_chain(Arc::clone(&ts_chain));

    // `gateway-rogue` emits valid receipts on its own chain claiming `gateway-honest`'s `op_id`
    // and `token-svc-attrib`'s `jti_non_dispatch` (`TG-AUD-064`).
    let mut launder_op_body = sample_receipt_body(
        &rogue_node,
        1,
        T0.plus(Duration::from_secs(2)),
        Some(op_id.clone()),
        Some(jti_op),
    );
    launder_op_body.txn = Txn::from_random([0x22; 16]);
    let (launder_r1, link1) = SignedReceipt::sign(launder_op_body, None, &rogue_key).unwrap();
    ledger
        .append_receipt(&launder_r1, &world.roots, T0.plus(Duration::from_secs(2)))
        .unwrap();

    let mut launder_mint_body = sample_receipt_body(
        &rogue_node,
        2,
        T0.plus(Duration::from_secs(3)),
        None,
        Some(jti_non_dispatch.clone()),
    );
    launder_mint_body.txn = Txn::from_random([0x22; 16]);
    let (launder_r2, _) = SignedReceipt::sign(launder_mint_body, Some(link1), &rogue_key).unwrap();
    ledger
        .append_receipt(&launder_r2, &world.roots, T0.plus(Duration::from_secs(3)))
        .unwrap();

    let verify_fn = |rec: &WalRecord, as_of: UnixMillis| {
        let chain = rec.chain().ok_or(tatarus_wal::RecordError::UnknownKey)?;
        let cert = verify_node_chain(chain, &world.roots, as_of)?;
        rec.verify(&cert)
    };
    let check_time = T0.plus(Duration::from_secs(10 * 60));
    let report = reconcile_ledger_and_wal(
        &ledger,
        &[intent, mint, outcome, non_dispatch_mint],
        &writers,
        |r| verify_fn(r, check_time),
        check_time,
    );

    assert!(
        report.alerts.iter().any(|a| {
            a.kind == AuditAlertKind::RequestWithoutReceipt
                && a.operation_id.as_ref() == Some(&op_id)
        }),
        "rogue node receipt must not suppress RequestWithoutReceipt for honest node: {report:?}"
    );
    assert!(
        report.alerts.iter().any(|a| {
            a.kind == AuditAlertKind::TokenWithoutMatchingRequest
                && a.jti.as_ref() == Some(&jti_non_dispatch)
        }),
        "rogue node receipt must not suppress TokenWithoutMatchingRequest for Token Service mint: {report:?}"
    );
    assert!(
        report.alerts.iter().any(|a| {
            a.kind == AuditAlertKind::StructuralDiscrepancy
                && a.operation_id.as_ref() == Some(&op_id)
        }),
        "rogue node cross-instance receipt must raise StructuralDiscrepancy"
    );
}

#[test]
fn signed_execution_receipt_must_match_the_dispatch_pod_and_pinned_tool() {
    let world = AuditTestWorld::new();
    let (gateway, key, enrolled) = world.enrol_node("gateway-instance", T0);
    let (tokens, ts_key, ts_enrolled) = world.enrol_node("token-service", T0);
    let grants = wal_writers(&[&gateway], &tokens);
    let op = OperationId::from_random([0x51; 16]);
    let jti = Jti::from_random([0xd1; 16]);
    let intent = make_intent(&gateway, &op, T0);
    let chain = Arc::new(enrolled.chain);
    let from_gateway = |statement| {
        WalRecord::sign(&statement, &key)
            .unwrap()
            .with_chain(Arc::clone(&chain))
    };
    let wal = [
        from_gateway(Statement::Intent(intent.clone())),
        WalRecord::sign(
            &Statement::Mint(make_mint(&tokens, Some(op.clone()), jti.clone(), T0)),
            &ts_key,
        )
        .unwrap()
        .with_chain(Arc::new(ts_enrolled.chain)),
        from_gateway(Statement::Outcome(DispatchOutcome {
            operation_id: op.clone(),
            node: gateway.clone(),
            time: T0.plus(Duration::from_secs(1)),
            outcome: Outcome::Committed,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        })),
    ];
    let at = T0.plus(Duration::from_secs(2));
    let settled = T0.plus(Duration::from_secs(90));
    let mut receipt = sample_receipt_body(&gateway, 1, at, Some(op.clone()), Some(jti));
    receipt.txn = intent.txn;

    let report = |body, signer: &SigningKey, certificate: &tatarus_trust::NodeChain| {
        let mut ledger = AuditLedger::new(world.ledger_id.clone());
        ledger
            .register_node_chain(certificate.clone(), &world.roots, T0)
            .unwrap();
        let signed = SignedReceipt::sign(body, None, signer).unwrap().0;
        ledger.append_receipt(&signed, &world.roots, at).unwrap();
        reconcile_ledger_and_wal(
            &ledger,
            &wal,
            &grants,
            |r| r.verify_with_chain(r.chain().unwrap(), &world.roots, settled),
            settled,
        )
    };
    assert!(report(receipt.clone(), &key, &chain).is_clean());
    let mismatched = |result: tatarus_audit_ledger::LedgerReconciliationReport| {
        for expected in [
            AuditAlertKind::RequestWithoutReceipt,
            AuditAlertKind::StructuralDiscrepancy,
        ] {
            assert!(
                result
                    .alerts
                    .iter()
                    .any(|a| a.kind == expected && a.operation_id.as_ref() == Some(&op)),
                "{result:?}"
            );
        }
    };
    let pod = tatarus_core::PodUid::parse("pod-00000000-0000-4000-8000-000000000002").unwrap();
    let (_, other_key, other) = world.enrol_node_pod("gateway-instance", Some(pod.clone()), T0);
    let mut wrong_pod = receipt.clone();
    wrong_pod.pod_uid = Some(pod);
    mismatched(report(wrong_pod, &other_key, &other.chain));
    let mut wrong_backend = receipt.clone();
    wrong_backend.backend = Some(BackendName::parse("different-backend").unwrap());
    mismatched(report(wrong_backend, &key, &chain));
    let mut wrong_tool = receipt.clone();
    wrong_tool.tool = Some(ToolName::parse("different_tool").unwrap());
    mismatched(report(wrong_tool, &key, &chain));
    let mut wrong_pin = receipt.clone();
    wrong_pin.tool_pin = Some(sha256(b"different pin"));
    mismatched(report(wrong_pin, &key, &chain));
    let mut missing_outcome = receipt.clone();
    missing_outcome.dispatch_outcome = None;
    mismatched(report(missing_outcome, &key, &chain));
    receipt.tool_pin = None;
    mismatched(report(receipt, &key, &chain));
}

#[test]
fn a_mint_without_a_pod_requires_a_receipt_from_the_same_certified_key() {
    let world = AuditTestWorld::new();
    let name = "unbound-token-service";
    let (node, key, enrolled) = world.enrol_node_pod(name, None, T0);
    let (_, other_key, other) = world.enrol_node_pod(name, None, T0);
    let jti = Jti::from_random([0xc3; 16]);
    let mint = make_mint(&node, None, jti.clone(), T0);
    let mut receipt =
        common::sample_receipt_body_for_pod(&node, None, 1, T0, None, Some(jti.clone()));
    receipt.txn = mint.txn.clone();
    receipt.dispatch_outcome = None;
    let record = WalRecord::sign(&Statement::Mint(mint), &key)
        .unwrap()
        .with_chain(Arc::new(enrolled.chain.clone()));
    let now = T0.plus(Duration::from_secs(60));
    let check = |chain, signer: &SigningKey| {
        let mut ledger = AuditLedger::new(world.ledger_id.clone());
        ledger.register_node_chain(chain, &world.roots, T0).unwrap();
        let signed = SignedReceipt::sign(receipt.clone(), None, signer)
            .unwrap()
            .0;
        ledger.append_receipt(&signed, &world.roots, T0).unwrap();
        reconcile_ledger_and_wal(
            &ledger,
            std::slice::from_ref(&record),
            &wal_writers(&[], &node),
            |r| r.verify_with_chain(r.chain().unwrap(), &world.roots, now),
            now,
        )
    };
    assert!(check(enrolled.chain, &key).is_clean());
    let report = check(other.chain, &other_key);
    assert!(report.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::TokenWithoutMatchingRequest && a.jti.as_ref() == Some(&jti)
    }));
    assert!(report.alerts.iter().any(|a| {
        a.kind == AuditAlertKind::StructuralDiscrepancy && a.jti.as_ref() == Some(&jti)
    }));
}

#[test]
fn a_mint_and_an_approval_use_signed_by_an_enforcement_point_do_not_stand_in_for_the_token_services()
 {
    use tatarus_wal::statement::{ApprovalUse, Approver, Approvers};

    let world = AuditTestWorld::new();
    let (gw_node, gw_key, gw_enrolled) = world.enrol_node("gateway-forger", T0);
    let (ts_node, _ts_key, _ts_enrolled) = world.enrol_node("token-svc-absent", T0);
    let gw_chain = Arc::new(gw_enrolled.chain);
    let writers = wal_writers(&[&gw_node], &ts_node);

    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    ledger
        .register_node_chain((*gw_chain).clone(), &world.roots, T0)
        .unwrap();

    // A high-impact call that committed. The Token Service wrote nothing for it: no token was
    // minted through it, which is what reconciliation exists to notice.
    let op = OperationId::from_random([0x91; 16]);
    let jti = Jti::from_random([0xd1; 16]);
    let approval_h = sha256(b"approved-request");
    let sign = |statement: Statement| {
        WalRecord::sign(&statement, &gw_key)
            .unwrap()
            .with_chain(Arc::clone(&gw_chain))
    };
    let intent = sign(Statement::Intent(DispatchIntent {
        approval_h: Some(approval_h),
        ..make_intent(&gw_node, &op, T0)
    }));
    let outcome = sign(Statement::Outcome(DispatchOutcome {
        operation_id: op.clone(),
        node: gw_node.clone(),
        time: T0.plus(Duration::from_secs(1)),
        outcome: Outcome::Committed,
        backend_reference: None,
        response_withheld: false,
        resolved_by: None,
    }));

    let mut receipt_body = sample_receipt_body(
        &gw_node,
        1,
        T0.plus(Duration::from_secs(2)),
        Some(op.clone()),
        Some(jti.clone()),
    );
    receipt_body.txn = Txn::from_random([0x22; 16]);
    let (receipt, _) = SignedReceipt::sign(receipt_body, None, &gw_key).unwrap();
    ledger
        .append_receipt(&receipt, &world.roots, T0.plus(Duration::from_secs(2)))
        .unwrap();

    let verify_fn = |rec: &WalRecord, as_of: UnixMillis| {
        let chain = rec.chain().ok_or(tatarus_wal::RecordError::UnknownKey)?;
        let cert = verify_node_chain(chain, &world.roots, as_of)?;
        rec.verify(&cert)
    };
    let check_time = T0.plus(Duration::from_secs(10 * 60));
    let structural = |report: &tatarus_audit_ledger::LedgerReconciliationReport| {
        report
            .alerts
            .iter()
            .filter(|a| {
                a.kind == AuditAlertKind::StructuralDiscrepancy
                    && a.operation_id.as_ref() == Some(&op)
            })
            .map(|a| a.summary)
            .collect::<Vec<_>>()
    };

    let honest = reconcile_ledger_and_wal(
        &ledger,
        &[intent.clone(), outcome.clone()],
        &writers,
        |r| verify_fn(r, check_time),
        check_time,
    );
    let gaps = structural(&honest);
    for missing in [
        tatarus_wal::FindingKind::HighImpactWithoutMint,
        tatarus_wal::FindingKind::ApprovedWithoutApprovalUse,
    ] {
        assert!(gaps.contains(&missing.summary()), "{missing:?}: {honest:?}");
    }

    // The enforcement point signs both missing records with its own enrolled audit key. Each
    // signature is good. The mint names the enforcement point as its writer, and an approval
    // use names no writer at all.
    let forged_mint = sign(Statement::Mint(MintRecord {
        approval_h: Some(approval_h),
        ..make_mint(&gw_node, Some(op.clone()), jti, T0)
    }));
    let forged_use = sign(Statement::ApprovalUse(ApprovalUse {
        ticket_id: tatarus_core::TicketId::from_random([0xe1; 16]),
        h: approval_h,
        txn: Txn::from_random([0x22; 16]),
        approvers: Approvers::new(vec![Approver {
            person: tatarus_core::PersonId::parse("person:alice").unwrap(),
            key_id: gw_key.public_key().key_id(),
        }])
        .unwrap(),
        time: T0,
        operation_id: op.clone(),
    }));
    for forged in [&forged_mint, &forged_use] {
        assert!(verify_fn(forged, check_time).is_ok());
    }

    let report = reconcile_ledger_and_wal(
        &ledger,
        &[intent, outcome, forged_mint.clone(), forged_use.clone()],
        &writers,
        |r| verify_fn(r, check_time),
        check_time,
    );
    // The gaps are still reported, and so is each forgery (`OBS-081`).
    assert_eq!(structural(&report), gaps, "{report:?}");
    for forged in [&forged_mint, &forged_use] {
        assert!(
            report.alerts.iter().any(|a| {
                a.kind == AuditAlertKind::InvalidRecordSignature
                    && a.wal_record_digests == vec![forged.digest()]
            }),
            "{report:?}"
        );
    }
}

#[cfg(unix)]
#[path = "reconciliation/journal_mtls.rs"]
mod journal_mtls;
