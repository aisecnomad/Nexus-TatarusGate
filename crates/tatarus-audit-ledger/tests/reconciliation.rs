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
use tatarus_wal::WalRecord;
use tatarus_wal::statement::{
    BundleVersions, DispatchIntent, DispatchOutcome, MintKind, MintRecord, Scopes, Statement,
};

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
        policy_bundle_versions: BundleVersions::new(versions).unwrap(),
        revocation_seq: 10,
        call_deadline: at.plus(Duration::from_secs(30)),
        high_impact: true,
        approval_h: None,
    }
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
