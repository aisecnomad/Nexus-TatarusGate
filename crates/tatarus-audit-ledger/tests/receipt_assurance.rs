//! Mode labels at receipt production, live ledger ingestion and spool recovery (THR-068, OBS-044).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::{AuditTestWorld, T0, sample_receipt_body};
use tatarus_audit_ledger::{
    AuditLedger, GapStatus, LedgerError, ReceiptBody, ReceiptEnvelopePayload, SignedReceipt,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{EnforcementMode, Sha256Digest};
use tatarus_crypto::{SigningKey, dsse, sha256};
use tatarus_trust::payload_type;

#[test]
fn mode_and_assurance_survive_signed_ledger_ingestion_and_export() {
    use EnforcementMode::{BoundarySidecar, CooperativeSidecar, Gateway, Middleware, ToolHook};
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    for (name, mode, lower_assurance) in [
        ("gateway", Gateway, false),
        ("boundary-sidecar", BoundarySidecar, false),
        ("cooperative-sidecar", CooperativeSidecar, true),
        ("middleware", Middleware, true),
        ("tool-hook", ToolHook, true),
        ("cautious-gateway", Gateway, true),
        ("cautious-sidecar", BoundarySidecar, true),
    ] {
        let (node, key, enrolled) = world.enrol_node(name, T0);
        ledger
            .register_node_chain(enrolled.chain, &world.roots, T0)
            .unwrap();
        let body = ReceiptBody {
            mode,
            lower_assurance,
            ..sample_receipt_body(&node, 1, T0, None, None)
        };
        let expected_hash = sha256(&canonical_bytes_of(&body).unwrap());
        let (receipt, _) = SignedReceipt::sign(body.clone(), None, &key).unwrap();
        ledger.append_receipt(&receipt, &world.roots, T0).unwrap();
        let pack = ledger.export_evidence_pack(T0, T0);
        let stored = &pack.receipts_by_instance[&body.instance_id()][0];
        assert_eq!(stored.body, body);
        assert_eq!(stored.receipt_hash, expected_hash);
    }
}

// Model an older producer signing canonical bytes with its enrolled key.
fn historical_receipt(
    body: ReceiptBody,
    prev_receipt_hash: Option<Sha256Digest>,
    key: &SigningKey,
) -> SignedReceipt {
    let payload = ReceiptEnvelopePayload {
        receipt_hash: sha256(&canonical_bytes_of(&body).unwrap()),
        body,
        prev_receipt_hash,
    };
    let bytes = canonical_bytes_of(&payload).unwrap();
    SignedReceipt {
        envelope: dsse::sign(payload_type::RECEIPT, &bytes, &[key]).unwrap(),
    }
}

#[test]
fn missing_cooperative_label_refuses_signing_append_and_recovery_atomically() {
    use EnforcementMode::{CooperativeSidecar, Middleware, ToolHook};
    let world = AuditTestWorld::new();
    for mode in [CooperativeSidecar, Middleware, ToolHook] {
        let (node, key, enrolled) = world.enrol_node("agent-host", T0);
        let mut ledger = AuditLedger::new(world.ledger_id.clone());
        ledger
            .register_node_chain(enrolled.chain, &world.roots, T0)
            .unwrap();
        let body = |seq, lower_assurance| ReceiptBody {
            mode,
            lower_assurance,
            ..sample_receipt_body(&node, seq, T0, None, None)
        };
        let instance = body(1, true).instance_id();
        let missing_label = |seq| LedgerError::MissingLowerAssurance {
            instance: instance.clone(),
            mode,
            seq,
        };
        let initial_root = ledger.current_merkle_root_for_instance(&instance);
        assert_eq!(
            SignedReceipt::sign(body(1, false), None, &key),
            Err(missing_label(1))
        );
        let historical = historical_receipt(body(1, false), None, &key);
        assert_eq!(
            ledger.append_receipt(&historical, &world.roots, T0),
            Err(missing_label(1))
        );
        assert_eq!(ledger.chain_len_for_instance(&instance), 0);
        assert_eq!(
            ledger.current_merkle_root_for_instance(&instance),
            initial_root
        );
        assert!(ledger.gaps_for_instance(&instance).is_empty());

        let (first, first_link) = SignedReceipt::sign(body(1, true), None, &key).unwrap();
        ledger.append_receipt(&first, &world.roots, T0).unwrap();
        let first_root = ledger.current_merkle_root_for_instance(&instance);
        let gap = ledger
            .mark_unflushed_disconnect_instance(&instance, T0)
            .unwrap();
        let (second, second_link) =
            SignedReceipt::sign(body(2, true), Some(first_link), &key).unwrap();
        let bad_third = historical_receipt(body(3, false), Some(second_link), &key);
        assert_eq!(
            ledger.recover_spool_gap_instance(
                &instance,
                &[second.clone(), bad_third],
                &world.roots,
                T0
            ),
            Err(missing_label(3))
        );
        assert_eq!(ledger.chain_len_for_instance(&instance), 1);
        assert_eq!(
            ledger.current_merkle_root_for_instance(&instance),
            first_root
        );
        assert_eq!(ledger.gaps_for_instance(&instance), &[gap]);

        let (third, _) = SignedReceipt::sign(body(3, true), Some(second_link), &key).unwrap();
        let recovered = ledger
            .recover_spool_gap_instance(&instance, &[second, third], &world.roots, T0)
            .unwrap();
        assert_eq!(
            recovered.status,
            GapStatus::ClosedByVerifiedSpool {
                recovered_through_seq: 3,
                closed_at: T0
            }
        );
        assert_eq!(ledger.chain_len_for_instance(&instance), 3);
    }
}
