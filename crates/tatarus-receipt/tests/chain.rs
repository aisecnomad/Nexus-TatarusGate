//! Receipt chain, checkpoint and dispatch-record tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use tatarus_crypto::Ed25519Signer;
use tatarus_receipt::{
    ChainStart, ChainWriter, DispatchIntent, EnforcementMode, Event, Finding, KeyRing, MintHold,
    MintRecord, OpenOperations, Outcome, ReceiptFields, Resolution, chain_matches_checkpoint,
    reconcile, rfc3339_millis, sign_checkpoint, verify_chain, verify_checkpoint,
};

fn signer(byte: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&[byte; 32]).unwrap()
}

fn decision(i: u64, decision: &str) -> ReceiptFields {
    let mut f = ReceiptFields::new(
        rfc3339_millis(1_796_311_845_000 + i),
        "gw-node-1".into(),
        Event::Decision,
        EnforcementMode::Gateway,
        decision,
        if decision == "allow" {
            "allowed"
        } else {
            "policy_denied"
        },
    );
    f.txn = Some("del-6f1c2a8e-7d3b-4c1e-9a55-0b9d1e2f3a4b".into());
    f.sub = Some("usr_8Qm2".into());
    f.actor = Some("spiffe://prod.example/ns/payments/sa/agent".into());
    f.tool_name = Some("transfer".into());
    f.target = Some("https://payments.internal.example".into());
    f.stage = Some(5);
    f.bundle_version = Some(42);
    f.argument_zones.insert("amount_usd".into(), "Z2".into());
    f
}

fn chain(n: u64) -> (ChainWriter, String, KeyRing) {
    let mut w = ChainWriter::new(signer(1));
    let mut log = String::new();
    for i in 0..n {
        log.push_str(
            &w.append(&decision(i, if i % 3 == 0 { "deny" } else { "allow" }))
                .unwrap()
                .line,
        );
    }
    let mut ring = KeyRing::new();
    ring.trust(w.public_key());
    (w, log, ring)
}

#[test]
fn appended_chain_verifies_and_matches_its_checkpoint() {
    let (w, log, ring) = chain(25);
    let report = verify_chain(&log, &ring, &ChainStart::default());
    assert!(report.verified(), "{:?}", report.errors);
    assert_eq!(report.count, 25);
    assert_eq!(report.merkle_root, w.merkle_root());
    assert_eq!(report.last_hash.as_deref(), Some(w.last_hash()));

    let checkpoint = sign_checkpoint(&w, "gw-node-1", &rfc3339_millis(1_796_311_855_000)).unwrap();
    let cp = verify_checkpoint(&checkpoint, &ring).unwrap();
    assert_eq!(cp.tree_size, 25);
    assert!(chain_matches_checkpoint(&report, &cp));
}

#[test]
fn every_body_field_is_present_and_hashed() {
    let (_, log, _) = chain(1);
    let line = log.lines().next().unwrap();
    for field in [
        "argument_zones",
        "approval_digest",
        "op_id",
        "inspection_depth",
        "gap",
        "assurance",
    ] {
        assert!(line.contains(&format!("\"{field}\":")), "{field} missing");
    }
    assert_eq!(tatarus_receipt::body_field_count(), 50);
}

#[test]
fn tampering_with_any_receipt_is_detected() {
    let (_, log, ring) = chain(5);
    let lines: Vec<&str> = log.lines().collect();

    // Edit a body field: hash mismatch.
    let tampered = log.replacen("\"decision\":\"deny\"", "\"decision\":\"allow\"", 1);
    assert!(!verify_chain(&tampered, &ring, &ChainStart::default()).verified());

    // Drop a receipt: seq and prev_hash break.
    let dropped = format!("{}\n{}\n", lines[0], lines[2..].join("\n"));
    let report = verify_chain(&dropped, &ring, &ChainStart::default());
    assert!(report.errors.iter().any(|e| e.contains("seq")));
    assert!(report.errors.iter().any(|e| e.contains("prev_hash")));

    // Reorder two receipts.
    let reordered = format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2..].join("\n"));
    assert!(!verify_chain(&reordered, &ring, &ChainStart::default()).verified());

    // Truncated final newline.
    assert!(!verify_chain(log.trim_end(), &ring, &ChainStart::default()).verified());
}

#[test]
fn unknown_or_missing_fields_are_refused() {
    let (_, log, ring) = chain(1);
    let extra = log.replacen("{\"actor\"", "{\"x_extra\":1,\"actor\"", 1);
    let report = verify_chain(&extra, &ring, &ChainStart::default());
    assert!(!report.verified());
    let missing = log.replacen("\"model\":null,", "", 1);
    assert!(!verify_chain(&missing, &ring, &ChainStart::default()).verified());
    let dup = log.replacen("{\"actor\"", "{\"actor\":\"x\",\"actor\"", 1);
    assert!(!verify_chain(&dup, &ring, &ChainStart::default()).verified());
}

#[test]
fn signatures_are_required_and_keys_must_be_trusted() {
    let (_, log, _) = chain(2);
    let mut other = KeyRing::new();
    other.trust(signer(2).public_key());
    let report = verify_chain(&log, &other, &ChainStart::default());
    assert!(
        report.errors.iter().all(|e| e.contains("not trusted")),
        "{:?}",
        report.errors
    );

    // A receipt re-signed by an attacker key with the right hash still fails.
    let mut forged = ChainWriter::new(signer(9));
    let forged_log = forged.append(&decision(0, "allow")).unwrap().line;
    let (_, _, ring) = chain(0);
    assert!(!verify_chain(&forged_log, &ring, &ChainStart::default()).verified());

    // Stripping the signature is refused, never downgraded to hash-only.
    let unsigned = log.lines().next().unwrap().to_owned();
    let start = unsigned.find("\"signature\":\"").unwrap() + 13;
    let end = start + unsigned[start..].find('"').unwrap();
    let mut stripped = unsigned.clone();
    stripped.replace_range(start..end, "");
    let (_, _, ring) = chain(0);
    let mut ring2 = ring;
    ring2.trust(signer(1).public_key());
    assert!(!verify_chain(&format!("{stripped}\n"), &ring2, &ChainStart::default()).verified());
}

#[test]
fn a_mid_chain_segment_verifies_from_its_declared_start() {
    let (_, log, ring) = chain(6);
    let lines: Vec<&str> = log.lines().collect();
    let full = verify_chain(&log, &ring, &ChainStart::default());
    assert!(full.verified());
    let head = verify_chain(
        &format!("{}\n{}\n{}\n", lines[0], lines[1], lines[2]),
        &ring,
        &ChainStart::default(),
    );
    let tail = format!("{}\n", lines[3..].join("\n"));
    let start = ChainStart {
        seq: 3,
        prev_hash: head.last_hash.clone().unwrap(),
    };
    assert!(verify_chain(&tail, &ring, &start).verified());
    assert!(!verify_chain(&tail, &ring, &ChainStart::default()).verified());
}

#[test]
fn checkpoint_signature_and_shape_are_checked() {
    let (w, _, ring) = chain(3);
    let cp = sign_checkpoint(&w, "gw-node-1", "2026-12-03T00:00:00.000Z").unwrap();
    assert!(
        verify_checkpoint(&cp.replacen("\"tree_size\":3", "\"tree_size\":2", 1), &ring).is_err()
    );
    let mut other = KeyRing::new();
    other.trust(signer(3).public_key());
    assert!(verify_checkpoint(&cp, &other).is_err());
}

fn intent(op: &str, deadline_ms: u64, shape: &str) -> DispatchIntent {
    DispatchIntent {
        op_id: op.into(),
        txn: "del-1".into(),
        target: "https://payments.internal.example".into(),
        tool_name: "transfer".into(),
        tool_pin: "sha256:2f43920647b2a0adfec9e57790fd6df58249e39ac95fde9007541c776ccafed5".into(),
        request_digest: format!("sha256:{}", "a".repeat(64)),
        shape_digest: shape.into(),
        idempotency_key: Some("idem-1".into()),
        registry_entry_version: 7,
        bundle_version: 42,
        revocation_list_seq: 1001,
        deadline_ms,
    }
}

#[test]
fn intent_is_receipted_with_its_operation_fields() {
    let mut w = ChainWriter::new(signer(1));
    let f = intent("op-1", 1_000, "s1").receipt_fields(
        rfc3339_millis(0),
        "gw-node-1".into(),
        EnforcementMode::Gateway,
    );
    let line = w.append(&f).unwrap().line;
    assert!(line.contains("\"event\":\"dispatch_intent\""));
    assert!(line.contains("\"op_id\":\"op-1\""));
    assert!(line.contains("\"revocation_list_seq\":1001"));
}

#[test]
fn unknown_outcomes_hold_further_mints_toward_the_target() {
    let mut ops = OpenOperations::new();
    ops.open(intent("op-1", 30_000, "shape-A"));

    // Before the deadline, a retry differing only in its idempotency key is held.
    assert_eq!(
        ops.check_mint(
            "del-1",
            "https://payments.internal.example",
            "transfer",
            "shape-A",
            None,
            10_000
        ),
        Err(MintHold::PossibleDuplicate {
            op_id: "op-1".into()
        })
    );
    // A different request to the same target is fine before the deadline.
    assert!(
        ops.check_mint(
            "del-1",
            "https://payments.internal.example",
            "transfer",
            "shape-B",
            None,
            10_000
        )
        .is_ok()
    );

    ops.record("op-1", Outcome::Unknown).unwrap();
    // Past the deadline, every high-impact mint toward the target waits...
    assert_eq!(
        ops.check_mint(
            "del-1",
            "https://payments.internal.example",
            "refund",
            "shape-C",
            None,
            30_001
        ),
        Err(MintHold::UnresolvedUnknown {
            op_id: "op-1".into()
        })
    );
    // ...except the resend or status check for that operation itself.
    assert!(
        ops.check_mint(
            "del-1",
            "https://payments.internal.example",
            "transfer",
            "shape-A",
            Some("op-1"),
            30_001
        )
        .is_ok()
    );
    // Other trees and other targets are unaffected.
    assert!(
        ops.check_mint(
            "del-2",
            "https://payments.internal.example",
            "transfer",
            "shape-A",
            None,
            30_001
        )
        .is_ok()
    );
    assert!(
        ops.check_mint(
            "del-1",
            "https://crm.internal.example",
            "update",
            "shape-A",
            None,
            30_001
        )
        .is_ok()
    );

    ops.record("op-1", Outcome::Committed).unwrap();
    assert!(
        ops.check_mint(
            "del-1",
            "https://payments.internal.example",
            "refund",
            "shape-C",
            None,
            30_002
        )
        .is_ok()
    );
    assert!(ops.record("op-1", Outcome::Rejected).is_err());

    assert_eq!(
        OpenOperations::resolutions(true, true),
        vec![
            Resolution::Resend,
            Resolution::StatusTool,
            Resolution::Person
        ]
    );
    assert_eq!(
        OpenOperations::resolutions(false, false),
        vec![Resolution::Person]
    );
}

#[test]
fn reconciliation_finds_every_gap() {
    let intents = vec![
        intent("op-1", 1_000, "a"),
        intent("op-2", 1_000, "b"),
        intent("op-3", 1_000, "c"),
    ];
    let mut outcomes = BTreeMap::new();
    outcomes.insert("op-1".to_owned(), Outcome::Committed);
    outcomes.insert("op-3".to_owned(), Outcome::NotSent);
    outcomes.insert("op-9".to_owned(), Outcome::Committed);
    let mints = vec![
        MintRecord {
            jti: "j1".into(),
            op_id: Some("op-1".into()),
        },
        MintRecord {
            jti: "j2".into(),
            op_id: Some("op-2".into()),
        },
        MintRecord {
            jti: "j7".into(),
            op_id: Some("op-7".into()),
        },
        MintRecord {
            jti: "j8".into(),
            op_id: None,
        },
    ];
    let before_grace = reconcile(&intents, &outcomes, &mints, 1_000 + 60_000);
    assert!(!before_grace.contains(&Finding::IntentWithoutOutcome {
        op_id: "op-2".into()
    }));
    let findings = reconcile(&intents, &outcomes, &mints, 1_000 + 5 * 60_000 + 1);
    assert!(findings.contains(&Finding::IntentWithoutOutcome {
        op_id: "op-2".into()
    }));
    assert!(findings.contains(&Finding::OutcomeWithoutIntent {
        op_id: "op-9".into()
    }));
    assert!(findings.contains(&Finding::MintWithoutIntent { jti: "j7".into() }));
    assert!(
        !findings
            .iter()
            .any(|f| matches!(f, Finding::IntentWithoutMint { op_id } if op_id == "op-3"))
    );
    assert_eq!(findings.len(), 3, "{findings:?}");
}
