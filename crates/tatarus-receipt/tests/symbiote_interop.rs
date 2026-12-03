//! The v1 projection must verify with Nexus-Symbiote's own verifier.
//!
//! Runs when `SYMBIOTE_PYTHON` names a Python interpreter that can import
//! `nexus_symbiote` (CI installs it at a pinned commit); otherwise the test
//! checks the projection's shape only and says so.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::process::Command;

use tatarus_canon::{Limits, Value, parse};
use tatarus_crypto::Ed25519Signer;
use tatarus_receipt::{
    ChainWriter, EnforcementMode, Event, ReceiptFields, V1Projector, merkle_root, rfc3339_millis,
};

const V1_FIELDS: [&str; 28] = [
    "schema_version",
    "seq",
    "prev_hash",
    "receipt_hash",
    "admitted",
    "reason",
    "time",
    "server_id",
    "tool_name",
    "action",
    "resource",
    "store_id",
    "request_digest",
    "tenant",
    "deployment_id",
    "agent_id",
    "workload_identity",
    "trust_serial",
    "trust_digest",
    "snapshot_serial",
    "snapshot_digest",
    "approval_digest",
    "approval_actor",
    "trust_signers",
    "snapshot_signers",
    "approval_signers",
    "signer_key_id",
    "signature",
];

#[test]
fn v1_projection_verifies_in_symbiote() {
    let signer =
        Ed25519Signer::from_seed(&core::array::from_fn(|i| u8::try_from(i).unwrap())).unwrap();
    let public_hex: String = signer
        .public_key()
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut writer = ChainWriter::new(signer);
    let mut projector = V1Projector::new();
    let mut jsonl = String::new();
    let mut hashes = Vec::new();
    for i in 0..12_u64 {
        let mut f = ReceiptFields::new(
            rfc3339_millis(1_796_311_845_000 + i * 250),
            "gw-node-1".into(),
            if i % 4 == 3 {
                Event::TokenMint
            } else {
                Event::Decision
            },
            EnforcementMode::Gateway,
            if i % 2 == 0 { "allow" } else { "deny" },
            if i % 2 == 0 {
                "allowed"
            } else {
                "policy_denied"
            },
        );
        f.tool_name = (i % 4 != 3).then(|| "transfer".to_owned());
        f.target = Some("https://payments.internal.example".into());
        f.tenant = Some("payments".into());
        f.actor = Some("spiffe://prod.example/ns/payments/sa/agent".into());
        f.bundle_version = Some(42);
        if i == 6 {
            f.approval_digest = Some(format!("sha256:{}", "b".repeat(64)));
            f.approvers = vec!["usr_approver".into()];
        }
        writer.append(&f).unwrap();
        let r = projector.append(&f, &writer).unwrap();
        hashes.push(r.receipt_hash.clone());
        jsonl.push_str(&r.line);
    }

    for line in jsonl.lines() {
        let v = parse(line.as_bytes(), &Limits::CONTROL).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), V1_FIELDS.len());
        assert!(V1_FIELDS.iter().all(|f| keys.contains(f)), "{keys:?}");
        assert_eq!(
            v.as_object()
                .unwrap()
                .get("schema_version")
                .and_then(Value::as_str),
            Some("nexus-symbiote/runtime-receipt/v1")
        );
    }

    let Ok(python) = std::env::var("SYMBIOTE_PYTHON") else {
        eprintln!("SYMBIOTE_PYTHON not set: checked v1 shape only, not Symbiote's verifier");
        return;
    };
    let dir = std::env::temp_dir().join(format!("tatarus-v1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("receipts.jsonl");
    std::fs::write(&path, &jsonl).unwrap();
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/interop/verify_v1_with_symbiote.py"
    );
    let out = Command::new(python)
        .args([
            "-I",
            script,
            path.to_str().unwrap(),
            &public_hex,
            &merkle_root(&hashes).prefixed(),
        ])
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        out.status.success(),
        "Symbiote rejected the projection:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
