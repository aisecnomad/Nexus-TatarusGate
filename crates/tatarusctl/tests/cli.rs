//! End to end: `demo` writes evidence, `receipts verify` accepts it and
//! rejects a one-byte edit.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::process::Command;

fn ctl(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
        .args(args)
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap(), text)
}

#[test]
fn demo_evidence_verifies_and_tampering_is_detected() {
    let dir = std::env::temp_dir().join(format!("tatarusctl-cli-{}", std::process::id()));
    let d = dir.to_str().unwrap();
    let (code, text) = ctl(&["demo", "--out", d]);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("403 policy_denied")
            && text.contains("approval_void")
            && text.contains("504 outcome_unknown")
    );
    assert!(text.contains("taint::exfiltration"));

    let receipts = format!("{d}/receipts.jsonl");
    let key = format!("{d}/node.pub.pem");
    let cp = format!("{d}/checkpoint.json");
    let (code, text) = ctl(&[
        "receipts",
        "verify",
        &receipts,
        "--key",
        &key,
        "--checkpoint",
        &cp,
    ]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("checkpoint: matches"));

    let original = std::fs::read_to_string(&receipts).unwrap();
    std::fs::write(
        &receipts,
        original.replacen("\"decision\":\"deny\"", "\"decision\":\"allow\"", 1),
    )
    .unwrap();
    let (code, text) = ctl(&["receipts", "verify", &receipts, "--key", &key]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("FAILED"));

    // Truncation (dropping the last receipt) verifies as a chain but not
    // against the checkpoint.
    let mut lines: Vec<&str> = original.lines().collect();
    lines.pop();
    std::fs::write(&receipts, lines.join("\n") + "\n").unwrap();
    let (code, text) = ctl(&[
        "receipts",
        "verify",
        &receipts,
        "--key",
        &key,
        "--checkpoint",
        &cp,
    ]);
    assert_eq!(code, 1, "{text}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn canon_refuses_duplicate_keys_and_pin_is_stable() {
    let dir = std::env::temp_dir().join(format!("tatarusctl-pin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dup = dir.join("dup.json");
    std::fs::write(&dup, r#"{"a":1,"a":2}"#).unwrap();
    assert_eq!(ctl(&["canon", dup.to_str().unwrap()]).0, 1);

    let tool = dir.join("tool.json");
    std::fs::write(
        &tool,
        r#"{"name":"x","description":"d","inputSchema":{"type":"object"}}"#,
    )
    .unwrap();
    let reordered = dir.join("tool2.json");
    std::fs::write(
        &reordered,
        r#"{ "inputSchema": {"type":"object"}, "description":"d", "name":"x", "annotations": {} }"#,
    )
    .unwrap();
    let (c1, a) = ctl(&["pin", "tool", tool.to_str().unwrap()]);
    let (c2, b) = ctl(&["pin", "tool", reordered.to_str().unwrap()]);
    assert_eq!((c1, c2), (0, 0));
    assert_eq!(
        a, b,
        "key order and empty annotations do not change the pin"
    );
    assert!(a.starts_with("rfc8785-jcs-v2 sha256:"));
    std::fs::remove_dir_all(&dir).unwrap();
}
