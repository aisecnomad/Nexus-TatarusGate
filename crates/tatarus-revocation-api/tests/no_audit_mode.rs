//! Phase 0 foundation invariant (`RMP-003`): the Revocation service, its
//! reader allowlist policy, and its wire schemas have no audit or log-only
//! mode. Strict schema deserialization refuses any `audit`, `audit_mode`,
//! `log_only`, or `mode` setting even when signed by a valid `PlatformAdmin`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use tatarus_canon::{Limits, parse_as};
use tatarus_core::{KeyCustody, PersonId, SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, keymanager::RootKeyClass, sha256};
use tatarus_revocation_api::{ReaderPolicy, ReaderPolicyError};
use tatarus_revocation_state::revocation::{Kill, KillRequest, PullRequest, StreamEvent};
use tatarus_trust::{
    Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard, payload_type,
    sign_statement,
};
use tempfile::TempDir;

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const CLUSTER: &str = "phase0-cluster";
const AUTHORITY: &str = "spiffe://dev.example/ns/tatarus-system/sa/revocation";
const READER: &str = "spiffe://dev.example/ns/tatarus-system/sa/gateway";

fn admin_roots() -> (TrustRoots, SigningKey) {
    let admin = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let root = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let expires = NOW.plus(Duration::from_secs(3600));
    let doc = TrustRootsDocument::new(
        TrustDomain::parse("dev.example").unwrap(),
        1,
        KeyCustody::Evaluation,
        vec![TrustRoot {
            class: RootKeyClass::Issuer,
            key: root.public_key(),
            not_before: NOW,
            not_after: expires,
        }],
        vec![TrustSigner {
            subject: PersonId::parse("person:phase0-admin").unwrap(),
            key: admin.public_key(),
            roles: [Role::PlatformAdmin].into(),
            not_after: expires,
        }],
    )
    .to_canonical_bytes()
    .unwrap();
    let roots = TrustRoots::load(&doc, &sha256(&doc)).unwrap();
    (roots, admin)
}

#[test]
fn signed_revocation_reader_policy_refuses_every_audit_or_log_only_key() {
    let (roots, admin) = admin_roots();
    let authority = SpiffeId::parse(AUTHORITY).unwrap();
    let dir = TempDir::new().unwrap();
    let versions = VersionGuard::open(&dir.path().join("versions.json")).unwrap();

    // Baseline valid policy loads cleanly.
    let valid_payload = format!(
        r#"{{"authority":"{AUTHORITY}","cluster":"{CLUSTER}","readers":["{READER}"],"version":1}}"#
    );
    let valid_env = sign_statement(
        payload_type::REVOCATION_READERS,
        valid_payload.as_bytes(),
        &[&admin],
    )
    .unwrap();
    let policy =
        ReaderPolicy::verify(&valid_env, &roots, &versions, CLUSTER, &authority, NOW).unwrap();
    assert_eq!(policy.into_readers().len(), 1);

    // Every audit-mode / log-only / mode injection MUST be refused even with a
    // valid PlatformAdmin signature and higher version number.
    let forbidden_fields = [
        r#""audit":true"#,
        r#""audit_mode":true"#,
        r#""log_only":true"#,
        r#""mode":"audit""#,
        r#""enforcement_mode":"audit""#,
    ];
    for (idx, extra) in forbidden_fields.iter().enumerate() {
        let version = u64::try_from(idx).unwrap().saturating_add(2);
        // Keep keys in RFC 8785 lexicographical order so the failure is strictly
        // schema rejection (unknown field), not canonical-JSON ordering.
        let payload = if extra.starts_with(r#""au"#) {
            format!(
                r#"{{{extra},"authority":"{AUTHORITY}","cluster":"{CLUSTER}","readers":["{READER}"],"version":{version}}}"#
            )
        } else {
            format!(
                r#"{{"authority":"{AUTHORITY}","cluster":"{CLUSTER}",{extra},"readers":["{READER}"],"version":{version}}}"#
            )
        };
        let env = sign_statement(
            payload_type::REVOCATION_READERS,
            payload.as_bytes(),
            &[&admin],
        )
        .unwrap();
        let err = ReaderPolicy::verify(&env, &roots, &versions, CLUSTER, &authority, NOW)
            .err()
            .expect("audit/log-only field must be rejected");
        assert!(
            matches!(err, ReaderPolicyError::Statement(_)),
            "expected Statement schema error for {extra}, got {err:?}"
        );
    }
}

#[test]
fn revocation_wire_and_kill_schemas_reject_audit_and_log_only_keys() {
    let valid_pull = br#"{"challenge":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"head":{"hash":null,"sequence":0}}"#;
    assert!(
        parse_as::<PullRequest>(valid_pull, &Limits::DEFAULT).is_ok(),
        "baseline PullRequest must be structurally valid"
    );
    let bad_pull = br#"{"audit_mode":true,"challenge":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"head":{"hash":null,"sequence":0}}"#;
    assert!(parse_as::<PullRequest>(bad_pull, &Limits::DEFAULT).is_err());

    let valid_kill = br#"{"owner":"op","reason_code":"incident","selector":{"kind":"transaction","tenant":"t","value":"x"}}"#;
    assert!(
        parse_as::<Kill>(valid_kill, &Limits::DEFAULT).is_ok(),
        "baseline Kill must be structurally valid"
    );
    let bad_kill = br#"{"log_only":true,"owner":"op","reason_code":"incident","selector":{"kind":"transaction","tenant":"t","value":"x"}}"#;
    assert!(parse_as::<Kill>(bad_kill, &Limits::DEFAULT).is_err());

    let valid_kill_req = br#"{"authority_key":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"challenge":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"cluster":"c","kill":{"owner":"op","reason_code":"incident","selector":{"kind":"transaction","tenant":"t","value":"x"}}}"#;
    assert!(
        parse_as::<KillRequest>(valid_kill_req, &Limits::DEFAULT).is_ok(),
        "baseline KillRequest must be structurally valid"
    );
    let bad_kill_req = br#"{"authority_key":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"challenge":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"cluster":"c","kill":{"owner":"op","reason_code":"incident","selector":{"kind":"transaction","tenant":"t","value":"x"}},"mode":"audit"}"#;
    assert!(parse_as::<KillRequest>(bad_kill_req, &Limits::DEFAULT).is_err());

    let valid_stream = br#"{"data":{"body":{"cluster":"c","domain":"d","head":{"hash":null,"sequence":0},"issued_unix_ms":1},"signature":"sig"},"type":"heartbeat"}"#;
    assert!(
        parse_as::<StreamEvent>(valid_stream, &Limits::DEFAULT).is_ok(),
        "baseline StreamEvent must be structurally valid"
    );
    let bad_stream = br#"{"audit":true,"data":{"body":{"cluster":"c","domain":"d","head":{"hash":null,"sequence":0},"issued_unix_ms":1},"signature":"sig"},"type":"heartbeat"}"#;
    assert!(parse_as::<StreamEvent>(bad_stream, &Limits::DEFAULT).is_err());
    let bad_stream_inner = br#"{"data":{"audit_mode":true,"body":{"cluster":"c","domain":"d","head":{"hash":null,"sequence":0},"issued_unix_ms":1},"signature":"sig"},"type":"heartbeat"}"#;
    assert!(parse_as::<StreamEvent>(bad_stream_inner, &Limits::DEFAULT).is_err());
}
