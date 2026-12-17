//! Integration and property tests for canonical request digest `H`, `request_key`, `shape_digest`, and confirmation codes.
#![cfg(test)]

mod common;

use std::collections::BTreeSet;

use proptest::prelude::*;
use tatarus_approval::{
    ApprovalError, ApproverCount, CodeMode, CompareCode, EntryCodeKey, PreviewBinding,
    effective_code_mode, shape_digest,
};
use tatarus_canon::{Limits, Number, Value, parse, to_canonical_bytes};
use tatarus_core::{
    ActionClass, ActionClasses, BackendName, Effect, Namespace, ResourceUri, RuleId, ScopeName,
    SpiffeId, Subject, ToolName, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::{Secret, sha256};

use crate::common::{T0, TestWorld, group_hold, self_hold};

#[test]
fn canonical_digest_h_matches_independent_rfc8785_sha256() {
    let world = TestWorld::new();
    let subject = world.sample_subject(&["finance::wire_hold"], UnixMillis(1_800_000_900_000));
    let val = subject.to_value().unwrap();
    let canonical = to_canonical_bytes(&val);
    let expected = sha256(&canonical);
    assert_eq!(subject.digest().unwrap(), expected);

    // Re-parsing canonical JSON and re-canonicalizing yields byte-identical output.
    let reparsed = parse(&canonical, &Limits::DEFAULT).unwrap();
    assert_eq!(to_canonical_bytes(&reparsed), canonical);
}

#[test]
fn approval_digest_h_matches_shared_cross_language_known_answer_vectors() {
    use tatarus_approval::ApprovalSubject;
    use tatarus_canon::to_canonical_string;
    use tatarus_core::Sha256Digest;

    let raw = include_str!("fixtures/approval_digest_v2.json");
    let doc: serde_json::Value = serde_json::from_str(raw).expect("valid fixture json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 2);

    let mut seen_digests = Vec::new();
    for vec in vectors {
        let id = vec["id"].as_str().unwrap();
        let subj = &vec["subject"];
        let expected_canonical = vec["canonical_json"].as_str().unwrap();
        let expected_h = vec["expected_h"].as_str().unwrap();

        let args_json = serde_json::to_vec(&subj["arguments"]).unwrap();
        let arguments = parse(&args_json, &Limits::DEFAULT).unwrap();

        let nonce_hex = subj["ticket_nonce"].as_str().unwrap();
        assert_eq!(nonce_hex.len(), 64);
        let mut ticket_nonce = [0_u8; 32];
        for (i, slot) in ticket_nonce.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&nonce_hex[i * 2..i * 2 + 2], 16).unwrap();
        }

        let preview = match subj["preview"]["mode"].as_str().unwrap() {
            "digest" => PreviewBinding::Digest {
                digest: Sha256Digest::from_prefixed(subj["preview"]["digest"].as_str().unwrap())
                    .unwrap(),
                enforced_at_commit: subj["preview"]["enforced_at_commit"].as_bool().unwrap(),
            },
            "not_supported" => PreviewBinding::NotSupported,
            "not_required" => PreviewBinding::NotRequired,
            other => panic!("unexpected preview mode {other}"),
        };

        let subject = ApprovalSubject {
            backend: BackendName::parse(subj["backend"].as_str().unwrap()).unwrap(),
            tool: ToolName::parse(subj["tool"].as_str().unwrap()).unwrap(),
            tool_pin: Sha256Digest::from_prefixed(subj["tool_pin"].as_str().unwrap()).unwrap(),
            arguments,
            idempotency_key: subj["idempotency_key"].as_str().map(str::to_owned),
            target: ResourceUri::parse(subj["target"].as_str().unwrap()).unwrap(),
            sub: Subject::parse(subj["sub"].as_str().unwrap()).unwrap(),
            actor_chain: subj["actor_chain"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| SpiffeId::parse(v.as_str().unwrap()).unwrap())
                .collect(),
            txn: Txn::parse(subj["txn"].as_str().unwrap()).unwrap(),
            policy_version: subj["policy_version"].as_str().unwrap().to_owned(),
            holding_rules: subj["holding_rules"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| RuleId::parse(v.as_str().unwrap()).unwrap())
                .collect(),
            scopes: subj["scopes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| ScopeName::parse(v.as_str().unwrap()).unwrap())
                .collect(),
            ticket_nonce,
            expires_at: UnixMillis(subj["expires_at_ms"].as_i64().unwrap()),
            preview,
        };

        let canonical_str = to_canonical_string(&subject.to_value().unwrap());
        assert_eq!(
            canonical_str, expected_canonical,
            "canonical mismatch for {id}"
        );
        let digest = subject.digest().unwrap().to_prefixed();
        assert_eq!(digest, expected_h, "digest H mismatch for {id}");
        seen_digests.push(digest);
    }

    // Hardcoded known-answer literals so a schema rename cannot silently move both sides.
    assert_eq!(
        seen_digests[0],
        "sha256:178834780d3919e418848e8c49a2a5771db6b345aacd35dc5008ecc0fa4e204e"
    );
    assert_eq!(
        seen_digests[1],
        "sha256:7855c9786195a6fa3c66ec93b4dbc913fddca17a0b4c8ef5670a83810c3e9459"
    );
}

#[test]
fn changing_any_single_field_of_subject_changes_h() {
    let world = TestWorld::new();
    let base = world.sample_subject(&["finance::wire_hold"], UnixMillis(1_800_000_900_000));
    let base_h = base.digest().unwrap();

    let mut c_backend = base.clone();
    c_backend.backend = BackendName::parse("other-backend").unwrap();
    assert_ne!(c_backend.digest().unwrap(), base_h, "backend");

    let mut c_tool = base.clone();
    c_tool.tool = ToolName::parse("other_tool").unwrap();
    assert_ne!(c_tool.digest().unwrap(), base_h, "tool");

    let mut c_pin = base.clone();
    c_pin.tool_pin = sha256(b"different-pin");
    assert_ne!(c_pin.digest().unwrap(), base_h, "tool_pin");

    let mut c_args = base.clone();
    c_args.arguments = parse(
        br#"{"amount_minor":250001,"currency":"USD","destination":"acct_991","idempotencyKey":"idem-001"}"#,
        &Limits::DEFAULT,
    )
    .unwrap();
    assert_ne!(c_args.digest().unwrap(), base_h, "arguments");

    let mut c_idem = base.clone();
    c_idem.idempotency_key = Some("idem-002".to_owned());
    assert_ne!(c_idem.digest().unwrap(), base_h, "idempotency_key");

    let mut c_idem_none = base.clone();
    c_idem_none.idempotency_key = None;
    assert_ne!(
        c_idem_none.digest().unwrap(),
        base_h,
        "idempotency_key none"
    );

    let mut c_target = base.clone();
    c_target.target = ResourceUri::parse("https://mcp.eval.example/other").unwrap();
    assert_ne!(c_target.digest().unwrap(), base_h, "target");

    let mut c_sub = base.clone();
    c_sub.sub = Subject::User(UserHandle::from_bytes([0x99; 8]));
    assert_ne!(c_sub.digest().unwrap(), base_h, "sub");

    let mut c_actor_order = base.clone();
    let second = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/linked-worker").unwrap();
    c_actor_order.actor_chain.push(second.clone());
    let mut c_actor_reversed = c_actor_order.clone();
    c_actor_reversed.actor_chain.reverse();
    assert_ne!(c_actor_order.digest().unwrap(), base_h, "actor_chain len");
    assert_ne!(
        c_actor_order.digest().unwrap(),
        c_actor_reversed.digest().unwrap(),
        "actor_chain order must be preserved"
    );

    let mut c_txn = base.clone();
    c_txn.txn = Txn::from_random([0xcd; 16]);
    assert_ne!(c_txn.digest().unwrap(), base_h, "txn");

    let mut c_pol = base.clone();
    c_pol.policy_version = "floor:v1+finance:v5".to_owned();
    assert_ne!(c_pol.digest().unwrap(), base_h, "policy_version");

    let mut c_rules = base.clone();
    c_rules
        .holding_rules
        .insert(RuleId::parse("finance::second_hold").unwrap());
    assert_ne!(c_rules.digest().unwrap(), base_h, "holding_rules");

    let mut c_nonce = base.clone();
    c_nonce.ticket_nonce = [0x5b; 32];
    assert_ne!(c_nonce.digest().unwrap(), base_h, "ticket_nonce");

    let mut c_exp = base.clone();
    c_exp.expires_at = UnixMillis(1_800_000_900_001);
    assert_ne!(c_exp.digest().unwrap(), base_h, "expires_at");

    let mut c_prev_digest = base.clone();
    c_prev_digest.preview = PreviewBinding::Digest {
        digest: sha256(b"different-preview"),
        enforced_at_commit: true,
    };
    assert_ne!(c_prev_digest.digest().unwrap(), base_h, "preview digest");

    let mut c_prev_enf = base.clone();
    c_prev_enf.preview = PreviewBinding::Digest {
        digest: sha256(b"preview-rows-v1"),
        enforced_at_commit: false,
    };
    assert_ne!(
        c_prev_enf.digest().unwrap(),
        base_h,
        "preview enforced_at_commit must be bound into H"
    );

    let mut c_prev_ns = base.clone();
    c_prev_ns.preview = PreviewBinding::NotSupported;
    let mut c_prev_nr = base;
    c_prev_nr.preview = PreviewBinding::NotRequired;
    assert_ne!(c_prev_ns.digest().unwrap(), base_h);
    assert_ne!(c_prev_nr.digest().unwrap(), base_h);
    assert_ne!(
        c_prev_ns.digest().unwrap(),
        c_prev_nr.digest().unwrap(),
        "NotSupported and NotRequired must never collide"
    );
}

#[test]
fn argument_member_order_does_not_change_h_or_request_key() {
    let world = TestWorld::new();
    let mut a = world.sample_subject(&["finance::r2", "finance::r1"], T0);
    let mut b = world.sample_subject(&["finance::r1", "finance::r2"], T0);
    a.arguments = parse(br#"{"b":2,"a":{"y":1,"x":0}}"#, &Limits::DEFAULT).unwrap();
    b.arguments = parse(br#"{"a":{"x":0,"y":1},"b":2}"#, &Limits::DEFAULT).unwrap();
    assert_eq!(a.digest().unwrap(), b.digest().unwrap());
    assert_eq!(a.request_key().unwrap(), b.request_key().unwrap());
    assert_ne!(
        a.digest().unwrap(),
        a.request_key().unwrap(),
        "H and request_key are domain-separated"
    );
}

#[test]
fn request_key_ignores_ticket_ephemera_and_binds_call_identity() {
    let world = TestWorld::new();
    let s1 = world.sample_subject(&["finance::wire_hold"], UnixMillis(1_800_000_900_000));
    let mut s2 = s1.clone();
    s2.ticket_nonce = [0xff; 32];
    s2.expires_at = UnixMillis(1_800_009_999_000);
    s2.txn = Txn::from_random([0x01; 16]);
    s2.policy_version = "floor:v9+finance:v99".to_owned();
    s2.preview = PreviewBinding::NotSupported;
    assert_eq!(s1.request_key().unwrap(), s2.request_key().unwrap());

    let mut diff_arg = s1.clone();
    diff_arg.arguments = parse(br#"{"amount_minor":1}"#, &Limits::DEFAULT).unwrap();
    assert_ne!(s1.request_key().unwrap(), diff_arg.request_key().unwrap());
}

#[test]
fn invalid_subjects_fail_closed() {
    let world = TestWorld::new();
    let base = world.sample_subject(&["finance::wire_hold"], T0);

    let mut empty_actors = base.clone();
    empty_actors.actor_chain.clear();
    assert!(matches!(
        empty_actors.digest(),
        Err(ApprovalError::Invalid(_))
    ));

    let mut empty_rules = base.clone();
    empty_rules.holding_rules = BTreeSet::new();
    assert!(matches!(
        empty_rules.digest(),
        Err(ApprovalError::Invalid(_))
    ));

    let mut bad_pol = base.clone();
    bad_pol.policy_version = "v1\nspoof".to_owned();
    assert!(matches!(bad_pol.digest(), Err(ApprovalError::Invalid(_))));

    let mut bad_idem = base.clone();
    bad_idem.idempotency_key = Some(String::new());
    assert!(matches!(bad_idem.digest(), Err(ApprovalError::Invalid(_))));

    let mut zero_exp = base.clone();
    zero_exp.expires_at = UnixMillis(0);
    assert!(matches!(zero_exp.digest(), Err(ApprovalError::Invalid(_))));

    let mut unsafe_exp = base.clone();
    unsafe_exp.expires_at = UnixMillis(Number::MAX_SAFE_INTEGER.saturating_add(1));
    assert!(matches!(
        unsafe_exp.digest(),
        Err(ApprovalError::Invalid(_))
    ));

    let mut array_args = base;
    array_args.arguments = Value::Array(vec![Value::Bool(true)]);
    assert!(matches!(
        array_args.digest(),
        Err(ApprovalError::Invalid(_))
    ));
}

#[test]
fn shape_digest_strips_only_string_idempotency_key() {
    let with_k1 = parse(br#"{"amount":100,"idempotencyKey":"k1"}"#, &Limits::DEFAULT).unwrap();
    let with_k2 = parse(br#"{"idempotencyKey":"k2","amount":100}"#, &Limits::DEFAULT).unwrap();
    let without = parse(br#"{"amount":100}"#, &Limits::DEFAULT).unwrap();
    let numeric_k = parse(br#"{"amount":100,"idempotencyKey":42}"#, &Limits::DEFAULT).unwrap();

    let d1 = shape_digest(&with_k1).unwrap();
    let d2 = shape_digest(&with_k2).unwrap();
    let d3 = shape_digest(&without).unwrap();
    let d_num = shape_digest(&numeric_k).unwrap();

    assert_eq!(d1, d2);
    assert_eq!(d1, d3);
    assert_ne!(d1, d_num);
    assert!(shape_digest(&Value::Bool(false)).is_err());
}

#[test]
fn entry_codes_and_compare_codes_are_domain_separated_redacted_and_normalized() {
    let master = Secret::new(&[0x77; 32]);
    let fin = Namespace::parse("finance").unwrap();
    let hr = Namespace::parse("hr").unwrap();

    let k_fin_d1 = EntryCodeKey::derive(&master, &fin, 20_400).unwrap();
    let k_fin_d2 = EntryCodeKey::derive(&master, &fin, 20_401).unwrap();
    let k_hr_d1 = EntryCodeKey::derive(&master, &hr, 20_400).unwrap();

    let h = sha256(b"canonical-subject-bytes");
    let entry = k_fin_d1.code_for(&h);
    let compare = CompareCode::for_digest(&h);

    assert_eq!(entry.expose().len(), 8);
    assert_eq!(compare.as_str().len(), 8);
    assert_ne!(entry.expose(), compare.as_str(), "domain separation");
    assert_ne!(
        entry.expose(),
        k_fin_d2.code_for(&h).expose(),
        "day rotation"
    );
    assert_ne!(
        entry.expose(),
        k_hr_d1.code_for(&h).expose(),
        "tenant isolation"
    );

    // Debug output must never leak the secret entry code.
    let dbg_str = format!("{entry:?}");
    assert_eq!(dbg_str, "EntryCode(<redacted>)");
    assert!(!dbg_str.contains(entry.expose()));

    // Human-tolerant Crockford verification: lowercase, hyphens, spaces, O->0, I/L->1.
    let formatted = format!(
        " {}-{} ",
        entry.expose()[..4].to_ascii_lowercase(),
        entry.expose()[4..].to_ascii_lowercase()
    );
    assert!(k_fin_d1.verify(&h, &formatted));

    let confused = entry.expose().replace('0', "o").replace('1', "l");
    assert!(k_fin_d1.verify(&h, &confused));

    // Rejections: wrong digest, wrong key, 'U', wrong length, oversized string.
    assert!(!k_fin_d1.verify(&sha256(b"other"), entry.expose()));
    assert!(!k_fin_d2.verify(&h, entry.expose()));
    assert!(!k_fin_d1.verify(&h, "UUUUUUUU"));
    assert!(!k_fin_d1.verify(&h, &entry.expose()[..7]));
    assert!(!k_fin_d1.verify(&h, &format!("{}0", entry.expose())));
    assert!(!k_fin_d1.verify(&h, &"A".repeat(40)));
}

#[test]
fn platform_floor_escalates_code_mode_to_entry() {
    let internal = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    let financial = ActionClasses::try_from(vec![ActionClass::FinancialTransaction]).unwrap();

    let cmp_one = vec![self_hold("team::r1", CodeMode::Compare)];
    assert_eq!(
        effective_code_mode(&internal, Effect::Additive, &cmp_one),
        CodeMode::Compare
    );
    // Destructive effect forces Entry.
    assert_eq!(
        effective_code_mode(&internal, Effect::Destructive, &cmp_one),
        CodeMode::Entry
    );
    // FinancialTransaction class forces Entry even for ReadOnly.
    assert_eq!(
        effective_code_mode(&financial, Effect::ReadOnly, &cmp_one),
        CodeMode::Entry
    );
    // Two approvers forces Entry even for Additive InternalRecord.
    let two_group = vec![group_hold(
        "team::r2",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::Two,
    )];
    assert_eq!(
        effective_code_mode(&internal, Effect::Additive, &two_group),
        CodeMode::Entry
    );
    // Explicit Entry on any rule wins over Compare on another.
    let mixed = vec![
        self_hold("team::r1", CodeMode::Compare),
        self_hold("team::r2", CodeMode::Entry),
    ];
    assert_eq!(
        effective_code_mode(&internal, Effect::ReadOnly, &mixed),
        CodeMode::Entry
    );
}

proptest! {
    #[test]
    fn prop_entry_code_roundtrips_under_formatting_noise(
        seed in any::<[u8; 32]>(),
        msg in proptest::collection::vec(any::<u8>(), 0..256),
        day in 0_u64..100_000,
    ) {
        let master = Secret::new(&seed);
        let ns = Namespace::parse("tenant-prop").unwrap();
        let key = EntryCodeKey::derive(&master, &ns, day).unwrap();
        let h = sha256(&msg);
        let code = key.code_for(&h);
        prop_assert_eq!(code.expose().len(), 8);
        prop_assert!(key.verify(&h, code.expose()));
        prop_assert!(!code.expose().chars().any(|c| matches!(c, 'I' | 'L' | 'O' | 'U')));
    }
}

#[test]
fn changing_scopes_changes_h_and_request_key() {
    let world = TestWorld::new();
    let subject = world.sample_subject(&["finance::wire_hold"], UnixMillis(1_800_000_900_000));
    let mut other = subject.clone();
    other.scopes = BTreeSet::from([ScopeName::parse("ledger:read").unwrap()]);
    assert_ne!(subject.digest().unwrap(), other.digest().unwrap());
    assert_ne!(subject.request_key().unwrap(), other.request_key().unwrap());
    // Duplicate scopes collapse canonically: same set, same H.
    let mut dup = subject.clone();
    dup.scopes = ["ledger:transfer", "ledger:transfer"]
        .iter()
        .map(|s| ScopeName::parse(s).unwrap())
        .collect();
    assert_eq!(subject.digest().unwrap(), dup.digest().unwrap());
}

#[test]
fn empty_or_oversized_scope_set_is_invalid() {
    let world = TestWorld::new();
    let mut subject = world.sample_subject(&["finance::wire_hold"], UnixMillis(1_800_000_900_000));
    subject.scopes = BTreeSet::new();
    assert!(subject.digest().is_err());
    assert!(subject.request_key().is_err());
    subject.scopes = (0..33)
        .map(|i| ScopeName::parse(&format!("scope:{i}")).unwrap())
        .collect();
    assert!(subject.digest().is_err());
    // Control and unicode-confusable scope strings cannot be constructed.
    for bad in [
        "ledger:transfer\u{202e}",
        "ledger:\u{0442}ransfer",
        "Ledger:Transfer",
        "ledger: transfer",
    ] {
        assert!(ScopeName::parse(bad).is_err(), "{bad:?}");
    }
}
