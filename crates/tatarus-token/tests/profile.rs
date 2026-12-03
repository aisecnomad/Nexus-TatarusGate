//! Token profile conformance: every refusal in the verifier and the exchange
//! rules has a test here (spec Phase 0 exit: "token profile as conformance
//! suite").
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;

use tatarus_crypto::{Es256PublicKey, Es256Signer, sha256};
use tatarus_token::jws::sign_raw_for_tests;
use tatarus_token::{
    ActorProof, Alg, BindingError, CalleeKind, Confirmation, DelegationClaims, ExchangeContext,
    ExchangeError, ExchangeRequest, IssuerKeys, MintError, OAuthErrorCode, PinnedKey, Presenter,
    RevocationKeys, RevocationSubject, RootParams, Scope, StateIsolation, TxnId, TxnRecord,
    VerifiedToken, VerifyError, VerifyPolicy, check_key_binding, exchange, mint, verify,
};

const NOW: u64 = 1_800_000_000;
const ISS: &str = "https://tokens.tatarus.internal";
const KID: &str = "ts-1";
const AGENT_B_AUD: &str = "https://agent-b.internal";
const AGENT_B_ID: &str = "spiffe://prod.example/ns/team-a/sa/agent-b";
const AGENT_A_ID: &str = "spiffe://prod.example/ns/team-a/sa/agent-a";
const PAYMENTS: &str = "https://payments.internal/mcp";
const CERT_A: &[u8] = b"DER certificate of agent A";
const CERT_B: &[u8] = b"DER certificate of agent B";

struct Fixture {
    signer: Es256Signer,
    keys: IssuerKeys,
    txn: TxnRecord,
}

fn fixture() -> Fixture {
    let signer = Es256Signer::generate().unwrap();
    let mut keys = IssuerKeys::new();
    assert!(keys.pin(
        ISS,
        KID,
        PinnedKey {
            alg: Alg::Es256,
            key: signer.public_key().unwrap(),
            not_before: NOW - 3_600,
            not_after: NOW + 3_600
        },
    ));
    let mut targets = BTreeMap::new();
    targets.insert(
        AGENT_B_AUD.to_owned(),
        Scope::parse("task:run task:read").unwrap(),
    );
    targets.insert(
        PAYMENTS.to_owned(),
        Scope::parse("payments:read payments:transfer").unwrap(),
    );
    let txn = TxnRecord::open_root(
        RootParams {
            txn_id: TxnId::from_random([1; 16]),
            sub: "usr_42".to_owned(),
            session_expiry: NOW + 7_200,
            // Longer than the 15-minute renewal window, so the two can be tested apart.
            lifetime_secs: Some(3_600),
            targets,
            hops: None,
            calls_per_txn: None,
            state_isolation: StateIsolation::PerTxnPod,
        },
        NOW - 10,
    )
    .unwrap();
    Fixture { signer, keys, txn }
}

/// The token agent A presents to agent B (audience B, bound to A's cert).
fn parent_claims(f: &Fixture) -> DelegationClaims {
    DelegationClaims {
        iss: ISS.to_owned(),
        sub: "usr_42".to_owned(),
        client_id: "agent-a".to_owned(),
        aud: AGENT_B_AUD.to_owned(),
        iat: NOW,
        exp: NOW + 60,
        jti: "jti-parent".to_owned(),
        txn: f.txn.txn_id().clone(),
        scope: Scope::parse("task:run").unwrap(),
        hops_left: 2,
        pod_uid: "pod-a-1".to_owned(),
        cnf: Confirmation::for_presenter(&Presenter::MtlsCertificate(CERT_A)),
        act: Some(tatarus_token::Actor {
            sub: AGENT_A_ID.to_owned(),
            act: None,
        }),
        approval: None,
    }
}

fn verify_at_b(f: &Fixture, token: &str) -> Result<VerifiedToken, VerifyError> {
    verify(
        token,
        &f.keys,
        &VerifyPolicy::for_audience(AGENT_B_AUD),
        NOW,
    )
}

fn header(alg: &str, typ: &str) -> String {
    format!("{{\"alg\":\"{alg}\",\"kid\":\"{KID}\",\"typ\":\"{typ}\"}}")
}

fn payload_json(f: &Fixture) -> String {
    let c = parent_claims(f);
    String::from_utf8(
        tatarus_canon::canonical_bytes(&tatarus_canon::Value::Object(c.to_object())).unwrap(),
    )
    .unwrap()
}

/// Replaces `"key":<old value>` in canonical payload JSON. Test-only helper.
fn with_claim(json: &str, key: &str, raw_value: &str) -> String {
    let mut v =
        match tatarus_canon::parse(json.as_bytes(), &tatarus_canon::Limits::CONTROL).unwrap() {
            tatarus_canon::Value::Object(o) => o,
            _ => panic!(),
        };
    v.remove(key);
    let value =
        tatarus_canon::parse(raw_value.as_bytes(), &tatarus_canon::Limits::CONTROL).unwrap();
    v.insert(key, value).unwrap();
    String::from_utf8(tatarus_canon::canonical_bytes(&tatarus_canon::Value::Object(v)).unwrap())
        .unwrap()
}

fn raw(f: &Fixture, header: &str, payload: &str) -> String {
    sign_raw_for_tests(header.as_bytes(), payload.as_bytes(), &f.signer)
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

#[test]
fn mint_then_verify_round_trip() {
    let f = fixture();
    let claims = parent_claims(&f);
    let token = mint(&claims, KID, &f.signer).unwrap();
    let verified = verify_at_b(&f, &token).unwrap();
    assert_eq!(verified.claims(), &claims);
    assert_eq!(verified.kid(), KID);
    assert_eq!(verified.digest(), sha256(token.as_bytes()));
    // The header is canonical and carries only alg, kid, typ.
    let header_b64 = token.split('.').next().unwrap();
    assert_eq!(
        header_b64,
        "eyJhbGciOiJFUzI1NiIsImtpZCI6InRzLTEiLCJ0eXAiOiJhdCtqd3QifQ"
    );
}

#[test]
fn refuses_alg_none_and_symmetric_confusion() {
    let f = fixture();
    let p = payload_json(&f);
    for alg in ["none", "NONE", "HS256", "hs512"] {
        let t = raw(&f, &header(alg, "at+jwt"), &p);
        assert_eq!(
            verify_at_b(&f, &t).unwrap_err(),
            VerifyError::AlgRefused,
            "{alg}"
        );
    }
    for alg in ["ES384", "RS256", "EdDSA", "es256"] {
        let t = raw(&f, &header(alg, "at+jwt"), &p);
        assert_eq!(
            verify_at_b(&f, &t).unwrap_err(),
            VerifyError::AlgNotPinned,
            "{alg}"
        );
    }
}

#[test]
fn typ_must_be_access_token() {
    let f = fixture();
    let p = payload_json(&f);
    for typ in ["JWT", "jwt", "at+jwt+x", "dpop+jwt"] {
        let t = raw(&f, &header("ES256", typ), &p);
        assert_eq!(
            verify_at_b(&f, &t).unwrap_err(),
            VerifyError::TypRefused,
            "{typ}"
        );
    }
    let no_typ = format!("{{\"alg\":\"ES256\",\"kid\":\"{KID}\"}}");
    assert_eq!(
        verify_at_b(&f, &raw(&f, &no_typ, &p)).unwrap_err(),
        VerifyError::TypRefused
    );
    for typ in ["AT+JWT", "application/at+jwt", "Application/AT+JWT"] {
        assert!(
            verify_at_b(&f, &raw(&f, &header("ES256", typ), &p)).is_ok(),
            "{typ}"
        );
    }
}

#[test]
fn refuses_self_nominated_keys_and_unknown_headers() {
    let f = fixture();
    let p = payload_json(&f);
    for extra in [
        r#""jwk":{"kty":"EC"}"#,
        r#""jku":"https://evil.example/jwks""#,
        r#""x5u":"https://evil.example/cert""#,
        r#""x5c":["AAAA"]"#,
        r#""crit":["exp"]"#,
    ] {
        let h = format!("{{\"alg\":\"ES256\",\"kid\":\"{KID}\",\"typ\":\"at+jwt\",{extra}}}");
        assert_eq!(
            verify_at_b(&f, &raw(&f, &h, &p)).unwrap_err(),
            VerifyError::ForbiddenHeader,
            "{extra}"
        );
    }
    let h = format!("{{\"alg\":\"ES256\",\"kid\":\"{KID}\",\"typ\":\"at+jwt\",\"cty\":\"x\"}}");
    assert_eq!(
        verify_at_b(&f, &raw(&f, &h, &p)).unwrap_err(),
        VerifyError::UnknownHeader
    );
}

#[test]
fn refuses_malformed_encodings() {
    let f = fixture();
    let token = mint(&parent_claims(&f), KID, &f.signer).unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    let padded = format!("{}.{}=.{}", parts[0], parts[1], parts[2]);
    assert_eq!(
        verify_at_b(&f, &padded).unwrap_err(),
        VerifyError::Malformed
    );
    let std_alphabet = token.replace('-', "+").replace('_', "/");
    if std_alphabet != token {
        assert_eq!(
            verify_at_b(&f, &std_alphabet).unwrap_err(),
            VerifyError::Malformed
        );
    }
    assert_eq!(
        verify_at_b(&f, &format!("{token}.x")).unwrap_err(),
        VerifyError::Malformed
    );
    assert_eq!(
        verify_at_b(&f, &format!("{}.{}", parts[0], parts[1])).unwrap_err(),
        VerifyError::Malformed
    );
    assert_eq!(
        verify_at_b(&f, &"a".repeat(9_000)).unwrap_err(),
        VerifyError::Malformed
    );
}

#[test]
fn refuses_duplicate_claims() {
    let f = fixture();
    let p = payload_json(&f);
    let dup = p.replacen("{", "{\"sub\":\"usr_evil\",", 1);
    assert_eq!(
        verify_at_b(&f, &raw(&f, &header("ES256", "at+jwt"), &dup)).unwrap_err(),
        VerifyError::BadJson
    );
}

#[test]
fn audience_is_exactly_one_string() {
    let f = fixture();
    let h = header("ES256", "at+jwt");
    let two = with_claim(
        &payload_json(&f),
        "aud",
        r#"["https://agent-b.internal","https://other.internal"]"#,
    );
    assert_eq!(
        verify_at_b(&f, &raw(&f, &h, &two)).unwrap_err(),
        VerifyError::AudienceNotSingle
    );
    let one = with_claim(&payload_json(&f), "aud", r#"["https://agent-b.internal"]"#);
    assert_eq!(
        verify_at_b(&f, &raw(&f, &h, &one)).unwrap_err(),
        VerifyError::AudienceNotSingle
    );
    let http = with_claim(&payload_json(&f), "aud", r#""http://agent-b.internal""#);
    assert_eq!(
        verify_at_b(&f, &raw(&f, &h, &http)).unwrap_err(),
        VerifyError::BadClaim
    );
    let token = mint(&parent_claims(&f), KID, &f.signer).unwrap();
    let elsewhere = verify(
        &token,
        &f.keys,
        &VerifyPolicy::for_audience("https://payments.internal/mcp"),
        NOW,
    );
    assert_eq!(elsewhere.unwrap_err(), VerifyError::WrongAudience);
}

#[test]
fn lifetime_is_at_most_sixty_seconds() {
    let f = fixture();
    let h = header("ES256", "at+jwt");
    let long = with_claim(&payload_json(&f), "exp", &(NOW + 61).to_string());
    assert_eq!(
        verify_at_b(&f, &raw(&f, &h, &long)).unwrap_err(),
        VerifyError::LifetimeTooLong
    );
    let backwards = with_claim(&payload_json(&f), "exp", &NOW.to_string());
    assert_eq!(
        verify_at_b(&f, &raw(&f, &h, &backwards)).unwrap_err(),
        VerifyError::LifetimeTooLong
    );
    let mut c = parent_claims(&f);
    c.exp = NOW + 61;
    assert_eq!(
        mint(&c, KID, &f.signer).unwrap_err(),
        MintError::InvalidClaims(VerifyError::LifetimeTooLong)
    );
}

#[test]
fn time_window() {
    let f = fixture();
    let token = mint(&parent_claims(&f), KID, &f.signer).unwrap();
    let policy = VerifyPolicy::for_audience(AGENT_B_AUD);
    assert!(
        verify(&token, &f.keys, &policy, NOW + 64).is_ok(),
        "within skew"
    );
    assert_eq!(
        verify(&token, &f.keys, &policy, NOW + 65).unwrap_err(),
        VerifyError::Expired
    );
    assert_eq!(
        verify(&token, &f.keys, &policy, NOW - 6).unwrap_err(),
        VerifyError::NotYetValid
    );
}

#[test]
fn refuses_tenant_taint_and_unknown_claims() {
    let f = fixture();
    let h = header("ES256", "at+jwt");
    let tenant = with_claim(&payload_json(&f), "tenant", r#""team-a""#);
    assert_eq!(
        verify_at_b(&f, &raw(&f, &h, &tenant)).unwrap_err(),
        VerifyError::TenantClaim
    );
    for claim in ["taint", "email", "auth_time"] {
        let p = with_claim(&payload_json(&f), claim, "1");
        assert_eq!(
            verify_at_b(&f, &raw(&f, &h, &p)).unwrap_err(),
            VerifyError::UnknownClaim,
            "{claim}"
        );
    }
}

#[test]
fn refuses_bad_claim_values() {
    let f = fixture();
    let h = header("ES256", "at+jwt");
    for (claim, value) in [
        ("sub", r#""alice@example.com""#),
        ("sub", r#""alice smith""#),
        ("hops_left", "4"),
        ("hops_left", "-1"),
        ("hops_left", "1.5"),
        ("txn", r#""del-not-a-uuid""#),
        ("scope", r#""a  b""#),
        ("cnf", r#"{"jkt":"AAAA"}"#),
        ("act", r#"{"sub":"agent-a"}"#),
        ("act", r#"{"sub":"spiffe://prod.example/a","iss":"x"}"#),
        ("approval", r#""sha256:XYZ""#),
        ("iat", r#""1800000000""#),
    ] {
        let p = with_claim(&payload_json(&f), claim, value);
        assert_eq!(
            verify_at_b(&f, &raw(&f, &h, &p)).unwrap_err(),
            VerifyError::BadClaim,
            "{claim}={value}"
        );
    }
    let missing = {
        let mut o = match tatarus_canon::parse(
            payload_json(&f).as_bytes(),
            &tatarus_canon::Limits::CONTROL,
        )
        .unwrap()
        {
            tatarus_canon::Value::Object(o) => o,
            _ => panic!(),
        };
        o.remove("cnf");
        String::from_utf8(tatarus_canon::canonical_bytes(&tatarus_canon::Value::Object(o)).unwrap())
            .unwrap()
    };
    assert_eq!(
        verify_at_b(&f, &raw(&f, &h, &missing)).unwrap_err(),
        VerifyError::MissingClaim
    );
}

#[test]
fn act_chain_depth_is_bounded() {
    let f = fixture();
    let mut chain = String::from(r#"{"sub":"spiffe://prod.example/a0"}"#);
    for i in 1..9 {
        chain = format!(r#"{{"sub":"spiffe://prod.example/a{i}","act":{chain}}}"#);
    }
    let p = with_claim(&payload_json(&f), "act", &chain);
    assert_eq!(
        verify_at_b(&f, &raw(&f, &header("ES256", "at+jwt"), &p)).unwrap_err(),
        VerifyError::BadClaim
    );
}

#[test]
fn key_pinning() {
    let f = fixture();
    let token = mint(&parent_claims(&f), "ts-unknown", &f.signer).unwrap();
    assert_eq!(
        verify_at_b(&f, &token).unwrap_err(),
        VerifyError::UnknownKey
    );

    let token = mint(&parent_claims(&f), KID, &f.signer).unwrap();
    let late = verify(
        &token,
        &f.keys,
        &VerifyPolicy::for_audience(AGENT_B_AUD),
        NOW + 3_600,
    );
    assert!(matches!(
        late.unwrap_err(),
        VerifyError::KeyNotValid | VerifyError::Expired
    ));
    let mut c = parent_claims(&f);
    c.iat = NOW + 3_600;
    c.exp = NOW + 3_620;
    let t = mint(&c, KID, &f.signer).unwrap();
    assert_eq!(
        verify(
            &t,
            &f.keys,
            &VerifyPolicy::for_audience(AGENT_B_AUD),
            NOW + 3_610
        )
        .unwrap_err(),
        VerifyError::KeyNotValid
    );

    let attacker = Es256Signer::generate().unwrap();
    let forged = mint(&parent_claims(&f), KID, &attacker).unwrap();
    assert_eq!(
        verify_at_b(&f, &forged).unwrap_err(),
        VerifyError::BadSignature
    );

    let mut keys = f.keys.clone();
    let other = Es256Signer::generate().unwrap().public_key().unwrap();
    assert!(!keys.pin(
        ISS,
        KID,
        PinnedKey {
            alg: Alg::Es256,
            key: other,
            not_before: 0,
            not_after: u64::MAX
        }
    ));
}

#[test]
fn tampered_payload_fails_signature() {
    let f = fixture();
    let token = mint(&parent_claims(&f), KID, &f.signer).unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    let evil = with_claim(&payload_json(&f), "scope", r#""task:run task:read""#);
    let b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(evil)
    };
    let tampered = format!("{}.{}.{}", parts[0], b64, parts[2]);
    assert_eq!(
        verify_at_b(&f, &tampered).unwrap_err(),
        VerifyError::BadSignature
    );
}

// ---------------------------------------------------------------------------
// Key binding
// ---------------------------------------------------------------------------

#[test]
fn sibling_token_replay_fails_binding() {
    let f = fixture();
    let t = verify_at_b(&f, &mint(&parent_claims(&f), KID, &f.signer).unwrap()).unwrap();
    assert!(check_key_binding(&t, &Presenter::MtlsCertificate(CERT_A)).is_ok());
    assert_eq!(
        check_key_binding(&t, &Presenter::MtlsCertificate(CERT_B)),
        Err(BindingError::KeyMismatch)
    );
    let dpop: Es256PublicKey = Es256Signer::generate().unwrap().public_key().unwrap();
    assert_eq!(
        check_key_binding(&t, &Presenter::DpopKey(&dpop)),
        Err(BindingError::MethodMismatch)
    );

    let mut c = parent_claims(&f);
    c.cnf = Confirmation::for_presenter(&Presenter::DpopKey(&dpop));
    let t = verify_at_b(&f, &mint(&c, KID, &f.signer).unwrap()).unwrap();
    assert!(check_key_binding(&t, &Presenter::DpopKey(&dpop)).is_ok());
    let other = Es256Signer::generate().unwrap().public_key().unwrap();
    assert_eq!(
        check_key_binding(&t, &Presenter::DpopKey(&other)),
        Err(BindingError::KeyMismatch)
    );
}

// ---------------------------------------------------------------------------
// Exchange
// ---------------------------------------------------------------------------

struct Ex {
    f: Fixture,
    parent: VerifiedToken,
    caller_key: Confirmation,
    policy_max: Scope,
    destructive: Scope,
}

fn ex() -> Ex {
    let f = fixture();
    let parent = verify(
        &mint(&parent_claims(&f), KID, &f.signer).unwrap(),
        &f.keys,
        &VerifyPolicy::for_exchange(),
        NOW,
    )
    .unwrap();
    Ex {
        caller_key: Confirmation::for_presenter(&Presenter::MtlsCertificate(CERT_B)),
        policy_max: Scope::parse("payments:read payments:transfer task:run task:read").unwrap(),
        destructive: Scope::parse("payments:transfer").unwrap(),
        f,
        parent,
    }
}

fn ctx<'a>(e: &'a Ex) -> ExchangeContext<'a> {
    ExchangeContext {
        issuer: ISS,
        new_jti: "jti-child",
        caller_spiffe_id: AGENT_B_ID,
        caller_client_id: "agent-b",
        caller_pod_uid: "pod-b-1",
        caller_key: Some(&e.caller_key),
        proof: ActorProof::AgentProven,
        high_assurance_required: false,
        parent_audience_identity: Some(AGENT_B_ID),
        callee_kind: CalleeKind::Tool,
        policy_max_scope: &e.policy_max,
        destructive_scopes: Some(&e.destructive),
        approval_required: false,
        verified_approval: None,
        txn: &e.f.txn,
        revoked: false,
    }
}

fn req(target: &str, scope: &str) -> ExchangeRequest {
    ExchangeRequest {
        resources: vec![target.to_owned()],
        scope: Some(Scope::parse(scope).unwrap()),
        approval: None,
        lifetime_secs: None,
    }
}

#[test]
fn exchange_happy_path_and_child_verifies_at_target() {
    let e = ex();
    let child = exchange(
        &e.parent,
        &req(PAYMENTS, "payments:read"),
        &ctx(&e),
        NOW + 1,
    )
    .unwrap();
    assert_eq!(child.sub, "usr_42", "sub preserved");
    assert_eq!(child.aud, PAYMENTS);
    assert_eq!(child.txn, e.parent.claims().txn, "txn copied");
    assert_eq!(child.hops_left, 2, "tool call spends no hop");
    assert_eq!(child.exp, NOW + 1 + 60);
    assert_eq!(child.client_id, "agent-b");
    assert_eq!(child.pod_uid, "pod-b-1");
    assert_eq!(child.cnf, e.caller_key, "bound to the caller's key");
    let actors: Vec<&str> = child
        .act
        .as_ref()
        .unwrap()
        .chain()
        .map(|a| a.sub.as_str())
        .collect();
    assert_eq!(actors, [AGENT_B_ID, AGENT_A_ID], "chain nested unchanged");
    assert!(child.approval.is_none());

    let token = mint(&child, KID, &e.f.signer).unwrap();
    let v = verify(
        &token,
        &e.f.keys,
        &VerifyPolicy::for_audience(PAYMENTS),
        NOW + 2,
    )
    .unwrap();
    assert!(check_key_binding(&v, &Presenter::MtlsCertificate(CERT_B)).is_ok());
    assert_eq!(
        check_key_binding(&v, &Presenter::MtlsCertificate(CERT_A)),
        Err(BindingError::KeyMismatch)
    );
}

#[test]
fn audience_replay_cannot_exchange() {
    let e = ex();
    let mut c = ctx(&e);
    c.caller_spiffe_id = "spiffe://prod.example/ns/team-x/sa/agent-x";
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW).unwrap_err(),
        ExchangeError::NotAudience
    );
    let mut c = ctx(&e);
    c.parent_audience_identity = None;
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW).unwrap_err(),
        ExchangeError::NotAudience
    );
    let mut c = ctx(&e);
    c.caller_spiffe_id = "agent-b";
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW).unwrap_err(),
        ExchangeError::ActorNotPinned
    );
}

#[test]
fn hops_decrement_for_agents_and_stop_at_zero() {
    let e = ex();
    let mut c = ctx(&e);
    c.callee_kind = CalleeKind::Agent;
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW)
            .unwrap()
            .hops_left,
        1
    );
    c.callee_kind = CalleeKind::AgenticTool;
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW)
            .unwrap()
            .hops_left,
        1
    );

    let mut pc = parent_claims(&e.f);
    pc.hops_left = 0;
    let zero = verify(
        &mint(&pc, KID, &e.f.signer).unwrap(),
        &e.f.keys,
        &VerifyPolicy::for_exchange(),
        NOW,
    )
    .unwrap();
    c.callee_kind = CalleeKind::Agent;
    assert_eq!(
        exchange(&zero, &req(PAYMENTS, "payments:read"), &c, NOW).unwrap_err(),
        ExchangeError::HopsExhausted
    );
    c.callee_kind = CalleeKind::Model;
    assert_eq!(
        exchange(&zero, &req(PAYMENTS, "payments:read"), &c, NOW)
            .unwrap()
            .hops_left,
        0,
        "tools and models still allowed"
    );

    let mut pc = parent_claims(&e.f);
    pc.hops_left = 3;
    let three = verify(
        &mint(&pc, KID, &e.f.signer).unwrap(),
        &e.f.keys,
        &VerifyPolicy::for_exchange(),
        NOW,
    )
    .unwrap();
    c.callee_kind = CalleeKind::Tool;
    assert_eq!(
        exchange(&three, &req(PAYMENTS, "payments:read"), &c, NOW)
            .unwrap()
            .hops_left,
        2,
        "capped at the tree ceiling"
    );
}

#[test]
fn single_registered_target() {
    let e = ex();
    let c = ctx(&e);
    let mut r = req(PAYMENTS, "payments:read");
    r.resources.push(AGENT_B_AUD.to_owned());
    assert_eq!(
        exchange(&e.parent, &r, &c, NOW).unwrap_err(),
        ExchangeError::InvalidTarget
    );
    r.resources.clear();
    assert_eq!(
        exchange(&e.parent, &r, &c, NOW).unwrap_err(),
        ExchangeError::InvalidTarget
    );
    let r = req("https://unregistered.internal", "payments:read");
    assert_eq!(
        exchange(&e.parent, &r, &c, NOW).unwrap_err(),
        ExchangeError::InvalidTarget
    );
    let err = exchange(
        &e.parent,
        &req("https://unregistered.internal", "payments:read"),
        &c,
        NOW,
    )
    .unwrap_err();
    assert_eq!(err.oauth_code(), OAuthErrorCode::InvalidTarget);
    assert_eq!(err.oauth_code().as_str(), "invalid_target");
}

#[test]
fn scope_never_widens() {
    let e = ex();
    let c = ctx(&e);
    let wider = req(PAYMENTS, "payments:read payments:admin");
    let err = exchange(&e.parent, &wider, &c, NOW).unwrap_err();
    assert_eq!(err, ExchangeError::ScopeWidening);
    assert_eq!(err.oauth_code(), OAuthErrorCode::InvalidScope);

    let narrow_policy = Scope::parse("payments:read").unwrap();
    let mut c2 = ctx(&e);
    c2.policy_max_scope = &narrow_policy;
    c2.approval_required = false;
    let mut r = req(PAYMENTS, "payments:transfer");
    r.approval = None;
    assert_eq!(
        exchange(&e.parent, &r, &c2, NOW).unwrap_err(),
        ExchangeError::ScopeWidening,
        "above policy max"
    );

    // Same audience as the parent: also bounded by the parent's own scope.
    let same_aud = req(AGENT_B_AUD, "task:run task:read");
    assert_eq!(
        exchange(&e.parent, &same_aud, &c, NOW).unwrap_err(),
        ExchangeError::ScopeWidening
    );
    assert!(exchange(&e.parent, &req(AGENT_B_AUD, "task:run"), &c, NOW).is_ok());

    let mut none = req(PAYMENTS, "payments:read");
    none.scope = None;
    assert_eq!(
        exchange(&e.parent, &none, &c, NOW).unwrap_err(),
        ExchangeError::ScopeWidening,
        "never copied"
    );
}

#[test]
fn revoked_expired_or_foreign_tree_refused() {
    let e = ex();
    let mut c = ctx(&e);
    c.revoked = true;
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW).unwrap_err(),
        ExchangeError::TreeNotLive
    );

    let c = ctx(&e);
    let after_tree = e.f.txn.expires_at();
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, after_tree).unwrap_err(),
        ExchangeError::TreeNotLive
    );

    let mut suspended = e.f.txn.clone();
    suspended.suspend();
    let mut c = ctx(&e);
    c.txn = &suspended;
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW).unwrap_err(),
        ExchangeError::TreeNotLive
    );

    let mut pc = parent_claims(&e.f);
    pc.txn = TxnId::from_random([9; 16]);
    let foreign = verify(
        &mint(&pc, KID, &e.f.signer).unwrap(),
        &e.f.keys,
        &VerifyPolicy::for_exchange(),
        NOW,
    )
    .unwrap();
    assert_eq!(
        exchange(&foreign, &req(PAYMENTS, "payments:read"), &ctx(&e), NOW).unwrap_err(),
        ExchangeError::TreeNotLive
    );

    assert_eq!(
        exchange(
            &e.parent,
            &req(PAYMENTS, "payments:read"),
            &ctx(&e),
            NOW + 65
        )
        .unwrap_err(),
        ExchangeError::ParentExpired
    );
}

#[test]
fn approval_required_and_h_copied() {
    let e = ex();
    let h = sha256(b"canonical held request");

    // Destructive scope without approval.
    let mut r = req(PAYMENTS, "payments:transfer");
    assert_eq!(
        exchange(&e.parent, &r, &ctx(&e), NOW).unwrap_err(),
        ExchangeError::ApprovalRequired
    );

    // Token Service says the call is held (e.g. tainted tree to external sink).
    let mut c = ctx(&e);
    c.approval_required = true;
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW).unwrap_err(),
        ExchangeError::ApprovalRequired
    );

    // Presented H the Token Service did not verify.
    r.approval = Some(h);
    assert_eq!(
        exchange(&e.parent, &r, &ctx(&e), NOW).unwrap_err(),
        ExchangeError::ApprovalMismatch
    );
    let mut c = ctx(&e);
    c.verified_approval = Some(sha256(b"a different request"));
    assert_eq!(
        exchange(&e.parent, &r, &c, NOW).unwrap_err(),
        ExchangeError::ApprovalMismatch
    );

    // Verified approval for exactly this request: H written into the child.
    c.verified_approval = Some(h);
    let child = exchange(&e.parent, &r, &c, NOW).unwrap();
    assert_eq!(child.approval, Some(h));
    let v = verify(
        &mint(&child, KID, &e.f.signer).unwrap(),
        &e.f.keys,
        &VerifyPolicy::for_audience(PAYMENTS),
        NOW,
    )
    .unwrap();
    assert_eq!(v.claims().approval, Some(h));
}

#[test]
fn lifetime_bounded_by_tree_and_session() {
    let e = ex();
    let near_end = e.f.txn.expires_at() - 20;
    // Parent must still be valid at that time: mint one then.
    let mut pc = parent_claims(&e.f);
    pc.iat = near_end;
    pc.exp = near_end + 60;
    let parent = verify(
        &mint(&pc, KID, &e.f.signer).unwrap(),
        &e.f.keys,
        &VerifyPolicy::for_exchange(),
        near_end,
    )
    .unwrap();
    let child = exchange(&parent, &req(PAYMENTS, "payments:read"), &ctx(&e), near_end).unwrap();
    assert_eq!(child.exp, e.f.txn.expires_at());

    let mut short = req(PAYMENTS, "payments:read");
    short.lifetime_secs = Some(600);
    assert_eq!(
        exchange(&e.parent, &short, &ctx(&e), NOW).unwrap().exp,
        NOW + 60,
        "capped at 60 s"
    );
}

#[test]
fn renewal_window_and_high_assurance() {
    let e = ex();
    let mut c = ctx(&e);
    c.proof = ActorProof::EndpointAsserted;
    assert!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW).is_ok(),
        "inside window"
    );
    c.high_assurance_required = true;
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW).unwrap_err(),
        ExchangeError::AgentProofRequired
    );

    // Window closed: root opened at NOW-10, so it closes at NOW-10+900.
    let later = NOW - 10 + 900;
    let mut pc = parent_claims(&e.f);
    pc.iat = later;
    pc.exp = later + 60;
    let parent = verify(
        &mint(&pc, KID, &e.f.signer).unwrap(),
        &e.f.keys,
        &VerifyPolicy::for_exchange(),
        later,
    )
    .unwrap();
    let mut c = ctx(&e);
    c.proof = ActorProof::EndpointAsserted;
    assert_eq!(
        exchange(&parent, &req(PAYMENTS, "payments:read"), &c, later).unwrap_err(),
        ExchangeError::AgentProofRequired
    );
    c.proof = ActorProof::AgentProven;
    assert!(exchange(&parent, &req(PAYMENTS, "payments:read"), &c, later).is_ok());
}

#[test]
fn key_binding_and_call_budget_required() {
    let e = ex();
    let mut c = ctx(&e);
    c.caller_key = None;
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW).unwrap_err(),
        ExchangeError::NoConfirmationKey
    );

    let mut spent = e.f.txn.clone();
    while spent.reserve_call().is_ok() {}
    let mut c = ctx(&e);
    c.txn = &spent;
    assert_eq!(
        exchange(&e.parent, &req(PAYMENTS, "payments:read"), &c, NOW).unwrap_err(),
        ExchangeError::CallBudgetExhausted
    );
}

#[test]
fn error_codes_carry_no_policy_text() {
    for err in [
        ExchangeError::NotAudience,
        ExchangeError::ApprovalRequired,
        ExchangeError::TreeNotLive,
    ] {
        assert_eq!(err.oauth_code(), OAuthErrorCode::InvalidGrant);
        assert!(err.reason().starts_with("exchange_"));
    }
    assert_eq!(VerifyError::AlgRefused.reason(), "token_alg_refused");
}

#[test]
fn revocation_keys_cover_every_identity() {
    let e = ex();
    let child = exchange(&e.parent, &req(PAYMENTS, "payments:read"), &ctx(&e), NOW).unwrap();
    let v = verify(
        &mint(&child, KID, &e.f.signer).unwrap(),
        &e.f.keys,
        &VerifyPolicy::for_audience(PAYMENTS),
        NOW,
    )
    .unwrap();
    let keys = RevocationKeys::for_request(&v, AGENT_B_ID, Some("payments"), "team-a");
    let subjects: Vec<(RevocationSubject, &str)> = keys.subjects().collect();
    assert!(subjects.contains(&(RevocationSubject::Txn, e.f.txn.txn_id().as_str())));
    assert!(subjects.contains(&(RevocationSubject::Workload, AGENT_B_ID)));
    assert!(
        subjects.contains(&(RevocationSubject::Workload, AGENT_A_ID)),
        "upstream actor checked too"
    );
    assert!(subjects.contains(&(RevocationSubject::PodInstance, "pod-b-1")));
    assert!(subjects.contains(&(RevocationSubject::User, "usr_42")));
    assert!(subjects.contains(&(RevocationSubject::ToolOrBackend, "payments")));
    assert!(subjects.contains(&(RevocationSubject::Tenant, "team-a")));
    assert_eq!(
        subjects
            .iter()
            .filter(|(k, _)| *k == RevocationSubject::Workload)
            .count(),
        2,
        "deduplicated"
    );
}
