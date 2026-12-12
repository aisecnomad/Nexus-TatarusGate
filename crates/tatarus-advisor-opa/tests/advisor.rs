//! The adapter against a stand-in for OPA on a Unix socket: what is sent,
//! what each answer becomes, and that nothing but `allow` is ever read as
//! "no objection".

#![cfg(test)]

mod common;

use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};

use common::{FakeOpa, LONG, PATH, Script, advisor_at, me, owner, refund};
use tatarus_advisor_opa::{
    DEFAULT_DEADLINE, DecisionPath, MAX_ANSWER_BYTES, MAX_DEADLINE, OpaAdvisor, OpaAdvisorError,
    OpaConfig, read_answer, request_body,
};
use tatarus_core::{GroupName, RuleId};
use tatarus_engine::{AdvisorFailure, AdvisorVerdict, PolicyAdvisorPort};
use tatarus_net::PeerCredPolicy;
use tatarus_policy::{ApproverCount, Approvers};

/// A deadline that a loaded test machine keeps, used where the test is not
/// about the deadline.
const ROOMY: Duration = MAX_DEADLINE;

fn rule(id: &str) -> RuleId {
    RuleId::parse(id).unwrap()
}

// ---- What is sent ------------------------------------------------------------

#[test]
fn the_advisor_is_sent_the_document_the_permit_digest_covers() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(ROOMY);
    let input = refund(12_500);
    opa.answer(r#"{"result":{"decision":"allow"}}"#);
    assert_eq!(advisor.consult(&input), Ok(AdvisorVerdict::NoObjection));

    let sent = opa.received.recv().unwrap();
    assert!(
        sent.head.starts_with(&format!("POST {PATH} HTTP/1.1\r\n")),
        "{}",
        sent.head
    );
    assert!(
        sent.head
            .to_ascii_lowercase()
            .contains("content-type: application/json")
    );
    // The body is the canonical document, byte for byte, as `input`.
    let document = input.canonical_document().unwrap();
    assert_eq!(sent.body, request_body(&document));
    let read: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
    assert_eq!(read["input"]["format"], "tatarus-policy/decision-input/1");
    assert_eq!(read["input"]["context"]["input"]["amount_cents"], 12500);
    assert_eq!(read["input"]["resource"]["name"], "issue_refund");
    assert_eq!(
        read["input"]["principal"]["id"],
        "spiffe://prod.example/ns/finance/sa/refund-bot"
    );
    // What a team hashes on its side is what the Engine hashed.
    let inner = &sent.body[b"{\"input\":".len()..sent.body.len().saturating_sub(1)];
    assert_eq!(
        tatarus_crypto::sha256(inner),
        tatarus_crypto::sha256(&document)
    );
}

#[test]
fn an_input_with_no_canonical_form_is_denied_and_nothing_is_sent() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(ROOMY);
    let mut input = refund(1);
    input.context.input = serde_json::json!({ "amount": 1.5 });
    assert_eq!(advisor.consult(&input), Err(AdvisorFailure::Malformed));
    assert!(opa.received.try_recv().is_err());
}

// ---- What each answer becomes --------------------------------------------------

#[test]
fn a_deny_and_a_hold_keep_what_the_advisor_named() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(ROOMY);
    let mut ask = |body: &str| {
        opa.answer(body);
        advisor.consult(&refund(1))
    };
    assert_eq!(
        ask(r#"{"result":{"decision":"deny","rule":"opa::no-refunds-at-night"}}"#),
        Ok(AdvisorVerdict::RestrictDeny {
            rule_id: rule("opa::no-refunds-at-night")
        })
    );
    // A deny needs no rule. It is still a deny, under a name of the advisor's
    // owner.
    assert_eq!(
        ask(r#"{"result":{"decision":"deny"}}"#),
        Ok(AdvisorVerdict::RestrictDeny {
            rule_id: rule("opa::unnamed-deny")
        })
    );
    assert_eq!(
        ask(
            r#"{"result":{"decision":"require_approval","rule":"opa::large-recipient","approvers":"self","approver_count":1}}"#
        ),
        Ok(AdvisorVerdict::RestrictHold {
            rule_id: rule("opa::large-recipient"),
            approvers: Approvers::SelfUser,
            approver_count: ApproverCount::One,
        })
    );
    assert_eq!(
        ask(
            r#"{"result":{"decision":"require_approval","rule":"opa::large-recipient","approvers":"group","group":"finance-approvers","rota":"finance-oncall","approver_count":2}}"#
        ),
        Ok(AdvisorVerdict::RestrictHold {
            rule_id: rule("opa::large-recipient"),
            approvers: Approvers::Group {
                group: GroupName::parse("finance-approvers").unwrap(),
                rota: GroupName::parse("finance-oncall").unwrap(),
            },
            approver_count: ApproverCount::Two,
        })
    );
    // OPA with decision logs adds an id beside the result, and writes a
    // newline after the document.
    assert_eq!(
        ask(
            "{\"decision_id\":\"4ca636c1-55e4-417a-b1d8-4aceb67960d1\",\"result\":{\"decision\":\"allow\"}}\n"
        ),
        Ok(AdvisorVerdict::NoObjection)
    );
}

/// Every body here arrives with `200`. None of them is one of the three
/// answers, and none may be read as "no objection".
const UNUSABLE: &[&str] = &[
    // Not JSON, or not the envelope.
    "",
    "allow",
    "null",
    "[]",
    r#""allow""#,
    r#"{"result":"allow"}"#,
    r#"{"result":true}"#,
    r#"{"result":null}"#,
    r#"{"result":[{"decision":"allow"}]}"#,
    // The path names a rule the policy does not define: OPA answers `{}`.
    "{}",
    r#"{"decision_id":"4ca636c1-55e4-417a-b1d8-4aceb67960d1"}"#,
    // The decision is at the top, where OPA never puts it.
    r#"{"decision":"allow"}"#,
    // A decision other than the three, or one of them in another spelling.
    r#"{"result":{"decision":"permit"}}"#,
    r#"{"result":{"decision":"ALLOW"}}"#,
    r#"{"result":{"decision":"allow "}}"#,
    r#"{"result":{"decision":""}}"#,
    r#"{"result":{"decision":true}}"#,
    r#"{"result":{}}"#,
    r#"{"result":{"allow":true}}"#,
    // A member said twice: which one a reader takes depends on the reader.
    r#"{"result":{"decision":"deny","decision":"allow"}}"#,
    r#"{"result":{"decision":"deny"},"result":{"decision":"allow"}}"#,
    // A member nobody defined.
    r#"{"result":{"decision":"allow","reason":"fine"}}"#,
    r#"{"result":{"decision":"allow"},"warnings":[]}"#,
    // An answer that says two things.
    r#"{"result":{"decision":"allow","rule":"opa::x"}}"#,
    r#"{"result":{"decision":"allow","approver_count":1}}"#,
    r#"{"result":{"decision":"deny","rule":"opa::x","approvers":"self"}}"#,
    // A hold that names no rule, nobody, or no count.
    r#"{"result":{"decision":"require_approval"}}"#,
    r#"{"result":{"decision":"require_approval","approvers":"self","approver_count":1}}"#,
    r#"{"result":{"decision":"require_approval","rule":"opa::x","approver_count":1}}"#,
    r#"{"result":{"decision":"require_approval","rule":"opa::x","approvers":"self"}}"#,
    r#"{"result":{"decision":"require_approval","rule":"opa::x","approvers":"self","approver_count":0}}"#,
    r#"{"result":{"decision":"require_approval","rule":"opa::x","approvers":"self","approver_count":3}}"#,
    r#"{"result":{"decision":"require_approval","rule":"opa::x","approvers":"self","approver_count":"1"}}"#,
    r#"{"result":{"decision":"require_approval","rule":"opa::x","approvers":"self","approver_count":1.5}}"#,
    r#"{"result":{"decision":"require_approval","rule":"opa::x","approvers":"anyone","approver_count":1}}"#,
    r#"{"result":{"decision":"require_approval","rule":"opa::x","approvers":"group","approver_count":1}}"#,
    r#"{"result":{"decision":"require_approval","rule":"opa::x","approvers":"group","group":"finance-approvers","approver_count":1}}"#,
    r#"{"result":{"decision":"require_approval","rule":"opa::x","approvers":"self","group":"finance-approvers","rota":"finance-oncall","approver_count":1}}"#,
    // A rule that is not the advisor's to name: the floor's, a team's, or
    // not a rule id at all.
    r#"{"result":{"decision":"deny","rule":"platform::no-payments"}}"#,
    r#"{"result":{"decision":"deny","rule":"finance::refund-limit"}}"#,
    r#"{"result":{"decision":"deny","rule":"no-owner"}}"#,
    r#"{"result":{"decision":"deny","rule":"opa::"}}"#,
    r#"{"result":{"decision":"deny","rule":"OPA::x"}}"#,
    r#"{"result":{"decision":"deny","rule":"opa::x::y"}}"#,
    r#"{"result":{"decision":"require_approval","rule":"platform::two-person","approvers":"self","approver_count":1}}"#,
    r#"{"result":{"decision":"require_approval","rule":"finance::refund-hold","approvers":"self","approver_count":1}}"#,
];

#[test]
fn an_answer_that_is_not_one_of_the_three_denies_and_is_never_no_objection() {
    // The reader on its own, so that every body is tried.
    for body in UNUSABLE {
        assert_eq!(
            read_answer(body.as_bytes(), &owner()),
            Err(AdvisorFailure::Malformed),
            "{body}"
        );
    }
    // And through the socket, for a few of them.
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(ROOMY);
    for body in ["{}", r#"{"result":{"decision":"permit"}}"#, "not json"] {
        opa.answer(body);
        assert_eq!(
            advisor.consult(&refund(1)),
            Err(AdvisorFailure::Malformed),
            "{body}"
        );
    }
}

#[test]
fn an_answer_too_large_or_too_deep_to_be_a_decision_denies() {
    let padded = format!(
        r#"{{"decision_id":"{}","result":{{"decision":"allow"}}}}"#,
        "a".repeat(MAX_ANSWER_BYTES)
    );
    assert_eq!(
        read_answer(padded.as_bytes(), &owner()),
        Err(AdvisorFailure::Malformed)
    );
    let deep = format!(
        r#"{{"result":{{"decision":"allow","rule":{}1{}}}}}"#,
        "[".repeat(40),
        "]".repeat(40)
    );
    assert_eq!(
        read_answer(deep.as_bytes(), &owner()),
        Err(AdvisorFailure::Malformed)
    );
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(ROOMY);
    opa.next(Script::Answer("200 OK", padded.into_bytes()));
    assert_eq!(advisor.consult(&refund(1)), Err(AdvisorFailure::Malformed));
}

#[test]
fn a_status_other_than_200_is_never_an_answer() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(ROOMY);
    let allow = br#"{"result":{"decision":"allow"}}"#.to_vec();
    // The advisor answered, and what it said is not a decision: deny.
    for status in [
        "400 Bad Request",
        "404 Not Found",
        "500 Internal Server Error",
        "201 Created",
        "204 No Content",
        "301 Moved Permanently",
    ] {
        opa.next(Script::Answer(status, allow.clone()));
        assert_eq!(
            advisor.consult(&refund(1)),
            Err(AdvisorFailure::Malformed),
            "{status}"
        );
    }
    // The advisor says it cannot answer now: an outage.
    for status in [
        "429 Too Many Requests",
        "502 Bad Gateway",
        "503 Service Unavailable",
        "504 Gateway Timeout",
    ] {
        opa.next(Script::Answer(status, allow.clone()));
        assert_eq!(
            advisor.consult(&refund(1)),
            Err(AdvisorFailure::Unavailable),
            "{status}"
        );
    }
}

// ---- The deadline ----------------------------------------------------------------

#[test]
fn an_advisor_that_does_not_answer_is_a_timeout_at_the_deadline() {
    let opa = FakeOpa::start();
    let deadline = Duration::from_millis(20);
    let mut advisor = opa.advisor(deadline);
    for script in [
        Script::Silence,
        Script::HalfABody(br#"{"result":{"decision":"allow"}}"#.to_vec()),
    ] {
        opa.next(script);
        let started = Instant::now();
        assert_eq!(advisor.consult(&refund(1)), Err(AdvisorFailure::Timeout));
        let took = started.elapsed();
        assert!(took >= deadline, "{took:?}");
        assert!(took < LONG, "the call outlived its deadline: {took:?}");
    }
    // The worker is not left behind on the silent connection: the next
    // consultation is answered.
    opa.answer(r#"{"result":{"decision":"deny"}}"#);
    assert!(matches!(
        advisor.consult(&refund(1)),
        Ok(AdvisorVerdict::RestrictDeny { .. })
    ));
}

#[test]
fn a_connection_that_ends_without_an_answer_is_an_outage() {
    let opa = FakeOpa::start();
    let mut advisor = opa.advisor(ROOMY);
    opa.next(Script::HangUp);
    assert_eq!(
        advisor.consult(&refund(1)),
        Err(AdvisorFailure::Unavailable)
    );
}

#[test]
fn a_deadline_outside_the_allowed_range_is_refused_at_start() {
    let config = |deadline| OpaConfig {
        deadline,
        ..OpaConfig::local(
            "/nonexistent/opa.sock",
            me(),
            DecisionPath::parse(PATH).unwrap(),
            owner(),
        )
    };
    for bad in [
        Duration::ZERO,
        Duration::from_micros(999),
        MAX_DEADLINE.saturating_add(Duration::from_millis(1)),
        Duration::from_secs(5),
    ] {
        assert!(
            matches!(
                OpaAdvisor::start(config(bad)),
                Err(OpaAdvisorError::Deadline)
            ),
            "{bad:?}"
        );
    }
    assert_eq!(
        OpaAdvisor::start(config(DEFAULT_DEADLINE))
            .unwrap()
            .deadline(),
        Duration::from_millis(5)
    );
    OpaAdvisor::start(config(MAX_DEADLINE)).unwrap();
}

// ---- Who is on the socket ------------------------------------------------------------

#[test]
fn an_advisor_that_is_not_there_is_an_outage() {
    let dir = tempfile::TempDir::new().unwrap();
    let me = me();
    // No socket at the path.
    let mut advisor = advisor_at(&dir.path().join("opa.sock"), me, ROOMY);
    assert_eq!(
        advisor.consult(&refund(1)),
        Err(AdvisorFailure::Unavailable)
    );
    // A socket file that nothing listens on.
    let abandoned = dir.path().join("abandoned.sock");
    drop(UnixListener::bind(&abandoned).unwrap());
    let mut advisor = advisor_at(&abandoned, me, ROOMY);
    assert_eq!(
        advisor.consult(&refund(1)),
        Err(AdvisorFailure::Unavailable)
    );
}

#[test]
fn a_listener_that_runs_as_another_account_is_asked_nothing() {
    let opa = FakeOpa::start();
    let me = me();
    // The stand-in would answer `allow`. It runs as this test's account, and
    // the adapter expects the advisor to run as another.
    let expected = PeerCredPolicy {
        uid: me.uid.wrapping_add(1),
        gid: None,
    };
    let mut advisor = advisor_at(&opa.socket, expected, ROOMY);
    opa.answer(r#"{"result":{"decision":"allow"}}"#);
    assert_eq!(
        advisor.consult(&refund(1)),
        Err(AdvisorFailure::Unavailable)
    );
    // It was not sent the decision input.
    assert!(
        opa.received
            .recv_timeout(Duration::from_millis(100))
            .is_err()
    );
}

// ---- The path ----------------------------------------------------------------------------

#[test]
fn a_decision_path_is_a_data_api_path_and_nothing_else() {
    for good in [
        "/v1/data/tatarus/advisor/decision",
        "/v1/data/decision",
        "/v1/data/_private/Team_1/decision",
    ] {
        assert_eq!(DecisionPath::parse(good).unwrap().as_str(), good);
    }
    for bad in [
        "",
        "/",
        "/v1/data",
        "/v1/data/",
        "/v1/data//decision",
        "/v1/data/decision/",
        "v1/data/decision",
        "/v1/policies/decision",
        "/v1/data/../policies/x",
        "/v1/data/decision?pretty=true",
        "/v1/data/decision#x",
        "/v1/data/deci%73ion",
        "/v1/data/has space",
        "/v1/data/has.dot",
        "/v1/data/1starts_with_digit",
        "/v1/data/d\u{e9}cision",
        "http://opa/v1/data/decision",
    ] {
        assert!(DecisionPath::parse(bad).is_err(), "{bad:?}");
    }
    let many = format!("/v1/data/{}", ["a"; 17].join("/"));
    assert!(DecisionPath::parse(&many).is_err());
    let long = format!("/v1/data/{}", "a".repeat(300));
    assert!(DecisionPath::parse(&long).is_err());
}
