//! Adapter fixture replay tests for tatarus-envoy.
//!
//! Each `Fixture` describes a captured request scenario and its expected
//! outcome after the adapter extracts it and builds the response. The
//! replay harness feeds every fixture through `ExtAuthzAdapter::extract`,
//! then — depending on the verdict the fixture prescribes — calls the
//! matching response builder and asserts status, headers and body.
//!
//! Because the adapter is pure (no I/O, no PEP pipeline), these tests
//! exercise the full request → extract → response path deterministically.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::unreachable,
    clippy::wildcard_enum_match_arm
)]

use std::collections::BTreeMap;

use tatarus_core::{
    OperationId, Reason, Refusal, Stage, Subject, TicketId, TraceId, UserHandle,
};
use tatarus_envoy::{
    CallerIdentity, CheckRequest, CheckResponse, ExtAuthzAdapter,
    HEADER_OPERATION_ID, HEADER_REASON, HEADER_STAGE, HEADER_SUBJECT, HEADER_TRACE_ID,
};

// ---------------------------------------------------------------------------
// Fixture types
// ---------------------------------------------------------------------------

/// Which caller identity the adapter should extract.
#[derive(Debug, Clone)]
enum ExpectedCaller {
    Bearer(&'static str),
    Mtls(&'static str),
    Anonymous,
}

/// What the PEP would decide and therefore which response builder to call.
#[derive(Debug, Clone)]
enum Verdict {
    /// The PEP allows; the adapter builds an allow response.
    Allow,
    /// The PEP denies; we build a `Refusal` and call `deny_response`.
    Deny { reason: Reason, stage: Stage },
    /// The PEP pauses for human approval.
    Paused { reason: Reason, stage: Stage },
    /// The request itself is structurally invalid (extract fails).
    ExtractError,
}

/// A captured request scenario and its expected outcome.
struct Fixture {
    name: &'static str,
    method: &'static str,
    path: &'static str,
    headers: &'static [(&'static str, &'static str)],
    source_principal: Option<&'static str>,
    destination: Option<&'static str>,
    source_address: Option<&'static str>,
    expected_caller: ExpectedCaller,
    verdict: Verdict,
    expected_status: u16,
}

// ---------------------------------------------------------------------------
// Fixture table
// ---------------------------------------------------------------------------

const FIXTURES: &[Fixture] = &[
    // 1. Valid bearer-authenticated request → allowed
    Fixture {
        name: "bearer_authenticated_allow",
        method: "GET",
        path: "/api/v1/resources",
        headers: &[
            ("authorization", "Bearer eyJ0eXAiOiJKV1QiLCJhbGciOi.payload.sig"),
            ("accept", "application/json"),
            ("user-agent", "agent-sdk/1.0"),
        ],
        source_principal: None,
        destination: Some("10.0.0.5:8443"),
        source_address: Some("10.0.0.1:54321"),
        expected_caller: ExpectedCaller::Bearer("eyJ0eXAiOiJKV1QiLCJhbGciOi.payload.sig"),
        verdict: Verdict::Allow,
        expected_status: 200,
    },
    // 2. Valid mTLS-authenticated request → allowed
    Fixture {
        name: "mtls_authenticated_allow",
        method: "POST",
        path: "/api/v1/actions/execute",
        headers: &[("content-type", "application/json")],
        source_principal: Some("spiffe://prod.example.com/agent/worker-01"),
        destination: Some("10.0.0.5:8443"),
        source_address: Some("10.0.0.2:48000"),
        expected_caller: ExpectedCaller::Mtls("spiffe://prod.example.com/agent/worker-01"),
        verdict: Verdict::Allow,
        expected_status: 200,
    },
    // 3. Missing authentication → deny 401 (Unauthenticated at gate1)
    Fixture {
        name: "missing_auth_deny",
        method: "GET",
        path: "/api/v1/secrets",
        headers: &[("accept", "application/json")],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Anonymous,
        verdict: Verdict::Deny {
            reason: Reason::Unauthenticated,
            stage: Stage::Authenticate,
        },
        expected_status: 401,
    },
    // 4. Invalid/expired token → deny 401 (InvalidToken at gate2)
    Fixture {
        name: "invalid_token_deny",
        method: "GET",
        path: "/api/v1/data",
        headers: &[
            ("authorization", "Bearer expired.token.value"),
            ("accept", "application/json"),
        ],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Bearer("expired.token.value"),
        verdict: Verdict::Deny {
            reason: Reason::InvalidToken,
            stage: Stage::VerifyTokens,
        },
        expected_status: 401,
    },
    // 5. Revoked subject → deny 401 (Revoked at gate2)
    Fixture {
        name: "revoked_subject_deny",
        method: "POST",
        path: "/api/v1/actions/write",
        headers: &[
            ("authorization", "Bearer revoked.subject.token"),
            ("content-type", "application/json"),
        ],
        source_principal: None,
        destination: Some("10.0.0.5:8443"),
        source_address: Some("10.0.0.99:60000"),
        expected_caller: ExpectedCaller::Bearer("revoked.subject.token"),
        verdict: Verdict::Deny {
            reason: Reason::Revoked,
            stage: Stage::VerifyTokens,
        },
        expected_status: 401,
    },
    // 6. Policy denied → deny 403 (PolicyDenied at gate5)
    Fixture {
        name: "policy_denied",
        method: "DELETE",
        path: "/api/v1/resources/critical-asset",
        headers: &[
            ("authorization", "Bearer valid.but.unauthorized"),
            ("accept", "application/json"),
        ],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Bearer("valid.but.unauthorized"),
        verdict: Verdict::Deny {
            reason: Reason::PolicyDenied,
            stage: Stage::Authorize,
        },
        expected_status: 403,
    },
    // 7. Invalid audience → deny 403 (InvalidTarget at gate5)
    Fixture {
        name: "invalid_audience_deny",
        method: "GET",
        path: "/api/v2/wrong-service",
        headers: &[
            ("authorization", "Bearer wrong.audience.token"),
        ],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Bearer("wrong.audience.token"),
        verdict: Verdict::Deny {
            reason: Reason::InvalidTarget,
            stage: Stage::Authorize,
        },
        expected_status: 403,
    },
    // 8. Rate limited → deny 429 (RateLimited at gate3)
    Fixture {
        name: "rate_limited_deny",
        method: "GET",
        path: "/api/v1/resources",
        headers: &[
            ("authorization", "Bearer rate.limited.caller"),
            ("accept", "application/json"),
        ],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Bearer("rate.limited.caller"),
        verdict: Verdict::Deny {
            reason: Reason::RateLimited,
            stage: Stage::Admit,
        },
        expected_status: 429,
    },
    // 9. Approval required (paused) → 202 with ticket
    Fixture {
        name: "approval_required_paused",
        method: "POST",
        path: "/api/v1/actions/deploy",
        headers: &[
            ("authorization", "Bearer needs.human.approval"),
            ("content-type", "application/json"),
        ],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Bearer("needs.human.approval"),
        verdict: Verdict::Paused {
            reason: Reason::ApprovalRequired,
            stage: Stage::Dispatch,
        },
        expected_status: 202,
    },
    // 10. Header forgery stripped — x-tatarus-* headers must not reach the pipeline
    Fixture {
        name: "header_forgery_stripped",
        method: "GET",
        path: "/api/v1/resources",
        headers: &[
            ("authorization", "Bearer legit.token"),
            ("x-tatarus-trace-id", "spoofed-trace"),
            ("x-tatarus-subject", "spoofed-subject"),
            ("X-Tatarus-Stage", "spoofed-stage"),
            ("accept", "application/json"),
        ],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Bearer("legit.token"),
        verdict: Verdict::Allow,
        expected_status: 200,
    },
    // 11. Backend unavailable → deny 503 (DependencyUnavailable at gate7)
    Fixture {
        name: "backend_unavailable",
        method: "POST",
        path: "/api/v1/actions/execute",
        headers: &[
            ("authorization", "Bearer valid.token"),
            ("content-type", "application/json"),
        ],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Bearer("valid.token"),
        verdict: Verdict::Deny {
            reason: Reason::DependencyUnavailable,
            stage: Stage::Dispatch,
        },
        expected_status: 503,
    },
    // 12. Empty method → extract error
    Fixture {
        name: "empty_method_extract_error",
        method: "",
        path: "/api",
        headers: &[],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Anonymous,
        verdict: Verdict::ExtractError,
        expected_status: 0,
    },
    // 13. Empty path → extract error
    Fixture {
        name: "empty_path_extract_error",
        method: "GET",
        path: "",
        headers: &[],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Anonymous,
        verdict: Verdict::ExtractError,
        expected_status: 0,
    },
    // 14. Hop budget exhausted → deny 403 at gate5
    Fixture {
        name: "hop_budget_exhausted",
        method: "POST",
        path: "/api/v1/delegate",
        headers: &[
            ("authorization", "Bearer deep.delegation.chain"),
        ],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Bearer("deep.delegation.chain"),
        verdict: Verdict::Deny {
            reason: Reason::HopBudgetExhausted,
            stage: Stage::Authorize,
        },
        expected_status: 403,
    },
    // 15. Inspection blocked → deny 403 at gate6
    Fixture {
        name: "inspection_blocked",
        method: "POST",
        path: "/api/v1/actions/unsafe",
        headers: &[
            ("authorization", "Bearer valid.token"),
            ("content-type", "application/octet-stream"),
        ],
        source_principal: None,
        destination: None,
        source_address: None,
        expected_caller: ExpectedCaller::Bearer("valid.token"),
        verdict: Verdict::Deny {
            reason: Reason::InspectionBlocked,
            stage: Stage::InspectRequest,
        },
        expected_status: 403,
    },
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn test_trace_id() -> TraceId {
    TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap()
}

fn test_operation_id() -> OperationId {
    OperationId::from_random([0x42; 16])
}

fn test_subject() -> Subject {
    Subject::User(UserHandle::from_bytes([0x01; 8]))
}

fn test_ticket() -> TicketId {
    TicketId::from_random([0xBB; 16])
}

// ---------------------------------------------------------------------------
// Replay engine
// ---------------------------------------------------------------------------

fn replay_fixture(fixture: &Fixture) {
    let adapter = ExtAuthzAdapter::new();

    // Build the check request.
    let req_result = CheckRequest::new(
        fixture.method.to_owned(),
        fixture.path.to_owned(),
        make_headers(fixture.headers),
        fixture.source_principal.map(str::to_owned),
        fixture.destination.map(str::to_owned),
        fixture.source_address.map(str::to_owned),
    );

    // If the fixture expects an extraction error, the request or extract must fail.
    if matches!(fixture.verdict, Verdict::ExtractError) {
        assert!(
            req_result.is_err(),
            "[{}] expected request construction to fail but it succeeded",
            fixture.name
        );
        return;
    }

    let req = req_result.unwrap_or_else(|e| {
        panic!("[{}] request construction failed unexpectedly: {e}", fixture.name);
    });

    // Extract pipeline input.
    let input = adapter.extract(&req).unwrap_or_else(|e| {
        panic!("[{}] extraction failed unexpectedly: {e}", fixture.name);
    });

    // Verify extracted caller identity.
    match &fixture.expected_caller {
        ExpectedCaller::Bearer(expected_token) => {
            match &input.caller {
                CallerIdentity::BearerToken(token) => {
                    assert_eq!(
                        token, expected_token,
                        "[{}] bearer token mismatch",
                        fixture.name
                    );
                }
                other => panic!(
                    "[{}] expected BearerToken but got {other:?}",
                    fixture.name
                ),
            }
        }
        ExpectedCaller::Mtls(expected_principal) => {
            match &input.caller {
                CallerIdentity::MtlsPrincipal(principal) => {
                    assert_eq!(
                        principal, expected_principal,
                        "[{}] mTLS principal mismatch",
                        fixture.name
                    );
                }
                other => panic!(
                    "[{}] expected MtlsPrincipal but got {other:?}",
                    fixture.name
                ),
            }
        }
        ExpectedCaller::Anonymous => {
            assert!(
                matches!(input.caller, CallerIdentity::Anonymous),
                "[{}] expected Anonymous but got {:?}",
                fixture.name,
                input.caller
            );
        }
    }

    // Verify x-tatarus-* headers were stripped from extracted input.
    for key in input.headers.keys() {
        assert!(
            !key.to_ascii_lowercase().starts_with("x-tatarus-"),
            "[{}] x-tatarus header {key:?} leaked through sanitisation",
            fixture.name
        );
    }

    // Verify source/destination carry-through.
    if let Some(expected_dest) = fixture.destination {
        assert_eq!(
            input.destination.as_deref(),
            Some(expected_dest),
            "[{}] destination mismatch",
            fixture.name
        );
    }
    if let Some(expected_src) = fixture.source_address {
        assert_eq!(
            input.source_address.as_deref(),
            Some(expected_src),
            "[{}] source_address mismatch",
            fixture.name
        );
    }

    // Build the response based on the verdict.
    let response = match &fixture.verdict {
        Verdict::Allow => {
            let trace = test_trace_id();
            let op = test_operation_id();
            let sub = test_subject();
            adapter.allow_response(&trace, &op, &sub)
        }
        Verdict::Deny { reason, stage } => {
            let refusal = Refusal::new(*reason, *stage)
                .with_trace(test_trace_id());
            adapter.deny_response(&refusal)
        }
        Verdict::Paused { reason, stage } => {
            let refusal = Refusal::new(*reason, *stage)
                .with_trace(test_trace_id());
            let ticket = test_ticket();
            adapter.paused_response(&refusal, &ticket)
        }
        Verdict::ExtractError => unreachable!(),
    };

    // Verify status code.
    assert_eq!(
        response.status_code(),
        fixture.expected_status,
        "[{}] status code mismatch",
        fixture.name
    );

    // Verify response-type–specific invariants.
    match &fixture.verdict {
        Verdict::Allow => {
            assert!(
                response.is_allow(),
                "[{}] expected allow response",
                fixture.name
            );
            if let CheckResponse::Allow { injected_headers } = &response {
                assert!(
                    injected_headers.contains_key(HEADER_TRACE_ID),
                    "[{}] allow response missing trace-id header",
                    fixture.name
                );
                assert!(
                    injected_headers.contains_key(HEADER_OPERATION_ID),
                    "[{}] allow response missing operation-id header",
                    fixture.name
                );
                assert!(
                    injected_headers.contains_key(HEADER_SUBJECT),
                    "[{}] allow response missing subject header",
                    fixture.name
                );
            }
        }
        Verdict::Deny { reason, stage } => {
            assert!(
                !response.is_allow(),
                "[{}] expected deny response",
                fixture.name
            );
            if let CheckResponse::Deny {
                body,
                response_headers,
                ..
            } = &response
            {
                // Verify reason header.
                assert_eq!(
                    response_headers.get(HEADER_REASON).map(String::as_str),
                    Some(reason.as_str()),
                    "[{}] reason header mismatch",
                    fixture.name
                );
                // Verify stage header (gate number, not variant name).
                assert_eq!(
                    response_headers.get(HEADER_STAGE).map(String::as_str),
                    Some(stage.as_str()),
                    "[{}] stage header mismatch (expected gate number)",
                    fixture.name
                );
                // Verify trace-id header is present.
                assert!(
                    response_headers.contains_key(HEADER_TRACE_ID),
                    "[{}] deny response missing trace-id header",
                    fixture.name
                );
                // Verify content-type.
                assert_eq!(
                    response_headers.get("content-type").map(String::as_str),
                    Some("application/json"),
                    "[{}] deny response missing application/json content-type",
                    fixture.name
                );
                // Verify body is valid JSON with correct reason and stage.
                let parsed: serde_json::Value = serde_json::from_str(body)
                    .unwrap_or_else(|e| {
                        panic!("[{}] deny body is not valid JSON: {e}", fixture.name);
                    });
                assert_eq!(
                    parsed.get("reason").and_then(|v| v.as_str()),
                    Some(reason.as_str()),
                    "[{}] deny body reason mismatch",
                    fixture.name
                );
                assert_eq!(
                    parsed.get("stage").and_then(|v| v.as_str()),
                    Some(stage.as_str()),
                    "[{}] deny body stage mismatch (expected gate number)",
                    fixture.name
                );
            }
        }
        Verdict::Paused { reason, .. } => {
            assert_eq!(
                response.status_code(),
                202,
                "[{}] paused response should be 202",
                fixture.name
            );
            if let CheckResponse::Deny {
                body,
                response_headers,
                ..
            } = &response
            {
                // Verify reason header.
                assert_eq!(
                    response_headers.get(HEADER_REASON).map(String::as_str),
                    Some(reason.as_str()),
                    "[{}] paused reason header mismatch",
                    fixture.name
                );
                // Verify body is valid JSON with status=pending and a ticket.
                let parsed: serde_json::Value = serde_json::from_str(body)
                    .unwrap_or_else(|e| {
                        panic!("[{}] paused body is not valid JSON: {e}", fixture.name);
                    });
                assert_eq!(
                    parsed.get("status").and_then(|v| v.as_str()),
                    Some("pending"),
                    "[{}] paused body missing status=pending",
                    fixture.name
                );
                assert!(
                    parsed.get("ticket").and_then(|v| v.as_str()).is_some(),
                    "[{}] paused body missing ticket",
                    fixture.name
                );
                assert_eq!(
                    parsed.get("reason").and_then(|v| v.as_str()),
                    Some(reason.as_str()),
                    "[{}] paused body reason mismatch",
                    fixture.name
                );
            }
        }
        Verdict::ExtractError => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Tests — one per fixture for clear failure reporting
// ---------------------------------------------------------------------------

#[test]
fn replay_bearer_authenticated_allow() {
    replay_fixture(&FIXTURES[0]);
}

#[test]
fn replay_mtls_authenticated_allow() {
    replay_fixture(&FIXTURES[1]);
}

#[test]
fn replay_missing_auth_deny() {
    replay_fixture(&FIXTURES[2]);
}

#[test]
fn replay_invalid_token_deny() {
    replay_fixture(&FIXTURES[3]);
}

#[test]
fn replay_revoked_subject_deny() {
    replay_fixture(&FIXTURES[4]);
}

#[test]
fn replay_policy_denied() {
    replay_fixture(&FIXTURES[5]);
}

#[test]
fn replay_invalid_audience_deny() {
    replay_fixture(&FIXTURES[6]);
}

#[test]
fn replay_rate_limited_deny() {
    replay_fixture(&FIXTURES[7]);
}

#[test]
fn replay_approval_required_paused() {
    replay_fixture(&FIXTURES[8]);
}

#[test]
fn replay_header_forgery_stripped() {
    replay_fixture(&FIXTURES[9]);
}

#[test]
fn replay_backend_unavailable() {
    replay_fixture(&FIXTURES[10]);
}

#[test]
fn replay_empty_method_extract_error() {
    replay_fixture(&FIXTURES[11]);
}

#[test]
fn replay_empty_path_extract_error() {
    replay_fixture(&FIXTURES[12]);
}

#[test]
fn replay_hop_budget_exhausted() {
    replay_fixture(&FIXTURES[13]);
}

#[test]
fn replay_inspection_blocked() {
    replay_fixture(&FIXTURES[14]);
}

// ---------------------------------------------------------------------------
// Exhaustive sweeps
// ---------------------------------------------------------------------------

/// Every `Reason` variant produces a structurally valid deny response with
/// the correct status code, a valid JSON body, and the reason/stage headers.
#[test]
fn every_reason_produces_valid_deny() {
    let adapter = ExtAuthzAdapter::new();

    for reason in Reason::ALL {
        let refusal = Refusal::new(*reason, Stage::Authorize)
            .with_trace(test_trace_id());
        let resp = adapter.deny_response(&refusal);

        let status = resp.status_code();
        assert!(
            (200..600).contains(&status),
            "reason {} produced out-of-range status {status}",
            reason.as_str()
        );

        if let CheckResponse::Deny {
            body,
            response_headers,
            ..
        } = &resp
        {
            assert_eq!(
                response_headers.get(HEADER_REASON).map(String::as_str),
                Some(reason.as_str()),
                "reason header mismatch for {}",
                reason.as_str()
            );

            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_else(|e| {
                panic!(
                    "deny body for reason {} is not valid JSON: {e}",
                    reason.as_str()
                );
            });
            assert_eq!(
                parsed.get("reason").and_then(|v| v.as_str()),
                Some(reason.as_str()),
                "body reason mismatch for {}",
                reason.as_str()
            );
            assert_eq!(
                parsed.get("stage").and_then(|v| v.as_str()),
                Some(Stage::Authorize.as_str()),
                "body stage mismatch for {} (expected gate5)",
                reason.as_str()
            );
        }
    }
}

/// Every `Stage` variant appears correctly as a gate number in the deny
/// response stage header and body.
#[test]
fn every_stage_appears_as_gate_number() {
    let adapter = ExtAuthzAdapter::new();

    let all_stages = [
        Stage::Authenticate,
        Stage::VerifyTokens,
        Stage::Admit,
        Stage::Validate,
        Stage::Authorize,
        Stage::InspectRequest,
        Stage::Dispatch,
        Stage::InspectAndRecord,
    ];
    for stage in &all_stages {
        let refusal = Refusal::new(Reason::PolicyDenied, *stage)
            .with_trace(test_trace_id());
        let resp = adapter.deny_response(&refusal);

        if let CheckResponse::Deny {
            body,
            response_headers,
            ..
        } = &resp
        {
            let stage_header = response_headers
                .get(HEADER_STAGE)
                .expect("missing stage header");
            assert!(
                stage_header.starts_with("gate"),
                "stage header {stage_header:?} does not start with 'gate' for {stage:?}"
            );

            let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
            let body_stage = parsed.get("stage").and_then(|v| v.as_str()).unwrap();
            assert!(
                body_stage.starts_with("gate"),
                "body stage {body_stage:?} does not start with 'gate' for {stage:?}"
            );
            assert_eq!(
                stage_header, body_stage,
                "stage header and body disagree for {stage:?}"
            );
        }
    }
}

/// A rate-limited deny carries a `retry-after` header.
#[test]
fn rate_limited_deny_has_retry_after() {
    let adapter = ExtAuthzAdapter::new();
    let refusal = Refusal::new(Reason::RateLimited, Stage::Admit)
        .with_retry_after_secs(10);
    let resp = adapter.deny_response(&refusal);

    if let CheckResponse::Deny { response_headers, .. } = &resp {
        assert_eq!(
            response_headers.get("retry-after").map(String::as_str),
            Some("10"),
            "rate-limited deny missing retry-after header"
        );
    } else {
        panic!("expected deny response");
    }
}

/// An allow response never leaks x-tatarus-reason or x-tatarus-stage.
#[test]
fn allow_response_has_no_deny_headers() {
    let adapter = ExtAuthzAdapter::new();
    let resp = adapter.allow_response(&test_trace_id(), &test_operation_id(), &test_subject());

    if let CheckResponse::Allow { injected_headers } = &resp {
        assert!(
            !injected_headers.contains_key(HEADER_REASON),
            "allow response must not contain reason header"
        );
        assert!(
            !injected_headers.contains_key(HEADER_STAGE),
            "allow response must not contain stage header"
        );
    }
}
