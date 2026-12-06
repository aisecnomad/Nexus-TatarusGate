//! Data-driven adapter fixture replay from JSON files.
//!
//! Loads serialised ext-authz request and response fixtures from
//! `tests/fixtures/*.json`, replays each through the adapter, and asserts
//! the documented outcome. New scenarios can be added to the JSON without
//! touching Rust code.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use serde::Deserialize;

use tatarus_core::{Reason, Refusal, Stage, TraceId};
use tatarus_envoy::{CallerIdentity, CheckRequest, CheckResponse, ExtAuthzAdapter};

// ---------------------------------------------------------------------------
// Fixture schema: request extraction
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RequestFixture {
    name: String,
    request: RawRequest,
    expect: RequestExpect,
}

#[derive(Deserialize)]
struct RawRequest {
    method: String,
    path: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    source_principal: Option<String>,
    destination: Option<String>,
    source_address: Option<String>,
}

#[derive(Deserialize)]
struct RequestExpect {
    valid: bool,
    #[serde(default)]
    caller: Option<String>,
    #[serde(default)]
    bearer_value: Option<String>,
    #[serde(default)]
    mtls_principal: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    destination: Option<String>,
    #[serde(default)]
    source_address: Option<String>,
    #[serde(default)]
    headers_absent: Vec<String>,
    #[serde(default)]
    headers_present: Vec<String>,
    #[serde(default)]
    error_kind: Option<String>,
    #[serde(default)]
    bearer_error: Option<bool>,
}

// ---------------------------------------------------------------------------
// Fixture schema: response building
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ResponseFixture {
    name: String,
    refusal: RawRefusal,
    expect: ResponseExpect,
}

#[derive(Deserialize)]
struct RawRefusal {
    reason: Reason,
    stage: Stage,
    #[serde(default)]
    trace_id: Option<String>,
    #[serde(default)]
    retry_after_secs: Option<u32>,
}

#[derive(Deserialize)]
struct ResponseExpect {
    status: u16,
    allow: bool,
    #[serde(default)]
    reason_header: Option<String>,
    #[serde(default)]
    stage_header: Option<String>,
    #[serde(default)]
    has_trace_header: Option<bool>,
    #[serde(default)]
    has_retry_after: Option<bool>,
    #[serde(default)]
    retry_after_value: Option<String>,
}

// ---------------------------------------------------------------------------
// Loaders
// ---------------------------------------------------------------------------

fn load_request_fixtures() -> Vec<RequestFixture> {
    let json = include_str!("fixtures/requests.json");
    serde_json::from_str(json).expect("request fixtures should parse")
}

fn load_response_fixtures() -> Vec<ResponseFixture> {
    let json = include_str!("fixtures/responses.json");
    serde_json::from_str(json).expect("response fixtures should parse")
}

fn build_refusal(raw: &RawRefusal) -> Refusal {
    let mut refusal = Refusal::new(raw.reason, raw.stage);
    if let Some(ref tid) = raw.trace_id {
        let trace = TraceId::parse(tid).expect("fixture trace_id should parse");
        refusal = refusal.with_trace(trace);
    }
    if let Some(secs) = raw.retry_after_secs {
        refusal = refusal.with_retry_after_secs(secs);
    }
    refusal
}

// ---------------------------------------------------------------------------
// Request extraction replay
// ---------------------------------------------------------------------------

#[test]
fn json_replay_request_extraction() {
    let adapter = ExtAuthzAdapter::new();
    let fixtures = load_request_fixtures();
    assert!(
        fixtures.len() >= 10,
        "expected at least 10 request fixtures, got {}",
        fixtures.len()
    );

    for f in &fixtures {
        let result = CheckRequest::new(
            f.request.method.clone(),
            f.request.path.clone(),
            f.request.headers.clone(),
            f.request.source_principal.clone(),
            f.request.destination.clone(),
            f.request.source_address.clone(),
        );

        if !f.expect.valid {
            assert!(
                result.is_err(),
                "[{name}] expected invalid request but got Ok",
                name = f.name
            );
            if let Some(ref kind) = f.expect.error_kind {
                let err = result.unwrap_err().to_string();
                match kind.as_str() {
                    "missing_field" => assert!(
                        err.contains("missing field"),
                        "[{name}] expected missing_field, got: {err}",
                        name = f.name
                    ),
                    "invalid_path" => assert!(
                        err.contains("invalid request path"),
                        "[{name}] expected invalid_path, got: {err}",
                        name = f.name
                    ),
                    other => panic!("[{name}] unknown error_kind '{other}'", name = f.name),
                }
            }
            continue;
        }

        let req = result.unwrap_or_else(|e| {
            panic!("[{name}] valid request failed: {e}", name = f.name)
        });

        for absent in &f.expect.headers_absent {
            assert!(
                !req.headers.contains_key(absent),
                "[{name}] header '{absent}' should be stripped",
                name = f.name
            );
        }
        for present in &f.expect.headers_present {
            assert!(
                req.headers.contains_key(present),
                "[{name}] header '{present}' should be present",
                name = f.name
            );
        }

        let input = adapter.extract(&req).unwrap_or_else(|e| {
            panic!("[{name}] extract failed: {e}", name = f.name)
        });

        if let Some(ref expected_method) = f.expect.method {
            assert_eq!(
                input.method.as_str(),
                expected_method.as_str(),
                "[{name}] method mismatch",
                name = f.name
            );
        }
        if let Some(ref expected_path) = f.expect.path {
            assert_eq!(
                input.path, *expected_path,
                "[{name}] path mismatch",
                name = f.name
            );
        }
        if let Some(ref expected_dest) = f.expect.destination {
            assert_eq!(
                input.destination.as_deref(),
                Some(expected_dest.as_str()),
                "[{name}] destination mismatch",
                name = f.name
            );
        }
        if let Some(ref expected_src) = f.expect.source_address {
            assert_eq!(
                input.source_address.as_deref(),
                Some(expected_src.as_str()),
                "[{name}] source_address mismatch",
                name = f.name
            );
        }

        if let Some(ref caller_kind) = f.expect.caller {
            match caller_kind.as_str() {
                "bearer" => {
                    assert!(
                        matches!(input.caller, CallerIdentity::BearerToken(_)),
                        "[{name}] expected bearer, got {:?}",
                        input.caller,
                        name = f.name
                    );
                    if let (CallerIdentity::BearerToken(tok), Some(expected)) =
                        (&input.caller, &f.expect.bearer_value)
                    {
                        assert_eq!(
                            tok, expected,
                            "[{name}] bearer value mismatch",
                            name = f.name
                        );
                    }
                }
                "mtls" => {
                    assert!(
                        matches!(input.caller, CallerIdentity::MtlsPrincipal(_)),
                        "[{name}] expected mtls, got {:?}",
                        input.caller,
                        name = f.name
                    );
                    if let (CallerIdentity::MtlsPrincipal(p), Some(expected)) =
                        (&input.caller, &f.expect.mtls_principal)
                    {
                        assert_eq!(
                            p, expected,
                            "[{name}] mtls principal mismatch",
                            name = f.name
                        );
                    }
                }
                "anonymous" => {
                    assert!(
                        matches!(input.caller, CallerIdentity::Anonymous),
                        "[{name}] expected anonymous, got {:?}",
                        input.caller,
                        name = f.name
                    );
                }
                other => panic!("[{name}] unknown caller kind '{other}'", name = f.name),
            }
        }

        if f.expect.bearer_error == Some(true) {
            assert!(
                req.bearer_token().is_err(),
                "[{name}] expected bearer_token() to error",
                name = f.name
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Response building replay
// ---------------------------------------------------------------------------

#[test]
fn json_replay_response_building() {
    let fixtures = load_response_fixtures();
    assert!(
        fixtures.len() >= 15,
        "expected at least 15 response fixtures, got {}",
        fixtures.len()
    );

    for f in &fixtures {
        let refusal = build_refusal(&f.refusal);
        let resp = CheckResponse::from_refusal(&refusal);

        assert_eq!(
            resp.is_allow(),
            f.expect.allow,
            "[{name}] allow mismatch",
            name = f.name
        );
        assert_eq!(
            resp.status_code(),
            f.expect.status,
            "[{name}] status mismatch",
            name = f.name
        );

        if let CheckResponse::Deny {
            ref response_headers,
            ref body,
            ..
        } = resp
        {
            if let Some(ref expected_reason) = f.expect.reason_header {
                assert_eq!(
                    response_headers.get("x-tatarus-reason").map(String::as_str),
                    Some(expected_reason.as_str()),
                    "[{name}] reason header mismatch",
                    name = f.name
                );
            }
            if let Some(ref expected_stage) = f.expect.stage_header {
                assert_eq!(
                    response_headers.get("x-tatarus-stage").map(String::as_str),
                    Some(expected_stage.as_str()),
                    "[{name}] stage header mismatch",
                    name = f.name
                );
            }
            if let Some(has_trace) = f.expect.has_trace_header {
                assert_eq!(
                    response_headers.contains_key("x-tatarus-trace-id"),
                    has_trace,
                    "[{name}] trace header presence mismatch",
                    name = f.name
                );
            }
            if let Some(has_retry) = f.expect.has_retry_after {
                assert_eq!(
                    response_headers.contains_key("retry-after"),
                    has_retry,
                    "[{name}] retry-after presence mismatch",
                    name = f.name
                );
            }
            if let Some(ref expected_retry) = f.expect.retry_after_value {
                assert_eq!(
                    response_headers.get("retry-after").map(String::as_str),
                    Some(expected_retry.as_str()),
                    "[{name}] retry-after value mismatch",
                    name = f.name
                );
            }
            let parsed: serde_json::Value =
                serde_json::from_str(body).unwrap_or_else(|e| {
                    panic!("[{name}] body not valid JSON: {e}", name = f.name)
                });
            if let Some(ref expected_reason) = f.expect.reason_header {
                assert_eq!(
                    parsed.get("reason").and_then(|v| v.as_str()),
                    Some(expected_reason.as_str()),
                    "[{name}] body reason mismatch",
                    name = f.name
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Coverage checks on the fixture set itself
// ---------------------------------------------------------------------------

#[test]
fn json_fixtures_cover_all_gates() {
    let fixtures = load_response_fixtures();
    let stages: std::collections::BTreeSet<&str> = fixtures
        .iter()
        .map(|f| f.refusal.stage.as_str())
        .collect();

    for gate in 1..=8u8 {
        let name = format!("gate{gate}");
        assert!(
            stages.contains(name.as_str()),
            "no response fixture covers {name}"
        );
    }
}

#[test]
fn json_fixtures_cover_all_status_classes() {
    let fixtures = load_response_fixtures();
    let statuses: std::collections::BTreeSet<u16> =
        fixtures.iter().map(|f| f.expect.status).collect();
    assert!(statuses.contains(&400), "no 400 fixture");
    assert!(statuses.contains(&401), "no 401 fixture");
    assert!(statuses.contains(&403), "no 403 fixture");
    assert!(statuses.contains(&413), "no 413 fixture");
    assert!(statuses.contains(&429), "no 429 fixture");
    assert!(statuses.contains(&503), "no 503 fixture");
    assert!(statuses.contains(&504), "no 504 fixture");
}

#[test]
fn json_refusal_round_trips() {
    let fixtures = load_response_fixtures();
    for f in &fixtures {
        let refusal = build_refusal(&f.refusal);
        let json = serde_json::to_string(&refusal).unwrap();
        let parsed: Refusal = serde_json::from_str(&json).unwrap_or_else(|e| {
            panic!("[{name}] refusal round-trip failed: {e}", name = f.name)
        });
        assert_eq!(parsed.reason, refusal.reason);
        assert_eq!(parsed.stage, refusal.stage);
    }
}

#[test]
fn json_no_fixture_leaks_tatarus_headers() {
    let fixtures = load_request_fixtures();
    for f in &fixtures {
        if !f.expect.valid {
            continue;
        }
        let req = CheckRequest::new(
            f.request.method.clone(),
            f.request.path.clone(),
            f.request.headers.clone(),
            f.request.source_principal.clone(),
            f.request.destination.clone(),
            f.request.source_address.clone(),
        )
        .unwrap();

        for key in req.headers.keys() {
            assert!(
                !key.to_ascii_lowercase().starts_with("x-tatarus-"),
                "[{name}] leaked header '{key}'",
                name = f.name
            );
        }
    }
}
