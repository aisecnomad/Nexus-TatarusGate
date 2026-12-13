//! The behaviour of the crate as another crate sees it: a request goes in,
//! a rebuilt request, a refusal or a reply comes out.

// Integration tests assert with `unwrap` and `panic`, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use http::{HeaderMap, HeaderName, HeaderValue};
use tatarus_canon::{Limits, Value, parse};
use tatarus_core::{Reason, Refusal, Stage, TicketId, ToolName};
use tatarus_crypto::b64_encode;
use tatarus_mcp::limits::MAX_HEADER_VALUE_BYTES;
use tatarus_mcp::{
    AllowedOrigins, ApprovalLink, Era, HeaderBindings, HeaderFault, Implementation, Method,
    MirroredHeader, OriginListError, Pause, Request, RequestError, RequestId, Revision, SessionId,
    SseParser, Upstream, UrlElicitationSupport, classify, classify_for_route, forward_tools_call,
    forward_tools_list, matches_forwarded_tools_call, pause_reply, refusal_reply,
};

const PROTOCOL: &str = "2026-07-28";

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

fn modern_headers(method: &str, name: Option<&str>) -> HeaderMap {
    let mut pairs = vec![("mcp-protocol-version", PROTOCOL), ("mcp-method", method)];
    if let Some(name) = name {
        pairs.push(("mcp-name", name));
    }
    headers(&pairs)
}

/// The request in the specification's description of the Streamable HTTP
/// transport (basic/transports/streamable-http.mdx, 2026-07-28).
const SPEC_BODY: &str = r#"{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "get_weather",
    "arguments": { "location": "Seattle, WA" },
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientInfo": { "name": "ExampleClient", "version": "1.0.0" },
      "io.modelcontextprotocol/clientCapabilities": {}
    }
  }
}"#;

fn spec_headers() -> HeaderMap {
    modern_headers("tools/call", Some("get_weather"))
}

fn gateway() -> Implementation {
    Implementation::new("tatarus-gateway", "1.0.0").unwrap()
}

fn refused(headers: &HeaderMap, body: &str) -> RequestError {
    *classify(headers, body.as_bytes()).unwrap_err().error()
}

fn json(bytes: &[u8]) -> Value {
    parse(bytes, &Limits::DEFAULT).unwrap()
}

// ---- The specification's conformant request --------------------------------

#[test]
fn the_specification_request_parses_classifies_and_passes_the_header_check() {
    let headers = spec_headers();
    let classified = classify(&headers, SPEC_BODY.as_bytes()).unwrap();
    assert_eq!(classified.era(), Era::Modern);
    assert_eq!(classified.revision(), Some(Revision::V2026_07_28));
    assert!(classified.session().is_none());
    let Request::ToolsCall(call) = classified.into_request() else {
        panic!("not a tools/call");
    };
    assert_eq!(call.name().as_str(), "get_weather");
    assert_eq!(call.declares_url_elicitation(), Some(false));
    let verified = call
        .verify_headers(&headers, &HeaderBindings::none())
        .unwrap();
    assert_eq!(verified.call().name().as_str(), "get_weather");
}

#[test]
fn the_forwarded_request_contains_exactly_the_parsed_values() {
    let headers = spec_headers();
    let Request::ToolsCall(call) = classify(&headers, SPEC_BODY.as_bytes())
        .unwrap()
        .into_request()
    else {
        panic!();
    };
    let verified = call
        .verify_headers(&headers, &HeaderBindings::none())
        .unwrap();
    let gateway = gateway();
    let upstream = Upstream::new(Revision::V2026_07_28, None, &gateway);
    let forwarded = forward_tools_call(&verified, &upstream).unwrap();
    assert!(matches_forwarded_tools_call(
        forwarded.body(),
        verified.call().name(),
        &Value::Object(verified.call().arguments().clone()),
    ));
    // Canonical JSON: members in code-unit order, no white space. The client's
    // own `clientInfo` is replaced by the gateway's.
    assert_eq!(
        std::str::from_utf8(forwarded.body()).unwrap(),
        concat!(
            r#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"#,
            r#""_meta":{"io.modelcontextprotocol/clientCapabilities":{},"#,
            r#""io.modelcontextprotocol/clientInfo":{"name":"tatarus-gateway","version":"1.0.0"},"#,
            r#""io.modelcontextprotocol/protocolVersion":"2026-07-28"},"#,
            r#""arguments":{"location":"Seattle, WA"},"name":"get_weather"}}"#,
        )
    );
    let out = forwarded.headers();
    assert_eq!(out.get("mcp-protocol-version").unwrap(), PROTOCOL);
    assert_eq!(out.get("mcp-method").unwrap(), "tools/call");
    assert_eq!(out.get("mcp-name").unwrap(), "get_weather");
    assert_eq!(out.get("content-type").unwrap(), "application/json");
    assert!(out.get("mcp-session-id").is_none());
}

#[test]
fn forwarded_calls_require_one_request_id_and_only_gateway_fields() {
    let tool = ToolName::parse("get_weather").unwrap();
    let args = json(br#"{"location":"Seattle, WA"}"#);
    let matches = |body: &str| matches_forwarded_tools_call(body.as_bytes(), &tool, &args);
    assert!(matches(SPEC_BODY));
    for (field, replacement) in [
        (r#""id": 1,"#, ""),
        (r#""id": 1"#, r#""id": null"#),
        (r#""id": 1"#, r#""id": 1.5"#),
        (r#""id": 1"#, r#""id": 1, "id": 2"#),
        (r#""id": 1"#, r#""id": 1, "result": {}"#),
        ("tools/call", "tools/list"),
        ("get_weather", "other_tool"),
        ("Seattle, WA", "Tacoma, WA"),
        (r#""_meta": {"#, r#""extra": {}, "_meta": {"#),
        (r#""_meta": {"#, r#""_meta": {"unknown": true,"#),
        (r#""_meta": {"#, r#""_meta": {"baggage":"a=b","#),
        (r#""_meta": {"#, r#""_meta": {"traceparent":"invalid","#),
        ("2026-07-28", "2025-11-25"),
        ("clientInfo", "unusedInfo"),
        (r#""version": "1.0.0""#, r#""version": "1.0.0", "url": "x""#),
        (
            r#"clientCapabilities": {}"#,
            r#"clientCapabilities": {"roots":{}}"#,
        ),
    ] {
        let changed = SPEC_BODY.replacen(field, replacement, 1);
        assert!(!matches(&changed), "accepted {changed}");
    }
}

#[test]
fn nothing_the_gateway_did_not_read_reaches_the_tool_server() {
    // On a retry the client adds one thing the gateway asked for: its answer
    // to the gateway's own approval prompt. The gateway reads that for itself
    // and does not send it on, so a tool server never sees a "yes" that it
    // could mistake for a person's confirmation.
    let body = r#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{
        "name":"get_weather","arguments":{"location":"x"},
        "_meta":{
          "io.modelcontextprotocol/protocolVersion":"2026-07-28",
          "io.modelcontextprotocol/clientCapabilities":{"sampling":{},"roots":{},"elicitation":{"url":{}}},
          "io.modelcontextprotocol/logLevel":"debug",
          "traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
          "unknown/key":"v",
          "progressToken":5,
          "tatarus":{"approvalTicketId":"apr-123e4567-e89b-42d3-a456-426614174000"}},
        "inputResponses":{"tatarus_approval":{"action":"accept"}}}}"#;
    let headers = headers(&[
        ("mcp-protocol-version", PROTOCOL),
        ("mcp-method", "tools/call"),
        ("mcp-name", "get_weather"),
        (
            "x-tatarus-approval-ticket",
            "apr-123e4567-e89b-42d3-a456-426614174000",
        ),
        ("authorization", "Bearer client-token"),
        ("accept", "text/x-client-choice"),
    ]);
    let Request::ToolsCall(call) = classify(&headers, body.as_bytes()).unwrap().into_request()
    else {
        panic!();
    };
    assert_eq!(call.declares_url_elicitation(), Some(true));
    let ticket = call.approval_ticket(&headers).unwrap();
    assert_eq!(
        ticket,
        Some(TicketId::parse("apr-123e4567-e89b-42d3-a456-426614174000").unwrap())
    );
    // The gateway can read the answer.
    let answer = call.continuation().unwrap().approval_response();
    assert_eq!(answer.get("action").and_then(Value::as_str), Some("accept"));
    let verified = call
        .verify_headers(&headers, &HeaderBindings::none())
        .unwrap();
    let gateway = gateway();
    let forwarded = forward_tools_call(
        &verified,
        &Upstream::new(Revision::V2026_07_28, None, &gateway),
    )
    .unwrap();
    let args = Value::Object(verified.call().arguments().clone());
    assert!(!matches_forwarded_tools_call(
        body.as_bytes(),
        verified.call().name(),
        &args
    ));
    assert!(matches_forwarded_tools_call(
        forwarded.body(),
        verified.call().name(),
        &args
    ));
    let text = std::str::from_utf8(forwarded.body()).unwrap();
    for absent in [
        "approvalTicketId",
        "apr-123e",
        "sampling",
        "roots",
        "elicitation",
        "debug",
        "unknown/key",
        "progressToken",
        "inputResponses",
        "tatarus_approval",
        "accept",
        "requestState",
    ] {
        assert!(!text.contains(absent), "{absent} reached the tool server");
    }
    for kept in [
        r#""traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01""#,
        r#""id":"a""#,
    ] {
        assert!(text.contains(kept), "{kept} is missing: {text}");
    }
    // Only the headers the gateway sets itself leave the gateway, with its own
    // values: none of the client's (its credential, the approval ticket, what
    // it accepts) is among them.
    let mut names: Vec<&str> = forwarded.headers().keys().map(HeaderName::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "accept",
            "content-type",
            "mcp-method",
            "mcp-name",
            "mcp-protocol-version"
        ]
    );
    assert_eq!(
        forwarded.headers().get("accept").unwrap(),
        "application/json, text/event-stream"
    );
}

// ---- What a client may send back after "input required" ----------------------

fn modern_call_with_params_tail(tail: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"get_weather",
        "arguments":{{}},
        "_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{{}}}}{tail}}}}}"#
    )
}

#[test]
fn a_continuation_other_than_the_gateways_own_answer_is_refused() {
    // The gateway keeps the state of an approval and gives the client none to
    // send back, and it refuses every request for input that a tool server
    // makes. So `requestState`, and an answer to any prompt but the gateway's,
    // answer something nobody asked: a tool server that took one for a
    // person's confirmation would act as if the person had given it.
    let headers = spec_headers();
    for tail in [
        r#","requestState":"opaque==""#,
        r#","requestState":5"#,
        r#","requestState":null"#,
        r#","requestState":"""#,
        r#","inputResponses":null"#,
        r#","inputResponses":[]"#,
        r#","inputResponses":"x""#,
        r#","inputResponses":5"#,
        r#","inputResponses":{"k":{"action":"accept"}}"#,
        r#","inputResponses":{"":{"action":"accept"}}"#,
        // The name is exact: a second spelling of the gateway's key is another key.
        r#","inputResponses":{"Tatarus_Approval":{"action":"accept"}}"#,
        r#","inputResponses":{"tatarus_approval ":{"action":"accept"}}"#,
        // The gateway's answer with another beside it.
        r#","inputResponses":{"tatarus_approval":{"action":"accept"},"k":{"action":"accept"}}"#,
        // The gateway's answer with a `requestState`.
        r#","inputResponses":{"tatarus_approval":{"action":"accept"}},"requestState":"x""#,
        // The gateway's key with an answer that is not an object.
        r#","inputResponses":{"tatarus_approval":"accept"}"#,
        r#","inputResponses":{"tatarus_approval":null}"#,
        r#","inputResponses":{"tatarus_approval":[]}"#,
        r#","inputResponses":{"tatarus_approval":true}"#,
    ] {
        assert_eq!(
            refused(&headers, &modern_call_with_params_tail(tail)),
            RequestError::BadParams,
            "{tail}"
        );
    }
}

#[test]
fn the_gateways_own_answer_is_read_and_nothing_else_is() {
    let headers = spec_headers();
    let action_of = |tail: &str| -> Option<Option<String>> {
        let Request::ToolsCall(call) =
            classify(&headers, modern_call_with_params_tail(tail).as_bytes())
                .unwrap()
                .into_request()
        else {
            panic!();
        };
        call.continuation().map(|continuation| {
            continuation
                .approval_response()
                .get("action")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
    };
    // No continuation, or one that answers nothing.
    assert_eq!(action_of(""), None);
    assert_eq!(action_of(r#","inputResponses":{}"#), None);
    // The gateway's own prompt, answered.
    for action in ["accept", "decline", "cancel"] {
        let tail = format!(r#","inputResponses":{{"tatarus_approval":{{"action":"{action}"}}}}"#);
        assert_eq!(action_of(&tail), Some(Some(action.to_owned())), "{action}");
    }
    // What the client chose is not read as a decision: an answer that is empty
    // or says something else is still only an answer.
    assert_eq!(
        action_of(r#","inputResponses":{"tatarus_approval":{}}"#),
        Some(None)
    );
}

#[test]
fn a_continuation_is_not_sent_to_the_tool_server_in_any_form() {
    let headers = spec_headers();
    for tail in [
        "",
        r#","inputResponses":{}"#,
        r#","inputResponses":{"tatarus_approval":{"action":"accept"}}"#,
    ] {
        let Request::ToolsCall(call) =
            classify(&headers, modern_call_with_params_tail(tail).as_bytes())
                .unwrap()
                .into_request()
        else {
            panic!();
        };
        let verified = call
            .verify_headers(&headers, &HeaderBindings::none())
            .unwrap();
        let gateway = gateway();
        let forwarded = forward_tools_call(
            &verified,
            &Upstream::new(Revision::V2026_07_28, None, &gateway),
        )
        .unwrap();
        // The same rebuilt request whether the client sent an answer or not.
        assert_eq!(
            std::str::from_utf8(forwarded.body()).unwrap(),
            concat!(
                r#"{"id":3,"jsonrpc":"2.0","method":"tools/call","params":{"#,
                r#""_meta":{"io.modelcontextprotocol/clientCapabilities":{},"#,
                r#""io.modelcontextprotocol/clientInfo":{"name":"tatarus-gateway","version":"1.0.0"},"#,
                r#""io.modelcontextprotocol/protocolVersion":"2026-07-28"},"#,
                r#""arguments":{},"name":"get_weather"}}"#,
            ),
            "{tail}"
        );
    }
}

// ---- Header and body must agree --------------------------------------------

#[test]
fn a_different_mcp_method_is_a_header_mismatch() {
    let headers = modern_headers("tools/list", Some("get_weather"));
    let error = refused(&headers, SPEC_BODY);
    assert_eq!(
        error,
        RequestError::Header {
            header: MirroredHeader::Method,
            fault: HeaderFault::Differs
        }
    );
    assert_eq!(error.reason(), Reason::HeaderBodyMismatch);
}

#[test]
fn a_different_mcp_name_is_a_header_mismatch() {
    let error = refused(&modern_headers("tools/call", Some("get_time")), SPEC_BODY);
    assert_eq!(
        error,
        RequestError::Header {
            header: MirroredHeader::Name,
            fault: HeaderFault::Differs
        }
    );
    assert_eq!(error.reason(), Reason::HeaderBodyMismatch);
}

#[test]
fn a_missing_mcp_name_is_a_header_mismatch() {
    let error = refused(&modern_headers("tools/call", None), SPEC_BODY);
    assert_eq!(
        error,
        RequestError::Header {
            header: MirroredHeader::Name,
            fault: HeaderFault::Missing
        }
    );
    assert_eq!(error.reason(), Reason::HeaderBodyMismatch);
}

#[test]
fn a_base64_wrapped_name_that_decodes_to_another_value_is_a_header_mismatch() {
    let wrapped = format!("=?base64?{}?=", b64_encode(b"other_tool"));
    let error = refused(&modern_headers("tools/call", Some(&wrapped)), SPEC_BODY);
    assert_eq!(
        error,
        RequestError::Header {
            header: MirroredHeader::Name,
            fault: HeaderFault::Differs
        }
    );
    // The same wrapper around the right name is accepted.
    let right = format!("=?base64?{}?=", b64_encode(b"get_weather"));
    assert!(
        classify(
            &modern_headers("tools/call", Some(&right)),
            SPEC_BODY.as_bytes()
        )
        .is_ok()
    );
}

#[test]
fn a_repeated_or_missing_protocol_version_header_is_refused() {
    let mut map = spec_headers();
    map.append("mcp-protocol-version", HeaderValue::from_static(PROTOCOL));
    assert_eq!(
        refused(&map, SPEC_BODY),
        RequestError::Header {
            header: MirroredHeader::ProtocolVersion,
            fault: HeaderFault::Duplicate
        }
    );
    let map = headers(&[("mcp-method", "tools/call"), ("mcp-name", "get_weather")]);
    assert_eq!(
        refused(&map, SPEC_BODY),
        RequestError::Header {
            header: MirroredHeader::ProtocolVersion,
            fault: HeaderFault::Missing
        }
    );
}

#[test]
fn a_protocol_version_header_that_differs_from_the_body_is_refused() {
    let map = headers(&[
        ("mcp-protocol-version", "2025-11-25"),
        ("mcp-method", "tools/call"),
        ("mcp-name", "get_weather"),
    ]);
    assert_eq!(
        refused(&map, SPEC_BODY),
        RequestError::Header {
            header: MirroredHeader::ProtocolVersion,
            fault: HeaderFault::Differs
        }
    );
}

// ---- Origin (MED-057) -------------------------------------------------------

/// The specification's request with one more header appended.
fn spec_headers_with(name: &str, value: HeaderValue) -> HeaderMap {
    let mut map = spec_headers();
    map.append(HeaderName::from_bytes(name.as_bytes()).unwrap(), value);
    map
}

/// As in the Python reference gateway (`protocol.py`, `read_rpc`), a route
/// that lists no origin refuses every request that carries an `Origin`
/// header, `null` included, with 403. The header's name is matched in any
/// case. The check runs before the body is read, so there is no JSON-RPC
/// reply, only the status.
#[test]
fn a_request_carrying_an_origin_is_refused_on_a_route_with_no_list() {
    assert!(classify(&spec_headers(), SPEC_BODY.as_bytes()).is_ok());
    for (name, value) in [
        ("origin", "null"),
        ("Origin", "https://evil.example"),
        ("ORIGIN", "http://localhost:8080"),
        ("origin", ""),
    ] {
        let map = spec_headers_with(name, HeaderValue::from_str(value).unwrap());
        let Err(rejected) = classify(&map, SPEC_BODY.as_bytes()) else {
            panic!("{name}: {value:?} was processed");
        };
        assert_eq!(rejected.reason(), Reason::RouteForbidden, "{value:?}");
        let reply = rejected.reply(None);
        assert_eq!(reply.status(), 403, "{value:?}");
        assert_eq!(reply.body(), None, "{value:?}");
    }
}

fn app_origin() -> AllowedOrigins {
    AllowedOrigins::new(["https://app.example"]).unwrap()
}

fn origin_refused(map: &HeaderMap, origins: &AllowedOrigins) -> bool {
    matches!(
        classify_for_route(map, SPEC_BODY.as_bytes(), origins),
        Err(rejected) if *rejected.error() == RequestError::OriginRefused
    )
}

/// The verification of MED-057: on a route whose list holds one origin, a
/// request with that origin and a request with no `Origin` header are
/// processed, and a request with another origin is refused. The check comes
/// before the body is read, as in the reference.
#[test]
fn on_a_route_with_one_origin_only_that_origin_is_processed() {
    let origins = app_origin();
    let listed = spec_headers_with("origin", HeaderValue::from_static("https://app.example"));
    assert!(classify_for_route(&listed, SPEC_BODY.as_bytes(), &origins).is_ok());
    assert!(classify_for_route(&spec_headers(), SPEC_BODY.as_bytes(), &origins).is_ok());

    let other = spec_headers_with("origin", HeaderValue::from_static("https://evil.example"));
    let rejected = classify_for_route(&other, SPEC_BODY.as_bytes(), &origins).unwrap_err();
    assert_eq!(*rejected.error(), RequestError::OriginRefused);
    assert_eq!(rejected.reason(), Reason::RouteForbidden);
    assert_eq!(rejected.reply(None).status(), 403);
    let rejected = classify_for_route(&other, b"{", &origins).unwrap_err();
    assert_eq!(*rejected.error(), RequestError::OriginRefused);

    // `classify` is the same check on a route that lists no origin.
    assert_eq!(
        *classify(&listed, SPEC_BODY.as_bytes()).unwrap_err().error(),
        RequestError::OriginRefused
    );
}

/// The value is compared with the list exactly, byte for byte: nothing is
/// trimmed, case-folded or normalised, so only what a browser sends for a
/// listed origin matches. A repeated header is refused even when every copy
/// is on the list. The header's name is matched in any case.
#[test]
fn an_origin_is_compared_exactly() {
    let origins = app_origin();
    for value in [
        "HTTPS://APP.EXAMPLE",
        "https://App.example",
        "https://app.example/",
        "https://app.example:443",
        "https://app.example/path",
        " https://app.example",
        "https://app.example ",
        "http://app.example",
        "https://app.example.evil.example",
        "https://app.exampl",
        "null",
        "",
    ] {
        let map = spec_headers_with("origin", HeaderValue::from_str(value).unwrap());
        assert!(origin_refused(&map, &origins), "{value:?}");
    }
    for raw in [
        &b"https://app.example\x80"[..],
        b"https://\xc3\xa9.example",
        b"https://app.example\t",
    ] {
        let map = spec_headers_with("origin", HeaderValue::from_bytes(raw).unwrap());
        assert!(origin_refused(&map, &origins), "{raw:?}");
    }

    let mut twice = spec_headers_with("origin", HeaderValue::from_static("https://app.example"));
    twice.append(
        HeaderName::from_bytes(b"Origin").unwrap(),
        HeaderValue::from_static("https://app.example"),
    );
    assert!(origin_refused(&twice, &origins));

    let upper = spec_headers_with("ORIGIN", HeaderValue::from_static("https://app.example"));
    assert!(classify_for_route(&upper, SPEC_BODY.as_bytes(), &origins).is_ok());
}

/// A route's list holds serialised origins, `scheme://host[:port]` as a
/// browser writes them, and never `null`: any page can send `null` from a
/// sandboxed frame, so listing it would admit every site.
#[test]
fn a_route_list_holds_serialised_origins_and_never_null() {
    for listed in [
        vec!["https://app.example"],
        vec!["http://localhost:8080", "https://[::1]:8443"],
        // Another scheme's default port is no default here.
        vec!["http://app.example:443", "https://app.example:80"],
        vec!["https://[2001:db8::1]", "https://app.example:0"],
        // An IPv6 host as the URL Standard writes it: the first longest zero
        // run compressed, and an IPv4-mapped address in hex.
        vec![
            "https://[::ffff:7f00:1]",
            "https://[1:0:0:2::3]",
            "https://[1::2:0:0:3:4]",
            "https://[1:0:2:3:4:5:6:7]",
            "https://[::]",
            "https://[1::]",
        ],
        // A browser sends both: a page loaded from a host that ends in a dot,
        // and an extension's own pages.
        vec![
            "https://app.example.",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
        ],
        vec![],
    ] {
        assert!(
            AllowedOrigins::new(listed.iter().copied()).is_ok(),
            "{listed:?}"
        );
    }
    assert_eq!(
        AllowedOrigins::new(Vec::<&str>::new()),
        Ok(AllowedOrigins::none())
    );
    assert_eq!(
        AllowedOrigins::new(["https://app.example", "null"]),
        Err(OriginListError::Null)
    );
    for bad in [
        "",
        "app.example",
        "https://",
        "://app.example",
        "1https://app.example",
        "https://app.example/",
        "https://app.example/path",
        "https://app.example?q",
        "https://app.example#f",
        "https://user@app.example",
        "HTTPS://app.example",
        "https://App.example",
        "https://app example",
        "https://app.example\u{e9}",
        // A browser leaves the scheme's default port out.
        "https://app.example:443",
        "http://app.example:80",
        "wss://app.example:443",
        "ws://app.example:80",
        "ftp://app.example:21",
        "https://[::1]:443",
        // A port a browser never writes.
        "https://app.example:",
        "https://app.example:0443",
        "https://app.example:+8443",
        "https://app.example:65536",
        "https://app.example:8443:1",
        "https://:8443",
        // A host that is neither a name nor a bracketed IPv6 address.
        "https://::1",
        "https://[::1",
        "https://[::1]8443",
        "https://[]",
        "https://[::g]",
        // An IPv6 address a browser would write another way, or none at all.
        "https://[1::2::3]",
        "https://[12345::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[0:0:0:0:0:0:0:1]",
        "https://[::0001]",
        "https://[1:0:0:2:0:0:0:3]",
        "https://[1::2:0:0:0:3]",
        "https://[1:0:0:2::3:4]",
        "https://[1::2:3:4:5:6:7]",
        "https://[0::1]",
        "https://app[1].example",
    ] {
        assert_eq!(
            AllowedOrigins::new([bad]),
            Err(OriginListError::Malformed),
            "{bad:?}"
        );
    }
}

/// A request with no body to classify, such as the GET that opens an event
/// stream or the DELETE that ends a session, takes the same check.
#[test]
fn the_origin_check_stands_alone_for_a_request_without_a_body() {
    let origins = app_origin();
    assert!(origins.check(&HeaderMap::new()).is_ok());
    assert!(
        origins
            .check(&headers(&[("origin", "https://app.example")]))
            .is_ok()
    );
    let rejected = origins
        .check(&headers(&[("origin", "https://evil.example")]))
        .unwrap_err();
    assert_eq!(*rejected.error(), RequestError::OriginRefused);
    assert_eq!(rejected.id(), None);
    assert_eq!(rejected.reply(None).status(), 403);
    assert!(
        AllowedOrigins::none()
            .check(&headers(&[("origin", "null")]))
            .is_err()
    );
}

fn weather_schema() -> HeaderBindings {
    let schema = json(
        br#"{"type":"object","properties":{
            "region":{"type":"string","x-mcp-header":"Region"},
            "count":{"type":"integer","x-mcp-header":"Count"},
            "flag":{"type":"boolean","x-mcp-header":"Flag"},
            "note":{"type":"string"}}}"#,
    );
    HeaderBindings::from_input_schema(&schema).unwrap()
}

fn call_with(arguments: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"get_weather",
        "arguments":{arguments},
        "_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{{}}}}}}}}"#
    )
}

fn verify(arguments: &str, extra: &[(&str, &str)]) -> Result<(), RequestError> {
    let mut pairs = vec![
        ("mcp-protocol-version", PROTOCOL),
        ("mcp-method", "tools/call"),
        ("mcp-name", "get_weather"),
    ];
    pairs.extend_from_slice(extra);
    let headers = headers(&pairs);
    let Request::ToolsCall(call) = classify(&headers, call_with(arguments).as_bytes())
        .unwrap()
        .into_request()
    else {
        panic!();
    };
    call.verify_headers(&headers, &weather_schema())
        .map(|_| ())
        .map_err(|rejected| *rejected.error())
}

fn param_fault(fault: HeaderFault) -> RequestError {
    RequestError::Header {
        header: MirroredHeader::Param,
        fault,
    }
}

#[test]
fn a_missing_param_header_for_a_present_argument_is_a_header_mismatch() {
    assert_eq!(
        verify(r#"{"region":"us-west"}"#, &[]),
        Err(param_fault(HeaderFault::Missing))
    );
    assert_eq!(
        param_fault(HeaderFault::Missing).reason(),
        Reason::HeaderBodyMismatch
    );
}

#[test]
fn a_present_param_header_for_an_absent_argument_is_a_header_mismatch() {
    assert_eq!(
        verify("{}", &[("mcp-param-region", "us-west")]),
        Err(param_fault(HeaderFault::Unexpected))
    );
    // An argument that is null counts as absent.
    assert_eq!(
        verify(r#"{"region":null}"#, &[("mcp-param-region", "us-west")]),
        Err(param_fault(HeaderFault::Unexpected))
    );
}

#[test]
fn param_headers_that_agree_with_the_arguments_are_accepted() {
    assert_eq!(verify("{}", &[]), Ok(()));
    assert_eq!(
        verify(
            r#"{"region":"us-west","count":42,"flag":true,"note":"free text"}"#,
            &[
                ("mcp-param-region", "us-west"),
                ("mcp-param-count", "42"),
                ("mcp-param-flag", "true")
            ]
        ),
        Ok(())
    );
    // A non-ASCII value is carried base64-wrapped.
    let wrapped = format!("=?base64?{}?=", b64_encode("日本語".as_bytes()));
    assert_eq!(
        verify(r#"{"region":"日本語"}"#, &[("mcp-param-region", &wrapped)]),
        Ok(())
    );
}

#[test]
fn param_headers_that_disagree_are_refused() {
    for (arguments, extra) in [
        (r#"{"region":"us-west"}"#, ("mcp-param-region", "us-east")),
        (r#"{"count":42}"#, ("mcp-param-count", "43")),
        (r#"{"count":42}"#, ("mcp-param-count", "4.2e1")),
        (r#"{"flag":true}"#, ("mcp-param-flag", "True")),
        (r#"{"flag":false}"#, ("mcp-param-flag", "true")),
    ] {
        assert_eq!(
            verify(arguments, &[extra]),
            Err(param_fault(HeaderFault::Differs)),
            "{arguments} {extra:?}"
        );
    }
}

#[test]
fn a_repeated_param_header_is_refused() {
    assert_eq!(
        verify(
            r#"{"region":"a"}"#,
            &[("mcp-param-region", "a"), ("mcp-param-region", "b")]
        ),
        Err(param_fault(HeaderFault::Duplicate))
    );
}

#[test]
fn the_param_headers_sent_on_are_made_from_the_arguments() {
    let headers = headers(&[
        ("mcp-protocol-version", PROTOCOL),
        ("mcp-method", "tools/call"),
        ("mcp-name", "get_weather"),
        ("mcp-param-region", "  us-west  "),
    ]);
    let Request::ToolsCall(call) =
        classify(&headers, call_with(r#"{"region":"us-west"}"#).as_bytes())
            .unwrap()
            .into_request()
    else {
        panic!();
    };
    let verified = call.verify_headers(&headers, &weather_schema()).unwrap();
    let gateway = gateway();
    let forwarded = forward_tools_call(
        &verified,
        &Upstream::new(Revision::V2026_07_28, None, &gateway),
    )
    .unwrap();
    assert_eq!(
        forwarded.headers().get("mcp-param-region").unwrap(),
        "us-west"
    );
    // One value, the gateway's own rendering of the argument it read.
    assert_eq!(
        forwarded
            .headers()
            .get_all("mcp-param-region")
            .iter()
            .count(),
        1
    );
}

#[test]
fn no_param_header_is_checked_or_sent_in_the_legacy_era() {
    let session = "s-1";
    let headers = headers(&[
        ("mcp-protocol-version", "2025-06-18"),
        ("mcp-session-id", session),
        ("mcp-param-region", "whatever"),
    ]);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"region":"a"}}}"#;
    let Request::ToolsCall(call) = classify(&headers, body.as_bytes()).unwrap().into_request()
    else {
        panic!();
    };
    assert_eq!(call.era(), Era::Legacy);
    let verified = call.verify_headers(&headers, &weather_schema()).unwrap();
    let gateway = gateway();
    let upstream_session = SessionId::parse("upstream-9").unwrap();
    let forwarded = forward_tools_call(
        &verified,
        &Upstream::new(Revision::V2025_06_18, Some(&upstream_session), &gateway),
    )
    .unwrap();
    assert!(matches_forwarded_tools_call(
        forwarded.body(),
        verified.call().name(),
        &Value::Object(verified.call().arguments().clone()),
    ));
    assert!(forwarded.headers().get("mcp-param-region").is_none());
    assert_eq!(
        forwarded.headers().get("mcp-session-id").unwrap(),
        "upstream-9"
    );
    assert_eq!(
        forwarded.headers().get("mcp-protocol-version").unwrap(),
        "2025-06-18"
    );
    assert_eq!(
        std::str::from_utf8(forwarded.body()).unwrap(),
        r#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"region":"a"},"name":"get_weather"}}"#
    );
}

// ---- Strict JSON-RPC ---------------------------------------------------------

fn modern_with(envelope: &str) -> String {
    envelope.replace(
        "META",
        r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#,
    )
}

#[test]
fn json_rpc_strictness() {
    let list = modern_headers("tools/list", None);
    let call = spec_headers();
    let cases: Vec<(&HeaderMap, String, RequestError)> = vec![
        (
            &list,
            format!(
                "[{}]",
                modern_with(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{META}}"#)
            ),
            RequestError::Batch,
        ),
        (
            &list,
            modern_with(r#"{"jsonrpc":"2.0","id":null,"method":"tools/list","params":{META}}"#),
            RequestError::BadId,
        ),
        (
            &list,
            modern_with(r#"{"jsonrpc":"2.0","id":1.5,"method":"tools/list","params":{META}}"#),
            RequestError::BadId,
        ),
        (
            &list,
            modern_with(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{META}}"#,
            ),
            RequestError::NotStrictJson,
        ),
        (
            &call,
            modern_with(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","name":"other",META}}"#,
            ),
            RequestError::NotStrictJson,
        ),
        (
            &list,
            modern_with(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","extra":1,"params":{META}}"#,
            ),
            RequestError::UnknownMember,
        ),
        (
            &list,
            modern_with(r#"{"jsonrpc":"1.0","id":1,"method":"tools/list","params":{META}}"#),
            RequestError::JsonRpcVersion,
        ),
        (
            &list,
            modern_with(r#"{"jsonrpc":"2.0","method":"tools/list","params":{META}}"#),
            RequestError::MissingId,
        ),
        (
            &list,
            modern_with(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]}"#),
            RequestError::BadParams,
        ),
        (
            &list,
            modern_with(r#"{"jsonrpc":"2.0","id":1,"method":7,"params":{META}}"#),
            RequestError::BadMethod,
        ),
        (
            &list,
            modern_with(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#),
            RequestError::ClientResponse,
        ),
    ];
    for (headers, body, expected) in cases {
        assert_eq!(refused(headers, &body), expected, "{body}");
    }
}

#[test]
fn a_body_over_the_limit_is_refused_as_too_large() {
    let padding = "x".repeat(1024 * 1024);
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"a","arguments":{{"p":"{padding}"}}}}}}"#
    );
    let error = refused(&spec_headers(), &body);
    assert_eq!(error, RequestError::TooLarge);
    assert_eq!(error.reason(), Reason::TooLarge);
}

#[test]
fn an_id_survives_into_the_refusal_when_it_can_be_read() {
    let rejected = classify(
        &modern_headers("tools/list", None),
        br#"{"jsonrpc":"2.0","id":"abc","method":"x","extra":1}"#,
    )
    .unwrap_err();
    let reply = rejected.reply(None);
    assert_eq!(reply.status(), 400);
    let body = json(reply.body().unwrap());
    let Value::Object(body) = body else { panic!() };
    assert_eq!(body.get("id"), Some(&Value::String("abc".to_owned())));
    // Without a readable id there is no body at all.
    let rejected = classify(&HeaderMap::new(), b"{").unwrap_err();
    assert_eq!(rejected.reply(None).body(), None);
}

// ---- The method allowlist ----------------------------------------------------

const FORBIDDEN: [&str; 24] = [
    "resources/list",
    "resources/read",
    "resources/templates/list",
    "resources/subscribe",
    "prompts/list",
    "prompts/get",
    "sampling/createMessage",
    "roots/list",
    "elicitation/create",
    "logging/setLevel",
    "completion/complete",
    "tasks/get",
    "tasks/list",
    "tasks/cancel",
    "tasks/result",
    "notifications/roots/list_changed",
    "notifications/progress",
    "subscriptions/listen",
    "initialize2",
    "tools/List",
    "tools/call ",
    "",
    "tools",
    "rpc.discover",
];

#[test]
fn every_method_outside_the_allowlist_is_unsupported_in_the_modern_era() {
    for method in FORBIDDEN {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}}}}}}}}"#
        );
        let error = refused(&modern_headers(method, None), &body);
        // A `Mcp-Method` value with a trailing space is trimmed by HTTP, so
        // for that one case the header agrees and the method is refused as
        // unsupported all the same.
        assert!(
            matches!(error, RequestError::UnsupportedMethod),
            "{method:?}: {error:?}"
        );
        assert_eq!(error.reason(), Reason::UnsupportedOperation, "{method:?}");
    }
}

#[test]
fn every_method_outside_the_allowlist_is_unsupported_in_the_legacy_era() {
    let legacy = headers(&[
        ("mcp-session-id", "s"),
        ("mcp-protocol-version", "2025-11-25"),
    ]);
    for method in FORBIDDEN {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{{}}}}"#);
        let error = refused(&legacy, &body);
        assert_eq!(error, RequestError::UnsupportedMethod, "{method:?}");
    }
    // `ping` and the legacy notifications do not exist in the modern era.
    // `initialize` with modern signs is a request that shows both eras.
    let body = modern_with(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{META}}"#);
    assert_eq!(
        refused(&modern_headers("initialize", None), &body),
        RequestError::EraConflict
    );
    for method in [
        "ping",
        "notifications/initialized",
        "notifications/cancelled",
    ] {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}}}}}}}}"#
        );
        assert_eq!(
            refused(&modern_headers(method, None), &body),
            RequestError::UnsupportedMethod,
            "{method}"
        );
    }
}

#[test]
fn the_allowed_methods_of_each_era_are_accepted() {
    assert_eq!(Method::LEGACY.len(), 6);
    assert_eq!(Method::MODERN.len(), 3);
    let modern_meta = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;
    for method in ["tools/list", "server/discover"] {
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{{{modern_meta}}}}}"#);
        assert!(
            classify(&modern_headers(method, None), body.as_bytes()).is_ok(),
            "{method}"
        );
    }
}

// ---- Eras --------------------------------------------------------------------

#[test]
fn a_request_with_signs_of_both_eras_is_refused() {
    // A session header and a modern `_meta`.
    let map = headers(&[
        ("mcp-session-id", "s"),
        ("mcp-protocol-version", PROTOCOL),
        ("mcp-method", "tools/call"),
        ("mcp-name", "get_weather"),
    ]);
    assert_eq!(refused(&map, SPEC_BODY), RequestError::EraConflict);
    // `initialize` with a modern `_meta`.
    let body = modern_with(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{META}}"#);
    assert_eq!(refused(&HeaderMap::new(), &body), RequestError::EraConflict);
}

#[test]
fn a_request_with_no_sign_of_an_era_is_refused() {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    assert_eq!(refused(&HeaderMap::new(), body), RequestError::EraUnknown);
    let legacy_version = headers(&[("mcp-protocol-version", "2025-06-18")]);
    assert_eq!(refused(&legacy_version, body), RequestError::EraUnknown);
}

#[test]
fn a_modern_request_without_its_meta_is_refused() {
    let map = modern_headers("tools/list", None);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
    assert_eq!(refused(&map, body), RequestError::MissingMeta);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
    assert_eq!(refused(&map, body), RequestError::MissingMeta);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-06-18","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    assert_eq!(refused(&map, body), RequestError::UnsupportedRevision);
}

#[test]
fn a_legacy_request_needs_its_session_and_version() {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let ok = headers(&[
        ("mcp-session-id", "s-1"),
        ("mcp-protocol-version", "2025-11-25"),
    ]);
    let classified = classify(&ok, body.as_bytes()).unwrap();
    assert_eq!(classified.era(), Era::Legacy);
    assert_eq!(classified.revision(), Some(Revision::V2025_11_25));
    assert_eq!(classified.session().unwrap().expose(), "s-1");
    let no_version = headers(&[("mcp-session-id", "s-1")]);
    assert_eq!(
        refused(&no_version, body),
        RequestError::MissingProtocolVersion
    );
    let bad_version = headers(&[
        ("mcp-session-id", "s-1"),
        ("mcp-protocol-version", "2024-11-05"),
    ]);
    assert_eq!(
        refused(&bad_version, body),
        RequestError::UnsupportedRevision
    );
    let modern_version = headers(&[
        ("mcp-session-id", "s-1"),
        ("mcp-protocol-version", PROTOCOL),
    ]);
    assert_eq!(refused(&modern_version, body), RequestError::EraConflict);
    let bad_session = headers(&[
        ("mcp-session-id", "has space"),
        ("mcp-protocol-version", "2025-11-25"),
    ]);
    assert_eq!(refused(&bad_session, body), RequestError::BadSession);
}

#[test]
fn legacy_initialize_and_its_followers_are_read() {
    let init = r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{
        "protocolVersion":"2025-06-18",
        "capabilities":{"sampling":{},"roots":{"listChanged":true},"elicitation":{"url":{}}},
        "clientInfo":{"name":"c","version":"1"}}}"#;
    let classified = classify(&HeaderMap::new(), init.as_bytes()).unwrap();
    assert_eq!(classified.revision(), None);
    let Request::Initialize(request) = classified.request() else {
        panic!()
    };
    assert!(request.client().declares_url_elicitation());
    let forwarded =
        tatarus_mcp::forward_initialize(request, Revision::V2025_06_18, &gateway()).unwrap();
    let body = std::str::from_utf8(forwarded.body()).unwrap();
    assert!(!body.contains("sampling") && !body.contains("roots") && !body.contains("elicitation"));
    assert!(forwarded.headers().get("mcp-protocol-version").is_none());

    let session = headers(&[
        ("mcp-session-id", "s"),
        ("mcp-protocol-version", "2025-06-18"),
    ]);
    let initialized = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert!(matches!(
        classify(&session, initialized).unwrap().request(),
        Request::Initialized
    ));
    let with_id = br#"{"jsonrpc":"2.0","id":1,"method":"notifications/initialized"}"#;
    assert_eq!(
        *classify(&session, with_id).unwrap_err().error(),
        RequestError::UnexpectedId
    );
    let ping = br#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#;
    assert!(matches!(
        classify(&session, ping).unwrap().request(),
        Request::Ping(_)
    ));
    let ping_without_id = br#"{"jsonrpc":"2.0","method":"ping"}"#;
    assert_eq!(
        *classify(&session, ping_without_id).unwrap_err().error(),
        RequestError::MissingId
    );
    let cancelled = br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7,"reason":"secret reason"}}"#;
    let classified = classify(&session, cancelled).unwrap();
    let Request::Cancelled(note) = classified.request() else {
        panic!()
    };
    let upstream_session = SessionId::parse("up").unwrap();
    let gateway = gateway();
    let forwarded = tatarus_mcp::forward_cancelled(
        note,
        &Upstream::new(Revision::V2025_06_18, Some(&upstream_session), &gateway),
    )
    .unwrap();
    assert_eq!(
        std::str::from_utf8(forwarded.body()).unwrap(),
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}"#
    );
}

#[test]
fn a_revision_mismatch_between_request_and_upstream_is_never_translated() {
    let headers = spec_headers();
    let Request::ToolsCall(call) = classify(&headers, SPEC_BODY.as_bytes())
        .unwrap()
        .into_request()
    else {
        panic!();
    };
    let verified = call
        .verify_headers(&headers, &HeaderBindings::none())
        .unwrap();
    let gateway = gateway();
    let session = SessionId::parse("s").unwrap();
    assert_eq!(
        forward_tools_call(
            &verified,
            &Upstream::new(Revision::V2025_11_25, Some(&session), &gateway)
        )
        .unwrap_err(),
        tatarus_mcp::ForwardError::RevisionMismatch
    );
    assert_eq!(
        forward_tools_call(
            &verified,
            &Upstream::new(Revision::V2026_07_28, Some(&session), &gateway)
        )
        .unwrap_err(),
        tatarus_mcp::ForwardError::SessionNotAllowed
    );
    let legacy = headers_for_legacy();
    let Request::ToolsCall(call) = classify(&legacy.0, legacy.1.as_bytes())
        .unwrap()
        .into_request()
    else {
        panic!();
    };
    let verified = call
        .verify_headers(&legacy.0, &HeaderBindings::none())
        .unwrap();
    assert_eq!(
        forward_tools_call(
            &verified,
            &Upstream::new(Revision::V2025_06_18, None, &gateway)
        )
        .unwrap_err(),
        tatarus_mcp::ForwardError::SessionRequired
    );
}

fn headers_for_legacy() -> (HeaderMap, String) {
    (
        headers(&[
            ("mcp-session-id", "s"),
            ("mcp-protocol-version", "2025-06-18"),
        ]),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"}}"#.to_owned(),
    )
}

// ---- tools/call parameters ---------------------------------------------------

#[test]
fn tools_call_parameters_are_read_strictly() {
    let legacy = headers(&[
        ("mcp-session-id", "s"),
        ("mcp-protocol-version", "2025-11-25"),
    ]);
    for (params, expected) in [
        (r#"{}"#, RequestError::BadParams),
        (r#"{"name":5}"#, RequestError::BadParams),
        (r#"{"name":"has space"}"#, RequestError::BadToolName),
        (r#"{"name":""}"#, RequestError::BadToolName),
        (r#"{"name":"a","arguments":[]}"#, RequestError::BadParams),
        (r#"{"name":"a","arguments":null}"#, RequestError::BadParams),
        (r#"{"name":"a","extra":1}"#, RequestError::BadParams),
        (r#"{"name":"a","task":{"ttl":1}}"#, RequestError::BadParams),
        (
            r#"{"name":"a","inputResponses":{}}"#,
            RequestError::BadParams,
        ),
        (
            r#"{"name":"a","requestState":"x"}"#,
            RequestError::BadParams,
        ),
        (r#"{"name":"a","_meta":5}"#, RequestError::BadMeta),
        (
            r#"{"name":"a","_meta":{"tatarus":{"approvalTicketId":"nope"}}}"#,
            RequestError::BadMeta,
        ),
        (
            r#"{"name":"a","_meta":{"tatarus":{"other":1}}}"#,
            RequestError::BadMeta,
        ),
        (
            r#"{"name":"a","_meta":{"progressToken":[]}}"#,
            RequestError::BadMeta,
        ),
    ] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{params}}}"#);
        assert_eq!(refused(&legacy, &body), expected, "{params}");
    }
    // Absent arguments are an empty object.
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"}}"#;
    let Request::ToolsCall(call) = classify(&legacy, body.as_bytes()).unwrap().into_request()
    else {
        panic!();
    };
    assert!(call.arguments().is_empty());
    assert_eq!(call.declares_url_elicitation(), None);
    assert_eq!(call.name(), &ToolName::parse("a").unwrap());
}

#[test]
fn the_approval_ticket_must_agree_between_header_and_body() {
    const A: &str = "apr-123e4567-e89b-42d3-a456-426614174000";
    const B: &str = "apr-123e4567-e89b-42d3-a456-426614174001";
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"a","_meta":{{"tatarus":{{"approvalTicketId":"{A}"}}}}}}}}"#
    );
    let call_in = |extra: &[(&str, &str)]| {
        let mut pairs = vec![
            ("mcp-session-id", "s"),
            ("mcp-protocol-version", "2025-11-25"),
        ];
        pairs.extend_from_slice(extra);
        let map = headers(&pairs);
        let Request::ToolsCall(call) = classify(&map, body.as_bytes()).unwrap().into_request()
        else {
            panic!();
        };
        call.approval_ticket(&map)
            .map_err(|rejected| *rejected.error())
    };
    let a = TicketId::parse(A).unwrap();
    assert_eq!(call_in(&[]), Ok(Some(a.clone())));
    assert_eq!(call_in(&[("x-tatarus-approval-ticket", A)]), Ok(Some(a)));
    assert_eq!(
        call_in(&[("x-tatarus-approval-ticket", B)]),
        Err(RequestError::Header {
            header: MirroredHeader::ApprovalTicket,
            fault: HeaderFault::Differs
        })
    );
    assert_eq!(
        call_in(&[("x-tatarus-approval-ticket", "garbage")]),
        Err(RequestError::Header {
            header: MirroredHeader::ApprovalTicket,
            fault: HeaderFault::Invalid
        })
    );
    assert_eq!(
        call_in(&[
            ("x-tatarus-approval-ticket", A),
            ("x-tatarus-approval-ticket", A)
        ]),
        Err(RequestError::Header {
            header: MirroredHeader::ApprovalTicket,
            fault: HeaderFault::Duplicate
        })
    );
}

#[test]
fn the_debug_form_of_a_call_does_not_print_its_arguments() {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"password":"hunter2"}}}"#;
    let legacy = headers(&[
        ("mcp-session-id", "s-secret"),
        ("mcp-protocol-version", "2025-11-25"),
    ]);
    let classified = classify(&legacy, body.as_bytes()).unwrap();
    let printed = format!("{classified:?}");
    assert!(!printed.contains("hunter2"), "{printed}");
    assert!(!printed.contains("s-secret"), "{printed}");
}

// ---- tools/list --------------------------------------------------------------

#[test]
fn tools_list_carries_its_cursor_to_the_tool_server() {
    let map = modern_with_list_headers();
    let body = modern_with(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"page-2",META}}"#,
    );
    let Request::ToolsList(list) = classify(&map, body.as_bytes()).unwrap().into_request() else {
        panic!();
    };
    assert_eq!(list.cursor().unwrap().as_str(), "page-2");
    let gateway = gateway();
    let forwarded =
        forward_tools_list(&list, &Upstream::new(Revision::V2026_07_28, None, &gateway)).unwrap();
    let text = std::str::from_utf8(forwarded.body()).unwrap();
    assert!(text.contains(r#""cursor":"page-2""#), "{text}");
    assert_eq!(forwarded.headers().get("mcp-method").unwrap(), "tools/list");
    assert!(forwarded.headers().get("mcp-name").is_none());
    let long = modern_with(&format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{"cursor":"{}",META}}}}"#,
        "c".repeat(5000)
    ));
    assert_eq!(
        refused(&modern_with_list_headers(), &long),
        RequestError::BadParams
    );
}

fn modern_with_list_headers() -> HeaderMap {
    modern_headers("tools/list", None)
}

#[test]
fn a_name_header_on_a_method_that_has_no_name_is_refused() {
    let body = modern_with(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{META}}"#);
    let map = modern_headers("tools/list", Some("get_weather"));
    assert_eq!(
        refused(&map, &body),
        RequestError::Header {
            header: MirroredHeader::Name,
            fault: HeaderFault::Unexpected
        }
    );
}

#[test]
fn server_discover_is_read_in_the_modern_era() {
    let body =
        modern_with(r#"{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{META}}"#);
    let classified = classify(&modern_headers("server/discover", None), body.as_bytes()).unwrap();
    assert!(matches!(classified.request(), Request::Discover(_)));
    assert_eq!(classified.request().method(), Method::ServerDiscover);
}

// ---- Findings of the independent review ----------------------------------------

fn member<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Object(object) = value else {
        panic!("not an object");
    };
    object.get(name)
}

#[test]
fn a_refusal_carries_a_retry_delay_only_when_its_reason_allows_one() {
    // `Refusal` has public fields and can be deserialized, so a refusal can
    // arrive saying "retry in 30 seconds" for a reason that is final. The
    // reply must not invite a retry of a denial, and must not let an
    // unknown outcome look safe to repeat.
    let id = RequestId::number(1).unwrap();
    for reason in Reason::ALL {
        let refusal = Refusal {
            retry_after_secs: Some(30),
            ..Refusal::new(*reason, Stage::Authorize)
        };
        let reply = refusal_reply(Some(&id), &refusal);
        let body = json(reply.body().unwrap());
        let data = member(member(&body, "error").unwrap(), "data").unwrap();
        let allowed = reason.carries_retry_after();
        assert_eq!(
            reply.headers().contains_key("retry-after"),
            allowed,
            "header for {reason}"
        );
        assert_eq!(
            member(data, "retry_after_secs").is_some(),
            allowed,
            "member for {reason}"
        );
        if allowed {
            assert_eq!(reply.headers().get("retry-after").unwrap(), "30");
        }
    }
}

#[test]
fn the_debug_form_of_a_verified_call_prints_no_argument_or_header_value() {
    let map = headers(&[
        ("mcp-protocol-version", PROTOCOL),
        ("mcp-method", "tools/call"),
        ("mcp-name", "get_weather"),
        ("mcp-param-region", "hunter2-mirrored"),
    ]);
    // A retry that carries the client's answer to the approval prompt: the
    // answer is the client's text, so it is not printed either.
    let body = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"get_weather",
        "arguments":{"region":"hunter2-mirrored"},
        "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{}},
        "inputResponses":{"tatarus_approval":{"action":"hunter2-answer"}}}}"#;
    let Request::ToolsCall(call) = classify(&map, body.as_bytes()).unwrap().into_request() else {
        panic!();
    };
    assert!(call.continuation().is_some());
    let printed = format!("{call:?}");
    assert!(!printed.contains("hunter2"), "{printed}");
    let printed = format!("{:?}", call.continuation());
    assert!(!printed.contains("hunter2"), "{printed}");
    let verified = call.verify_headers(&map, &weather_schema()).unwrap();
    let printed = format!("{verified:?}");
    assert!(!printed.contains("hunter2"), "{printed}");
}

#[test]
fn the_debug_form_of_a_reply_does_not_print_its_body() {
    // The approval link is redacted in its own Debug form because it can
    // carry a one-time code. A reply that holds the link in its body must not
    // print it back out, whether as text or as a list of bytes.
    let link = ApprovalLink::parse("https://approve.example.com/a/one-time-code-7").unwrap();
    let ticket = TicketId::parse("apr-123e4567-e89b-42d3-a456-426614174000").unwrap();
    let reply = pause_reply(
        &RequestId::number(1).unwrap(),
        Revision::V2026_07_28,
        UrlElicitationSupport::Declared,
        &Pause::BySelf { ticket, link },
        None,
    );
    let body = reply.body().unwrap();
    assert!(String::from_utf8_lossy(body).contains("one-time-code-7"));
    let printed = format!("{reply:?}");
    assert!(!printed.contains("one-time-code-7"), "{printed}");
    assert!(!printed.contains(&format!("{body:?}")), "{printed}");
}

#[test]
fn the_debug_form_of_a_stream_reader_does_not_print_what_it_has_buffered() {
    let mut parser = SseParser::new(1024, 4096);
    parser
        .feed(b"event: message\ndata: hunter2-in-flight\n")
        .unwrap();
    let printed = format!("{parser:?}");
    assert!(!printed.contains("hunter2"), "{printed}");
}

#[test]
fn verifying_the_headers_of_a_call_also_checks_its_approval_ticket_header() {
    const A: &str = "apr-123e4567-e89b-42d3-a456-426614174000";
    const B: &str = "apr-123e4567-e89b-42d3-a456-426614174001";
    let ticket_fault = |fault| RequestError::Header {
        header: MirroredHeader::ApprovalTicket,
        fault,
    };
    let bodies = [
        // Legacy, where no other header is checked.
        (
            vec![
                ("mcp-session-id", "s"),
                ("mcp-protocol-version", "2025-11-25"),
            ],
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"get_weather","_meta":{{"tatarus":{{"approvalTicketId":"{A}"}}}}}}}}"#
            ),
        ),
        // Modern.
        (
            vec![
                ("mcp-protocol-version", PROTOCOL),
                ("mcp-method", "tools/call"),
                ("mcp-name", "get_weather"),
            ],
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"get_weather","_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}},"tatarus":{{"approvalTicketId":"{A}"}}}}}}}}"#
            ),
        ),
    ];
    for (base, body) in &bodies {
        let verify_with = |extra: &[(&str, &str)]| {
            let mut pairs = base.clone();
            pairs.extend_from_slice(extra);
            let map = headers(&pairs);
            let Request::ToolsCall(call) = classify(&map, body.as_bytes()).unwrap().into_request()
            else {
                panic!();
            };
            call.verify_headers(&map, &weather_schema())
                .map(|_| ())
                .map_err(|rejected| *rejected.error())
        };
        assert_eq!(verify_with(&[]), Ok(()));
        assert_eq!(verify_with(&[("x-tatarus-approval-ticket", A)]), Ok(()));
        assert_eq!(
            verify_with(&[("x-tatarus-approval-ticket", B)]),
            Err(ticket_fault(HeaderFault::Differs))
        );
        assert_eq!(
            verify_with(&[("x-tatarus-approval-ticket", "garbage")]),
            Err(ticket_fault(HeaderFault::Invalid))
        );
        assert_eq!(
            verify_with(&[
                ("x-tatarus-approval-ticket", A),
                ("x-tatarus-approval-ticket", A)
            ]),
            Err(ticket_fault(HeaderFault::Duplicate))
        );
    }
}

#[test]
fn a_param_header_the_schema_does_not_declare_is_refused_not_passed_on() {
    // `Mcp-Param-*` headers mirror arguments. One that the pinned schema does
    // not declare mirrors nothing the gateway read, so the tool server must
    // not receive it, and a client that sends one is not following the schema
    // it was shown. `note` is a schema property that is not mirrored.
    let undeclared = [
        ("mcp-param-undeclared", "v"),
        ("mcp-param-note", "v"),
        ("mcp-param-x", ""),
        // Header names are case-insensitive.
        ("Mcp-Param-Undeclared", "v"),
    ];
    for extra in undeclared {
        assert_eq!(
            verify("{}", &[extra]),
            Err(param_fault(HeaderFault::Unexpected)),
            "{extra:?}"
        );
        // Beside a declared header that agrees with its argument.
        assert_eq!(
            verify(
                r#"{"region":"us-west"}"#,
                &[("mcp-param-region", "us-west"), extra]
            ),
            Err(param_fault(HeaderFault::Unexpected)),
            "{extra:?} beside a declared header"
        );
    }
    // The same name sent twice is still one refusal, not a way past the check.
    assert_eq!(
        verify(
            "{}",
            &[("mcp-param-undeclared", "a"), ("mcp-param-undeclared", "b")]
        ),
        Err(param_fault(HeaderFault::Unexpected))
    );
}

#[test]
fn a_declared_param_header_is_bounded_in_size() {
    // The bound used to be enforced on undeclared headers too. It stays on the
    // declared ones: an argument whose mirrored value is longer is refused.
    let at_limit = "a".repeat(MAX_HEADER_VALUE_BYTES);
    let over_limit = "a".repeat(MAX_HEADER_VALUE_BYTES + 1);
    assert_eq!(
        verify(
            &format!(r#"{{"region":"{at_limit}"}}"#),
            &[("mcp-param-region", &at_limit)]
        ),
        Ok(())
    );
    assert_eq!(
        verify(
            &format!(r#"{{"region":"{over_limit}"}}"#),
            &[("mcp-param-region", &over_limit)]
        ),
        Err(param_fault(HeaderFault::TooLong))
    );
}

#[test]
fn tools_list_params_admit_only_a_cursor_and_meta() {
    let modern =
        modern_with(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"extra":1,META}}"#);
    assert_eq!(
        refused(&modern_with_list_headers(), &modern),
        RequestError::BadParams
    );
    let legacy = headers(&[
        ("mcp-session-id", "s"),
        ("mcp-protocol-version", "2025-11-25"),
    ]);
    let plain = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"c"}}"#;
    assert!(classify(&legacy, plain.as_bytes()).is_ok());
    let extra =
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"c","extra":1}}"#;
    assert_eq!(refused(&legacy, extra), RequestError::BadParams);
}

// ---- Totality ----------------------------------------------------------------

mod totality {
    use proptest::prelude::*;
    use tatarus_mcp::{ResponseLimits, parse_response};

    use super::*;

    proptest! {
        /// No input makes `classify` panic, and every refusal can be turned
        /// into a reply.
        #[test]
        fn classify_is_total(body in proptest::collection::vec(any::<u8>(), 0..256)) {
            for map in [HeaderMap::new(), spec_headers()] {
                if let Err(rejected) = classify(&map, &body) {
                    let reply = rejected.reply(None);
                    prop_assert!(reply.status().is_client_error());
                }
            }
        }

        /// Arbitrary JSON-shaped text in the request never panics either.
        #[test]
        fn classify_is_total_on_json_shaped_text(body in r#"\{("[a-z/_]{0,8}":("[a-z/_]{0,8}"|[0-9]{0,3}|null|\{\}|\[\])(,)?){0,6}\}"#) {
            let outcome = classify(&spec_headers(), body.as_bytes());
            prop_assert!(outcome.is_ok() || outcome.is_err());
        }

        /// No answer from a tool server makes `parse_response` panic.
        #[test]
        fn parse_response_is_total(body in proptest::collection::vec(any::<u8>(), 0..256)) {
            let id = tatarus_mcp::RequestId::number(1).unwrap();
            for content_type in [Some("application/json"), Some("text/event-stream"), None] {
                let outcome = parse_response(content_type, &body, &id, &ResponseLimits::DEFAULT);
                prop_assert!(outcome.is_ok() || outcome.is_err());
            }
        }
    }
}
