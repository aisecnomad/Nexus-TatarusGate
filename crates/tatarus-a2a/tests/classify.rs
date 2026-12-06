//! `classify`, from the outside: the envelope, the operations in both forms,
//! the version header, and what a request is read as.

// Integration tests assert with `unwrap` and `panic`, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use http::{HeaderMap, HeaderValue};
use tatarus_a2a::{
    Form, Operation, Part, RequestError, TaskAccess, VERSION_HEADER, classify, limits,
};
use tatarus_core::Reason;
use tatarus_core::limits::size::A2A_REQUEST_MAX;

fn headers(version: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(version) = version {
        headers.insert(VERSION_HEADER, HeaderValue::from_str(version).unwrap());
    }
    headers
}

fn current_headers() -> HeaderMap {
    headers(Some("1.0"))
}

fn envelope(id: &str, method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#)
}

fn current(method: &str, params: &str) -> Result<tatarus_a2a::Request, tatarus_a2a::Rejected> {
    classify(&current_headers(), envelope("1", method, params).as_bytes())
}

fn legacy(method: &str, params: &str) -> Result<tatarus_a2a::Request, tatarus_a2a::Rejected> {
    classify(&headers(None), envelope("1", method, params).as_bytes())
}

/// Escapes what a JSON string may not hold raw, so that the method under test
/// reaches the gateway as the characters it is made of.
fn json_escape(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '"' | '\\' => format!("\\{c}"),
            c if c.is_control() => format!("\\u{:04x}", u32::from(c)),
            c => c.to_string(),
        })
        .collect()
}

fn error_of(result: Result<tatarus_a2a::Request, tatarus_a2a::Rejected>) -> RequestError {
    *result.unwrap_err().error()
}

const SEND_CURRENT: &str =
    r#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi"}]}}"#;
const SEND_LEGACY: &str =
    r#"{"message":{"messageId":"m1","role":"user","parts":[{"kind":"text","text":"hi"}]}}"#;

// ---------------------------------------------------------------------------
// The envelope
// ---------------------------------------------------------------------------

#[test]
fn a_well_formed_request_is_classified_and_its_pieces_are_there() {
    let request = current("GetTask", r#"{"id":"task-1","historyLength":3}"#).unwrap();
    assert_eq!(request.operation(), Operation::GetTask);
    assert_eq!(request.form(), Form::Current);
    assert_eq!(request.task_id(), Some("task-1"));
    assert_eq!(request.tenant(), None);
    assert_eq!(request.id(), &tatarus_mcp::RequestId::number(1).unwrap());
    assert!(request.message().is_none());
}

#[test]
fn a_body_that_is_not_strict_json_is_refused_without_an_id() {
    let valid = envelope("1", "GetTask", r#"{"id":"a"}"#);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", b"".to_vec()),
        ("open brace", b"{".to_vec()),
        ("two documents", format!("{valid}{valid}").into_bytes()),
        ("trailing text", format!("{valid} x").into_bytes()),
        ("byte order mark", [b"\xef\xbb\xbf".as_slice(), valid.as_bytes()].concat()),
        ("invalid utf-8", b"{\"jsonrpc\":\"\xff\"}".to_vec()),
        ("lone surrogate", br#"{"jsonrpc":"\ud800"}"#.to_vec()),
        (
            "duplicate top-level member",
            br#"{"jsonrpc":"2.0","id":1,"id":2,"method":"GetTask","params":{"id":"a"}}"#.to_vec(),
        ),
        (
            "duplicate member in params",
            br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"a","id":"b"}}"#.to_vec(),
        ),
        (
            "duplicate member deep in a message",
            br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a","text":"b"}]}}}"#.to_vec(),
        ),
        (
            "duplicate member in metadata",
            br#"{"jsonrpc":"2.0","id":1,"method":"CancelTask","params":{"id":"a","metadata":{"k":1,"k":2}}}"#.to_vec(),
        ),
        (
            "duplicate that differs only by escape",
            br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"a","id":"b"}}"#.to_vec(),
        ),
        (
            "integer a double cannot hold",
            br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"a","historyLength":9007199254740993}}"#.to_vec(),
        ),
        (
            "number out of range",
            br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"a","historyLength":1e999}}"#.to_vec(),
        ),
        ("comment", br#"{"jsonrpc":"2.0",/*x*/"id":1}"#.to_vec()),
        ("single quotes", b"{'jsonrpc':'2.0'}".to_vec()),
        ("trailing comma", br#"{"jsonrpc":"2.0",}"#.to_vec()),
        ("NaN", br#"{"jsonrpc":"2.0","id":NaN}"#.to_vec()),
    ];
    for (name, body) in cases {
        let rejected = classify(&current_headers(), &body).unwrap_err();
        assert_eq!(rejected.error(), &RequestError::NotStrictJson, "{name}");
        assert_eq!(rejected.id(), None, "{name}");
        assert_eq!(rejected.reason(), Reason::MalformedRequest, "{name}");
    }
}

#[test]
fn depth_and_node_limits_apply_to_the_whole_body() {
    // The envelope is the first level, `params` the second and `metadata` the
    // third, and each array inside it is one more.
    let deep = |levels: usize| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"CancelTask","params":{{"id":"a","metadata":{{"k":{}0{}}}}}}}"#,
            "[".repeat(levels),
            "]".repeat(levels)
        )
    };
    let allowed = limits::MAX_JSON_DEPTH - 3;
    assert!(classify(&current_headers(), deep(allowed).as_bytes()).is_ok());
    let rejected = classify(&current_headers(), deep(allowed + 1).as_bytes()).unwrap_err();
    assert_eq!(rejected.error(), &RequestError::NotStrictJson);
    let wide = |values: usize| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"CancelTask","params":{{"id":"a","metadata":{{"k":[{}0]}}}}}}"#,
            "0,".repeat(values)
        )
    };
    assert!(classify(&current_headers(), wide(1_000).as_bytes()).is_ok());
    let rejected =
        classify(&current_headers(), wide(limits::MAX_JSON_NODES).as_bytes()).unwrap_err();
    assert_eq!(rejected.error(), &RequestError::NotStrictJson);
}

#[test]
fn the_node_limit_is_four_hundred_thousand_to_the_value() {
    // The limit is written as a product in `limits`, so a test that reads the
    // constant back would pass for any value of it. This one fixes the number.
    assert_eq!(limits::MAX_JSON_NODES, 400_000);
    // The parser counts every value and every member of an object. Besides
    // the zeros there are eight values (the envelope, three scalars of it,
    // `params`, its `id`, `metadata` and the array) and seven members, which
    // is fifteen.
    let with_zeros = |zeros: usize| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"CancelTask","params":{{"id":"a","metadata":{{"k":[{}0]}}}}}}"#,
            "0,".repeat(zeros.saturating_sub(1))
        )
    };
    let others = 15;
    let at_limit = with_zeros(limits::MAX_JSON_NODES - others);
    assert!(at_limit.len() < A2A_REQUEST_MAX);
    let got = classify(&current_headers(), at_limit.as_bytes());
    assert!(got.is_ok(), "{:?}", got.err().map(|r| *r.error()));
    let over = with_zeros(limits::MAX_JSON_NODES - others + 1);
    let rejected = classify(&current_headers(), over.as_bytes()).unwrap_err();
    assert_eq!(rejected.error(), &RequestError::NotStrictJson);
}

#[test]
fn the_size_limit_is_two_mebibytes_to_the_byte() {
    let prefix =
        r#"{"jsonrpc":"2.0","id":1,"method":"CancelTask","params":{"id":"a","metadata":{"pad":""#;
    let suffix = r#""}}}"#;
    let body_of = |len: usize| {
        let pad = len - prefix.len() - suffix.len();
        format!("{prefix}{}{suffix}", "x".repeat(pad))
    };
    let at_limit = body_of(A2A_REQUEST_MAX);
    assert_eq!(at_limit.len(), A2A_REQUEST_MAX);
    let got = classify(&current_headers(), at_limit.as_bytes());
    assert!(got.is_ok(), "{:?}", got.err().map(|r| *r.error()));
    let over = body_of(A2A_REQUEST_MAX + 1);
    let rejected = classify(&current_headers(), over.as_bytes()).unwrap_err();
    assert_eq!(rejected.error(), &RequestError::TooLarge);
    assert_eq!(rejected.reason(), Reason::TooLarge);
}

#[test]
fn only_one_request_object_is_a_request() {
    let batch = format!("[{}]", envelope("1", "GetTask", r#"{"id":"a"}"#));
    assert_eq!(
        error_of(classify(&current_headers(), batch.as_bytes())),
        RequestError::Batch
    );
    assert_eq!(
        error_of(classify(&current_headers(), b"[]")),
        RequestError::Batch
    );
    for scalar in ["null", "true", "1", "\"x\""] {
        assert_eq!(
            error_of(classify(&current_headers(), scalar.as_bytes())),
            RequestError::NotAnObject,
            "{scalar}"
        );
    }
}

#[test]
fn the_jsonrpc_member_is_the_string_two_point_zero() {
    for value in [
        "2",
        "2.0",
        "\"2\"",
        "\"2.0 \"",
        "\"1.0\"",
        "null",
        "true",
        "[\"2.0\"]",
    ] {
        let body =
            format!(r#"{{"jsonrpc":{value},"id":1,"method":"GetTask","params":{{"id":"a"}}}}"#);
        let rejected = classify(&current_headers(), body.as_bytes()).unwrap_err();
        assert_eq!(rejected.error(), &RequestError::JsonRpcVersion, "{value}");
        // The id could be read, so the refusal carries it.
        assert!(rejected.id().is_some(), "{value}");
    }
    let missing = br#"{"id":1,"method":"GetTask","params":{"id":"a"}}"#;
    assert_eq!(
        error_of(classify(&current_headers(), missing)),
        RequestError::JsonRpcVersion
    );
}

#[test]
fn the_id_is_a_short_string_or_a_safe_integer_and_is_required() {
    for (id, ok) in [
        ("1", true),
        ("0", true),
        ("-1", true),
        ("9007199254740991", true),
        ("-9007199254740991", true),
        ("\"abc\"", true),
        ("\"\"", true),
        ("null", false),
        ("true", false),
        ("1.5", false),
        ("[1]", false),
        ("{}", false),
        ("9007199254740992", false),
    ] {
        let body = envelope(id, "GetTask", r#"{"id":"a"}"#);
        let result = classify(&current_headers(), body.as_bytes());
        match (ok, result) {
            (true, Ok(_)) => {}
            (false, Err(rejected)) => {
                assert!(
                    matches!(
                        rejected.error(),
                        RequestError::BadId | RequestError::NotStrictJson
                    ),
                    "{id}: {rejected:?}"
                );
                assert_eq!(rejected.id(), None, "{id}");
            }
            (ok, other) => panic!("{id}: expected ok={ok}, got {other:?}"),
        }
    }
    let long = "a".repeat(257);
    let body = envelope(&format!("\"{long}\""), "GetTask", r#"{"id":"a"}"#);
    assert_eq!(
        error_of(classify(&current_headers(), body.as_bytes())),
        RequestError::BadId
    );
    let edge = "a".repeat(256);
    let body = envelope(&format!("\"{edge}\""), "GetTask", r#"{"id":"a"}"#);
    assert!(classify(&current_headers(), body.as_bytes()).is_ok());

    // A notification is not a request that can be answered.
    let none = br#"{"jsonrpc":"2.0","method":"GetTask","params":{"id":"a"}}"#;
    let rejected = classify(&current_headers(), none).unwrap_err();
    assert_eq!(rejected.error(), &RequestError::MissingId);
    assert_eq!(rejected.id(), None);
}

#[test]
fn a_string_id_and_the_integer_with_the_same_digits_are_different_ids() {
    let number = classify(
        &current_headers(),
        envelope("1", "GetTask", r#"{"id":"a"}"#).as_bytes(),
    )
    .unwrap();
    let text = classify(
        &current_headers(),
        envelope("\"1\"", "GetTask", r#"{"id":"a"}"#).as_bytes(),
    )
    .unwrap();
    assert_ne!(number.id(), text.id());
    assert!(
        text.canonical_bytes()
            .windows(8)
            .any(|w| w == br#""id":"1""#)
    );
    assert!(
        number
            .canonical_bytes()
            .windows(6)
            .any(|w| w == br#""id":1"#)
    );
}

#[test]
fn the_method_must_be_a_string() {
    for method in ["1", "null", "true", "[]", "{}"] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":{method},"params":{{"id":"a"}}}}"#);
        let rejected = classify(&current_headers(), body.as_bytes()).unwrap_err();
        assert_eq!(rejected.error(), &RequestError::BadMethod, "{method}");
        assert!(rejected.id().is_some());
    }
    let none = br#"{"jsonrpc":"2.0","id":1,"params":{"id":"a"}}"#;
    assert_eq!(
        error_of(classify(&current_headers(), none)),
        RequestError::BadMethod
    );
}

#[test]
fn params_is_an_object_or_absent() {
    for params in ["null", "[]", "\"x\"", "1", "true"] {
        let body = envelope("1", "GetExtendedAgentCard", params);
        assert_eq!(
            error_of(classify(&current_headers(), body.as_bytes())),
            RequestError::BadParams,
            "{params}"
        );
    }
    // Absent params is an empty object, to every reader.
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"GetExtendedAgentCard"}"#;
    let request = classify(&current_headers(), body).unwrap();
    assert_eq!(request.operation(), Operation::GetExtendedAgentCard);
    assert_eq!(
        request.canonical_bytes(),
        br#"{"id":1,"jsonrpc":"2.0","method":"GetExtendedAgentCard","params":{}}"#
    );
    // But a member the operation needs is not made up.
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"GetTask"}"#;
    assert_eq!(
        error_of(classify(&current_headers(), body)),
        RequestError::MissingMember("id")
    );
}

#[test]
fn no_other_member_belongs_to_an_envelope() {
    for extra in [
        r#""extra":1"#,
        r#""JSONRPC":"2.0""#,
        r#""Id":2"#,
        r#""meta":{}"#,
        r#""_meta":{}"#,
        r#""headers":{}"#,
        r#""task_id":"victim""#,
    ] {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{{"id":"a"}},{extra}}}"#
        );
        let rejected = classify(&current_headers(), body.as_bytes()).unwrap_err();
        assert_eq!(rejected.error(), &RequestError::UnknownMember, "{extra}");
    }
}

#[test]
fn a_response_is_not_a_request() {
    let response = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    let rejected = classify(&current_headers(), response).unwrap_err();
    assert_eq!(rejected.error(), &RequestError::ClientResponse);
    assert_eq!(rejected.reason(), Reason::UnsupportedOperation);
    let error = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}"#;
    assert_eq!(
        error_of(classify(&current_headers(), error)),
        RequestError::ClientResponse
    );
    // A request that also has a result is neither, and is not read as either.
    let both = br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"a"},"result":{}}"#;
    assert_eq!(
        error_of(classify(&current_headers(), both)),
        RequestError::UnknownMember
    );
}

// ---------------------------------------------------------------------------
// Methods and versions
// ---------------------------------------------------------------------------

fn minimal_params(operation: Operation, form: Form) -> &'static str {
    match (operation, form) {
        (Operation::SendMessage | Operation::SendStreamingMessage, Form::Current) => SEND_CURRENT,
        (Operation::SendMessage | Operation::SendStreamingMessage, Form::Legacy) => SEND_LEGACY,
        (
            Operation::GetTask | Operation::CancelTask | Operation::SubscribeToTask,
            Form::Current | Form::Legacy,
        ) => r#"{"id":"t1"}"#,
        (Operation::ListTasks, Form::Current | Form::Legacy) => "{}",
        (Operation::CreateTaskPushNotificationConfig, Form::Current) => {
            r#"{"taskId":"t1","url":"https://hooks.example.com/a"}"#
        }
        (Operation::CreateTaskPushNotificationConfig, Form::Legacy) => {
            r#"{"taskId":"t1","pushNotificationConfig":{"url":"https://hooks.example.com/a"}}"#
        }
        (
            Operation::GetTaskPushNotificationConfig | Operation::DeleteTaskPushNotificationConfig,
            Form::Current,
        ) => r#"{"taskId":"t1","id":"c1"}"#,
        (Operation::GetTaskPushNotificationConfig, Form::Legacy) => r#"{"id":"t1"}"#,
        (Operation::DeleteTaskPushNotificationConfig, Form::Legacy) => {
            r#"{"id":"t1","pushNotificationConfigId":"c1"}"#
        }
        (Operation::ListTaskPushNotificationConfigs, Form::Current) => r#"{"taskId":"t1"}"#,
        (Operation::ListTaskPushNotificationConfigs, Form::Legacy) => r#"{"id":"t1"}"#,
        (Operation::GetExtendedAgentCard, Form::Current | Form::Legacy) => "{}",
    }
}

#[test]
fn every_operation_is_classified_in_every_form_it_has() {
    for operation in Operation::ALL {
        let params = minimal_params(operation, Form::Current);
        let request = current(operation.name(), params).unwrap();
        assert_eq!(request.operation(), operation, "{operation}");
        assert_eq!(request.form(), Form::Current);

        let Some(name) = operation.legacy_name() else {
            continue;
        };
        let params = minimal_params(operation, Form::Legacy);
        // Without the header, and with the 0.3 one.
        let request = legacy(name, params).unwrap();
        assert_eq!(request.operation(), operation, "{name}");
        assert_eq!(request.form(), Form::Legacy);
        let request = classify(
            &headers(Some("0.3")),
            envelope("1", name, params).as_bytes(),
        )
        .unwrap();
        assert_eq!(request.operation(), operation, "{name}");
    }
}

#[test]
fn a_method_that_is_none_of_the_operations_is_refused_with_its_id() {
    for method in [
        "tasks/list",
        "sendMessage",
        "SENDMESSAGE",
        "SendMessage ",
        "message/send\n",
        "initialize",
        "tools/call",
        "ping",
        "",
        "tasks/pushNotificationConfig/update",
        "agent/getExtendedCard",
        "rpc.discover",
    ] {
        let body = envelope("7", &json_escape(method), "{}");
        for headers in [current_headers(), headers(None), headers(Some("0.3"))] {
            let rejected = classify(&headers, body.as_bytes()).unwrap_err();
            assert_eq!(rejected.error(), &RequestError::UnknownMethod, "{method:?}");
            assert_eq!(rejected.reason(), Reason::UnsupportedOperation);
            assert!(rejected.id().is_some());
        }
    }
}

#[test]
fn the_version_header_must_agree_with_the_form_of_the_method() {
    let current_body = envelope("1", "GetTask", r#"{"id":"a"}"#);
    let legacy_body = envelope("1", "tasks/get", r#"{"id":"a"}"#);
    assert!(classify(&headers(Some("1.0")), current_body.as_bytes()).is_ok());
    assert!(classify(&headers(Some("0.3")), legacy_body.as_bytes()).is_ok());
    assert!(classify(&headers(None), legacy_body.as_bytes()).is_ok());
    for (version, body) in [
        (None, &current_body),
        (Some("0.3"), &current_body),
        (Some("1.0"), &legacy_body),
    ] {
        let rejected = classify(&headers(version), body.as_bytes()).unwrap_err();
        assert_eq!(
            rejected.error(),
            &RequestError::VersionMismatch,
            "{version:?}"
        );
        assert_eq!(rejected.reason(), Reason::HeaderBodyMismatch);
        assert!(rejected.id().is_some());
    }
    for version in ["1.1", "1", "2.0", "v1.0", "1.0.0", " 1.0", "", "0.2"] {
        for body in [&current_body, &legacy_body] {
            let rejected = classify(&headers(Some(version)), body.as_bytes()).unwrap_err();
            assert_eq!(
                rejected.error(),
                &RequestError::UnsupportedVersion,
                "{version:?}"
            );
        }
    }
}

#[test]
fn a_repeated_version_header_is_refused_whatever_it_says() {
    let mut map = HeaderMap::new();
    map.append(VERSION_HEADER, HeaderValue::from_static("1.0"));
    map.append(VERSION_HEADER, HeaderValue::from_static("1.0"));
    let body = envelope("1", "GetTask", r#"{"id":"a"}"#);
    let rejected = classify(&map, body.as_bytes()).unwrap_err();
    assert_eq!(rejected.error(), &RequestError::DuplicateVersionHeader);
    assert_eq!(rejected.reason(), Reason::HeaderBodyMismatch);
}

#[test]
fn the_body_is_read_before_the_header_so_a_refusal_can_name_the_call() {
    // Everything is wrong, and the first thing that is wrong is the body.
    let rejected = classify(&headers(Some("9.9")), b"not json").unwrap_err();
    assert_eq!(rejected.error(), &RequestError::NotStrictJson);
}

// ---------------------------------------------------------------------------
// Operations, current form
// ---------------------------------------------------------------------------

#[test]
fn send_message_reads_the_message_the_tenant_and_the_registration() {
    let request = current(
        "SendMessage",
        r#"{"tenant":"acme","message":{"messageId":"m1","taskId":"t1","contextId":"c1",
            "role":"ROLE_USER","referenceTaskIds":["t2"],"parts":[{"text":"hi"},
            {"url":"https://files.example.com/a","mediaType":"text/plain"},{"data":{"k":1}}]},
            "configuration":{"acceptedOutputModes":["text/plain"],"historyLength":2,
            "returnImmediately":true,"taskPushNotificationConfig":{"id":"c9","url":"https://hooks.example.com/a",
            "token":"tok"}},"metadata":{"k":"v"}}"#,
    )
    .unwrap();
    assert_eq!(request.tenant(), Some("acme"));
    assert_eq!(request.task_id(), Some("t1"));
    assert_eq!(request.context_id(), Some("c1"));
    assert_eq!(request.reference_task_ids(), ["t2"]);
    let message = request.message().unwrap();
    assert_eq!(message.parts().len(), 3);
    assert!(matches!(
        message.parts().first(),
        Some(Part::Text { bytes: 2 })
    ));
    let push = request.push_registration().unwrap();
    assert_eq!(push.url().as_str(), "https://hooks.example.com/a");
    assert_eq!(push.id(), Some("c9"));
    assert_eq!(request.operation().task_access(), TaskAccess::Starts);
}

#[test]
fn send_message_that_starts_a_task_names_no_task() {
    let request = current("SendMessage", SEND_CURRENT).unwrap();
    assert_eq!(request.task_id(), None);
    assert_eq!(request.context_id(), None);
    assert!(request.reference_task_ids().is_empty());
    assert!(request.push_registration().is_none());
}

#[test]
fn send_streaming_message_is_read_like_send_message() {
    let a = current("SendMessage", SEND_CURRENT).unwrap();
    let b = current("SendStreamingMessage", SEND_CURRENT).unwrap();
    assert_eq!(a.message(), b.message());
    assert!(b.operation().is_streaming());
}

#[test]
fn send_message_refuses_what_the_protocol_does_not_give_it() {
    let bad = |params: &str| error_of(current("SendMessage", params));
    // No message.
    assert_eq!(bad("{}"), RequestError::MissingMember("message"));
    assert_eq!(
        bad(r#"{"message":null}"#),
        RequestError::BadMember("message")
    );
    // Members of the params that are not its own.
    assert_eq!(
        bad(&format!(
            r#"{{"message":{},"extra":1}}"#,
            &SEND_CURRENT[11..SEND_CURRENT.len() - 1]
        )),
        RequestError::UnexpectedMember
    );
    // Members of the configuration that are not its own, including the 0.3 ones.
    for member in [
        r#""blocking":true"#,
        r#""pushNotificationConfig":{"url":"https://h.example.com/a"}"#,
        r#""x":1"#,
        r#""accepted_output_modes":["a"]"#,
    ] {
        let params = format!(
            r#"{{"message":{{"messageId":"m1","role":"ROLE_USER","parts":[{{"text":"hi"}}]}},"configuration":{{{member}}}}}"#
        );
        assert_eq!(bad(&params), RequestError::UnexpectedMember, "{member}");
    }
    // Ranges.
    for member in [
        r#""historyLength":-1"#,
        r#""historyLength":1001"#,
        r#""historyLength":1.5"#,
        r#""historyLength":"1""#,
        r#""returnImmediately":"true""#,
        r#""acceptedOutputModes":[]"#,
        r#""acceptedOutputModes":[1]"#,
        r#""acceptedOutputModes":"text/plain""#,
    ] {
        let params = format!(
            r#"{{"message":{{"messageId":"m1","role":"ROLE_USER","parts":[{{"text":"hi"}}]}},"configuration":{{{member}}}}}"#
        );
        assert!(
            matches!(bad(&params), RequestError::BadMember(_)),
            "{member}: {:?}",
            bad(&params)
        );
    }
}

#[test]
fn get_task_and_the_other_operations_that_name_a_task_by_id() {
    for (method, extra) in [
        ("GetTask", r#","historyLength":0"#),
        ("CancelTask", r#","metadata":{"why":"x"}"#),
        ("SubscribeToTask", ""),
    ] {
        let params = format!(r#"{{"tenant":"acme","id":"t1"{extra}}}"#);
        let request = current(method, &params).unwrap();
        assert_eq!(request.task_id(), Some("t1"), "{method}");
        assert_eq!(request.tenant(), Some("acme"), "{method}");
        assert_eq!(request.context_id(), None);
        // `taskId` is not the name of the member in these operations.
        let wrong = format!(r#"{{"taskId":"t1"{extra}}}"#);
        assert_eq!(
            error_of(current(method, &wrong)),
            RequestError::MissingMember("id"),
            "{method}"
        );
        let both = format!(r#"{{"id":"t1","taskId":"t2"{extra}}}"#);
        assert_eq!(
            error_of(current(method, &both)),
            RequestError::UnexpectedMember,
            "{method}"
        );
        // A task ID is a real identifier.
        for bad in [r#""""#, "null", "1", r#""a b""#, r#""a\nb""#, "[]"] {
            let params = format!(r#"{{"id":{bad}{extra}}}"#);
            assert!(
                matches!(
                    error_of(current(method, &params)),
                    RequestError::BadMember("id")
                ),
                "{method} {bad}"
            );
        }
    }
    assert_eq!(Operation::GetTask.task_access(), TaskAccess::Reads);
    assert_eq!(Operation::CancelTask.task_access(), TaskAccess::Changes);
    assert_eq!(Operation::SubscribeToTask.task_access(), TaskAccess::Reads);
}

#[test]
fn only_cancel_task_takes_metadata_and_only_get_task_takes_a_history_length() {
    let t = |method: &str, member: &str| {
        error_of(current(method, &format!(r#"{{"id":"t1",{member}}}"#)))
    };
    assert_eq!(
        t("SubscribeToTask", r#""metadata":{}"#),
        RequestError::UnexpectedMember
    );
    assert_eq!(
        t("GetTask", r#""metadata":{}"#),
        RequestError::UnexpectedMember
    );
    assert_eq!(
        t("CancelTask", r#""historyLength":1"#),
        RequestError::UnexpectedMember
    );
    assert_eq!(
        t("SubscribeToTask", r#""historyLength":1"#),
        RequestError::UnexpectedMember
    );
}

#[test]
fn list_tasks_reads_its_filters_and_names_no_task() {
    let request = current(
        "ListTasks",
        r#"{"tenant":"acme","contextId":"c1","status":"TASK_STATE_WORKING","pageSize":100,
            "pageToken":"abc","historyLength":0,"statusTimestampAfter":"2026-12-06T10:20:30Z",
            "includeArtifacts":false}"#,
    )
    .unwrap();
    assert_eq!(request.task_id(), None);
    assert_eq!(request.context_id(), Some("c1"));
    assert_eq!(request.tenant(), Some("acme"));
    assert_eq!(request.operation().task_access(), TaskAccess::Lists);
    assert!(current("ListTasks", "{}").is_ok());
    for state in [
        "TASK_STATE_SUBMITTED",
        "TASK_STATE_WORKING",
        "TASK_STATE_COMPLETED",
        "TASK_STATE_FAILED",
        "TASK_STATE_CANCELED",
        "TASK_STATE_INPUT_REQUIRED",
        "TASK_STATE_REJECTED",
        "TASK_STATE_AUTH_REQUIRED",
    ] {
        assert!(
            current("ListTasks", &format!(r#"{{"status":"{state}"}}"#)).is_ok(),
            "{state}"
        );
    }
    for bad in [
        r#""status":"TASK_STATE_UNSPECIFIED""#,
        r#""status":"working""#,
        r#""status":"WORKING""#,
        r#""status":"task_state_working""#,
        r#""status":2"#,
        r#""status":null"#,
        r#""pageSize":0"#,
        r#""pageSize":101"#,
        r#""pageSize":-1"#,
        r#""pageSize":"5""#,
        r#""historyLength":-1"#,
        r#""statusTimestampAfter":"yesterday""#,
        r#""statusTimestampAfter":"2026-12-06""#,
        r#""statusTimestampAfter":1765000000"#,
        r#""includeArtifacts":1"#,
        r#""pageToken":"""#,
        r#""context_id":"c1""#,
        r#""page_size":5"#,
        r#""id":"t1""#,
        r#""taskId":"t1""#,
    ] {
        let result = current("ListTasks", &format!("{{{bad}}}"));
        assert!(
            matches!(
                error_of(result),
                RequestError::BadMember(_) | RequestError::UnexpectedMember
            ),
            "{bad}"
        );
    }
}

#[test]
fn the_registration_operations_read_their_task_and_their_registration() {
    let create = current(
        "CreateTaskPushNotificationConfig",
        r#"{"tenant":"acme","taskId":"t1","id":"c1","url":"https://hooks.example.com/a",
            "token":"tok","authentication":{"scheme":"Bearer","credentials":"cred"}}"#,
    )
    .unwrap();
    assert_eq!(create.task_id(), Some("t1"));
    assert_eq!(create.config_id(), Some("c1"));
    assert_eq!(create.tenant(), Some("acme"));
    assert!(create.push_registration().is_some());
    assert_eq!(create.operation().task_access(), TaskAccess::Changes);
    assert!(create.operation().is_push_configuration());

    for method in [
        "GetTaskPushNotificationConfig",
        "DeleteTaskPushNotificationConfig",
    ] {
        let request = current(method, r#"{"taskId":"t1","id":"c1"}"#).unwrap();
        assert_eq!(request.task_id(), Some("t1"), "{method}");
        assert_eq!(request.config_id(), Some("c1"), "{method}");
        assert!(request.push_registration().is_none());
        assert_eq!(
            error_of(current(method, r#"{"taskId":"t1"}"#)),
            RequestError::MissingMember("id")
        );
        assert_eq!(
            error_of(current(method, r#"{"id":"c1"}"#)),
            RequestError::MissingMember("taskId")
        );
        assert_eq!(
            error_of(current(method, r#"{"task_id":"t1","id":"c1"}"#)),
            RequestError::MissingMember("taskId")
        );
        assert_eq!(
            error_of(current(
                method,
                r#"{"taskId":"t1","id":"c1","configId":"c2"}"#
            )),
            RequestError::UnexpectedMember
        );
    }
    let list = current(
        "ListTaskPushNotificationConfigs",
        r#"{"taskId":"t1","pageSize":10,"pageToken":"x"}"#,
    )
    .unwrap();
    assert_eq!(list.task_id(), Some("t1"));
    assert_eq!(list.operation().task_access(), TaskAccess::Reads);
    assert_eq!(
        error_of(current("ListTaskPushNotificationConfigs", "{}")),
        RequestError::MissingMember("taskId")
    );
}

#[test]
fn the_extended_card_request_names_a_tenant_at_most() {
    assert!(current("GetExtendedAgentCard", "{}").is_ok());
    let request = current("GetExtendedAgentCard", r#"{"tenant":"acme"}"#).unwrap();
    assert_eq!(request.tenant(), Some("acme"));
    assert_eq!(request.task_id(), None);
    assert_eq!(request.operation().task_access(), TaskAccess::None);
    assert_eq!(
        error_of(current("GetExtendedAgentCard", r#"{"id":"t1"}"#)),
        RequestError::UnexpectedMember
    );
}

#[test]
fn the_tenant_is_an_identifier_wherever_it_is_allowed() {
    for method in [
        "SendMessage",
        "GetTask",
        "ListTasks",
        "GetExtendedAgentCard",
    ] {
        for bad in [r#""""#, "null", "1", r#""a b""#] {
            let params = match method {
                "SendMessage" => format!(
                    r#"{{"tenant":{bad},"message":{}}}"#,
                    &SEND_CURRENT[11..SEND_CURRENT.len() - 1]
                ),
                "GetTask" => format!(r#"{{"tenant":{bad},"id":"t1"}}"#),
                _ => format!(r#"{{"tenant":{bad}}}"#),
            };
            assert_eq!(
                error_of(current(method, &params)),
                RequestError::BadMember("tenant"),
                "{method} {bad}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Operations, 0.3 form
// ---------------------------------------------------------------------------

#[test]
fn the_legacy_operations_read_their_members() {
    let send = legacy(
        "message/send",
        r#"{"message":{"kind":"message","messageId":"m1","taskId":"t1","contextId":"c1",
            "role":"user","referenceTaskIds":["t2"],"parts":[{"kind":"text","text":"hi"}]},
            "configuration":{"acceptedOutputModes":["text/plain"],"blocking":true,"historyLength":1,
            "pushNotificationConfig":{"url":"https://hooks.example.com/a","authentication":{"schemes":["Bearer"]}}},
            "metadata":{"k":"v"}}"#,
    )
    .unwrap();
    assert_eq!(send.task_id(), Some("t1"));
    assert_eq!(send.context_id(), Some("c1"));
    assert_eq!(send.reference_task_ids(), ["t2"]);
    assert!(send.push_registration().is_some());
    assert_eq!(send.tenant(), None);

    for (method, extra) in [
        ("tasks/get", r#","historyLength":2"#),
        ("tasks/cancel", ""),
        ("tasks/resubscribe", ""),
    ] {
        let params = format!(r#"{{"id":"t1","metadata":{{"k":1}}{extra}}}"#);
        let request = legacy(method, &params).unwrap();
        assert_eq!(request.task_id(), Some("t1"), "{method}");
    }
    let set = legacy(
        "tasks/pushNotificationConfig/set",
        r#"{"taskId":"t1","pushNotificationConfig":{"id":"c1","url":"https://hooks.example.com/a","token":"tok"}}"#,
    )
    .unwrap();
    assert_eq!(set.task_id(), Some("t1"));
    assert_eq!(set.config_id(), Some("c1"));
    assert!(set.push_registration().is_some());

    let get = legacy(
        "tasks/pushNotificationConfig/get",
        r#"{"id":"t1","pushNotificationConfigId":"c1","metadata":{}}"#,
    )
    .unwrap();
    assert_eq!(get.task_id(), Some("t1"));
    assert_eq!(get.config_id(), Some("c1"));
    // 0.3 allows asking for the default registration of a task.
    let default = legacy("tasks/pushNotificationConfig/get", r#"{"id":"t1"}"#).unwrap();
    assert_eq!(default.config_id(), None);

    let list = legacy("tasks/pushNotificationConfig/list", r#"{"id":"t1"}"#).unwrap();
    assert_eq!(list.task_id(), Some("t1"));
    let delete = legacy(
        "tasks/pushNotificationConfig/delete",
        r#"{"id":"t1","pushNotificationConfigId":"c1"}"#,
    )
    .unwrap();
    assert_eq!(delete.config_id(), Some("c1"));
    assert_eq!(
        error_of(legacy(
            "tasks/pushNotificationConfig/delete",
            r#"{"id":"t1"}"#
        )),
        RequestError::MissingMember("pushNotificationConfigId")
    );

    assert!(legacy("agent/getAuthenticatedExtendedCard", "{}").is_ok());
    let card = classify(
        &headers(None),
        br#"{"jsonrpc":"2.0","id":1,"method":"agent/getAuthenticatedExtendedCard"}"#,
    );
    assert!(card.is_ok());
}

#[test]
fn the_legacy_form_has_no_tenant_and_no_current_member_names() {
    assert_eq!(
        error_of(legacy("tasks/get", r#"{"id":"t1","tenant":"acme"}"#)),
        RequestError::UnexpectedMember
    );
    assert_eq!(
        error_of(legacy("tasks/get", r#"{"taskId":"t1"}"#)),
        RequestError::MissingMember("id")
    );
    assert_eq!(
        error_of(legacy(
            "agent/getAuthenticatedExtendedCard",
            r#"{"tenant":"acme"}"#
        )),
        RequestError::UnexpectedMember
    );
    // The 1.0 message does not parse as a 0.3 message and the other way round.
    assert!(legacy("message/send", SEND_CURRENT).is_err());
    assert!(current("SendMessage", SEND_LEGACY).is_err());
}

#[test]
fn the_protobuf_spelling_of_any_task_member_is_refused_in_both_forms() {
    // Each pair is a request that names the victim only by the alias, so that
    // a gateway that reads just the exact name would see no task at all.
    let cases = [
        ("GetTask", r#"{"task_id":"victim"}"#),
        ("GetTask", r#"{"id":"mine","task_id":"victim"}"#),
        ("CancelTask", r#"{"id":"mine","task_id":"victim"}"#),
        ("SubscribeToTask", r#"{"id":"mine","task_id":"victim"}"#),
        (
            "GetTaskPushNotificationConfig",
            r#"{"taskId":"mine","id":"c","task_id":"victim"}"#,
        ),
        (
            "DeleteTaskPushNotificationConfig",
            r#"{"taskId":"mine","id":"c","task_id":"victim"}"#,
        ),
        (
            "ListTaskPushNotificationConfigs",
            r#"{"taskId":"mine","task_id":"victim"}"#,
        ),
        (
            "CreateTaskPushNotificationConfig",
            r#"{"taskId":"mine","task_id":"victim","url":"https://hooks.example.com/a"}"#,
        ),
        (
            "SendMessage",
            r#"{"message":{"messageId":"m","role":"ROLE_USER","task_id":"victim","parts":[{"text":"x"}]}}"#,
        ),
        (
            "SendMessage",
            r#"{"message":{"messageId":"m","role":"ROLE_USER","context_id":"victim","parts":[{"text":"x"}]}}"#,
        ),
        (
            "SendMessage",
            r#"{"message":{"messageId":"m","role":"ROLE_USER","reference_task_ids":["victim"],"parts":[{"text":"x"}]}}"#,
        ),
        ("ListTasks", r#"{"context_id":"victim"}"#),
    ];
    for (method, params) in cases {
        assert_eq!(
            error_of(current(method, params)),
            // Either the alias is left over, or the exact name it stands for
            // is missing: in both cases nothing is read from the alias.
            if params.contains("\"id\"")
                || params.contains("\"taskId\"")
                || method == "SendMessage"
                || method == "ListTasks"
            {
                RequestError::UnexpectedMember
            } else {
                RequestError::MissingMember("id")
            },
            "{method} {params}"
        );
    }
    let legacy_cases = [
        ("tasks/get", r#"{"id":"mine","task_id":"victim"}"#),
        ("tasks/cancel", r#"{"id":"mine","task_id":"victim"}"#),
        (
            "tasks/pushNotificationConfig/set",
            r#"{"taskId":"mine","task_id":"victim","pushNotificationConfig":{"url":"https://hooks.example.com/a"}}"#,
        ),
        (
            "tasks/pushNotificationConfig/get",
            r#"{"id":"mine","push_notification_config_id":"c"}"#,
        ),
        (
            "tasks/pushNotificationConfig/delete",
            r#"{"id":"mine","pushNotificationConfigId":"c","push_notification_config_id":"d"}"#,
        ),
        (
            "message/send",
            r#"{"message":{"messageId":"m","role":"user","task_id":"victim","parts":[{"kind":"text","text":"x"}]}}"#,
        ),
    ];
    for (method, params) in legacy_cases {
        assert_eq!(
            error_of(legacy(method, params)),
            RequestError::UnexpectedMember,
            "{method} {params}"
        );
    }
}

// ---------------------------------------------------------------------------
// Forwarding
// ---------------------------------------------------------------------------

#[test]
fn what_is_forwarded_is_the_canonical_request_and_reads_back_as_the_same_request() {
    let bodies = [
        envelope("1", "SendMessage", SEND_CURRENT),
        envelope(
            "\"abc\"",
            "GetTask",
            r#"{ "id" : "t1" , "tenant" : "acme" }"#,
        ),
        envelope("2", "ListTasks", r#"{"pageSize":5,"contextId":"c1"}"#),
        envelope(
            "3",
            "CreateTaskPushNotificationConfig",
            r#"{"url":"https://hooks.example.com/a","taskId":"t1","token":"x"}"#,
        ),
    ];
    for body in bodies {
        let first = classify(&current_headers(), body.as_bytes()).unwrap();
        let bytes = first.canonical_bytes();
        let second = classify(&current_headers(), &bytes).unwrap();
        assert_eq!(first, second, "{body}");
        assert_eq!(bytes, second.canonical_bytes(), "{body}");
        // No white space outside strings, members sorted.
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.starts_with(r#"{"id":"#) || text.starts_with(r#"{"id""#),
            "{text}"
        );
        assert!(text.contains(r#""jsonrpc":"2.0""#));
    }
    let legacy_body = envelope("1", "message/send", SEND_LEGACY);
    let first = classify(&headers(None), legacy_body.as_bytes()).unwrap();
    let again = classify(&headers(None), &first.canonical_bytes()).unwrap();
    assert_eq!(first, again);
    // A request is forwarded under the method it came in, in its own form.
    assert!(
        String::from_utf8(first.canonical_bytes())
            .unwrap()
            .contains(r#""method":"message/send""#)
    );
}

#[test]
fn the_canonical_form_is_the_same_whatever_the_order_or_spacing_of_the_input() {
    let a = envelope(
        "1",
        "GetTask",
        r#"{"id":"t1","tenant":"acme","historyLength":3}"#,
    );
    let b = "  { \"method\" : \"GetTask\" , \"params\" : { \"historyLength\" : 3 , \"tenant\":\"acme\", \"id\":\"t1\" }, \"id\" : 1 , \"jsonrpc\" : \"2.0\" }\n";
    let a = classify(&current_headers(), a.as_bytes()).unwrap();
    let b = classify(&current_headers(), b.as_bytes()).unwrap();
    assert_eq!(a.canonical_bytes(), b.canonical_bytes());
}

#[test]
fn debug_shows_what_identifies_a_request_and_nothing_the_client_wrote_in_it() {
    let request = current(
        "SendMessage",
        r#"{"message":{"messageId":"m1","taskId":"t1","role":"ROLE_USER","parts":[{"text":"top secret text"}]},
            "configuration":{"taskPushNotificationConfig":{"url":"https://hooks.example.com/a","token":"tok-123"}},
            "metadata":{"k":"hidden-metadata"}}"#,
    )
    .unwrap();
    let shown = format!("{request:?}");
    assert!(shown.contains("SendMessage"), "{shown}");
    assert!(shown.contains("t1"), "{shown}");
    for secret in ["top secret text", "tok-123", "hidden-metadata"] {
        assert!(!shown.contains(secret), "{shown}");
    }
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

#[test]
fn a_refusal_is_a_json_rpc_reply_with_the_id_and_the_reason_and_nothing_of_the_input() {
    let body = envelope(
        "42",
        "GetTask",
        r#"{"id":"t1","secret-looking-member":"s3cr3t"}"#,
    );
    let rejected = classify(&current_headers(), body.as_bytes()).unwrap_err();
    assert_eq!(rejected.error(), &RequestError::UnexpectedMember);
    let reply = rejected.reply(None);
    assert_eq!(reply.status(), 400);
    let text = String::from_utf8(reply.body().unwrap().to_vec()).unwrap();
    assert!(text.contains(r#""id":42"#), "{text}");
    assert!(text.contains("malformed_request"), "{text}");
    assert!(!text.contains("secret-looking-member"), "{text}");
    assert!(!text.contains("s3cr3t"), "{text}");
    assert!(!rejected.to_string().contains("secret-looking-member"));
    // Without an id there is nothing to put in a JSON-RPC reply.
    let rejected = classify(&current_headers(), b"x").unwrap_err();
    assert_eq!(rejected.reply(None).status(), 400);
    assert!(rejected.reply(None).body().is_none());
}

#[test]
fn every_error_has_a_fixed_message_and_the_reason_a_caller_is_told() {
    let all = [
        (RequestError::TooLarge, Reason::TooLarge),
        (RequestError::NotStrictJson, Reason::MalformedRequest),
        (RequestError::Batch, Reason::MalformedRequest),
        (RequestError::NotAnObject, Reason::MalformedRequest),
        (RequestError::JsonRpcVersion, Reason::MalformedRequest),
        (RequestError::BadId, Reason::MalformedRequest),
        (RequestError::MissingId, Reason::MalformedRequest),
        (RequestError::BadMethod, Reason::MalformedRequest),
        (RequestError::UnknownMethod, Reason::UnsupportedOperation),
        (RequestError::UnknownMember, Reason::MalformedRequest),
        (RequestError::ClientResponse, Reason::UnsupportedOperation),
        (RequestError::BadParams, Reason::MalformedRequest),
        (RequestError::MissingMember("id"), Reason::MalformedRequest),
        (RequestError::BadMember("id"), Reason::MalformedRequest),
        (RequestError::UnexpectedMember, Reason::MalformedRequest),
        (RequestError::InlineAttachment, Reason::UnsupportedOperation),
        (RequestError::BadAttachmentUri, Reason::InvalidTarget),
        (RequestError::BadWebhookUrl, Reason::InvalidTarget),
        (
            RequestError::DuplicateVersionHeader,
            Reason::HeaderBodyMismatch,
        ),
        (
            RequestError::UnsupportedVersion,
            Reason::UnsupportedOperation,
        ),
        (RequestError::VersionMismatch, Reason::HeaderBodyMismatch),
    ];
    for (error, reason) in all {
        assert_eq!(error.reason(), reason, "{error:?}");
        assert!(!error.to_string().is_empty());
        assert_eq!(error.stage(), tatarus_core::Stage::Validate);
    }
}

#[test]
fn what_a_webhook_echoes_into_a_header_carries_no_control_character() {
    // JSON escapes, written out so they reach the parser as such.
    let bad = [r"a\r\nX-Injected: 1", r"a\nb", r"a\u0000b", r"caf\u00e9"];
    for text in bad {
        for (member, params) in [
            (
                "token",
                format!(
                    r#"{{"taskId":"t1","url":"https://hooks.example.com/a","token":"{text}"}}"#
                ),
            ),
            (
                "credentials",
                format!(
                    r#"{{"taskId":"t1","url":"https://hooks.example.com/a","authentication":{{"scheme":"Bearer","credentials":"{text}"}}}}"#
                ),
            ),
            (
                "scheme",
                format!(
                    r#"{{"taskId":"t1","url":"https://hooks.example.com/a","authentication":{{"scheme":"{text}"}}}}"#
                ),
            ),
        ] {
            assert_eq!(
                error_of(current("CreateTaskPushNotificationConfig", &params)),
                RequestError::BadMember(member),
                "{member} {text:?}"
            );
        }
    }
    // A scheme is a token: no space, no separator.
    let params = r#"{"taskId":"t1","url":"https://hooks.example.com/a","authentication":{"scheme":"Bearer x"}}"#;
    assert_eq!(
        error_of(current("CreateTaskPushNotificationConfig", params)),
        RequestError::BadMember("scheme")
    );
    // The legacy form's list of schemes is held to the same rule.
    let legacy_params = r#"{"taskId":"t1","pushNotificationConfig":{"url":"https://hooks.example.com/a","authentication":{"schemes":["Bearer\r\n"]}}}"#;
    assert!(legacy("tasks/pushNotificationConfig/set", legacy_params).is_err());
    // Ordinary values still pass.
    let ok = r#"{"taskId":"t1","url":"https://hooks.example.com/a","token":"a b-c._~","authentication":{"scheme":"Bearer","credentials":"abc def=="}}"#;
    assert!(current("CreateTaskPushNotificationConfig", ok).is_ok());
}
