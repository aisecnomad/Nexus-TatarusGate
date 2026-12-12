//! The message layer against an implementation it shares no code with.
//!
//! `tests/golden/vectors.json` is written by `interop/cmd/golden`, a Go program that builds each
//! message from `go-control-plane`'s generated Envoy types and encodes it with `protobuf-go`.
//! Each test decodes what Go encoded into this crate's types and checks what it holds, and where
//! the encoding is canonical, encodes the same message here and compares the bytes. A wrong field
//! number or type in `proto.rs` fails here, because Go would not have put the value where this
//! crate looks for it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;

use prost::Message;
use serde_json::Value;
use tatarus_core::{Reason, Refusal, ResourceUri, Sha256Digest, Stage};
use tatarus_envoy::{EnvoyImmediateResponse, ExchangedCredential, HeaderMutation as Mutation};
use tatarus_envoy_grpc::claims::ClaimId;
use tatarus_envoy_grpc::proto::{
    AttributeContext, BodySendMode, CheckRequest, CheckResponse, HeaderMap, HeaderValue, HttpBody,
    HttpHeaders, HttpRequest, Metadata, Peer, ProcessingRequest, ProtocolConfiguration, Request,
    check_response, processing_request,
};
use tatarus_envoy_grpc::translate;

const CLAIM: &str = "0123456789abcdef0123456789abcdef";
const AUTHZ_NAMESPACE: &str = "envoy.filters.http.ext_authz";

fn vectors() -> BTreeMap<String, Vec<u8>> {
    let text = include_str!("golden/vectors.json");
    let parsed: Value = serde_json::from_str(text).unwrap();
    parsed
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["name"].as_str().unwrap().to_owned(),
                hex::decode(entry["hex"].as_str().unwrap()).unwrap(),
            )
        })
        .collect()
}

fn golden(name: &str) -> Vec<u8> {
    vectors()
        .remove(name)
        .unwrap_or_else(|| panic!("no golden vector named {name}"))
}

/// `ours` is the message `golden(name)` holds: the same fields with the same values, in an
/// encoding of the same length.
///
/// The bytes are not compared, because protobuf allows any field order and the two encoders
/// differ: `protobuf-go` writes the members of a `oneof` after the other fields, `prost` writes
/// every field in tag order. What has to agree is what a decoder reads, and that is compared.
fn assert_same<M: Message + Default + PartialEq + std::fmt::Debug>(name: &str, ours: &M) {
    let go = golden(name);
    let decoded = M::decode(go.as_slice()).unwrap();
    assert_eq!(&decoded, ours, "{name}: Go's bytes mean something else");
    assert_eq!(
        ours.encode_to_vec().len(),
        go.len(),
        "{name}: the encodings differ in length"
    );
    assert_eq!(
        &M::decode(ours.encode_to_vec().as_slice()).unwrap(),
        ours,
        "{name}: this side does not read its own bytes back"
    );
}

fn header(key: &str, value: &str) -> HeaderValue {
    HeaderValue {
        key: key.to_owned(),
        value: String::new(),
        raw_value: value.as_bytes().to_vec(),
    }
}

/// What the Engine hands the wire layer to release a request: the credential Gate 7 minted, the
/// header the caller must not keep, and the length of the body that replaces theirs.
fn release_mutation(with_length: Option<&str>) -> Mutation {
    let credential = ExchangedCredential::bound(
        "minted.token.value",
        ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap(),
        None,
        Sha256Digest::from_bytes([0xAB; 32]),
    )
    .unwrap();
    // Start from the baseline and narrow it to the one header the vectors remove, so the Go side
    // states the whole list instead of copying the production table.
    let mut mutation = Mutation::strip_untrusted();
    mutation.remove_headers = vec!["x-tatarus-subject".to_owned()];
    mutation.set_authorization(&credential);
    if let Some(length) = with_length {
        assert!(mutation.set_header("content-length", length));
    }
    mutation
}

/// A refusal the way the gates give one when a dependency is down: HTTP 503 with a retry delay.
fn dependency_unavailable() -> EnvoyImmediateResponse {
    EnvoyImmediateResponse::from_refusal(Refusal::new(Reason::DependencyUnavailable, Stage::Admit))
}

#[test]
fn every_vector_is_used_by_a_test_here() {
    // A vector nobody decodes is a check that was dropped. This list is the file's, so adding a
    // vector to the generator without a test for it fails here.
    let used = [
        "check_request",
        "check_request_header_map",
        "check_request_unknown_fields",
        "check_response_denied",
        "check_response_denied_with_echo",
        "check_response_ok",
        "processing_request_body",
        "processing_request_headers_end_of_stream",
        "processing_request_headers_first",
        "processing_request_observability",
        "processing_request_other_body_modes",
        "processing_request_request_trailers",
        "processing_request_response_body",
        "processing_request_response_headers",
        "processing_request_unknown_fields",
        "processing_response_continue_headers",
        "processing_response_continue_response_body",
        "processing_response_continue_response_headers",
        "processing_response_deliver_body",
        "processing_response_immediate",
        "processing_response_release_body",
        "processing_response_release_headers",
    ];
    let names: Vec<String> = vectors().into_keys().collect();
    assert_eq!(names, used);
}

#[test]
fn a_check_request_from_go_is_read_field_for_field() {
    let request = CheckRequest::decode(golden("check_request").as_slice()).unwrap();
    let attributes = request.attributes.unwrap();
    let source = attributes.source.unwrap();
    assert_eq!(
        source.principal,
        "spiffe://prod.tatarus.internal/ns/agents/sa/payments"
    );
    assert!(source.certificate.starts_with("-----BEGIN%20CERTIFICATE"));
    let http = attributes.request.unwrap().http.unwrap();
    assert_eq!(http.id, "6f0e0d0c-aaaa-bbbb-cccc-000000000001");
    assert_eq!(http.method, "POST");
    assert_eq!(http.path, "/mcp?session=1");
    assert_eq!(http.host, "gateway.prod.example");
    assert_eq!(http.scheme, "https");
    assert_eq!(http.size, 46);
    assert_eq!(http.headers["authorization"], "Bearer aaa.bbb.ccc");
    assert_eq!(http.headers["content-type"], "application/json");
    assert_eq!(
        attributes.context_extensions["tatarus.route"],
        "payments-v1"
    );
}

#[test]
fn a_check_request_means_what_go_encoded() {
    let mut headers = BTreeMap::new();
    headers.insert("authorization".to_owned(), "Bearer aaa.bbb.ccc".to_owned());
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    headers.insert(
        "x-request-id".to_owned(),
        "6f0e0d0c-aaaa-bbbb-cccc-000000000001".to_owned(),
    );
    let mut extensions = BTreeMap::new();
    extensions.insert("tatarus.route".to_owned(), "payments-v1".to_owned());
    let ours = CheckRequest {
        attributes: Some(AttributeContext {
            source: Some(Peer {
                principal: "spiffe://prod.tatarus.internal/ns/agents/sa/payments".to_owned(),
                certificate:
                    "-----BEGIN%20CERTIFICATE-----%0AMIIB%0A-----END%20CERTIFICATE-----%0A"
                        .to_owned(),
            }),
            request: Some(Request {
                http: Some(HttpRequest {
                    id: "6f0e0d0c-aaaa-bbbb-cccc-000000000001".to_owned(),
                    method: "POST".to_owned(),
                    headers,
                    path: "/mcp?session=1".to_owned(),
                    host: "gateway.prod.example".to_owned(),
                    scheme: "https".to_owned(),
                    size: 46,
                    body: String::new(),
                    raw_body: Vec::new(),
                    header_map: None,
                }),
            }),
            context_extensions: extensions,
        }),
    };
    // `protocol` (field 10) is not declared here, so Go's bytes carry one field this side drops.
    // Decode Go's bytes and compare the declared fields instead of the raw bytes.
    let from_go = CheckRequest::decode(golden("check_request").as_slice()).unwrap();
    assert_eq!(from_go, ours);
    // And this side's bytes are read back by this side to the same message.
    assert_eq!(
        CheckRequest::decode(ours.encode_to_vec().as_slice()).unwrap(),
        ours
    );
}

#[test]
fn repeated_headers_stay_apart_in_the_header_map() {
    let request = CheckRequest::decode(golden("check_request_header_map").as_slice()).unwrap();
    let http = request.attributes.unwrap().request.unwrap().http.unwrap();
    let map = http.header_map.unwrap();
    let authorization: Vec<_> = map
        .headers
        .iter()
        .filter(|h| h.key == "authorization")
        .map(|h| h.text().unwrap())
        .collect();
    assert_eq!(authorization, ["Bearer one", "Bearer two"]);
    assert!(http.headers.is_empty(), "the joined map was not filled in");
}

#[test]
fn fields_this_crate_does_not_declare_are_skipped_not_refused() {
    let request = CheckRequest::decode(golden("check_request_unknown_fields").as_slice()).unwrap();
    let attributes = request.attributes.unwrap();
    assert!(attributes.source.is_none());
    let http = attributes.request.unwrap().http.unwrap();
    assert_eq!(http.method, "GET");
    assert_eq!(http.path, "/health");

    let processing =
        ProcessingRequest::decode(golden("processing_request_unknown_fields").as_slice()).unwrap();
    assert!(matches!(
        processing.request,
        Some(processing_request::Request::RequestHeaders(_))
    ));
}

#[test]
fn the_ok_answer_the_shell_sends_means_what_go_builds() {
    let claim = ClaimId::parse(CLAIM).unwrap();
    let names = ["authorization".to_owned(), "x-tatarus-subject".to_owned()];
    let ours = translate::check_allow(&names, claim, translate::CLAIM_KEY);
    assert_same("check_response_ok", &ours);
    // The decoded form is what Envoy forwards: the claim sits where `ext_proc` will look.
    let from_go = CheckResponse::decode(golden("check_response_ok").as_slice()).unwrap();
    assert_eq!(
        from_go.dynamic_metadata.unwrap().string("tatarus.claim"),
        Some(CLAIM)
    );
}

#[test]
fn the_denied_answer_the_shell_sends_means_what_go_builds() {
    let ours = translate::check_deny(&dependency_unavailable());
    assert_same("check_response_denied", &ours);
    // A denial must never read as an allow: Envoy admits a request exactly when the code is 0.
    let from_go = CheckResponse::decode(golden("check_response_denied").as_slice()).unwrap();
    assert_ne!(from_go.status.unwrap().code, 0);
    assert!(matches!(
        from_go.http_response,
        Some(check_response::HttpResponse::DeniedResponse(_))
    ));
    assert!(from_go.dynamic_metadata.is_none());
    // `ext_authz` reads a header's text and ignores its bytes, so a refusal's headers are text:
    // given as bytes, Envoy sets them empty.
    let Some(check_response::HttpResponse::DeniedResponse(denied)) = from_go.http_response else {
        panic!("not a refusal");
    };
    for option in &denied.headers {
        let header = option.header.as_ref().unwrap();
        assert!(!header.value.is_empty(), "{}", header.key);
        assert!(header.raw_value.is_empty(), "{}", header.key);
    }
}

/// A token as the server writes one: the form, not a tag any key made.
const ECHO_TOKEN: &str =
    "e1.0000000000002af8.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

#[test]
fn a_refusal_that_can_come_back_means_what_go_builds() {
    let ours = translate::with_echo(
        translate::check_deny(&dependency_unavailable()),
        translate::CLAIM_KEY,
        ECHO_TOKEN,
    );
    assert_same("check_response_denied_with_echo", &ours);
    let from_go =
        CheckResponse::decode(golden("check_response_denied_with_echo").as_slice()).unwrap();
    // Still a refusal: the token changes nothing Envoy reads to decide.
    assert_ne!(from_go.status.as_ref().unwrap().code, 0);
    assert_eq!(
        from_go
            .dynamic_metadata
            .as_ref()
            .unwrap()
            .string("tatarus.claim"),
        Some(ECHO_TOKEN)
    );
    // The server reads back the status and body it committed the token to.
    let (status, body) = translate::denial(&from_go).unwrap();
    assert_eq!(status, 503);
    assert!(body.starts_with(br#"{"reason":"dependency_unavailable""#));
    // An answer that admits has no refusal in it.
    let admitted = CheckResponse::decode(golden("check_response_ok").as_slice()).unwrap();
    assert!(translate::denial(&admitted).is_none());
}

#[test]
fn the_first_message_of_a_stream_carries_the_claim_and_the_modes() {
    let first =
        ProcessingRequest::decode(golden("processing_request_headers_first").as_slice()).unwrap();
    let Some(processing_request::Request::RequestHeaders(HttpHeaders {
        headers: Some(HeaderMap { headers }),
        end_of_stream,
    })) = first.request
    else {
        panic!("not request headers");
    };
    assert!(!end_of_stream);
    let names: Vec<&str> = headers.iter().map(|h| h.key.as_str()).collect();
    assert_eq!(
        names,
        [
            ":method",
            ":path",
            ":authority",
            "content-type",
            "x-request-id"
        ]
    );
    assert_eq!(headers[1].text(), Some("/mcp?session=1"));
    assert_eq!(
        first
            .metadata_context
            .unwrap()
            .string(AUTHZ_NAMESPACE, "tatarus.claim"),
        Some(CLAIM)
    );
    assert_eq!(
        first.protocol_config.unwrap(),
        ProtocolConfiguration {
            request_body_mode: BodySendMode::Buffered as i32,
            response_body_mode: BodySendMode::Buffered as i32,
            send_body_without_waiting_for_header_response: false,
        }
    );
    assert!(!first.observability_mode);
}

#[test]
fn the_first_message_means_what_go_encoded() {
    let ours = ProcessingRequest {
        request: Some(processing_request::Request::RequestHeaders(HttpHeaders {
            headers: Some(HeaderMap {
                headers: vec![
                    header(":method", "POST"),
                    header(":path", "/mcp?session=1"),
                    header(":authority", "gateway.prod.example"),
                    header("content-type", "application/json"),
                    header("x-request-id", "6f0e0d0c-aaaa-bbbb-cccc-000000000001"),
                ],
            }),
            end_of_stream: false,
        })),
        metadata_context: Some(Metadata::with_string(
            AUTHZ_NAMESPACE,
            "tatarus.claim",
            CLAIM,
        )),
        observability_mode: false,
        protocol_config: Some(ProtocolConfiguration {
            request_body_mode: BodySendMode::Buffered as i32,
            response_body_mode: BodySendMode::Buffered as i32,
            send_body_without_waiting_for_header_response: false,
        }),
    };
    assert_same("processing_request_headers_first", &ours);
}

#[test]
fn the_flags_envoy_sets_are_read() {
    let end =
        ProcessingRequest::decode(golden("processing_request_headers_end_of_stream").as_slice())
            .unwrap();
    let Some(processing_request::Request::RequestHeaders(headers)) = end.request else {
        panic!("not request headers");
    };
    assert!(headers.end_of_stream);

    let observed =
        ProcessingRequest::decode(golden("processing_request_observability").as_slice()).unwrap();
    assert!(observed.observability_mode);

    let modes = ProcessingRequest::decode(golden("processing_request_other_body_modes").as_slice())
        .unwrap();
    let config = modes.protocol_config.unwrap();
    assert_eq!(
        config.request_body_mode,
        BodySendMode::FullDuplexStreamed as i32
    );
    assert_eq!(config.response_body_mode, BodySendMode::Streamed as i32);
}

#[test]
fn bodies_and_trailers_and_the_response_half_are_read() {
    let body = ProcessingRequest::decode(golden("processing_request_body").as_slice()).unwrap();
    let Some(processing_request::Request::RequestBody(HttpBody {
        body,
        end_of_stream,
        end_of_stream_without_message,
        grpc_message_compressed,
    })) = body.request
    else {
        panic!("not a request body");
    };
    assert_eq!(body, br#"{"jsonrpc":"2.0","method":"tools/call","id":1}"#);
    assert!(end_of_stream);
    assert!(!end_of_stream_without_message);
    assert!(!grpc_message_compressed);

    let trailers =
        ProcessingRequest::decode(golden("processing_request_request_trailers").as_slice())
            .unwrap();
    assert!(matches!(
        trailers.request,
        Some(processing_request::Request::RequestTrailers(_))
    ));

    let response_headers =
        ProcessingRequest::decode(golden("processing_request_response_headers").as_slice())
            .unwrap();
    let Some(processing_request::Request::ResponseHeaders(headers)) = response_headers.request
    else {
        panic!("not response headers");
    };
    assert_eq!(headers.headers.unwrap().headers[0].text(), Some("200"));

    let response_body =
        ProcessingRequest::decode(golden("processing_request_response_body").as_slice()).unwrap();
    let Some(processing_request::Request::ResponseBody(body)) = response_body.request else {
        panic!("not a response body");
    };
    assert_eq!(body.body, br#"{"result":{}}"#);
    assert!(body.end_of_stream);
}

#[test]
fn the_answers_the_driver_sends_mean_what_go_builds() {
    assert_same(
        "processing_response_continue_headers",
        &translate::continue_request_headers(),
    );
    assert_same(
        "processing_response_continue_response_headers",
        &translate::continue_response_headers(),
    );
    assert_same(
        "processing_response_continue_response_body",
        &translate::continue_response_body(),
    );

    // A released call: the minted credential and the length go with the replacement body, both
    // together, because Envoy honours a body replacement only with the header mutation beside it.
    let body = br#"{"jsonrpc":"2.0","method":"tools/call","id":1}"#.to_vec();
    assert_eq!(body.len(), 46);
    assert_same(
        "processing_response_release_body",
        &translate::release_request_body(body, &release_mutation(Some("46"))),
    );

    // A call with no body to replace gets the header mutation alone.
    assert_same(
        "processing_response_release_headers",
        &translate::release_request_headers(&release_mutation(None)),
    );

    // The response Gate 8 released replaces the backend's own, with the framing that matches.
    let result = br#"{"result":{}}"#.to_vec();
    assert_eq!(result.len(), 13);
    assert_same(
        "processing_response_deliver_body",
        &translate::deliver_response_body(result),
    );

    assert_same(
        "processing_response_immediate",
        &translate::immediate(&dependency_unavailable()),
    );
}

#[test]
fn debug_output_never_carries_a_credential_a_body_or_a_claim() {
    let release =
        translate::release_request_body(b"patient-record".to_vec(), &release_mutation(None));
    let shown = format!("{release:?}");
    assert!(!shown.contains("minted.token.value"), "{shown}");
    assert!(!shown.contains("patient-record"), "{shown}");

    let request = CheckRequest::decode(golden("check_request").as_slice()).unwrap();
    let shown = format!("{request:?}");
    assert!(!shown.contains("aaa.bbb.ccc"), "{shown}");
    assert!(!shown.contains("session=1"), "{shown}");

    let response = CheckResponse::decode(golden("check_response_ok").as_slice()).unwrap();
    let shown = format!("{response:?}");
    assert!(!shown.contains(CLAIM), "{shown}");
    let made = translate::check_allow(&[], ClaimId::parse(CLAIM).unwrap(), translate::CLAIM_KEY);
    let shown = format!("{made:?}");
    assert!(!shown.contains(CLAIM), "{shown}");
}
