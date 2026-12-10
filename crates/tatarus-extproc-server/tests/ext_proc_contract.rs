//! The server held to the contract of Envoy's `ext_proc` filter.
//!
//! The filter sends each part of a request and of its response as one
//! message on a gRPC stream. gRPC bounds each message, not each DATA frame
//! of the HTTP/2 stream that carries them: a peer may put two messages in
//! one frame.
//!
//! A BUFFERED body is one message. Its `end_of_stream` is false when
//! trailers follow it, and Envoy sends nothing more until that message is
//! answered.
//!
//! Every message gets exactly one reply, of its own kind: a headers message
//! with no body after it is answered with a headers reply, which may still
//! replace the body (`CONTINUE_AND_REPLACE`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use bytes::Bytes;
use common::envoy::{
    BACKEND_BODY, CALLER_BODY, CANONICAL_BODY, Client, Harness, ROUTE, Script, caller_headers,
    check_request, eventually, request_body, request_body_with, request_headers, response_body,
    response_body_with, response_headers, response_headers_with, tag_of,
};
use tatarus_core::Outcome;
use tatarus_extproc_server::GrpcLimits;
use tatarus_extproc_server::grpc::frame;
use tatarus_extproc_server::proto::{
    Mutation, ProcessingResponse, Request as EnvoyRequest, Response as EnvoyResponse,
    response_status,
};

/// Gates 1 to 3 for one call; the tag its stream presents.
async fn admit(harness: &Harness, envoy: &mut Client) -> String {
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    tag_of(&check.message.expect("a CheckResponse"))
}

/// The reply that lets request headers through unchanged.
fn request_continued(reply: ProcessingResponse) {
    let Some(EnvoyResponse::RequestHeaders(headers)) = reply.response else {
        panic!("not a request headers reply: {reply:?}");
    };
    assert_eq!(headers.response.unwrap().status, response_status::CONTINUE);
}

/// The reply that lets response headers through unchanged.
fn response_continued(reply: ProcessingResponse) {
    let Some(EnvoyResponse::ResponseHeaders(headers)) = reply.response else {
        panic!("not a response headers reply: {reply:?}");
    };
    assert_eq!(headers.response.unwrap().status, response_status::CONTINUE);
}

/// The request body reply that forwards the Engine's payload.
fn forwarded(reply: ProcessingResponse) {
    let Some(EnvoyResponse::RequestBody(body)) = reply.response else {
        panic!("not a request body reply: {reply:?}");
    };
    let common = body.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    assert_eq!(
        common.body_mutation.unwrap().mutation.unwrap(),
        Mutation::Body(CANONICAL_BODY.to_vec())
    );
}

/// The response body reply that releases `body`.
fn released(reply: ProcessingResponse, body: &[u8]) {
    let Some(EnvoyResponse::ResponseBody(reply)) = reply.response else {
        panic!("not a response body reply: {reply:?}");
    };
    let common = reply.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    assert_eq!(
        common.body_mutation.unwrap().mutation.unwrap(),
        Mutation::Body(body.to_vec())
    );
}

/// The HTTP status of an immediate response.
fn immediate_status(reply: &ProcessingResponse) -> i32 {
    match &reply.response {
        Some(EnvoyResponse::ImmediateResponse(immediate)) => immediate.status.map_or(0, |s| s.code),
        other => panic!("not an immediate response: {other:?}"),
    }
}

/// Runs an admitted call's request to its forward.
async fn forward(envoy: &mut Client, tag: &str) -> common::envoy::Stream {
    let mut stream = envoy.process().await;
    stream.send(&request_headers(tag, "/mcp")).await;
    request_continued(stream.next().await.expect("a headers reply"));
    stream.send(&request_body(CALLER_BODY)).await;
    forwarded(stream.next().await.expect("a body reply"));
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_buffered_request_body_with_trailers_after_it_is_answered_at_once() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;

    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    request_continued(stream.next().await.unwrap());
    stream.send(&request_body_with(CALLER_BODY, false)).await;
    forwarded(stream.next().await.expect("the body is answered at once"));
    assert_eq!(harness.gateway.seen().bodies, vec![CALLER_BODY.to_vec()]);

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_body(BACKEND_BODY)).await;
    released(stream.next().await.unwrap(), BACKEND_BODY);
    assert_eq!(stream.finish().await, 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_buffered_response_body_with_trailers_after_it_is_ruled_on_at_once() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let mut stream = forward(&mut envoy, &tag).await;

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_body_with(BACKEND_BODY, false)).await;
    released(
        stream.next().await.expect("the body is ruled on at once"),
        BACKEND_BODY,
    );
    assert_eq!(stream.finish().await, 0);

    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_with_no_body_after_it_is_answered_in_its_own_kind() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;

    let mut stream = envoy.process().await;
    let mut headers = request_headers(&tag, "/mcp");
    if let Some(EnvoyRequest::RequestHeaders(h)) = &mut headers.request {
        h.end_of_stream = true;
    }
    stream.send(&headers).await;
    let reply = stream.next().await.unwrap();
    let Some(EnvoyResponse::RequestHeaders(h)) = reply.response else {
        panic!("a headers message is answered with a headers reply: {reply:?}");
    };
    let common = h.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    assert!(
        common
            .header_mutation
            .unwrap()
            .set_headers
            .iter()
            .any(|o| o.header.as_ref().is_some_and(|h| h.key == "authorization")),
        "the credential goes on the request"
    );
    assert_eq!(
        common.body_mutation.unwrap().mutation.unwrap(),
        Mutation::Body(CANONICAL_BODY.to_vec()),
        "the Engine's payload is the body"
    );

    // A 204: headers with no body after them.
    stream.send(&response_headers_with("204", true)).await;
    let reply = stream.next().await.unwrap();
    let Some(EnvoyResponse::ResponseHeaders(h)) = reply.response else {
        panic!("a headers message is answered with a headers reply: {reply:?}");
    };
    assert_eq!(h.response.unwrap().status, response_status::CONTINUE);
    assert_eq!(stream.finish().await, 0);
    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.responses.len(), 1, "Gate 8 ruled on the response");
        assert_eq!(seen.records.len(), 1);
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_body_message_ends_the_stream_and_the_call_is_recorded_unanswered() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let mut stream = forward(&mut envoy, &tag).await;

    // BUFFERED sends one body message. The first was forwarded as the
    // whole body; a second is not Envoy's protocol, and the backend may
    // already have acted on the first.
    stream.send(&request_body(b"more")).await;
    assert_eq!(immediate_status(&stream.next().await.unwrap()), 403);
    assert_eq!(stream.finish().await, 0);
    assert!(eventually(|| harness.gateway.seen().records.len() == 1).await);
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Unknown);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_messages_in_one_data_frame_are_read_one_by_one() {
    let limit = 8 * 1024;
    let harness = Harness::start_with(Script::default(), |mut settings| {
        settings.grpc = GrpcLimits {
            max_message_bytes: limit,
        };
        settings
    })
    .await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;

    let mut stream = envoy.process().await;
    let headers = frame(&request_headers(&tag, "/mcp"));
    let body = frame(&request_body(&vec![b'x'; limit - 64]));
    assert!(body.len() <= limit + 5, "each message is within the limit");
    let mut both = headers.to_vec();
    both.extend_from_slice(&body);
    assert!(both.len() > limit + 5, "the two together are not");
    stream.send_raw(Bytes::from(both)).await;
    request_continued(stream.next().await.expect("the headers are read"));
    forwarded(stream.next().await.expect("the body is read"));
    assert_eq!(stream.finish().await, 0);
    harness.stop().await;
}
