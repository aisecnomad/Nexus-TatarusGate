//! The server held to the contract of Envoy's `ext_proc` filter.
//!
//! The filter sends each part of a request and of its response as one
//! message on a gRPC stream. gRPC bounds each message, not each DATA frame
//! of the HTTP/2 stream that carries them: a peer may put two messages in
//! one frame.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use bytes::Bytes;
use common::envoy::{
    CANONICAL_BODY, Client, Harness, ROUTE, Script, caller_headers, check_request, request_body,
    request_headers, tag_of,
};
use tatarus_extproc_server::GrpcLimits;
use tatarus_extproc_server::grpc::frame;
use tatarus_extproc_server::proto::{
    Mutation, ProcessingResponse, Response as EnvoyResponse, response_status,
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
