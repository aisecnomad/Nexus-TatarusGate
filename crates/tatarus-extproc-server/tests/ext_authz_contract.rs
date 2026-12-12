//! The server held to the contract of Envoy's `ext_authz` gRPC client.
//!
//! The client copies a header's string `value` into the request it lets
//! through, or into the reply it denies with, and never reads `raw_value`
//! (`ext_authz_grpc_impl.cc`, `copyHeaderFieldIntoResponse`): a header the
//! server writes only to `raw_value` reaches the request empty. `Check` is
//! a unary call: one request message, then the end of the stream.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use bytes::Bytes;
use common::envoy::{Harness, ROUTE, Script, caller_headers, check_request, ext_authz_value};
use tatarus_extproc_server::Code;
use tatarus_extproc_server::grpc::frame;
use tatarus_extproc_server::proto::{CHECK_PATH, HttpResponse};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tag_and_a_refusals_headers_are_in_the_field_envoys_authorizer_reads() {
    let harness = Harness::start_with(Script::default(), |mut settings| {
        settings.max_in_flight = 1;
        settings
    })
    .await;
    let mut envoy = harness.envoy().await;

    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let response = check.message.unwrap();
    let Some(HttpResponse::OkResponse(ok)) = &response.http_response else {
        panic!("not allowed: {response:?}");
    };
    let tag = ok
        .headers
        .iter()
        .find(|o| o.header.as_ref().is_some_and(|h| h.key == "x-tatarus-call"))
        .expect("the call's tag");
    assert_eq!(
        ext_authz_value(tag).len(),
        32,
        "Envoy copies the string value; the tag must be in it"
    );

    // The admitted call holds the only worker until its stream comes, so
    // the next Check is refused as overloaded, with a delay Envoy passes on
    // to the caller.
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let response = check.message.unwrap();
    let Some(HttpResponse::DeniedResponse(denied)) = &response.http_response else {
        panic!("not denied: {response:?}");
    };
    assert_eq!(denied.status.map(|s| s.code), Some(429));
    let retry_after = denied
        .headers
        .iter()
        .find(|o| o.header.as_ref().is_some_and(|h| h.key == "retry-after"))
        .expect("a Retry-After header");
    assert_eq!(ext_authz_value(retry_after), "1");
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_is_one_message_and_nothing_after_it() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let one = frame(&check_request(
        Some(harness.caller_certificate()),
        Some(ROUTE),
        &caller_headers(),
    ));

    // Two requests on one unary call.
    let mut two = one.to_vec();
    two.extend_from_slice(&one);
    let (_http, status) = envoy.raw(CHECK_PATH, Bytes::from(two)).await;
    assert_eq!(status, i32::from(Code::INVALID_ARGUMENT.value()));

    // A whole request, then a stream that ends inside the next prefix.
    let mut truncated = one.to_vec();
    truncated.extend_from_slice(&[0, 0, 0]);
    let (_http, status) = envoy.raw(CHECK_PATH, Bytes::from(truncated)).await;
    assert_eq!(status, i32::from(Code::INVALID_ARGUMENT.value()));

    assert_eq!(harness.server.waiting(), 0, "neither admitted a call");
    assert!(harness.gateway.seen().settled.is_empty());

    // The same request alone is admitted.
    let (_http, status) = envoy.raw(CHECK_PATH, one).await;
    assert_eq!(status, 0);
    assert_eq!(harness.server.waiting(), 1);
    harness.stop().await;
}
