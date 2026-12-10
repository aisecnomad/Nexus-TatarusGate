//! The server held to the contract of Envoy's `ext_authz` gRPC client.
//!
//! The client copies a header's string `value` into the request it lets
//! through, or into the reply it denies with, and never reads `raw_value`
//! (`ext_authz_grpc_impl.cc`, `copyHeaderFieldIntoResponse`): a header the
//! server writes only to `raw_value` reaches the request empty.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::envoy::{Harness, ROUTE, Script, caller_headers, check_request, ext_authz_value};
use tatarus_extproc_server::proto::HttpResponse;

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
