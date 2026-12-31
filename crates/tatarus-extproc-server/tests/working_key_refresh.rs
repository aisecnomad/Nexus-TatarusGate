//! Key refresh preserves the live Registry and accumulated route limits.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::deployment::{ROUTE, UNHELD_SESSION, World, mcp_headers};
use common::envoy::{Harness, check_request, tag_of};
use tatarus_extproc_server::proto::HttpResponse;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_keeps_registry_generation_pending_calls_and_rate_budget() {
    let mut world = World::new();
    let token = world.credential();
    let gateway = world.deployment(Some(1));
    let harness =
        Harness::start_gateway(gateway.clone(), world.take_ca(), world.clock.clone(), |s| s).await;
    let mut envoy = harness.envoy().await;
    let mut headers = World::check_headers(&token);
    headers.extend(
        mcp_headers(UNHELD_SESSION)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned())),
    );
    let refs: Vec<_> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let request = check_request(Some(world.agent_certificate.clone()), Some(ROUTE), &refs);
    let first = envoy.check(&request).await.message.unwrap();
    assert!(!tag_of(&first).is_empty());
    assert_eq!(harness.server.waiting(), 1);
    let mut registry = world.registry_file(Some(1));
    registry.version = 2;
    world.reload_registry(&gateway, &registry);
    let updated = gateway.trust();
    let current_registry = updated.registry.digest();
    let new_keys = world
        .another_token_service()
        .published_working_certificates()
        .to_vec();
    let mut accepted = updated.working_certificates.clone();
    accepted.extend(new_keys);
    gateway
        .refresh_working_certificates(accepted.clone())
        .unwrap();
    assert_eq!(gateway.trust().registry.digest(), current_registry);
    assert_eq!(gateway.trust().working_certificates.len(), 2);
    let after_refresh = gateway.trust();
    gateway.refresh_working_certificates(accepted).unwrap();
    assert!(
        std::sync::Arc::ptr_eq(&after_refresh, &gateway.trust()),
        "no-op working-certificate refresh must not reallocate TrustState"
    );
    assert!(gateway.refresh_working_certificates(Vec::new()).is_err());
    assert_eq!(gateway.trust().working_certificates.len(), 2);
    let second = envoy.check(&request).await.message.unwrap();
    let Some(HttpResponse::DeniedResponse(denied)) = second.http_response else {
        panic!("rate state was reset")
    };
    assert_eq!(denied.status.unwrap().code, 429);
    assert_eq!(
        harness.server.waiting(),
        1,
        "refresh cannot replace the pending-call store"
    );
    harness.stop().await;
}
