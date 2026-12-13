//! The connector on a real listener: mutual TLS, the gateway's identity on
//! the wire, and the credential bound to the certificate it proved.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use common::{AGENT_POD, GATEWAY_POD, T0, World, backend, domain, get_record, mcp, pod};
use http::StatusCode;
use http_body_util::BodyExt;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, ServerLimits, ServerTlsPolicy, serve,
    server_config,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_gateway_reaches_the_connector_over_mutual_tls_and_the_agent_cannot_use_its_credential()
{
    let world = World::new();
    let mut svc = world.token_service();
    let gateway_peer = world.gateway_peer().await;
    let agent_peer = world.agent_peer().await;
    let token = world
        .bound(
            &mut svc,
            &gateway_peer,
            &agent_peer,
            &get_record(1, "inv-2026-001"),
            None,
        )
        .compact_jws;
    let connector = Arc::new(world.connector(&svc, backend(world.clock.clone())));

    let tls = server_config(
        world.source(&world.connector, None),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let (stop, stopped) = oneshot::channel::<()>();
    let handler = {
        let connector = connector.clone();
        move |request, peer: Arc<tatarus_net::PeerIdentity>| {
            let connector = connector.clone();
            async move { connector.handle(request, &peer).await }
        }
    };
    let listener = tokio::spawn(serve(tcp, tls, ServerLimits::default(), handler, async {
        stopped.await.ok();
    }));

    let destination = Destination {
        address: Address::new("127.0.0.1", port).unwrap(),
        expected: ExpectedServer::Exact(world.connector.clone()),
    };

    // The gateway, in the pod the credential was bound to.
    let gateway = Client::new(world.source(&world.gateway, Some(&pod(GATEWAY_POD))));
    let response = gateway
        .send(
            &destination,
            mcp(&get_record(1, "inv-2026-001"), Some(&token)),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["result"]["structuredContent"]["id"], "inv-2026-001");

    // The agent, with the gateway's credential: a valid certificate in the
    // trust domain, so the handshake passes, and the credential is refused
    // because it is bound to another certificate.
    let agent = Client::new(world.source(&world.agent, Some(&pod(AGENT_POD))));
    let response = agent
        .send(
            &destination,
            mcp(&get_record(2, "inv-2026-001"), Some(&token)),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A workload from another trust domain does not get past the handshake.
    let stranger_ca = tatarus_devpki::DevCa::generate(
        &tatarus_core::TrustDomain::parse("other.example").unwrap(),
    )
    .unwrap();
    let issued = stranger_ca
        .issue_workload(
            &tatarus_core::SpiffeId::parse("spiffe://other.example/ns/x/sa/y").unwrap(),
            Some(&pod(AGENT_POD)),
            Duration::from_secs(3_600),
            T0,
        )
        .unwrap();
    let stranger_identity = tatarus_net::WorkloadIdentity::from_pem(
        issued.cert_chain_pem().as_bytes(),
        issued.private_key_pem().as_bytes(),
        world.ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    let stranger = Client::new(tatarus_net::IdentitySource::fixed(
        stranger_identity,
        world.clock.clone(),
    ));
    let refused = stranger
        .send(
            &destination,
            mcp(&get_record(3, "inv-2026-001"), Some(&token)),
            Duration::from_secs(5),
        )
        .await;
    assert!(refused.is_err());

    stop.send(()).ok();
    listener.await.unwrap();
}
