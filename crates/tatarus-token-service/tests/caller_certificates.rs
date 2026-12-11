//! The certificate of the workload an exchange acts for is held to its validity period, whether
//! that workload is the peer of the connection or an actor a forwarding gateway names. The two
//! are different types (`PeerIdentity` and `ForwardedActor`) that the service reads through one
//! view, so a test that covers only one of them would let the other drift.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::time::Duration;

use support::{
    Phase1World, T0, catalog_with_self_grant, forwarded_of, mint_root, name, peer_of, pod, scopes,
    service_root, spiffe, tls_peer,
};
use tatarus_core::UnixMillis;
use tatarus_token_service::{
    Confirmation, ExchangeCaller, ExchangeRequest, MintError, MintedToken, RevocationSet,
};

/// How long the agent's certificate is valid for, from `T0`. The development authority starts it
/// a minute earlier, so it is usable from `T0 - 60 s` to `T0 + 30 s`, both ends included.
const LIFETIME: Duration = Duration::from_secs(30);
const MILLISECOND: Duration = Duration::from_millis(1);

#[derive(Clone, Copy, Debug)]
enum Acting {
    /// The agent connects itself.
    Itself,
    /// A forwarding gateway names the agent, with a chain that proves it.
    Forwarded,
}

/// A root bound to the certificate of `specialist-agent`, exchanged at `now` by that agent in the
/// way `acting` says. Everything else is fresh for each call, so no call depends on another.
fn exchange_at(acting: Acting, now: UnixMillis) -> Result<MintedToken, MintError> {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let doc = catalog_with_self_grant(&world, "specialist-agent", &["a2a:invoke"]);
    svc.update_catalog(world.sign_and_load_catalog(&doc).1)
        .unwrap();
    let revocations = RevocationSet::new();

    let agent = spiffe("finance", "specialist-agent");
    let agent_pod = pod(17);
    let issued = world
        .transport_ca
        .issue_workload(&agent, Some(&agent_pod), LIFETIME, T0)
        .unwrap();
    let peer = peer_of(&world.transport_ca, &issued);
    let forwarded = forwarded_of(&world.transport_ca, &issued, &agent, &agent_pod);
    // The same certificate, read two ways, has the same period.
    assert_eq!(peer.not_before(), forwarded.not_before());
    assert_eq!(peer.not_after(), forwarded.not_after());

    let root = mint_root(
        &mut svc,
        &world,
        service_root(
            &world,
            "specialist-agent",
            &agent_pod,
            Confirmation::SvidThumbprint(*peer.certificate_thumbprint()),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &revocations,
        T0,
    )
    .unwrap();
    let caller = match acting {
        Acting::Itself => ExchangeCaller::Direct(peer),
        Acting::Forwarded => ExchangeCaller::Gateway {
            peer: tls_peer(
                &world.transport_ca,
                &spiffe("tatarus-system", "gateway-egress"),
                &pod(18),
            ),
            actor: forwarded,
        },
    };
    svc.exchange(
        ExchangeRequest {
            approval: None,
            subject_token: root.compact_jws,
            caller,
            target_backend: name("payments-mcp"),
            target_tool: None,
            requested_scopes: scopes(&["payments:refund"]),
            operation_binding: None,
            canonical_request: None,
        },
        &world.roots,
        &revocations,
        now,
    )
}

#[test]
fn a_certificate_that_has_ended_is_not_the_caller_however_the_caller_arrives() {
    let last = T0.plus(LIFETIME);
    for acting in [Acting::Itself, Acting::Forwarded] {
        // Inside its period the agent is served, up to and including the last instant.
        for at in [T0, last] {
            assert!(
                exchange_at(acting, at).is_ok(),
                "{acting:?} was refused at {at:?}"
            );
        }
        // One millisecond later its certificate has ended, and it is refused as that.
        assert_eq!(
            exchange_at(acting, last.plus(MILLISECOND)).unwrap_err(),
            MintError::InvalidParameter("peer certificate is outside its validity period"),
            "{acting:?}"
        );
    }
}
