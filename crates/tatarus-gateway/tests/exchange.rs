//! The allowed path through the platform's own Token Service, in process,
//! as the gateway's binary runs it: gate 2 verifies the caller's token and
//! gate 7 exchanges it through `TokenServiceAdapter`, with no stand-in token
//! port. The caller is named by what Envoy forwards of its client
//! certificate under `SANITIZE_SET` with `chain: true` (the leaf in
//! `source.certificate`, the chain in `x-forwarded-client-cert`), which the
//! gateway verifies with `ForwardedChainVerifier` against its own identity
//! source. The catalog, revocation copy, Engine and WAL are scripted, and
//! the Token Service reads every tree as clean.
//!
//! The credential released is the Token Service's child token: addressed to
//! the backend, bound to the gateway's certificate, in the caller's tree,
//! for the caller's pod. A token bound to another certificate than the one
//! forwarded is refused; so is a caller whose certificate is on the
//! gateway's deny list, at `ext_authz` and again at `ext_proc`; what Envoy
//! forwards must name one caller; a credential bound to another
//! certificate than the egress one is not released; and the adapter
//! exchanges a token only for the actor the gates named, pod included.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::let_underscore_must_use
)]

mod support;

use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use support::tokens::TokenWorld;
use support::*;
use tatarus_core::{OperationId, PodUid, Sha256Digest, ToolName, TraceId};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::sha256;
use tatarus_devpki::IssuedIdentity;
use tatarus_envoy::TokenExchangeRequest;
use tatarus_gateway::adapters::caller::ForwardedChainVerifier;
use tatarus_gateway::{
    Admission, Backends, Catalog, CredentialExchange, ExchangeContext, ForwardClientCert,
    GatewaySettings, proto,
};
use tatarus_net::{IdentitySource, PeerIdentity, RevokedSerial};
use tatarus_pep::{Caller, PortFailure, PresentedToken, TokenFacts};
use tatarus_token_service::{Confirmation, MintedToken};

fn der(issued: &IssuedIdentity) -> CertificateDer<'static> {
    CertificateDer::from(issued.certificate_der().to_vec())
}

/// The gateway with the in-process Token Service behind gates 2 and 7.
struct World {
    tokens: TokenWorld,
    /// The working-key certificates the Token Service publishes, which a
    /// backend verifies its tokens against.
    published: Vec<Envelope>,
    /// The caller's certificate: `caller_id()` on `caller_pod()`. The root
    /// token is bound to it.
    caller: IssuedIdentity,
    /// Another certificate of the same workload on the same pod, from the
    /// same authority, which the root token is not bound to.
    sibling: IssuedIdentity,
    /// The gateway's identity source: its listener's identity, and what it
    /// verifies callers against.
    source: Arc<IdentitySource>,
    /// The gateway's verified identity, the forwarder.
    gateway: PeerIdentity,
    /// The caller's root token, addressed to itself.
    root: MintedToken,
    harness: Harness,
}

impl World {
    /// The gateway labelling the credentials it releases for the egress
    /// certificate `egress`: its own, as start-up requires, when `None`.
    async fn start(egress: Option<Sha256Digest>) -> Self {
        let tokens = TokenWorld::new();
        let pki = Arc::new(Pki::new());
        let caller = pki.issue(&caller_id(), Some(&caller_pod()));
        let sibling = pki.issue(&caller_id(), Some(&caller_pod()));
        let own = pki.issue(&gateway_id(), Some(&gateway_pod()));
        let source = pki.source_of(&own);
        let gateway = source.verify_forwarded_peer(&[der(&own)]).unwrap();
        let mut service = tokens.service();
        let published = service.published_working_certificates().to_vec();
        let root = tokens.root(
            &mut service,
            &caller_pod(),
            &sha256(caller.certificate_der()),
        );
        let adapter = Arc::new(tokens.adapter(service, gateway.clone()));
        let scripted = Arc::new(Scripted::default());
        let backends = Backends {
            callers: Arc::new(ForwardedChainVerifier::new(Arc::clone(&source))),
            catalog: scripted.clone(),
            tokens: adapter.clone(),
            revocation: scripted.clone(),
            engine: scripted.clone(),
            intents: scripted,
            exchange: adapter,
            admission: Arc::new(Admission::new(64)),
        };
        let settings = GatewaySettings {
            sender_cnf_thumbprint: egress.unwrap_or(*gateway.certificate_thumbprint()),
            forward_client_cert: ForwardClientCert::SanitizeSet,
            ..settings()
        };
        let harness =
            Harness::start_with_source(backends, settings, pki, Arc::clone(&source)).await;
        Self {
            tokens,
            published,
            caller,
            sibling,
            source,
            gateway,
            root,
            harness,
        }
    }

    /// The check Envoy sends, with the caller's root token, for a caller
    /// whose connection presented `leaf`.
    fn check_from(&self, leaf: &IssuedIdentity) -> proto::CheckRequest {
        let pem = leaf.cert_chain_pem();
        check_request_from(
            Some(&self.root.compact_jws),
            ROUTE,
            pem,
            Some(&xfcc_element(leaf, pem)),
        )
    }

    /// `ext_authz` for `request`: the handle when allowed, the HTTP status
    /// of the denial otherwise.
    async fn authorize(&self, request: &proto::CheckRequest) -> Result<String, i32> {
        let mut envoy = self.harness.envoy().await;
        let (status, response) = check(&mut envoy, request).await;
        assert_eq!(status, Some(0));
        let response = response.unwrap();
        match &response.http_response {
            Some(proto::check_response::HttpResponse::OkResponse(_)) => Ok(handle_of(&response)),
            Some(proto::check_response::HttpResponse::DeniedResponse(denied)) => {
                assert!(response.dynamic_metadata.is_none(), "no handle when denied");
                Err(denied.status.as_ref().map_or(0, |s| s.code))
            }
            None => panic!("no answer: {response:?}"),
        }
    }

    /// `ext_proc` for a `tools/call` under `handle`: the reply to its body.
    async fn decide(&self, handle: &str) -> proto::ProcessingResponse {
        let body = tools_call(25);
        let mut envoy = self.harness.envoy().await;
        let mut stream = ProcStream::open(&mut envoy, None).await;
        stream
            .send(&request_headers(Some(handle), body.len()))
            .await;
        let _ = stream.recv().await.unwrap();
        stream.send(&request_body(&body, true)).await;
        stream.recv().await.unwrap()
    }
}

/// The credential `reply` releases the body with.
fn released_credential(reply: &proto::ProcessingResponse) -> String {
    let common = request_body_reply(reply).unwrap_or_else(|| panic!("released: {reply:?}"));
    assert_eq!(common.status, proto::COMMON_RESPONSE_CONTINUE);
    let mutation = common.header_mutation.as_ref().unwrap();
    let value = std::str::from_utf8(set_header(mutation, "authorization").unwrap()).unwrap();
    value.strip_prefix("Bearer ").unwrap().to_owned()
}

/// The status and reason of the immediate response `reply` refuses with.
fn refusal(reply: &proto::ProcessingResponse) -> (i32, String) {
    let immediate = immediate(reply).unwrap_or_else(|| panic!("refused: {reply:?}"));
    (
        immediate.status.as_ref().map_or(0, |s| s.code),
        immediate.details.clone(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allowed_call_is_released_with_the_token_services_child_token() {
    let world = World::start(None).await;
    let handle = world
        .authorize(&world.check_from(&world.caller))
        .await
        .unwrap();
    let child = released_credential(&world.decide(&handle).await);
    assert_ne!(
        child, world.root.compact_jws,
        "the caller's own token stays"
    );

    // The child verifies as the backend verifies it.
    let verified = world.tokens.verify(&child, &world.published);
    let claims = verified.claims();
    assert_eq!(claims.aud.as_str(), AUDIENCE);
    assert!(claims.scope.names().any(|s| s.as_str() == "payments:write"));
    // Bound to the gateway's certificate, the one Envoy presents upstream.
    assert_eq!(
        claims.cnf,
        Confirmation::SvidThumbprint(*world.gateway.certificate_thumbprint())
    );
    // In the caller's tree, acting for the caller's pod: the workload and
    // the pod instance the gateway verified in the forwarded chain.
    assert_eq!(claims.txn, world.root.claims.txn);
    assert_eq!(claims.sub, world.root.claims.sub);
    assert_eq!(claims.pod_uid, caller_pod());
    assert_eq!(
        claims.act.as_ref().map(|act| act.current()),
        Some(&caller_id())
    );
    world.harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_bound_to_another_certificate_than_the_one_forwarded_is_refused() {
    let world = World::start(None).await;
    // The sibling's chain verifies, and names the same workload and pod,
    // but the token is bound to the caller's certificate: 401
    // `proof_required`, before anything is exchanged.
    assert_eq!(
        world.authorize(&world.check_from(&world.sibling)).await,
        Err(401)
    );
    // The certificate the token is bound to is allowed.
    let handle = world
        .authorize(&world.check_from(&world.caller))
        .await
        .unwrap();
    let _ = released_credential(&world.decide(&handle).await);
    world.harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_certificate_on_the_deny_list_is_refused_at_both_filters() {
    let world = World::start(None).await;
    let request = world.check_from(&world.caller);
    let listed = RevokedSerial::of_certificate(&der(&world.caller)).unwrap();

    // Listed after `ext_authz` allowed: `ext_proc` verifies the chain again
    // and names no caller.
    let handle = world.authorize(&request).await.unwrap();
    world.source.revoked_serials().replace([listed]);
    assert_eq!(
        refusal(&world.decide(&handle).await),
        (401, "unauthenticated".to_owned())
    );
    // And `ext_authz` refuses it outright.
    assert_eq!(world.authorize(&request).await, Err(401));

    // Taken off the list, the caller is allowed again.
    world.source.revoked_serials().replace([]);
    let handle = world.authorize(&request).await.unwrap();
    let _ = released_credential(&world.decide(&handle).await);
    world.harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_envoy_forwards_must_name_one_caller() {
    let world = World::start(None).await;
    let token = Some(world.root.compact_jws.as_str());
    let pem = world.caller.cert_chain_pem();
    assert!(
        world
            .authorize(&world.check_from(&world.caller))
            .await
            .is_ok()
    );

    // No header, though this Envoy sets one on every request.
    let request = check_request_from(token, ROUTE, pem, None);
    assert_eq!(world.authorize(&request).await, Err(401));

    // A header naming the certificate the token is bound to, on a
    // connection whose leaf is another: the header is not the leaf's.
    let request = check_request_from(
        token,
        ROUTE,
        world.sibling.cert_chain_pem(),
        Some(&xfcc_element(&world.caller, pem)),
    );
    assert_eq!(world.authorize(&request).await, Err(401));

    // Envoy names the connection by another SPIFFE ID than the chain's.
    let mut request = world.check_from(&world.caller);
    let source = request
        .attributes
        .as_mut()
        .and_then(|a| a.source.as_mut())
        .unwrap();
    source.principal = envoy_id().as_str().to_owned();
    assert_eq!(world.authorize(&request).await, Err(401));
    world.harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_bound_to_another_certificate_than_the_egress_one_is_not_released() {
    // Envoy would present another certificate upstream than the one the
    // Token Service binds credentials to, the gateway's. Start-up refuses
    // this configuration (`StartupError::Identity`); were it running, the
    // credential is still labelled with the certificate it is bound to, so
    // `tatarus-envoy` refuses to release it.
    let world = World::start(Some(sha256(b"another egress certificate"))).await;
    let handle = world
        .authorize(&world.check_from(&world.caller))
        .await
        .unwrap();
    assert_eq!(
        refusal(&world.decide(&handle).await),
        (403, "policy_error".to_owned())
    );
    world.harness.stop().await;
}

#[test]
fn the_adapter_exchanges_only_for_the_actor_the_gates_named() {
    let tokens = TokenWorld::new();
    let pki = Pki::new();
    let caller = pki.issue(&caller_id(), Some(&caller_pod()));
    let own = pki.issue(&gateway_id(), Some(&gateway_pod()));
    let source = pki.source_of(&own);
    let gateway = source.verify_forwarded_peer(&[der(&own)]).unwrap();
    let actor = source.verify_forwarded_peer(&[der(&caller)]).unwrap();
    let mut service = tokens.service();
    let root = tokens.root(
        &mut service,
        &caller_pod(),
        &sha256(caller.certificate_der()),
    );
    let adapter = tokens.adapter(service, gateway.clone());

    let route = route_facts();
    let tool = Scripted::default()
        .tool(&route, &ToolName::parse(TOOL).unwrap())
        .unwrap();
    let facts = TokenFacts::new(root.claims.txn.clone(), root.claims.sub.clone());
    let operation = OperationId::parse("op-00000000-0000-4000-8000-000000000001").unwrap();
    let target = refund_target();
    let trace = TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
    let exchange = |caller: &Caller, actor: Option<&PeerIdentity>| {
        let request = TokenExchangeRequest {
            operation: &operation,
            target: &target,
            audience: &route.audience,
            caller: Some(caller),
            subject_token: Some(PresentedToken::new(&root.compact_jws)),
            token: Some(&facts),
            sender_cnf_thumbprint: gateway.certificate_thumbprint(),
            hops_left: 2,
            trace_id: &trace,
        };
        adapter.exchange(&ExchangeContext {
            request: &request,
            actor,
            route: &route,
            tool: &tool,
        })
    };
    let workload = |id, instance| Caller::Workload { id, instance };

    // A gate 1 caller that is not the verified actor: no pod, another pod,
    // another workload. And no actor at all.
    let other_pod = PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c99").unwrap();
    for named in [
        workload(caller_id(), None),
        workload(caller_id(), Some(other_pod)),
        workload(envoy_id(), Some(caller_pod())),
    ] {
        assert_eq!(
            exchange(&named, Some(&actor)).err(),
            Some(PortFailure::Malformed),
            "{named:?}"
        );
    }
    let named = workload(caller_id(), Some(caller_pod()));
    assert_eq!(exchange(&named, None).err(), Some(PortFailure::Malformed));

    // The actor the gates named: exchanged, and labelled with the
    // certificate the credential is bound to, the gateway's.
    let credential = exchange(&named, Some(&actor)).unwrap();
    assert_eq!(
        credential.bound_cnf_thumbprint(),
        gateway.certificate_thumbprint()
    );
    assert_eq!(credential.bound_audience(), &route.audience);
    assert_eq!(credential.bound_txn(), Some(&root.claims.txn));
}
