//! The Envoy adapter's token-exchange port against the real Token Service over mutual TLS.
//!
//! `TokenServicePort` is what `process_ext_proc_request` calls at gate 7. These tests give it the
//! request the request path builds and look at what it asks the service for, what it refuses
//! before asking, how it reads the service's answers, and that the credential it returns says
//! what the service attested and not what the port asked for.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;
#[path = "../../tatarus-extproc/tests/common/mod.rs"]
mod wal;

use std::collections::BTreeSet;
use std::time::Duration;

use http::StatusCode;
use serde_json::{Value, json};
use tatarus_core::{
    ActionClass, ActionClasses, BackendName, Effect, Namespace, OperationId, Reason, ResourceUri,
    ScopeName, Sha256Digest, Subject, ToolName, TraceId,
};
use tatarus_crypto::{b64_encode, sha256};
use tatarus_dispatch_record::IntentFacts;
use tatarus_envoy::{ExchangedCredential, TokenExchangePort, TokenExchangeRequest};
use tatarus_extproc::{
    BindingFault, ExchangeFailure, ExchangeRoutes, FactsSlot, ForwardedActor, TokenServicePort,
};
use tatarus_pep::{Caller, Port, PortFailure, PresentedToken, Target, TargetKind, TokenFacts};
use tatarus_token_api::CallError;
use tatarus_token_api::wire::{EXCHANGE_PATH, ExchangeBody, TokenResponse};
use tatarus_token_service::RevocationSelector;
use tatarus_wal::statement::BundleVersions;
use tokio::runtime::Handle;

use common::*;

const DEADLINE: Duration = Duration::from_secs(5);

fn payments() -> ResourceUri {
    ResourceUri::parse("https://payments.internal/mcp").unwrap()
}

fn tool() -> ToolName {
    ToolName::parse("pay.lookup").unwrap()
}

fn trace() -> TraceId {
    TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap()
}

/// What the Registry says, as the Token Service's own catalog (`catalog_doc`) has it: the payments
/// backend is the one at `payments`, and its tool `pay.lookup` is in the `payments:refund` scope.
#[derive(Clone)]
struct Routes {
    backend: Option<BackendName>,
    scope: Option<ScopeName>,
}

impl Routes {
    fn registered() -> Self {
        Self {
            backend: Some(name("payments-mcp")),
            scope: Some(ScopeName::parse("payments:refund").unwrap()),
        }
    }
}

impl ExchangeRoutes for Routes {
    fn backend_of(&self, audience: &ResourceUri) -> Option<BackendName> {
        (*audience == payments())
            .then(|| self.backend.clone())
            .flatten()
    }

    fn scope_of(&self, _backend: &BackendName, _tool: &ToolName) -> Option<ScopeName> {
        self.scope.clone()
    }
}

/// One call as the request path presents it to the port: owned, so that it can be moved to the
/// thread that may block.
#[derive(Clone)]
struct Call {
    operation: OperationId,
    digest: Sha256Digest,
    target: Target,
    audience: ResourceUri,
    caller: Option<Caller>,
    subject_token: Option<String>,
    token: Option<TokenFacts>,
    sender: Sha256Digest,
}

impl Call {
    fn run(&self, port: &mut TokenServicePort<Routes>) -> Port<ExchangedCredential> {
        let trace = trace();
        let request = TokenExchangeRequest {
            operation: &self.operation,
            request_digest: &self.digest,
            registry_version: 1,
            policy_version: sha256(br#"{"platform":4}"#),
            target: &self.target,
            audience: &self.audience,
            caller: self.caller.as_ref(),
            subject_token: self.subject_token.as_deref().map(PresentedToken::new),
            token: self.token.as_ref(),
            sender_cnf_thumbprint: &self.sender,
            hops_left: 1,
            trace_id: &trace,
        };
        port.exchange(&request)
    }
}

fn operation() -> OperationId {
    OperationId::from_random([0x33; 16])
}

fn read_tool() -> Target {
    Target {
        audience: Some(payments()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        effect: Effect::ReadOnly,
    }
}

/// What the Engine left for the call: the tree, the subject, the agent, and where it goes.
fn intent_facts(world_root: &TokenResponse, agent: &common::Workload) -> IntentFacts {
    IntentFacts {
        txn: world_root.txn.clone(),
        sub: Subject::Service(spiffe("finance", "scheduler")),
        actor: agent.id.clone(),
        backend: name("payments-mcp"),
        tool: tool(),
        target: payments(),
        idempotency_key_digest: None,
        tool_pin: sha256(b"pin"),
        registry_version: 1,
        task_grant: None,
        policy_bundle_versions: BundleVersions::new(
            std::iter::once((Namespace::parse("platform").unwrap(), 4)).collect(),
        )
        .unwrap(),
        revocation_seq: 1,
        call_deadline: T0.plus(Duration::from_secs(60)),
        approval_h: None,
    }
}

// Exercise the real recorder. Fabricating a slot with matching operation
// and payload is insufficient to authorise even a read.
async fn recorded(
    root: &TokenResponse,
    agent: &common::Workload,
    call: &Call,
    endpoint: Option<std::sync::Arc<tatarus_tokend::TokenEndpoint>>,
) -> FactsSlot {
    use tatarus_dispatch_record::{DispatchRecorder, RecorderConfig};
    use tatarus_envoy::{DispatchIntentPort, DispatchIntentRequest};
    use tatarus_extproc::WalIntentPort;
    let mut facts = intent_facts(root, agent);
    facts.call_deadline = T0.plus(Duration::from_secs(30));
    let call = call.clone();
    let runtime = Handle::current();
    tokio::task::spawn_blocking(move || {
        let pki = wal::Pki::new_at(tatarus_core::KeyCustody::Hardware, T0);
        let node = pki.node_with_window(&wal::engine(), T0.minus(wal::HOUR), T0.plus(wal::HOUR));
        let replicas = wal::Replicas::new(vec![wal::Mode::Ack; 3]);
        let recorder = DispatchRecorder::new(
            replicas.client(2, DEADLINE),
            pki.signer_at(&node, T0),
            std::sync::Arc::new(tatarus_core::ManualClock::new(T0)),
            RecorderConfig::default(),
        );
        let slot = FactsSlot::new();
        slot.put_bound(operation(), facts, &call.target, b"the bytes that are sent")
            .unwrap();
        let mut port = WalIntentPort::new(recorder, runtime, DEADLINE, slot.clone());
        port.record_intent(&DispatchIntentRequest {
            operation: &call.operation,
            request_digest: &call.digest,
            registry_version: 1,
            policy_version: sha256(br#"{"platform":4}"#),
            target: &call.target,
            audience: &call.audience,
            caller: call.caller.as_ref(),
            token: call.token.as_ref(),
            trace_id: &trace(),
        })
        .unwrap();
        if let Some(endpoint) = endpoint {
            let mut feed =
                tatarus_token_service::IntentFeed::new((*pki.roots).clone(), wal::writers());
            let report = endpoint
                .apply_intent_page(&mut feed, replicas.quorum_page(0), T0)
                .unwrap();
            assert_eq!(report.intents_stored, 1);
        }
        slot
    })
    .await
    .unwrap()
}

/// A call from the specialist, forwarded by the egress gateway, holding a root token that is
/// bound to the specialist's own certificate: the first hop, the one a gateway can vouch for.
struct Setup {
    world: World,
    root: TokenResponse,
    call: Call,
    slot: FactsSlot,
}

impl Setup {
    async fn new() -> Self {
        Self::in_world(World::start().await).await
    }

    async fn in_world(world: World) -> Self {
        let root = world.self_root().await;
        let call = Call {
            operation: operation(),
            digest: sha256(b"the bytes that are sent"),
            target: read_tool(),
            audience: payments(),
            caller: Some(Caller::Workload {
                id: world.specialist.id.clone(),
                instance: Some(world.specialist.pod.clone()),
            }),
            subject_token: Some(root.access_token.clone()),
            token: Some(TokenFacts::new(
                root.txn.clone(),
                Subject::Service(spiffe("finance", "scheduler")),
            )),
            sender: world.egress.thumbprint,
        };
        let slot = recorded(
            &root,
            &world.specialist,
            &call,
            Some(world.harness.endpoint.clone()),
        )
        .await;
        Self {
            world,
            root,
            call,
            slot,
        }
    }

    fn actor(&self) -> ForwardedActor {
        ForwardedActor::new(
            self.world.specialist.id.clone(),
            self.world.specialist.pod.clone(),
            [self.world.specialist.leaf_der.clone()],
        )
        .unwrap()
    }

    /// A port for this call, whose Token Service client is the gateway's and whose server is at
    /// `address` with the service's identity.
    fn port(
        &self,
        client: tatarus_token_api::TokenServiceClient,
        routes: Routes,
    ) -> TokenServicePort<Routes> {
        TokenServicePort::new(
            client,
            routes,
            Handle::current(),
            DEADLINE,
            self.slot.clone(),
            self.actor(),
        )
    }

    /// The port against the real endpoint, as the egress gateway.
    fn real_port(&self) -> TokenServicePort<Routes> {
        self.port(
            self.world.harness.token_client(&self.world.egress),
            Routes::registered(),
        )
    }
}

/// Runs the port on a thread that may block, as the request path does.
async fn exchange(
    mut port: TokenServicePort<Routes>,
    call: Call,
) -> (Port<ExchangedCredential>, Option<ExchangeFailure>) {
    tokio::task::spawn_blocking(move || {
        let result = call.run(&mut port);
        (result, port.take_failure())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn a_credential_says_what_the_service_attested() {
    let setup = Setup::new().await;

    let (result, failure) = exchange(setup.real_port(), setup.call.clone()).await;

    let credential = result.unwrap();
    assert!(failure.is_none());
    assert_eq!(credential.bound_audience(), &payments());
    assert_eq!(credential.bound_txn(), Some(&setup.root.txn));
    assert_eq!(
        credential.bound_cnf_thumbprint(),
        &setup.world.egress.thumbprint,
        "a call forwarded by the gateway carries a token bound to the gateway's certificate"
    );
    let header = credential.expose_header_value();
    assert!(header.starts_with("Bearer "), "{header}");
    assert_eq!(header["Bearer ".len()..].split('.').count(), 3);
    // The exchange was minted and recorded: the root's record and this one.
    assert_eq!(setup.world.harness.records().len(), 2);
    // The credential does not print its token.
    assert!(!format!("{credential:?}").contains(&header["Bearer ".len()..]));
}

#[tokio::test]
async fn the_port_asks_for_the_backend_the_tool_and_the_scope_the_registry_gives() {
    let setup = Setup::new().await;
    let scripted = setup
        .world
        .harness
        .scripted(Canned::json(
            StatusCode::FORBIDDEN,
            serde_json::to_vec(&tatarus_core::Refusal::new(
                Reason::RouteForbidden,
                tatarus_core::Stage::Admit,
            ))
            .unwrap(),
        ))
        .await;
    let client = tatarus_token_api::TokenServiceClient::new(
        setup.world.egress.client.clone(),
        scripted.address.clone(),
        setup.world.harness.server_id.clone(),
    );

    let (result, failure) =
        exchange(setup.port(client, Routes::registered()), setup.call.clone()).await;

    assert_eq!(result.unwrap_err(), PortFailure::Malformed);
    assert!(matches!(
        failure,
        Some(ExchangeFailure::Service(CallError::Refused(_)))
    ));
    let seen = scripted.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, EXCHANGE_PATH);
    let asked: ExchangeBody = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(
        asked.audience,
        name("payments-mcp"),
        "the Registry's name, not the URI"
    );
    assert_eq!(asked.tool, Some(tool()));
    assert_eq!(
        asked.scope,
        BTreeSet::from([ScopeName::parse("payments:refund").unwrap()])
    );
    assert_eq!(asked.subject_token, setup.root.access_token);
    let operation = asked.operation.unwrap();
    assert_eq!(operation.operation_id, setup.call.operation);
    assert_eq!(operation.request_digest, setup.call.digest);
    assert!(operation.intent_digest.is_some());
    assert_eq!(asked.canonical_request, None);
    let actor = asked.actor.unwrap();
    assert_eq!(actor.spiffe_id, setup.world.specialist.id);
    assert_eq!(actor.pod_uid, setup.world.specialist.pod);
    assert_eq!(
        actor.certificate_chain,
        vec![b64_encode(&setup.world.specialist.leaf_der)],
        "the agent's own certificate, which is what proves the agent"
    );
    assert!(actor.proof.is_none());
}

#[tokio::test]
async fn a_refusal_of_the_service_is_a_refusal_here_and_an_outage_is_told_as_one() {
    // A revoked subject: a denial.
    let setup = Setup::new().await;
    setup
        .world
        .harness
        .revoke(RevocationSelector::Subject(Subject::Service(spiffe(
            "finance",
            "scheduler",
        ))));
    let (result, failure) = exchange(setup.real_port(), setup.call.clone()).await;
    assert_eq!(result.unwrap_err(), PortFailure::Malformed);
    let Some(ExchangeFailure::Service(CallError::Refused(refusal))) = failure else {
        panic!("{failure:?}");
    };
    assert_eq!(refusal.reason, Reason::Revoked);

    // A revocation list that is not current: an outage, which may be retried.
    let setup = Setup::new().await;
    setup.world.harness.set_fresh(false);
    let (result, failure) = exchange(setup.real_port(), setup.call.clone()).await;
    assert_eq!(result.unwrap_err(), PortFailure::Unavailable);
    let Some(ExchangeFailure::Service(CallError::Refused(refusal))) = failure else {
        panic!("{failure:?}");
    };
    assert_eq!(refusal.reason, Reason::StaleFreshness);

    // A mint that cannot be made durable: the token is withheld.
    let setup = Setup::new().await;
    setup
        .world
        .harness
        .log
        .refuse
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (result, failure) = exchange(setup.real_port(), setup.call.clone()).await;
    assert_eq!(result.unwrap_err(), PortFailure::Unavailable);
    let Some(ExchangeFailure::Service(CallError::Refused(refusal))) = failure else {
        panic!("{failure:?}");
    };
    assert_eq!(refusal.reason, Reason::RecordUnavailable);
}

#[tokio::test]
async fn a_gateway_the_catalog_does_not_know_gets_nothing() {
    let setup = Setup::new().await;
    // The same call, from a workload that is not on the forwarding allowlist.
    let port = setup.port(
        setup.world.harness.token_client(&setup.world.stranger),
        Routes::registered(),
    );

    let (result, failure) = exchange(port, setup.call.clone()).await;

    assert_eq!(result.unwrap_err(), PortFailure::Malformed);
    let Some(ExchangeFailure::Service(CallError::Refused(refusal))) = failure else {
        panic!("{failure:?}");
    };
    assert_eq!(refusal.reason, Reason::RouteForbidden);
    assert_eq!(
        setup.world.harness.records().len(),
        1,
        "only the root was minted"
    );
}

// ---- What the port refuses to ask ------------------------------------------------------------

/// A scripted service that no refusal here should reach, and the port that talks to it.
async fn silent(setup: &Setup, routes: Routes) -> (Scripted, TokenServicePort<Routes>) {
    let scripted = setup
        .world
        .harness
        .scripted(Canned::json(StatusCode::OK, b"{}".to_vec()))
        .await;
    let client = tatarus_token_api::TokenServiceClient::new(
        setup.world.egress.client.clone(),
        scripted.address.clone(),
        setup.world.harness.server_id.clone(),
    );
    let port = setup.port(client, routes);
    (scripted, port)
}

/// How a case changes the call a test starts from.
type Change = Box<dyn Fn(&Setup, &mut Call)>;

/// One call the port must refuse, and how it must say so.
struct Case {
    label: &'static str,
    change: Change,
    routes: Routes,
    expected: fn(&ExchangeFailure) -> bool,
}

fn case(
    label: &'static str,
    change: Change,
    routes: Routes,
    expected: fn(&ExchangeFailure) -> bool,
) -> Case {
    Case {
        label,
        change,
        routes,
        expected,
    }
}

#[tokio::test]
async fn a_call_the_port_cannot_stand_behind_is_refused_before_the_service_is_asked() {
    let other_agent = |setup: &Setup| Caller::Workload {
        id: setup.world.stranger.id.clone(),
        instance: Some(setup.world.stranger.pod.clone()),
    };
    let cases: Vec<Case> = vec![
        case(
            "no token to exchange",
            Box::new(|_, call| call.subject_token = None),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::NoSubjectToken),
        ),
        case(
            "no verified facts of the token",
            Box::new(|_, call| call.token = None),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::NoSubjectToken),
        ),
        case(
            "a caller that is another agent than the one the chain proves",
            Box::new(move |setup, call| call.caller = Some(other_agent(setup))),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::ActorMismatch),
        ),
        case(
            "a caller on another pod than the chain's",
            Box::new(|setup, call| {
                call.caller = Some(Caller::Workload {
                    id: setup.world.specialist.id.clone(),
                    instance: Some(pod(99)),
                });
            }),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::ActorMismatch),
        ),
        case(
            "a caller with no pod",
            Box::new(|setup, call| {
                call.caller = Some(Caller::Workload {
                    id: setup.world.specialist.id.clone(),
                    instance: None,
                });
            }),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::ActorMismatch),
        ),
        case(
            "an edge user, who holds no delegation token to exchange",
            Box::new(|_, call| {
                call.caller = Some(Caller::EdgeUser {
                    subject: Subject::Service(spiffe("finance", "scheduler")),
                });
            }),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::ActorMismatch),
        ),
        case(
            "a call with no caller",
            Box::new(|_, call| call.caller = None),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::ActorMismatch),
        ),
        case(
            "the right operation but different bytes",
            Box::new(|_, call| call.digest = sha256(b"not the approved bytes")),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::FactsMismatch),
        ),
        case(
            "a different subject under the same transaction",
            Box::new(|_, call| {
                call.token.as_mut().unwrap().subject = Subject::Service(spiffe("finance", "other"));
            }),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::FactsMismatch),
        ),
        case(
            "an audience the Engine's facts do not name",
            Box::new(|_, call| {
                call.audience = ResourceUri::parse("https://elsewhere.internal/mcp").unwrap();
            }),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::FactsMismatch),
        ),
        case(
            "a backend the Registry does not bind to that audience",
            Box::new(|_, _| {}),
            Routes {
                backend: Some(name("some-other-backend")),
                scope: Some(ScopeName::parse("payments:refund").unwrap()),
            },
            |f| matches!(f, ExchangeFailure::FactsMismatch),
        ),
        case(
            "an audience that is no backend the service exchanges for",
            Box::new(|_, _| {}),
            Routes {
                backend: None,
                scope: Some(ScopeName::parse("payments:refund").unwrap()),
            },
            |f| matches!(f, ExchangeFailure::NotExchangeable),
        ),
        case(
            "a tool that has no scope in force",
            Box::new(|_, _| {}),
            Routes {
                backend: Some(name("payments-mcp")),
                scope: None,
            },
            |f| matches!(f, ExchangeFailure::NotExchangeable),
        ),
        case(
            "a call to an agent, which is a delegation",
            Box::new(|_, call| call.target.kind = TargetKind::Agent),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::NotExchangeable),
        ),
        case(
            "a call to a model route",
            Box::new(|_, call| call.target.kind = TargetKind::Model),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::NotExchangeable),
        ),
        case(
            "a high-impact call, whose exchange needs bytes the port is not given",
            Box::new(|_, call| {
                call.target.classes =
                    ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction]));
            }),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::HighImpactNotServed),
        ),
        case(
            "a call whose class is not recorded, which the Registry reads as the most dangerous",
            Box::new(|_, call| call.target.classes = ActionClasses::from_recorded(None)),
            Routes::registered(),
            |f| matches!(f, ExchangeFailure::HighImpactNotServed),
        ),
    ];

    for Case {
        label,
        change,
        routes,
        expected: is_expected,
    } in cases
    {
        let setup = Setup::new().await;
        let (scripted, port) = silent(&setup, routes).await;
        let mut call = setup.call.clone();
        change(&setup, &mut call);

        let (result, failure) = exchange(port, call).await;

        assert_eq!(result.unwrap_err(), PortFailure::Malformed, "{label}");
        let failure = failure.unwrap_or_else(|| panic!("{label}: no failure kept"));
        assert!(is_expected(&failure), "{label}: {failure:?}");
        assert_eq!(scripted.requests(), 0, "{label}: the service was asked");
    }
}

#[tokio::test]
async fn a_different_quorum_record_for_the_same_operation_cannot_release_a_mint() {
    let mut setup =
        Setup::in_world(World::start_with_timeout(Duration::from_millis(500)).await).await;
    // A second recorder has its own signing key. Only the first record has
    // been verified on the issuer's receipt feed, despite identical call facts.
    setup.slot = recorded(&setup.root, &setup.world.specialist, &setup.call, None).await;
    let (result, failure) = exchange(setup.real_port(), setup.call.clone()).await;
    assert!(result.is_err());
    assert!(matches!(failure, Some(ExchangeFailure::Service(_))));
    assert_eq!(
        setup.world.harness.records().len(),
        1,
        "only the root was minted"
    );
}

#[tokio::test]
async fn an_unrecorded_decision_never_reaches_the_exchange_endpoint() {
    let mut setup = Setup::new().await;
    setup.slot = FactsSlot::new();
    setup
        .slot
        .put_bound(
            operation(),
            intent_facts(&setup.root, &setup.world.specialist),
            &setup.call.target,
            b"the bytes that are sent",
        )
        .unwrap();
    let (scripted, port) = silent(&setup, Routes::registered()).await;
    let (result, failure) = exchange(port, setup.call.clone()).await;
    assert_eq!(scripted.requests(), 0);
    assert_eq!(result.unwrap_err(), PortFailure::Malformed);
    assert!(matches!(failure, Some(ExchangeFailure::NoFacts)));
}

#[tokio::test]
async fn facts_that_are_missing_or_for_another_operation_are_not_used() {
    // Another operation's facts.
    let setup = Setup::new().await;
    let (scripted, port) = silent(&setup, Routes::registered()).await;
    let mut call = setup.call.clone();
    call.operation = OperationId::from_random([0x44; 16]);
    let (result, failure) = exchange(port, call).await;
    assert_eq!(result.unwrap_err(), PortFailure::Malformed);
    assert!(
        matches!(failure, Some(ExchangeFailure::NoFacts)),
        "{failure:?}"
    );
    assert_eq!(scripted.requests(), 0);

    // No facts at all: the Engine's port left none.
    let setup = Setup::new().await;
    let empty = FactsSlot::new();
    let scripted = setup
        .world
        .harness
        .scripted(Canned::json(StatusCode::OK, b"{}".to_vec()))
        .await;
    let client = tatarus_token_api::TokenServiceClient::new(
        setup.world.egress.client.clone(),
        scripted.address.clone(),
        setup.world.harness.server_id.clone(),
    );
    let port = TokenServicePort::new(
        client,
        Routes::registered(),
        Handle::current(),
        DEADLINE,
        empty,
        setup.actor(),
    );
    let (result, failure) = exchange(port, setup.call.clone()).await;
    assert_eq!(result.unwrap_err(), PortFailure::Malformed);
    assert!(
        matches!(failure, Some(ExchangeFailure::NoFacts)),
        "{failure:?}"
    );
    assert_eq!(scripted.requests(), 0);
}

#[tokio::test]
async fn two_ports_racing_for_one_recorded_call_get_one_mint() {
    let setup = Setup::new().await;
    assert_eq!(setup.world.harness.records().len(), 1);
    let (first, second) = tokio::join!(
        exchange(setup.real_port(), setup.call.clone()),
        exchange(setup.real_port(), setup.call.clone()),
    );
    let (winner, refused) = if first.0.is_ok() {
        (first, second)
    } else {
        (second, first)
    };
    assert!(winner.0.is_ok());
    assert_eq!(refused.0.unwrap_err(), PortFailure::Malformed);
    assert!(matches!(refused.1, Some(ExchangeFailure::NoFacts)));
    assert_eq!(setup.world.harness.records().len(), 2);
    // Reusing the consumed slot cannot create another credential.
    assert!(
        setup
            .slot
            .put_bound(
                operation(),
                intent_facts(&setup.root, &setup.world.specialist),
                &setup.call.target,
                b"the bytes that are sent"
            )
            .is_err()
    );
}

#[tokio::test]
async fn a_port_serves_one_call_and_asks_the_service_once() {
    let setup = Setup::new().await;
    let call = setup.call.clone();
    let mut port = setup.real_port();

    let (first, second) = tokio::task::spawn_blocking(move || {
        let first = call.run(&mut port);
        let second = call.run(&mut port);
        (first.map(|_| ()), (second.map(|_| ()), port.take_failure()))
    })
    .await
    .unwrap();

    assert!(first.is_ok());
    assert_eq!(second.0.unwrap_err(), PortFailure::Malformed);
    assert!(matches!(second.1, Some(ExchangeFailure::SecondAttempt)));
    assert_eq!(
        setup.world.harness.records().len(),
        2,
        "the second request was not sent: the root and one exchange were recorded"
    );
}

// ---- A service whose answer is not the one asked for ----------------------------------------

/// The answer the real service gives to this call, as JSON a test can change member by member.
async fn real_answer(setup: &Setup) -> Value {
    let (status, body) = setup
        .world
        .harness
        .post(
            &setup.world.egress,
            EXCHANGE_PATH,
            &ExchangeBody {
                actor: Some(setup.world.actor_for(&setup.world.specialist)),
                subject_token: setup.root.access_token.clone(),
                ..exchange_body(setup.root.access_token.clone(), None)
            },
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn a_token_for_another_audience_tree_or_key_is_not_a_credential() {
    let setup = Setup::new().await;
    let real = real_answer(&setup).await;
    let scripted = setup
        .world
        .harness
        .scripted(Canned::json(StatusCode::OK, Vec::new()))
        .await;
    let client = || {
        tatarus_token_api::TokenServiceClient::new(
            setup.world.egress.client.clone(),
            scripted.address.clone(),
            setup.world.harness.server_id.clone(),
        )
    };
    let with = |change: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        let mut answer = real.clone();
        change(answer.as_object_mut().unwrap());
        serde_json::to_vec(&answer).unwrap()
    };
    let other_tree = {
        let tree: TokenResponse = serde_json::from_value(real.clone()).unwrap();
        let mut bytes = serde_json::to_value(&tree.txn)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        // Another tree of the same length: flip the last character.
        let last = bytes.pop().unwrap();
        bytes.push(if last == '0' { '1' } else { '0' });
        bytes
    };
    let digest = sha256(b"another key");
    let cases: Vec<(&str, Vec<u8>, BindingFault)> = vec![
        (
            "another audience",
            with(&|m| {
                m.insert("audience".into(), json!("https://elsewhere.internal/mcp"));
            }),
            BindingFault::Audience,
        ),
        (
            "another tree",
            with(&|m| {
                m.insert("txn".into(), json!(other_tree));
            }),
            BindingFault::Tree,
        ),
        (
            "another key",
            with(&|m| {
                m.insert(
                    "cnf".into(),
                    serde_json::to_value(tatarus_token_api::wire::ConfirmationBody::X5tS256(
                        digest,
                    ))
                    .unwrap(),
                );
            }),
            BindingFault::Key,
        ),
        (
            "a key of a kind the gateway does not present",
            with(&|m| {
                m.insert(
                    "cnf".into(),
                    serde_json::to_value(tatarus_token_api::wire::ConfirmationBody::Jkt(
                        setup.world.egress.thumbprint,
                    ))
                    .unwrap(),
                );
            }),
            BindingFault::Key,
        ),
    ];

    // The control: the unaltered answer, from a service that is scripted to give it, is a
    // credential. Each case below then differs from it in the one member it names.
    scripted.say(Canned::json(
        StatusCode::OK,
        serde_json::to_vec(&real).unwrap(),
    ));
    // The facts slot is drawn once per call, so each call gets a fresh one.
    {
        let slot = recorded(&setup.root, &setup.world.specialist, &setup.call, None).await;
        let port = TokenServicePort::new(
            client(),
            Routes::registered(),
            Handle::current(),
            DEADLINE,
            slot,
            setup.actor(),
        );
        let (result, failure) = exchange(port, setup.call.clone()).await;
        assert!(result.is_ok(), "the control was refused: {failure:?}");
    }
    for (label, body, expected) in cases {
        scripted.say(Canned::json(StatusCode::OK, body));
        let slot = recorded(&setup.root, &setup.world.specialist, &setup.call, None).await;
        let port = TokenServicePort::new(
            client(),
            Routes::registered(),
            Handle::current(),
            DEADLINE,
            slot,
            setup.actor(),
        );
        let (result, failure) = exchange(port, setup.call.clone()).await;
        assert_eq!(result.unwrap_err(), PortFailure::Malformed, "{label}");
        assert!(
            matches!(&failure, Some(ExchangeFailure::Binding(fault)) if *fault == expected),
            "{label}: {failure:?}"
        );
    }
}

#[tokio::test]
async fn a_service_that_does_not_answer_in_time_is_a_dependency_that_did_not_answer() {
    let setup = Setup::new().await;
    let scripted = setup
        .world
        .harness
        .scripted(Canned {
            delay: Duration::from_secs(10),
            ..Canned::json(StatusCode::OK, b"{}".to_vec())
        })
        .await;
    let client = tatarus_token_api::TokenServiceClient::new(
        setup.world.egress.client.clone(),
        scripted.address.clone(),
        setup.world.harness.server_id.clone(),
    );
    let port = TokenServicePort::new(
        client,
        Routes::registered(),
        Handle::current(),
        Duration::from_millis(300),
        setup.slot.clone(),
        setup.actor(),
    );
    let started = std::time::Instant::now();

    let (result, failure) = exchange(port, setup.call.clone()).await;

    assert_eq!(result.unwrap_err(), PortFailure::Unavailable);
    assert!(
        matches!(
            failure,
            Some(ExchangeFailure::Service(CallError::Unknown(_)))
        ),
        "{failure:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the call was bounded by its own deadline, not by the service's patience: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_port_called_on_the_thread_its_call_needs_fails_closed() {
    // A current-thread runtime has one thread. A request path that blocks it leaves the call no
    // thread to run on, and the port must end its wait and refuse, not wait for ever and not
    // return a token it never got.
    let setup = Setup::new().await;
    let mut port = TokenServicePort::new(
        setup.world.harness.token_client(&setup.world.egress),
        Routes::registered(),
        Handle::current(),
        Duration::from_millis(200),
        setup.slot.clone(),
        setup.actor(),
    );

    let result = setup.call.run(&mut port);

    assert_eq!(result.unwrap_err(), PortFailure::DeadlineExceeded);
    assert!(matches!(
        port.take_failure(),
        Some(ExchangeFailure::NoAnswer)
    ));
}
