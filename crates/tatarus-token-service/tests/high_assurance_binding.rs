//! `T-015`: a forwarded high-assurance exchange ([`ExchangeCaller::GatewayWithProof`], ADR 0006)
//! mints only what the request the acting agent signed asks for.
//!
//! The agent's proof binds the target, the method, the body and the token it presented. The
//! gateway that forwards it names the tool, the scopes and, for a high-impact call, the
//! operation and its request digest. The signed body decides the rule they are held to:
//!
//! - A request read as MCP must be one `tools/call` in the canonical form the gateway sends,
//!   and the exchange names its tool. No other method read as MCP is minted on; `tasks/` is
//!   not read as MCP (known limit TS9).
//! - Any other request (A2A, REST, a body that is not JSON) names no tool. The exchange names
//!   none either, unless it names an operation: it then names the tool of the operation's
//!   attested dispatch intent. That tool is the enforcement point's word, not the agent's.
//!
//! Either way the exchange asks for one scope, and an operation's digest is that of the signed
//! bytes. So a compromised gateway cannot turn an agent's proof for one call into authority for
//! more scopes or for an operation on another request, nor, on MCP, for another tool. It still
//! chooses the one scope among the agent's grants at the signed target (known limit TS6).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Method;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use support::wal::{attested_intent, engine, intent};
use support::{Phase1World, T0, cnf_for, name, pod, scopes, spiffe, tls_peer};
use tatarus_core::limits::size::{LLM_MEDIA_REQUEST_MAX, MCP_REQUEST_MAX};
use tatarus_core::{
    Jti, ManualClock, OperationId, ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject,
    ToolName, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_exchange_proof::{
    ExchangeRequest as ProofExchangeRequest, ReplayError, ReplayStore, sign as sign_exchange_proof,
};
use tatarus_net::{IdentitySource, PeerIdentity, WorkloadIdentity};
use tatarus_token::{IntentField, MintError as CoreMintError};
use tatarus_token_service::{
    ActorChain, Confirmation, ExchangeCaller, ExchangeRequest, ForwardedProof, IntentRegistration,
    MintError, MintedToken, RenewalRequest, RevocationSelector, RevocationSet, RootMintRequest,
    TokenService,
};
use tatarus_wal::statement::DispatchIntent;

/// The MCP tool server, a tool of it that a gateway would want, and the scope that covers it.
const PAYMENTS: &str = "payments-mcp";
const REFUND: &str = "refund.create";
const REFUND_SCOPE: &str = "payments:refund";
/// Another tool of `payments-mcp`, covered by another scope the agent also holds there.
const BALANCE: &str = "balance.read";
const READ_SCOPE: &str = "payments:read";
/// An agent the specialist calls over A2A.
const SUB_SPECIALIST: &str = "sub-specialist";
const INVOKE_SCOPE: &str = "a2a:invoke";
/// A REST backend, granted to the agent with two scopes. The catalog records no protocol, so
/// only the body says that a request to it is not MCP.
const BILLING: &str = "billing-api";
const CHARGE_SCOPE: &str = "billing:charge";
const INVOICE_SCOPE: &str = "billing:invoice";

/// An A2A JSON-RPC `message/send` the specialist signs for `sub-specialist`. A2A names no tool.
const A2A_SEND: &[u8] = br#"{"id":"m-1","jsonrpc":"2.0","method":"message/send","params":{"message":{"messageId":"msg-1","parts":[{"kind":"text","text":"reconcile ord-1"}],"role":"user"}}}"#;
/// A REST request for `billing-api`: JSON, but not JSON-RPC.
const CHARGE_JSON: &[u8] = br#"{"amount":100,"to":"acct-7"}"#;
/// The same request as a form, which is not JSON.
const CHARGE_FORM: &[u8] = b"amount=100&to=acct-7";

fn tool(name: &str) -> ToolName {
    ToolName::parse(name).unwrap()
}

fn payments_uri() -> ResourceUri {
    ResourceUri::parse("https://payments.internal/mcp").unwrap()
}

fn sub_specialist_uri() -> ResourceUri {
    ResourceUri::parse("https://sub-specialist.internal/a2a").unwrap()
}

fn billing_uri() -> ResourceUri {
    ResourceUri::parse("https://billing.internal/v1/charges").unwrap()
}

/// A `tools/call` of `name` in the form the gateway sends it: RFC 8785 canonical JSON, as
/// `tatarus-mcp` rebuilds a legacy request.
fn call(name: &str) -> Vec<u8> {
    format!(
        r#"{{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"order":"ord-1"}},"name":"{name}"}}}}"#
    )
    .into_bytes()
}

/// A `tools/call` with id 1 whose `params` are spelled `params`.
fn call_with(params: &str) -> Vec<u8> {
    format!(r#"{{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{params}}}"#).into_bytes()
}

/// `body` as the gateway would send it: the canonical bytes of the value it reads as.
fn canonical(body: &[u8]) -> Vec<u8> {
    let value = tatarus_canon::parse(body, &tatarus_canon::Limits::DEFAULT).unwrap();
    tatarus_canon::to_canonical_bytes(&value)
}

fn mismatch(field: IntentField) -> MintError {
    MintError::CoreMint(CoreMintError::IntentMismatch(field))
}

fn scope_of(minted: &MintedToken) -> BTreeSet<ScopeName> {
    minted.claims.scope.names().cloned().collect()
}

/// The start of `body`, for a failure message.
fn shown(body: &[u8]) -> String {
    String::from_utf8_lossy(body).chars().take(160).collect()
}

/// The Token Service's replay authority: each proof nonce is accepted once.
#[derive(Default)]
struct Nonces(Mutex<BTreeSet<(SpiffeId, Jti)>>);

impl ReplayStore for Nonces {
    fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        _expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        if self
            .0
            .lock()
            .unwrap()
            .insert((actor.clone(), nonce.clone()))
        {
            Ok(())
        } else {
            Err(ReplayError::AlreadyUsed)
        }
    }
}

/// A root that the specialist holds itself, as the entry agent of its tree.
fn own_root(
    svc: &mut TokenService,
    world: &Phase1World,
    actor: &PeerIdentity,
    high_assurance: bool,
) -> MintedToken {
    let specialist = name("specialist-agent");
    svc.mint_root(
        RootMintRequest {
            edge_caller: world.edge_spiffe.clone(),
            client_id: "ha-gateway-client".to_owned(),
            sub: Subject::Service(spiffe("finance", "scheduler")),
            session_started_at: None,
            session_ends_at: None,
            entry_agent: specialist.clone(),
            agent_pod_uid: actor.pod_uid().unwrap().clone(),
            agent_cnf: Confirmation::SvidThumbprint(*actor.certificate_thumbprint()),
            target_backend: specialist,
            target_tool: None,
            requested_scopes: scopes(&[INVOKE_SCOPE]),
            requested_hops: Some(2),
            requested_tree_ttl: None,
            high_assurance,
            advisory_label: None,
            operation_binding: None,
        },
        &world.roots,
        &RevocationSet::new(),
        T0,
    )
    .unwrap()
}

/// The specialist agent behind the egress gateway. It holds the root of a high-assurance tree
/// it entered itself, and is granted both scopes of `payments-mcp`, both of `billing-api`, and
/// `a2a:invoke` at `sub-specialist`.
struct Forwarded {
    world: Phase1World,
    svc: TokenService,
    /// The agent's SVID, which its proofs carry, and the key of that SVID.
    leaf: CertificateDer<'static>,
    key: SigningKey,
    /// The agent as its connection to the gateway shows it.
    actor: PeerIdentity,
    /// The gateway that forwards for the agent, and that the minted token is bound to.
    gateway: PeerIdentity,
    /// The Token Service's own identity, under whose trust bundle the agent's SVID verifies.
    identity: Arc<IdentitySource>,
    nonces: Nonces,
    revocations: RevocationSet,
    /// The root of the agent's high-assurance tree.
    root: MintedToken,
}

impl Forwarded {
    fn new() -> Self {
        let world = Phase1World::new();
        let mut svc = world.new_service();
        let specialist = name("specialist-agent");
        let payments = name(PAYMENTS);
        let mut doc = world.default_catalog_doc();
        doc.version = doc.version.checked_add(1).unwrap();
        let payments_entry = doc
            .backends
            .iter_mut()
            .find(|backend| backend.name == payments)
            .unwrap();
        payments_entry.supported_scopes = scopes(&[REFUND_SCOPE, READ_SCOPE]);
        let mut billing = payments_entry.clone();
        billing.name = name(BILLING);
        billing.spiffe_id = spiffe("finance", BILLING);
        billing.resource_uri = billing_uri();
        billing.supported_scopes = scopes(&[CHARGE_SCOPE, INVOICE_SCOPE]);
        doc.backends.push(billing);
        let entry = doc
            .agents
            .iter_mut()
            .find(|agent| agent.name == specialist)
            .unwrap();
        entry
            .allowed_targets
            .insert(payments, scopes(&[REFUND_SCOPE, READ_SCOPE]));
        entry
            .allowed_targets
            .insert(name(BILLING), scopes(&[CHARGE_SCOPE, INVOICE_SCOPE]));
        // A root may be addressed to the agent itself, so that the agent holds it.
        entry
            .allowed_targets
            .insert(specialist, scopes(&[INVOKE_SCOPE]));
        svc.update_catalog(world.sign_and_load_catalog(&doc).1)
            .unwrap();

        let actor_id = spiffe("finance", "specialist-agent");
        let actor_pod = pod(81);
        let issued = world
            .transport_ca
            .issue_workload(&actor_id, Some(&actor_pod), Duration::from_secs(3_600), T0)
            .unwrap();
        let leaf = CertificateDer::from(issued.certificate_der().to_vec());
        let pkcs8 =
            PrivatePkcs8KeyDer::from_pem_slice(issued.private_key_pem().as_bytes()).unwrap();
        let key =
            SigningKey::from_pkcs8(SignatureAlgorithm::Es256, pkcs8.secret_pkcs8_der()).unwrap();
        let actor = tls_peer(&world.transport_ca, &actor_id, &actor_pod);
        let gateway = tls_peer(
            &world.transport_ca,
            &spiffe("tatarus-system", "gateway-egress"),
            &pod(82),
        );

        let server = world
            .transport_ca
            .issue_workload(
                &world.token_svc_spiffe,
                None,
                Duration::from_secs(3_600),
                T0,
            )
            .unwrap();
        let identity = IdentitySource::fixed(
            WorkloadIdentity::from_pem(
                server.cert_chain_pem().as_bytes(),
                server.private_key_pem().as_bytes(),
                world.transport_ca.bundle_pem().as_bytes(),
            )
            .unwrap(),
            Arc::new(ManualClock::new(T0)),
        );

        let root = own_root(&mut svc, &world, &actor, true);
        Self {
            world,
            svc,
            leaf,
            key,
            actor,
            gateway,
            identity,
            nonces: Nonces::default(),
            revocations: RevocationSet::new(),
            root,
        }
    }

    /// A root the agent holds itself, in an ordinary tree.
    fn ordinary_root(&mut self) -> MintedToken {
        own_root(&mut self.svc, &self.world, &self.actor, false)
    }

    /// A root the planner was given to call the specialist: an ordinary tree in which the
    /// specialist is a delegate, so the root carries `act` and default mode is closed to it.
    fn delegated_root(&mut self) -> MintedToken {
        let root = self
            .svc
            .mint_root(
                RootMintRequest {
                    edge_caller: self.world.edge_spiffe.clone(),
                    client_id: "planner-client".to_owned(),
                    sub: Subject::Service(spiffe("finance", "scheduler")),
                    session_started_at: None,
                    session_ends_at: None,
                    entry_agent: name("planner-agent"),
                    agent_pod_uid: pod(41),
                    agent_cnf: cnf_for(b"planner-pod-41"),
                    target_backend: name("specialist-agent"),
                    target_tool: None,
                    requested_scopes: scopes(&[INVOKE_SCOPE]),
                    requested_hops: Some(2),
                    requested_tree_ttl: None,
                    high_assurance: false,
                    advisory_label: None,
                    operation_binding: None,
                },
                &self.world.roots,
                &self.revocations,
                T0,
            )
            .unwrap();
        assert!(root.claims.act.is_some(), "a delegated root carries act");
        root
    }

    /// What the gateway sends for `body`, which the agent has just signed for `payments-mcp`
    /// with its root: the agent's proof, and the gateway's own choice of `tool`, `scope` and
    /// `operation`.
    fn request(
        &self,
        body: &[u8],
        tool_named: Option<&str>,
        scope: &[&str],
        operation: Option<(OperationId, Sha256Digest)>,
    ) -> ExchangeRequest {
        self.request_to(&self.root, PAYMENTS, body, tool_named, scope, operation)
    }

    /// [`Forwarded::request`], for a body the agent signed with `subject` for `target`.
    fn request_to(
        &self,
        subject: &MintedToken,
        target: &str,
        body: &[u8],
        tool_named: Option<&str>,
        scope: &[&str],
        operation: Option<(OperationId, Sha256Digest)>,
    ) -> ExchangeRequest {
        let uri = self.svc.catalog().resolve_target(&name(target)).unwrap().2;
        let signed =
            ProofExchangeRequest::new(&uri, &Method::POST, body, &subject.compact_jws).unwrap();
        let compact_proof = sign_exchange_proof(&self.key, &self.leaf, &signed, T0).unwrap();
        ExchangeRequest {
            subject_token: subject.compact_jws.clone(),
            caller: ExchangeCaller::GatewayWithProof {
                peer: self.gateway.clone(),
                actor: self.actor.clone(),
                proof: ForwardedProof {
                    chain: vec![self.leaf.clone()],
                    compact_proof,
                    method: Method::POST,
                    body: body.to_vec(),
                },
            },
            target_backend: name(target),
            target_tool: tool_named.map(tool),
            requested_scopes: scopes(scope),
            operation_binding: operation,
        }
    }

    /// The same exchange in default mode: the gateway vouches for the agent, with no proof.
    fn vouched(
        &self,
        subject: &MintedToken,
        target: &str,
        tool_named: Option<&str>,
        scope: &[&str],
        operation: Option<(OperationId, Sha256Digest)>,
    ) -> ExchangeRequest {
        ExchangeRequest {
            subject_token: subject.compact_jws.clone(),
            caller: ExchangeCaller::Gateway {
                peer: self.gateway.clone(),
                actor: self.actor.clone(),
            },
            target_backend: name(target),
            target_tool: tool_named.map(tool),
            requested_scopes: scopes(scope),
            operation_binding: operation,
        }
    }

    fn exchange(&mut self, request: ExchangeRequest) -> Result<MintedToken, MintError> {
        self.svc.exchange_with_proof(
            request,
            &self.world.roots,
            &self.revocations,
            &self.identity,
            &self.nonces,
            T0,
        )
    }

    fn exchange_without_proof(
        &mut self,
        request: ExchangeRequest,
    ) -> Result<MintedToken, MintError> {
        self.svc
            .exchange(request, &self.world.roots, &self.revocations, T0)
    }

    /// Gives the service the dispatch intent of operation `n`, as the gateway's node audit key
    /// signed it: a high-impact call by the agent, in the root's tree, to `tool_name` of
    /// `payments-mcp`, whose request has the digest `request`.
    fn record_intent(&mut self, n: u8, tool_name: &str, request: Sha256Digest) -> OperationId {
        self.record_intent_at(n, (PAYMENTS, payments_uri()), tool_name, request)
    }

    /// [`Forwarded::record_intent`], for a call to `tool_name` of the backend `at` names.
    fn record_intent_at(
        &mut self,
        n: u8,
        at: (&str, ResourceUri),
        tool_name: &str,
        request: Sha256Digest,
    ) -> OperationId {
        let root = self.root.clone();
        self.record_intent_in(&root, n, at, tool_name, request)
    }

    /// [`Forwarded::record_intent_at`], for a call in the tree of `subject`.
    fn record_intent_in(
        &mut self,
        subject: &MintedToken,
        n: u8,
        (backend, target): (&str, ResourceUri),
        tool_name: &str,
        request: Sha256Digest,
    ) -> OperationId {
        let statement = DispatchIntent {
            txn: subject.claims.txn.clone(),
            sub: subject.claims.sub.clone(),
            actor: spiffe("finance", "specialist-agent"),
            backend: name(backend),
            tool: tool(tool_name),
            target,
            request_digest: request,
            ..intent(&engine(), n, T0)
        };
        let operation = statement.operation_id.clone();
        assert_eq!(
            self.svc
                .register_durable_intent(&attested_intent(&self.world, statement), T0),
            Ok(IntentRegistration::Stored)
        );
        operation
    }

    /// Each body, signed by the agent for `payments-mcp` and forwarded by a gateway that names
    /// `named` and asks for the refund scope, with what the service answered when that was not
    /// `expected`.
    fn unexpected(
        &mut self,
        bodies: &[Vec<u8>],
        named: Option<&str>,
        expected: &MintError,
    ) -> Vec<String> {
        bodies
            .iter()
            .filter_map(|body| {
                let request = self.request(body, named, &[REFUND_SCOPE], None);
                let answer = self.exchange(request).map(|minted| scope_of(&minted));
                (answer.as_ref().err() != Some(expected))
                    .then(|| format!("{} (named {named:?}) => {answer:?}", shown(body)))
            })
            .collect()
    }

    /// [`Forwarded::unexpected`], for a gateway that names the refund tool and an operation
    /// whose attested intent is for that tool of `payments-mcp` and for the signed bytes, so
    /// that the intent check would pass. The intents are operations `first`, `first + 1` and
    /// so on.
    fn unexpected_with_operation(
        &mut self,
        bodies: &[Vec<u8>],
        first: u8,
        expected: &MintError,
    ) -> Vec<String> {
        let mut unexpected = Vec::new();
        let mut n = first;
        for body in bodies {
            let digest = sha256(body);
            let operation = self.record_intent(n, REFUND, digest);
            let request = self.request(
                body,
                Some(REFUND),
                &[REFUND_SCOPE],
                Some((operation, digest)),
            );
            let answer = self.exchange(request).map(|minted| scope_of(&minted));
            if answer.as_ref().err() != Some(expected) {
                unexpected.push(format!("{} (operation {n}) => {answer:?}", shown(body)));
            }
            n = n.checked_add(1).unwrap();
        }
        unexpected
    }
}

/// Bodies the service reads as MCP, though none is one `tools/call` as the gateway sends it. A
/// member name is read up to a NUL and without regard to ASCII case. Its value is read up to a
/// NUL, trimmed of white space and without regard to ASCII case, for a method in an MCP
/// namespace and for `initialize` and `ping` alike. `jsonrpc` and `id` are not needed, and
/// each item of a batch at the top level is read.
fn read_as_mcp() -> Vec<Vec<u8>> {
    vec![
        br#"{"METHOD":"tools/call","id":1,"jsonrpc":"2.0","params":{"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method\u0000":"tools/call","params":{"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"TOOLS/CALL","params":{"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"Ping"}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call\u0000","params":{"name":"refund.create"}}"#.to_vec(),
        // The two MCP methods outside a namespace are read up to a NUL as well.
        br#"{"id":1,"jsonrpc":"2.0","method":"initialize\u0000x","params":{}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"ping\u0000"}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":" tools/call\n","params":{"name":"refund.create"}}"#.to_vec(),
        br#"{"method":"tools/call","params":{"name":"refund.create"}}"#.to_vec(),
        br#"[{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"name":"refund.create"}}]"#.to_vec(),
        br#"[1,{"id":"m-1","jsonrpc":"2.0","method":"message/send"},{"method":"tools/call"}]"#.to_vec(),
        // An A2A method, and beside it a member that a case-blind reader takes for `method`.
        br#"{"Method":"tools/call","id":1,"jsonrpc":"2.0","method":"message/send","params":{"name":"refund.create"}}"#.to_vec(),
    ]
}

// The MCP rule.

/// The case `phase1_attack_matrix` used to pass: a `tools/call` that names no tool, on which
/// the gateway asked for the refund scope, naming no tool or one of its own choosing.
#[test]
fn a_tools_call_that_names_no_tool_grants_none() {
    let mut rig = Forwarded::new();
    let bare = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#;
    for named in [None, Some(REFUND)] {
        let request = rig.request(bare, named, &[REFUND_SCOPE], None);
        assert_eq!(
            rig.exchange(request).err(),
            Some(MintError::SignedRequestNotToolCall),
            "gateway named {named:?}"
        );
    }
}

/// A token names no method, so a token minted on a signed `tools/list` would serve every tool
/// its scope covers. A signed MCP request other than one `tools/call` is refused, whether or
/// not the gateway names a tool.
#[test]
fn a_signed_tools_list_to_an_mcp_backend_is_refused() {
    let mut rig = Forwarded::new();
    let list = br#"{"id":1,"jsonrpc":"2.0","method":"tools/list","params":{}}"#;
    assert_eq!(canonical(list), list);
    for named in [None, Some(REFUND)] {
        let request = rig.request(list, named, &[REFUND_SCOPE], None);
        assert_eq!(
            rig.exchange(request).err(),
            Some(MintError::SignedRequestNotToolCall),
            "gateway named {named:?}"
        );
    }
}

/// Every MCP method that `tatarus-mcp` mediates is read as MCP, and so is every other it
/// refuses outside `tasks/` (see `an_a2a_task_request_is_held_to_the_rule_for_other_requests`).
/// Only `tools/call` is minted on: not `tools/list`, and not `initialize`, which the gateway
/// rebuilds with its own client info and no capabilities. Each body names the refund tool in
/// `params`, which a lenient tool server might act on.
#[test]
fn every_mcp_method_but_tools_call_is_refused() {
    let methods = [
        "initialize",
        "ping",
        "notifications/initialized",
        "notifications/cancelled",
        "server/discover",
        "tools/list",
        "resources/list",
        "resources/read",
        "prompts/get",
        "sampling/createMessage",
        "roots/list",
        "elicitation/create",
        "logging/setLevel",
        "completion/complete",
        "subscriptions/listen",
        "events/poll",
    ];
    let bodies: Vec<Vec<u8>> = methods
        .iter()
        .map(|method| {
            format!(
                r#"{{"id":1,"jsonrpc":"2.0","method":"{method}","params":{{"name":"refund.create"}}}}"#
            )
            .into_bytes()
        })
        .collect();
    let mut rig = Forwarded::new();
    for named in [None, Some(REFUND)] {
        let unexpected = rig.unexpected(&bodies, named, &MintError::SignedRequestNotToolCall);
        assert!(unexpected.is_empty(), "{unexpected:#?}");
    }
}

/// A body the service reads as MCP ([`read_as_mcp`]) is held to the MCP rule, so a gateway
/// cannot have it minted under the rule for other requests.
#[test]
fn a_request_read_as_mcp_is_held_to_the_mcp_rule() {
    let bodies = read_as_mcp();
    let mut rig = Forwarded::new();
    for named in [None, Some(REFUND)] {
        let unexpected = rig.unexpected(&bodies, named, &MintError::SignedRequestNotToolCall);
        assert!(unexpected.is_empty(), "{unexpected:#?}");
    }
}

/// An operation does not take a body read as MCP out of the MCP rule. The gateway names the
/// tool and an operation whose attested intent is for that tool and for exactly the signed
/// bytes, as the rule for other requests would accept: a body read as MCP that is not one
/// `tools/call` as the gateway sends it is refused all the same.
#[test]
fn a_request_read_as_mcp_is_held_to_the_mcp_rule_with_an_operation() {
    let mut bodies = read_as_mcp();
    bodies.extend([
        // Another MCP method.
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/list","params":{"arguments":{},"name":"refund.create"}}"#
            .to_vec(),
        // A `tools/call` spelled otherwise than the gateway sends it.
        br#"{"params":{"arguments":{},"name":"refund.create"},"method":"tools/call","jsonrpc":"2.0","id":1}"#
            .to_vec(),
        // `tools/call`s with a member the gateway does not send.
        call_with(r#"{"arguments":{},"name":"refund.create","tool":"refund.create"}"#),
        call_with(r#"{"arguments":{},"inputResponses":{},"name":"refund.create"}"#),
    ]);
    let mut rig = Forwarded::new();
    let unexpected =
        rig.unexpected_with_operation(&bodies, 20, &MintError::SignedRequestNotToolCall);
    assert!(unexpected.is_empty(), "{unexpected:#?}");
}

/// The tool is the one the agent signed. The gateway can neither leave it out, so that the
/// token is checked against no tool, nor name another.
#[test]
fn the_gateway_cannot_name_another_tool_than_the_agent_signed() {
    let mut rig = Forwarded::new();
    for named in [None, Some(REFUND)] {
        let request = rig.request(&call(BALANCE), named, &[READ_SCOPE], None);
        assert_eq!(
            rig.exchange(request.clone()).err(),
            Some(MintError::ToolNotSigned {
                signed: tool(BALANCE)
            }),
            "gateway named {named:?}"
        );
        // The refusal came after the proof was spent, so the proof cannot be tried again.
        let corrected = ExchangeRequest {
            target_tool: Some(tool(BALANCE)),
            ..request
        };
        assert!(
            matches!(
                rig.exchange(corrected),
                Err(MintError::InvalidActorProof(_))
            ),
            "gateway named {named:?}"
        );
    }
}

/// The tool the gateway names is compared with the signed one exactly. A name that differs in
/// case only is another tool, and a tool revocation names one exact tool (`REV-019`), so a
/// comparison without regard to case would mint past a revocation of the signed tool.
#[test]
fn the_named_tool_must_match_the_signed_one_exactly() {
    let mut rig = Forwarded::new();
    rig.revocations.insert(RevocationSelector::Tool {
        backend: name(PAYMENTS),
        tool: tool(REFUND),
    });
    for named in [
        "Refund.Create",
        "REFUND.CREATE",
        "refund.create.",
        "refund.creat",
    ] {
        let request = rig.request(&call(REFUND), Some(named), &[REFUND_SCOPE], None);
        assert_eq!(
            rig.exchange(request).err(),
            Some(MintError::ToolNotSigned {
                signed: tool(REFUND)
            }),
            "gateway named {named}"
        );
    }
}

/// A tool revocation is checked against the tool the exchange names (`REV-019`). A gateway that
/// could name another tool than the agent signed would mint past the revocation, with or
/// without an operation whose attested intent names that other tool.
#[test]
fn a_revoked_tool_the_agent_signed_is_not_minted_under_another_name() {
    let mut rig = Forwarded::new();
    rig.revocations.insert(RevocationSelector::Tool {
        backend: name(PAYMENTS),
        tool: tool(REFUND),
    });
    let dodged = rig.request(&call(REFUND), Some(BALANCE), &[REFUND_SCOPE], None);
    assert_eq!(
        rig.exchange(dodged).err(),
        Some(MintError::ToolNotSigned {
            signed: tool(REFUND)
        })
    );
    // The gateway attests an intent for the other tool and for the bytes the agent signed.
    let digest = sha256(&call(REFUND));
    let operation = rig.record_intent(5, BALANCE, digest);
    let attested = rig.request(
        &call(REFUND),
        Some(BALANCE),
        &[REFUND_SCOPE],
        Some((operation, digest)),
    );
    assert_eq!(
        rig.exchange(attested).err(),
        Some(MintError::ToolNotSigned {
            signed: tool(REFUND)
        })
    );
    let named = rig.request(&call(REFUND), Some(REFUND), &[REFUND_SCOPE], None);
    assert_eq!(
        rig.exchange(named).err(),
        Some(MintError::Revoked {
            kind: "tool",
            advisory: false
        })
    );
}

/// A tool is in exactly one scope of its backend, so one signed call needs one scope. A gateway
/// cannot gather every scope the agent holds at the target on the strength of one call.
#[test]
fn one_signed_tool_call_gets_one_scope() {
    let mut rig = Forwarded::new();
    let both = rig.request(
        &call(REFUND),
        Some(REFUND),
        &[REFUND_SCOPE, READ_SCOPE],
        None,
    );
    assert_eq!(
        rig.exchange(both).err(),
        Some(MintError::ScopesBeyondSignedCall)
    );
    // A scope the agent is not granted at the target is refused, as before.
    let ungranted = rig.request(&call(REFUND), Some(REFUND), &["ledger:read"], None);
    assert!(matches!(
        rig.exchange(ungranted),
        Err(MintError::UnauthorizedScopes { .. })
    ));
}

/// Known limit (`T-015`, TS6): the entry file does not say which scope covers which tool, so the
/// one scope asked for is held to the agent's grant at the target, not to the tool it signed. A
/// gateway forwarding a signed `balance.read` can ask for the refund scope. Closing this needs
/// the tool's scope in the entry file.
#[test]
fn known_limit_the_one_scope_is_not_checked_against_the_signed_tool() {
    let mut rig = Forwarded::new();
    let request = rig.request(&call(BALANCE), Some(BALANCE), &[REFUND_SCOPE], None);
    let minted = rig.exchange(request).unwrap();
    assert_eq!(scope_of(&minted), scopes(&[REFUND_SCOPE]));
}

/// An operation's request digest is computed by the service from the bytes the agent signed,
/// as the dispatch recorder computes the intent's: the SHA-256 of the request that is sent.
#[test]
fn an_operation_digest_other_than_the_signed_requests_is_refused() {
    let mut rig = Forwarded::new();
    let body = call(REFUND);
    let other = sha256(&call(BALANCE));
    // The gateway recorded an intent for another request, and names that request's digest.
    let operation = rig.record_intent(1, REFUND, other);
    let named_other = rig.request(
        &body,
        Some(REFUND),
        &[REFUND_SCOPE],
        Some((operation.clone(), other)),
    );
    assert_eq!(
        rig.exchange(named_other).err(),
        Some(MintError::RequestDigestNotSigned(operation.clone()))
    );
    // Naming the digest of the signed request does not help: the intent is for another.
    let named_signed = rig.request(
        &body,
        Some(REFUND),
        &[REFUND_SCOPE],
        Some((operation, sha256(&body))),
    );
    assert_eq!(
        rig.exchange(named_signed).err(),
        Some(mismatch(IntentField::Request))
    );
}

/// The intent of the operation names the tool the agent signed, whatever the gateway names.
#[test]
fn an_intent_for_another_tool_than_the_agent_signed_is_refused() {
    let mut rig = Forwarded::new();
    let body = call(REFUND);
    let digest = sha256(&body);
    let operation = rig.record_intent(2, BALANCE, digest);
    // The gateway names the intent's tool, which the agent did not sign.
    let intent_tool = rig.request(
        &body,
        Some(BALANCE),
        &[READ_SCOPE],
        Some((operation.clone(), digest)),
    );
    assert_eq!(
        rig.exchange(intent_tool).err(),
        Some(MintError::ToolNotSigned {
            signed: tool(REFUND)
        })
    );
    // The gateway names the signed tool, which the intent is not for.
    let signed_tool = rig.request(
        &body,
        Some(REFUND),
        &[REFUND_SCOPE],
        Some((operation, digest)),
    );
    assert_eq!(
        rig.exchange(signed_tool).err(),
        Some(mismatch(IntentField::Target))
    );
}

/// The intent of the operation is for the target the agent signed. The gateway can neither
/// move the exchange to the intent's backend, which the proof does not name, nor use an intent
/// for another backend at the signed one.
#[test]
fn an_intent_for_another_target_than_the_agent_signed_is_refused() {
    let mut rig = Forwarded::new();
    let body = call(REFUND);
    let digest = sha256(&body);
    let ledger = ResourceUri::parse("https://ledger.internal/mcp").unwrap();
    let operation = rig.record_intent_at(4, ("ledger-mcp", ledger), REFUND, digest);
    let mut moved = rig.request(
        &body,
        Some(REFUND),
        &[REFUND_SCOPE],
        Some((operation.clone(), digest)),
    );
    moved.target_backend = name("ledger-mcp");
    assert!(matches!(
        rig.exchange(moved),
        Err(MintError::InvalidActorProof(_))
    ));
    let signed_target = rig.request(
        &body,
        Some(REFUND),
        &[REFUND_SCOPE],
        Some((operation, digest)),
    );
    assert_eq!(
        rig.exchange(signed_target).err(),
        Some(mismatch(IntentField::Target))
    );
}

/// The agent signs the bytes the gateway sends: the canonical form of the request it rebuilt
/// (`tatarus-mcp` `forward_tools_call`). Every other spelling of a `tools/call` is refused,
/// even one that every JSON reader decodes alike, so one request has one digest and no spelling
/// on which readers could differ is read. The canonical form of each is minted.
#[test]
fn a_tools_call_spelled_otherwise_than_the_gateway_sends_it_is_refused() {
    let spellings: Vec<Vec<u8>> = vec![
        // White space, and members out of order.
        br#"{ "id": 7, "jsonrpc": "2.0", "method": "tools/call", "params": { "arguments": { "order": "ord-1" }, "name": "refund.create" } }"#.to_vec(),
        br#"{"params":{"arguments":{},"name":"refund.create"},"method":"tools/call","jsonrpc":"2.0","id":1}"#.to_vec(),
        // Escapes in a member name, in the tool name and in the method.
        call_with(r#"{"arguments":{},"n\u0061me":"refund.create"}"#),
        call_with(r#"{"arguments":{},"name":"refund\u002ecreate"}"#),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools\/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        // An integer id written as `1.0`, `-0` or `1e0`.
        br#"{"id":1.0,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":-0,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1e0,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
    ];
    let mut rig = Forwarded::new();
    for spelled in spellings {
        let sent = canonical(&spelled);
        assert_ne!(sent, spelled);
        for named in [None, Some(REFUND)] {
            let request = rig.request(&spelled, named, &[REFUND_SCOPE], None);
            assert_eq!(
                rig.exchange(request).err(),
                Some(MintError::SignedRequestNotToolCall),
                "{} (named {named:?})",
                shown(&spelled)
            );
        }
        // An operation does not help. Bound to the digest of the signed spelling, it is refused
        // by the MCP rule. Bound to that of the canonical one, it is refused first, since that
        // is not the digest of the signed bytes.
        let operation = OperationId::from_random([7; 16]);
        for (digest, refusal) in [
            (sha256(&spelled), MintError::SignedRequestNotToolCall),
            (
                sha256(&sent),
                MintError::RequestDigestNotSigned(operation.clone()),
            ),
        ] {
            let request = rig.request(
                &spelled,
                Some(REFUND),
                &[REFUND_SCOPE],
                Some((operation.clone(), digest)),
            );
            assert_eq!(
                rig.exchange(request).err(),
                Some(refusal),
                "{}",
                shown(&spelled)
            );
        }
        let request = rig.request(&sent, Some(REFUND), &[REFUND_SCOPE], None);
        assert!(rig.exchange(request).is_ok(), "{}", shown(&sent));
    }
}

/// An MCP request that is not one `tools/call` naming one tool names none, so nothing is
/// minted on it: a batch, another method, another version, a notification, an id that is not
/// one, a `tools/call` without a usable `params.name`, and members beside the envelope.
#[test]
fn an_mcp_request_that_is_not_one_tools_call_names_no_tool() {
    let bodies: Vec<Vec<u8>> = vec![
        br#"[{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}]"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call"}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"name":"refund.create"}}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":"refund.create"}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":7}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":["refund.create"]}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/list","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"initialize","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"Tools/Call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"1.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":null,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1.5,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"},"result":{}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"},"tool":"refund.create"}"#.to_vec(),
    ];
    let mut rig = Forwarded::new();
    for named in [None, Some(REFUND)] {
        let unexpected = rig.unexpected(&bodies, named, &MintError::SignedRequestNotToolCall);
        assert!(unexpected.is_empty(), "{unexpected:#?}");
    }
}

/// `params` holds only the members the gateway writes in a `tools/call` (`forward_tools_call`):
/// `name`, and `arguments` and `_meta` as objects. A string id is at most 256 bytes
/// (`RequestId`). Each body here is canonical, and is refused all the same: no member that a
/// reader of C strings or of look-alike letters could take for `name` is passed over.
#[test]
fn a_tools_call_the_gateway_reader_refuses_is_refused() {
    let long_id = format!(
        r#"{{"id":"{}","jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{}},"name":"refund.create"}}}}"#,
        "x".repeat(257)
    );
    let bodies: Vec<Vec<u8>> = vec![
        // A member that a reader of C strings takes for `name`, and one spelled with a
        // look-alike letter (CYRILLIC SMALL LETTER IE, U+0435).
        call_with(r#"{"arguments":{},"name":"refund.create","name\u0000":"balance.read"}"#),
        call_with("{\"arguments\":{},\"name\":\"refund.create\",\"nam\u{0435}\":\"balance.read\"}"),
        // Members the gateway does not send, which `parse_tools_call` does not read either.
        call_with(r#"{"arguments":{},"name":"refund.create","tool":"balance.read"}"#),
        call_with(r#"{"arguments":{},"name":"refund.create","task":{"ttl":1}}"#),
        call_with(r#"{"arguments":{},"name":"refund.create","requestState":"s-1"}"#),
        // Members of another type than it writes.
        call_with(r#"{"arguments":"balance.read","name":"refund.create"}"#),
        call_with(r#"{"arguments":null,"name":"refund.create"}"#),
        call_with(r#"{"_meta":5,"arguments":{},"name":"refund.create"}"#),
        call_with(r#"{"_meta":[],"arguments":{},"name":"refund.create"}"#),
        // A string id longer than 256 bytes.
        long_id.into_bytes(),
    ];
    for body in &bodies {
        assert_eq!(&canonical(body), body, "{}", shown(body));
    }
    let mut rig = Forwarded::new();
    for named in [None, Some(REFUND)] {
        let unexpected = rig.unexpected(&bodies, named, &MintError::SignedRequestNotToolCall);
        assert!(unexpected.is_empty(), "{unexpected:#?}");
    }
}

/// `inputResponses` is the client's answer to the gateway's own approval prompt, which
/// `parse_tools_call` reads (`parse_continuation`). The gateway never sends it on
/// (`forward_tools_call`), so a signed `tools/call` that carries it is not the request the
/// gateway sends, and nothing is minted on it: whatever the exchange names, and with an
/// operation whose intent is for exactly the signed bytes.
#[test]
fn a_tools_call_carrying_input_responses_is_refused() {
    let bodies: Vec<Vec<u8>> = vec![
        call_with(r#"{"arguments":{},"inputResponses":{},"name":"refund.create"}"#),
        call_with(r#"{"arguments":{},"inputResponses":[],"name":"refund.create"}"#),
        br#"{"id":"r-1","jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"progressToken":1},"arguments":{},"inputResponses":{"approval-1":{"action":"accept"}},"name":"refund.create"}}"#.to_vec(),
    ];
    for body in &bodies {
        assert_eq!(&canonical(body), body, "{}", shown(body));
    }
    let mut rig = Forwarded::new();
    for named in [None, Some(REFUND)] {
        let unexpected = rig.unexpected(&bodies, named, &MintError::SignedRequestNotToolCall);
        assert!(unexpected.is_empty(), "{unexpected:#?}");
    }
    let unexpected =
        rig.unexpected_with_operation(&bodies, 40, &MintError::SignedRequestNotToolCall);
    assert!(unexpected.is_empty(), "{unexpected:#?}");
}

/// The gateway always writes `arguments`, empty when the client sent none (`forward_tools_call`),
/// so a signed `tools/call` without it is not the request the gateway sends. Nothing is minted on
/// it, whatever the exchange names, and with an operation whose intent is for exactly the signed
/// bytes. The same calls with `"arguments":{}` are minted.
#[test]
fn a_tools_call_without_arguments_is_refused() {
    let bodies: Vec<Vec<u8>> = vec![
        call_with(r#"{"name":"refund.create"}"#),
        call_with(r#"{"_meta":{"progressToken":1},"name":"refund.create"}"#),
        br#"{"id":"r-1","jsonrpc":"2.0","method":"tools/call","params":{"name":"refund.create"}}"#
            .to_vec(),
    ];
    for body in &bodies {
        assert_eq!(&canonical(body), body, "{}", shown(body));
    }
    let mut rig = Forwarded::new();
    for named in [None, Some(REFUND)] {
        let unexpected = rig.unexpected(&bodies, named, &MintError::SignedRequestNotToolCall);
        assert!(unexpected.is_empty(), "{unexpected:#?}");
    }
    let unexpected =
        rig.unexpected_with_operation(&bodies, 50, &MintError::SignedRequestNotToolCall);
    assert!(unexpected.is_empty(), "{unexpected:#?}");
    for sent in [
        call_with(r#"{"arguments":{},"name":"refund.create"}"#),
        call_with(r#"{"_meta":{"progressToken":1},"arguments":{},"name":"refund.create"}"#),
        br#"{"id":"r-1","jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#
            .to_vec(),
    ] {
        assert_eq!(canonical(&sent), sent, "{}", shown(&sent));
        let request = rig.request(&sent, Some(REFUND), &[REFUND_SCOPE], None);
        assert!(rig.exchange(request).is_ok(), "{}", shown(&sent));
    }
}

/// The members the gateway writes in a `tools/call` (`forward_tools_call`: `name`, `arguments`
/// and, in the modern era, `_meta`), and ids at the edges of what `RequestId` accepts, are
/// minted on.
#[test]
fn a_tools_call_with_every_member_the_gateway_sends_is_minted() {
    let bodies: Vec<Vec<u8>> = vec![
        br#"{"id":"r-1","jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"progressToken":1},"arguments":{},"name":"refund.create"}}"#.to_vec(),
        format!(
            r#"{{"id":"{}","jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{}},"name":"refund.create"}}}}"#,
            "x".repeat(256)
        )
        .into_bytes(),
        br#"{"id":-9007199254740991,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":9007199254740991,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
    ];
    let mut rig = Forwarded::new();
    for body in &bodies {
        assert_eq!(&canonical(body), body, "{}", shown(body));
        let request = rig.request(body, Some(REFUND), &[REFUND_SCOPE], None);
        let answer = rig.exchange(request).map(|minted| scope_of(&minted));
        assert_eq!(answer, Ok(scopes(&[REFUND_SCOPE])), "{}", shown(body));
    }
}

/// A body that parses as strict JSON, and that two readers could read as two different calls,
/// names no tool: members in another case, one beside another that differs in case only, two
/// requests in a batch, tool names outside the alphabet, and envelope values that only a
/// lenient reader takes for the real ones.
#[test]
fn a_body_two_readers_could_read_as_two_calls_is_refused() {
    let bodies: Vec<Vec<u8>> = vec![
        br#"{"ID":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"JSONRPC":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","METHOD":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","PARAMS":{"name":"refund.create"}}"#.to_vec(),
        call_with(r#"{"arguments":{},"name":"balance.read","Name":"refund.create"}"#),
        call_with(r#"{"NAME":"refund.create","arguments":{},"name":"balance.read"}"#),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"balance.read"},"Params":{"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","Method":"tools/call","method":"tools/list","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"[{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"balance.read"}},{"id":2,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}]"#.to_vec(),
        // Tool names outside the alphabet: NUL, a look-alike, full-width, a space, too long.
        call_with(r#"{"arguments":{},"name":"refund.create\u0000"}"#),
        call_with("{\"arguments\":{},\"name\":\"refund.creat\u{0435}\"}"),
        call_with("{\"arguments\":{},\"name\":\"\u{FF52}efund.create\"}"),
        call_with(r#"{"arguments":{},"name":"refund.create "}"#),
        call_with(&format!(r#"{{"arguments":{{}},"name":"{}"}}"#, "a".repeat(129))),
        // `params` of another type.
        call_with(r#"["refund.create"]"#),
        call_with("null"),
        // A method or version that only a lenient reader takes for `tools/call` or "2.0".
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call\u0000","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":" tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":2.0,"method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0 ","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        // Ids no reader agrees on.
        br#"{"id":1e300,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":true,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
        br#"{"id":{},"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"refund.create"}}"#.to_vec(),
    ];
    let mut rig = Forwarded::new();
    for named in [None, Some(REFUND)] {
        let unexpected = rig.unexpected(&bodies, named, &MintError::SignedRequestNotToolCall);
        assert!(unexpected.is_empty(), "{unexpected:#?}");
    }
}

/// A body that is not strict JSON is not read as MCP, so it names no tool, and a gateway that
/// names one is refused. `tatarus-canon` refuses every text on which JSON readers are known to
/// differ: duplicate members, plain or escaped, at any depth; a second value after the first;
/// a byte order mark; lone surrogates; an integer no double holds; other encodings; comments
/// and trailing commas.
#[test]
fn a_body_that_is_not_strict_json_names_no_tool() {
    let call_bytes = call(REFUND);
    let utf16: Vec<u8> = String::from_utf8(call_bytes.clone())
        .unwrap()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut bad_utf8 = call_bytes.clone();
    bad_utf8.splice(60..60, [0xC3, 0x28]);
    let bodies: Vec<Vec<u8>> = vec![
        call_with(r#"{"name":"balance.read","name":"refund.create"}"#),
        call_with(r#"{"name":"balance.read","n\u0061me":"refund.create"}"#),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"name":"balance.read"},"params":{"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/list","method":"tools/call","params":{"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/list","m\u0065thod":"tools/call","params":{"name":"refund.create"}}"#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"name":"refund.create"},"id":2}"#.to_vec(),
        call_with(r#"{"arguments":{"a":{"b":1,"b":2}},"name":"refund.create"}"#),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"name":"balance.read"}}{"id":2,"jsonrpc":"2.0","method":"tools/call","params":{"name":"refund.create"}}"#.to_vec(),
        [b"\xEF\xBB\xBF".as_slice(), &call_bytes].concat(),
        [b" \xEF\xBB\xBF".as_slice(), &call_bytes].concat(),
        call_with(r#"{"name":"refund.create\ud800"}"#),
        call_with(r#"{"n\udc00ame":"x","name":"refund.create"}"#),
        br#"{"id":9007199254740992,"jsonrpc":"2.0","method":"tools/call","params":{"name":"refund.create"}}"#.to_vec(),
        utf16,
        bad_utf8,
        [call_bytes.as_slice(), b" // refund"].concat(),
        call_with(r#"{"name":"refund.create",}"#),
    ];
    let mut rig = Forwarded::new();
    let unexpected = rig.unexpected(&bodies, Some(REFUND), &MintError::SignedRequestNamesNoTool);
    assert!(unexpected.is_empty(), "{unexpected:#?}");
}

/// The service reads a signed body of any size a proof binds, so a canonical `tools/call` past
/// the 1 MiB of an MCP request is still read as MCP and held to its signed tool, up to the
/// largest body a proof binds. One such body is the canonical form of a request within 1 MiB,
/// since RFC 8785 writes `1E21` as `1e+21` (NIT-5). A gateway that attests an operation's
/// intent for another tool and names that tool is refused. Naming its own tool, the same call
/// is minted against an intent for that tool.
#[test]
fn a_tools_call_past_the_mcp_request_size_is_held_to_its_signed_tool() {
    let padded = |pad: usize| {
        format!(
            r#"{{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"pad":"{}"}},"name":"refund.create"}}}}"#,
            "a".repeat(pad)
        )
        .into_bytes()
    };
    let large = padded(MCP_REQUEST_MAX);
    // Under the 200,000-value limit, and each `1E21,` is five bytes that canonicalise to six.
    let inbound = format!(
        r#"{{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"n":[{}]}},"name":"refund.create"}}}}"#,
        vec!["1E21"; 199_000].join(",")
    );
    assert!(inbound.len() <= MCP_REQUEST_MAX, "{}", inbound.len());
    let outbound = canonical(inbound.as_bytes());
    let read = tatarus_canon::Limits {
        max_bytes: LLM_MEDIA_REQUEST_MAX,
        ..tatarus_canon::Limits::DEFAULT
    };
    for body in [&large, &outbound] {
        assert!(body.len() > MCP_REQUEST_MAX, "{}", body.len());
        let value = tatarus_canon::parse(body, &read).unwrap();
        assert_eq!(&tatarus_canon::to_canonical_bytes(&value), body);
    }
    // The largest body a proof binds (`tatarus-exchange-proof` `ExchangeRequest::new`).
    let overhead = padded(0).len();
    let largest = padded(LLM_MEDIA_REQUEST_MAX.checked_sub(overhead).unwrap());
    assert_eq!(largest.len(), LLM_MEDIA_REQUEST_MAX);

    let mut rig = Forwarded::new();
    for (n, body) in [(60_u8, large), (62, outbound), (64, largest)] {
        let digest = sha256(&body);
        // The gateway attests an intent for another tool and for the bytes the agent signed.
        let other = rig.record_intent(n, BALANCE, digest);
        let mislabelled = rig.request(&body, Some(BALANCE), &[READ_SCOPE], Some((other, digest)));
        assert_eq!(
            rig.exchange(mislabelled).err(),
            Some(MintError::ToolNotSigned {
                signed: tool(REFUND)
            }),
            "{} bytes",
            body.len()
        );
        let own = rig.record_intent(n.checked_add(1).unwrap(), REFUND, digest);
        let named = rig.request(
            &body,
            Some(REFUND),
            &[REFUND_SCOPE],
            Some((own.clone(), digest)),
        );
        let minted = rig.exchange(named).unwrap();
        assert_eq!(minted.mint_record.operation_id, Some(own));
        assert_eq!(minted.mint_record.request_digest, Some(digest));
    }
}

/// Known limit (`T-015`, TS9): the service reads a signed body under the depth and the count of
/// values of an MCP request (64 levels, 200,000 values). A canonical `tools/call` past either
/// is not read as MCP, so it is held to the rule for other requests:
/// - a gateway that names its tool without an operation is refused;
/// - one that names an operation gets the tool of the operation's intent, whichever tool that
///   is.
///
/// The gateway reads every inbound request under the same limits, and canonical form changes
/// neither. So only a body that does not conform to its target's protocol, which an agent is
/// assumed not to sign, comes here. So does a request within a few values of the limit that the
/// gateway rebuilds past it: an empty `arguments`, its own `_meta`.
#[test]
fn known_limit_a_tools_call_past_the_mcp_request_depth_or_values_is_not_read_as_mcp() {
    let deep = format!(
        r#"{{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"a":{}1{}}},"name":"refund.create"}}}}"#,
        "[".repeat(70),
        "]".repeat(70)
    );
    let many = format!(
        r#"{{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"n":[{}]}},"name":"refund.create"}}}}"#,
        vec!["0"; 200_000].join(",")
    );
    assert!(many.len() <= MCP_REQUEST_MAX, "{}", many.len());
    let bodies: Vec<Vec<u8>> = vec![deep.into_bytes(), many.into_bytes()];
    let past = tatarus_canon::Limits::new(
        LLM_MEDIA_REQUEST_MAX,
        tatarus_canon::Limits::MAX_DEPTH,
        400_000,
    );
    for body in &bodies {
        // Read past those limits, each is a call to the refund tool.
        let value = tatarus_canon::parse(body, &past).unwrap();
        assert_eq!(&tatarus_canon::to_canonical_bytes(&value), body);
    }
    let mut rig = Forwarded::new();
    let unexpected = rig.unexpected(&bodies, Some(REFUND), &MintError::SignedRequestNamesNoTool);
    assert!(unexpected.is_empty(), "{unexpected:#?}");
    for (n, body) in [(70_u8, &bodies[0]), (71, &bodies[1])] {
        let digest = sha256(body);
        let operation = rig.record_intent(n, BALANCE, digest);
        let mislabelled = rig.request(
            body,
            Some(BALANCE),
            &[READ_SCOPE],
            Some((operation, digest)),
        );
        assert!(rig.exchange(mislabelled).is_ok(), "{}", shown(body));
    }
}

// Both rules.

/// Each refusal that holds the exchange to the signed request comes after the proof's nonce was
/// spent, as `exchange_with_proof` documents: a gateway cannot try one proof twice.
/// (`ToolNotSigned` is covered by `the_gateway_cannot_name_another_tool_than_the_agent_signed`.)
#[test]
fn every_refusal_on_the_signed_request_spends_the_proof() {
    let mut rig = Forwarded::new();
    let root = rig.root.clone();

    // An MCP request that is not a `tools/call`: the same proof again is a replay.
    let list = rig.request(
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/list"}"#,
        None,
        &[REFUND_SCOPE],
        None,
    );
    assert_eq!(
        rig.exchange(list.clone()).err(),
        Some(MintError::SignedRequestNotToolCall)
    );
    assert!(matches!(
        rig.exchange(list),
        Err(MintError::InvalidActorProof(_))
    ));

    // A tool named for an A2A request, then no tool.
    let a2a = rig.request_to(
        &root,
        SUB_SPECIALIST,
        A2A_SEND,
        Some(REFUND),
        &[INVOKE_SCOPE],
        None,
    );
    assert_eq!(
        rig.exchange(a2a.clone()).err(),
        Some(MintError::SignedRequestNamesNoTool)
    );
    let unnamed = ExchangeRequest {
        target_tool: None,
        ..a2a
    };
    assert!(matches!(
        rig.exchange(unnamed),
        Err(MintError::InvalidActorProof(_))
    ));

    // Two scopes, then the one scope.
    let both = rig.request(
        &call(REFUND),
        Some(REFUND),
        &[REFUND_SCOPE, READ_SCOPE],
        None,
    );
    assert_eq!(
        rig.exchange(both.clone()).err(),
        Some(MintError::ScopesBeyondSignedCall)
    );
    let one = ExchangeRequest {
        requested_scopes: scopes(&[REFUND_SCOPE]),
        ..both
    };
    assert!(matches!(
        rig.exchange(one),
        Err(MintError::InvalidActorProof(_))
    ));

    // Another digest, then the signed one.
    let digest = sha256(&call(REFUND));
    let operation = rig.record_intent(9, REFUND, digest);
    let other = rig.request(
        &call(REFUND),
        Some(REFUND),
        &[REFUND_SCOPE],
        Some((operation.clone(), sha256(b"another request"))),
    );
    assert_eq!(
        rig.exchange(other.clone()).err(),
        Some(MintError::RequestDigestNotSigned(operation.clone()))
    );
    let signed = ExchangeRequest {
        operation_binding: Some((operation, digest)),
        ..other
    };
    assert!(matches!(
        rig.exchange(signed),
        Err(MintError::InvalidActorProof(_))
    ));
}

/// The checks that need no reading of the signed body come first, as `exchange_with_proof`
/// documents: the scope count, then an operation's digest. A body they refuse is refused for
/// them, whatever it holds and whichever tool the exchange names, and it is not read.
#[test]
fn the_checks_that_need_no_reading_of_the_body_come_first() {
    let mut rig = Forwarded::new();
    let list = br#"{"id":1,"jsonrpc":"2.0","method":"tools/list"}"#.to_vec();
    let call = call_with(r#"{"arguments":{},"name":"refund.create"}"#);
    let form = CHARGE_FORM.to_vec();
    // Two scopes, on a body the MCP rule refuses, on a call to another tool than the one named,
    // and on a body that names no tool while the exchange names one without an operation.
    for (body, named) in [(&list, None), (&call, Some(BALANCE)), (&form, Some(REFUND))] {
        let request = rig.request(body, named, &[REFUND_SCOPE, READ_SCOPE], None);
        assert_eq!(
            rig.exchange(request).err(),
            Some(MintError::ScopesBeyondSignedCall),
            "{}",
            shown(body)
        );
    }
    // An operation whose digest is not that of the signed bytes, on a body the MCP rule refuses
    // and on a call to another tool than the one named.
    for (n, body, named) in [(30_u8, &list, Some(REFUND)), (31, &call, Some(BALANCE))] {
        let other = sha256(format!("other bytes {n}").as_bytes());
        let operation = rig.record_intent(n, REFUND, other);
        let request = rig.request(
            body,
            named,
            &[REFUND_SCOPE],
            Some((operation.clone(), other)),
        );
        assert_eq!(
            rig.exchange(request).err(),
            Some(MintError::RequestDigestNotSigned(operation)),
            "{}",
            shown(body)
        );
    }
    // Both: the scope count first.
    let other = sha256(b"other bytes 32");
    let operation = rig.record_intent(32, REFUND, other);
    let request = rig.request(
        &list,
        None,
        &[REFUND_SCOPE, READ_SCOPE],
        Some((operation, other)),
    );
    assert_eq!(
        rig.exchange(request).err(),
        Some(MintError::ScopesBeyondSignedCall)
    );
}

/// The check applies where the agent's proof is the authority. Where the gateway's word is
/// enough (default mode: an ordinary tree, no `act`, inside the renewal window, no operation),
/// `exchange_with_proof` with `ExchangeCaller::Gateway` mints without a proof and without the
/// check, as ADR 0006 describes. Everywhere else default mode is refused, so no exchange with
/// the agent's authority reaches a mint without the check.
#[test]
fn default_mode_skips_the_check_only_where_default_mode_is_allowed() {
    let mut rig = Forwarded::new();

    let ordinary = rig.ordinary_root();
    let minted = rig
        .exchange(rig.vouched(&ordinary, PAYMENTS, None, &[REFUND_SCOPE, READ_SCOPE], None))
        .unwrap();
    assert_eq!(
        scope_of(&minted),
        scopes(&[REFUND_SCOPE, READ_SCOPE]),
        "default mode: the gateway's word, both scopes, no tool"
    );
    let digest = sha256(&call(REFUND));
    let operation = rig.record_intent_in(&ordinary, 11, (PAYMENTS, payments_uri()), REFUND, digest);
    assert_eq!(
        rig.exchange(rig.vouched(
            &ordinary,
            PAYMENTS,
            Some(REFUND),
            &[REFUND_SCOPE],
            Some((operation, digest))
        ))
        .err(),
        Some(MintError::HighAssuranceRequiresFreshPop),
        "an operation needs the agent's proof"
    );

    let strong = rig.root.clone();
    assert_eq!(
        rig.exchange(rig.vouched(&strong, PAYMENTS, Some(REFUND), &[REFUND_SCOPE], None))
            .err(),
        Some(MintError::HighAssuranceRequiresFreshPop)
    );

    let delegated = rig.delegated_root();
    assert_eq!(
        rig.exchange(rig.vouched(&delegated, PAYMENTS, Some(REFUND), &[REFUND_SCOPE], None))
            .err(),
        Some(MintError::HighAssuranceRequiresFreshPop)
    );
}

/// A token minted on a signed call keeps the signed tool on renewal: a revocation of that tool
/// stops the renewal (`REV-019`), and the renewal re-issues the one scope.
#[test]
fn a_token_minted_on_a_signed_call_keeps_the_signed_tool_on_renewal() {
    let mut rig = Forwarded::new();
    let root = rig.delegated_root();
    let request = rig.request_to(
        &root,
        PAYMENTS,
        &call(REFUND),
        Some(REFUND),
        &[REFUND_SCOPE],
        None,
    );
    let minted = rig.exchange(request).unwrap();
    let renewal = RenewalRequest {
        current_token: minted.compact_jws.clone(),
        target_backend: name(PAYMENTS),
        caller: rig.gateway.clone(),
    };

    let mut revoked = RevocationSet::new();
    revoked.insert(RevocationSelector::Tool {
        backend: name(PAYMENTS),
        tool: tool(REFUND),
    });
    assert_eq!(
        rig.svc
            .renew(renewal.clone(), &rig.world.roots, &revoked, T0)
            .err(),
        Some(MintError::Revoked {
            kind: "tool",
            advisory: false
        })
    );
    let renewed = rig
        .svc
        .renew(renewal, &rig.world.roots, &rig.revocations, T0)
        .unwrap();
    assert_eq!(scope_of(&renewed), scopes(&[REFUND_SCOPE]));
}

/// The call the agent signed is minted: on the gateway's key, with the agent at the head of the
/// actor chain and the one scope asked for. The proof is spent.
#[test]
fn the_call_the_agent_signed_is_minted_once() {
    let mut rig = Forwarded::new();
    let request = rig.request(&call(REFUND), Some(REFUND), &[REFUND_SCOPE], None);
    let minted = rig.exchange(request.clone()).unwrap();
    assert_eq!(
        minted.claims.act.as_ref().map(ActorChain::current),
        Some(&spiffe("finance", "specialist-agent"))
    );
    assert_eq!(
        minted.claims.cnf,
        Confirmation::SvidThumbprint(*rig.gateway.certificate_thumbprint())
    );
    assert_eq!(minted.claims.aud, payments_uri());
    assert_eq!(scope_of(&minted), scopes(&[REFUND_SCOPE]));
    assert!(matches!(
        rig.exchange(request),
        Err(MintError::InvalidActorProof(_))
    ));
}

/// A high-impact call the agent signed is minted against its intent: the intent names the
/// signed tool and the digest of the signed bytes, and the mint record carries that digest.
#[test]
fn an_operation_bound_call_the_agent_signed_is_minted_with_its_digest() {
    let mut rig = Forwarded::new();
    let body = call(REFUND);
    let digest = sha256(&body);
    let operation = rig.record_intent(3, REFUND, digest);
    let request = rig.request(
        &body,
        Some(REFUND),
        &[REFUND_SCOPE],
        Some((operation.clone(), digest)),
    );
    let minted = rig.exchange(request).unwrap();
    assert_eq!(minted.mint_record.operation_id, Some(operation.clone()));
    assert_eq!(minted.mint_record.request_digest, Some(digest));
    // One operation has one token.
    let again = rig.request(
        &body,
        Some(REFUND),
        &[REFUND_SCOPE],
        Some((operation.clone(), digest)),
    );
    assert_eq!(
        rig.exchange(again).err(),
        Some(MintError::OperationAlreadyMinted(operation))
    );
}

/// A delegate's signed MCP `tools/call` through the gateway is minted. Its token carries `act`,
/// so default mode is closed to it.
#[test]
fn a_delegated_agents_tools_call_through_the_gateway_is_minted() {
    let mut rig = Forwarded::new();
    let root = rig.delegated_root();
    let request = rig.request_to(
        &root,
        PAYMENTS,
        &call(REFUND),
        Some(REFUND),
        &[REFUND_SCOPE],
        None,
    );
    let minted = rig.exchange(request).unwrap();
    assert_eq!(minted.claims.aud, payments_uri());
}

// The rule for other requests.

/// In a high-assurance tree an agent behind the gateway calls another agent over A2A. Default
/// mode is refused, as ADR 0006 requires, so the agent's request-bound proof is the only way.
/// The agent signed an A2A request, which names no tool, so the exchange names none and is
/// minted with its one scope. A2A 1.0 names its methods in another form, and is read alike.
#[test]
fn an_a2a_call_in_a_high_assurance_tree_is_minted_with_one_scope() {
    let mut rig = Forwarded::new();
    let root = rig.root.clone();
    let vouched = rig.vouched(&root, SUB_SPECIALIST, None, &[INVOKE_SCOPE], None);
    assert_eq!(
        rig.exchange_without_proof(vouched).err(),
        Some(MintError::HighAssuranceRequiresFreshPop),
        "default mode stays closed in a high-assurance tree"
    );
    let request = rig.request_to(&root, SUB_SPECIALIST, A2A_SEND, None, &[INVOKE_SCOPE], None);
    let minted = rig.exchange(request).unwrap();
    assert_eq!(minted.claims.aud, sub_specialist_uri());
    assert_eq!(scope_of(&minted), scopes(&[INVOKE_SCOPE]));
    assert_eq!(
        minted.claims.act.as_ref().map(ActorChain::current),
        Some(&spiffe("finance", "specialist-agent"))
    );
    assert_eq!(
        minted.claims.cnf,
        Confirmation::SvidThumbprint(*rig.gateway.certificate_thumbprint())
    );
    for method in [
        "message/stream",
        "SendMessage",
        "GetTask",
        "agent/getAuthenticatedExtendedCard",
    ] {
        let body = format!(r#"{{"id":"m-2","jsonrpc":"2.0","method":"{method}","params":{{}}}}"#);
        let request = rig.request_to(
            &root,
            SUB_SPECIALIST,
            body.as_bytes(),
            None,
            &[INVOKE_SCOPE],
            None,
        );
        assert!(rig.exchange(request).is_ok(), "{method}");
    }
}

/// In an ordinary tree the specialist acts as a delegate of the planner, so its token carries
/// `act` and every exchange it makes needs its own proof. Its signed A2A call through the
/// gateway is minted.
#[test]
fn a_delegated_agents_a2a_call_through_the_gateway_is_minted() {
    let mut rig = Forwarded::new();
    let root = rig.delegated_root();
    let vouched = rig.vouched(&root, SUB_SPECIALIST, None, &[INVOKE_SCOPE], None);
    assert_eq!(
        rig.exchange_without_proof(vouched).err(),
        Some(MintError::HighAssuranceRequiresFreshPop),
        "a delegate's exchange in default mode stays closed"
    );
    let request = rig.request_to(&root, SUB_SPECIALIST, A2A_SEND, None, &[INVOKE_SCOPE], None);
    let minted = rig.exchange(request).unwrap();
    assert_eq!(minted.claims.aud, sub_specialist_uri());
    assert_eq!(scope_of(&minted), scopes(&[INVOKE_SCOPE]));
}

/// A request that is not MCP names no tool, so a gateway that names one without an operation is
/// refused: no attested intent backs the tool, and the gateway alone would choose the tool that
/// revocation and renewal are checked against.
#[test]
fn a_tool_named_without_an_operation_for_a_request_that_is_not_mcp_is_refused() {
    let mut rig = Forwarded::new();
    let root = rig.root.clone();
    let a2a = rig.request_to(
        &root,
        SUB_SPECIALIST,
        A2A_SEND,
        Some(REFUND),
        &[INVOKE_SCOPE],
        None,
    );
    assert_eq!(
        rig.exchange(a2a).err(),
        Some(MintError::SignedRequestNamesNoTool)
    );
    for body in [CHARGE_JSON, CHARGE_FORM] {
        let rest = rig.request_to(
            &root,
            BILLING,
            body,
            Some("charge.create"),
            &[CHARGE_SCOPE],
            None,
        );
        assert_eq!(
            rig.exchange(rest).err(),
            Some(MintError::SignedRequestNamesNoTool),
            "{}",
            shown(body)
        );
    }
    // Bodies to the MCP server that are not MCP requests: empty, not JSON, a JSON string, a
    // request cut short, an object with no method, and an A2A request that names a tool.
    let bodies: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"refund.create".to_vec(),
        br#""tools/call""#.to_vec(),
        br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"name":"refund.create"}"#.to_vec(),
        br#"{"name":"refund.create","tool":"refund.create"}"#.to_vec(),
        br#"{"id":"m-1","jsonrpc":"2.0","method":"message/send","params":{"name":"refund.create"}}"#.to_vec(),
    ];
    let unexpected = rig.unexpected(&bodies, Some(REFUND), &MintError::SignedRequestNamesNoTool);
    assert!(unexpected.is_empty(), "{unexpected:#?}");
}

/// A body that is not JSON-RPC, or not JSON at all, is held to the rule for other requests: no
/// tool and one scope. The agent signed one request, so the gateway cannot gather the agent's
/// other scopes at the target on it. Known limit TS6: the gateway still chooses which one.
#[test]
fn a_body_that_is_not_json_is_minted_with_one_scope() {
    let mut rig = Forwarded::new();
    let root = rig.root.clone();
    for body in [CHARGE_FORM, CHARGE_JSON] {
        let both = rig.request_to(
            &root,
            BILLING,
            body,
            None,
            &[CHARGE_SCOPE, INVOICE_SCOPE],
            None,
        );
        assert_eq!(
            rig.exchange(both).err(),
            Some(MintError::ScopesBeyondSignedCall),
            "{}",
            shown(body)
        );
        for scope in [CHARGE_SCOPE, INVOICE_SCOPE] {
            let one = rig.request_to(&root, BILLING, body, None, &[scope], None);
            let minted = rig.exchange(one).unwrap();
            assert_eq!(minted.claims.aud, billing_uri());
            assert_eq!(scope_of(&minted), scopes(&[scope]));
        }
    }
}

/// On a request that is not MCP an operation's digest is still that of the bytes the agent
/// signed, never of another spelling, even where the gateway recorded an intent for that
/// spelling. With the signed digest, the exchange must name the tool of the operation's intent,
/// as for any operation: one that names no tool does not match the intent, and one that names
/// the intent's tool is minted.
#[test]
fn an_operation_digest_on_a_request_that_is_not_mcp_must_be_the_signed_requests() {
    let mut rig = Forwarded::new();
    let root = rig.root.clone();
    // JSON, but not in canonical form.
    let body = br#"{"to":"acct-7","amount":100}"#;
    let digest = sha256(body);
    assert_eq!(canonical(body), CHARGE_JSON);
    let operation = rig.record_intent_at(6, (BILLING, billing_uri()), "charge.create", digest);
    // The gateway recorded an intent for the canonical spelling, and names its digest.
    let respelled = sha256(CHARGE_JSON);
    let respelled_operation =
        rig.record_intent_at(7, (BILLING, billing_uri()), "charge.create", respelled);
    for (bound, named) in [
        (operation.clone(), respelled),
        (operation.clone(), sha256(b"another request")),
        (respelled_operation.clone(), respelled),
    ] {
        let request = rig.request_to(
            &root,
            BILLING,
            body,
            Some("charge.create"),
            &[CHARGE_SCOPE],
            Some((bound.clone(), named)),
        );
        assert_eq!(
            rig.exchange(request).err(),
            Some(MintError::RequestDigestNotSigned(bound))
        );
    }
    let unnamed = rig.request_to(
        &root,
        BILLING,
        body,
        None,
        &[CHARGE_SCOPE],
        Some((operation.clone(), digest)),
    );
    assert_eq!(
        rig.exchange(unnamed).err(),
        Some(mismatch(IntentField::Target))
    );
    let intent_tool = rig.request_to(
        &root,
        BILLING,
        body,
        Some("charge.create"),
        &[CHARGE_SCOPE],
        Some((operation.clone(), digest)),
    );
    let minted = rig.exchange(intent_tool).unwrap();
    assert_eq!(minted.mint_record.operation_id, Some(operation));
    assert_eq!(minted.mint_record.request_digest, Some(digest));
}

/// On a request that is not MCP, a high-impact call is minted against its operation's intent:
/// the intent is for the target and the bytes the agent signed, and the exchange names the
/// intent's tool. The agent signed no tool, so that tool is the enforcement point's word,
/// recorded in its attested intent. A revocation of it is checked. This holds for A2A, for REST
/// JSON and for a body that is not JSON, with the one scope asked for.
#[test]
fn an_operation_bound_call_that_is_not_mcp_is_minted_with_the_intents_tool() {
    let mut rig = Forwarded::new();
    let root = rig.root.clone();
    let a2a = (
        SUB_SPECIALIST,
        sub_specialist_uri(),
        "message.send",
        INVOKE_SCOPE,
    );
    let billing = (BILLING, billing_uri(), "charge.create", CHARGE_SCOPE);
    let calls = [
        (13, A2A_SEND, a2a),
        (14, CHARGE_JSON, billing.clone()),
        (15, CHARGE_FORM, billing),
    ];
    for (n, body, (target, uri, intent_tool, scope)) in calls {
        let digest = sha256(body);
        let operation = rig.record_intent_at(n, (target, uri.clone()), intent_tool, digest);
        let request = rig.request_to(
            &root,
            target,
            body,
            Some(intent_tool),
            &[scope],
            Some((operation.clone(), digest)),
        );
        let minted = rig.exchange(request).unwrap();
        assert_eq!(minted.claims.aud, uri, "{}", shown(body));
        assert_eq!(scope_of(&minted), scopes(&[scope]), "{}", shown(body));
        assert_eq!(minted.mint_record.operation_id, Some(operation));
        assert_eq!(minted.mint_record.request_digest, Some(digest));
    }

    // The intent's tool is the one a tool revocation is checked against.
    let digest = sha256(CHARGE_JSON);
    let operation = rig.record_intent_at(16, (BILLING, billing_uri()), "charge.create", digest);
    rig.revocations.insert(RevocationSelector::Tool {
        backend: name(BILLING),
        tool: tool("charge.create"),
    });
    let revoked = rig.request_to(
        &root,
        BILLING,
        CHARGE_JSON,
        Some("charge.create"),
        &[CHARGE_SCOPE],
        Some((operation, digest)),
    );
    assert_eq!(
        rig.exchange(revoked).err(),
        Some(MintError::Revoked {
            kind: "tool",
            advisory: false
        })
    );
}

/// On a request that is not MCP, the tool an operation-bound exchange names must be exactly the
/// one the operation's attested intent names. The agent signed no tool, so the intent is the
/// only word on it, and a gateway that names another tool is refused, even one that differs in
/// case only.
#[test]
fn a_tool_other_than_the_intents_is_refused_on_a_request_that_is_not_mcp() {
    let mut rig = Forwarded::new();
    let root = rig.root.clone();
    let digest = sha256(CHARGE_JSON);
    let operation = rig.record_intent_at(12, (BILLING, billing_uri()), "charge.create", digest);
    for named in ["invoice.create", "Charge.Create", "charge.create."] {
        let request = rig.request_to(
            &root,
            BILLING,
            CHARGE_JSON,
            Some(named),
            &[CHARGE_SCOPE],
            Some((operation.clone(), digest)),
        );
        assert_eq!(
            rig.exchange(request).err(),
            Some(mismatch(IntentField::Target)),
            "gateway named {named}"
        );
    }
}

/// `tatarus-mcp` refuses every MCP method in `tasks/` (`src/method.rs`, test
/// `nothing_outside_the_tools_surface_is_listed`), so no MCP server receives one through the
/// gateway, and the service does not read `tasks/` as an MCP namespace. A2A 0.3 names its task
/// methods there, and such a request is held to the rule for other requests: it is minted with
/// one scope and no tool, and a gateway that names a tool without an operation is refused. So
/// is an MCP `tasks/` request, which the gateway never sends: a gateway can mint on it what it
/// can mint on any request the agent signed for the target (TS6).
#[test]
fn an_a2a_task_request_is_held_to_the_rule_for_other_requests() {
    let mut rig = Forwarded::new();
    let root = rig.root.clone();
    for method in [
        "tasks/get",
        "tasks/cancel",
        "tasks/resubscribe",
        "tasks/pushNotificationConfig/get",
    ] {
        let body = format!(
            r#"{{"id":"t-1","jsonrpc":"2.0","method":"{method}","params":{{"id":"task-1"}}}}"#
        );
        let named = rig.request_to(
            &root,
            SUB_SPECIALIST,
            body.as_bytes(),
            Some(REFUND),
            &[INVOKE_SCOPE],
            None,
        );
        assert_eq!(
            rig.exchange(named).err(),
            Some(MintError::SignedRequestNamesNoTool),
            "{method}"
        );
        let request = rig.request_to(
            &root,
            SUB_SPECIALIST,
            body.as_bytes(),
            None,
            &[INVOKE_SCOPE],
            None,
        );
        let minted = rig.exchange(request).unwrap();
        assert_eq!(minted.claims.aud, sub_specialist_uri(), "{method}");
        assert_eq!(scope_of(&minted), scopes(&[INVOKE_SCOPE]), "{method}");
    }
    let mcp_task =
        br#"{"id":1,"jsonrpc":"2.0","method":"tasks/result","params":{"taskId":"task-1"}}"#;
    let named = rig.request(mcp_task, Some(REFUND), &[REFUND_SCOPE], None);
    assert_eq!(
        rig.exchange(named).err(),
        Some(MintError::SignedRequestNamesNoTool)
    );
    let unnamed = rig.request(mcp_task, None, &[REFUND_SCOPE], None);
    assert_eq!(
        scope_of(&rig.exchange(unnamed).unwrap()),
        scopes(&[REFUND_SCOPE])
    );
}

/// Known limit (`T-015`, TS9): the catalog records no protocol, so a request is read as MCP by
/// its method alone. A REST body whose `method` member names an MCP method is refused on the
/// proof path. No A2A method is read as MCP: neither the 1.0 names (`GetTask`) nor the 0.3
/// task methods, since `tasks/` is not read as an MCP namespace.
#[test]
fn known_limit_a_request_is_read_as_mcp_by_its_method_alone() {
    let mut rig = Forwarded::new();
    let root = rig.root.clone();
    let rest = rig.request_to(
        &root,
        BILLING,
        br#"{"amount":100,"method":"ping"}"#,
        None,
        &[CHARGE_SCOPE],
        None,
    );
    assert_eq!(
        rig.exchange(rest).err(),
        Some(MintError::SignedRequestNotToolCall)
    );
    let get_task = br#"{"id":"t-1","jsonrpc":"2.0","method":"GetTask","params":{"id":"task-1"}}"#;
    let request = rig.request_to(&root, SUB_SPECIALIST, get_task, None, &[INVOKE_SCOPE], None);
    assert!(rig.exchange(request).is_ok());
}

/// Known limit (`T-015`, TS9): the service reads `method` without regard to ASCII case only,
/// trims only Unicode `White_Space` from its value, and reads only the items of a batch at the
/// top level. Other readers can take more bodies for MCP:
/// - one that folds Unicode case takes `tool` U+017F `/call` for `tools/call`, as Go's
///   `strings.EqualFold` and Python's `casefold` do;
/// - one that strips U+FEFF, as JavaScript's `trim` does, takes U+FEFF `tools/call` for it;
/// - one that looks into a batch within a batch finds the call there.
///
/// The service reads none of these as MCP, so each is held to the rule for other requests:
/// - a gateway that names the tool without an operation is refused;
/// - one that names none gets one scope and no tool;
/// - one that names an operation gets the tool of the operation's intent, whichever tool that
///   is.
///
/// `tatarus-mcp` and the MCP SDKs match methods exactly, and an agent is assumed to sign only a
/// body that conforms to its target's protocol, which these do not.
#[test]
fn known_limit_a_method_other_readers_fold_or_strip_to_mcp_is_not_read_as_mcp() {
    let with_method = |method: &str| {
        format!(
            r#"{{"id":1,"jsonrpc":"2.0","method":"{method}","params":{{"arguments":{{}},"name":"refund.create"}}}}"#
        )
        .into_bytes()
    };
    let bodies: Vec<Vec<u8>> = vec![
        // U+017F LATIN SMALL LETTER LONG S, which Unicode case folding takes for `s`.
        with_method("tool\u{17f}/call"),
        // U+FEFF ZERO WIDTH NO-BREAK SPACE, which is not Unicode `White_Space`.
        with_method("\u{feff}tools/call"),
        // A batch within a batch.
        [
            b"[[".as_slice(),
            &call_with(r#"{"arguments":{},"name":"refund.create"}"#),
            b"]]",
        ]
        .concat(),
    ];
    for body in &bodies {
        assert_eq!(&canonical(body), body, "{}", shown(body));
    }
    let mut rig = Forwarded::new();
    let unexpected = rig.unexpected(&bodies, Some(REFUND), &MintError::SignedRequestNamesNoTool);
    assert!(unexpected.is_empty(), "{unexpected:#?}");
    for (n, body) in [(80_u8, &bodies[0]), (81, &bodies[1]), (82, &bodies[2])] {
        let unnamed = rig.request(body, None, &[REFUND_SCOPE], None);
        let answer = rig.exchange(unnamed).map(|minted| scope_of(&minted));
        assert_eq!(answer, Ok(scopes(&[REFUND_SCOPE])), "{}", shown(body));
        let digest = sha256(body);
        let operation = rig.record_intent(n, BALANCE, digest);
        let mislabelled = rig.request(
            body,
            Some(BALANCE),
            &[READ_SCOPE],
            Some((operation, digest)),
        );
        assert!(rig.exchange(mislabelled).is_ok(), "{}", shown(body));
    }
}

/// Known limit (`T-015`, TS9): the service reads a request as MCP only once it parses as strict
/// JSON. A `tools/call` with two `name` members does not, so it is held to the rule for other
/// requests:
/// - a gateway that names a tool without an operation is refused;
/// - one that names none gets one scope and no tool;
/// - one that names an operation gets the tool of the operation's intent, which is its own word
///   for this rule, bound to the signed bytes and target. A lenient reader may take the body
///   for a call to another tool.
///
/// Without an operation that is no more than the gateway gets on any request the agent signed
/// for the target (TS6). With one, the guarantee rests on the assumption that an agent signs
/// only a body that conforms to its target's protocol, which this one does not.
#[test]
fn known_limit_a_body_that_is_not_strict_json_is_held_to_the_rule_for_other_requests() {
    let mut rig = Forwarded::new();
    let twice = call_with(r#"{"name":"balance.read","name":"refund.create"}"#);
    let named = rig.request(&twice, Some(REFUND), &[REFUND_SCOPE], None);
    assert_eq!(
        rig.exchange(named).err(),
        Some(MintError::SignedRequestNamesNoTool)
    );
    let both = rig.request(&twice, None, &[REFUND_SCOPE, READ_SCOPE], None);
    assert_eq!(
        rig.exchange(both).err(),
        Some(MintError::ScopesBeyondSignedCall)
    );
    let unnamed = rig.request(&twice, None, &[REFUND_SCOPE], None);
    assert_eq!(
        scope_of(&rig.exchange(unnamed).unwrap()),
        scopes(&[REFUND_SCOPE])
    );
    let digest = sha256(&twice);
    let operation = rig.record_intent(10, REFUND, digest);
    let bound = rig.request(
        &twice,
        Some(REFUND),
        &[REFUND_SCOPE],
        Some((operation, digest)),
    );
    assert_eq!(
        scope_of(&rig.exchange(bound).unwrap()),
        scopes(&[REFUND_SCOPE])
    );
}
