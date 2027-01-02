//! A Release 1a deployment in miniature behind the real processing server:
//! trust roots and a Token Service with a signed entry catalog, a signed
//! Registry, a policy store, a revocation authority with a replica, and WAL
//! replicas. The token exchange is a stub ([`StubExchange`]) unless a test
//! builds the deployment over the real one ([`World::deployment_with`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tatarus_canon::{Object, Value, canonical_bytes_of};
use tatarus_core::{
    ActionClass, BackendName, Clock as _, DataZone, Effect, KeyCustody, ManualClock, Namespace,
    PersonId, PodUid, ResourceUri, RevocationCheck, ScopeName, Sha256Digest, SpiffeId, Subject,
    TrustDomain, TrustTier, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    AccessPolicy, KeyManager, PublicKey, RootKeyClass, SignatureAlgorithm, Signer, SigningKey,
    SoftwareKeyStore, sha256,
};
use tatarus_devpki::DevCa;
use tatarus_dispatch_record::{DispatchRecorder, RecorderConfig};
use tatarus_engine::{BudgetLedger, BudgetPolicy, DecisionEngine};
use tatarus_envoy::{ExchangedCredential, TokenExchangePort, TokenExchangeRequest};
use tatarus_extproc_server::deployment::{
    CallExchange, CallerLimits, Deployment, DeploymentConfig, ExchangeSource, InventoryUnavailable,
    ToolInventory, TrustState,
};
use tatarus_extproc_server::proto::Response as EnvoyResponse;
use tatarus_mcp::Implementation;
use tatarus_pap::bundle::SignPlatformRequest;
use tatarus_pap::{TeamBundleEntry, TeamInventory, generate_policy_schema, sign_platform_bundle};
use tatarus_pep::{Port, PortFailure};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleSource, BundleVersion, PlatformFloor, PolicySchema, PolicyStore,
    TeamPolicy,
};
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{
    AgentEntry, BackendEntry, CommitAuthorization, EdgeEntry, Grant, ImageRepository, Registry,
    RegistryFile, ReviewPolicy, RouteBehaviour, RouteEntry, SourceLabels, StateIsolation,
    ToolEntry, UndoEvidence, sign_registry,
};
use tatarus_revocation_state::revocation::{Authority, Replica};
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    Confirmation, MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc, MintedToken,
    RevocationSet, RootMintRequest, SignedEntryCatalog, TokenService, sign_minimal_entry_catalog,
};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, Role, TRUST_ROOTS_SCHEMA, TrustRoot,
    TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard, WorkingKeyClass,
    issue_key_certificate, issue_node_certificate,
};
use tempfile::TempDir;

use super::envoy::{Client, GENEROUS, check_request, request_body, request_headers, tag_of};
use super::{DOMAIN, Mode, NOW, Pki, Replicas, engine, spiffe};

pub const ROUTE: &str = "records-v1";
pub const AGENT_NAME: &str = "refund-agent";
pub const AGENT_RESOURCE: &str = "https://refund-agent.internal/a2a";
pub const CONNECTOR_NAME: &str = "records-connector";
pub const CONNECTOR_RESOURCE: &str = "https://records.internal/mcp";
pub const SELF_SCOPE: &str = "a2a:invoke";
pub const AGENT_POD: &str = "pod-00000000-0000-4000-8000-0000000000b2";
pub const OTHER_POD: &str = "pod-00000000-0000-4000-8000-0000000000c3";
pub const READ_TOOL: &str = "get_record";
pub const WRITE_TOOL: &str = "add_note";
pub const REFUND_TOOL: &str = "issue_refund";
pub const CLUSTER: &str = "cluster-a";
/// A session identifier no gateway issued. A request that carries it is
/// refused once it reaches the processor.
pub const UNHELD_SESSION: &str = "sess-0001";
pub const PROTOCOL: &str = "2025-11-25";
const ENTRY_SEED: [u8; 32] = [21; 32];
const FRESHNESS_SEED: [u8; 32] = [22; 32];

/// Use the exact floor the deployment loads from its signed bundle.
pub const FLOOR_POLICY: &str = tatarus_policy::RELEASE_1A_FLOOR;

/// The finance team's policy: internal-record tools, to a caller whose
/// credential carries the agent's own scope. It names its own namespace on
/// both axes, as the signer's confinement proof requires of a team rule.
pub const TEAM_POLICY: &str = r#"
@id("finance.team-permit-records")
permit (
    principal is Tatarus::Agent,
    action in [Tatarus::Action::"tools/call", Tatarus::Action::"tools/list"],
    resource is Tatarus::Tool
)
when {
    principal.namespace == "finance" &&
    resource.namespace == "finance" &&
    context.scope.contains("a2a:invoke") &&
    resource.classes.contains("internal_record") &&
    resource.name != "delete_record" &&
    resource.name != "retract_annotation"
};
"#;

pub fn agent() -> SpiffeId {
    spiffe("finance", AGENT_NAME)
}
pub fn connector() -> SpiffeId {
    spiffe("finance", CONNECTOR_NAME)
}
pub fn token_service_id() -> SpiffeId {
    spiffe("tatarus-system", "token-service")
}
pub fn edge() -> SpiffeId {
    spiffe("tatarus-system", "gateway-edge")
}
pub fn domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}
pub fn scope(text: &str) -> ScopeName {
    ScopeName::parse(text).unwrap()
}
pub fn pod(text: &str) -> PodUid {
    PodUid::parse(text).unwrap()
}
pub fn issuer() -> ResourceUri {
    ResourceUri::parse("https://tokens.dev.example").unwrap()
}
pub fn egress_thumbprint() -> Sha256Digest {
    sha256(b"the egress listener's certificate")
}

/// A caller's request body for `tool` with `id`.
pub fn tools_call(tool: &str, id: &str, request_id: u64) -> Vec<u8> {
    let argument = if tool == READ_TOOL { "record_id" } else { "id" };
    format!(
        r#"{{"jsonrpc":"2.0","id":{request_id},"method":"tools/call","params":{{"name":"{tool}","arguments":{{"{argument}":"{id}"}}}}}}"#
    )
    .into_bytes()
}

/// What the Engine forwards for [`tools_call`]: the canonical form.
pub fn canonical_tools_call(tool: &str, id: &str, request_id: u64) -> Vec<u8> {
    let argument = if tool == READ_TOOL { "record_id" } else { "id" };
    format!(
        r#"{{"id":{request_id},"jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"{argument}":"{id}"}},"name":"{tool}"}}}}"#
    )
    .into_bytes()
}

/// The backend's answer to request `request_id`.
pub fn backend_result(request_id: u64, is_error: bool) -> Vec<u8> {
    let flag = if is_error { r#","isError":true"# } else { "" };
    format!(
        r#"{{"jsonrpc":"2.0","id":{request_id},"result":{{"content":[{{"type":"text","text":"Invoice 2026-001"}}]{flag}}}}}"#
    )
    .into_bytes()
}

/// The MCP headers a legacy-era caller sends after `initialize`. They go on
/// `Check`: Envoy strips them on `Check`'s answer, so the stream never carries
/// them.
pub fn mcp_headers(session: &str) -> Vec<(&'static str, &str)> {
    vec![
        ("mcp-protocol-version", PROTOCOL),
        ("mcp-session-id", session),
    ]
}

/// The `initialize` request a legacy client opens a session with.
pub fn initialize_body(request_id: u64) -> Vec<u8> {
    format!(
        r#"{{"jsonrpc":"2.0","id":{request_id},"method":"initialize","params":{{"protocolVersion":"{PROTOCOL}","capabilities":{{}},"clientInfo":{{"name":"test-client","version":"1.0.0"}}}}}}"#
    )
    .into_bytes()
}

/// Opens a session the way a legacy client does: `initialize` through `Check`
/// and the processor on `route`, for the identifier the gateway answers with.
///
/// Admission reserves a route slot until the gateway classifies the request
/// as discovery. The initialization then uses the separate discovery rate.
pub async fn open_session(
    envoy: &mut Client,
    certificate: &str,
    route: &str,
    token: &str,
) -> String {
    // As a real client sends it: no protocol version header yet.
    let headers = World::check_headers(token);
    let headers = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect::<Vec<_>>();
    let check = envoy
        .check(&check_request(
            Some(certificate.to_owned()),
            Some(route),
            &headers,
        ))
        .await;
    assert_eq!(check.status, 0);
    let tag = tag_of(&check.message.expect("a CheckResponse"));
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _continued = stream.next().await.expect("a headers response");
    stream.send(&request_body(&initialize_body(0))).await;
    let answer = stream.next().await.expect("an initialize answer");
    let Some(EnvoyResponse::ImmediateResponse(immediate)) = answer.response else {
        panic!("initialize was not answered by the gateway: {answer:?}");
    };
    assert_eq!(
        immediate.status.map_or(0, |status| status.code),
        200,
        "{}",
        String::from_utf8_lossy(&immediate.body)
    );
    let session = immediate
        .headers
        .iter()
        .flat_map(|mutation| mutation.set_headers.iter())
        .filter_map(|option| option.header.as_ref())
        .find(|header| header.key == "mcp-session-id")
        .map(|header| String::from_utf8(header.bytes().to_vec()).unwrap())
        .expect("a session identifier");
    assert_eq!(stream.finish().await, 0);
    session
}

/// A Token Service client that mints what the gateway asks for.
#[derive(Debug, Clone)]
pub struct StubExchange {
    pub down: bool,
    pub asked: Arc<Mutex<Vec<ResourceUri>>>,
}

impl TokenExchangePort for StubExchange {
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        self.asked.lock().unwrap().push(request.audience.clone());
        if self.down {
            return Err(PortFailure::Unavailable);
        }
        ExchangedCredential::bound(
            "exchanged-backend-jwt.for-tests",
            request.audience.clone(),
            request.token.map(|facts| facts.txn.clone()),
            *request.sender_cnf_thumbprint,
        )
        .map_err(|_| PortFailure::Malformed)
    }
}

/// Every call gets a copy of the stub, bound to [`egress_thumbprint`].
impl ExchangeSource for StubExchange {
    type Port = Self;

    fn sender_key(&self) -> Sha256Digest {
        egress_thumbprint()
    }

    fn port(&self, _call: CallExchange<'_>) -> Self {
        self.clone()
    }
}

fn definition(name: &str) -> Value {
    if name == READ_TOOL {
        let definition = tatarus_connector::tools::Tool::GetRecord.definition();
        return tatarus_canon::from_serde_json(&definition).unwrap();
    }
    definition_with(name, &[])
}

/// A tool definition whose input is `id` and each of `extra`, an argument
/// name and its JSON Schema type.
fn definition_with(name: &str, extra: &[(&str, &str)]) -> Value {
    let mut properties = Object::new();
    for (argument, json_type) in std::iter::once(&("id", "string")).chain(extra) {
        let mut property = Object::new();
        property.insert("type", Value::from(*json_type)).unwrap();
        properties
            .insert(*argument, Value::Object(property))
            .unwrap();
    }
    let mut schema = Object::new();
    schema.insert("type", Value::from("object")).unwrap();
    schema
        .insert("properties", Value::Object(properties))
        .unwrap();
    schema
        .insert("required", Value::Array(vec![Value::from("id")]))
        .unwrap();
    schema
        .insert("additionalProperties", Value::Bool(false))
        .unwrap();
    let mut object = Object::new();
    object.insert("name", Value::from(name)).unwrap();
    object
        .insert("description", Value::from(format!("The tool {name}.")))
        .unwrap();
    object.insert("inputSchema", Value::Object(schema)).unwrap();
    Value::Object(object)
}

pub fn tool(name: &str, scope_name: &str, effect: Effect) -> ToolEntry {
    tool_in_class(name, scope_name, effect, ActionClass::InternalRecord)
}

/// Replacement for the read entry in the RC-2 denial fixture. Keep the
/// connector's real definition and pin, and the class the team permits.
/// Only the extra classification should trip the shipped floor.
pub fn floor_probe() -> ToolEntry {
    tool(READ_TOOL, "records:read", Effect::ReadOnly).with_action_classes(vec![
        ActionClass::InternalRecord,
        ActionClass::CodeExecution,
    ])
}

/// The denial control shares the permitted read's installed Registry.
/// Pin the connector's real annotation schema. The signed entry catalog
/// still admits only reads, and the connector has no annotation task.
pub fn classified_annotation() -> ToolEntry {
    let mut entry =
        tool("annotate_record", "records:write", Effect::Additive).with_action_classes(vec![
            ActionClass::InternalRecord,
            ActionClass::CodeExecution,
        ]);
    entry.definition = tatarus_canon::from_serde_json(
        &tatarus_connector::tools::Tool::AnnotateRecord.definition(),
    )
    .unwrap();
    entry.pin = tatarus_registry::pin::pin_tool_definition(&entry.definition).unwrap();
    entry.record_argument = Some("record_id".to_owned());
    entry.idempotency_key_argument = Some("idempotency_key".to_owned());
    entry
}

/// A valid, namespace-confined team rule that fails at evaluation only on
/// the probe read. A dispatchable call has at least one hop remaining, so
/// adding the largest signed Cedar integer overflows. The permit still
/// matches, and the platform floor remains byte-for-byte unchanged.
pub fn rc2_team_policy() -> String {
    const PROBE: &str = r#"
@id("finance.rc2-error")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    principal.namespace == "finance" &&
    resource.namespace == "finance" &&
    resource.name == "get_record" &&
    (if context.input has record_id then
        context.input.record_id == "policy-error" &&
        context.hops_left + 9223372036854775807 > 0
    else true)
};
"#;
    format!("{TEAM_POLICY}{PROBE}")
}

/// A tool whose input carries `argument`, a string, beside `id`: a Registry
/// with it generates a wider Cedar schema than one without.
pub fn tool_with_argument(
    name: &str,
    scope_name: &str,
    effect: Effect,
    argument: &str,
) -> ToolEntry {
    entry(
        name,
        definition_with(name, &[(argument, "string")]),
        scope_name,
        effect,
        ActionClass::InternalRecord,
    )
}

fn tool_in_class(name: &str, scope_name: &str, effect: Effect, class: ActionClass) -> ToolEntry {
    entry(name, definition(name), scope_name, effect, class)
}

fn entry(
    name: &str,
    definition: Value,
    scope_name: &str,
    effect: Effect,
    class: ActionClass,
) -> ToolEntry {
    let pin = pin_tool_definition(&definition).unwrap();
    let mut entry = ToolEntry::new(
        tatarus_core::ToolName::parse(name).unwrap(),
        definition,
        pin,
        scope(scope_name),
    )
    .with_effect(effect)
    .with_action_classes(vec![class])
    .with_source_labels(SourceLabels::new(false, false))
    .with_output_zone(DataZone::Zone2)
    .with_idempotent(true);
    if effect.is_write() {
        entry.record_argument = Some("id".to_owned());
        entry.preview_supported = Some(true);
        entry.backend_enforces_preview_digest = true;
    }
    entry
}

/// The Token Service entry catalog before its two-reviewer signature envelope.
pub fn catalog_document() -> MinimalEntryCatalogDoc {
    let finance = Namespace::parse("finance").unwrap();
    let scopes = BTreeSet::from([scope("records:read"), scope("records:write")]);
    MinimalEntryCatalogDoc {
        federation: Vec::new(),
        schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
        version: 1,
        trust_domain: domain(),
        edge_initiators: BTreeSet::from([edge()]),
        // The processing server asks for each backend's credential as
        // the agent whose certificate Envoy forwarded (ADR 0006).
        forwarding_gateways: BTreeSet::from([engine()]),
        agents: vec![MinimalAgentEntry {
            name: BackendName::parse(AGENT_NAME).unwrap(),
            namespace: finance.clone(),
            spiffe_id: agent(),
            resource_uri: Some(ResourceUri::parse(AGENT_RESOURCE).unwrap()),
            image_digest: sha256(b"refund-agent-image-v1"),
            state_isolation: Some(StateIsolation::SingleUser),
            max_hops: Some(2),
            supported_scopes: BTreeSet::from([scope(SELF_SCOPE)]),
            allowed_targets: BTreeMap::from([
                (
                    BackendName::parse(AGENT_NAME).unwrap(),
                    BTreeSet::from([scope(SELF_SCOPE)]),
                ),
                (BackendName::parse(CONNECTOR_NAME).unwrap(), scopes.clone()),
            ]),
        }],
        backends: vec![MinimalBackendEntry {
            name: BackendName::parse(CONNECTOR_NAME).unwrap(),
            namespace: finance,
            spiffe_id: connector(),
            resource_uri: ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
            agentic: Some(false),
            supported_scopes: scopes,
            cumulative_limits: std::collections::BTreeMap::new(),
            read_only_tools: BTreeMap::from([(
                tatarus_core::ToolName::parse(READ_TOOL).unwrap(),
                scope("records:read"),
            )]),
            high_impact_tools: BTreeSet::new(),
            destructive_scopes: BTreeSet::new(),
            external_sink: false,
            // Each tool behind the connector records its effect (a read and an
            // additive write), so no scope covers a destructive tool and none
            // needs an approval at mint.
        }],
    }
}

fn signed_catalog(
    document: &MinimalEntryCatalogDoc,
    roots: &TrustRoots,
    reviewers: [&SigningKey; 2],
    now: UnixMillis,
) -> SignedEntryCatalog {
    let [first, second] = reviewers;
    let signers: [&dyn Signer; 2] = [first, second];
    let bytes = sign_minimal_entry_catalog(document, roots, &signers, 2, now).unwrap();
    SignedEntryCatalog::load_from_bytes(&bytes, roots, 2, now).unwrap()
}

/// A Token Service over the deployment's keys and catalog. Each one makes
/// a working key of its own at start, so a credential verifies only against
/// the working certificate of the service that minted it.
fn token_service(
    catalog: &MinimalEntryCatalogDoc,
    km: &SoftwareKeyStore,
    roots: &TrustRoots,
    reviewers: [&SigningKey; 2],
    now: UnixMillis,
) -> TokenService {
    TokenService::new(
        token_service_id(),
        issuer(),
        SignatureAlgorithm::Es256,
        km,
        signed_catalog(catalog, roots, reviewers, now),
        now,
    )
    .unwrap()
}

/// The edge's request for the agent's root credential in `pod_uid`, bound
/// to the certificate whose SHA-256 is `thumbprint`.
pub fn root_request(pod_uid: &PodUid, thumbprint: Sha256Digest) -> RootMintRequest {
    RootMintRequest {
        edge_caller: edge(),
        edge_pod: None,
        client_id: "edge-web".to_owned(),
        sub: Subject::Service(spiffe("finance", "scheduler")),
        session_started_at: None,
        session_ends_at: Some(NOW.plus(Duration::from_secs(7 * 24 * 3_600))),
        entry_agent: BackendName::parse(AGENT_NAME).unwrap(),
        agent_pod_uid: pod_uid.clone(),
        agent_cnf: Confirmation::SvidThumbprint(thumbprint),
        target_backend: BackendName::parse(AGENT_NAME).unwrap(),
        target_tool: None,
        requested_scopes: BTreeSet::from([scope(SELF_SCOPE)]),
        requested_hops: Some(2),
        requested_tree_ttl: None,
        high_assurance: false,
        advisory_label: None,
        operation_binding: None,
        session: None,
    }
}

/// The agent's root credential in `pod_uid`, minted by `service`.
pub fn mint_credential(
    service: &mut TokenService,
    roots: &TrustRoots,
    pod_uid: &PodUid,
    thumbprint: Sha256Digest,
) -> MintedToken {
    service
        .mint_root(
            root_request(pod_uid, thumbprint),
            roots,
            &RevocationSet::new(),
            NOW,
        )
        .unwrap()
}

/// The deployment: everything the gateway is built from, kept so that tests
/// can mint credentials, revoke, and read the log back.
pub struct World {
    _dir: TempDir,
    pub now: UnixMillis,
    pub roots: TrustRoots,
    /// The trust-roots document the roots were loaded from.
    pub roots_bytes: Vec<u8>,
    pub km: Arc<SoftwareKeyStore>,
    pub reviewer_a: SigningKey,
    pub reviewer_b: SigningKey,
    pub token_service: TokenService,
    pub registry_version: u64,
    pub authority: Mutex<Authority>,
    pub replica: Arc<Mutex<Replica>>,
    /// Distinct consumer of the signed feed used at the mint boundary.
    pub mint_view: Arc<tatarus_tokend::ReplicaView>,
    pub pki: Pki,
    pub replicas: Arc<Replicas>,
    pub clock: Arc<ManualClock>,
    pub ca: Option<DevCa>,
    /// The agent's transport certificate, percent-encoded as Envoy forwards
    /// it, and its thumbprint.
    pub agent_certificate: String,
    pub annotation: bool,
    /// The behaviour thresholds the route signs, if any.
    pub route_behaviour: Option<RouteBehaviour>,
    pub agent_thumbprint: Sha256Digest,
    pub exchange: StubExchange,
    pub connector_address: String,
    pub inventory: Arc<dyn ToolInventory>,
    pub caller_limits: CallerLimits,
    heartbeat_ms: std::sync::atomic::AtomicU64,
}

// The isolated policy and exchange tests have no listening connector.
// They still exercise the production pin check over a matching list.
struct FixtureInventory;

impl ToolInventory for FixtureInventory {
    fn list(&self, backend: &BackendEntry) -> Result<Vec<Value>, InventoryUnavailable> {
        Ok(backend.tools.iter().map(|t| t.definition.clone()).collect())
    }
}

impl World {
    pub fn new() -> Self {
        Self::new_at(NOW)
    }

    /// Generate Registry, catalog, policy and WAL inputs at one explicit time.
    /// Subprocess tests use a recent issue time for peers running SystemClock.
    pub fn new_at(now: UnixMillis) -> Self {
        let dir = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(now));

        // Trust roots: the platform's root keys and two Registry reviewers.
        let policy = AccessPolicy {
            issuer: token_service_id(),
            revocation: spiffe("tatarus-system", "revocation"),
            freshness: spiffe("tatarus-system", "freshness"),
            enrolment: spiffe("tatarus-system", "enrolment"),
            ledger_checkpoint: spiffe("tatarus-system", "audit-ledger"),
            agent_card: spiffe("tatarus-system", "registry"),
            argument_hash: spiffe("tatarus-system", "gateway-hash"),
            session_seal: spiffe("tatarus-system", "gateway-session"),
            approval_code: spiffe("tatarus-system", "approval-verifier"),
            subject_map: token_service_id(),
        };
        let km = Arc::new(SoftwareKeyStore::create(&dir.path().join("km"), policy).unwrap());
        let days_100 = Duration::from_secs(100 * 24 * 60 * 60);
        let root_entries: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: km.root_public_key(class).unwrap(),
                not_before: now,
                not_after: now.plus(days_100),
            })
            .collect();
        let reviewer_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer_b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let signer = |key: &SigningKey, id: &str| TrustSigner {
            subject: PersonId::parse(id).unwrap(),
            key: key.public_key(),
            // The reviewers sign the Registry and the policy bundle.
            roles: BTreeSet::from([Role::RegistryReviewer, Role::PolicySigner]),
            not_after: now.plus(days_100),
        };
        let doc = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: domain(),
            custody: KeyCustody::Evaluation,
            roots: root_entries,
            signers: vec![
                signer(&reviewer_a, "person:7f3a9c01"),
                signer(&reviewer_b, "person:7f3a9c02"),
            ],
        };
        let roots_bytes = canonical_bytes_of(&doc).unwrap();
        let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();

        // The Token Service with its signed entry catalog.
        let token_service = token_service(
            &catalog_document(),
            &km,
            &roots,
            [&reviewer_a, &reviewer_b],
            now,
        );

        // The revocation authority and a fresh replica of it.
        let journal = dir.path().join("kills");
        Authority::initialize(&journal).unwrap();
        let authority = Authority::open(
            &journal,
            CLUSTER,
            signing_key_from_seed(&ENTRY_SEED).unwrap(),
            signing_key_from_seed(&FRESHNESS_SEED).unwrap(),
        )
        .unwrap();
        let subscriber = || {
            Replica::new(
                CLUSTER,
                signing_key_from_seed(&ENTRY_SEED).unwrap().public_key(),
                signing_key_from_seed(&FRESHNESS_SEED).unwrap().public_key(),
            )
            .unwrap()
        };
        let mut replica = subscriber();
        let mint_view = Arc::new(tatarus_tokend::ReplicaView::new(subscriber()));
        let now_ms = u64::try_from(now.0).unwrap();
        let heartbeat = authority.heartbeat(now_ms).unwrap();
        replica
            .apply_heartbeat(&heartbeat, now_ms, Instant::now())
            .unwrap();
        mint_view
            .apply_heartbeat(&heartbeat, now_ms, Instant::now())
            .unwrap();

        // The WAL replicas and the node that signs for this gateway.
        let pki = Pki::new_at(KeyCustody::Hardware, now);
        let replicas = Replicas::new_at(vec![Mode::Ack, Mode::Ack, Mode::Ack], now);

        // Transport identities: the agent's certificate names its pod.
        let ca = DevCa::generate(&domain()).unwrap();
        let issued = ca
            .issue_workload(
                &agent(),
                Some(&pod(AGENT_POD)),
                Duration::from_secs(3_600),
                now,
            )
            .unwrap();
        let agent_thumbprint = sha256(issued.certificate_der());
        let agent_certificate =
            tatarus_extproc_server::peer::percent_encode(issued.cert_chain_pem());

        Self {
            _dir: dir,
            now,
            connector_address: "records-connector.finance.svc.cluster.local:8443".to_owned(),
            inventory: Arc::new(FixtureInventory),
            caller_limits: Self::config().caller_limits,
            roots,
            roots_bytes,
            km,
            reviewer_a,
            reviewer_b,
            token_service,
            registry_version: 1,
            authority: Mutex::new(authority),
            replica: Arc::new(Mutex::new(replica)),
            mint_view,
            pki,
            replicas,
            clock,
            ca: Some(ca),
            agent_certificate,
            annotation: false,
            route_behaviour: None,
            agent_thumbprint,
            exchange: StubExchange {
                down: false,
                asked: Arc::new(Mutex::new(Vec::new())),
            },
            heartbeat_ms: std::sync::atomic::AtomicU64::new(now_ms),
        }
    }

    pub fn registry_file(&self, rate: Option<u32>) -> RegistryFile {
        let finance = Namespace::parse("finance").unwrap();
        let image_digest = sha256(b"reviewed records connector");
        let review_due_at = self.now.plus(super::HOUR);
        let mut backend = BackendEntry::new(
            BackendName::parse(CONNECTOR_NAME).unwrap(),
            finance.clone(),
            connector(),
            self.connector_address.clone(),
            ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
        )
        .with_agentic(false)
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_revocation_check(RevocationCheck::OrderedWithCommit)
        .with_image(
            ImageRepository::parse("ghcr.io/aisecnomad/records-connector").unwrap(),
            image_digest,
        )
        .with_review(ReviewPolicy::new(
            PersonId::parse("person:owner-1").unwrap(),
            review_due_at,
        ))
        .with_commit_authorization(CommitAuthorization {
            verifies_approval: true,
            checks_version: true,
            records_operation_and_approval: true,
            conformance_report: sha256(b"records connector conformance"),
            image_digest,
            review_due_at,
        });
        backend.tools = vec![
            tool(READ_TOOL, "records:read", Effect::ReadOnly),
            if self.annotation {
                let mut annotation = entry(
                    "annotate_record",
                    tatarus_canon::from_serde_json(
                        &tatarus_connector::tools::Tool::AnnotateRecord.definition(),
                    )
                    .unwrap(),
                    "records:write",
                    Effect::Additive,
                    ActionClass::InternalRecord,
                );
                annotation.record_argument = Some("record_id".to_owned());
                annotation.idempotency_key_argument = Some("idempotency_key".to_owned());
                annotation
            } else {
                tool(WRITE_TOOL, "records:write", Effect::Additive)
            },
            tool_in_class(
                REFUND_TOOL,
                "records:write",
                Effect::Additive,
                ActionClass::FinancialTransaction,
            ),
        ];
        // The operator retracts through the backend. This scope is absent from
        // the agent's grants, the Token Service catalog and the MCP connector.
        if self.annotation {
            backend
                .tools
                .retain(|tool| tool.name.as_str() != REFUND_TOOL);
            let definition = tatarus_canon::from_serde_json(&serde_json::json!({
                "name": "retract_annotation",
                "description": "Operator retraction of a specific note on a record.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "record_id": {"type": "string"},
                        "note_id": {"type": "integer"}
                    },
                    "required": ["record_id", "note_id"],
                    "additionalProperties": false
                }
            }))
            .unwrap();
            let pin = pin_tool_definition(&definition).unwrap();
            let undo = ToolEntry::new(
                tatarus_core::ToolName::parse("retract_annotation").unwrap(),
                definition,
                pin,
                scope("records:retract"),
            )
            .with_effect(Effect::Destructive)
            .with_action_classes(vec![ActionClass::InternalRecord]);
            let annotation = backend
                .tools
                .iter_mut()
                .find(|tool| tool.name.as_str() == "annotate_record")
                .unwrap();
            annotation.undo_tool = Some(undo.name.clone());
            annotation.undo_evidence = Some(UndoEvidence {
                conformance_report: sha256(b"fixture: records annotation and operator retraction"),
                forward_pin: annotation.pin.clone(),
                undo_pin: undo.pin.clone(),
                image_digest,
                review_due_at,
            });
            backend.tools.push(undo);
        }
        let mut agent_entry = AgentEntry::new(
            BackendName::parse(AGENT_NAME).unwrap(),
            agent(),
            ResourceUri::parse(AGENT_RESOURCE).unwrap(),
            PersonId::parse("person:owner-1").unwrap(),
        )
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_autonomy_level(tatarus_core::AutonomyLevel::L3)
        .with_state_isolation(StateIsolation::SingleUser);
        agent_entry.grants = vec![Grant {
            backend: BackendName::parse(CONNECTOR_NAME).unwrap(),
            scopes: vec![scope("records:read"), scope("records:write")],
        }];
        let mut edge_entry = EdgeEntry::new(
            BackendName::parse("edge-main").unwrap(),
            edge(),
            "https://idp.dev.example",
        );
        edge_entry.client_ids = vec!["edge-web".to_owned()];
        edge_entry.may_start = vec![BackendName::parse(AGENT_NAME).unwrap()];
        // Load the original signed route shape through the Registry decoder.
        // An absent assurance profile must retain the Registry's restrictive default.
        let mut route: RouteEntry = serde_json::from_value(serde_json::json!({
            "id": ROUTE,
            "namespace": finance,
            "backend": CONNECTOR_NAME,
            "asynchronous": false,
        }))
        .unwrap();
        route.rate_per_minute = rate;
        if let Some(behaviour) = self.route_behaviour {
            route = route.with_behaviour(behaviour);
        }
        let mut file = RegistryFile::new(self.registry_version, domain(), self.now)
            .with_backend(backend)
            .with_agent(agent_entry)
            .with_edge(edge_entry)
            .with_route(route);
        file.generated_at = self.now;
        file
    }

    /// The signed Registry, loaded as the gateway loads it.
    pub fn registry(&self, rate: Option<u32>) -> Registry {
        self.load_registry(&self.registry_file(rate))
    }

    pub fn load_registry(&self, file: &RegistryFile) -> Registry {
        let bytes = self.signed_registry(file);
        let guard = VersionGuard::open(&self._dir.path().join("registry-versions.json")).unwrap();
        Registry::load(&bytes, &self.roots, &guard, self.now).unwrap()
    }

    /// Re-sign and reload only the Registry while retaining the same
    /// actor, credential, policy and working keys.
    pub fn reload_registry<X: ExchangeSource>(&self, gateway: &Deployment<X>, file: &RegistryFile) {
        let current = gateway.trust();
        gateway
            .replace_trust(TrustState {
                registry: Arc::new(self.load_registry(file)),
                roots: current.roots.clone(),
                working_certificates: current.working_certificates.clone(),
            })
            .unwrap();
    }

    /// The policy store: a floor that forbids financial transactions, and a
    /// finance team policy that permits internal-record tools to a caller
    /// whose credential carries the agent's own scope.
    pub fn policy_store(registry: &Registry) -> PolicyStore {
        Self::policy_store_with_team(registry, TEAM_POLICY)
    }

    pub fn policy_store_with_team(registry: &Registry, policies: &str) -> PolicyStore {
        Self::policy_store_with_team_at_version(registry, policies, 1)
    }

    pub fn policy_store_with_team_at_version(
        registry: &Registry,
        policies: &str,
        version: u64,
    ) -> PolicyStore {
        let schema = tatarus_pap::generate_policy_schema(registry).unwrap();
        let (floor, _dead_rules) = PlatformFloor::load_tolerating_dead_rules(&BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(version),
            schema: &schema,
            policies: FLOOR_POLICY,
        })
        .unwrap();
        let team = TeamPolicy::load(
            Namespace::parse("finance").unwrap(),
            &BundleSource {
                annotation_semantics: ANNOTATION_SEMANTICS,
                version: BundleVersion(version),
                schema: &schema,
                policies,
            },
        )
        .unwrap();
        PolicyStore::new(domain(), floor, [team]).unwrap()
    }

    /// The Registry file at `version`.
    pub fn registry_file_at(&self, version: u64) -> RegistryFile {
        let mut file = self.registry_file(None);
        file.version = version;
        file
    }

    /// The Registry file at `version`, with one more tool behind the
    /// connector. The tool takes an argument no other tool takes, so the
    /// Cedar schema the file generates is another: a tool with only the
    /// shared `id` argument would leave it as it is.
    pub fn registry_file_with_more_tools(&self, version: u64) -> RegistryFile {
        let mut file = self.registry_file_at(version);
        file.backends
            .first_mut()
            .unwrap()
            .tools
            .push(tool_with_argument(
                "archive_record",
                "records:write",
                Effect::Additive,
                "reason",
            ));
        file
    }

    /// The Cedar schema `file` generates, through the loaded Registry.
    pub fn schema_of(&self, file: &RegistryFile) -> PolicySchema {
        let dir = TempDir::new().unwrap();
        let guard = VersionGuard::open(&dir.path().join("versions.json")).unwrap();
        let registry =
            Registry::load(&self.signed_registry(file), &self.roots, &guard, self.now).unwrap();
        generate_policy_schema(&registry).unwrap()
    }

    /// `file` signed by both reviewers: the bytes of its envelope, as a
    /// Registry file on disk holds them.
    pub fn signed_registry(&self, file: &RegistryFile) -> Vec<u8> {
        let signers: [&dyn Signer; 2] = [&self.reviewer_a, &self.reviewer_b];
        canonical_bytes_of(&sign_registry(file, &signers).unwrap()).unwrap()
    }

    /// The platform policy bundle of `version`: the floor and the finance
    /// team, proved against `schema` and signed by both reviewers.
    pub fn policy_bundle(&self, schema: &PolicySchema, version: u64) -> Envelope {
        self.bundle_with_floor(schema, version, FLOOR_POLICY)
    }

    pub fn bundle_with_floor(&self, schema: &PolicySchema, version: u64, floor: &str) -> Envelope {
        self.bundle_with_team(schema, version, floor, TEAM_POLICY)
    }

    pub fn bundle_with_team(
        &self,
        schema: &PolicySchema,
        version: u64,
        floor: &str,
        team: &str,
    ) -> Envelope {
        let signers: [&dyn Signer; 2] = [&self.reviewer_a, &self.reviewer_b];
        let (envelope, _report, _signers) = sign_platform_bundle(SignPlatformRequest {
            trust_domain: domain(),
            version: BundleVersion(version),
            schema,
            floor_cedar: floor.to_owned(),
            teams: vec![TeamBundleEntry {
                namespace: Namespace::parse("finance").unwrap(),
                cedar: team.to_owned(),
            }],
            previous_floor: None,
            floor_exceptions: Vec::new(),
            inventory: &TeamInventory::default(),
            recorded_corpus: &[],
            roots: &self.roots,
            signers: &signers,
            as_of: self.now,
        })
        .unwrap();
        envelope
    }

    /// A chain that certifies `key` as the audit key of `subject`, from the
    /// deployment's enrolment root, valid for some hours around `at`.
    pub fn node_chain(&self, subject: &SpiffeId, key: PublicKey, at: UnixMillis) -> NodeChain {
        let hour = Duration::from_secs(60 * 60);
        let enrolment_id = spiffe("tatarus-system", "enrolment");
        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_certificate = issue_key_certificate(
            self.km.as_ref(),
            RootKeyClass::Enrolment,
            &enrolment_id,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: enrolment_id.clone(),
                pod_uid: None,
                issued_at: at.minus(hour.saturating_mul(2)),
                not_before: at.minus(hour.saturating_mul(2)),
                not_after: at.plus(hour.saturating_mul(10)),
            },
        )
        .unwrap();
        issue_node_certificate(
            &enrolment_key,
            &enrolment_certificate,
            NodeCertificateRequest {
                key,
                subject: subject.clone(),
                pod_uid: None,
                issued_at: at.minus(hour),
                not_before: at.minus(hour),
                not_after: at.plus(hour.saturating_mul(9)),
            },
        )
        .unwrap()
    }

    pub fn engine(registry: &Registry) -> DecisionEngine {
        DecisionEngine::new(
            Self::policy_store(registry),
            BudgetLedger::new(BudgetPolicy::default()),
        )
    }

    pub fn config() -> DeploymentConfig {
        DeploymentConfig {
            issuer: issuer(),
            token_service: token_service_id(),
            implementation: Implementation::new("tatarus-gateway", "0.1.0").unwrap(),
            message_timeout: GENEROUS,
            intent_wait: Duration::from_secs(2),
            estimated_units: 1,
            caller_limits: CallerLimits::new(256, None, None).unwrap(),
        }
    }

    /// Builds the gateway over the stub exchange. The route admits `rate`
    /// calls per minute.
    pub fn deployment(&self, rate: Option<u32>) -> Arc<Deployment<StubExchange>> {
        self.deployment_with(
            rate,
            self.exchange.clone(),
            self.token_service.published_working_certificates().to_vec(),
        )
    }

    /// Builds an unwrapped gateway over `exchange` so tests can attach optional
    /// gates (`with_relationship_gate`, `with_receipt_spool`, etc.).
    pub fn build_deployment_with<X: ExchangeSource>(
        &self,
        rate: Option<u32>,
        exchange: X,
        working_certificates: Vec<Envelope>,
    ) -> Deployment<X> {
        let node = self.pki.node(&engine());
        let recorder = DispatchRecorder::new(
            self.replicas.client(2, Duration::from_secs(1)),
            self.pki.signer(&node),
            self.clock.clone(),
            RecorderConfig::default(),
        );
        self.build_with_recorder(rate, exchange, working_certificates, recorder)
    }

    /// A deployment whose recorder may share its writer key with the receipt
    /// spool and retain signed outcomes across gateway restarts.
    pub fn build_with_recorder<X: ExchangeSource>(
        &self,
        rate: Option<u32>,
        exchange: X,
        working_certificates: Vec<Envelope>,
        recorder: DispatchRecorder,
    ) -> Deployment<X> {
        let registry = self.registry(rate);
        let engine_state = Self::engine(&registry);
        Deployment::new(
            DeploymentConfig {
                caller_limits: self.caller_limits,
                ..Self::config()
            },
            TrustState {
                registry: Arc::new(registry),
                roots: self.roots.clone(),
                working_certificates,
            },
            engine_state,
            self.replica.clone(),
            recorder,
            exchange,
            self.inventory.clone(),
            self.clock.clone(),
            tokio::runtime::Handle::current(),
        )
        .unwrap()
    }

    /// Builds the gateway over `exchange`. Credentials are verified against
    /// `working_certificates`: those of the Token Service that minted them.
    pub fn deployment_with<X: ExchangeSource>(
        &self,
        rate: Option<u32>,
        exchange: X,
        working_certificates: Vec<Envelope>,
    ) -> Arc<Deployment<X>> {
        Arc::new(self.build_deployment_with(rate, exchange, working_certificates))
    }

    /// Takes the development CA for the harness; call once.
    pub fn take_ca(&mut self) -> DevCa {
        self.ca.take().expect("the CA is taken once")
    }

    /// A root credential for the agent in `pod`, bound to `thumbprint`.
    pub fn credential_for(&mut self, pod_uid: &PodUid, thumbprint: Sha256Digest) -> MintedToken {
        mint_credential(&mut self.token_service, &self.roots, pod_uid, thumbprint)
    }

    /// A second Token Service from the same keys and catalog, with a
    /// working key of its own: the one a test serves over mutual TLS.
    pub fn another_token_service(&self) -> TokenService {
        self.token_service_for(&catalog_document())
    }

    /// The same for another entry catalog.
    pub fn token_service_for(&self, catalog: &MinimalEntryCatalogDoc) -> TokenService {
        token_service(
            catalog,
            &self.km,
            &self.roots,
            [&self.reviewer_a, &self.reviewer_b],
            self.now,
        )
    }

    /// The agent's own credential, as it presents it to the gateway.
    pub fn credential(&mut self) -> String {
        let thumbprint = self.agent_thumbprint;
        self.credential_for(&pod(AGENT_POD), thumbprint).compact_jws
    }

    /// The headers of the agent's request at `ext_authz`.
    pub fn check_headers(token: &str) -> Vec<(String, String)> {
        vec![
            (":authority".to_owned(), "gateway".to_owned()),
            (":scheme".to_owned(), "https".to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
            ("authorization".to_owned(), format!("Bearer {token}")),
            ("x-request-id".to_owned(), "req-1".to_owned()),
        ]
    }

    fn advance_heartbeat_ms(&self, min_ms: u64) -> u64 {
        let mut current = self.heartbeat_ms.load(std::sync::atomic::Ordering::Acquire);
        loop {
            let next = current.saturating_add(1).max(min_ms);
            match self.heartbeat_ms.compare_exchange_weak(
                current,
                next,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(actual) => current = actual,
            }
        }
    }

    /// Delivers a new signed heartbeat without moving `self.clock`, keeping
    /// the test fixture fresh across slow CI/parallel setup.
    pub fn refresh_heartbeat(&self) {
        let stamp_ms = self.advance_heartbeat_ms(0);
        let heartbeat = self.authority.lock().unwrap().heartbeat(stamp_ms).unwrap();
        self.mint_view
            .apply_heartbeat(&heartbeat, stamp_ms, Instant::now())
            .unwrap();
        self.replica
            .lock()
            .unwrap()
            .apply_heartbeat(&heartbeat, stamp_ms, Instant::now())
            .unwrap();
    }

    /// Delivers a new signed heartbeat, as the revocation feed does. The
    /// replica ages in real time whatever this world's clock says, so a test
    /// that can run for seconds needs one before each call.
    pub fn renew_heartbeat(&self) {
        self.clock.advance(Duration::from_millis(1));
        let now_ms = self.advance_heartbeat_ms(u64::try_from(self.clock.now().0).unwrap());
        let heartbeat = self.authority.lock().unwrap().heartbeat(now_ms).unwrap();
        self.mint_view
            .apply_heartbeat(&heartbeat, now_ms, Instant::now())
            .unwrap();
        self.replica
            .lock()
            .unwrap()
            .apply_heartbeat(&heartbeat, now_ms, Instant::now())
            .unwrap();
    }

    /// Revokes `selector` at the authority and brings the replica up to date.
    pub fn revoke(&self, selector: tatarus_revocation_state::revocation::Selector) {
        let kill =
            tatarus_revocation_state::revocation::Kill::operator(selector, "operator-1", "drill");
        let mut authority = self.authority.lock().unwrap();
        let record = authority.kill(kill).unwrap();
        let mut replica = self.replica.lock().unwrap();
        replica.apply_entry(&record).unwrap();
        self.mint_view.apply_entry(&record).unwrap();
        let now_ms =
            self.advance_heartbeat_ms(u64::try_from(self.now.0).unwrap().saturating_add(1_000));
        let heartbeat = authority.heartbeat(now_ms).unwrap();
        self.mint_view
            .apply_heartbeat(&heartbeat, now_ms, Instant::now())
            .unwrap();
        replica
            .apply_heartbeat(&heartbeat, now_ms, Instant::now())
            .unwrap();
    }
}
