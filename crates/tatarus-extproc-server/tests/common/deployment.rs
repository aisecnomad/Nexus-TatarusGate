//! A Release 1a deployment in miniature behind the real processing server:
//! trust roots and a Token Service with a signed entry catalog, a signed
//! Registry, a policy store, a revocation authority with a replica, and WAL
//! replicas. Only the Token Service's wire client is a stub.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tatarus_canon::{Object, Value, canonical_bytes_of};
use tatarus_core::{
    ActionClass, BackendName, DataZone, Effect, KeyCustody, ManualClock, Namespace, PersonId,
    PodUid, ResourceUri, RouteId, ScopeName, Sha256Digest, SpiffeId, Subject, TrustDomain,
    TrustTier,
};
use tatarus_crypto::{
    AccessPolicy, KeyManager, RootKeyClass, SignatureAlgorithm, Signer, SigningKey,
    SoftwareKeyStore, sha256,
};
use tatarus_devpki::DevCa;
use tatarus_dispatch_record::{DispatchRecorder, RecorderConfig};
use tatarus_engine::{BudgetLedger, BudgetPolicy, DecisionEngine};
use tatarus_envoy::{ExchangedCredential, TokenExchangePort, TokenExchangeRequest};
use tatarus_extproc_server::deployment::{Deployment, DeploymentConfig, TrustState};
use tatarus_mcp::Implementation;
use tatarus_pep::{Port, PortFailure};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleSource, BundleVersion, PlatformFloor, PolicyStore, TeamPolicy,
};
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{
    AgentEntry, BackendEntry, EdgeEntry, Grant, Registry, RegistryFile, RouteEntry, SourceLabels,
    StateIsolation, ToolEntry, sign_registry,
};
use tatarus_revocation_state::revocation::{Authority, Replica};
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    Confirmation, MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc, MintedToken,
    RevocationSet, RootMintRequest, SignedEntryCatalog, TokenService, sign_minimal_entry_catalog,
};
use tatarus_trust::{
    Role, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard,
};
use tempfile::TempDir;

use super::envoy::GENEROUS;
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
pub const SESSION: &str = "sess-0001";
pub const PROTOCOL: &str = "2025-11-25";
const ENTRY_SEED: [u8; 32] = [21; 32];
const FRESHNESS_SEED: [u8; 32] = [22; 32];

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
    format!(
        r#"{{"jsonrpc":"2.0","id":{request_id},"method":"tools/call","params":{{"name":"{tool}","arguments":{{"id":"{id}"}}}}}}"#
    )
    .into_bytes()
}

/// What the Engine forwards for [`tools_call`]: the canonical form.
pub fn canonical_tools_call(tool: &str, id: &str, request_id: u64) -> Vec<u8> {
    format!(
        r#"{{"id":{request_id},"jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"id":"{id}"}},"name":"{tool}"}}}}"#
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

/// The MCP headers a legacy-era caller sends. They go on `Check`: Envoy
/// strips them on `Check`'s answer, so the stream never carries them.
pub fn mcp_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("mcp-protocol-version", PROTOCOL),
        ("mcp-session-id", SESSION),
    ]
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

fn definition(name: &str) -> Value {
    let mut id = Object::new();
    id.insert("type", Value::from("string")).unwrap();
    let mut properties = Object::new();
    properties.insert("id", Value::Object(id)).unwrap();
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

fn tool(name: &str, scope_name: &str, effect: Effect) -> ToolEntry {
    tool_in_class(name, scope_name, effect, ActionClass::InternalRecord)
}

fn tool_in_class(name: &str, scope_name: &str, effect: Effect, class: ActionClass) -> ToolEntry {
    let definition = definition(name);
    let pin = pin_tool_definition(&definition).unwrap();
    ToolEntry::new(
        tatarus_core::ToolName::parse(name).unwrap(),
        definition,
        pin,
        scope(scope_name),
    )
    .with_effect(effect)
    .with_action_classes(vec![class])
    .with_source_labels(SourceLabels::new(false, false))
    .with_output_zone(DataZone::Zone2)
    .with_idempotent(true)
}

/// The deployment: everything the gateway is built from, kept so that tests
/// can mint credentials, revoke, and read the log back.
pub struct World {
    _dir: TempDir,
    pub roots: TrustRoots,
    pub km: SoftwareKeyStore,
    pub reviewer_a: SigningKey,
    pub reviewer_b: SigningKey,
    pub token_service: TokenService,
    pub registry_version: u64,
    pub authority: Mutex<Authority>,
    pub replica: Arc<Mutex<Replica>>,
    pub pki: Pki,
    pub replicas: Arc<Replicas>,
    pub clock: Arc<ManualClock>,
    pub ca: Option<DevCa>,
    /// The agent's transport certificate, percent-encoded as Envoy forwards
    /// it, and its thumbprint.
    pub agent_certificate: String,
    pub agent_thumbprint: Sha256Digest,
    pub exchange: StubExchange,
}

impl World {
    pub fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(NOW));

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
        let km = SoftwareKeyStore::create(&dir.path().join("km"), policy).unwrap();
        let days_100 = Duration::from_secs(100 * 24 * 60 * 60);
        let root_entries: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: km.root_public_key(class).unwrap(),
                not_before: NOW,
                not_after: NOW.plus(days_100),
            })
            .collect();
        let reviewer_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer_b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let signer = |key: &SigningKey, id: &str| TrustSigner {
            subject: PersonId::parse(id).unwrap(),
            key: key.public_key(),
            roles: BTreeSet::from([Role::RegistryReviewer]),
            not_after: NOW.plus(days_100),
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
        let bytes = canonical_bytes_of(&doc).unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();

        // The Token Service with its signed entry catalog.
        let catalog = {
            let finance = Namespace::parse("finance").unwrap();
            let scopes = BTreeSet::from([scope("records:read"), scope("records:write")]);
            let doc = MinimalEntryCatalogDoc {
                schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
                version: 1,
                trust_domain: domain(),
                edge_initiators: BTreeSet::from([edge()]),
                forwarding_gateways: BTreeSet::from([spiffe("tatarus-system", "gateway-egress")]),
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
                    // Each tool behind the connector records its effect (a read and an
                    // additive write), so no scope covers a destructive tool and none
                    // needs an approval at mint.
                    destructive_scopes: BTreeSet::new(),
                }],
            };
            let signers: [&dyn Signer; 2] = [&reviewer_a, &reviewer_b];
            let bytes = sign_minimal_entry_catalog(&doc, &roots, &signers, 2, NOW).unwrap();
            SignedEntryCatalog::load_from_bytes(&bytes, &roots, 2, NOW).unwrap()
        };
        let token_service = TokenService::new(
            token_service_id(),
            issuer(),
            SignatureAlgorithm::Es256,
            &km,
            catalog,
            NOW,
        )
        .unwrap();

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
        let mut replica = Replica::new(
            CLUSTER,
            signing_key_from_seed(&ENTRY_SEED).unwrap().public_key(),
            signing_key_from_seed(&FRESHNESS_SEED).unwrap().public_key(),
        )
        .unwrap();
        let now_ms = u64::try_from(NOW.0).unwrap();
        replica
            .apply_heartbeat(
                &authority.heartbeat(now_ms).unwrap(),
                now_ms,
                Instant::now(),
            )
            .unwrap();

        // The WAL replicas and the node that signs for this gateway.
        let pki = Pki::new(KeyCustody::Hardware);
        let replicas = Replicas::new(vec![Mode::Ack, Mode::Ack, Mode::Ack]);

        // Transport identities: the agent's certificate names its pod.
        let ca = DevCa::generate(&domain()).unwrap();
        let issued = ca
            .issue_workload(
                &agent(),
                Some(&pod(AGENT_POD)),
                Duration::from_secs(3_600),
                NOW,
            )
            .unwrap();
        let agent_thumbprint = sha256(issued.certificate_der());
        let agent_certificate =
            tatarus_extproc_server::peer::percent_encode(issued.cert_chain_pem());

        Self {
            _dir: dir,
            roots,
            km,
            reviewer_a,
            reviewer_b,
            token_service,
            registry_version: 1,
            authority: Mutex::new(authority),
            replica: Arc::new(Mutex::new(replica)),
            pki,
            replicas,
            clock,
            ca: Some(ca),
            agent_certificate,
            agent_thumbprint,
            exchange: StubExchange {
                down: false,
                asked: Arc::new(Mutex::new(Vec::new())),
            },
        }
    }

    fn registry_file(&self, rate: Option<u32>) -> RegistryFile {
        let finance = Namespace::parse("finance").unwrap();
        let mut backend = BackendEntry::new(
            BackendName::parse(CONNECTOR_NAME).unwrap(),
            finance.clone(),
            connector(),
            "records-connector.finance.svc.cluster.local:8443",
            ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
        )
        .with_agentic(false)
        .with_trust_tier(TrustTier::new(1).unwrap());
        backend.tools = vec![
            tool(READ_TOOL, "records:read", Effect::ReadOnly),
            tool(WRITE_TOOL, "records:write", Effect::Additive),
            {
                // A high-impact tool must say whether it previews; this one
                // declares that no preview exists.
                let mut refund = tool_in_class(
                    REFUND_TOOL,
                    "records:write",
                    Effect::Additive,
                    ActionClass::FinancialTransaction,
                );
                refund.preview_supported = Some(false);
                refund
            },
        ];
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
        let mut file = RegistryFile::new(self.registry_version, domain(), NOW)
            .with_backend(backend)
            .with_agent(agent_entry)
            .with_edge(edge_entry)
            .with_route(RouteEntry {
                id: RouteId::parse(ROUTE).unwrap(),
                namespace: finance,
                backend: BackendName::parse(CONNECTOR_NAME).unwrap(),
                asynchronous: false,
                rate_per_minute: rate,
            });
        file.generated_at = NOW;
        file
    }

    /// The signed Registry, loaded as the gateway loads it.
    pub fn registry(&self, rate: Option<u32>) -> Registry {
        let file = self.registry_file(rate);
        let signers: [&dyn Signer; 2] = [&self.reviewer_a, &self.reviewer_b];
        let envelope = sign_registry(&file, &signers).unwrap();
        let bytes = canonical_bytes_of(&envelope).unwrap();
        let guard = VersionGuard::open(&self._dir.path().join("registry-versions.json")).unwrap();
        Registry::load(&bytes, &self.roots, &guard, NOW).unwrap()
    }

    /// The policy store: a floor that forbids financial transactions, and a
    /// finance team policy that permits internal-record tools to a caller
    /// whose credential carries the agent's own scope.
    pub fn policy_store(registry: &Registry) -> PolicyStore {
        let schema = tatarus_pap::generate_policy_schema(registry).unwrap();
        let (floor, _dead_rules) = PlatformFloor::load_tolerating_dead_rules(&BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &schema,
            policies: r#"
@id("platform.floor-no-financial-transactions")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.classes.contains("financial_transaction")
};
"#,
        })
        .unwrap();
        let team = TeamPolicy::load(
            Namespace::parse("finance").unwrap(),
            &BundleSource {
                annotation_semantics: ANNOTATION_SEMANTICS,
                version: BundleVersion(1),
                schema: &schema,
                policies: r#"
@id("finance.team-permit-records")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.scope.contains("a2a:invoke") &&
    resource.classes.contains("internal_record") &&
    resource.name != "delete_record"
};
"#,
            },
        )
        .unwrap();
        PolicyStore::new(domain(), floor, [team]).unwrap()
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
            egress_thumbprint: egress_thumbprint(),
            implementation: Implementation::new("tatarus-gateway", "0.1.0").unwrap(),
            message_timeout: GENEROUS,
            intent_wait: Duration::from_secs(2),
            estimated_units: 1,
        }
    }

    /// Builds the gateway. The route admits `rate` calls per minute.
    pub fn deployment(&self, rate: Option<u32>) -> Arc<Deployment<StubExchange>> {
        let registry = self.registry(rate);
        let engine_state = Self::engine(&registry);
        let node = self.pki.node(&engine());
        let recorder = DispatchRecorder::new(
            self.replicas.client(2, Duration::from_secs(1)),
            self.pki.signer(&node),
            self.clock.clone(),
            RecorderConfig::default(),
        );
        Arc::new(
            Deployment::new(
                Self::config(),
                TrustState {
                    registry,
                    roots: self.roots.clone(),
                    working_certificates: self
                        .token_service
                        .published_working_certificates()
                        .to_vec(),
                },
                engine_state,
                self.replica.clone(),
                recorder,
                self.exchange.clone(),
                self.clock.clone(),
                tokio::runtime::Handle::current(),
            )
            .unwrap(),
        )
    }

    /// Takes the development CA for the harness; call once.
    pub fn take_ca(&mut self) -> DevCa {
        self.ca.take().expect("the CA is taken once")
    }

    /// A root credential for the agent in `pod`, bound to `thumbprint`.
    pub fn credential_for(&mut self, pod_uid: &PodUid, thumbprint: Sha256Digest) -> MintedToken {
        self.token_service
            .mint_root(
                RootMintRequest {
                    edge_caller: edge(),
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
                },
                &self.roots,
                &RevocationSet::new(),
                NOW,
            )
            .unwrap()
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

    /// Revokes `selector` at the authority and brings the replica up to date.
    pub fn revoke(&self, selector: tatarus_revocation_state::revocation::Selector) {
        let kill =
            tatarus_revocation_state::revocation::Kill::operator(selector, "operator-1", "drill");
        let mut authority = self.authority.lock().unwrap();
        let record = authority.kill(kill).unwrap();
        let mut replica = self.replica.lock().unwrap();
        replica.apply_entry(&record).unwrap();
        let now_ms = u64::try_from(NOW.0).unwrap().saturating_add(1_000);
        replica
            .apply_heartbeat(
                &authority.heartbeat(now_ms).unwrap(),
                now_ms,
                Instant::now(),
            )
            .unwrap();
    }
}
