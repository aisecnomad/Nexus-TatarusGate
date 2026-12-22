//! A deployment in miniature: trust roots, a Token Service with a signed
//! entry catalog, transport identities from a development CA, and a connector
//! in front of an in-memory backend.
//!
//! Everything goes through the public interfaces of the crates involved, as
//! a deployment would.

#![allow(dead_code, unreachable_pub)]
#![cfg(test)]

// Exercise the same signed WAL and WebAuthn fixtures as the issuing crates.
#[path = "../../../tatarus-token-service/tests/support/wal.rs"]
mod wal;
type Phase1World = World;
mod operation;
#[path = "../../../tatarus-approval/tests/common/mod.rs"]
mod webauthn;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request};
use http_body_util::Full;
use tatarus_canon::canonical_bytes_of;
use tatarus_connector::{
    Authorizer, Connector, DecisionVersions, MemoryBackend, Record, RecordId, TokenTrust,
};
use tatarus_core::{
    BackendName, KeyCustody, ManualClock, Namespace, PersonId, PodUid, ResourceUri, ScopeName,
    SpiffeId, Subject, ToolName, TrustDomain, UnixMillis, UserHandle,
};
use tatarus_crypto::{
    AccessPolicy, KeyManager, RootKeyClass, SignatureAlgorithm, SigningKey, SoftwareKeyStore,
    sha256,
};
use tatarus_net::{
    ExpectedServer, IdentitySource, PeerIdentity, ServerTlsPolicy, WorkloadIdentity, client_config,
    server_config,
};
use tatarus_registry::StateIsolation;
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    Confirmation, ExchangeCaller, ExchangeRequest, MinimalAgentEntry, MinimalBackendEntry,
    MinimalEntryCatalogDoc, MintedToken, OAuthResourceServer, RevocationSet, RootMintRequest,
    SignedEntryCatalog, TokenService, sign_minimal_entry_catalog,
};
use tatarus_trust::{
    Role, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner,
};
use tempfile::TempDir;

pub const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub const DOMAIN: &str = "prod.tatarus.internal";
pub const CONNECTOR_RESOURCE: &str = "https://records.internal/mcp";
pub const CONNECTOR_NAME: &str = "records-connector";
pub const AGENT_NAME: &str = "refund-agent";
pub const AGENT_RESOURCE: &str = "https://refund-agent.internal/a2a";
/// The scope a root addressed to the agent itself carries. The gateway
/// exchanges that root for the connector's scopes.
pub const SELF_SCOPE: &str = "a2a:invoke";
pub const GATEWAY_POD: &str = "pod-00000000-0000-4000-8000-0000000000a1";
pub const AGENT_POD: &str = "pod-00000000-0000-4000-8000-0000000000b2";
pub const OTHER_POD: &str = "pod-00000000-0000-4000-8000-0000000000c3";

pub fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{sa}")).unwrap()
}

pub fn pod(text: &str) -> PodUid {
    PodUid::parse(text).unwrap()
}

pub fn scope(text: &str) -> ScopeName {
    ScopeName::parse(text).unwrap()
}

pub fn domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}

/// The deployment.
/// Issued certificates by workload and pod instance.
type Identities =
    BTreeMap<(SpiffeId, Option<PodUid>), (Arc<IdentitySource>, tatarus_devpki::IssuedIdentity)>;

pub struct World {
    pub ca: tatarus_devpki::DevCa,
    _dir: TempDir,
    /// When everything here is signed and issued. A test that starts the
    /// binary, which reads the system clock, sets it to the real time.
    pub now: UnixMillis,
    pub km: SoftwareKeyStore,
    pub roots: TrustRoots,
    /// The trust-roots document the roots were loaded from.
    pub roots_bytes: Vec<u8>,
    pub reviewer_a: SigningKey,
    pub reviewer_b: SigningKey,
    pub edge: SpiffeId,
    pub gateway: SpiffeId,
    pub agent: SpiffeId,
    pub connector: SpiffeId,
    pub token_service: SpiffeId,
    pub issuer: ResourceUri,
    pub clock: Arc<ManualClock>,
    /// One certificate per workload instance, so a credential bound to the
    /// instance's thumbprint matches the certificate it later presents.
    identities: Mutex<Identities>,
    nonces: operation::Nonces,
    user_key: SigningKey,
    owner_key: SigningKey,
}

impl World {
    pub fn new() -> Self {
        Self::new_at(T0)
    }

    pub fn new_at(now: UnixMillis) -> Self {
        let dir = TempDir::new().unwrap();
        let token_service = spiffe("tatarus-system", "token-service");
        let policy = AccessPolicy {
            issuer: token_service.clone(),
            revocation: spiffe("tatarus-system", "revocation"),
            freshness: spiffe("tatarus-system", "freshness"),
            enrolment: spiffe("tatarus-system", "enrolment"),
            ledger_checkpoint: spiffe("tatarus-system", "audit-ledger"),
            agent_card: spiffe("tatarus-system", "registry"),
            argument_hash: spiffe("tatarus-system", "gateway-hash"),
            session_seal: spiffe("tatarus-system", "gateway-session"),
            approval_code: spiffe("tatarus-system", "approval-verifier"),
            subject_map: token_service.clone(),
        };
        let km = SoftwareKeyStore::create(&dir.path().join("km"), policy).unwrap();
        let days_100 = Duration::from_secs(100 * 24 * 60 * 60);
        let roots_entries: Vec<TrustRoot> = RootKeyClass::ALL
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
        let signers = vec![
            TrustSigner {
                subject: PersonId::parse("person:7f3a9c01").unwrap(),
                key: reviewer_a.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after: now.plus(days_100),
            },
            TrustSigner {
                subject: PersonId::parse("person:7f3a9c02").unwrap(),
                key: reviewer_b.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after: now.plus(days_100),
            },
        ];
        let doc = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: domain(),
            custody: KeyCustody::Evaluation,
            roots: roots_entries,
            signers,
        };
        let bytes = canonical_bytes_of(&doc).unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();
        Self {
            ca: tatarus_devpki::DevCa::generate(&domain()).unwrap(),
            _dir: dir,
            now,
            km,
            roots,
            roots_bytes: bytes,
            reviewer_a,
            reviewer_b,
            edge: spiffe("tatarus-system", "gateway-edge"),
            gateway: spiffe("tatarus-system", "gateway-egress"),
            agent: spiffe("finance", AGENT_NAME),
            connector: spiffe("finance", CONNECTOR_NAME),
            token_service,
            issuer: ResourceUri::parse("https://tokens.tatarus.internal").unwrap(),
            clock: Arc::new(ManualClock::new(now)),
            identities: Mutex::new(BTreeMap::new()),
            nonces: operation::Nonces::default(),
            user_key: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            owner_key: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        }
    }

    pub fn resource(&self) -> ResourceUri {
        ResourceUri::parse(CONNECTOR_RESOURCE).unwrap()
    }

    fn catalog_doc(&self) -> MinimalEntryCatalogDoc {
        let finance = Namespace::parse("finance").unwrap();
        let scopes = BTreeSet::from([scope("records:read"), scope("records:write")]);
        MinimalEntryCatalogDoc {
            federation: Vec::new(),
            schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
            version: 1,
            trust_domain: domain(),
            edge_initiators: BTreeSet::from([self.edge.clone()]),
            forwarding_gateways: BTreeSet::from([self.gateway.clone()]),
            agents: vec![MinimalAgentEntry {
                name: BackendName::parse(AGENT_NAME).unwrap(),
                namespace: finance.clone(),
                spiffe_id: self.agent.clone(),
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
                read_only_tools: BTreeMap::from([(
                    ToolName::parse("get_record").unwrap(),
                    scope("records:read"),
                )]),
                high_impact_tools: BTreeSet::new(),
                external_sink: false,
                cumulative_limits: BTreeMap::new(),
                name: BackendName::parse(CONNECTOR_NAME).unwrap(),
                namespace: finance,
                spiffe_id: self.connector.clone(),
                resource_uri: self.resource(),
                agentic: Some(false),
                supported_scopes: scopes,
                destructive_scopes: BTreeSet::new(),
            }],
        }
    }

    /// The signed entry catalog, as a file on disk holds it.
    pub fn catalog_bytes(&self) -> Vec<u8> {
        let signers: [&dyn tatarus_crypto::Signer; 2] = [&self.reviewer_a, &self.reviewer_b];
        sign_minimal_entry_catalog(&self.catalog_doc(), &self.roots, &signers, 2, self.now).unwrap()
    }

    pub fn catalog(&self) -> SignedEntryCatalog {
        SignedEntryCatalog::load_from_bytes(&self.catalog_bytes(), &self.roots, 2, self.now)
            .unwrap()
    }

    pub fn token_service(&self) -> TokenService {
        TokenService::new(
            self.token_service.clone(),
            self.issuer.clone(),
            SignatureAlgorithm::Es256,
            &self.km,
            self.catalog(),
            self.now,
        )
        .unwrap()
    }

    /// The identity `id` in pod `pod` as a server sees it after a handshake.
    pub async fn peer(&self, id: &SpiffeId, pod: &PodUid) -> PeerIdentity {
        let server = server_config(
            self.source(&self.connector, None),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain()]),
                require_pod_uid: true,
            },
        )
        .unwrap();
        let client = client_config(
            self.source(id, Some(pod)),
            ExpectedServer::Exact(self.connector.clone()),
        )
        .unwrap();
        let (outbound, inbound) = tokio::io::duplex(65_536);
        let (server_result, client_result) =
            tokio::join!(server.accept(inbound), client.connect(outbound));
        client_result.unwrap();
        server_result.unwrap().1
    }

    /// An identity source for `id`, with a certificate that lives an hour
    /// from this world's `now`.
    pub fn source(&self, id: &SpiffeId, pod: Option<&PodUid>) -> Arc<IdentitySource> {
        let key = (id.clone(), pod.cloned());
        let mut identities = self.identities.lock().unwrap();
        if let Some((source, _)) = identities.get(&key) {
            return source.clone();
        }
        let issued = self
            .ca
            .issue_workload(id, pod, Duration::from_secs(3_600), self.now)
            .unwrap();
        let workload = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let source = IdentitySource::fixed(workload, self.clock.clone());
        identities.insert(key, (source.clone(), issued));
        source
    }

    pub async fn gateway_peer(&self) -> PeerIdentity {
        self.peer(&self.gateway, &pod(GATEWAY_POD)).await
    }

    pub async fn agent_peer(&self) -> PeerIdentity {
        self.peer(&self.agent, &pod(AGENT_POD)).await
    }

    /// A root token for the agent toward the connector, as the edge mints it.
    pub fn root(
        &self,
        svc: &mut TokenService,
        agent: &PeerIdentity,
        now: UnixMillis,
    ) -> MintedToken {
        svc.mint_root(
            RootMintRequest {
                session: None,
                edge_caller: self.edge.clone(),
                edge_pod: None,
                client_id: "edge-web".to_owned(),
                sub: Subject::User(UserHandle::from_bytes([0x12; 8])),
                session_started_at: Some(self.now),
                session_ends_at: Some(self.now.plus(Duration::from_secs(7 * 24 * 3_600))),
                entry_agent: BackendName::parse(AGENT_NAME).unwrap(),
                agent_pod_uid: agent.pod_uid().unwrap().clone(),
                agent_cnf: Confirmation::SvidThumbprint(*agent.certificate_thumbprint()),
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
            now,
        )
        .unwrap()
    }

    /// The credential the gateway presents to the connector: the agent's root
    /// exchanged at the gateway, bound to the gateway's certificate.
    pub fn credential(
        &self,
        svc: &mut TokenService,
        gateway: &PeerIdentity,
        agent: &PeerIdentity,
        scopes: &[&str],
        now: UnixMillis,
    ) -> MintedToken {
        let root = self.root(svc, agent, now);
        let pod = agent.pod_uid().unwrap();
        let key = (agent.spiffe_id().clone(), Some(pod.clone()));
        let der = self
            .identities
            .lock()
            .unwrap()
            .get(&key)
            .unwrap()
            .1
            .certificate_der()
            .to_vec();
        let forwarded = self
            .source(&self.token_service, None)
            .current()
            .verify_forwarded_svid(&[der.into()], agent.spiffe_id(), pod, now)
            .unwrap();
        svc.exchange(
            ExchangeRequest {
                canonical_request: None,
                approval: None,
                subject_token: root.compact_jws,
                caller: ExchangeCaller::Gateway {
                    peer: gateway.clone(),
                    actor: forwarded.actor().clone(),
                },
                target_backend: BackendName::parse(CONNECTOR_NAME).unwrap(),
                target_tool: None,
                requested_scopes: scopes.iter().map(|s| scope(s)).collect(),
                operation_binding: None,
            },
            &self.roots,
            &RevocationSet::new(),
            now,
        )
        .unwrap()
    }

    pub fn trust(&self, svc: &TokenService) -> TokenTrust {
        TokenTrust::new(
            self.roots.clone(),
            svc.published_working_certificates().to_vec(),
            svc.catalog(),
            versions(),
        )
    }

    pub fn authorizer(&self, svc: &TokenService) -> Authorizer {
        Authorizer::new(
            OAuthResourceServer::new(
                self.resource(),
                self.issuer.clone(),
                self.token_service.clone(),
            ),
            self.trust(svc),
        )
    }

    /// A credential for the connector that the agent exchanged itself, with
    /// no gateway in the exchange: what an agent that reached the Token
    /// Service directly would hold.
    pub fn direct_credential(
        &self,
        svc: &mut TokenService,
        agent: &PeerIdentity,
        scopes: &[&str],
        now: UnixMillis,
    ) -> MintedToken {
        let root = self.root(svc, agent, now);
        svc.exchange(
            ExchangeRequest {
                canonical_request: None,
                approval: None,
                subject_token: root.compact_jws,
                caller: ExchangeCaller::Direct(agent.clone()),
                target_backend: BackendName::parse(CONNECTOR_NAME).unwrap(),
                target_tool: None,
                requested_scopes: scopes.iter().map(|s| scope(s)).collect(),
                operation_binding: None,
            },
            &self.roots,
            &RevocationSet::new(),
            now,
        )
        .unwrap()
    }

    pub fn connector(&self, svc: &TokenService, backend: Arc<MemoryBackend>) -> Connector {
        Connector::new(self.authorizer(svc), backend, self.clock.clone()).unwrap()
    }
}

fn versions() -> DecisionVersions {
    DecisionVersions {
        registry_version: 1,
        policy_bundle_versions: BTreeMap::from([
            (Namespace::parse("platform").unwrap(), 1),
            (Namespace::parse("finance").unwrap(), 1),
        ]),
    }
}

/// A backend with one record.
pub fn backend(clock: Arc<ManualClock>) -> Arc<MemoryBackend> {
    let backend = MemoryBackend::with_clock(clock);
    backend
        .seed(Record {
            id: RecordId::parse("inv-2026-001").unwrap(),
            body: "Invoice 2026-001: 1,200.00 EUR, due 2026-12-31".to_owned(),
            notes: Vec::new(),
        })
        .unwrap_or_else(|e| panic!("{e}"));
    Arc::new(backend)
}

/// A legacy-era MCP request to the connector's path, in a session the
/// client already holds.
pub fn mcp(body: &str, token: Option<&str>) -> Request<Full<Bytes>> {
    mcp_in_session(body, token, Some("sess-0001"))
}

/// A legacy-era MCP request to the connector's path, with the session
/// header `session` names, or none.
pub fn mcp_in_session(
    body: &str,
    token: Option<&str>,
    session: Option<&str>,
) -> Request<Full<Bytes>> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(CONNECTOR_RESOURCE)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(
            "mcp-protocol-version",
            HeaderValue::from_static("2025-06-18"),
        );
    if let Some(session) = session {
        request = request.header("mcp-session-id", HeaderValue::from_str(session).unwrap());
    }
    if let Some(token) = token {
        request = request.header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
    }
    request
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

pub fn tools_call(id: u64, name: &str, arguments: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{arguments}}}}}"#
    )
}

pub fn get_record(id: u64, record: &str) -> String {
    tools_call(id, "get_record", &format!(r#"{{"record_id":"{record}"}}"#))
}

pub fn annotate(id: u64, record: &str, note: &str, key: &str) -> String {
    tools_call(
        id,
        "annotate_record",
        &format!(r#"{{"record_id":"{record}","note":"{note}","idempotency_key":"{key}"}}"#),
    )
}

/// The response body as JSON.
pub async fn body_json(response: http::Response<Full<Bytes>>) -> serde_json::Value {
    use http_body_util::BodyExt;
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    }
}
