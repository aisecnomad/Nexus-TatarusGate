//! Deployed Token Service–hosted Approval Desk (`APR-007`) and end-to-end
//! write-ceremony tests over real mutual TLS.
//!
//! Covers:
//! 1. Static configuration validation, non-mutating `check-config` preflight,
//!    durable Registry rollback protection, PostgreSQL counter writer isolation,
//!    and mutual exclusion with `start_approval_pilot`.
//! 2. Real `Config::start()` daemon hosting `DeskApi` on a separate mTLS
//!    listener: caller role separation (`intake_callers` vs `ceremony_callers`),
//!    pinned `WebhookNotifier` delivery, `RemoteDesk` WebAuthn ES256 ceremony,
//!    atomic in-process handoff to `TokenEndpoint::hold_approval_ticket` (zero
//!    wire export of approved tickets), `signCount` rollback refusal, and
//!    coordinated graceful shutdown of both listeners.
//! 3. In-process redemption against a live mTLS `WalStore`. A test-only
//!    software signer reports `KeyCustody::Hardware` to exercise the custody
//!    decision. This test provides no evidence of HSM operation or deployed
//!    hardware custody. It exercises intake → `WebhookNotifier`
//!    → `RemoteDesk` WebAuthn ceremony → atomic in-process ticket handoff →
//!    WAL `DispatchIntent` via `IntentPump` → forwarding gateway `POST /v1/token/exchange`
//!    with `ForwardedProof` → `200 OK` approval-bound JWT carrying `approval == H`
//!    + durable `ApprovalUse` and `Mint` records on the WAL + single-use
//!      refusal on replay.
//! 4. An evaluation-custody annotation on the hosted Desk. The independent
//!    task and user grants bind the connector request. The Desk hands off
//!    locally, then strict WAL custody prevents dispatch. No annotation is
//!    committed and the test authenticators do not represent human consent.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject};
use serde_json::{Value, json};
use tatarus_approval::{
    ChallengeId, RelyingParty, SINGLE_APPROVER_TTL, SignedDecision, encoded_challenge_for,
};
use tatarus_approval_verifier::wire::{
    ApproversWire, AssertionSubmission, CodeModeWire, Decision, DisplayWire, ExclusionsWire,
    HoldIntake, PreviewBindingWire, SubjectWire, TicketIntake,
};
use tatarus_approval_verifier::{
    ApprovalHandoff, DeskApi, DeskError, DeskLimits, HandoffRefused, LocalDesk, OutcomeKind,
    RemoteDesk, StateWire, TicketDesk, TicketStatus, WebhookNotifier,
};
use tatarus_canon::Value as CanonValue;
use tatarus_core::{
    ActionClass, AutonomyLevel, BackendName, Clock, DataZone, Effect, GroupName, KeyCustody,
    ManualClock, Namespace, OperationId, PersonId, PodUid, Reason, ResourceUri, RouteId, RuleId,
    ScopeName, Sha256Digest, SpiffeId, Subject, SystemClock, TicketId, ToolName, TrustDomain,
    TrustTier, UnixMillis,
};
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
    SignatureAlgorithm, SigningKey, SoftwareKeyStore, b64_encode, b64url_decode_strict,
    b64url_encode, sha256,
};
use tatarus_devpki::{DevCa, IssuedIdentity};
use tatarus_exchange_proof::{ExchangeRequest as ProofExchangeRequest, sign as sign_proof};
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, ServerLimits, ServerTlsPolicy,
    WorkloadIdentity, json_response, read_limited_within, serve, server_config,
};
use tatarus_registry::pin::{Pin, pin_tool_definition};
use tatarus_registry::{
    AgentEntry, ApproverEntry, BackendEntry, Credential, CredentialId, EdgeEntry, Grant,
    GroupEntry, Registry, RegistryFile, RotaEntry, RotaSchedule, RouteEntry, Shift, SourceLabels,
    StateIsolation, ToolEntry, sign_registry,
};
use tatarus_revocation_state::revocation::{Authority as RevocationAuthority, Replica};
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    IntentFeed, MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc, TokenService,
    sign_minimal_entry_catalog,
};
use tatarus_tokend::config::Config;
use tatarus_tokend::feed::IntentPump;
use tatarus_tokend::wire::{
    ActorBody, ConfirmationBody, EXCHANGE_PATH, ExchangeBody, HEALTH_PATH, HealthBody,
    OperationBody, ProofBody, ROOT_PATH, RootBody, TOKEN_EXCHANGE_GRANT, TokenResponse,
};
use tatarus_tokend::{
    AdmissionLimits, EndpointParts, MemoryReplayStore, PodBindingJournal, ReplicaView,
    TokenEndpoint, WalMintLog,
};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, Role, TRUST_ROOTS_SCHEMA, TrustRoot,
    TrustRoots, TrustRootsDocument, TrustSigner, WorkingKeyClass, issue_key_certificate,
    issue_node_certificate,
};
use tatarus_wal::statement::{BundleVersions, DispatchIntent, Statement};
use tatarus_wal::{
    FramedLogOptions, MtlsTransport, NodeSigner, ReplicaConfig, ReplicaSpec, Replication,
    StatementKind, WalAccess, WalClient, WalProfile, WalStore,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};

#[path = "deployed_write_ceremony/annotation.rs"]
mod annotation;
#[path = "deployed_write_ceremony/replication.rs"]
mod replication;

const DOMAIN: &str = "prod.tatarus.internal";
const ORIGIN: &str = "https://approve.tatarus.internal";
const RP_ID: &str = "approve.tatarus.internal";
const RULE: &str = "finance::refund_approval";
const HOUR: Duration = Duration::from_secs(60 * 60);
const PREVIEW_SUMMARY: &str = "Refund 250.00 USD on order ord_42";

fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{sa}")).unwrap()
}

fn name(text: &str) -> BackendName {
    BackendName::parse(text).unwrap()
}

/// Integration-test stand-in for the custody decision. All keys remain software backed.
struct HardwareManager<'a>(&'a SoftwareKeyStore);

impl KeyManager for HardwareManager<'_> {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Hardware
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        self.0.root_public_key(class)
    }

    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        self.0.sign_with_root(class, caller, message)
    }

    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        self.0.derive(master, caller, info)
    }
}

fn fixed_es256_to_der(fixed: &[u8]) -> Vec<u8> {
    assert_eq!(fixed.len(), 64);
    let r = encode_der_int(&fixed[..32]);
    let s = encode_der_int(&fixed[32..]);
    let seq_len = u8::try_from(r.len().saturating_add(s.len())).unwrap();
    let mut out = Vec::with_capacity(2_usize.saturating_add(r.len()).saturating_add(s.len()));
    out.push(0x30);
    out.push(seq_len);
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    out
}

fn encode_der_int(raw_32: &[u8]) -> Vec<u8> {
    let first_non_zero = raw_32.iter().position(|&b| b != 0).unwrap_or(31);
    let trimmed = &raw_32[first_non_zero..];
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let len = u8::try_from(trimmed.len().saturating_add(usize::from(needs_pad))).unwrap();
    let mut out = Vec::with_capacity(2_usize.saturating_add(usize::from(len)));
    out.push(0x02);
    out.push(len);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

fn sign_webauthn_approve(
    rp: &RelyingParty,
    key: &SigningKey,
    challenge_id_b64: &str,
    h_prefixed: &str,
    sign_count: u32,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let id: [u8; 32] = b64url_decode_strict(challenge_id_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let h = Sha256Digest::from_prefixed(h_prefixed).unwrap();
    let challenge_b64 =
        encoded_challenge_for(SignedDecision::Approve, &ChallengeId::from_bytes(id), &h);
    let client_data_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge_b64}","origin":"{}","crossOrigin":false}}"#,
        rp.origin()
    )
    .into_bytes();

    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(rp.rp_id_hash());
    auth_data.push(0x05);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let client_hash = sha256(&client_data_json);
    let mut signed = Vec::with_capacity(auth_data.len().saturating_add(32));
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(client_hash.as_bytes());
    let fixed_sig = key.sign(&signed).unwrap();
    let signature_der = fixed_es256_to_der(&fixed_sig);
    (auth_data, client_data_json, signature_der)
}

fn tool_def(tool_name: &str, description: &str) -> CanonValue {
    let mut obj = tatarus_canon::Object::new();
    obj.insert("name", CanonValue::from(tool_name)).unwrap();
    obj.insert("description", CanonValue::from(description))
        .unwrap();
    let mut schema = tatarus_canon::Object::new();
    schema.insert("type", CanonValue::from("object")).unwrap();
    obj.insert("inputSchema", CanonValue::Object(schema))
        .unwrap();
    CanonValue::Object(obj)
}

/// Complete test fixture with pinned TrustRoots, signed EntryCatalog, signed
/// Registry (including an enrolled WebAuthn approver `person:alice`), WAL node
/// chains, and DevCa mTLS identities.
struct Fixture {
    dir: TempDir,
    now: UnixMillis,
    ca: DevCa,
    service: SpiffeId,
    edge: SpiffeId,
    gateway: SpiffeId,
    processor: SpiffeId,
    specialist: SpiffeId,
    verifier: SpiffeId,
    notifier: SpiffeId,
    wal_id: SpiffeId,
    revocation_id: SpiffeId,
    reviewers: [SigningKey; 2],
    roots_bytes: Vec<u8>,
    roots: Arc<TrustRoots>,
    node_key: SigningKey,
    node_chain: NodeChain,
    processor_wal_key: SigningKey,
    processor_wal_chain: NodeChain,
    alice_key: SigningKey,
    alice_cred_id: CredentialId,
    refund_tool_pin: Pin,
}

impl Fixture {
    fn new(custody: KeyCustody, now: UnixMillis) -> Self {
        Self::with_node_pod(custody, now, None)
    }

    fn with_node_pod(custody: KeyCustody, now: UnixMillis, node_pod: Option<PodUid>) -> Self {
        let dir = TempDir::new().unwrap();
        let before = UnixMillis(now.0.saturating_sub(3_600_000));
        let after = now.plus(HOUR.saturating_mul(24 * 100));
        let domain = TrustDomain::parse(DOMAIN).unwrap();
        let ca = DevCa::generate(&domain).unwrap();

        let service = spiffe("tatarus-system", "token-service");
        let edge = spiffe("tatarus-system", "gateway-edge");
        let gateway = spiffe("tatarus-system", "gateway");
        let processor = spiffe("tatarus-system", "extproc");
        let specialist = spiffe("finance", "specialist-agent");
        let verifier = spiffe("tatarus-system", "approval-verifier");
        let notifier = spiffe("tatarus-system", "approval-notifier");
        let wal_id = spiffe("tatarus-system", "wal-0");
        let revocation_id = spiffe("tatarus-system", "revocation");
        let enrolment = spiffe("tatarus-system", "enrolment");

        let store = SoftwareKeyStore::create(
            &dir.path().join("km"),
            AccessPolicy {
                issuer: service.clone(),
                revocation: revocation_id.clone(),
                freshness: spiffe("tatarus-system", "freshness"),
                enrolment: enrolment.clone(),
                ledger_checkpoint: spiffe("tatarus-system", "audit-ledger"),
                agent_card: spiffe("tatarus-system", "registry"),
                argument_hash: spiffe("tatarus-system", "gateway-hash"),
                session_seal: spiffe("tatarus-system", "gateway-session"),
                approval_code: verifier.clone(),
                subject_map: service.clone(),
            },
        )
        .unwrap();
        let hardware = HardwareManager(&store);
        let manager: &dyn KeyManager = match custody {
            KeyCustody::Hardware => &hardware,
            KeyCustody::Evaluation => &store,
        };

        let reviewers = [
            SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
            SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
        ];
        let document = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: domain,
            custody,
            roots: RootKeyClass::ALL
                .into_iter()
                .map(|class| TrustRoot {
                    class,
                    key: manager.root_public_key(class).unwrap(),
                    not_before: before,
                    not_after: after,
                })
                .collect(),
            signers: reviewers
                .iter()
                .zip(["person:rev-1", "person:rev-2"])
                .map(|(key, person)| TrustSigner {
                    subject: PersonId::parse(person).unwrap(),
                    key: key.public_key(),
                    roles: BTreeSet::from([Role::RegistryReviewer]),
                    not_after: after,
                })
                .collect(),
        };
        let roots_bytes = tatarus_canon::canonical_bytes_of(&document).unwrap();
        let roots = Arc::new(TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap());

        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_cert = issue_key_certificate(
            manager,
            RootKeyClass::Enrolment,
            &enrolment,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: enrolment.clone(),
                pod_uid: None,
                issued_at: before,
                not_before: before,
                not_after: now.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();

        let issue_node = |subject: &SpiffeId| {
            let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
            let chain = issue_node_certificate(
                &enrolment_key,
                &enrolment_cert,
                NodeCertificateRequest {
                    key: key.public_key(),
                    subject: subject.clone(),
                    pod_uid: if subject == &service {
                        node_pod.clone()
                    } else {
                        None
                    },
                    issued_at: before,
                    not_before: before,
                    not_after: now.plus(HOUR),
                },
            )
            .unwrap();
            (key, chain)
        };
        let (node_key, node_chain) = issue_node(&service);
        let (processor_wal_key, processor_wal_chain) = issue_node(&processor);
        drop(store);

        let alice_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let alice_cred_id = CredentialId::parse(&b64url_encode(&[0x42; 16])).unwrap();
        let refund_def = tool_def("pay.refund", "Issue a customer refund.");
        let refund_tool_pin = pin_tool_definition(&refund_def).unwrap();

        let fixture = Self {
            dir,
            now,
            ca,
            service,
            edge,
            gateway,
            processor,
            specialist,
            verifier,
            notifier,
            wal_id,
            revocation_id,
            reviewers,
            roots_bytes,
            roots,
            node_key,
            node_chain,
            processor_wal_key,
            processor_wal_chain,
            alice_key,
            alice_cred_id,
            refund_tool_pin,
        };
        fs::create_dir(fixture.path("state")).unwrap();
        fixture.write("trust-roots.json", &fixture.roots_bytes);
        fixture.write_catalog(&fixture.catalog_doc(1));
        fixture.write("node.key", &fixture.node_key.to_pkcs8().unwrap());
        fixture.write(
            "node-chain.json",
            &serde_json::to_vec(&fixture.node_chain).unwrap(),
        );
        fixture.write("code-master.key", &[0x5a; 32]);
        fixture.write_registry("registry.json", 1, false);
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, file: &str, bytes: &[u8]) {
        let path = self.path(file);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn catalog_doc(&self, version: u64) -> MinimalEntryCatalogDoc {
        let finance = Namespace::parse("finance").unwrap();
        let invoke = ScopeName::parse("a2a:invoke").unwrap();
        let refund = ScopeName::parse("payments:refund").unwrap();
        MinimalEntryCatalogDoc {
            federation: Vec::new(),
            schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
            version,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            edge_initiators: BTreeSet::from([self.edge.clone()]),
            forwarding_gateways: BTreeSet::from([self.gateway.clone()]),
            agents: vec![
                MinimalAgentEntry {
                    name: name("planner-agent"),
                    namespace: finance.clone(),
                    spiffe_id: spiffe("finance", "planner-agent"),
                    resource_uri: Some(ResourceUri::parse("https://planner.internal/a2a").unwrap()),
                    image_digest: sha256(b"planner-image-v1"),
                    state_isolation: Some(StateIsolation::PerTxnPod),
                    max_hops: Some(2),
                    supported_scopes: BTreeSet::new(),
                    allowed_targets: BTreeMap::from([(
                        name("specialist-agent"),
                        BTreeSet::from([invoke.clone()]),
                    )]),
                },
                MinimalAgentEntry {
                    name: name("specialist-agent"),
                    namespace: finance.clone(),
                    spiffe_id: self.specialist.clone(),
                    resource_uri: Some(
                        ResourceUri::parse("https://specialist.internal/a2a").unwrap(),
                    ),
                    image_digest: sha256(b"specialist-image-v1"),
                    state_isolation: Some(StateIsolation::SingleUser),
                    max_hops: Some(2),
                    supported_scopes: BTreeSet::from([invoke]),
                    allowed_targets: BTreeMap::from([(
                        name("payments-mcp"),
                        BTreeSet::from([refund.clone()]),
                    )]),
                },
            ],
            backends: vec![MinimalBackendEntry {
                name: name("payments-mcp"),
                namespace: finance,
                spiffe_id: spiffe("finance", "payments-mcp"),
                resource_uri: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
                agentic: Some(false),
                supported_scopes: BTreeSet::from([refund.clone()]),
                cumulative_limits: BTreeMap::new(),
                high_impact_tools: BTreeSet::from([ToolName::parse("pay.refund").unwrap()]),
                read_only_tools: BTreeMap::new(),
                external_sink: false,
                destructive_scopes: BTreeSet::from([refund]),
            }],
        }
    }

    fn write_catalog(&self, doc: &MinimalEntryCatalogDoc) {
        let signers: [&dyn tatarus_crypto::Signer; 2] = [&self.reviewers[0], &self.reviewers[1]];
        let bytes = sign_minimal_entry_catalog(doc, &self.roots, &signers, 2, self.now).unwrap();
        self.write("entry-catalog.json", &bytes);
    }

    fn registry_file(&self, version: u64, alice_revoked: bool) -> RegistryFile {
        let enrolled_at = UnixMillis(self.now.0.saturating_sub(60_000));
        let mut backend = BackendEntry::new(
            name("payments-mcp"),
            Namespace::parse("finance").unwrap(),
            spiffe("finance", "payments-mcp"),
            "payments.internal:8443",
            ResourceUri::parse("https://payments.internal/mcp").unwrap(),
        )
        .with_agentic(false)
        .with_trust_tier(TrustTier::new(1).unwrap());
        let preview_def = tool_def("pay.preview_refund", "Preview a customer refund.");
        let preview_pin = pin_tool_definition(&preview_def).unwrap();
        let preview_tool = ToolEntry::new(
            ToolName::parse("pay.preview_refund").unwrap(),
            preview_def,
            preview_pin,
            ScopeName::parse("payments:read").unwrap(),
        )
        .with_effect(Effect::ReadOnly)
        .with_action_classes(vec![ActionClass::InternalRecord])
        .with_source_labels(SourceLabels::new(false, false))
        .with_output_zone(DataZone::Zone2)
        .with_idempotent(true);

        let status_def = tool_def("pay.refund_status", "Check customer refund status.");
        let status_pin = pin_tool_definition(&status_def).unwrap();
        let status_tool = ToolEntry::new(
            ToolName::parse("pay.refund_status").unwrap(),
            status_def,
            status_pin,
            ScopeName::parse("payments:read").unwrap(),
        )
        .with_effect(Effect::ReadOnly)
        .with_action_classes(vec![ActionClass::InternalRecord])
        .with_source_labels(SourceLabels::new(false, false))
        .with_output_zone(DataZone::Zone2)
        .with_idempotent(true);

        let refund_def = tool_def("pay.refund", "Issue a customer refund.");
        let mut refund_tool = ToolEntry::new(
            ToolName::parse("pay.refund").unwrap(),
            refund_def,
            self.refund_tool_pin.clone(),
            ScopeName::parse("payments:refund").unwrap(),
        )
        .with_effect(Effect::Destructive)
        .with_action_classes(vec![ActionClass::FinancialTransaction])
        .with_source_labels(SourceLabels::new(false, true))
        .with_output_zone(DataZone::Zone2)
        .with_idempotent(false);
        refund_tool.preview_tool = Some(ToolName::parse("pay.preview_refund").unwrap());
        refund_tool.status_tool = Some(ToolName::parse("pay.refund_status").unwrap());
        refund_tool.idempotency_key_argument = Some("idempotencyKey".to_owned());
        refund_tool.backend_enforces_preview_digest = true;
        backend.tools = vec![preview_tool, status_tool, refund_tool];

        let planner = AgentEntry::new(
            name("planner-agent"),
            spiffe("finance", "planner-agent"),
            ResourceUri::parse("https://planner.internal/a2a").unwrap(),
            PersonId::parse("person:owner-planner").unwrap(),
        )
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_autonomy_level(AutonomyLevel::L2)
        .with_state_isolation(StateIsolation::PerTxnPod);

        let mut agent = AgentEntry::new(
            name("specialist-agent"),
            self.specialist.clone(),
            ResourceUri::parse("https://specialist.internal/a2a").unwrap(),
            PersonId::parse("person:owner-specialist").unwrap(),
        )
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_autonomy_level(AutonomyLevel::L2)
        .with_state_isolation(StateIsolation::SingleUser);
        agent.grants = vec![Grant {
            backend: name("payments-mcp"),
            scopes: vec![
                ScopeName::parse("payments:read").unwrap(),
                ScopeName::parse("payments:refund").unwrap(),
            ],
        }];

        let mut edge = EdgeEntry::new(
            name("edge-main"),
            self.edge.clone(),
            "https://idp.tatarus.example",
        );
        edge.client_ids = vec!["web-app".to_owned()];
        edge.may_start = vec![name("planner-agent"), name("specialist-agent")];

        let mut route = RouteEntry::new(
            RouteId::parse("payments-route").unwrap(),
            Namespace::parse("finance").unwrap(),
            name("payments-mcp"),
            false,
        );
        route.rate_per_minute = Some(600);

        let alice = ApproverEntry {
            person: PersonId::parse("person:alice").unwrap(),
            user: None,
            credentials: vec![Credential {
                credential_id: self.alice_cred_id.clone(),
                public_key: self.alice_key.public_key(),
                rp_id: RP_ID.to_owned(),
                enrolled_at,
            }],
            revoked: alice_revoked,
        };

        RegistryFile::new(version, self.roots.trust_domain().clone(), self.now)
            .with_backend(backend)
            .with_agent(planner)
            .with_agent(agent)
            .with_edge(edge)
            .with_route(route)
            .with_approver(alice)
            .with_group(GroupEntry {
                name: GroupName::parse("finance-approvers").unwrap(),
                members: vec![PersonId::parse("person:alice").unwrap()],
            })
            .with_rota(RotaEntry {
                name: GroupName::parse("finance-oncall").unwrap(),
                schedule: RotaSchedule::Shifts(vec![Shift {
                    person: PersonId::parse("person:alice").unwrap(),
                    from: UnixMillis(self.now.0.saturating_sub(3_600_000)),
                    until: self.now.plus(HOUR.saturating_mul(24)),
                }]),
            })
    }

    fn registry_bytes(&self, version: u64, alice_revoked: bool) -> Vec<u8> {
        let file = self.registry_file(version, alice_revoked);
        let [first, second] = &self.reviewers;
        let envelope = sign_registry(&file, &[first, second]).unwrap();
        tatarus_canon::canonical_bytes_of(&envelope).unwrap()
    }

    fn write_registry(&self, filename: &str, version: u64, alice_revoked: bool) {
        let bytes = self.registry_bytes(version, alice_revoked);
        self.write(filename, &bytes);
    }

    fn identity_source(
        &self,
        id: &SpiffeId,
        pod: Option<&PodUid>,
        clock: Arc<dyn Clock>,
    ) -> (Arc<IdentitySource>, IssuedIdentity) {
        let issued = self
            .ca
            .issue_workload(id, pod, HOUR.saturating_mul(2), self.now)
            .unwrap();
        let workload = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        (IdentitySource::fixed(workload, clock), issued)
    }

    fn config_json(
        &self,
        wal_port: u16,
        revocation_port: u16,
        notifier_port: u16,
        entry_pub: &PathBuf,
        freshness_pub: &PathBuf,
    ) -> Value {
        let service_cert = self
            .ca
            .issue_workload(
                &self.service,
                Some(&PodUid::parse("pod-tokend-0").unwrap()),
                HOUR.saturating_mul(2),
                self.now,
            )
            .unwrap();
        self.write("tokend-cert.pem", service_cert.cert_chain_pem().as_bytes());
        self.write("tokend-key.pem", service_cert.private_key_pem().as_bytes());
        self.write("ca.pem", self.ca.bundle_pem().as_bytes());

        json!({
            "bind": "127.0.0.1:0",
            "identity": {
                "certificate_chain": self.path("tokend-cert.pem"),
                "private_key": self.path("tokend-key.pem"),
                "trust_bundle": self.path("ca.pem"),
            },
            "trust_roots": self.path("trust-roots.json"),
            "trust_roots_sha256": sha256(&self.roots_bytes),
            "issuer": "https://tokens.tatarus.internal",
            "entry_catalog": self.path("entry-catalog.json"),
            "entry_catalog_reviewers": 2,
            "key_store": self.path("km"),
            "state_dir": self.path("state"),
            "replay": "single_replica_memory",
            "receipt_wal": {
                "replicas": [{
                    "host": "127.0.0.1",
                    "port": wal_port,
                    "identity": self.wal_id,
                }],
                "node_key": self.path("node.key"),
                "node_chain": self.path("node-chain.json"),
                "deadline_ms": 1000,
            },
            "revocation": {
                "host": "127.0.0.1",
                "port": revocation_port,
                "authority": self.revocation_id,
                "cluster": "cluster-a",
                "entry_key": entry_pub,
                "freshness_key": freshness_pub,
            },
            "intent_feed": {
                "replica": {
                    "host": "127.0.0.1",
                    "port": wal_port,
                    "identity": self.wal_id,
                },
                "grants": [{
                    "workload": self.processor,
                    "kinds": ["dispatch_intent"],
                }],
                "poll_ms": 100,
            },
            "request_timeout_ms": 1500,
            "approval_desk": {
                "bind": "127.0.0.1:0",
                "origin": ORIGIN,
                "rp_id": RP_ID,
                "registry": self.path("registry.json"),
                "code_master_secret": self.path("code-master.key"),
                "intake_callers": [self.processor],
                "ceremony_callers": [self.verifier],
                "notifier": {
                    "host": "127.0.0.1",
                    "port": notifier_port,
                    "identity": self.notifier,
                    "path": "/v1/approval-notices",
                    "timeout_ms": 2000,
                },
                "authenticator_counter": "single_replica_memory",
            },
        })
    }

    fn load_config(&self, value: &Value) -> anyhow::Result<Config> {
        let path = self.path("tokend.json");
        self.write("tokend.json", &serde_json::to_vec(value).unwrap());
        Config::load(&path)
    }

    fn state_files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.path("state"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

fn refused<T>(result: anyhow::Result<T>) -> String {
    format!("{:#}", result.err().expect("expected error"))
}

fn build_refund_intake(
    fixture: &Fixture,
    ticket_id: &str,
    txn: &str,
    created_at: UnixMillis,
    preview_digest: Sha256Digest,
) -> TicketIntake {
    TicketIntake {
        ticket_id: ticket_id.to_owned(),
        tenant: "finance".to_owned(),
        subject: SubjectWire {
            backend: "payments-mcp".to_owned(),
            tool: "pay.refund".to_owned(),
            tool_pin: fixture.refund_tool_pin.digest,
            arguments: json!({
                "amount_minor": 25000,
                "currency": "USD",
                "idempotencyKey": "idem-refund-42",
                "order_id": "ord_42"
            }),
            idempotency_key: Some("idem-refund-42".to_owned()),
            target: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
            sub: Subject::Service(spiffe("finance", "scheduler")),
            actor_chain: vec![
                spiffe("finance", "planner-agent"),
                fixture.specialist.clone(),
            ],
            txn: txn.to_owned(),
            policy_version: sha256(br#"{"platform":4}"#).to_prefixed(),
            holding_rules: vec![RuleId::parse(RULE).unwrap()],
            scopes: vec![ScopeName::parse("payments:refund").unwrap()],
            ticket_nonce: "11".repeat(32),
            expires_at: created_at.plus(SINGLE_APPROVER_TTL),
            preview: PreviewBindingWire::Digest {
                digest: preview_digest,
                enforced_at_commit: true,
            },
        },
        action_classes: vec![ActionClass::FinancialTransaction],
        effect: Effect::Destructive,
        holds: vec![HoldIntake {
            rule: RULE.to_owned(),
            approvers: ApproversWire::Group {
                group: "finance-approvers".to_owned(),
                rota: "finance-oncall".to_owned(),
            },
            approver_count: 1,
            code_mode: CodeModeWire::Entry,
        }],
        created_at,
        async_ttl_ms: None,
        max_wrong_code_attempts: None,
        min_read_ms: None,
        distinct_person_across_rules: Some(true),
        display: DisplayWire {
            preview_summary: Some(PREVIEW_SUMMARY.to_owned()),
            ..DisplayWire::default()
        },
        exclusions: ExclusionsWire::default(),
    }
}

async fn send_mtls_json(
    client: &Client,
    addr: SocketAddr,
    expected: &SpiffeId,
    method: Method,
    path: &str,
    body: Option<&[u8]>,
) -> (StatusCode, Bytes) {
    let destination = Destination {
        address: Address::new(&addr.ip().to_string(), addr.port()).unwrap(),
        expected: ExpectedServer::Exact(expected.clone()),
    };
    let mut builder = Request::builder().method(method).uri(path);
    let payload = match body {
        Some(bytes) => {
            builder = builder.header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Bytes::copy_from_slice(bytes)
        }
        None => Bytes::new(),
    };
    let request = builder.body(Full::new(payload)).unwrap();
    let response = client
        .send(&destination, request, Duration::from_secs(5))
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, bytes)
}

struct CapturedNotice {
    peer: SpiffeId,
    code: String,
    ticket_id: String,
    h: String,
}

async fn start_webhook_notifier(
    fixture: &Fixture,
    clock: Arc<dyn Clock>,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedNotice>>>,
    oneshot::Sender<()>,
) {
    let (id_source, _) = fixture.identity_source(&fixture.notifier, None, clock);
    let tls = server_config(
        id_source,
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([fixture.roots.trust_domain().clone()]),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<Vec<CapturedNotice>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let (stop_tx, stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = serve(
            listener,
            tls,
            ServerLimits::default(),
            move |request: Request<Incoming>, peer| {
                let sink = Arc::clone(&sink);
                async move {
                    let body = read_limited_within(
                        request.into_body(),
                        64 * 1024,
                        tokio::time::Instant::now()
                            .checked_add(Duration::from_secs(2))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    let notices = parsed.as_array().unwrap();
                    let mut guard = sink.lock().unwrap();
                    for item in notices {
                        guard.push(CapturedNotice {
                            peer: peer.spiffe_id().clone(),
                            code: item["notice"]["code"].as_str().unwrap().to_owned(),
                            ticket_id: item["notice"]["ticket_id"].as_str().unwrap().to_owned(),
                            h: item["notice"]["h"].as_str().unwrap().to_owned(),
                        });
                    }
                    json_response(StatusCode::OK, b"{}".to_vec())
                }
            },
            async move {
                stop_rx.await.ok();
            },
        )
        .await;
    });
    (addr, captured, stop_tx)
}

async fn start_live_wal(
    fixture: &Fixture,
    clock: Arc<dyn Clock>,
    access: WalAccess,
    profile: WalProfile,
) -> (SocketAddr, PathBuf, oneshot::Sender<()>) {
    start_wal_member(
        fixture,
        clock,
        access,
        profile,
        &fixture.wal_id,
        "wal-replica",
    )
    .await
}

async fn start_wal_member(
    fixture: &Fixture,
    clock: Arc<dyn Clock>,
    access: WalAccess,
    profile: WalProfile,
    identity: &SpiffeId,
    directory: &str,
) -> (SocketAddr, PathBuf, oneshot::Sender<()>) {
    let wal_dir = fixture.path(directory);
    fs::create_dir(&wal_dir).unwrap();
    fs::set_permissions(&wal_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let (store, opened) =
        WalStore::open_for(&wal_dir, FramedLogOptions::default(), profile).unwrap();
    let (id_source, _) = fixture.identity_source(identity, None, clock.clone());
    let tls = server_config(
        id_source,
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([fixture.roots.trust_domain().clone()]),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = ReplicaConfig {
        identity: identity.clone(),
        access,
        roots: fixture.roots.clone(),
        clock,
        limits: ReplicaConfig::default_limits(),
        access_version: 1,
        access_digest: sha256(b"wal-access-v1"),
        access_not_before: None,
        access_not_after: None,
        publication: None,
    };
    let (stop_tx, stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = tatarus_wal::serve(listener, tls, store, opened, config, async move {
            stop_rx.await.ok();
        })
        .await;
    });
    (addr, wal_dir, stop_tx)
}

async fn start_live_revocation(
    fixture: &Fixture,
    clock: Arc<dyn Clock>,
) -> (
    SocketAddr,
    PathBuf,
    PathBuf,
    watch::Sender<()>,
    oneshot::Sender<()>,
) {
    let journal = fixture.path("revocation-kills");
    RevocationAuthority::initialize(&journal).unwrap();
    let entry_key = signing_key_from_seed(&[0x19; 32]).unwrap();
    let freshness_key = signing_key_from_seed(&[0x29; 32]).unwrap();
    let entry_pub = fixture.path("rev-entry.pub");
    let freshness_pub = fixture.path("rev-freshness.pub");
    fixture.write("rev-entry.pub", entry_key.public_key().as_bytes());
    fixture.write("rev-freshness.pub", freshness_key.public_key().as_bytes());

    let authority = Arc::new(Mutex::new(
        RevocationAuthority::open(&journal, "cluster-a", entry_key, freshness_key).unwrap(),
    ));
    let (updates_tx, updates_rx) = watch::channel(());
    let (id_source, _) = fixture.identity_source(&fixture.revocation_id, None, clock);
    let tls = server_config(
        id_source,
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([fixture.roots.trust_domain().clone()]),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let readers = BTreeSet::from([fixture.service.clone()]);
    tokio::spawn(async move {
        let _ = tatarus_revocation_api::serve_distribution(
            listener,
            tls,
            authority,
            readers,
            updates_rx,
            async move {
                stop_rx.await.ok();
            },
        )
        .await;
    });
    (addr, entry_pub, freshness_pub, updates_tx, stop_tx)
}

#[test]
fn cli_pins_both_listener_roles_before_startup() {
    let fixture = Fixture::new(KeyCustody::Evaluation, SystemClock.now());
    fixture.write("entry.pub", &[7; 32]);
    fixture.write("freshness.pub", &[8; 32]);
    let mut config = fixture.config_json(
        7000,
        7100,
        7200,
        &fixture.path("entry.pub"),
        &fixture.path("freshness.pub"),
    );
    config["bind"] = json!("0.0.0.0:8443");
    config["approval_desk"]["bind"] = json!("0.0.0.0:8444");
    let run = |command: &str, args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_tatarus-tokend"))
            .arg(command)
            .arg("--config")
            .arg(fixture.path("tokend.json"))
            .args(args)
            .env("TOKIO_WORKER_THREADS", "1")
            .output()
            .unwrap()
    };
    let enabled = [
        "--expected-token-port",
        "8443",
        "--expected-desk-port",
        "8444",
    ];
    let disabled = ["--expected-token-port", "8443"];
    fixture.load_config(&config).unwrap();
    assert!(run("check-config", &enabled).status.success());
    assert!(!run("check-config", &disabled).status.success());
    assert!(
        !run("check-config", &["--expected-desk-port", "8444"])
            .status
            .success()
    );
    assert!(
        !run("check-config", &["--expected-token-port", "0"])
            .status
            .success()
    );
    config["approval_desk"]["bind"] = json!("0.0.0.0:9444");
    fixture.load_config(&config).unwrap();
    assert!(!run("check-config", &enabled).status.success());
    config["bind"] = json!("0.0.0.0:8444");
    config["approval_desk"]["bind"] = json!("0.0.0.0:8443");
    // If the expected ports are ignored, fail opening the key store before serving.
    config["key_store"] = json!(fixture.path("missing"));
    fixture.load_config(&config).unwrap();
    let swapped = run("serve", &enabled);
    assert!(!swapped.status.success());
    assert!(String::from_utf8_lossy(&swapped.stderr).contains("--expected-token-port"));
    config["key_store"] = json!(fixture.path("km"));
    config["bind"] = json!("0.0.0.0:8443");
    config["approval_desk"] = Value::Null;
    fixture.load_config(&config).unwrap();
    assert!(!run("check-config", &enabled).status.success());
    assert!(run("check-config", &disabled).status.success());
    assert!(fixture.state_files().is_empty());
}

#[tokio::test]
async fn hosted_approval_desk_config_validation_and_preflight_refusals() {
    let fixture = Fixture::new(KeyCustody::Evaluation, SystemClock.now());
    let entry_pub = fixture.path("entry.pub");
    let freshness_pub = fixture.path("freshness.pub");
    fixture.write("entry.pub", &[7; 32]);
    fixture.write("freshness.pub", &[8; 32]);
    let base = fixture.config_json(7000, 7100, 7200, &entry_pub, &freshness_pub);

    // 1. Valid config passes non-mutating check-config with zero durable writes.
    fixture.load_config(&base).unwrap().check().unwrap();
    assert!(fixture.state_files().is_empty());

    // 2. Static validation refusals before touching files or version state.
    let mut same_bind = base.clone();
    same_bind["bind"] = json!("127.0.0.1:8443");
    same_bind["approval_desk"]["bind"] = json!("127.0.0.1:8443");
    assert!(refused(fixture.load_config(&same_bind)).contains("must differ"));
    same_bind["approval_desk"]["bind"] = json!("127.0.0.2:8443");
    assert!(refused(fixture.load_config(&same_bind)).contains("must differ"));

    let mut no_replay = base.clone();
    no_replay["replay"] = json!("none");
    assert!(refused(fixture.load_config(&no_replay)).contains("explicit replay store"));

    let mut no_feed = base.clone();
    no_feed["intent_feed"] = Value::Null;
    assert!(refused(fixture.load_config(&no_feed)).contains("requires intent_feed"));

    let mut wrong_feed_replica = base.clone();
    wrong_feed_replica["intent_feed"]["replica"]["port"] = json!(7999);
    assert!(
        refused(fixture.load_config(&wrong_feed_replica))
            .contains("configured Receipt WAL replica")
    );

    let mut overlap = base.clone();
    overlap["approval_desk"]["ceremony_callers"] = json!([fixture.processor]);
    assert!(refused(fixture.load_config(&overlap)).contains("must be disjoint"));

    let mut notifier_collision = base.clone();
    notifier_collision["approval_desk"]["notifier"]["identity"] = json!(fixture.verifier);
    assert!(
        refused(fixture.load_config(&notifier_collision))
            .contains("notifier.identity must be distinct")
    );
    let mut notifier_intake_collision = base.clone();
    notifier_intake_collision["approval_desk"]["notifier"]["identity"] = json!(fixture.processor);
    assert!(
        refused(fixture.load_config(&notifier_intake_collision))
            .contains("notifier.identity must be distinct")
    );
    for path in [
        "//host/path",
        "/path#fragment",
        "/path?query",
        "/path\u{7f}",
    ] {
        let mut invalid = base.clone();
        invalid["approval_desk"]["notifier"]["path"] = json!(path);
        assert!(refused(fixture.load_config(&invalid)).contains("notifier.path"));
    }

    let mut pg_replay_mem_counter = base.clone();
    pg_replay_mem_counter["replay"] = json!({
        "postgres": {
            "address": "127.0.0.1:5432",
            "identity": spiffe("tatarus-system", "postgres"),
            "database": "tokens",
            "writer": "proof_writer",
        }
    });
    assert!(
        refused(fixture.load_config(&pg_replay_mem_counter))
            .contains("must use postgres when replay.postgres is configured")
    );

    let mut pg_shared_writer = pg_replay_mem_counter.clone();
    pg_shared_writer["approval_desk"]["authenticator_counter"] = json!({
        "postgres": {
            "address": "127.0.0.1:5432",
            "identity": spiffe("tatarus-system", "postgres"),
            "database": "tokens",
            "writer": "proof_writer",
        }
    });
    assert!(
        refused(fixture.load_config(&pg_shared_writer))
            .contains("must be distinct from replay.postgres.writer")
    );
    let mut aliased = pg_shared_writer.clone();
    aliased["replay"]["postgres"]["database"] = json!("other_database");
    aliased["replay"]["postgres"]["address"] = json!("127.0.0.2:5432");
    assert!(
        refused(fixture.load_config(&aliased))
            .contains("must be distinct from replay.postgres.writer")
    );

    // Distinct PostgreSQL counter writer passes check-config.
    let mut pg_distinct_writer = pg_shared_writer;
    pg_distinct_writer["approval_desk"]["authenticator_counter"]["postgres"]["writer"] =
        json!("counter_writer");
    fixture
        .load_config(&pg_distinct_writer)
        .unwrap()
        .check()
        .unwrap();

    // 3. Preflight identity, secret permission, and Registry refusals.
    let mut own_id_caller = base.clone();
    own_id_caller["approval_desk"]["intake_callers"] = json!([fixture.service]);
    assert!(
        refused(fixture.load_config(&own_id_caller).unwrap().check())
            .contains("must differ from the Token Service identity")
    );

    let mut wrong_domain_caller = base.clone();
    wrong_domain_caller["approval_desk"]["ceremony_callers"] =
        json!(["spiffe://other.example/ns/tatarus-system/sa/approval-verifier"]);
    assert!(
        refused(fixture.load_config(&wrong_domain_caller).unwrap().check())
            .contains("outside the pinned trust domain")
    );

    let mut bad_feed_grant = base.clone();
    bad_feed_grant["intent_feed"]["grants"][0]["kinds"] = json!(["dispatch_outcome"]);
    assert!(
        refused(fixture.load_config(&bad_feed_grant).unwrap().check())
            .contains("dispatch_intent writer")
    );
    let mut missing_gateway = fixture.catalog_doc(1);
    missing_gateway.forwarding_gateways.clear();
    fixture.write_catalog(&missing_gateway);
    assert!(refused(fixture.load_config(&base).unwrap().check()).contains("forwarding gateway"));
    assert!(refused(fixture.load_config(&base).unwrap().verify()).contains("forwarding gateway"));
    fixture.write_catalog(&fixture.catalog_doc(1));

    let mut revoked_registry = base.clone();
    fixture.write_registry("registry-revoked.json", 1, true);
    revoked_registry["approval_desk"]["registry"] = json!(fixture.path("registry-revoked.json"));
    assert!(
        refused(fixture.load_config(&revoked_registry).unwrap().check())
            .contains("no active approver")
    );

    for mode in [0o644, 0o700] {
        fs::set_permissions(
            fixture.path("code-master.key"),
            fs::Permissions::from_mode(mode),
        )
        .unwrap();
        assert!(fixture.load_config(&base).unwrap().check().is_err());
    }
    let hex = "5a".repeat(32);
    fixture.write("code-master.key", format!(" {hex}").as_bytes());
    assert!(fixture.load_config(&base).unwrap().check().is_err());
    fixture.write("code-master.key", format!("{hex}\n").as_bytes());
    fixture.load_config(&base).unwrap().check().unwrap();

    // 4. Mutual exclusion with start_approval_pilot leaves state_dir untouched.
    let mut pilot_clash = base.clone();
    pilot_clash["bind"] = json!("127.0.0.1:7411");
    let guard = tatarus_trust::VersionGuard::open(&fixture.path("tmp-guard.json")).unwrap();
    let reg = Registry::load_staged(
        &fixture.registry_bytes(1, false),
        &fixture.roots,
        &guard,
        fixture.now,
    )
    .unwrap();
    let err = Box::pin(
        fixture
            .load_config(&pilot_clash)
            .unwrap()
            .start_approval_pilot("127.0.0.1:7411".parse().unwrap(), reg),
    )
    .await;
    assert!(refused(err).contains("cannot be combined with approval_desk"));
    assert!(fixture.state_files().is_empty());

    // 5. verify() commits Registry v2; rolling back to v1 is refused by both check() and verify().
    fixture.write_registry("registry.json", 2, false);
    let live = fixture.load_config(&base).unwrap().verify().unwrap();
    fixture.load_config(&base).unwrap().check().unwrap();
    fixture.write_registry("registry.json", 1, false);
    assert!(fixture.load_config(&base).unwrap().check().is_err());
    drop(live);
    assert!(fixture.load_config(&base).unwrap().verify().is_err());
}

#[tokio::test]
async fn startup_matches_a_pod_bound_wal_node_to_the_live_identity() {
    for pod in ["pod-tokend-previous", "pod-tokend-0"] {
        let fixture = Fixture::with_node_pod(
            KeyCustody::Evaluation,
            SystemClock.now(),
            Some(PodUid::parse(pod).unwrap()),
        );
        fixture.write("entry.pub", &[7; 32]);
        fixture.write("freshness.pub", &[8; 32]);
        let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let config = fixture.config_json(
            port,
            port,
            port,
            &fixture.path("entry.pub"),
            &fixture.path("freshness.pub"),
        );
        let result = fixture.load_config(&config).unwrap().start().await;
        if pod == "pod-tokend-previous" {
            assert!(refused(result).contains("certified for another Pod"));
        } else {
            drop(result.unwrap());
        }
    }
}

#[tokio::test]
async fn cancelling_hosted_desk_releases_the_version_guard() {
    let fixture = Fixture::new(KeyCustody::Evaluation, SystemClock.now());
    fixture.write("entry.pub", &[7; 32]);
    fixture.write("freshness.pub", &[8; 32]);
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = sink.local_addr().unwrap().port();
    let config = fixture.config_json(
        port,
        port,
        port,
        &fixture.path("entry.pub"),
        &fixture.path("freshness.pub"),
    );
    let running = fixture.load_config(&config).unwrap().start().await.unwrap();
    let (started, ready) = oneshot::channel();
    let task = tokio::spawn(running.run(async move {
        started.send(()).unwrap();
        std::future::pending::<()>().await;
    }));
    ready.await.unwrap();
    let state = fixture.path("state/token-service-versions.json");
    assert!(tatarus_trust::VersionGuard::open(&state).is_err());
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(5), async {
        while tatarus_trust::VersionGuard::open(&state).is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancelled service retained its version lock");
}

struct HostedDesk {
    desk_addr: SocketAddr,
    wal_addr: SocketAddr,
    notices: Arc<Mutex<Vec<CapturedNotice>>>,
    root: TokenResponse,
    specialist: Arc<WorkloadIdentity>,
    specialist_cert: IssuedIdentity,
    shutdown_tx: oneshot::Sender<()>,
    server_task: tokio::task::JoinHandle<()>,
    _rev_updates: watch::Sender<()>,
    wal_stop: oneshot::Sender<()>,
    rev_stop: oneshot::Sender<()>,
    notifier_stop: oneshot::Sender<()>,
}

impl HostedDesk {
    async fn stop(self) {
        self.shutdown_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), self.server_task)
            .await
            .unwrap()
            .unwrap();
        self.wal_stop.send(()).unwrap();
        self.rev_stop.send(()).unwrap();
        self.notifier_stop.send(()).unwrap();
    }
}

async fn start_hosted_desk(
    fixture: &Fixture,
    entry_agent: BackendName,
    sub: Subject,
    access: WalAccess,
) -> HostedDesk {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    let wal_access = access
        .allow_writer(
            fixture.service.clone(),
            [StatementKind::MintRecord, StatementKind::ApprovalUse],
        )
        .allow_writer(fixture.processor.clone(), [StatementKind::DispatchIntent])
        .allow_reader(fixture.service.clone());
    let (wal_addr, _wal_dir, wal_stop) =
        start_live_wal(fixture, clock.clone(), wal_access, WalProfile::PRODUCTION).await;
    let (rev_addr, entry_pub, freshness_pub, _rev_updates, rev_stop) =
        start_live_revocation(fixture, clock.clone()).await;
    let (notifier_addr, notices, notifier_stop) =
        start_webhook_notifier(fixture, clock.clone()).await;

    let config_val = fixture.config_json(
        wal_addr.port(),
        rev_addr.port(),
        notifier_addr.port(),
        &entry_pub,
        &freshness_pub,
    );
    let running = fixture
        .load_config(&config_val)
        .unwrap()
        .start()
        .await
        .unwrap();
    let token_addr = running.local_addr().unwrap();
    let desk_addr = running
        .approval_desk_addr()
        .unwrap()
        .expect("hosted approval desk must bind when configured");
    assert_ne!(token_addr, desk_addr);

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        running
            .run(async move {
                shutdown_rx.await.ok();
            })
            .await;
    });

    let (root, specialist, specialist_cert) =
        specialist_root(fixture, clock, token_addr, entry_agent, sub).await;
    HostedDesk {
        desk_addr,
        wal_addr,
        notices,
        root,
        specialist,
        specialist_cert,
        shutdown_tx,
        server_task,
        _rev_updates,
        wal_stop,
        rev_stop,
        notifier_stop,
    }
}

async fn specialist_root(
    fixture: &Fixture,
    clock: Arc<dyn Clock>,
    token_addr: SocketAddr,
    entry_agent: BackendName,
    sub: Subject,
) -> (TokenResponse, Arc<WorkloadIdentity>, IssuedIdentity) {
    // Wait for RevocationFollower to mark health fresh.
    let (edge_id, _) = fixture.identity_source(
        &fixture.edge,
        Some(&PodUid::parse("pod-edge-0").unwrap()),
        clock.clone(),
    );
    let edge_client = Client::new(edge_id);
    let mut healthy = false;
    for _ in 0..40 {
        let (status, body) = send_mtls_json(
            &edge_client,
            token_addr,
            &fixture.service,
            Method::GET,
            HEALTH_PATH,
            None,
        )
        .await;
        if status == StatusCode::OK {
            let health: HealthBody = serde_json::from_slice(&body).unwrap();
            if health.revocation_current {
                healthy = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(healthy, "token service did not become revocation_current");

    // Mint a root token for specialist-agent.
    let (specialist_id, specialist_cert) = fixture.identity_source(
        &fixture.specialist,
        Some(&PodUid::parse("pod-spec-0").unwrap()),
        clock.clone(),
    );
    let specialist = specialist_id.current();
    assert_eq!(specialist.spiffe_id(), &fixture.specialist);
    let root_req = RootBody {
        client_id: "web-app".to_owned(),
        session_started_at: sub.as_user().map(|_| fixture.now),
        session_ends_at: sub.as_user().map(|_| fixture.now.plus(HOUR)),
        sub,
        entry_agent,
        agent_pod_uid: specialist.pod_uid().unwrap().clone(),
        agent_cnf: ConfirmationBody::X5tS256(*specialist.certificate_thumbprint()),
        audience: name("specialist-agent"),
        tool: None,
        scope: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
        requested_hops: Some(1),
        requested_tree_ttl_secs: Some(300),
        high_assurance: false,
        advisory_label: None,
        session: None,
    };
    let (status, body) = send_mtls_json(
        &edge_client,
        token_addr,
        &fixture.service,
        Method::POST,
        ROOT_PATH,
        Some(&serde_json::to_vec(&root_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let root: TokenResponse = serde_json::from_slice(&body).unwrap();

    (root, specialist, specialist_cert)
}

#[tokio::test]
async fn hosted_approval_desk_runs_mtls_ceremony_hands_off_in_process_and_enforces_sign_count() {
    let fixture = Fixture::new(KeyCustody::Evaluation, SystemClock.now());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let hosted = Box::pin(start_hosted_desk(
        &fixture,
        name("planner-agent"),
        Subject::Service(spiffe("finance", "scheduler")),
        WalAccess::new(),
    ))
    .await;
    let desk_addr = hosted.desk_addr;
    let root = &hosted.root;
    let notices = &hosted.notices;

    // Build distinct mTLS clients for intake (processor), ceremony (verifier), and stranger.
    let processor_pod = PodUid::parse("pod-processor-desk-0").unwrap();
    let verifier_pod = PodUid::parse("pod-verifier-desk-0").unwrap();
    let (intake_id, _) =
        fixture.identity_source(&fixture.processor, Some(&processor_pod), clock.clone());
    let intake_client = Client::new(intake_id);
    let (verifier_id, _) =
        fixture.identity_source(&fixture.verifier, Some(&verifier_pod), clock.clone());
    let verifier_client = Client::new(verifier_id);
    let stranger_pod = PodUid::parse("pod-stranger-desk-0").unwrap();
    let (stranger_id, _) = fixture.identity_source(
        &spiffe("finance", "untrusted"),
        Some(&stranger_pod),
        clock.clone(),
    );
    let stranger_client = Client::new(stranger_id);
    let (unbound_id, _) = fixture.identity_source(&fixture.processor, None, clock.clone());
    let unbound_client = Client::new(unbound_id);

    let tid_str = "apr-0195f1e4-c000-7000-8000-000000000101";
    let intake = build_refund_intake(
        &fixture,
        tid_str,
        root.txn.as_ref(),
        SystemClock.now(),
        sha256(PREVIEW_SUMMARY.as_bytes()),
    );
    let intake_bytes = serde_json::to_vec(&intake).unwrap();

    // Role isolation: ceremony caller and stranger are refused at POST /v1/tickets.
    for unauthorized in [&verifier_client, &stranger_client] {
        let (status, _) = send_mtls_json(
            unauthorized,
            desk_addr,
            &fixture.service,
            Method::POST,
            "/v1/tickets",
            Some(&intake_bytes),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let unbound = unbound_client
        .send(
            &Destination {
                address: Address::new(&desk_addr.ip().to_string(), desk_addr.port()).unwrap(),
                expected: ExpectedServer::Exact(fixture.service.clone()),
            },
            Request::builder()
                .method(Method::POST)
                .uri("/v1/tickets")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            Duration::from_secs(5),
        )
        .await;
    assert!(
        unbound.is_err(),
        "a desk caller whose certificate names no pod must be refused in the handshake"
    );

    // Intake caller registers pending ticket; WebhookNotifier delivers out-of-band code.
    let (status, body) = send_mtls_json(
        &intake_client,
        desk_addr,
        &fixture.service,
        Method::POST,
        "/v1/tickets",
        Some(&intake_bytes),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let (entry_code, notice_h) = {
        let guard = notices.lock().unwrap();
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0].peer, fixture.service);
        assert_eq!(guard[0].ticket_id, tid_str);
        (guard[0].code.clone(), guard[0].h.clone())
    };

    // Role isolation: intake caller cannot call ceremony page route.
    let (status, _) = send_mtls_json(
        &intake_client,
        desk_addr,
        &fixture.service,
        Method::GET,
        &format!("/v1/tickets/{tid_str}/page"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Ceremony caller uses RemoteDesk over mTLS against tokend's hosted desk.
    let remote = RemoteDesk::new(
        verifier_client,
        Destination {
            address: Address::new(&desk_addr.ip().to_string(), desk_addr.port()).unwrap(),
            expected: ExpectedServer::Exact(fixture.service.clone()),
        },
        Duration::from_secs(5),
    );
    let tid = TicketId::parse(tid_str).unwrap();
    let page = remote.page(&tid).await.unwrap();
    assert_eq!(page.h, notice_h);
    let rule = RuleId::parse(RULE).unwrap();
    let challenge = remote
        .challenge(&tid, &rule, Decision::Approve)
        .await
        .unwrap();

    let rp = RelyingParty::new(ORIGIN, RP_ID).unwrap();
    let (auth_data, client_data_json, signature_der) =
        sign_webauthn_approve(&rp, &fixture.alice_key, &challenge.challenge_id, &page.h, 1);
    let outcome = remote
        .submit(
            &tid,
            AssertionSubmission {
                rule: RULE.to_owned(),
                decision: Decision::Approve,
                challenge_id: challenge.challenge_id,
                credential_id: fixture.alice_cred_id.as_str().to_owned(),
                authenticator_data: b64url_encode(&auth_data),
                client_data_json: b64url_encode(&client_data_json),
                signature: b64url_encode(&signature_der),
                entry_code: Some(entry_code),
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);

    // Approved ticket moved in-process to TokenEndpoint: ceremony sees 404,
    // while intake observes status == Approved without ever receiving ticket bytes.
    assert!(matches!(
        remote.page(&tid).await,
        Err(DeskError::UnknownTicket)
    ));
    let (status, status_body) = send_mtls_json(
        &intake_client,
        desk_addr,
        &fixture.service,
        Method::GET,
        &format!("/v1/tickets/{tid_str}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ticket_status: TicketStatus = serde_json::from_slice(&status_body).unwrap();
    assert_eq!(ticket_status.state, StateWire::Approved);

    // Second ticket: replaying sign_count = 1 is refused as cloned authenticator.
    let tid2_str = "apr-0195f1e4-c000-7000-8000-000000000102";
    let intake2 = build_refund_intake(
        &fixture,
        tid2_str,
        root.txn.as_ref(),
        SystemClock.now(),
        sha256(PREVIEW_SUMMARY.as_bytes()),
    );
    let (status, _) = send_mtls_json(
        &intake_client,
        desk_addr,
        &fixture.service,
        Method::POST,
        "/v1/tickets",
        Some(&serde_json::to_vec(&intake2).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let code2 = notices.lock().unwrap()[1].code.clone();
    let tid2 = TicketId::parse(tid2_str).unwrap();
    let page2 = remote.page(&tid2).await.unwrap();
    let ch2 = remote
        .challenge(&tid2, &rule, Decision::Approve)
        .await
        .unwrap();
    let (ad2, cd2, sig2) =
        sign_webauthn_approve(&rp, &fixture.alice_key, &ch2.challenge_id, &page2.h, 1);
    let replay_err = remote
        .submit(
            &tid2,
            AssertionSubmission {
                rule: RULE.to_owned(),
                decision: Decision::Approve,
                challenge_id: ch2.challenge_id,
                credential_id: fixture.alice_cred_id.as_str().to_owned(),
                authenticator_data: b64url_encode(&ad2),
                client_data_json: b64url_encode(&cd2),
                signature: b64url_encode(&sig2),
                entry_code: Some(code2),
                spc_used: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(replay_err, DeskError::Remote { status: 403, .. }));

    // Clean coordinated shutdown of both listeners.
    hosted.stop().await;
}

struct EndpointHandoff {
    endpoint: Arc<TokenEndpoint>,
}

impl ApprovalHandoff for EndpointHandoff {
    fn accept(&self, ticket: tatarus_approval::Ticket) -> Result<(), HandoffRefused> {
        self.endpoint
            .hold_approval_ticket(ticket)
            .map_err(|_| HandoffRefused)
    }

    fn handed_off_state(
        &self,
        ticket: &TicketId,
        _now: UnixMillis,
    ) -> tatarus_approval_verifier::HandoffTicketState {
        use tatarus_approval::TicketState;
        use tatarus_approval_verifier::HandoffTicketState;
        match self.endpoint.approval_ticket_state(ticket) {
            Some(TicketState::Pending) => HandoffTicketState::Known(StateWire::Pending),
            Some(TicketState::Approved) => HandoffTicketState::Known(StateWire::Approved),
            Some(TicketState::Denied { .. }) => HandoffTicketState::Known(StateWire::Denied),
            Some(TicketState::Expired) => HandoffTicketState::Known(StateWire::Expired),
            Some(TicketState::Void(_)) => HandoffTicketState::Known(StateWire::Void),
            Some(TicketState::Redeemed { .. }) => HandoffTicketState::Known(StateWire::Redeemed),
            None => HandoffTicketState::EvictedOrUnavailable,
        }
    }
}

#[tokio::test]
async fn hosted_desk_in_process_handoff_redeems_at_exchange_and_writes_durable_approval_use() {
    let t0 = SystemClock.now();
    let fixture = Fixture::new(KeyCustody::Hardware, t0);
    let clock = Arc::new(ManualClock::new(t0));
    let clock_dyn: Arc<dyn Clock> = clock.clone();

    let wal_access = WalAccess::new()
        .allow_writer(
            fixture.service.clone(),
            [StatementKind::MintRecord, StatementKind::ApprovalUse],
        )
        .allow_writer(fixture.processor.clone(), [StatementKind::DispatchIntent])
        .allow_reader(fixture.service.clone())
        .allow_reader(fixture.processor.clone());
    let (wal_addr, _wal_dir, wal_stop) = start_live_wal(
        &fixture,
        clock_dyn.clone(),
        wal_access.clone(),
        WalProfile::PRODUCTION,
    )
    .await;
    let (notifier_addr, notices, notifier_stop) =
        start_webhook_notifier(&fixture, clock_dyn.clone()).await;

    // Exercise the in-process custody decision using only the software test double above.
    let km = SoftwareKeyStore::open(&fixture.path("km")).unwrap();
    let catalog = tatarus_token_service::SignedEntryCatalog::load_from_bytes(
        &fs::read(fixture.path("entry-catalog.json")).unwrap(),
        &fixture.roots,
        2,
        t0,
    )
    .unwrap();
    let guard = tatarus_trust::VersionGuard::open(&fixture.path("reg-guard.json")).unwrap();
    let reg_bytes = fixture.registry_bytes(1, false);
    let token_registry = Registry::load_staged(&reg_bytes, &fixture.roots, &guard, t0).unwrap();
    let desk_registry = Registry::load_staged(&reg_bytes, &fixture.roots, &guard, t0).unwrap();

    let mut service = TokenService::new(
        fixture.service.clone(),
        ResourceUri::parse("https://tokens.tatarus.internal").unwrap(),
        SignatureAlgorithm::Es256,
        &km,
        catalog,
        t0,
    )
    .unwrap();
    service.set_approver_registry(token_registry);
    let (bindings, _) = PodBindingJournal::open(&fixture.path("bindings"), &mut service).unwrap();

    let (service_id, _) = fixture.identity_source(
        &fixture.service,
        Some(&PodUid::parse("pod-tokend-hw-0").unwrap()),
        clock_dyn.clone(),
    );
    let service_client = Client::new(service_id.clone());
    let wal_transport = Arc::new(MtlsTransport::new(service_client.clone()));
    let wal_spec = ReplicaSpec {
        address: Address::new(&wal_addr.ip().to_string(), wal_addr.port()).unwrap(),
        identity: fixture.wal_id.clone(),
    };
    let wal_client = WalClient::with_deadline(
        Replication::single(wal_spec.clone()),
        wal_transport.clone(),
        Duration::from_secs(2),
    );
    let node_signer = Arc::new(
        NodeSigner::new(
            Arc::new(
                SigningKey::from_pkcs8(
                    SignatureAlgorithm::Ed25519,
                    &fixture.node_key.to_pkcs8().unwrap(),
                )
                .unwrap(),
            ),
            KeyCustody::Hardware,
            fixture.node_chain.clone(),
            &fixture.roots,
            t0,
        )
        .unwrap(),
    );
    let log = Arc::new(WalMintLog::new(node_signer, wal_client, clock_dyn.clone()));

    // Fresh local Revocation ReplicaView.
    let rev_journal = fixture.path("hw-rev-kills");
    RevocationAuthority::initialize(&rev_journal).unwrap();
    let entry_key = signing_key_from_seed(&[0x31; 32]).unwrap();
    let freshness_key = signing_key_from_seed(&[0x32; 32]).unwrap();
    let replica = Replica::new(
        "cluster-hw",
        entry_key.public_key(),
        freshness_key.public_key(),
    )
    .unwrap();
    let rev_auth =
        RevocationAuthority::open(&rev_journal, "cluster-hw", entry_key, freshness_key).unwrap();
    let view = Arc::new(ReplicaView::new(replica));
    let t0_u64 = u64::try_from(t0.0).unwrap();
    let hb = rev_auth.heartbeat(t0_u64).unwrap();
    view.apply_heartbeat(&hb, t0_u64, std::time::Instant::now())
        .unwrap();

    let endpoint = Arc::new(
        TokenEndpoint::new(EndpointParts {
            service,
            roots: fixture.roots.clone(),
            revocation: view,
            log,
            key_manager: Arc::new(km),
            clock: clock_dyn.clone(),
            identity: service_id.clone(),
            replay: Some(Arc::new(MemoryReplayStore::new(clock_dyn.clone()))),
            request_timeout: Duration::from_secs(2),
            admission: AdmissionLimits::default(),
            bindings,
        })
        .with_require_gateway_intent(true),
    );

    // Start live IntentPump pulling from the mTLS WAL replica.
    let pump = IntentPump::new(
        wal_transport.clone(),
        wal_spec.clone(),
        IntentFeed::new((*fixture.roots).clone(), wal_access),
        endpoint.clone(),
        clock_dyn.clone(),
        Duration::from_millis(50),
    );
    let pump_task = tokio::spawn(pump.run());

    // Start TokenEndpoint listener.
    let token_tls = server_config(
        service_id.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([fixture.roots.trust_domain().clone()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_addr = token_listener.local_addr().unwrap();
    let (token_stop_tx, token_stop_rx) = oneshot::channel();
    let ep_for_server = endpoint.clone();
    tokio::spawn(async move {
        let _ = tatarus_tokend::serve(
            token_listener,
            token_tls,
            ServerLimits::default(),
            ep_for_server,
            async move {
                token_stop_rx.await.ok();
            },
        )
        .await;
    });

    // Start DeskApi listener wired with in-process EndpointHandoff.
    let rp = RelyingParty::new(ORIGIN, RP_ID).unwrap();
    let desk = Arc::new(LocalDesk::new(
        desk_registry,
        rp.clone(),
        Secret::new(&[0x5a; 32]),
        clock_dyn.clone(),
        DeskLimits::default(),
    ));
    let notifier = Arc::new(WebhookNotifier::new(
        service_client.clone(),
        Destination {
            address: Address::new(&notifier_addr.ip().to_string(), notifier_addr.port()).unwrap(),
            expected: ExpectedServer::Exact(fixture.notifier.clone()),
        },
        "/v1/approval-notices".to_owned(),
        Duration::from_secs(2),
    ));
    let desk_api = Arc::new(DeskApi::new(
        desk,
        notifier,
        BTreeSet::from([fixture.processor.clone()]),
        BTreeSet::from([fixture.verifier.clone()]),
    ));
    assert!(desk_api.attach_handoff(Arc::new(EndpointHandoff {
        endpoint: endpoint.clone(),
    })));
    let desk_tls = server_config(
        service_id,
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([fixture.roots.trust_domain().clone()]),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let desk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desk_addr = desk_listener.local_addr().unwrap();
    let (desk_stop_tx, desk_stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = serve(
            desk_listener,
            desk_tls,
            ServerLimits::default(),
            move |request, peer| {
                let api = Arc::clone(&desk_api);
                async move { api.handle(request, &peer).await }
            },
            async move {
                desk_stop_rx.await.ok();
            },
        )
        .await;
    });

    // 1. Edge mints root token for specialist-agent.
    let (edge_id, _) = fixture.identity_source(
        &fixture.edge,
        Some(&PodUid::parse("pod-edge-hw-0").unwrap()),
        clock_dyn.clone(),
    );
    let edge_client = Client::new(edge_id);
    let specialist_pod = PodUid::parse("pod-spec-hw-0").unwrap();
    let (_, specialist_issued) = fixture.identity_source(
        &fixture.specialist,
        Some(&specialist_pod),
        clock_dyn.clone(),
    );
    let root_req = RootBody {
        client_id: "web-app".to_owned(),
        sub: Subject::Service(spiffe("finance", "scheduler")),
        session_started_at: None,
        session_ends_at: None,
        entry_agent: name("planner-agent"),
        agent_pod_uid: specialist_pod.clone(),
        agent_cnf: ConfirmationBody::X5tS256(sha256(specialist_issued.certificate_der())),
        audience: name("specialist-agent"),
        tool: None,
        scope: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
        requested_hops: Some(1),
        requested_tree_ttl_secs: Some(300),
        high_assurance: true,
        advisory_label: None,
        session: None,
    };
    let (status, body) = send_mtls_json(
        &edge_client,
        token_addr,
        &fixture.service,
        Method::POST,
        ROOT_PATH,
        Some(&serde_json::to_vec(&root_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let root: TokenResponse = serde_json::from_slice(&body).unwrap();

    // 2. Intake registers pending write ticket; verifier runs WebAuthn ceremony;
    //    approved Ticket is handed off atomically in-process to TokenEndpoint.
    let processor_pod = PodUid::parse("pod-processor-desk-1").unwrap();
    let verifier_pod = PodUid::parse("pod-verifier-desk-1").unwrap();
    let (processor_id, _) =
        fixture.identity_source(&fixture.processor, Some(&processor_pod), clock_dyn.clone());
    let processor_client = Client::new(processor_id);
    let (verifier_id, _) =
        fixture.identity_source(&fixture.verifier, Some(&verifier_pod), clock_dyn.clone());
    let verifier_client = Client::new(verifier_id);

    let tid_str = "apr-0195f1e4-c000-7000-8000-000000000201";
    let canonical_request = br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amount_minor":25000,"currency":"USD","idempotencyKey":"idem-refund-42","order_id":"ord_42"},"name":"pay.refund"}}"#;
    let preview_digest = sha256(PREVIEW_SUMMARY.as_bytes());
    let intake = build_refund_intake(&fixture, tid_str, root.txn.as_ref(), t0, preview_digest);
    let (status, body) = send_mtls_json(
        &processor_client,
        desk_addr,
        &fixture.service,
        Method::POST,
        "/v1/tickets",
        Some(&serde_json::to_vec(&intake).unwrap()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let (entry_code, approval_h_prefixed) = {
        let guard = notices.lock().unwrap();
        assert_eq!(guard.len(), 1);
        (guard[0].code.clone(), guard[0].h.clone())
    };
    let approval_h = Sha256Digest::from_prefixed(&approval_h_prefixed).unwrap();

    let remote = RemoteDesk::new(
        verifier_client,
        Destination {
            address: Address::new(&desk_addr.ip().to_string(), desk_addr.port()).unwrap(),
            expected: ExpectedServer::Exact(fixture.service.clone()),
        },
        Duration::from_secs(5),
    );
    let tid = TicketId::parse(tid_str).unwrap();
    let page = remote.page(&tid).await.unwrap();
    let rule = RuleId::parse(RULE).unwrap();
    let ch = remote
        .challenge(&tid, &rule, Decision::Approve)
        .await
        .unwrap();
    let (ad, cd, sig) =
        sign_webauthn_approve(&rp, &fixture.alice_key, &ch.challenge_id, &page.h, 7);
    let outcome = remote
        .submit(
            &tid,
            AssertionSubmission {
                rule: RULE.to_owned(),
                decision: Decision::Approve,
                challenge_id: ch.challenge_id,
                credential_id: fixture.alice_cred_id.as_str().to_owned(),
                authenticator_data: b64url_encode(&ad),
                client_data_json: b64url_encode(&cd),
                signature: b64url_encode(&sig),
                entry_code: Some(entry_code),
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);

    // Before token exchange, `GET /v1/tickets/{id}` reports `Approved` via the
    // handoff bridge.
    let status_path = format!("/v1/tickets/{tid_str}");
    let (st_before, body_before) = send_mtls_json(
        &processor_client,
        desk_addr,
        &fixture.service,
        Method::GET,
        &status_path,
        None,
    )
    .await;
    assert_eq!(st_before, StatusCode::OK);
    let parsed_before: TicketStatus = serde_json::from_slice(&body_before).unwrap();
    assert_eq!(parsed_before.state, StateWire::Approved);

    // 3. Processor appends DispatchIntent carrying approval_h = Some(H) to the live WAL.
    let operation_id = OperationId::from_random([0x77; 16]);
    let request_digest = sha256(canonical_request);
    let processor_wal_transport = Arc::new(MtlsTransport::new(processor_client.clone()));
    let processor_wal = WalClient::with_deadline(
        Replication::single(wal_spec.clone()),
        processor_wal_transport,
        Duration::from_secs(2),
    );
    let processor_signer = NodeSigner::new(
        Arc::new(
            SigningKey::from_pkcs8(
                SignatureAlgorithm::Ed25519,
                &fixture.processor_wal_key.to_pkcs8().unwrap(),
            )
            .unwrap(),
        ),
        KeyCustody::Hardware,
        fixture.processor_wal_chain.clone(),
        &fixture.roots,
        t0,
    )
    .unwrap();
    let intent_stmt = Statement::Intent(DispatchIntent {
        operation_id: operation_id.clone(),
        node: fixture.processor.clone(),
        time: t0,
        txn: root.txn.clone(),
        sub: Subject::Service(spiffe("finance", "scheduler")),
        actor: fixture.specialist.clone(),
        backend: name("payments-mcp"),
        tool: ToolName::parse("pay.refund").unwrap(),
        target: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
        request_digest,
        idempotency_key_digest: Some(sha256(br#""idem-refund-42""#)),
        tool_pin: fixture.refund_tool_pin.digest,
        registry_version: 1,
        policy_bundle_versions: BundleVersions::new(
            std::iter::once((Namespace::parse("platform").unwrap(), 4)).collect(),
        )
        .unwrap(),
        revocation_seq: 0,
        call_deadline: t0.plus(Duration::from_secs(60)),
        high_impact: true,
        task_grant_digest: None,
        approval_h: Some(approval_h),
    });
    let intent_record = processor_signer
        .sign(&intent_stmt, clock_dyn.as_ref())
        .unwrap();
    let intent_digest = intent_record.digest();
    processor_wal.append(&intent_record).await.unwrap();

    // 4. Forwarding gateway exchanges root token with ForwardedProof + operation binding.
    let (gateway_id, _) = fixture.identity_source(
        &fixture.gateway,
        Some(&PodUid::parse("pod-gw-hw-0").unwrap()),
        clock_dyn.clone(),
    );
    let gateway_client = Client::new(gateway_id);
    let actor_key =
        PrivatePkcs8KeyDer::from_pem_slice(specialist_issued.private_key_pem().as_bytes()).unwrap();
    let actor_signer =
        SigningKey::from_pkcs8(SignatureAlgorithm::Es256, actor_key.secret_pkcs8_der()).unwrap();
    let target_uri = ResourceUri::parse("https://payments.internal/mcp").unwrap();
    let proof_req = ProofExchangeRequest::new(
        &target_uri,
        &Method::POST,
        canonical_request,
        &root.access_token,
    )
    .unwrap();
    let compact_proof = sign_proof(
        &actor_signer,
        &CertificateDer::from(specialist_issued.certificate_der()),
        &proof_req,
        t0,
    )
    .unwrap();
    let exchange_req = ExchangeBody {
        grant_type: TOKEN_EXCHANGE_GRANT.to_owned(),
        subject_token: root.access_token.clone(),
        subject_token_type: tatarus_tokend::wire::ACCESS_TOKEN_TYPE.to_owned(),
        requested_token_type: Some(tatarus_tokend::wire::ACCESS_TOKEN_TYPE.to_owned()),
        audience: name("payments-mcp"),
        tool: Some(ToolName::parse("pay.refund").unwrap()),
        scope: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
        actor: Some(ActorBody {
            spiffe_id: fixture.specialist.clone(),
            pod_uid: specialist_pod.clone(),
            certificate_chain: vec![b64_encode(specialist_issued.certificate_der())],
            proof: Some(ProofBody {
                compact_proof,
                method: "POST".to_owned(),
                body: b64url_encode(canonical_request),
            }),
        }),
        operation: Some(OperationBody {
            operation_id: operation_id.clone(),
            request_digest,
            intent_digest: Some(intent_digest),
        }),
        canonical_request: Some(b64url_encode(canonical_request)),
        egress: None,
    };
    let (status, body) = send_mtls_json(
        &gateway_client,
        token_addr,
        &fixture.service,
        Method::POST,
        EXCHANGE_PATH,
        Some(&serde_json::to_vec(&exchange_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let minted: TokenResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(minted.scope, "payments:refund");

    // Immediately after redemption at `/v1/token/exchange`, `GET /v1/tickets/{id}`
    // reflects `StateWire::Redeemed` instead of remaining frozen at `Approved`.
    let (st_after, body_after) = send_mtls_json(
        &processor_client,
        desk_addr,
        &fixture.service,
        Method::GET,
        &status_path,
        None,
    )
    .await;
    assert_eq!(st_after, StatusCode::OK);
    let parsed_after: TicketStatus = serde_json::from_slice(&body_after).unwrap();
    assert_eq!(parsed_after.state, StateWire::Redeemed);

    // Verify the minted JWT carries the exact approval digest H.
    let jwt_parts: Vec<&str> = minted.access_token.split('.').collect();
    assert_eq!(jwt_parts.len(), 3);
    let claims: Value =
        serde_json::from_slice(&b64url_decode_strict(jwt_parts[1]).unwrap()).unwrap();
    assert_eq!(
        claims["approval"].as_str(),
        Some(approval_h.to_hex().as_str())
    );

    // Verify the live WAL replica holds durable ApprovalUse + approval-bound Mint records.
    let wal_page = wal_transport
        .read_page(
            &wal_spec,
            0,
            100,
            tokio::time::Instant::now()
                .checked_add(Duration::from_secs(5))
                .unwrap(),
        )
        .await
        .unwrap();
    let mut saw_approval_use = false;
    let mut saw_approved_mint = false;
    for wire in wal_page.records {
        let verified = tatarus_wal::WalRecord::from_envelope(wire.envelope)
            .unwrap()
            .verify_with_chain(&wire.node_chain, &fixture.roots, t0)
            .unwrap();
        match verified.statement() {
            Statement::ApprovalUse(used) => {
                assert_eq!(used.ticket_id, tid);
                assert_eq!(used.h, approval_h);
                assert_eq!(used.operation_id, operation_id);
                saw_approval_use = true;
            }
            Statement::Mint(mint) if mint.operation_id.as_ref() == Some(&operation_id) => {
                assert_eq!(mint.approval_h, Some(approval_h));
                assert_eq!(mint.request_digest, Some(request_digest));
                saw_approved_mint = true;
            }
            Statement::TaskGrant(_)
            | Statement::Intent(_)
            | Statement::Outcome(_)
            | Statement::Mint(_)
            | Statement::RevocationAccepted(_) => {}
        }
    }
    assert!(saw_approval_use, "WAL missing durable ApprovalUse record");
    assert!(saw_approved_mint, "WAL missing approval-bound Mint record");

    // 5. Single-use enforcement: a second operation referencing the same H cannot reuse the ticket.
    let op2 = OperationId::from_random([0x88; 16]);
    let intent2 = Statement::Intent(DispatchIntent {
        operation_id: op2.clone(),
        node: fixture.processor.clone(),
        time: t0,
        txn: root.txn.clone(),
        sub: Subject::Service(spiffe("finance", "scheduler")),
        actor: fixture.specialist.clone(),
        backend: name("payments-mcp"),
        tool: ToolName::parse("pay.refund").unwrap(),
        target: target_uri.clone(),
        request_digest,
        idempotency_key_digest: Some(sha256(br#""idem-refund-42""#)),
        tool_pin: fixture.refund_tool_pin.digest,
        registry_version: 1,
        policy_bundle_versions: BundleVersions::new(
            std::iter::once((Namespace::parse("platform").unwrap(), 4)).collect(),
        )
        .unwrap(),
        revocation_seq: 0,
        call_deadline: t0.plus(Duration::from_secs(60)),
        high_impact: true,
        task_grant_digest: None,
        approval_h: Some(approval_h),
    });
    let intent2_record = processor_signer.sign(&intent2, clock_dyn.as_ref()).unwrap();
    let intent2_digest = intent2_record.digest();
    processor_wal.append(&intent2_record).await.unwrap();
    let compact_proof_2 = sign_proof(
        &actor_signer,
        &CertificateDer::from(specialist_issued.certificate_der()),
        &proof_req,
        t0,
    )
    .unwrap();
    let replay_exchange = ExchangeBody {
        operation: Some(OperationBody {
            operation_id: op2,
            request_digest,
            intent_digest: Some(intent2_digest),
        }),
        actor: Some(ActorBody {
            spiffe_id: fixture.specialist.clone(),
            pod_uid: specialist_pod,
            certificate_chain: vec![b64_encode(specialist_issued.certificate_der())],
            proof: Some(ProofBody {
                compact_proof: compact_proof_2,
                method: "POST".to_owned(),
                body: b64url_encode(canonical_request),
            }),
        }),
        ..exchange_req
    };
    let (status, body) = send_mtls_json(
        &gateway_client,
        token_addr,
        &fixture.service,
        Method::POST,
        EXCHANGE_PATH,
        Some(&serde_json::to_vec(&replay_exchange).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let refusal: tatarus_core::Refusal = serde_json::from_slice(&body).unwrap();
    assert_eq!(refusal.reason, Reason::PolicyError);

    pump_task.abort();
    token_stop_tx.send(()).unwrap();
    desk_stop_tx.send(()).unwrap();
    wal_stop.send(()).unwrap();
    notifier_stop.send(()).unwrap();
}
