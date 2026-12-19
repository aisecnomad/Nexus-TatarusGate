//! Shared fixture for the Token Service integration tests: a trust-root document, a Key Manager,
//! a signed entry catalog and mutual-TLS peers issued by a development certificate authority.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    dead_code
)]

pub(crate) mod wal;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::CertificateDer;
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, KeyCustody, ManualClock, Namespace, PersonId, PodUid, ResourceUri, ScopeName,
    SpiffeId, Subject, TrustDomain, UnixMillis,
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
    Confirmation, MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc, RootMintRequest,
    SignedEntryCatalog, TokenService, sign_minimal_entry_catalog,
};
use tatarus_trust::{
    Role, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner,
};
use tempfile::TempDir;

pub(crate) const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub(crate) const DOMAIN: &str = "prod.tatarus.internal";

pub(crate) fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{sa}")).unwrap()
}

pub(crate) fn cnf_for(tag: &[u8]) -> Confirmation {
    Confirmation::SvidThumbprint(sha256(tag))
}

/// A certificate for `id` on `pod`, issued by `ca`.
pub(crate) fn issue(
    ca: &tatarus_devpki::DevCa,
    id: &SpiffeId,
    pod: Option<&PodUid>,
) -> tatarus_devpki::IssuedIdentity {
    ca.issue_workload(id, pod, Duration::from_secs(3_600), T0)
        .unwrap()
}

fn workload_of(
    ca: &tatarus_devpki::DevCa,
    issued: &tatarus_devpki::IssuedIdentity,
) -> WorkloadIdentity {
    WorkloadIdentity::from_pem(
        issued.cert_chain_pem().as_bytes(),
        issued.private_key_pem().as_bytes(),
        ca.bundle_pem().as_bytes(),
    )
    .unwrap()
}

/// The peer the Token Service learns when the holder of `client` connects to it.
pub(crate) fn peer_of(
    ca: &tatarus_devpki::DevCa,
    client: &tatarus_devpki::IssuedIdentity,
) -> PeerIdentity {
    let domain = TrustDomain::parse(DOMAIN).unwrap();
    let clock = Arc::new(ManualClock::new(T0));
    let server_id = spiffe("tatarus-system", "token-service");
    let server = server_config(
        IdentitySource::fixed(workload_of(ca, &issue(ca, &server_id, None)), clock.clone()),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let client = client_config(
        IdentitySource::fixed(workload_of(ca, client), clock),
        ExpectedServer::Exact(server_id),
    )
    .unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (outbound, inbound) = tokio::io::duplex(65_536);
            let (server_result, client_result) =
                tokio::join!(server.accept(inbound), client.connect(outbound));
            client_result.unwrap();
            server_result.unwrap().1
        })
}

/// The actor a gateway names when it forwards the certificate `client`, read the way the service
/// reads a forwarded chain: against its own trust anchors, for exactly this identity and pod. The
/// actor did not connect, so it is a [`tatarus_net::ForwardedActor`] and not a peer.
pub(crate) fn forwarded_of(
    ca: &tatarus_devpki::DevCa,
    client: &tatarus_devpki::IssuedIdentity,
    id: &SpiffeId,
    pod: &PodUid,
) -> tatarus_net::ForwardedActor {
    let service = workload_of(
        ca,
        &issue(ca, &spiffe("tatarus-system", "token-service"), None),
    );
    let chain = [CertificateDer::from(client.certificate_der().to_vec())];
    service
        .verify_forwarded_svid(&chain, id, pod, T0)
        .unwrap()
        .actor()
        .clone()
}

pub(crate) fn tls_peer(ca: &tatarus_devpki::DevCa, id: &SpiffeId, pod: &PodUid) -> PeerIdentity {
    peer_of(ca, &issue(ca, id, Some(pod)))
}

/// A forwarded actor with a certificate of its own for `id` on `pod`.
pub(crate) fn forwarded_actor(
    ca: &tatarus_devpki::DevCa,
    id: &SpiffeId,
    pod: &PodUid,
) -> tatarus_net::ForwardedActor {
    forwarded_of(ca, &issue(ca, id, Some(pod)), id, pod)
}

pub(crate) fn edge_peer(world: &Phase1World) -> PeerIdentity {
    tls_peer(
        &world.transport_ca,
        &world.edge_spiffe,
        &PodUid::parse("pod-00000000-0000-4000-8000-000000000099").unwrap(),
    )
}

pub(crate) struct Phase1World {
    pub(crate) transport_ca: tatarus_devpki::DevCa,
    _dir: TempDir,
    pub(crate) km: SoftwareKeyStore,
    pub(crate) roots: TrustRoots,
    pub(crate) reviewer_a_key: SigningKey,
    pub(crate) reviewer_b_key: SigningKey,
    pub(crate) edge_spiffe: SpiffeId,
    pub(crate) token_svc_spiffe: SpiffeId,
    pub(crate) issuer_uri: ResourceUri,
}

impl Phase1World {
    pub(crate) fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let token_svc_spiffe = spiffe("tatarus-system", "token-service");
        let policy = AccessPolicy {
            issuer: token_svc_spiffe.clone(),
            revocation: spiffe("tatarus-system", "revocation"),
            freshness: spiffe("tatarus-system", "freshness"),
            enrolment: spiffe("tatarus-system", "enrolment"),
            ledger_checkpoint: spiffe("tatarus-system", "audit-ledger"),
            agent_card: spiffe("tatarus-system", "registry"),
            argument_hash: spiffe("tatarus-system", "gateway-hash"),
            session_seal: spiffe("tatarus-system", "gateway-session"),
            approval_code: spiffe("tatarus-system", "approval-verifier"),
            subject_map: token_svc_spiffe.clone(),
        };
        let km = SoftwareKeyStore::create(&dir.path().join("km"), policy).unwrap();
        let days_100 = Duration::from_secs(100 * 24 * 60 * 60);

        let root_entries: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: km.root_public_key(class).unwrap(),
                not_before: T0,
                not_after: T0.plus(days_100),
            })
            .collect();

        let reviewer_a_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer_b_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer_a_id = PersonId::parse("person:7f3a9c01").unwrap();
        let reviewer_b_id = PersonId::parse("person:7f3a9c02").unwrap();

        let signers = vec![
            TrustSigner {
                subject: reviewer_a_id,
                key: reviewer_a_key.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after: T0.plus(days_100),
            },
            TrustSigner {
                subject: reviewer_b_id,
                key: reviewer_b_key.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after: T0.plus(days_100),
            },
        ];

        let doc = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            custody: KeyCustody::Evaluation,
            roots: root_entries,
            signers,
        };
        let root_bytes = canonical_bytes_of(&doc).unwrap();
        let root_digest = sha256(&root_bytes);
        let roots = TrustRoots::load(&root_bytes, &root_digest).unwrap();

        Self {
            transport_ca: tatarus_devpki::DevCa::generate(&TrustDomain::parse(DOMAIN).unwrap())
                .unwrap(),
            _dir: dir,
            km,
            roots,
            reviewer_a_key,
            reviewer_b_key,
            edge_spiffe: spiffe("tatarus-system", "gateway-edge"),
            token_svc_spiffe,
            issuer_uri: ResourceUri::parse("https://tokens.tatarus.internal").unwrap(),
        }
    }

    pub(crate) fn default_catalog_doc(&self) -> MinimalEntryCatalogDoc {
        let finance = Namespace::parse("finance").unwrap();
        let refund_scope = ScopeName::parse("payments:refund").unwrap();
        let ledger_read = ScopeName::parse("ledger:read").unwrap();
        let delegate_scope = ScopeName::parse("a2a:invoke").unwrap();

        let payments_mcp = MinimalBackendEntry {
            name: BackendName::parse("payments-mcp").unwrap(),
            namespace: finance.clone(),
            spiffe_id: spiffe("finance", "payments-mcp"),
            resource_uri: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
            agentic: Some(false), // Deterministic tool server -> spends 0 hops!
            supported_scopes: BTreeSet::from([refund_scope.clone()]),
            cumulative_limits: BTreeMap::new(),
            high_impact_tools: BTreeSet::new(),
            read_only_tools: BTreeMap::new(),
            destructive_scopes: BTreeSet::new(),
            external_sink: false,
        };

        let ledger_mcp = MinimalBackendEntry {
            name: BackendName::parse("ledger-mcp").unwrap(),
            namespace: finance.clone(),
            spiffe_id: spiffe("finance", "ledger-mcp"),
            resource_uri: ResourceUri::parse("https://ledger.internal/mcp").unwrap(),
            agentic: Some(false),
            supported_scopes: BTreeSet::from([ledger_read.clone()]),
            cumulative_limits: BTreeMap::new(),
            high_impact_tools: BTreeSet::new(),
            read_only_tools: BTreeMap::new(),
            destructive_scopes: BTreeSet::new(),
            external_sink: false,
        };

        let specialist_agent = MinimalAgentEntry {
            name: BackendName::parse("specialist-agent").unwrap(),
            namespace: finance.clone(),
            spiffe_id: spiffe("finance", "specialist-agent"),
            resource_uri: Some(ResourceUri::parse("https://specialist.internal/a2a").unwrap()),
            image_digest: sha256(b"specialist-image-v1"),
            state_isolation: Some(StateIsolation::SingleUser),
            max_hops: Some(2),
            supported_scopes: BTreeSet::from([delegate_scope.clone()]),
            allowed_targets: BTreeMap::from([
                (
                    BackendName::parse("payments-mcp").unwrap(),
                    BTreeSet::from([refund_scope.clone()]),
                ),
                (
                    BackendName::parse("sub-specialist").unwrap(),
                    BTreeSet::from([delegate_scope.clone()]),
                ),
            ]),
        };

        let sub_specialist = MinimalAgentEntry {
            name: BackendName::parse("sub-specialist").unwrap(),
            namespace: finance.clone(),
            spiffe_id: spiffe("finance", "sub-specialist"),
            resource_uri: Some(ResourceUri::parse("https://sub-specialist.internal/a2a").unwrap()),
            image_digest: sha256(b"sub-specialist-image-v1"),
            state_isolation: Some(StateIsolation::PerTxnPod),
            max_hops: Some(2),
            supported_scopes: BTreeSet::from([delegate_scope.clone()]),
            allowed_targets: BTreeMap::from([(
                BackendName::parse("ledger-mcp").unwrap(),
                BTreeSet::from([ledger_read.clone()]),
            )]),
        };

        let planner_agent = MinimalAgentEntry {
            name: BackendName::parse("planner-agent").unwrap(),
            namespace: finance,
            spiffe_id: spiffe("finance", "planner-agent"),
            resource_uri: Some(ResourceUri::parse("https://planner.internal/a2a").unwrap()),
            image_digest: sha256(b"planner-image-v1"),
            state_isolation: Some(StateIsolation::PerTxnPod),
            max_hops: Some(2),
            // Nothing in the file calls the planner.
            supported_scopes: BTreeSet::new(),
            allowed_targets: BTreeMap::from([
                (
                    BackendName::parse("specialist-agent").unwrap(),
                    BTreeSet::from([delegate_scope]),
                ),
                (
                    BackendName::parse("ledger-mcp").unwrap(),
                    BTreeSet::from([ledger_read]),
                ),
            ]),
        };

        MinimalEntryCatalogDoc {
            federation: Vec::new(),
            schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
            version: 1,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            edge_initiators: BTreeSet::from([self.edge_spiffe.clone()]),
            forwarding_gateways: BTreeSet::from([spiffe("tatarus-system", "gateway-egress")]),
            agents: vec![planner_agent, specialist_agent, sub_specialist],
            backends: vec![payments_mcp, ledger_mcp],
        }
    }

    pub(crate) fn sign_and_load_catalog(
        &self,
        doc: &MinimalEntryCatalogDoc,
    ) -> (Vec<u8>, SignedEntryCatalog) {
        let signers: [&dyn tatarus_crypto::Signer; 2] =
            [&self.reviewer_a_key, &self.reviewer_b_key];
        let bytes = sign_minimal_entry_catalog(doc, &self.roots, &signers, 2, T0).unwrap();
        let loaded = SignedEntryCatalog::load_from_bytes(&bytes, &self.roots, 2, T0).unwrap();
        (bytes, loaded)
    }

    /// Signs `doc` with both reviewers, or says why it is not admitted.
    pub(crate) fn try_load_catalog(
        &self,
        doc: &MinimalEntryCatalogDoc,
    ) -> Result<SignedEntryCatalog, tatarus_token_service::CatalogError> {
        let signers: [&dyn tatarus_crypto::Signer; 2] =
            [&self.reviewer_a_key, &self.reviewer_b_key];
        let bytes = sign_minimal_entry_catalog(doc, &self.roots, &signers, 2, T0)?;
        SignedEntryCatalog::load_from_bytes(&bytes, &self.roots, 2, T0)
    }

    pub(crate) fn new_service(&self) -> TokenService {
        let (_, catalog) = self.sign_and_load_catalog(&self.default_catalog_doc());
        TokenService::new(
            self.token_svc_spiffe.clone(),
            self.issuer_uri.clone(),
            SignatureAlgorithm::Es256,
            &self.km,
            catalog,
            T0,
        )
        .unwrap()
    }
}

/// A pod identifier ending in `n`.
pub(crate) fn pod(n: u32) -> PodUid {
    PodUid::parse(&format!("pod-00000000-0000-4000-8000-{n:012}")).unwrap()
}

/// A backend, agent or client name.
pub(crate) fn name(text: &str) -> BackendName {
    BackendName::parse(text).unwrap()
}

/// A set of scope names.
pub(crate) fn scopes(names: &[&str]) -> BTreeSet<ScopeName> {
    names
        .iter()
        .map(|text| ScopeName::parse(text).unwrap())
        .collect()
}

/// A root request for a scheduled service subject: `entry` on `pod`, bound to `cnf`, calling
/// `target` with `scope`, two hops.
pub(crate) fn service_root(
    world: &Phase1World,
    entry: &str,
    pod: &PodUid,
    cnf: Confirmation,
    target: &str,
    scope: &[&str],
) -> RootMintRequest {
    RootMintRequest {
        edge_caller: world.edge_spiffe.clone(),
        edge_pod: Some(PodUid::parse("pod-00000000-0000-4000-8000-000000000009").unwrap()),
        client_id: "edge-web".to_owned(),
        sub: Subject::Service(spiffe("finance", "scheduler")),
        session_started_at: None,
        session_ends_at: None,
        entry_agent: name(entry),
        agent_pod_uid: pod.clone(),
        agent_cnf: cnf,
        target_backend: name(target),
        target_tool: None,
        requested_scopes: scopes(scope),
        requested_hops: Some(2),
        requested_tree_ttl: None,
        high_assurance: false,
        advisory_label: None,
        operation_binding: None,

        session: None,
    }
}

/// `world`'s catalog with `agent` accepting `scope` and granted it at itself, so a root may be
/// addressed to the entry agent it is bound to.
pub(crate) fn catalog_with_self_grant(
    world: &Phase1World,
    agent: &str,
    scope: &[&str],
) -> MinimalEntryCatalogDoc {
    let mut doc = world.default_catalog_doc();
    doc.version = doc.version.checked_add(1).unwrap();
    let agent = name(agent);
    let entry = doc
        .agents
        .iter_mut()
        .find(|entry| entry.name == agent)
        .unwrap();
    // A grant names only scopes its target accepts, the agent's own included.
    entry.supported_scopes.extend(scopes(scope));
    entry.allowed_targets.insert(agent.clone(), scopes(scope));
    doc
}

/// Mints a root with `world`'s trust roots.
pub(crate) fn mint_root(
    svc: &mut TokenService,
    world: &Phase1World,
    request: RootMintRequest,
    revocations: &tatarus_token_service::RevocationSet,
    now: UnixMillis,
) -> Result<tatarus_token_service::MintedToken, tatarus_token_service::MintError> {
    svc.mint_root(request, &world.roots, revocations, now)
}
