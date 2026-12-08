//! Phase 1 Identity & Delegation Conformance + All Six Named Exit Attack Tests
//! (`RMP-020`, `RMP-028..031`, `RMP-033`, `RMP-043`, `RMP-045`, `RMP-047`, `REV-012..023`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Method;
use proptest::prelude::*;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, Jti, KeyCustody, ManualClock, Namespace, PersonId, PodUid, ResourceUri, ScopeName,
    SpiffeId, Subject, ToolName, TrustDomain, UnixMillis,
};
use tatarus_crypto::{
    AccessPolicy, KeyManager, RootKeyClass, SignatureAlgorithm, SigningKey, SoftwareKeyStore,
    sha256,
};
use tatarus_exchange_proof::{
    ExchangeRequest as ProofExchangeRequest, ReplayError, ReplayStore, sign as sign_exchange_proof,
};
use tatarus_net::{IdentitySource, WorkloadIdentity};
use tatarus_registry::StateIsolation;
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    ActorChain, CatalogError, Confirmation, ExchangeCaller, ExchangeRequest, ForwardedProof,
    MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc, MintError, OAuthResourceServer,
    PeerBinding, RenewalRequest, ResourceVerifyError, RevocationSelector, RevocationSet,
    RootMintRequest, Scope, SignedEntryCatalog, TokenService, measure_assurance_cost,
    sign_minimal_entry_catalog,
};
use tatarus_trust::{
    Role, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner,
    WorkingKeyClass, verify_key_certificate,
};
use tempfile::TempDir;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const DOMAIN: &str = "prod.tatarus.internal";
/// The end of the edge session every root in this file is minted under: later than any `now` used.
const SESSION_END: UnixMillis = UnixMillis(1_800_000_000_000 + 7 * 24 * 3_600_000);

fn test_b64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(ALPHABET[usize::from(b0 >> 2)] as char);
        out.push(ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[usize::from(b2 & 0x3f)] as char);
        }
    }
    out
}

fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{sa}")).unwrap()
}

fn cnf_for(tag: &[u8]) -> Confirmation {
    Confirmation::SvidThumbprint(sha256(tag))
}

fn tls_peer(ca: &tatarus_devpki::DevCa, id: &SpiffeId, pod: &PodUid) -> tatarus_net::PeerIdentity {
    use std::sync::Arc;
    use tatarus_core::ManualClock;
    use tatarus_net::{
        ExpectedServer, IdentitySource, ServerTlsPolicy, WorkloadIdentity, client_config,
        server_config,
    };
    let domain = TrustDomain::parse(DOMAIN).unwrap();
    let clock = Arc::new(ManualClock::new(T0));
    let source = |name: &SpiffeId, pod| {
        let issued = ca
            .issue_workload(name, pod, Duration::from_secs(3_600), T0)
            .unwrap();
        let workload = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(workload, clock.clone())
    };
    let server_id = spiffe("tatarus-system", "token-service");
    let server = server_config(
        source(&server_id, None),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let client = client_config(source(id, Some(pod)), ExpectedServer::Exact(server_id)).unwrap();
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

fn edge_peer(world: &Phase1World) -> tatarus_net::PeerIdentity {
    tls_peer(
        &world.transport_ca,
        &world.edge_spiffe,
        &PodUid::parse("pod-00000000-0000-4000-8000-000000000099").unwrap(),
    )
}

struct Phase1World {
    transport_ca: tatarus_devpki::DevCa,
    _dir: TempDir,
    km: SoftwareKeyStore,
    roots: TrustRoots,
    reviewer_a_key: SigningKey,
    reviewer_b_key: SigningKey,
    edge_spiffe: SpiffeId,
    token_svc_spiffe: SpiffeId,
    issuer_uri: ResourceUri,
}

impl Phase1World {
    fn new() -> Self {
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

    fn default_catalog_doc(&self) -> MinimalEntryCatalogDoc {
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
        };

        let ledger_mcp = MinimalBackendEntry {
            name: BackendName::parse("ledger-mcp").unwrap(),
            namespace: finance.clone(),
            spiffe_id: spiffe("finance", "ledger-mcp"),
            resource_uri: ResourceUri::parse("https://ledger.internal/mcp").unwrap(),
            agentic: Some(false),
            supported_scopes: BTreeSet::from([ledger_read.clone()]),
        };

        let specialist_agent = MinimalAgentEntry {
            name: BackendName::parse("specialist-agent").unwrap(),
            namespace: finance.clone(),
            spiffe_id: spiffe("finance", "specialist-agent"),
            resource_uri: Some(ResourceUri::parse("https://specialist.internal/a2a").unwrap()),
            image_digest: sha256(b"specialist-image-v1"),
            state_isolation: Some(StateIsolation::SingleUser),
            max_hops: Some(2),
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
            schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
            version: 1,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            edge_initiators: BTreeSet::from([self.edge_spiffe.clone()]),
            forwarding_gateways: BTreeSet::from([spiffe("tatarus-system", "gateway-egress")]),
            agents: vec![planner_agent, specialist_agent, sub_specialist],
            backends: vec![payments_mcp, ledger_mcp],
        }
    }

    fn sign_and_load_catalog(&self, doc: &MinimalEntryCatalogDoc) -> (Vec<u8>, SignedEntryCatalog) {
        let signers: [&dyn tatarus_crypto::Signer; 2] =
            [&self.reviewer_a_key, &self.reviewer_b_key];
        let bytes = sign_minimal_entry_catalog(doc, &self.roots, &signers, 2, T0).unwrap();
        let loaded = SignedEntryCatalog::load_from_bytes(&bytes, &self.roots, 2, T0).unwrap();
        (bytes, loaded)
    }

    fn new_service(&self) -> TokenService {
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

// ============================================================================
// RMP-045 Exit Gate Attack Test 1: Confused Deputy
// ============================================================================
#[test]
fn confused_deputy() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();

    let pod_planner = PodUid::parse("pod-00000000-0000-4000-8000-000000000001").unwrap();
    let pod_specialist = PodUid::parse("pod-00000000-0000-4000-8000-000000000002").unwrap();
    let cnf_planner = cnf_for(b"planner-svid");

    // Mint a root token for `planner-agent` targeting `ledger-mcp` (`aud = https://ledger.internal/mcp`).
    let user_handle = svc
        .derive_user_handle(
            &world.km,
            &Namespace::parse("finance").unwrap(),
            "https://idp.example.com",
            "alice@example.com",
        )
        .unwrap();
    let root = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal-web".to_owned(),
                sub: Subject::User(user_handle),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: pod_planner,
                agent_cnf: cnf_planner,
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("ledger:read").unwrap()]),
                requested_hops: Some(2),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();

    // Attack 1a: `specialist-agent` steals/receives `root.compact_jws` (addressed to `ledger-mcp`)
    // and tries to exchange it on-behalf-of the user to call `payments-mcp`!
    let deputy_attempt = svc.exchange(
        ExchangeRequest {
            subject_token: root.compact_jws.clone(),
            caller: ExchangeCaller::Direct(tls_peer(
                &world.transport_ca,
                &spiffe("finance", "specialist-agent"),
                &pod_specialist,
            )),
            target_backend: BackendName::parse("payments-mcp").unwrap(),
            target_tool: None,
            requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
            operation_binding: None,
        },
        &world.roots,
        &rev,
        T0,
    );
    assert!(matches!(
        deputy_attempt,
        Err(MintError::ConfusedDeputy { .. })
    ));

    // Attack 1b: Non-agentic backend `ledger-mcp` tries to exchange the token it received!
    let non_agentic_attempt = svc.exchange(
        ExchangeRequest {
            subject_token: root.compact_jws.clone(),
            caller: ExchangeCaller::Direct(tls_peer(
                &world.transport_ca,
                &spiffe("finance", "ledger-mcp"),
                &PodUid::parse("pod-00000000-0000-4000-8000-000000000009").unwrap(),
            )),
            target_backend: BackendName::parse("payments-mcp").unwrap(),
            target_tool: None,
            requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
            operation_binding: None,
        },
        &world.roots,
        &rev,
        T0,
    );
    assert!(matches!(
        non_agentic_attempt,
        Err(MintError::NonAgenticCaller(_))
    ));
}

// ============================================================================
// RMP-045 Exit Gate Attack Test 2: Audience Replay (+ RMP-029 Pod Binding & RMP-030 OAuth RS)
// ============================================================================
#[test]
fn audience_replay() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();

    let pod_a = PodUid::parse("pod-00000000-0000-4000-8000-000000000010").unwrap();
    let pod_b = PodUid::parse("pod-00000000-0000-4000-8000-000000000011").unwrap();
    let cnf_a = cnf_for(b"planner-pod-a-svid");
    let planner_spiffe = spiffe("finance", "planner-agent");
    let read_scope = ScopeName::parse("ledger:read").unwrap();

    let minted = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "scheduler-cli".to_owned(),
                sub: Subject::Service(spiffe("finance", "nightly-job")),
                session_started_at: None,
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: pod_a.clone(),
                agent_cnf: cnf_a,
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([read_scope.clone()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();

    let ledger_rs = OAuthResourceServer::new(
        ResourceUri::parse("https://ledger.internal/mcp").unwrap(),
        world.issuer_uri.clone(),
        world.token_svc_spiffe.clone(),
    );
    let payments_rs = OAuthResourceServer::new(
        ResourceUri::parse("https://payments.internal/mcp").unwrap(),
        world.issuer_uri.clone(),
        world.token_svc_spiffe.clone(),
    );
    let certs = svc.published_working_certificates();

    let peer_a = PeerBinding {
        spiffe_id: &planner_spiffe,
        pod_uid: &pod_a,
        cnf: cnf_a,
    };
    let peer_b = PeerBinding {
        spiffe_id: &planner_spiffe,
        pod_uid: &pod_b,
        cnf: cnf_a,
    };

    // Legitimate call to `ledger-mcp` from `pod_a` succeeds:
    ledger_rs
        .verify_access_token(
            Some(&minted.compact_jws),
            certs,
            &world.roots,
            &peer_a,
            Some(&read_scope),
            T0,
        )
        .unwrap();

    // Attack 2a (`RMP-045` audience-replay & `RMP-030`): Replay the exact valid token against `payments-mcp` -> REFUSED!
    assert!(matches!(
        payments_rs.verify_access_token(
            Some(&minted.compact_jws),
            certs,
            &world.roots,
            &peer_a,
            None,
            T0,
        ),
        Err(ResourceVerifyError::AudienceMismatch { .. })
    ));

    // Attack 2b (`RMP-029` pod-instance binding): Present the token from another pod replica `pod_b`
    // of the SAME `planner-agent` workload -> REFUSED!
    assert!(matches!(
        ledger_rs.verify_access_token(
            Some(&minted.compact_jws),
            certs,
            &world.roots,
            &peer_b,
            Some(&read_scope),
            T0,
        ),
        Err(ResourceVerifyError::PodInstanceMismatch { .. })
    ));

    // Attack 2c (`RMP-030` missing & expired tokens):
    assert_eq!(
        ledger_rs.verify_access_token(None, certs, &world.roots, &peer_a, None, T0),
        Err(ResourceVerifyError::MissingToken)
    );
    assert_eq!(
        ledger_rs.verify_access_token(
            Some(&minted.compact_jws),
            certs,
            &world.roots,
            &peer_a,
            None,
            T0.plus(Duration::from_secs(61)),
        ),
        Err(ResourceVerifyError::ExpiredOrInvalidWindow)
    );
}

// ============================================================================
// RMP-045 Exit Gate Attack Test 3: Registration Spoofing (+ RMP-028 & RMP-043)
// ============================================================================
#[test]
fn registration_spoofing() {
    let world = Phase1World::new();
    let (mut valid_bytes, loaded) = world.sign_and_load_catalog(&world.default_catalog_doc());

    // 1. `RMP-028` / `RMP-045`: Admitting a second agent under an existing `SpiffeId` is refused!
    let spoofed_candidate = MinimalAgentEntry {
        name: BackendName::parse("evil-clone").unwrap(),
        namespace: Namespace::parse("finance").unwrap(),
        spiffe_id: spiffe("finance", "planner-agent"), // Already held by `planner-agent`!
        resource_uri: None,
        image_digest: sha256(b"evil-image"),
        state_isolation: Some(StateIsolation::PerRequest),
        max_hops: Some(1),
        allowed_targets: BTreeMap::new(),
    };
    assert_eq!(
        loaded.check_agent_admission(&spoofed_candidate),
        Err(CatalogError::DuplicateWorkloadIdentity(spiffe(
            "finance",
            "planner-agent"
        )))
    );

    // Even if two reviewers tried to sign a catalog with duplicate `SpiffeId`s, `sign_minimal_entry_catalog` refuses!
    let mut bad_doc = world.default_catalog_doc();
    bad_doc.agents.push(spoofed_candidate);
    let signers: [&dyn tatarus_crypto::Signer; 2] = [&world.reviewer_a_key, &world.reviewer_b_key];
    assert!(matches!(
        sign_minimal_entry_catalog(&bad_doc, &world.roots, &signers, 2, T0),
        Err(CatalogError::DuplicateWorkloadIdentity(_))
    ));

    // 2. `RMP-043`: Altering ONE byte of the signed entry file causes `load_from_bytes` to refuse it;
    //    restoring the byte allows loading again!
    let mid = valid_bytes.len() / 2;
    let original_byte = valid_bytes[mid];
    valid_bytes[mid] = if original_byte == b'a' { b'b' } else { b'a' };
    assert!(SignedEntryCatalog::load_from_bytes(&valid_bytes, &world.roots, 2, T0).is_err());

    valid_bytes[mid] = original_byte;
    assert!(SignedEntryCatalog::load_from_bytes(&valid_bytes, &world.roots, 2, T0).is_ok());
}

// ============================================================================
// RMP-045 Exit Gate Attack Test 4: Identity-Provider Termination (+ REV-012..023)
// ============================================================================
#[test]
fn idp_termination() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let mut rev = RevocationSet::new();

    let finance = Namespace::parse("finance").unwrap();
    let user_sub = Subject::User(
        svc.derive_user_handle(&world.km, &finance, "https://idp.example.com", "bob")
            .unwrap(),
    );
    let pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000021").unwrap();
    let cnf = cnf_for(b"pod-21");

    // User starts session at `T0` and obtains root delegation to `specialist-agent`.
    let root = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "web-app".to_owned(),
                sub: user_sub.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: pod.clone(),
                agent_cnf: cnf,
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                requested_hops: Some(2),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: Some("assistant-v2".to_owned()),
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();

    // IdP delivers session-termination event with cutoff `T0 + 5s` (`RMP-033`, `V23`):
    let cutoff = T0.plus(Duration::from_secs(5));
    rev.insert(RevocationSelector::SessionCutoff {
        sub: user_sub.clone(),
        cutoff,
    });

    // Both downstream exchange AND renewal on the terminated session's tree are REFUSED!
    assert_eq!(
        svc.exchange(
            ExchangeRequest {
                subject_token: root.compact_jws.clone(),
                caller: ExchangeCaller::Direct(tls_peer(
                    &world.transport_ca,
                    &spiffe("finance", "specialist-agent"),
                    &PodUid::parse("pod-00000000-0000-4000-8000-000000000022").unwrap()
                )),
                target_backend: BackendName::parse("payments-mcp").unwrap(),
                target_tool: Some(ToolName::parse("issue_refund").unwrap()),
                requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0.plus(Duration::from_secs(6)),
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "idp_session_cutoff",
            advisory: false,
        }
    );
    assert_eq!(
        svc.renew(
            RenewalRequest {
                current_token: root.compact_jws,
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                caller: edge_peer(&world),
            },
            &world.roots,
            &rev,
            T0.plus(Duration::from_secs(6)),
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "idp_session_cutoff",
            advisory: false,
        }
    );

    // A fresh login started strictly AFTER `cutoff` (`T0 + 10s`) succeeds (`V23`), until an
    // advisory label kill (`REV-022`, `REV-023`) or tenant kill (`REV-021`) is issued!
    let fresh_pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000023").unwrap();
    let fresh_login = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "web-app".to_owned(),
                sub: user_sub.clone(),
                session_started_at: Some(T0.plus(Duration::from_secs(10))),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: fresh_pod,
                agent_cnf: cnf,
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("ledger:read").unwrap()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: Some("assistant-v2".to_owned()),
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0.plus(Duration::from_secs(10)),
        )
        .unwrap();

    // `REV-022` & `REV-023`: Revoking `assistant-v2` stops trees carrying it and sets `advisory: true`!
    rev.insert(RevocationSelector::AdvisoryAgentLabel(
        "assistant-v2".to_owned(),
    ));
    assert_eq!(
        svc.renew(
            RenewalRequest {
                current_token: fresh_login.compact_jws,
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                caller: edge_peer(&world),
            },
            &world.roots,
            &rev,
            T0.plus(Duration::from_secs(11)),
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "agent_label",
            advisory: true,
        }
    );
}

#[test]
fn all_seven_revocation_selectors_refuse_mint_and_renewal_without_collateral_damage() {
    let world = Phase1World::new();
    let finance = Namespace::parse("finance").unwrap();
    let support = Namespace::parse("support").unwrap();
    let read_scope = ScopeName::parse("ledger:read").unwrap();
    let refund_scope = ScopeName::parse("payments:refund").unwrap();
    let ticket_scope = ScopeName::parse("tickets:read").unwrap();

    let mut doc = world.default_catalog_doc();
    doc.backends.push(MinimalBackendEntry {
        name: BackendName::parse("support-mcp").unwrap(),
        namespace: support.clone(),
        spiffe_id: spiffe("support", "support-mcp"),
        resource_uri: ResourceUri::parse("https://support.internal/mcp").unwrap(),
        agentic: Some(false),
        supported_scopes: BTreeSet::from([ticket_scope.clone()]),
    });
    doc.agents.push(MinimalAgentEntry {
        name: BackendName::parse("support-agent").unwrap(),
        namespace: support.clone(),
        spiffe_id: spiffe("support", "support-agent"),
        resource_uri: Some(ResourceUri::parse("https://support-agent.internal/a2a").unwrap()),
        image_digest: sha256(b"support-agent-v1"),
        state_isolation: Some(StateIsolation::PerRequest),
        max_hops: Some(2),
        allowed_targets: BTreeMap::from([
            (
                BackendName::parse("support-mcp").unwrap(),
                BTreeSet::from([ticket_scope.clone()]),
            ),
            (
                BackendName::parse("ledger-mcp").unwrap(),
                BTreeSet::from([read_scope.clone()]),
            ),
        ]),
    });
    // Also allow `planner-agent` (`finance`) to call `payments-mcp` (`finance`) and `support-mcp` (`support`):
    doc.agents[0].allowed_targets.insert(
        BackendName::parse("payments-mcp").unwrap(),
        BTreeSet::from([refund_scope.clone()]),
    );
    doc.agents[0].allowed_targets.insert(
        BackendName::parse("support-mcp").unwrap(),
        BTreeSet::from([ticket_scope.clone()]),
    );

    let (_, catalog) = world.sign_and_load_catalog(&doc);
    let mut svc = TokenService::new(
        world.token_svc_spiffe.clone(),
        world.issuer_uri.clone(),
        SignatureAlgorithm::Es256,
        &world.km,
        catalog,
        T0,
    )
    .unwrap();

    let alice = Subject::parse("usr_0000000000000001").unwrap();
    let carol = Subject::parse("usr_0000000000000002").unwrap();

    // Start two trees for `alice` and one for `carol`; verify 60s max TTL (`REV-014`).
    let empty_rev = RevocationSet::new();
    let tree_a1 = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: alice.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000101").unwrap(),
                agent_cnf: cnf_for(b"p101"),
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                requested_hops: Some(2),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: Some("label-alpha".to_owned()),
                operation_binding: None,
            },
            &world.roots,
            &empty_rev,
            T0,
        )
        .unwrap();
    assert!(tree_a1.claims.exp - tree_a1.claims.iat <= 60);

    let tree_a2 = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: alice.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000102").unwrap(),
                agent_cnf: cnf_for(b"p102"),
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                target_tool: Some(ToolName::parse("drop_ledger").unwrap()),
                requested_scopes: BTreeSet::from([read_scope.clone()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: Some("label-beta".to_owned()),
                operation_binding: None,
            },
            &world.roots,
            &empty_rev,
            T0,
        )
        .unwrap();

    // `REV-013`: Renew `tree_a1` once successfully before revoking by `Txn` (`REV-015`).
    let renewed_once = svc
        .renew(
            RenewalRequest {
                current_token: tree_a1.compact_jws.clone(),
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                caller: edge_peer(&world),
            },
            &world.roots,
            &empty_rev,
            T0.plus(Duration::from_secs(10)),
        )
        .unwrap();

    // An operation-bound token is not renewed at all; `audit_remediation.rs` covers that.
    assert_eq!(renewed_once.mint_record.operation_id, None);
    assert_eq!(renewed_once.mint_record.request_digest, None);

    // 1. `REV-015` + `REV-013`: Revoke `tree_a1` by `Txn` -> `tree_a1` exchange & second renewal refused; `tree_a2` continues!
    let mut rev_txn = RevocationSet::new();
    rev_txn.insert(RevocationSelector::Txn(tree_a1.claims.txn.clone()));
    assert_eq!(
        svc.renew(
            RenewalRequest {
                current_token: renewed_once.compact_jws,
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                caller: edge_peer(&world),
            },
            &world.roots,
            &rev_txn,
            T0.plus(Duration::from_secs(20)),
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "txn",
            advisory: false,
        }
    );
    // A token is renewed once, so the later probe of this tree renews the successor.
    let tree_a2_successor = svc
        .renew(
            RenewalRequest {
                current_token: tree_a2.compact_jws.clone(),
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                caller: edge_peer(&world),
            },
            &world.roots,
            &rev_txn,
            T0.plus(Duration::from_secs(20)),
        )
        .unwrap();

    // 2. `REV-016`: Revoke `specialist-agent` by `SpiffeId` -> refused; `support-agent` unaffected!
    let mut rev_spiffe = RevocationSet::new();
    rev_spiffe.insert(RevocationSelector::Workload(spiffe(
        "finance",
        "specialist-agent",
    )));
    assert_eq!(
        svc.exchange(
            ExchangeRequest {
                subject_token: tree_a1.compact_jws.clone(),
                caller: ExchangeCaller::Direct(tls_peer(
                    &world.transport_ca,
                    &spiffe("finance", "specialist-agent"),
                    &PodUid::parse("pod-00000000-0000-4000-8000-000000000103").unwrap()
                )),
                target_backend: BackendName::parse("payments-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([refund_scope.clone()]),
                operation_binding: None,
            },
            &world.roots,
            &rev_spiffe,
            T0,
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "spiffe_id",
            advisory: false,
        }
    );
    assert!(
        svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: carol.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("support-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000104").unwrap(),
                agent_cnf: cnf_for(b"p104"),
                target_backend: BackendName::parse("support-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ticket_scope.clone()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev_spiffe,
            T0,
        )
        .is_ok()
    );

    // 3. `REV-017`: Revoke replica 1 by `PodUid` -> replica 1 refused while replica 2 of SAME `SpiffeId` succeeds!
    let pod_r1 = PodUid::parse("pod-00000000-0000-4000-8000-000000000105").unwrap();
    let pod_r2 = PodUid::parse("pod-00000000-0000-4000-8000-000000000106").unwrap();
    let mut rev_pod = RevocationSet::new();
    rev_pod.insert(RevocationSelector::PodInstance(pod_r1.clone()));
    assert_eq!(
        svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: carol.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("support-agent").unwrap(),
                agent_pod_uid: pod_r1,
                agent_cnf: cnf_for(b"r1"),
                target_backend: BackendName::parse("support-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ticket_scope.clone()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev_pod,
            T0,
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "pod_uid",
            advisory: false,
        }
    );
    assert!(
        svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: carol.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("support-agent").unwrap(),
                agent_pod_uid: pod_r2,
                agent_cnf: cnf_for(b"r2"),
                target_backend: BackendName::parse("support-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ticket_scope.clone()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev_pod,
            T0,
        )
        .is_ok()
    );

    // 4. `REV-018`: Revoke `alice` by `Subject` -> all `alice` trees/mints refused; `carol` continues!
    let mut rev_sub = RevocationSet::new();
    rev_sub.insert(RevocationSelector::Subject(alice));
    assert_eq!(
        svc.renew(
            RenewalRequest {
                current_token: tree_a2.compact_jws.clone(),
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                caller: edge_peer(&world),
            },
            &world.roots,
            &rev_sub,
            T0,
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "sub",
            advisory: false,
        }
    );

    // 5. `REV-019`: Revoke single tool `issue_refund` on `payments-mcp` and backend `payments-mcp` -> refused; `ledger-mcp` succeeds!
    let mut rev_tool_and_backend = RevocationSet::new();
    rev_tool_and_backend.insert(RevocationSelector::Tool {
        backend: BackendName::parse("ledger-mcp").unwrap(),
        tool: ToolName::parse("drop_ledger").unwrap(),
    });
    rev_tool_and_backend.insert(RevocationSelector::Backend(
        BackendName::parse("payments-mcp").unwrap(),
    ));
    assert_eq!(
        svc.renew(
            RenewalRequest {
                current_token: tree_a2.compact_jws.clone(),
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                caller: edge_peer(&world),
            },
            &world.roots,
            &rev_tool_and_backend,
            T0,
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "tool",
            advisory: false
        }
    );
    assert_eq!(
        svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: carol.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000107").unwrap(),
                agent_cnf: cnf_for(b"p107"),
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                target_tool: Some(ToolName::parse("drop_ledger").unwrap()),
                requested_scopes: BTreeSet::from([read_scope.clone()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev_tool_and_backend,
            T0,
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "tool",
            advisory: false,
        }
    );
    assert_eq!(
        svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: carol.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000108").unwrap(),
                agent_cnf: cnf_for(b"p108"),
                target_backend: BackendName::parse("payments-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([refund_scope]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev_tool_and_backend,
            T0,
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "backend",
            advisory: false,
        }
    );

    // 6. `REV-021`: Revoke namespace `finance` -> BOTH (a) actor in `finance` calling `support-mcp` (`support`)
    //    AND (b) actor in `support` calling `ledger-mcp` (`finance`) are refused; pure `support -> support` succeeds!
    let mut rev_ns = RevocationSet::new();
    rev_ns.insert(RevocationSelector::TenantNamespace(finance));
    assert_eq!(
        svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: carol.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(), // actor in `finance`
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000109").unwrap(),
                agent_cnf: cnf_for(b"p109"),
                target_backend: BackendName::parse("support-mcp").unwrap(), // target in `support`
                target_tool: None,
                requested_scopes: BTreeSet::from([ticket_scope.clone()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev_ns,
            T0,
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "tenant_namespace",
            advisory: false,
        }
    );
    assert_eq!(
        svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: carol.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("support-agent").unwrap(), // actor in `support`
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000110").unwrap(),
                agent_cnf: cnf_for(b"p110"),
                target_backend: BackendName::parse("ledger-mcp").unwrap(), // target in `finance`
                target_tool: None,
                requested_scopes: BTreeSet::from([read_scope.clone()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev_ns,
            T0,
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "tenant_namespace",
            advisory: false,
        }
    );
    assert!(
        svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: carol,
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("support-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000111").unwrap(),
                agent_cnf: cnf_for(b"p111"),
                target_backend: BackendName::parse("support-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ticket_scope]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev_ns,
            T0,
        )
        .is_ok()
    );

    // 7. `REV-022` & `REV-023`: Revoke `label-alpha` -> `tree_a1` (`label-alpha`) refused with `advisory: true`;
    //    `tree_a2` (`label-beta` on the SAME `planner-agent` workload) continues!
    let mut rev_lbl = RevocationSet::new();
    rev_lbl.insert(RevocationSelector::AdvisoryAgentLabel(
        "label-alpha".to_owned(),
    ));
    assert_eq!(
        svc.renew(
            RenewalRequest {
                current_token: tree_a1.compact_jws,
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                caller: edge_peer(&world),
            },
            &world.roots,
            &rev_lbl,
            T0,
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "agent_label",
            advisory: true,
        }
    );
    assert!(
        svc.renew(
            RenewalRequest {
                current_token: tree_a2_successor.compact_jws,
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                caller: edge_peer(&world),
            },
            &world.roots,
            &rev_lbl,
            T0.plus(Duration::from_secs(20)),
        )
        .is_ok()
    );
}

// ============================================================================
// RMP-045 Exit Gate Attack Test 5: State Isolation
// ============================================================================
#[test]
fn state_isolation() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();

    let finance = Namespace::parse("finance").unwrap();
    let alice = Subject::User(
        svc.derive_user_handle(&world.km, &finance, "https://idp.example.com", "alice")
            .unwrap(),
    );
    let mallory = Subject::User(
        svc.derive_user_handle(&world.km, &finance, "https://idp.example.com", "mallory")
            .unwrap(),
    );

    // 1. `planner-agent` declares `StateIsolation::PerTxnPod`: reusing the same pod `pod_shared`
    //    for a SECOND `txn` (even for the same user `alice`) is REFUSED!
    let pod_per_txn = PodUid::parse("pod-00000000-0000-4000-8000-000000000031").unwrap();
    let first_tree = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "cli".to_owned(),
                sub: alice.clone(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: pod_per_txn.clone(),
                agent_cnf: cnf_for(b"per-txn-pod"),
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                requested_hops: Some(2),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();
    assert_eq!(
        svc.txn_record(&first_tree.claims.txn)
            .unwrap()
            .state_isolation,
        StateIsolation::PerTxnPod
    );

    let reuse_per_txn_pod = svc.mint_root(
        RootMintRequest {
            edge_caller: world.edge_spiffe.clone(),
            client_id: "cli".to_owned(),
            sub: alice.clone(),
            session_started_at: Some(T0),
            session_ends_at: Some(SESSION_END),
            entry_agent: BackendName::parse("planner-agent").unwrap(),
            agent_pod_uid: pod_per_txn,
            agent_cnf: cnf_for(b"per-txn-pod"),
            target_backend: BackendName::parse("ledger-mcp").unwrap(),
            target_tool: None,
            requested_scopes: BTreeSet::from([ScopeName::parse("ledger:read").unwrap()]),
            requested_hops: Some(1),
            requested_tree_ttl: None,
            high_assurance: false,
            advisory_label: None,
            operation_binding: None,
        },
        &world.roots,
        &rev,
        T0,
    );
    assert_eq!(
        reuse_per_txn_pod.unwrap_err(),
        MintError::StateIsolationViolation {
            isolation: StateIsolation::PerTxnPod,
            pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000031").unwrap(),
        }
    );

    // 2. `specialist-agent` declares `StateIsolation::SingleUser`: pod `pod_single_user` can serve
    //    `alice`, and is REFUSED when `mallory`'s tree attempts to use the same pod!
    let pod_single_user = PodUid::parse("pod-00000000-0000-4000-8000-000000000032").unwrap();
    svc.exchange(
        ExchangeRequest {
            subject_token: first_tree.compact_jws,
            caller: ExchangeCaller::Direct(tls_peer(
                &world.transport_ca,
                &spiffe("finance", "specialist-agent"),
                &pod_single_user,
            )),
            target_backend: BackendName::parse("payments-mcp").unwrap(),
            target_tool: None,
            requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
            operation_binding: None,
        },
        &world.roots,
        &rev,
        T0,
    )
    .unwrap();

    let mallory_tree = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "cli".to_owned(),
                sub: mallory,
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000033").unwrap(),
                agent_cnf: cnf_for(b"mallory-planner-pod"),
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                requested_hops: Some(2),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();

    let cross_user_attempt = svc.exchange(
        ExchangeRequest {
            subject_token: mallory_tree.compact_jws,
            caller: ExchangeCaller::Direct(tls_peer(
                &world.transport_ca,
                &spiffe("finance", "specialist-agent"),
                &pod_single_user,
            )),
            target_backend: BackendName::parse("payments-mcp").unwrap(),
            target_tool: None,
            requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
            operation_binding: None,
        },
        &world.roots,
        &rev,
        T0,
    );
    assert_eq!(
        cross_user_attempt.unwrap_err(),
        MintError::StateIsolationViolation {
            isolation: StateIsolation::SingleUser,
            pod_uid: pod_single_user,
        }
    );
}

// ============================================================================
// RMP-045 Exit Gate Attack Test 6: Hop Budget (+ RMP-031 Renewal Window & High-Assurance Cost)
// ============================================================================
#[test]
fn hop_budget() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();

    // Verify working key certificate against `TrustRoots` (`RMP-031`):
    verify_key_certificate(
        svc.active_working_certificate(),
        &world.roots,
        WorkingKeyClass::TokenSigning,
        T0,
    )
    .unwrap();

    // Start root with `requested_hops = Some(1)` targeting `specialist-agent` (`agentic = true`).
    // That initial A2A delegation spends the 1 hop, so `specialist-agent` receives `hops_left = 0`!
    let root = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: Subject::parse("usr_0123456789abcdef").unwrap(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000041").unwrap(),
                agent_cnf: cnf_for(b"pod-41"),
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                requested_hops: Some(1),
                requested_tree_ttl: Some(Duration::from_secs(60 * 60)),
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();
    assert_eq!(root.claims.hops_left, 0);

    let spec_pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000042").unwrap();

    // Calling deterministic tool server `payments-mcp` (`agentic = false`) with `hops_left == 0`
    // SUCCEEDS because non-agentic MCP tool servers spend 0 hops (`RMP-031`)!
    let tool_tok = svc
        .exchange(
            ExchangeRequest {
                subject_token: root.compact_jws.clone(),
                caller: ExchangeCaller::Direct(tls_peer(
                    &world.transport_ca,
                    &spiffe("finance", "specialist-agent"),
                    &spec_pod,
                )),
                target_backend: BackendName::parse("payments-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();
    assert_eq!(tool_tok.claims.hops_left, 0);

    // Calling another agent (`sub-specialist`, `agentic = true`) with `hops_left == 0` is REFUSED
    // with `HopBudgetExhausted` (`RMP-045`)!
    assert_eq!(
        svc.exchange(
            ExchangeRequest {
                subject_token: root.compact_jws.clone(),
                caller: ExchangeCaller::Direct(tls_peer(
                    &world.transport_ca,
                    &spiffe("finance", "specialist-agent"),
                    &spec_pod
                )),
                target_backend: BackendName::parse("sub-specialist").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap_err(),
        MintError::HopBudgetExhausted
    );

    // An active tree cannot renew an expired credential. An edge can keep renewing
    // valid credentials up to the independent fifteen-minute actor proof deadline.
    let renewal = |current_token| RenewalRequest {
        current_token,
        target_backend: BackendName::parse("specialist-agent").unwrap(),
        caller: edge_peer(&world),
    };
    assert!(matches!(
        svc.renew(
            renewal(root.compact_jws.clone()),
            &world.roots,
            &rev,
            T0.plus(Duration::from_secs(60))
        ),
        Err(MintError::InvalidSubjectToken(
            ResourceVerifyError::ExpiredOrInvalidWindow
        ))
    ));
    let mut current = root.compact_jws;
    for seconds in (50..=900).step_by(50) {
        current = svc
            .renew(
                renewal(current),
                &world.roots,
                &rev,
                T0.plus(Duration::from_secs(seconds)),
            )
            .unwrap()
            .compact_jws;
    }
    // A different actor authenticating on this tree cannot extend the root actor's window.
    let sibling = ExchangeRequest {
        subject_token: current.clone(),
        caller: ExchangeCaller::Direct(tls_peer(
            &world.transport_ca,
            &spiffe("finance", "specialist-agent"),
            &spec_pod,
        )),
        target_backend: BackendName::parse("payments-mcp").unwrap(),
        target_tool: None,
        requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
        operation_binding: None,
    };
    svc.exchange(
        sibling,
        &world.roots,
        &rev,
        T0.plus(Duration::from_secs(900)),
    )
    .unwrap();
    assert_eq!(
        svc.renew(
            renewal(current),
            &world.roots,
            &rev,
            T0.plus(Duration::from_secs(901))
        )
        .unwrap_err(),
        MintError::RenewalWindowExpired
    );

    // Compare renewal through the standard edge and the authenticated actor on a high-assurance tree.
    let bench_actor_pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000049").unwrap();
    let bench_actor = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &bench_actor_pod,
    );
    let bench_edge = edge_peer(&world);
    let sample = measure_assurance_cost(
        &mut svc,
        RootMintRequest {
            edge_caller: world.edge_spiffe.clone(),
            client_id: "bench-client".to_owned(),
            sub: Subject::Service(spiffe("finance", "bench-svc")),
            session_started_at: None,
            session_ends_at: Some(SESSION_END),
            entry_agent: BackendName::parse("specialist-agent").unwrap(),
            agent_pod_uid: bench_actor_pod,
            agent_cnf: Confirmation::SvidThumbprint(*bench_actor.certificate_thumbprint()),
            target_backend: BackendName::parse("payments-mcp").unwrap(),
            target_tool: None,
            requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
            requested_hops: Some(1),
            requested_tree_ttl: None,
            high_assurance: false,
            advisory_label: None,
            operation_binding: None,
        },
        &world.roots,
        (&bench_edge, &bench_actor),
        &rev,
        T0,
        50,
    )
    .unwrap();
    assert_eq!(sample.iterations, 50);
    assert_eq!(sample.standard_crypto_ops_per_hop, 2);
    assert_eq!(sample.high_assurance_crypto_ops_per_hop, 4);
}

// ============================================================================
// RMP-020 Token Profile Conformance (client_id, opaque sub, pinned algorithms)
// ============================================================================
#[test]
fn token_profile_rejects_missing_client_id_non_opaque_sub_and_unpinned_algorithms() {
    let world = Phase1World::new();
    let (_, catalog_for_ed) = world.sign_and_load_catalog(&world.default_catalog_doc());
    // `tatarus-token` pins ES256 exclusively for `WorkingKeyClass::TokenSigning`:
    assert!(
        TokenService::new(
            world.token_svc_spiffe.clone(),
            world.issuer_uri.clone(),
            SignatureAlgorithm::Ed25519,
            &world.km,
            catalog_for_ed,
            T0,
        )
        .is_err()
    );

    let mut svc = world.new_service();
    let rev = RevocationSet::new();

    let pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000051").unwrap();
    let cnf = cnf_for(b"pod-51");
    let planner = spiffe("finance", "planner-agent");
    let rs = OAuthResourceServer::new(
        ResourceUri::parse("https://ledger.internal/mcp").unwrap(),
        world.issuer_uri.clone(),
        world.token_svc_spiffe.clone(),
    );

    let valid = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "valid-client".to_owned(),
                sub: Subject::parse("usr_abcdef0123456789").unwrap(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: pod.clone(),
                agent_cnf: cnf,
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("ledger:read").unwrap()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();

    let peer = PeerBinding {
        spiffe_id: &planner,
        pod_uid: &pod,
        cnf,
    };

    // Valid ES256 profile passes:
    let verified_ok = rs
        .verify_access_token(
            Some(&valid.compact_jws),
            svc.published_working_certificates(),
            &world.roots,
            &peer,
            None,
            T0,
        )
        .unwrap();

    // 1. Non-opaque raw email `sub` cannot even parse as `Subject`:
    assert!(Subject::parse("alice@example.com").is_err());

    // 2. Empty `client_id` refused at mint:
    assert!(
        svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe,
                client_id: String::new(),
                sub: Subject::parse("usr_abcdef0123456789").unwrap(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000052").unwrap(),
                agent_cnf: cnf,
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("ledger:read").unwrap()]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .is_err()
    );

    // 3. Forged `alg: none`, `alg: HS256`, and `alg: EdDSA` tokens naming the real `kid` are refused!
    let parts: Vec<&str> = valid.compact_jws.split('.').collect();
    for bad_alg in ["HS256", "EdDSA", "none"] {
        let fake_hdr = test_b64url_encode(
            format!(
                r#"{{"alg":"{bad_alg}","kid":"{}","typ":"at+jwt"}}"#,
                verified_ok.key_id()
            )
            .as_bytes(),
        );
        let forged = format!("{fake_hdr}.{}.{}", parts[1], parts[2]);
        assert!(
            rs.verify_access_token(
                Some(&forged),
                svc.published_working_certificates(),
                &world.roots,
                &peer,
                None,
                T0,
            )
            .is_err()
        );
    }

    let forged_none = format!("{}.{}.", parts[0], parts[1]);
    assert!(
        rs.verify_access_token(
            Some(&forged_none),
            svc.published_working_certificates(),
            &world.roots,
            &peer,
            None,
            T0,
        )
        .is_err()
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn prop_hop_spending_and_monotonic_attenuation(
        initial_hops in 1u8..=2u8,
        call_agentic_second in any::<bool>(),
    ) {
        let world = Phase1World::new();
        let mut svc = world.new_service();
        let rev = RevocationSet::new();

        let root = svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "prop-client".to_owned(),
                sub: Subject::parse("usr_0123456789abcdef").unwrap(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000061").unwrap(),
                agent_cnf: cnf_for(b"p61"),
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                requested_hops: Some(initial_hops),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        ).unwrap();

        // Calling `specialist-agent` (agentic) spent 1 hop from `initial_hops`.
        prop_assert_eq!(root.claims.hops_left, initial_hops.saturating_sub(1));

        let (target, scope) = if call_agentic_second {
            ("sub-specialist", "a2a:invoke")
        } else {
            ("payments-mcp", "payments:refund")
        };

        let second = svc.exchange(
            ExchangeRequest {
                subject_token: root.compact_jws.clone(),
                caller: ExchangeCaller::Direct(tls_peer(&world.transport_ca, &spiffe("finance", "specialist-agent"), &PodUid::parse("pod-00000000-0000-4000-8000-000000000062").unwrap())),
                target_backend: BackendName::parse(target).unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse(scope).unwrap()]),
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        );

        if call_agentic_second && initial_hops == 1 {
            prop_assert_eq!(second.unwrap_err(), MintError::HopBudgetExhausted);
        } else {
            let tok = second.unwrap();
            prop_assert!(tok.claims.hops_left <= root.claims.hops_left);
            if !call_agentic_second {
                prop_assert_eq!(tok.claims.hops_left, root.claims.hops_left);
            }
        }
    }
}

#[test]
fn working_key_rotation_across_expired_certs_and_renew_claim_tampering_fail_closed() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();

    let pod_a = PodUid::parse("pod-00000000-0000-4000-8000-000000000071").unwrap();
    let pod_b = PodUid::parse("pod-00000000-0000-4000-8000-000000000072").unwrap();
    let cnf_a = cnf_for(b"pod-71");
    let planner = spiffe("finance", "planner-agent");
    let read_scope = ScopeName::parse("ledger:read").unwrap();
    let ledger_rs = OAuthResourceServer::new(
        ResourceUri::parse("https://ledger.internal/mcp").unwrap(),
        world.issuer_uri.clone(),
        world.token_svc_spiffe.clone(),
    );
    let peer = PeerBinding {
        spiffe_id: &planner,
        pod_uid: &pod_a,
        cnf: cnf_a,
    };

    // 1. Mint token under first working key at T0, capture BOTH certs including an expired first cert,
    //    then rotate past WORKING_KEY_TTL (12h + 1s). A new token minted under the second key MUST
    //    still verify even if an expired older cert sits ahead of it in `published_working_certs`!
    let old_cert = svc.active_working_certificate().clone();
    let old_tok = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "rot-client".to_owned(),
                sub: Subject::parse("usr_abcdef0123456789").unwrap(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: pod_a.clone(),
                agent_cnf: cnf_a,
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([read_scope.clone()]),
                requested_hops: Some(1),
                requested_tree_ttl: Some(Duration::from_secs(60 * 60)),
                high_assurance: false,
                advisory_label: Some("lbl-protected".to_owned()),
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();

    // Advance past WORKING_KEY_TTL (12h) and still within root trust lifetime (100d).
    let after_key_expiry = T0.plus(Duration::from_secs(12 * 3600 + 10));
    let new_cert = svc
        .rotate_working_key(SignatureAlgorithm::Es256, &world.km, after_key_expiry)
        .unwrap();

    let fresh_tok = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "rot-client".to_owned(),
                sub: Subject::parse("usr_abcdef0123456789").unwrap(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: pod_b,
                agent_cnf: cnf_a,
                target_backend: BackendName::parse("ledger-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([read_scope]),
                requested_hops: Some(1),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            after_key_expiry,
        )
        .unwrap();
    let stale_plus_fresh_certs = [old_cert, new_cert];
    let planner_peer_b = PeerBinding {
        spiffe_id: &planner,
        pod_uid: &fresh_tok.claims.pod_uid,
        cnf: cnf_a,
    };
    ledger_rs
        .verify_access_token(
            Some(&fresh_tok.compact_jws),
            &stale_plus_fresh_certs,
            &world.roots,
            &planner_peer_b,
            None,
            after_key_expiry,
        )
        .unwrap();
    // Expired cert used directly is STILL rejected even when valid certs exist in the slice.
    let expired_token_attempt = ledger_rs.verify_access_token(
        Some(&old_tok.compact_jws),
        &stale_plus_fresh_certs,
        &world.roots,
        &peer,
        None,
        T0.plus(Duration::from_secs(12 * 3600 + 10)),
    );
    assert!(matches!(
        expired_token_attempt,
        Err(ResourceVerifyError::InvalidWorkingKeyCert(_))
    ));

    let mut changed_scope = fresh_tok.claims.clone();
    changed_scope.scope = Scope::parse("ledger:read payments:refund").unwrap();
    let mut changed_subject = fresh_tok.claims.clone();
    changed_subject.sub = Subject::parse("usr_ffffffffffffffff").unwrap();
    let mut changed_hops = fresh_tok.claims.clone();
    changed_hops.hops_left = 2;
    let parts: Vec<_> = fresh_tok.compact_jws.split('.').collect();
    for changed_claims in [changed_scope, changed_subject, changed_hops] {
        let payload = test_b64url_encode(&changed_claims.to_json().unwrap());
        let request = RenewalRequest {
            current_token: format!("{}.{payload}.{}", parts[0], parts[2]),
            target_backend: BackendName::parse("ledger-mcp").unwrap(),
            caller: edge_peer(&world),
        };
        assert!(matches!(
            svc.renew(request, &world.roots, &rev, after_key_expiry),
            Err(MintError::InvalidSubjectToken(
                ResourceVerifyError::InvalidToken(_)
            ))
        ));
    }
}

#[test]
fn authenticated_actor_and_gateway_keys_have_distinct_roles() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let mut doc = world.default_catalog_doc();
    doc.version += 1;
    let name = BackendName::parse("specialist-agent").unwrap();
    let invoke = ScopeName::parse("a2a:invoke").unwrap();
    doc.agents
        .iter_mut()
        .find(|entry| entry.name == name)
        .unwrap()
        .allowed_targets
        .insert(name.clone(), BTreeSet::from([invoke.clone()]));
    svc.update_catalog(world.sign_and_load_catalog(&doc).1)
        .unwrap();

    let pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000017").unwrap();
    let actor = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod,
    );
    let gateway_pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000018").unwrap();
    let gateway = tls_peer(
        &world.transport_ca,
        &spiffe("tatarus-system", "gateway-egress"),
        &gateway_pod,
    );
    let edge = edge_peer(&world);
    let replacement = tls_peer(&world.transport_ca, actor.spiffe_id(), &pod);
    let revocations = RevocationSet::new();
    let root_request = RootMintRequest {
        edge_caller: world.edge_spiffe.clone(),
        client_id: "edge-web".to_owned(),
        sub: Subject::Service(spiffe("finance", "scheduler")),
        session_started_at: None,
        session_ends_at: Some(SESSION_END),
        entry_agent: name.clone(),
        agent_pod_uid: pod,
        agent_cnf: Confirmation::SvidThumbprint(*actor.certificate_thumbprint()),
        target_backend: name.clone(),
        target_tool: None,
        requested_scopes: BTreeSet::from([invoke]),
        requested_hops: Some(2),
        requested_tree_ttl: None,
        high_assurance: false,
        advisory_label: None,
        operation_binding: None,
    };
    let root = svc
        .mint_root(root_request.clone(), &world.roots, &revocations, T0)
        .unwrap();
    let target = BackendName::parse("payments-mcp").unwrap();
    let scope = ScopeName::parse("payments:refund").unwrap();
    let exchange = |token: &str, peer: &tatarus_net::PeerIdentity| ExchangeRequest {
        subject_token: token.to_owned(),
        caller: ExchangeCaller::Gateway {
            peer: peer.clone(),
            actor: actor.clone(),
        },
        target_backend: target.clone(),
        requested_scopes: BTreeSet::from([scope.clone()]),
        target_tool: None,
        operation_binding: None,
    };
    assert!(
        svc.exchange(
            exchange(&root.compact_jws, &edge),
            &world.roots,
            &revocations,
            T0
        )
        .is_err()
    );
    let child = svc
        .exchange(
            exchange(&root.compact_jws, &gateway),
            &world.roots,
            &revocations,
            T0,
        )
        .unwrap();
    assert_eq!(
        child.claims.act.as_ref().map(ActorChain::current),
        Some(actor.spiffe_id())
    );
    assert_eq!(
        child.claims.cnf,
        Confirmation::SvidThumbprint(*gateway.certificate_thumbprint())
    );
    let rs = OAuthResourceServer::new(
        child.claims.aud.clone(),
        world.issuer_uri.clone(),
        world.token_svc_spiffe.clone(),
    )
    .with_catalog(svc.catalog());
    let verify = |peer| {
        rs.verify_mtls_access_token(
            Some(&child.compact_jws),
            svc.published_working_certificates(),
            &world.roots,
            peer,
            Some(&scope),
            T0,
        )
    };
    assert!(verify(&gateway).is_ok());
    assert!(verify(&actor).is_err());
    let renewal =
        |token: &str, target: &BackendName, peer: &tatarus_net::PeerIdentity| RenewalRequest {
            current_token: token.to_owned(),
            target_backend: target.clone(),
            caller: peer.clone(),
        };
    assert!(
        svc.renew(
            renewal(&child.compact_jws, &target, &gateway),
            &world.roots,
            &revocations,
            T0
        )
        .is_ok()
    );
    assert!(
        svc.renew(
            renewal(&child.compact_jws, &target, &edge),
            &world.roots,
            &revocations,
            T0
        )
        .is_err()
    );

    // Revoking the transport gateway or its replica refuses the same request even while the
    // actor, tenant's backend, and signed catalog entry remain authorized.
    for selector in [
        RevocationSelector::Workload(gateway.spiffe_id().clone()),
        RevocationSelector::PodInstance(gateway.pod_uid().unwrap().clone()),
        RevocationSelector::TenantNamespace(gateway.spiffe_id().namespace().unwrap()),
    ] {
        let mut revoked = RevocationSet::new();
        revoked.insert(selector);
        assert!(matches!(
            svc.exchange(
                exchange(&root.compact_jws, &gateway),
                &world.roots,
                &revoked,
                T0
            ),
            Err(MintError::Revoked { .. })
        ));
        assert!(matches!(
            svc.renew(
                renewal(&child.compact_jws, &target, &gateway),
                &world.roots,
                &revoked,
                T0
            ),
            Err(MintError::Revoked { .. })
        ));
    }

    let mut strong = root_request;
    strong.high_assurance = true;
    let strong_root = svc
        .mint_root(strong, &world.roots, &revocations, T0)
        .unwrap();
    assert_eq!(
        svc.exchange(
            exchange(&strong_root.compact_jws, &gateway),
            &world.roots,
            &revocations,
            T0
        )
        .unwrap_err(),
        MintError::HighAssuranceRequiresFreshPop
    );
    assert_eq!(
        svc.renew(
            renewal(&strong_root.compact_jws, &name, &edge),
            &world.roots,
            &revocations,
            T0
        )
        .unwrap_err(),
        MintError::HighAssuranceRequiresFreshPop
    );
    assert!(
        svc.renew(
            renewal(&strong_root.compact_jws, &name, &replacement),
            &world.roots,
            &revocations,
            T0
        )
        .is_err()
    );
    assert!(
        svc.renew(
            renewal(&strong_root.compact_jws, &name, &actor),
            &world.roots,
            &revocations,
            T0
        )
        .is_ok()
    );
    let mut direct = exchange(&strong_root.compact_jws, &gateway);
    direct.caller = ExchangeCaller::Direct(actor.clone());
    let mut wrong_peer = direct.clone();
    wrong_peer.caller = ExchangeCaller::Direct(replacement);
    assert!(matches!(
        svc.exchange(wrong_peer, &world.roots, &revocations, T0),
        Err(MintError::InvalidSubjectToken(
            ResourceVerifyError::SenderConstraintMismatch
        ))
    ));
    let direct_child = svc
        .exchange(direct, &world.roots, &revocations, T0)
        .unwrap();
    assert_eq!(
        direct_child.claims.cnf,
        Confirmation::SvidThumbprint(*actor.certificate_thumbprint())
    );
}

#[derive(Default)]
struct InMemoryNonceStore(Mutex<BTreeSet<(SpiffeId, Jti)>>);

impl ReplayStore for InMemoryNonceStore {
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

#[test]
fn forwarded_high_assurance_exchange_verifies_svid_proof_and_blocks_replay() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let mut doc = world.default_catalog_doc();
    doc.version += 1;
    let name = BackendName::parse("specialist-agent").unwrap();
    let invoke = ScopeName::parse("a2a:invoke").unwrap();
    doc.agents
        .iter_mut()
        .find(|entry| entry.name == name)
        .unwrap()
        .allowed_targets
        .insert(name.clone(), BTreeSet::from([invoke.clone()]));
    svc.update_catalog(world.sign_and_load_catalog(&doc).1)
        .unwrap();

    let actor_spiffe = spiffe("finance", "specialist-agent");
    let actor_pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000081").unwrap();
    let actor_issued = world
        .transport_ca
        .issue_workload(
            &actor_spiffe,
            Some(&actor_pod),
            Duration::from_secs(3600),
            T0,
        )
        .unwrap();
    let actor_leaf = CertificateDer::from(actor_issued.certificate_der().to_vec());
    let actor_pkcs8 =
        PrivatePkcs8KeyDer::from_pem_slice(actor_issued.private_key_pem().as_bytes()).unwrap();
    let actor_signer =
        SigningKey::from_pkcs8(SignatureAlgorithm::Es256, actor_pkcs8.secret_pkcs8_der()).unwrap();
    let actor_peer = tls_peer(&world.transport_ca, &actor_spiffe, &actor_pod);

    let gateway_pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000082").unwrap();
    let gateway_peer = tls_peer(
        &world.transport_ca,
        &spiffe("tatarus-system", "gateway-egress"),
        &gateway_pod,
    );

    let server_issued = world
        .transport_ca
        .issue_workload(&world.token_svc_spiffe, None, Duration::from_secs(3600), T0)
        .unwrap();
    let server_workload = WorkloadIdentity::from_pem(
        server_issued.cert_chain_pem().as_bytes(),
        server_issued.private_key_pem().as_bytes(),
        world.transport_ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    let identity_source = IdentitySource::fixed(server_workload, Arc::new(ManualClock::new(T0)));
    let replay_store = InMemoryNonceStore::default();
    let rev = RevocationSet::new();

    let ha_root = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "ha-gateway-client".to_owned(),
                sub: Subject::Service(spiffe("finance", "scheduler")),
                session_started_at: None,
                session_ends_at: Some(SESSION_END),
                entry_agent: name.clone(),
                agent_pod_uid: actor_pod,
                agent_cnf: Confirmation::SvidThumbprint(*actor_peer.certificate_thumbprint()),
                target_backend: name,
                target_tool: None,
                requested_scopes: BTreeSet::from([invoke]),
                requested_hops: Some(2),
                requested_tree_ttl: None,
                high_assurance: true,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();

    let target_uri = ResourceUri::parse("https://payments.internal/mcp").unwrap();
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#.to_vec();
    let proof_req =
        ProofExchangeRequest::new(&target_uri, &Method::POST, &body, &ha_root.compact_jws).unwrap();
    let compact_proof = sign_exchange_proof(&actor_signer, &actor_leaf, &proof_req, T0).unwrap();

    let req = ExchangeRequest {
        subject_token: ha_root.compact_jws.clone(),
        caller: ExchangeCaller::GatewayWithProof {
            peer: gateway_peer.clone(),
            actor: actor_peer.clone(),
            proof: ForwardedProof {
                chain: vec![actor_leaf],
                compact_proof,
                method: Method::POST,
                body,
            },
        },
        target_backend: BackendName::parse("payments-mcp").unwrap(),
        target_tool: None,
        requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
        operation_binding: None,
    };

    // Calling `exchange` without a replay store fails closed:
    assert_eq!(
        svc.exchange(req.clone(), &world.roots, &rev, T0)
            .unwrap_err(),
        MintError::HighAssuranceRequiresFreshPop
    );

    // First call with `exchange_with_proof` verifies the SVID-bound proof, consumes the nonce,
    // binds `act` to `specialist-agent`, and binds `cnf` to the gateway's separate egress SVID!
    let child = svc
        .exchange_with_proof(
            req.clone(),
            &world.roots,
            &rev,
            &identity_source,
            &replay_store,
            T0,
        )
        .unwrap();
    assert_eq!(
        child.claims.act.as_ref().map(ActorChain::current),
        Some(&actor_spiffe)
    );
    assert_eq!(
        child.claims.cnf,
        Confirmation::SvidThumbprint(*gateway_peer.certificate_thumbprint())
    );

    // Replaying the exact same proof a second time is refused!
    assert!(matches!(
        svc.exchange_with_proof(req, &world.roots, &rev, &identity_source, &replay_store, T0,),
        Err(MintError::InvalidActorProof(_))
    ));
}

// ============================================================================
// F118-1: an operation-bound exchange binds the durable dispatch intent.
// Without a registered intent the exchange is refused; a mismatched intent
// is refused; a matching intent lets the exchange mint.
// ============================================================================
#[test]
fn operation_bound_exchange_requires_matching_durable_intent() {
    use tatarus_token::{Intent, IntentField, MintError as CoreMintError};

    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();

    let op = tatarus_core::OperationId::from_random([7; 16]);
    let digest = sha256(b"operation request");
    let target_uri = ResourceUri::parse("https://payments.internal/mcp").unwrap();

    let root = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: Subject::parse("usr_0123456789abcdef").unwrap(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000041").unwrap(),
                agent_cnf: cnf_for(b"pod-41"),
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                requested_hops: Some(1),
                requested_tree_ttl: Some(Duration::from_secs(60 * 60)),
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();

    let spec_pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000042").unwrap();
    let exchange = |world: &Phase1World, svc: &mut TokenService, token: &str| {
        svc.exchange(
            ExchangeRequest {
                subject_token: token.to_owned(),
                caller: ExchangeCaller::Direct(tls_peer(
                    &world.transport_ca,
                    &spiffe("finance", "specialist-agent"),
                    &spec_pod,
                )),
                target_backend: BackendName::parse("payments-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
                operation_binding: Some((op.clone(), digest)),
            },
            &world.roots,
            &rev,
            T0,
        )
    };

    // 1. No durable intent registered: the operation-bound exchange is refused.
    assert!(matches!(
        exchange(&world, &mut svc, &root.compact_jws),
        Err(MintError::CoreMint(CoreMintError::NoIntent))
    ));

    // 2. A matching durable intent lets the exchange mint.
    svc.register_durable_intent(Intent {
        operation: op.clone(),
        txn: root.claims.txn.clone(),
        sub: root.claims.sub.clone(),
        actor: spiffe("finance", "specialist-agent"),
        target: target_uri.clone(),
        request: digest,
        high_impact: true,
        call_deadline: T0.plus(Duration::from_secs(3_600)),
    });
    assert!(exchange(&world, &mut svc, &root.compact_jws).is_ok());

    // 3. An intent bound to a different request digest is refused.
    let world2 = Phase1World::new();
    let mut svc2 = world2.new_service();
    let root2 = svc2
        .mint_root(
            RootMintRequest {
                edge_caller: world2.edge_spiffe.clone(),
                client_id: "portal".to_owned(),
                sub: Subject::parse("usr_0123456789abcdef").unwrap(),
                session_started_at: Some(T0),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000041").unwrap(),
                agent_cnf: cnf_for(b"pod-41"),
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                requested_hops: Some(1),
                requested_tree_ttl: Some(Duration::from_secs(60 * 60)),
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world2.roots,
            &rev,
            T0,
        )
        .unwrap();
    svc2.register_durable_intent(Intent {
        operation: op.clone(),
        txn: root2.claims.txn.clone(),
        sub: root2.claims.sub.clone(),
        actor: spiffe("finance", "specialist-agent"),
        target: target_uri,
        request: sha256(b"a different request"),
        high_impact: true,
        call_deadline: T0.plus(Duration::from_secs(3_600)),
    });
    assert!(matches!(
        exchange(&world2, &mut svc2, &root2.compact_jws),
        Err(MintError::CoreMint(CoreMintError::IntentMismatch(
            IntentField::Request
        )))
    ));
}

#[test]
fn operation_bound_exchange_rejects_every_intent_field_mismatch() {
    use tatarus_token::{Intent, IntentField, MintError as CoreMintError};

    type IntentMutationCase = (&'static str, IntentField, fn(&mut Intent), UnixMillis);
    let cases: &[IntentMutationCase] = &[
        (
            "txn",
            IntentField::Txn,
            |intent| {
                intent.txn = tatarus_core::Txn::from_random([0xEE; 16]);
            },
            T0,
        ),
        (
            "sub",
            IntentField::Sub,
            |intent| {
                intent.sub = Subject::parse("usr_fedcba9876543210").unwrap();
            },
            T0,
        ),
        (
            "actor",
            IntentField::Actor,
            |intent| {
                intent.actor = spiffe("finance", "other-agent");
            },
            T0,
        ),
        (
            "target",
            IntentField::Target,
            |intent| {
                intent.target = ResourceUri::parse("https://other.internal/mcp").unwrap();
            },
            T0,
        ),
        (
            "request",
            IntentField::Request,
            |intent| {
                intent.request = sha256(b"other-payload");
            },
            T0,
        ),
        (
            "high_impact",
            IntentField::HighImpact,
            |intent| {
                intent.high_impact = false;
            },
            T0,
        ),
        (
            "deadline_equal",
            IntentField::Deadline,
            |intent| {
                intent.call_deadline = T0.plus(Duration::from_secs(30));
            },
            T0.plus(Duration::from_secs(30)),
        ),
        (
            "deadline_past",
            IntentField::Deadline,
            |intent| {
                intent.call_deadline = T0.plus(Duration::from_secs(29));
            },
            T0.plus(Duration::from_secs(30)),
        ),
    ];

    let rev = RevocationSet::new();
    let spec_pod = PodUid::parse("pod-00000000-0000-4000-8000-000000000042").unwrap();
    let target_uri = ResourceUri::parse("https://payments.internal/mcp").unwrap();
    let digest = sha256(b"operation request");

    for (idx, (label, expected_field, mutate, check_time)) in cases.iter().enumerate() {
        let world = Phase1World::new();
        let mut svc = world.new_service();
        let op = tatarus_core::OperationId::from_random([0x20 + u8::try_from(idx).unwrap(); 16]);
        let root = svc
            .mint_root(
                RootMintRequest {
                    edge_caller: world.edge_spiffe.clone(),
                    client_id: "portal".to_owned(),
                    sub: Subject::parse("usr_0123456789abcdef").unwrap(),
                    session_started_at: Some(T0),
                    session_ends_at: Some(SESSION_END),
                    entry_agent: BackendName::parse("planner-agent").unwrap(),
                    agent_pod_uid: PodUid::parse("pod-00000000-0000-4000-8000-000000000041")
                        .unwrap(),
                    agent_cnf: cnf_for(b"pod-41"),
                    target_backend: BackendName::parse("specialist-agent").unwrap(),
                    target_tool: None,
                    requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                    requested_hops: Some(1),
                    requested_tree_ttl: Some(Duration::from_secs(60 * 60)),
                    high_assurance: false,
                    advisory_label: None,
                    operation_binding: None,
                },
                &world.roots,
                &rev,
                T0,
            )
            .unwrap();

        let mut intent = Intent {
            operation: op.clone(),
            txn: root.claims.txn.clone(),
            sub: root.claims.sub.clone(),
            actor: spiffe("finance", "specialist-agent"),
            target: target_uri.clone(),
            request: digest,
            high_impact: true,
            call_deadline: T0.plus(Duration::from_secs(3_600)),
        };
        mutate(&mut intent);
        svc.register_durable_intent(intent);

        let err = svc
            .exchange(
                ExchangeRequest {
                    subject_token: root.compact_jws,
                    caller: ExchangeCaller::Direct(tls_peer(
                        &world.transport_ca,
                        &spiffe("finance", "specialist-agent"),
                        &spec_pod,
                    )),
                    target_backend: BackendName::parse("payments-mcp").unwrap(),
                    target_tool: None,
                    requested_scopes: BTreeSet::from(
                        [ScopeName::parse("payments:refund").unwrap()],
                    ),
                    operation_binding: Some((op, digest)),
                },
                &world.roots,
                &rev,
                *check_time,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                MintError::CoreMint(CoreMintError::IntentMismatch(field)) if field == *expected_field
            ),
            "case `{label}` expected IntentMismatch({expected_field:?})",
        );
    }
}

#[test]
fn ntg_swarm_003_session_started_at_propagates_immutably_across_exchange_and_renewal() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();
    let user_handle = svc
        .derive_user_handle(
            &world.km,
            &Namespace::parse("finance").unwrap(),
            "https://idp.example.com",
            "alice@example.com",
        )
        .unwrap();
    let pod_planner = PodUid::parse("pod-00000000-0000-4000-8000-000000000031").unwrap();
    let pod_specialist = PodUid::parse("pod-00000000-0000-4000-8000-000000000032").unwrap();
    let planner_peer = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "planner-agent"),
        &pod_planner,
    );
    let specialist_peer = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod_specialist,
    );

    // Non-positive session_started_at is rejected fail-closed on root mint.
    assert!(matches!(
        svc.mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal-web".to_owned(),
                sub: Subject::User(user_handle.clone()),
                session_started_at: Some(UnixMillis(0)),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: pod_planner.clone(),
                agent_cnf: Confirmation::SvidThumbprint(*planner_peer.certificate_thumbprint()),
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                requested_hops: Some(2),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        ),
        Err(MintError::InvalidParameter(_))
    ));

    // Mint root at T0 with session started 120 seconds earlier.
    let session_start = UnixMillis(T0.as_millis() - 120_000);
    let root = svc
        .mint_root(
            RootMintRequest {
                edge_caller: world.edge_spiffe.clone(),
                client_id: "portal-web".to_owned(),
                sub: Subject::User(user_handle),
                session_started_at: Some(session_start),
                session_ends_at: Some(SESSION_END),
                entry_agent: BackendName::parse("planner-agent").unwrap(),
                agent_pod_uid: pod_planner,
                agent_cnf: Confirmation::SvidThumbprint(*planner_peer.certificate_thumbprint()),
                target_backend: BackendName::parse("specialist-agent").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
                requested_hops: Some(2),
                requested_tree_ttl: None,
                high_assurance: false,
                advisory_label: None,
                operation_binding: None,
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();
    assert_eq!(
        root.claims.session_started_at,
        Some(session_start.as_secs())
    );
    assert_eq!(root.claims.session_started_at_millis(), Some(session_start));

    // Exchange 30 seconds later: child iat advances, but session_started_at stays pinned to root!
    let t_exchange = T0.plus(Duration::from_secs(30));
    let child = svc
        .exchange(
            ExchangeRequest {
                subject_token: root.compact_jws.clone(),
                caller: ExchangeCaller::Direct(specialist_peer.clone()),
                target_backend: BackendName::parse("payments-mcp").unwrap(),
                target_tool: None,
                requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
                operation_binding: None,
            },
            &world.roots,
            &rev,
            t_exchange,
        )
        .unwrap();
    assert_eq!(child.claims.iat, t_exchange.as_secs());
    assert_eq!(
        child.claims.session_started_at,
        Some(session_start.as_secs()),
        "exchanged child token must preserve immutable root session_started_at"
    );

    // Renew 45 seconds after root mint: renewed iat advances again, session_started_at never moves!
    let t_renew = T0.plus(Duration::from_secs(45));
    let renewed = svc
        .renew(
            RenewalRequest {
                current_token: child.compact_jws.clone(),
                caller: specialist_peer,
                target_backend: BackendName::parse("payments-mcp").unwrap(),
            },
            &world.roots,
            &rev,
            t_renew,
        )
        .unwrap();
    assert_eq!(renewed.claims.iat, t_renew.as_secs());
    assert_eq!(
        renewed.claims.session_started_at,
        Some(session_start.as_secs()),
        "renewed token must preserve immutable root session_started_at, never renewed iat"
    );
    assert!(
        renewed
            .claims
            .session_started_at_millis()
            .unwrap()
            .as_millis()
            < t_exchange.as_millis(),
        "a V23 SessionCutoff at T0 still catches the renewed token even though renewed iat > T0"
    );
}

#[test]
fn catalog_enforces_dual_reviewers_disjoint_edge_gateway_and_spiffe_namespace_binding() {
    // Covers `CC-SWARM-029` (entry namespace == SPIFFE namespace) and `CCA-026`
    // (production 2-reviewer floor even if caller passes min_reviewers=1; disjoint
    // edge_initiators vs forwarding_gateways).
    let world = Phase1World::new();
    let valid_doc = world.default_catalog_doc();

    // 1. `CCA-026`: A 1-signer catalog is refused even when `min_reviewers = 1` is passed.
    let one_signer: [&dyn tatarus_crypto::Signer; 1] = [&world.reviewer_a_key];
    assert!(matches!(
        sign_minimal_entry_catalog(&valid_doc, &world.roots, &one_signer, 1, T0),
        Err(CatalogError::SignatureVerification(_))
    ));
    let raw_payload = tatarus_canon::canonical_bytes_of(&valid_doc).unwrap();
    let single_signed_env = tatarus_trust::sign_statement(
        tatarus_trust::payload_type::REGISTRY,
        &raw_payload,
        &one_signer,
    )
    .unwrap();
    let single_signed_bytes = tatarus_canon::canonical_bytes_of(&single_signed_env).unwrap();
    assert!(matches!(
        SignedEntryCatalog::load_from_bytes(&single_signed_bytes, &world.roots, 1, T0),
        Err(CatalogError::SignatureVerification(_))
    ));

    // 2. `CCA-026`: Same SPIFFE ID in both `edge_initiators` and `forwarding_gateways` fails.
    let mut overlap_doc = valid_doc.clone();
    overlap_doc
        .forwarding_gateways
        .insert(world.edge_spiffe.clone());
    let two_signers: [&dyn tatarus_crypto::Signer; 2] =
        [&world.reviewer_a_key, &world.reviewer_b_key];
    assert_eq!(
        sign_minimal_entry_catalog(&overlap_doc, &world.roots, &two_signers, 2, T0),
        Err(CatalogError::DuplicateWorkloadIdentity(
            world.edge_spiffe.clone()
        ))
    );

    // 3. `CC-SWARM-029`: Entry whose `namespace` disagrees with its `spiffe_id.namespace()`
    // is refused at catalog load AND at dynamic `check_agent_admission`.
    let mut bad_ns_doc = valid_doc.clone();
    bad_ns_doc.agents[0].namespace = Namespace::parse("billing").unwrap();
    assert!(matches!(
        sign_minimal_entry_catalog(&bad_ns_doc, &world.roots, &two_signers, 2, T0),
        Err(CatalogError::NamespaceMismatch(_))
    ));

    let (_, loaded) = world.sign_and_load_catalog(&valid_doc);
    let mismatched_candidate = MinimalAgentEntry {
        name: BackendName::parse("rogue-agent").unwrap(),
        namespace: Namespace::parse("billing").unwrap(),
        spiffe_id: spiffe("finance", "rogue-agent"),
        resource_uri: None,
        image_digest: sha256(b"rogue-image"),
        state_isolation: None,
        max_hops: Some(1),
        allowed_targets: BTreeMap::new(),
    };
    assert!(matches!(
        loaded.check_agent_admission(&mismatched_candidate),
        Err(CatalogError::NamespaceMismatch(_))
    ));
}

#[test]
fn register_verified_durable_intent_requires_certified_wal_signature_and_policy_cc_swarm_036() {
    use tatarus_core::{OperationId, Outcome, Txn};
    use tatarus_trust::{
        CertificateRequest, NodeCertificateRequest, issue_key_certificate, issue_node_certificate,
    };
    use tatarus_wal::statement::{
        BundleVersions, DispatchIntent, DispatchOutcome, Statement, StatementKind,
    };
    use tatarus_wal::{WalAccess, WalRecord};

    let world = Phase1World::new();
    let mut svc = world.new_service();

    // Issue an enrolment working key under the Enrolment root and certify two node keys.
    let enrol_spiffe = spiffe("tatarus-system", "enrolment");
    let enrol_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let enrol_cert = issue_key_certificate(
        &world.km,
        RootKeyClass::Enrolment,
        &enrol_spiffe,
        CertificateRequest {
            class: WorkingKeyClass::EnrolmentSigning,
            key: enrol_key.public_key(),
            subject: enrol_spiffe.clone(),
            pod_uid: None,
            issued_at: T0,
            not_before: T0,
            not_after: T0.plus(Duration::from_secs(3_600)),
        },
    )
    .unwrap();

    let engine_node = spiffe("tatarus-system", "engine");
    let engine_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let engine_chain = Arc::new(
        issue_node_certificate(
            &enrol_key,
            &enrol_cert,
            NodeCertificateRequest {
                key: engine_key.public_key(),
                subject: engine_node.clone(),
                pod_uid: Some(PodUid::parse("pod-00000000-0000-4000-8000-000000000036").unwrap()),
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(Duration::from_secs(3_600)),
            },
        )
        .unwrap(),
    );

    let other_node = spiffe("tatarus-system", "other-service");
    let other_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let other_chain = Arc::new(
        issue_node_certificate(
            &enrol_key,
            &enrol_cert,
            NodeCertificateRequest {
                key: other_key.public_key(),
                subject: other_node.clone(),
                pod_uid: Some(PodUid::parse("pod-00000000-0000-4000-8000-000000000037").unwrap()),
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(Duration::from_secs(3_600)),
            },
        )
        .unwrap(),
    );

    let access = WalAccess::new().allow_writer(
        engine_node.clone(),
        [
            StatementKind::DispatchIntent,
            StatementKind::DispatchOutcome,
        ],
    );

    let op_id = OperationId::from_random([0x36; 16]);
    let base_intent = DispatchIntent {
        operation_id: op_id.clone(),
        node: engine_node.clone(),
        time: T0,
        txn: Txn::from_random([0x11; 16]),
        sub: Subject::Service(spiffe("finance", "planner-agent")),
        actor: spiffe("finance", "planner-agent"),
        backend: BackendName::parse("ledger-mcp").unwrap(),
        tool: ToolName::parse("ledger.read").unwrap(),
        target: ResourceUri::parse("https://ledger.internal/mcp").unwrap(),
        request_digest: sha256(b"canonical-req-36"),
        idempotency_key_digest: None,
        tool_pin: sha256(b"tool-pin-36"),
        registry_version: 1,
        policy_bundle_versions: BundleVersions::new(BTreeMap::from([(
            Namespace::parse("platform").unwrap(),
            1,
        )]))
        .unwrap(),
        revocation_seq: 1,
        call_deadline: T0.plus(Duration::from_secs(30)),
        high_impact: false,
        approval_h: None,
    };

    // 1. Missing chain is refused.
    let unchained = WalRecord::sign(&Statement::Intent(base_intent.clone()), &engine_key).unwrap();
    assert!(matches!(
        svc.register_verified_durable_intent(&unchained, &world.roots, &access, T0),
        Err(MintError::InvalidParameter(_))
    ));

    // 2. Unauthorized writer (not allowed to write DispatchIntent) is refused.
    let mut unauth_intent = base_intent.clone();
    unauth_intent.node = other_node;
    let unauth_rec = WalRecord::sign(&Statement::Intent(unauth_intent), &other_key)
        .unwrap()
        .with_chain(other_chain);
    assert!(matches!(
        svc.register_verified_durable_intent(&unauth_rec, &world.roots, &access, T0),
        Err(MintError::InvalidParameter(_))
    ));

    // 3. Non-DispatchIntent statement from authorized writer is refused.
    let outcome_rec = WalRecord::sign(
        &Statement::Outcome(DispatchOutcome {
            operation_id: op_id,
            node: engine_node,
            time: T0,
            outcome: Outcome::Committed,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        }),
        &engine_key,
    )
    .unwrap()
    .with_chain(engine_chain.clone());
    assert!(matches!(
        svc.register_verified_durable_intent(&outcome_rec, &world.roots, &access, T0),
        Err(MintError::InvalidParameter(_))
    ));

    // 4. Valid certified DispatchIntent is accepted and idempotent on duplicate.
    let valid_rec = unchained.with_chain(engine_chain.clone());
    svc.register_verified_durable_intent(&valid_rec, &world.roots, &access, T0)
        .expect("certified Engine DispatchIntent must register");
    svc.register_verified_durable_intent(&valid_rec, &world.roots, &access, T0)
        .expect("identical replay of registered DispatchIntent must be idempotent");

    // 5. Conflicting DispatchIntent for the same operation_id is refused.
    let mut conflicting = base_intent;
    conflicting.request_digest = sha256(b"tampered-req-36");
    let conflict_rec = WalRecord::sign(&Statement::Intent(conflicting), &engine_key)
        .unwrap()
        .with_chain(engine_chain);
    assert!(matches!(
        svc.register_verified_durable_intent(&conflict_rec, &world.roots, &access, T0),
        Err(MintError::InvalidParameter(_))
    ));
}
