//! The platform's own Token Service, in process, as the gateway's binary
//! runs it: trust roots that pin its issuer key and name two Registry
//! reviewers, a key store, and a signed entry catalog naming the calling
//! agent, the payments backend and the gateway as a forwarding gateway.
//! The agent holds a root token addressed to itself, which the gateway
//! exchanges for one addressed to the backend.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{
    BackendName, KeyCustody, Namespace, PersonId, PodUid, ResourceUri, ScopeName, Sha256Digest,
    SpiffeId, Subject, SystemClock, TaintFlags, TaintView, TrustDomain,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    AccessPolicy, KeyHandle, KeyManager, RootKeyClass, SignatureAlgorithm, Signer, SigningKey,
    SoftwareKeyStore, sha256,
};
use tatarus_gateway::adapters::token::TokenServiceAdapter;
use tatarus_net::PeerIdentity;
use tatarus_registry::StateIsolation;
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    Confirmation, MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc, MintedToken,
    RevocationSet, RootMintRequest, SignedEntryCatalog, TokenService, TreeState, TreeStateLookup,
    TreeStateQuery, TreeStateUnavailable, VerifiedToken, sign_minimal_entry_catalog,
    verify_token_cryptography_and_profile,
};
use tatarus_trust::{Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner};

use super::{AUDIENCE, DOMAIN, caller_id, gateway_id, now, spiffe};

/// The scope the agent's root token carries: calls to itself.
pub const SELF_SCOPE: &str = "a2a:invoke";

pub fn agent_name() -> BackendName {
    BackendName::parse("billing-agent").unwrap()
}

pub fn edge_id() -> SpiffeId {
    spiffe("ns/edge/sa/web")
}

pub fn token_service_id() -> SpiffeId {
    spiffe("ns/tatarus-system/sa/token-service")
}

/// Every tree is read as clean, toward a callee that is neither
/// destructive nor an external sink.
struct CleanTrees;

impl TreeStateLookup for CleanTrees {
    fn read(&self, _query: &TreeStateQuery<'_>) -> Result<TreeState, TreeStateUnavailable> {
        Ok(TreeState {
            taint: TaintView::Known(TaintFlags::CLEAN),
            revoked: false,
            destructive: BTreeSet::new(),
            external_sink: false,
        })
    }
}

pub struct TokenWorld {
    _dir: tempfile::TempDir,
    pub roots: TrustRoots,
    pub keys: KeyHandle,
    pub issuer: ResourceUri,
    reviewers: [SigningKey; 2],
}

impl TokenWorld {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let named = |name: &str| spiffe(&format!("ns/tatarus-system/sa/{name}"));
        let policy = AccessPolicy {
            issuer: token_service_id(),
            revocation: named("revocation"),
            freshness: named("freshness"),
            enrolment: named("enrolment"),
            ledger_checkpoint: named("audit-ledger"),
            agent_card: named("registry"),
            argument_hash: named("gateway-hash"),
            session_seal: named("gateway-session"),
            approval_code: named("approval-verifier"),
            subject_map: token_service_id(),
        };
        let store = Arc::new(SoftwareKeyStore::create(&dir.path().join("keys"), policy).unwrap());
        let keys = KeyHandle::bind(store.clone(), token_service_id());
        let now = now();
        let day = Duration::from_secs(86_400);
        let roots: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: store.root_public_key(class).unwrap(),
                not_before: now.minus(day),
                not_after: now.plus(day * 100),
            })
            .collect();
        let reviewers = [
            SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
            SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
        ];
        let signers = reviewers
            .iter()
            .zip(["person:7f3a9c11", "person:7f3a9c12"])
            .map(|(key, person)| TrustSigner {
                subject: PersonId::parse(person).unwrap(),
                key: key.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after: now.plus(day * 100),
            })
            .collect();
        let document = TrustRootsDocument::new(
            TrustDomain::parse(DOMAIN).unwrap(),
            1,
            KeyCustody::Evaluation,
            roots,
            signers,
        );
        let bytes = document.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();
        Self {
            _dir: dir,
            roots,
            keys,
            issuer: ResourceUri::parse("https://tokens.corp.example").unwrap(),
            reviewers,
        }
    }

    /// The agent, granted calls to itself and the refund scope at the
    /// payments backend; the backend; and the gateway as the one forwarding
    /// gateway.
    fn catalog(&self) -> SignedEntryCatalog {
        let finance = Namespace::parse("finance").unwrap();
        let own = BTreeSet::from([ScopeName::parse(SELF_SCOPE).unwrap()]);
        let refund = BTreeSet::from([ScopeName::parse("payments:write").unwrap()]);
        let payments = BackendName::parse("payments-mcp").unwrap();
        let doc = MinimalEntryCatalogDoc {
            schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
            version: 1,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            edge_initiators: BTreeSet::from([edge_id()]),
            forwarding_gateways: BTreeSet::from([gateway_id()]),
            agents: vec![MinimalAgentEntry {
                name: agent_name(),
                namespace: finance.clone(),
                spiffe_id: caller_id(),
                resource_uri: Some(
                    ResourceUri::parse("https://billing-agent.internal/a2a").unwrap(),
                ),
                image_digest: sha256(b"billing-agent-image-v1"),
                state_isolation: Some(StateIsolation::SingleUser),
                max_hops: Some(2),
                supported_scopes: own.clone(),
                allowed_targets: BTreeMap::from([
                    (agent_name(), own),
                    (payments.clone(), refund.clone()),
                ]),
            }],
            backends: vec![MinimalBackendEntry {
                name: payments,
                namespace: finance,
                spiffe_id: spiffe("ns/finance/sa/payments-mcp"),
                resource_uri: ResourceUri::parse(AUDIENCE).unwrap(),
                agentic: Some(false),
                supported_scopes: refund,
            }],
        };
        let signers: [&dyn Signer; 2] = [&self.reviewers[0], &self.reviewers[1]];
        let bytes = sign_minimal_entry_catalog(&doc, &self.roots, &signers, 2, now()).unwrap();
        SignedEntryCatalog::load_from_bytes(&bytes, &self.roots, 2, now()).unwrap()
    }

    /// The Token Service, reading every tree as clean.
    pub fn service(&self) -> TokenService {
        let mut service = TokenService::new(
            token_service_id(),
            self.issuer.clone(),
            SignatureAlgorithm::Es256,
            &self.keys,
            &self.roots,
            self.catalog(),
            now(),
        )
        .unwrap();
        service.set_tree_state_lookup(Arc::new(CleanTrees));
        service
    }

    /// A root token the agent on `pod` holds itself, bound to the
    /// certificate with thumbprint `cnf`.
    pub fn root(
        &self,
        service: &mut TokenService,
        pod: &PodUid,
        cnf: &Sha256Digest,
    ) -> MintedToken {
        service
            .mint_root(
                RootMintRequest {
                    edge_caller: edge_id(),
                    client_id: "edge-web".to_owned(),
                    sub: Subject::Service(spiffe("ns/finance/sa/scheduler")),
                    session_started_at: None,
                    session_ends_at: None,
                    entry_agent: agent_name(),
                    agent_pod_uid: pod.clone(),
                    agent_cnf: Confirmation::SvidThumbprint(*cnf),
                    target_backend: agent_name(),
                    target_tool: None,
                    requested_scopes: BTreeSet::from([ScopeName::parse(SELF_SCOPE).unwrap()]),
                    requested_hops: Some(2),
                    requested_tree_ttl: None,
                    high_assurance: false,
                    advisory_label: None,
                    operation_binding: None,
                },
                &self.roots,
                &RevocationSet::new(),
                now(),
            )
            .unwrap()
    }

    /// The gateway's adapter over `service`, forwarding as `gateway`.
    pub fn adapter(&self, service: TokenService, gateway: PeerIdentity) -> TokenServiceAdapter {
        TokenServiceAdapter::new(
            service,
            self.roots.clone(),
            self.issuer.clone(),
            token_service_id(),
            gateway,
            Arc::new(SystemClock),
        )
    }

    /// `compact` verified as a backend verifies it, against the working
    /// keys `published`.
    pub fn verify(&self, compact: &str, published: &[Envelope]) -> VerifiedToken {
        verify_token_cryptography_and_profile(
            Some(compact),
            &self.issuer,
            &token_service_id(),
            published,
            &self.roots,
            now(),
        )
        .unwrap()
    }
}
