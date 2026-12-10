//! A world to test in: trust roots with reviewers, a version guard in a temporary
//! directory, and a valid Registry file that each test then breaks in one way.
//!
//! Nothing here reads the date: every time is an offset from [`T0`].

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Duration;

use tatarus_canon::{Object, Value, canonical_bytes_of};
use tatarus_core::{
    ActionClass, AutonomyLevel, BackendName, DataZone, Effect, GroupName, KeyCustody, Namespace,
    PersonId, ResourceUri, RevocationCheck, RouteId, ScopeName, Sha256Digest, SpiffeId, ToolName,
    TrustDomain, TrustTier, UnixMillis, UserHandle,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    PublicKey, RootKeyClass, SignatureAlgorithm, Signer, SigningKey, b64url_encode, sha256,
};
use tatarus_registry::pin::{Pin, pin_tool_definition};
use tatarus_registry::{
    AgentEntry, ApproverEntry, BackendEntry, CommitAuthorization, Credential, CredentialId,
    CumulativeLimit, EdgeEntry, Grant, GroupEntry, ImageRepository, Registry, RegistryError,
    RegistryFile, ReviewPolicy, RotaEntry, RotaSchedule, RouteEntry, Shift, SourceLabels,
    StateIsolation, ToolEntry, sign_registry,
};
use tatarus_trust::{Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard};
use tempfile::TempDir;

/// The base of every clock in the tests.
pub(crate) const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub(crate) const HOUR: Duration = Duration::from_secs(60 * 60);
pub(crate) const DAY: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const DOMAIN: &str = "eval.example";

pub(crate) fn backend_name(text: &str) -> BackendName {
    BackendName::parse(text).unwrap()
}
pub(crate) fn tool_name(text: &str) -> ToolName {
    ToolName::parse(text).unwrap()
}
pub(crate) fn scope(text: &str) -> ScopeName {
    ScopeName::parse(text).unwrap()
}
pub(crate) fn person(text: &str) -> PersonId {
    PersonId::parse(text).unwrap()
}
pub(crate) fn group(text: &str) -> GroupName {
    GroupName::parse(text).unwrap()
}
pub(crate) fn namespace(text: &str) -> Namespace {
    Namespace::parse(text).unwrap()
}
pub(crate) fn route_id(text: &str) -> RouteId {
    RouteId::parse(text).unwrap()
}
pub(crate) fn spiffe(namespace: &str, account: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{namespace}/sa/{account}")).unwrap()
}
pub(crate) fn resource(text: &str) -> ResourceUri {
    ResourceUri::parse(text).unwrap()
}
pub(crate) fn trust_domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}

/// A tool definition with the members a server serves.
pub(crate) fn definition(name: &str, description: &str) -> Value {
    let mut object = Object::new();
    object.insert("name", Value::from(name)).unwrap();
    object
        .insert("description", Value::from(description))
        .unwrap();
    let mut schema = Object::new();
    schema.insert("type", Value::from("object")).unwrap();
    object.insert("inputSchema", Value::Object(schema)).unwrap();
    Value::Object(object)
}

/// A tool entry whose pin is right and that records nothing about its risk.
pub(crate) fn bare_tool(name: &str, scope_name: &str) -> ToolEntry {
    let definition = definition(name, &format!("The tool {name}."));
    let pin = pin_tool_definition(&definition).unwrap();
    ToolEntry::new(tool_name(name), definition, pin, scope(scope_name))
}

/// A read-only tool in no high-impact class, whose output is not labelled sensitive.
pub(crate) fn read_tool(name: &str, scope_name: &str) -> ToolEntry {
    bare_tool(name, scope_name)
        .with_effect(Effect::ReadOnly)
        .with_action_classes(vec![ActionClass::InternalRecord])
        .with_source_labels(SourceLabels::new(false, false))
        .with_output_zone(DataZone::Zone2)
        .with_idempotent(true)
}

/// A pin of a definition that does not match any stored definition.
pub(crate) fn wrong_pin() -> Pin {
    pin_tool_definition(&definition("other", "Another tool.")).unwrap()
}

/// Six keys shared by the whole test binary: four ES256 credentials and one Ed25519 key.
fn keys() -> &'static [PublicKey; 5] {
    static KEYS: OnceLock<[PublicKey; 5]> = OnceLock::new();
    KEYS.get_or_init(|| {
        let es256 = || {
            SigningKey::generate(SignatureAlgorithm::Es256)
                .unwrap()
                .public_key()
        };
        [
            es256(),
            es256(),
            es256(),
            es256(),
            SigningKey::generate(SignatureAlgorithm::Ed25519)
                .unwrap()
                .public_key(),
        ]
    })
}

/// The `index`th ES256 public key of the shared set (0 to 3).
pub(crate) fn es256_key(index: usize) -> PublicKey {
    keys()[index].clone()
}

/// An ES256 public key that no other call has returned.
pub(crate) fn fresh_es256_key() -> PublicKey {
    SigningKey::generate(SignatureAlgorithm::Es256)
        .unwrap()
        .public_key()
}

/// An Ed25519 public key, which no credential may carry.
pub(crate) fn ed25519_key() -> PublicKey {
    keys()[4].clone()
}

pub(crate) fn credential(seed: u8, key: PublicKey) -> Credential {
    Credential {
        credential_id: CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap(),
        public_key: key,
        rp_id: "approve.eval.example".to_owned(),
        enrolled_at: T0,
    }
}

pub(crate) fn approver(name: &str, seed: u8, key_index: usize) -> ApproverEntry {
    ApproverEntry {
        person: person(name),
        user: Some(UserHandle::from_bytes([seed; 8])),
        credentials: vec![credential(seed, es256_key(key_index))],
        revoked: false,
    }
}

/// A valid Registry file. The tests that follow break it one rule at a time.
///
/// Tenant `tenant-a` has a ledger server that orders its revocation check with its commit,
/// with a destructive transfer tool (with its preview and status tools), a search server
/// of trust tier 3, and a summary server that calls a model. Two agents, one edge, three routes, four approvers (one revoked), a
/// group of two and two rotas.
pub(crate) fn valid_file() -> RegistryFile {
    let read = scope("ledger:read");
    let mut ledger = BackendEntry::new(
        backend_name("ledger"),
        namespace("tenant-a"),
        spiffe("tenant-a", "ledger"),
        "ledger.tenant-a.svc.cluster.local:8443",
        resource("https://mcp.eval.example/ledger"),
    )
    .with_agentic(false)
    .with_trust_tier(TrustTier::new(1).unwrap())
    .with_revocation_check(RevocationCheck::OrderedWithCommit)
    .with_image(
        ImageRepository::parse("ghcr.io/aisecnomad/ledger").unwrap(),
        Sha256Digest::from_bytes([0xB2; 32]),
    )
    .with_review(ReviewPolicy::new(person("person:owner-1"), T0.plus(HOUR)))
    .with_commit_authorization(CommitAuthorization {
        verifies_approval: true,
        checks_version: true,
        records_operation_and_approval: true,
        conformance_report: Sha256Digest::from_bytes([0xA1; 32]),
        image_digest: Sha256Digest::from_bytes([0xB2; 32]),
        review_due_at: T0.plus(HOUR),
    });
    let mut transfer = bare_tool("transfer_funds", "ledger:transfer")
        .with_effect(Effect::Destructive)
        .with_action_classes(vec![ActionClass::FinancialTransaction])
        .with_source_labels(SourceLabels::new(false, true))
        .with_output_zone(DataZone::Zone2)
        .with_idempotent(false);
    transfer.preview_tool = Some(tool_name("preview_transfer"));
    transfer.status_tool = Some(tool_name("transfer_status"));
    transfer.idempotency_key_argument = Some("idempotency_key".to_owned());
    transfer.backend_enforces_preview_digest = true;
    transfer.cumulative_limit = Some(CumulativeLimit {
        argument: "amount_minor".to_owned(),
        window_secs: 86_400,
        max_minor_units: 1_000_000,
    });
    ledger.tools = vec![
        read_tool("get_balance", read.as_str()).with_source_labels(SourceLabels::new(false, true)),
        read_tool("preview_transfer", read.as_str()),
        read_tool("transfer_status", read.as_str()),
        {
            let mut note = bare_tool("add_note", "ledger:write")
                .with_effect(Effect::Additive)
                .with_action_classes(vec![ActionClass::InternalRecord])
                .with_source_labels(SourceLabels::new(false, false))
                .with_output_zone(DataZone::Zone2)
                .with_idempotent(true);
            note.backend_enforces_preview_digest = true;
            note
        },
        transfer,
    ];

    let mut search = BackendEntry::new(
        backend_name("web-search"),
        namespace("tenant-a"),
        spiffe("tenant-a", "web-search"),
        "web-search.tenant-a.svc.cluster.local:8443",
        resource("https://mcp.eval.example/web-search"),
    )
    .with_agentic(false)
    .with_trust_tier(TrustTier::new(3).unwrap());
    search.tools = vec![
        read_tool("search", "search:read")
            .with_source_labels(SourceLabels::new(true, false))
            .with_output_zone(DataZone::Zone3),
    ];

    let mut summaries = BackendEntry::new(
        backend_name("summary-service"),
        namespace("tenant-a"),
        spiffe("tenant-a", "summary-service"),
        "summary.tenant-a.svc.cluster.local:8443",
        resource("https://mcp.eval.example/summary-service"),
    )
    .with_agentic(true)
    .with_trust_tier(TrustTier::new(1).unwrap());
    summaries.tools = vec![read_tool("summarise", "summary:read")];

    let mut reconciler = AgentEntry::new(
        backend_name("reconciler"),
        spiffe("tenant-a", "reconciler"),
        resource("https://agents.eval.example/reconciler"),
        person("person:owner-1"),
    )
    .with_trust_tier(TrustTier::new(1).unwrap())
    .with_autonomy_level(AutonomyLevel::L4)
    .with_state_isolation(StateIsolation::PerRequest);
    reconciler.grants = vec![Grant {
        backend: backend_name("ledger"),
        scopes: vec![
            scope("ledger:read"),
            scope("ledger:write"),
            scope("ledger:transfer"),
        ],
    }];
    reconciler.may_delegate_to = vec![backend_name("summariser")];

    let mut summariser = AgentEntry::new(
        backend_name("summariser"),
        spiffe("tenant-a", "summariser"),
        resource("https://agents.eval.example/summariser"),
        person("person:owner-2"),
    )
    .with_trust_tier(TrustTier::new(1).unwrap())
    .with_autonomy_level(AutonomyLevel::L2)
    .with_state_isolation(StateIsolation::PerTxnPod);
    summariser.grants = vec![
        Grant {
            backend: backend_name("ledger"),
            scopes: vec![scope("ledger:read")],
        },
        Grant {
            backend: backend_name("web-search"),
            scopes: vec![scope("search:read")],
        },
    ];

    let mut edge = EdgeEntry::new(
        backend_name("edge-main"),
        spiffe("tatarus-system", "edge"),
        "https://idp.eval.example",
    );
    edge.client_ids = vec!["web-app".to_owned()];
    edge.may_start = vec![backend_name("reconciler")];

    let route = |id: &str, backend: &str| {
        let mut entry = RouteEntry::new(
            route_id(id),
            namespace("tenant-a"),
            backend_name(backend),
            false,
        );
        entry.rate_per_minute = Some(600);
        entry
    };

    let mut dave = approver("person:dave", 4, 3);
    dave.revoked = true;

    let mut file = RegistryFile::new(1, trust_domain(), T0)
        .with_backend(ledger)
        .with_backend(search)
        .with_backend(summaries)
        .with_agent(reconciler)
        .with_agent(summariser)
        .with_edge(edge)
        .with_route(route("ledger-route", "ledger"))
        .with_route(route("search-route", "web-search"))
        .with_route(route("summary-route", "summary-service"))
        .with_approver(approver("person:alice", 1, 0))
        .with_approver(approver("person:bob", 2, 1))
        .with_approver(approver("person:carol", 3, 2))
        .with_approver(dave)
        .with_group(GroupEntry {
            name: group("finance-approvers"),
            members: vec![person("person:alice"), person("person:bob")],
        })
        .with_rota(RotaEntry {
            name: group("finance-approvers"),
            schedule: RotaSchedule::Shifts(vec![
                Shift {
                    person: person("person:alice"),
                    from: T0.minus(HOUR),
                    until: T0.plus(HOUR.saturating_mul(12)),
                },
                Shift {
                    person: person("person:bob"),
                    from: T0.plus(HOUR.saturating_mul(12)),
                    until: T0.plus(HOUR.saturating_mul(36)),
                },
            ]),
        })
        .with_rota(RotaEntry {
            name: group("security-oncall"),
            schedule: RotaSchedule::AlwaysOn(vec![person("person:carol")]),
        });
    file.generated_at = T0;
    file
}

pub(crate) fn backend_mut<'a>(file: &'a mut RegistryFile, name: &str) -> &'a mut BackendEntry {
    file.backends
        .iter_mut()
        .find(|backend| backend.name.as_str() == name)
        .unwrap()
}

pub(crate) fn tool_mut<'a>(
    file: &'a mut RegistryFile,
    backend: &str,
    tool: &str,
) -> &'a mut ToolEntry {
    backend_mut(file, backend)
        .tools
        .iter_mut()
        .find(|entry| entry.name.as_str() == tool)
        .unwrap()
}

pub(crate) fn agent_mut<'a>(file: &'a mut RegistryFile, name: &str) -> &'a mut AgentEntry {
    file.agents
        .iter_mut()
        .find(|agent| agent.name.as_str() == name)
        .unwrap()
}

/// A person who signs: a name and a key.
pub(crate) struct Signatory {
    pub(crate) id: PersonId,
    pub(crate) key: SigningKey,
}

impl Signatory {
    fn new(id: &str) -> Self {
        Self {
            id: person(id),
            key: SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
        }
    }

    pub(crate) fn signer(&self) -> &dyn Signer {
        &self.key
    }
}

/// Trust roots, people with keys, and a version guard in a temporary directory.
///
/// * `alice`, `bob` and `carol` hold the role `registry_reviewer`.
/// * `alice_second` is another key of Alice.
/// * `pat` signs policy bundles and holds no registry role.
/// * `stranger` is not in the roots.
pub(crate) struct World {
    pub(crate) roots: TrustRoots,
    pub(crate) alice: Signatory,
    pub(crate) alice_second: Signatory,
    pub(crate) bob: Signatory,
    pub(crate) carol: Signatory,
    pub(crate) pat: Signatory,
    pub(crate) stranger: Signatory,
    pub(crate) guard: VersionGuard,
    _directory: TempDir,
}

impl World {
    pub(crate) fn new() -> Self {
        Self::with_bob_key_expiring_at(T0.plus(DAY))
    }

    /// A world in which Bob's key stops being accepted at `bob_not_after`.
    pub(crate) fn with_bob_key_expiring_at(bob_not_after: UnixMillis) -> Self {
        let alice = Signatory::new("person:reviewer-alice");
        let alice_second = Signatory {
            id: alice.id.clone(),
            key: SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
        };
        let bob = Signatory::new("person:reviewer-bob");
        let carol = Signatory::new("person:reviewer-carol");
        let pat = Signatory::new("person:policy-pat");
        let stranger = Signatory::new("person:stranger");

        let signer = |who: &Signatory, roles: &[Role], not_after: UnixMillis| TrustSigner {
            subject: who.id.clone(),
            key: who.key.public_key(),
            roles: roles.iter().copied().collect::<BTreeSet<_>>(),
            not_after,
        };
        let reviewer = [Role::RegistryReviewer];
        let signers = vec![
            signer(&alice, &reviewer, T0.plus(DAY)),
            signer(&alice_second, &reviewer, T0.plus(DAY)),
            signer(&bob, &reviewer, bob_not_after),
            signer(&carol, &reviewer, T0.plus(DAY)),
            signer(&pat, &[Role::PolicySigner], T0.plus(DAY)),
        ];
        let root_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let document = TrustRootsDocument::new(
            trust_domain(),
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::Issuer,
                key: root_key.public_key(),
                not_before: T0.minus(DAY),
                not_after: T0.plus(DAY.saturating_mul(30)),
            }],
            signers,
        );
        let bytes = document.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();

        let directory = TempDir::new().unwrap();
        let guard = VersionGuard::open(&directory.path().join("versions.json")).unwrap();
        Self {
            roots,
            alice,
            alice_second,
            bob,
            carol,
            pat,
            stranger,
            guard,
            _directory: directory,
        }
    }

    /// The envelope of `file` signed by `by`, as the bytes that `Registry::load` reads.
    pub(crate) fn sign(&self, file: &RegistryFile, by: &[&Signatory]) -> Vec<u8> {
        let signers: Vec<&dyn Signer> = by.iter().map(|who| who.signer()).collect();
        let envelope = sign_registry(file, &signers).unwrap();
        envelope_bytes(&envelope)
    }

    /// The envelope of `file` signed by Alice and Bob.
    pub(crate) fn sign_by_two(&self, file: &RegistryFile) -> Vec<u8> {
        self.sign(file, &[&self.alice, &self.bob])
    }

    pub(crate) fn load(&self, bytes: &[u8]) -> Result<Registry, RegistryError> {
        Registry::load(bytes, &self.roots, &self.guard, T0)
    }

    /// Signs `file` by Alice and Bob and loads it.
    pub(crate) fn load_file(&self, file: &RegistryFile) -> Result<Registry, RegistryError> {
        self.load(&self.sign_by_two(file))
    }

    /// The loaded form of the valid file.
    pub(crate) fn registry(&self) -> Registry {
        self.load_file(&valid_file()).unwrap()
    }
}

/// The loaded valid file, built once for the whole test binary. A loaded Registry cannot
/// be changed, so the tests that only look things up in it share one.
pub(crate) fn shared_registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| World::new().registry())
}

/// The bytes of an envelope, in the form that is stored on disk.
pub(crate) fn envelope_bytes(envelope: &Envelope) -> Vec<u8> {
    canonical_bytes_of(envelope).unwrap()
}
