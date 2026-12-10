//! Shared scaffolding: a certificate authority for node audit keys, builders
//! for each kind of statement, an in-memory request archive, and a Registry
//! snapshot with one limited tool.
//!
//! Every record is signed by a node whose key a pinned root certified, read
//! back through the path the Receipt WAL's reader uses, and sorted by the
//! reader's grants. Nothing here builds an `Attested` record any other way:
//! there is no other way.
//!
//! Everything runs against times fixed around [`NOW`], so no test depends on
//! the date.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{
    BackendName, Clock, Jti, KeyCustody, ManualClock, Namespace, OperationId, Outcome, PersonId,
    ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject, TicketId, ToolName, TrustDomain, Txn,
    UnixMillis, UserHandle,
};
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
    SignatureAlgorithm, Signer, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_restore::{
    Coverage, EntryLimits, Evidence, RegistrySnapshot, RequestArchive, RestoredStore,
    ToolLimitSpec, Unavailable,
};
use tatarus_token::{Limit, LimitId, Reservation, Standing, Total, TotalKey, Version};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, TrustRoot, TrustRoots,
    TrustRootsDocument, WorkingKeyClass, issue_key_certificate, issue_node_certificate,
};
use tatarus_wal::reconcile::VerifiedRecords;
use tatarus_wal::statement::{
    ApprovalUse, Approver, Approvers, BackendReference, BundleVersions, DispatchIntent,
    DispatchOutcome, MintKind, MintRecord, Resolution, RevocationAccepted, RevocationTarget,
    Scopes,
};
use tatarus_wal::{
    NodeSigner, Statement, StatementKind, UnverifiedRecord, VerifiedRecord, WalAccess, WalRecord,
};
use tempfile::TempDir;

/// The time the restore is made, in milliseconds since the epoch.
pub(crate) const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
pub(crate) const HOUR: Duration = Duration::from_secs(60 * 60);
pub(crate) const SECOND: Duration = Duration::from_secs(1);

/// The window of the limit under test, and its ceiling per holder.
pub(crate) const WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const CEILING: u64 = 10_000;

pub(crate) const DOMAIN: &str = "dev.example";

pub(crate) fn trust_domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}

pub(crate) fn spiffe(namespace: &str, account: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{namespace}/sa/{account}")).unwrap()
}

pub(crate) fn engine() -> SpiffeId {
    spiffe("gateway", "engine")
}

pub(crate) fn token_service() -> SpiffeId {
    spiffe("tatarus-system", "token-service")
}

pub(crate) fn revocation_service() -> SpiffeId {
    spiffe("tatarus-system", "revocation")
}

pub(crate) fn resolver() -> SpiffeId {
    spiffe("tatarus-system", "resolver")
}

/// A workload that holds a valid node certificate and no grant to write.
pub(crate) fn stranger() -> SpiffeId {
    spiffe("elsewhere", "stranger")
}

/// The workload of the agent that makes every call.
pub(crate) fn assistant() -> SpiffeId {
    spiffe("agents", "assistant")
}

/// Which workload may write which kind of statement.
pub(crate) fn writers() -> WalAccess {
    WalAccess::new()
        .allow_writer(
            engine(),
            [
                StatementKind::DispatchIntent,
                StatementKind::DispatchOutcome,
            ],
        )
        .allow_writer(
            token_service(),
            [StatementKind::MintRecord, StatementKind::ApprovalUse],
        )
        .allow_writer(revocation_service(), [StatementKind::RevocationAccepted])
        .allow_resolver(resolver())
}

// ---- A key manager that says it holds keys in hardware --------------------

/// A key manager that holds the same keys as a software store and says its
/// custody is hardware. Only tests can build one.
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

fn access_policy() -> AccessPolicy {
    let named = |name: &str| spiffe("tatarus-system", name);
    AccessPolicy {
        issuer: named("issuer"),
        revocation: named("revocation"),
        freshness: named("freshness"),
        enrolment: named("enrolment"),
        ledger_checkpoint: named("ledger"),
        agent_card: named("registry"),
        argument_hash: named("gateway-hash"),
        session_seal: named("gateway-session"),
        approval_code: named("approvals"),
        subject_map: named("subject-map"),
    }
}

// ---- The authority --------------------------------------------------------

/// A node: its audit key and the chain that certifies it.
pub(crate) struct Node {
    key: Arc<SigningKey>,
    chain: NodeChain,
}

/// A certificate authority for node audit keys, and the nodes it certified.
pub(crate) struct World {
    _dir: TempDir,
    roots: Arc<TrustRoots>,
    engine: Node,
    /// Another instance of the engine workload: the same SPIFFE ID, another
    /// key, so another writer.
    engine_other: Node,
    /// The workload that records what a person decided became of a call.
    resolver: Node,
    token: Node,
    revocation: Node,
    stranger: Node,
}

impl World {
    pub(crate) fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let policy = access_policy();
        let store = SoftwareKeyStore::create(&dir.path().join("keys"), policy.clone()).unwrap();
        let manager = HardwareManager(&store);
        let day = Duration::from_secs(24 * 60 * 60);
        let roots: Vec<TrustRoot> = [
            RootKeyClass::Issuer,
            RootKeyClass::Revocation,
            RootKeyClass::Freshness,
            RootKeyClass::Enrolment,
        ]
        .into_iter()
        .map(|class| TrustRoot {
            class,
            key: manager.root_public_key(class).unwrap(),
            not_before: NOW.minus(day.saturating_mul(10)),
            not_after: NOW.plus(day.saturating_mul(100)),
        })
        .collect();
        let document =
            TrustRootsDocument::new(trust_domain(), 1, KeyCustody::Hardware, roots, Vec::new());
        let bytes = document.to_canonical_bytes().unwrap();
        let roots = Arc::new(TrustRoots::load(&bytes, &sha256(&bytes)).unwrap());

        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_cert = issue_key_certificate(
            &manager,
            RootKeyClass::Enrolment,
            &policy.enrolment,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: spiffe("tatarus-system", "enrolment"),
                pod_uid: None,
                issued_at: NOW.minus(HOUR.saturating_mul(2)),
                not_before: NOW.minus(HOUR.saturating_mul(2)),
                not_after: NOW.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        let node = |subject: &SpiffeId| {
            let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
            let chain = issue_node_certificate(
                &enrolment_key,
                &enrolment_cert,
                NodeCertificateRequest {
                    key: key.public_key(),
                    subject: subject.clone(),
                    pod_uid: None,
                    // Records are signed at the times of the calls, which reach
                    // back over more than one window, and the key must be in
                    // force at each of them.
                    issued_at: NOW.minus(HOUR),
                    not_before: NOW.minus(day.saturating_mul(3)),
                    not_after: NOW.plus(HOUR.saturating_mul(9)),
                },
            )
            .unwrap();
            Node { key, chain }
        };
        Self {
            engine: node(&engine()),
            engine_other: node(&engine()),
            resolver: node(&resolver()),
            token: node(&token_service()),
            revocation: node(&revocation_service()),
            stranger: node(&stranger()),
            _dir: dir,
            roots,
        }
    }

    fn sign(&self, node: &Node, statement: &Statement) -> WalRecord {
        let clock: &dyn Clock = &ManualClock::new(NOW);
        let key: Arc<dyn Signer> = node.key.clone();
        NodeSigner::new(key, node.chain.clone(), &self.roots, NOW)
            .unwrap()
            .sign(statement, clock)
            .unwrap()
    }

    fn verified(&self, node: &Node, statement: &Statement) -> VerifiedRecord {
        self.sign(node, statement)
            .verify_with_chain(&node.chain, &self.roots, NOW)
            .unwrap()
    }

    /// The call's intent, as the engine writes it.
    pub(crate) fn intent(&self, call: &Call) -> VerifiedRecord {
        self.verified(&self.engine, &Statement::Intent(call.intent()))
    }

    /// An intent as it stands, as the engine writes it.
    pub(crate) fn intent_of(&self, intent: DispatchIntent) -> VerifiedRecord {
        self.verified(&self.engine, &Statement::Intent(intent))
    }

    /// The call's exchange mint, as the Token Service writes it.
    pub(crate) fn mint(&self, call: &Call) -> VerifiedRecord {
        self.verified(&self.token, &Statement::Mint(call.mint()))
    }

    /// A mint record as it stands, as the Token Service writes it.
    pub(crate) fn mint_of(&self, mint: MintRecord) -> VerifiedRecord {
        self.verified(&self.token, &Statement::Mint(mint))
    }

    /// An outcome of the call, as the engine writes it.
    pub(crate) fn outcome(&self, call: &Call, result: Outcome, at: UnixMillis) -> VerifiedRecord {
        self.verified(&self.engine, &Statement::Outcome(call.outcome(result, at)))
    }

    /// An outcome as it stands, as the engine writes it.
    pub(crate) fn outcome_of(&self, outcome: DispatchOutcome) -> VerifiedRecord {
        self.verified(&self.engine, &Statement::Outcome(outcome))
    }

    /// An outcome of the call, as ANOTHER instance of the engine writes it.
    pub(crate) fn outcome_by_other_instance(
        &self,
        call: &Call,
        result: Outcome,
        at: UnixMillis,
    ) -> VerifiedRecord {
        self.verified(
            &self.engine_other,
            &Statement::Outcome(call.outcome(result, at)),
        )
    }

    /// An outcome that the engine resolved by a status lookup or a re-send,
    /// or one that a person resolved when `way` is [`Resolution::Person`]:
    /// the latter is written by the resolver's workload, the only one granted
    /// to record a person's decision.
    pub(crate) fn resolved(
        &self,
        call: &Call,
        result: Outcome,
        at: UnixMillis,
        way: Resolution,
    ) -> VerifiedRecord {
        let (writer, node) = match way {
            Resolution::Person => (&self.resolver, resolver()),
            Resolution::Resend | Resolution::StatusLookup => (&self.engine, engine()),
        };
        let statement = DispatchOutcome {
            node,
            resolved_by: Some(way),
            ..call.outcome(result, at)
        };
        self.verified(writer, &Statement::Outcome(statement))
    }

    /// An intent signed by a workload that may not write intents.
    pub(crate) fn forged_intent(&self, call: &Call) -> VerifiedRecord {
        let forged = DispatchIntent {
            node: stranger(),
            ..call.intent()
        };
        self.verified(&self.stranger, &Statement::Intent(forged))
    }

    /// A mint record signed by a workload that may not write mint records.
    pub(crate) fn forged_mint(&self, call: &Call) -> VerifiedRecord {
        let forged = MintRecord {
            node: stranger(),
            ..call.mint()
        };
        self.verified(&self.stranger, &Statement::Mint(forged))
    }

    /// An outcome signed by a workload that may not write outcomes.
    pub(crate) fn forged_outcome(
        &self,
        call: &Call,
        result: Outcome,
        at: UnixMillis,
    ) -> VerifiedRecord {
        let forged = DispatchOutcome {
            node: stranger(),
            ..call.outcome(result, at)
        };
        self.verified(&self.stranger, &Statement::Outcome(forged))
    }

    /// The use of ticket `n` for the call.
    pub(crate) fn approval_use(&self, ticket: u16, call: &Call, at: UnixMillis) -> VerifiedRecord {
        self.verified(
            &self.token,
            &Statement::ApprovalUse(ApprovalUse {
                ticket_id: ticket_id(ticket),
                h: digest(call.n.wrapping_add(200)),
                txn: txn(1),
                approvers: Approvers::new(vec![Approver {
                    person: PersonId::parse("person:alice").unwrap(),
                    key_id: SigningKey::generate(SignatureAlgorithm::Es256)
                        .unwrap()
                        .public_key()
                        .key_id(),
                }])
                .unwrap(),
                time: at,
                operation_id: call.operation(),
            }),
        )
    }

    /// A revocation entry the Revocation service accepted.
    pub(crate) fn revocation(
        &self,
        sequence: u64,
        entry: u8,
        at: UnixMillis,
        stored: bool,
    ) -> VerifiedRecord {
        self.verified(
            &self.revocation,
            &Statement::RevocationAccepted(revocation(sequence, entry, at, stored)),
        )
    }

    /// A revocation record as it stands.
    pub(crate) fn revocation_of(&self, record: RevocationAccepted) -> VerifiedRecord {
        self.verified(&self.revocation, &Statement::RevocationAccepted(record))
    }

    /// Sorts `records` as the Receipt WAL's reader does under [`writers`]:
    /// the records kept, and the records whose signer has no grant.
    pub(crate) fn sort(
        &self,
        records: impl IntoIterator<Item = VerifiedRecord>,
    ) -> (VerifiedRecords, Vec<UnverifiedRecord>) {
        VerifiedRecords::from_verified(records, &writers())
    }

    /// The evidence in records that every writer was entitled to write,
    /// covering the window of the limit before `through`.
    pub(crate) fn evidence(
        &self,
        records: impl IntoIterator<Item = VerifiedRecord>,
        through: UnixMillis,
    ) -> Evidence {
        let (sorted, refused) = self.sort(records);
        assert!(refused.is_empty(), "a writer has no grant: {refused:?}");
        Evidence::from_verified(&sorted, covering(through))
    }
}

/// A coverage that starts two windows before `through` and ends at it.
pub(crate) fn covering(through: UnixMillis) -> Coverage {
    Coverage::new(through.minus(WINDOW.saturating_mul(2)), through).unwrap()
}

// ---- Identifiers ----------------------------------------------------------

pub(crate) fn op(n: u8) -> OperationId {
    OperationId::parse(&format!("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a{n:04x}")).unwrap()
}

/// An operation identifier for any number, for the tests that need many.
pub(crate) fn op_n(n: u32) -> OperationId {
    OperationId::parse(&format!("op-3f2a9c10-51d7-4c0e-9b1a-{n:012x}")).unwrap()
}

pub(crate) fn jti(n: u16) -> Jti {
    Jti::parse(&format!("5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b{n:04x}")).unwrap()
}

pub(crate) fn txn(n: u8) -> Txn {
    Txn::parse(&format!("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c{n:04x}")).unwrap()
}

pub(crate) fn ticket_id(n: u16) -> TicketId {
    TicketId::parse(&format!("apr-7d4f9c40-83a0-4f31-8e4d-9a5b3c7d{n:04x}")).unwrap()
}

pub(crate) fn digest(n: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([n; 32])
}

/// The digest named by a sequence number, for the revocation entry at it.
pub(crate) fn entry_digest(n: u64) -> Sha256Digest {
    digest(u8::try_from(n).unwrap())
}

pub(crate) fn user(n: u8) -> Subject {
    Subject::User(UserHandle::from_bytes([n; 8]))
}

pub(crate) fn backend() -> BackendName {
    BackendName::parse("payments").unwrap()
}

pub(crate) fn namespace() -> Namespace {
    Namespace::parse("platform").unwrap()
}

/// The Registry entry of the agent that makes every call.
pub(crate) fn assistant_entry() -> BackendName {
    BackendName::parse("assistant").unwrap()
}

// ---- Calls ----------------------------------------------------------------

/// One high-impact call to the limited tool, and the records it leaves.
#[derive(Debug, Clone)]
pub(crate) struct Call {
    /// Its number: it names the operation and the request.
    pub(crate) n: u8,
    /// What it spends, in minor units.
    pub(crate) amount: u64,
    /// Whose it is.
    pub(crate) user: u8,
    /// When its intent was written. Its mint is a second later.
    pub(crate) at: UnixMillis,
    /// The workload that makes it.
    pub(crate) actor: SpiffeId,
    /// The tool it calls.
    pub(crate) tool: &'static str,
    /// The version of the Registry entry the decision used.
    pub(crate) registry_version: u64,
    /// Whether it is a high-impact call.
    pub(crate) high_impact: bool,
    /// Canonical bytes to use in place of the ones the call builds, for the
    /// cases where the request is the point.
    pub(crate) request_bytes: Option<Vec<u8>>,
}

impl Call {
    /// A call to `pay.create` for user 1.
    pub(crate) fn new(n: u8, amount: u64, at: UnixMillis) -> Self {
        Self {
            n,
            amount,
            user: 1,
            at,
            actor: assistant(),
            tool: "pay.create",
            registry_version: 3,
            high_impact: true,
            request_bytes: None,
        }
    }

    pub(crate) fn by(mut self, user: u8) -> Self {
        self.user = user;
        self
    }

    pub(crate) fn acting_as(mut self, actor: SpiffeId) -> Self {
        self.actor = actor;
        self
    }

    pub(crate) fn tool(mut self, tool: &'static str) -> Self {
        self.tool = tool;
        self
    }

    pub(crate) fn decided_under(mut self, version: u64) -> Self {
        self.registry_version = version;
        self
    }

    pub(crate) fn not_high_impact(mut self) -> Self {
        self.high_impact = false;
        self
    }

    pub(crate) fn with_request(mut self, bytes: &[u8]) -> Self {
        self.request_bytes = Some(bytes.to_vec());
        self
    }

    pub(crate) fn operation(&self) -> OperationId {
        op(self.n)
    }

    /// The canonical bytes of the call's request.
    pub(crate) fn request(&self) -> Vec<u8> {
        self.request_bytes.clone().unwrap_or_else(|| {
            canonical_call(self.n, self.tool, &format!("{}", self.amount)).into_bytes()
        })
    }

    pub(crate) fn request_digest(&self) -> Sha256Digest {
        sha256(&self.request())
    }

    pub(crate) fn intent(&self) -> DispatchIntent {
        DispatchIntent {
            operation_id: self.operation(),
            node: engine(),
            time: self.at,
            txn: txn(1),
            sub: user(self.user),
            actor: self.actor.clone(),
            backend: backend(),
            tool: ToolName::parse(self.tool).unwrap(),
            target: ResourceUri::parse("https://payments.example/v1/pay").unwrap(),
            request_digest: self.request_digest(),
            idempotency_key_digest: Some(digest(self.n.wrapping_add(100))),
            tool_pin: digest(50),
            registry_version: self.registry_version,
            policy_bundle_versions: bundles(),
            revocation_seq: 12,
            call_deadline: self.at.plus(Duration::from_secs(60)),
            high_impact: self.high_impact,
            approval_h: self.high_impact.then(|| digest(self.n.wrapping_add(200))),
        }
    }

    pub(crate) fn mint(&self) -> MintRecord {
        MintRecord {
            operation_id: Some(self.operation()),
            jti: jti(u16::from(self.n)),
            txn: txn(1),
            node: token_service(),
            time: self.at.plus(SECOND),
            kind: MintKind::Exchange,
            sub: user(self.user),
            actor: self.actor.clone(),
            audience: ResourceUri::parse("https://payments.example/v1").unwrap(),
            scope: Scopes::new(
                std::iter::once(ScopeName::parse("payments:write").unwrap()).collect(),
            )
            .unwrap(),
            hops_left: 1,
            approval_h: self.high_impact.then(|| digest(self.n.wrapping_add(200))),
            request_digest: Some(self.request_digest()),
        }
    }

    pub(crate) fn outcome(&self, result: Outcome, at: UnixMillis) -> DispatchOutcome {
        DispatchOutcome {
            operation_id: self.operation(),
            node: engine(),
            time: at,
            outcome: result,
            backend_reference: Some(BackendReference::parse("pay_0001").unwrap()),
            response_withheld: false,
            resolved_by: None,
        }
    }

    /// The reservation the call makes under each of its totals, standing as
    /// given.
    pub(crate) fn reservation(&self, standing: Standing) -> Reservation {
        Reservation {
            operation: self.operation(),
            amount: self.amount,
            at: self.at.plus(SECOND),
            standing,
        }
    }
}

fn bundles() -> BundleVersions {
    BundleVersions::new(std::iter::once((namespace(), 4)).collect()).unwrap()
}

/// The canonical JSON of a `tools/call` request: members in order, no space.
pub(crate) fn canonical_call(id: u8, tool: &str, amount_json: &str) -> String {
    format!(
        r#"{{"id":{id},"jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"amountMinor":{amount_json}}},"name":"{tool}"}}}}"#
    )
}

pub(crate) fn revocation(
    sequence: u64,
    entry: u8,
    at: UnixMillis,
    stored: bool,
) -> RevocationAccepted {
    RevocationAccepted {
        entry_digest: digest(entry),
        sequence,
        target: RevocationTarget::Txn(txn(entry)),
        time: at,
        stored_in_database: stored,
    }
}

// ---- The request archive --------------------------------------------------

/// An in-memory archive of canonical requests.
#[derive(Debug, Default)]
pub(crate) struct Archive {
    kept: BTreeMap<Sha256Digest, Vec<u8>>,
    down: bool,
    lies: bool,
}

impl Archive {
    /// An archive that cannot answer.
    pub(crate) fn unavailable() -> Self {
        Self {
            down: true,
            ..Self::default()
        }
    }

    /// An archive that answers every question with bytes that are not the
    /// ones asked for.
    pub(crate) fn lying() -> Self {
        Self {
            lies: true,
            ..Self::default()
        }
    }

    /// An archive that keeps the request of each of `calls`.
    pub(crate) fn of(calls: &[Call]) -> Self {
        let mut archive = Self::default();
        for call in calls {
            archive.keep(call);
        }
        archive
    }

    pub(crate) fn keep(&mut self, call: &Call) {
        self.kept.insert(call.request_digest(), call.request());
    }

    pub(crate) fn forget(&mut self, call: &Call) {
        self.kept.remove(&call.request_digest());
    }
}

impl RequestArchive for Archive {
    fn canonical_request(&self, digest: &Sha256Digest) -> Result<Option<Vec<u8>>, Unavailable> {
        if self.down {
            return Err(Unavailable);
        }
        if self.lies {
            return Ok(Some(b"{}".to_vec()));
        }
        Ok(self.kept.get(digest).cloned())
    }
}

// ---- The Registry ---------------------------------------------------------

/// The limit the Registry puts on `pay.create`: [`CEILING`] over [`WINDOW`].
pub(crate) fn limit_id() -> LimitId {
    LimitId::parse("tool:platform/payments/pay.create").unwrap()
}

/// The limit the Registry puts on `refund.create`, a second limited tool.
pub(crate) fn refund_limit_id() -> LimitId {
    LimitId::parse("tool:platform/payments/refund.create").unwrap()
}

/// The limit the Registry puts on `tool`: [`CEILING`] over [`WINDOW`], summing
/// `amountMinor`.
pub(crate) fn spec(tool: &str) -> ToolLimitSpec {
    ToolLimitSpec {
        tool: ToolName::parse(tool).unwrap(),
        argument: "amountMinor".to_owned(),
        ceiling: CEILING,
        window: WINDOW,
    }
}

/// The entry of `payments` at `version`, with limits on `tools`.
pub(crate) fn entry(version: u64, tools: &[&str]) -> EntryLimits {
    EntryLimits {
        backend: backend(),
        namespace: namespace(),
        version,
        // The limits have never changed.
        limits_unchanged_since: 0,
        tools: tools.iter().map(|tool| spec(tool)).collect(),
    }
}

/// Version 3 of `payments`, limited on `pay.create` only, and the agent's
/// workload mapped to its entry.
pub(crate) fn registry() -> RegistrySnapshot {
    RegistrySnapshot::new(
        vec![entry(3, &["pay.create"])],
        [(assistant(), assistant_entry())],
    )
    .unwrap()
}

/// As [`registry`], limited on `refund.create` too.
pub(crate) fn registry_with_refunds() -> RegistrySnapshot {
    RegistrySnapshot::new(
        vec![entry(3, &["pay.create", "refund.create"])],
        [(assistant(), assistant_entry())],
    )
    .unwrap()
}

/// The user's and the agent's limits on `pay.create`, as the Token Service
/// builds them.
pub(crate) fn limits() -> [Limit; 2] {
    tatarus_token::ToolLimit {
        namespace: &namespace(),
        backend: &backend(),
        tool: &ToolName::parse("pay.create").unwrap(),
        argument: "amountMinor",
        ceiling: CEILING,
        window: WINDOW,
    }
    .limits()
    .unwrap()
}

pub(crate) fn user_limit() -> Limit {
    let [user, _] = limits();
    user
}

/// The key of user `n`'s running total under the limit on `pay.create`.
pub(crate) fn user_key(n: u8) -> TotalKey {
    user_limit().key(&user(n), &assistant_entry())
}

/// The key of the agent's running total under the limit on `pay.create`.
pub(crate) fn agent_key() -> TotalKey {
    let [_, agent] = limits();
    agent.key(&user(1), &assistant_entry())
}

/// The key of the running total of the agent whose Registry entry is
/// `entry`, under the limit on `pay.create`.
pub(crate) fn agent_key_of(entry: &BackendName) -> TotalKey {
    let [_, agent] = limits();
    agent.key(&user(1), entry)
}

// ---- Stores ---------------------------------------------------------------

pub(crate) fn total(key: TotalKey, reservations: Vec<Reservation>) -> Total {
    Total {
        key,
        version: Version(1),
        reservations,
    }
}

/// A store that holds `reservations` under user 1's total and the agent's
/// total, and nothing else.
pub(crate) fn store_with(reservations: &[Reservation]) -> RestoredStore {
    RestoredStore::new(
        vec![
            total(user_key(1), reservations.to_vec()),
            total(agent_key(), reservations.to_vec()),
        ],
        [],
        [],
    )
    .unwrap()
}

/// A store with nothing in it.
pub(crate) fn empty_store() -> RestoredStore {
    RestoredStore::new(Vec::new(), [], []).unwrap()
}
