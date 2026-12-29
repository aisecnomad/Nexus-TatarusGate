//! Approvals at the mint (`ADR 0012`, `DEL-069`, `THR-125`, issue 245): the Token Service holds
//! the ticket the approvers signed, and the exchange for the approved call redeems it in the
//! same step as the mint of the token that carries `H`. The service computes `H` from the
//! subject the exchange carries and the ticket compares; the call's dispatch intent must have
//! been written under the same `H`; the approvers' standing is re-checked in the Registry the
//! service loaded. A destructive scope is then minted, and only then. Nothing a node sends is
//! taken as a digest.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::collections::BTreeSet;
use std::time::Duration;

use support::wal::{ReceiptWal, engine, intent, op};
use support::{DOMAIN, Phase1World, T0, cnf_for, name, pod, scopes, spiffe, tls_peer};
use tatarus_approval::{
    ApprovalError, ApprovalSubject, ApproverCount, Approvers, AssertionResponse, Ceremony,
    ChallengeId, CodeMode, EntryCodeKey, ExclusionContext, HoldingRule, PreviewBinding,
    RelyingParty, SINGLE_APPROVER_TTL, Ticket, TicketProgress, TicketSpec, TicketState,
    encoded_webauthn_challenge, utc_day_for, verify_assertion,
};
use tatarus_canon::{Limits, Object, Value, canonical_bytes_of, parse};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, Effect, Namespace, PersonId, ResourceUri, RuleId,
    ScopeName, Sha256Digest, Subject, TicketId, ToolName, TrustDomain, TrustTier, Txn, UserHandle,
};
use tatarus_crypto::{Secret, SignatureAlgorithm, Signer, SigningKey, b64url_encode, sha256};
use tatarus_net::PeerIdentity;
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{
    AgentEntry, ApproverEntry, BackendEntry, Credential, CredentialId, Grant, Registry,
    RegistryFile, ToolEntry, sign_registry,
};
use tatarus_token::{ExchangeError, IntentField, MintError as CoreMintError};
use tatarus_token_service::{
    ApprovalEvidence, ApprovalRefusal, ExchangeCaller, ExchangeRequest, IntentRegistration,
    MintError, MintedToken, RevocationSet, RootMintRequest, TokenService,
};
use tatarus_trust::VersionGuard;
use tatarus_wal::statement::DispatchIntent;
use tempfile::TempDir;

const ORIGIN: &str = "https://approve.prod.tatarus.internal";
const RP_ID: &str = "approve.prod.tatarus.internal";
const RULE: &str = "finance::refund-needs-the-user";
const UP_UV: u8 = 0x01 | 0x04;

const CALL: &[u8] = br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amount_minor":601,"currency":"USD","destination":"acct_991","idempotencyKey":"refund-7"},"name":"refund.create"}}"#;

fn finance() -> Namespace {
    Namespace::parse("finance").unwrap()
}

fn payments() -> ResourceUri {
    ResourceUri::parse("https://payments.internal/mcp").unwrap()
}

fn refund_tool() -> ToolName {
    ToolName::parse("refund.create").unwrap()
}

fn rule() -> RuleId {
    RuleId::parse(RULE).unwrap()
}

fn tool_def(tool: &str) -> Value {
    let mut obj = Object::new();
    obj.insert("name", Value::from(tool)).unwrap();
    obj.insert("description", Value::from("Refund a payment."))
        .unwrap();
    let mut schema = Object::new();
    schema.insert("type", Value::from("object")).unwrap();
    obj.insert("inputSchema", Value::Object(schema)).unwrap();
    Value::Object(obj)
}

/// A delegation tree for a user who may approve their own refund, the service that mints for
/// it on a catalog that marks the refund destructive, and the Registry the service checks the
/// approver against.
struct Approved {
    world: Phase1World,
    wal: ReceiptWal,
    svc: TokenService,
    root: MintedToken,
    specialist: PeerIdentity,
    user: UserHandle,
    user_key: SigningKey,
    rp: RelyingParty,
    _dir: TempDir,
}

impl Approved {
    fn new() -> Self {
        Self::build(true, false)
    }

    /// The same, but the service was given no Registry to check approvers against.
    fn without_approver_registry() -> Self {
        Self::build(false, false)
    }

    /// The same, but the file marks `payments-mcp` an external sink and the refund not
    /// destructive, so rule 11 holds the call for its taint clause alone.
    fn toward_an_external_sink() -> Self {
        Self::build(true, true)
    }

    fn build(with_registry: bool, sink: bool) -> Self {
        let world = Phase1World::new();
        let wal = ReceiptWal::new(&world);
        let user = UserHandle::parse("usr_0123456789abcdef").unwrap();
        let user_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let (registry, dir) = Self::registry(&world, &user, &user_key);

        let mut svc = world.new_service();
        let mut doc = world.default_catalog_doc();
        doc.version = doc.version.checked_add(1).unwrap();
        let backend = doc
            .backends
            .iter_mut()
            .find(|backend| backend.name == name("payments-mcp"))
            .unwrap();
        if sink {
            backend.external_sink = true;
        } else {
            backend.destructive_scopes = scopes(&["payments:refund"]);
        }
        // B1 walkthrough: the specialist is also granted a second scope at
        // this backend, so substituting it passes the grant check and must
        // be refused by the approval's exact scope binding alone.
        backend
            .supported_scopes
            .insert(ScopeName::parse("payments:read").unwrap());
        let specialist_entry = doc
            .agents
            .iter_mut()
            .find(|agent| agent.name == name("specialist-agent"))
            .unwrap();
        specialist_entry
            .allowed_targets
            .entry(name("payments-mcp"))
            .or_default()
            .insert(ScopeName::parse("payments:read").unwrap());
        svc.update_catalog(world.sign_and_load_catalog(&doc).1)
            .unwrap();
        if with_registry {
            svc.set_approver_registry(registry);
        }

        let specialist = tls_peer(
            &world.transport_ca,
            &spiffe("finance", "specialist-agent"),
            &pod(2),
        );
        let root = svc
            .mint_root(
                RootMintRequest {
                    session: None,
                    edge_caller: world.edge_spiffe.clone(),
                    edge_pod: None,
                    client_id: "edge-web".to_owned(),
                    sub: Subject::User(user.clone()),
                    session_started_at: Some(T0),
                    session_ends_at: Some(T0.plus(Duration::from_secs(3_600))),
                    entry_agent: name("planner-agent"),
                    agent_pod_uid: pod(1),
                    agent_cnf: cnf_for(b"planner"),
                    target_backend: name("specialist-agent"),
                    target_tool: None,
                    requested_scopes: scopes(&["a2a:invoke"]),
                    requested_hops: Some(2),
                    requested_tree_ttl: None,
                    high_assurance: false,
                    advisory_label: None,
                    operation_binding: None,
                },
                &world.roots,
                &RevocationSet::new(),
                T0,
            )
            .unwrap();
        Self {
            world,
            wal,
            svc,
            root,
            specialist,
            user,
            user_key,
            rp: RelyingParty::new(ORIGIN, RP_ID).unwrap(),
            _dir: dir,
        }
    }

    /// A Registry signed by the world's two reviewers: the payments backend with its
    /// destructive refund tool, the specialist and its owner, and the user as an approver with
    /// one authenticator.
    fn registry(
        world: &Phase1World,
        user: &UserHandle,
        user_key: &SigningKey,
    ) -> (Registry, TempDir) {
        let def = tool_def("refund.create");
        let pin = pin_tool_definition(&def).unwrap();
        let mut refund = ToolEntry::new(
            refund_tool(),
            def,
            pin,
            ScopeName::parse("payments:refund").unwrap(),
        )
        .with_effect(Effect::Destructive)
        .with_action_classes(vec![ActionClass::FinancialTransaction]);
        refund.preview_supported = Some(true);
        refund.backend_enforces_preview_digest = true;
        refund.idempotency_key_argument = Some("idempotencyKey".to_owned());
        let mut backend = BackendEntry::new(
            name("payments-mcp"),
            finance(),
            spiffe("finance", "payments-mcp"),
            "payments.finance.svc.cluster.local:8443",
            payments(),
        )
        .with_agentic(false)
        .with_trust_tier(TrustTier::new(1).unwrap());
        backend.tools = vec![refund];

        let owner = PersonId::parse("person:owner-specialist").unwrap();
        let mut specialist = AgentEntry::new(
            name("specialist-agent"),
            spiffe("finance", "specialist-agent"),
            ResourceUri::parse("https://specialist.internal/a2a").unwrap(),
            owner.clone(),
        )
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_autonomy_level(AutonomyLevel::L4);
        specialist.grants = vec![Grant {
            backend: name("payments-mcp"),
            scopes: vec![ScopeName::parse("payments:refund").unwrap()],
        }];

        let credential = |seed: u8, key: &SigningKey| Credential {
            credential_id: CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap(),
            public_key: key.public_key(),
            rp_id: RP_ID.to_owned(),
            enrolled_at: T0,
        };
        let owner_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let file = RegistryFile::new(1, TrustDomain::parse(DOMAIN).unwrap(), T0)
            .with_backend(backend)
            .with_agent(
                AgentEntry::new(
                    name("planner-agent"),
                    spiffe("finance", "planner-agent"),
                    ResourceUri::parse("https://planner.internal/a2a").unwrap(),
                    owner.clone(),
                )
                .with_trust_tier(TrustTier::new(1).unwrap())
                .with_autonomy_level(AutonomyLevel::L4),
            )
            .with_agent(specialist)
            .with_approver(ApproverEntry {
                person: PersonId::parse("person:the-user").unwrap(),
                user: Some(user.clone()),
                credentials: vec![credential(0x01, user_key)],
                revoked: false,
            })
            .with_approver(ApproverEntry {
                person: owner,
                user: None,
                credentials: vec![credential(0x02, &owner_key)],
                revoked: false,
            });
        let signers: [&dyn Signer; 2] = [&world.reviewer_a_key, &world.reviewer_b_key];
        let envelope = sign_registry(&file, &signers).unwrap();
        let bytes = canonical_bytes_of(&envelope).unwrap();
        let dir = TempDir::new().unwrap();
        let guard = VersionGuard::open(&dir.path().join("versions.json")).unwrap();
        let registry = Registry::load(&bytes, &world.roots, &guard, T0).unwrap();
        (registry, dir)
    }

    /// The subject of the refund the enforcement point held: this tree, this user, the
    /// specialist as caller, the refund tool at the payments backend.
    fn subject(&self) -> ApprovalSubject {
        ApprovalSubject {
            backend: name("payments-mcp"),
            tool: refund_tool(),
            tool_pin: pin_tool_definition(&tool_def("refund.create"))
                .unwrap()
                .digest,
            arguments: parse(CALL, &Limits::DEFAULT)
                .unwrap()
                .pointer("/params/arguments")
                .unwrap()
                .clone(),
            idempotency_key: Some("refund-7".to_owned()),
            target: payments(),
            sub: Subject::User(self.user.clone()),
            actor_chain: vec![
                spiffe("finance", "planner-agent"),
                spiffe("finance", "specialist-agent"),
            ],
            txn: self.root.claims.txn.clone(),
            policy_version: sha256(
                &canonical_bytes_of(&intent(&engine(), 1, T0).policy_bundle_versions).unwrap(),
            )
            .to_prefixed(),
            holding_rules: BTreeSet::from([rule()]),
            scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
            ticket_nonce: [0x5a; 32],
            expires_at: T0.plus(SINGLE_APPROVER_TTL),
            preview: PreviewBinding::Digest {
                digest: sha256(b"approved snapshot"),
                enforced_at_commit: true,
            },
        }
    }

    /// A pending ticket for `subject`, as the Verifier registers it from policy's hold.
    fn pending_ticket(&self, subject: ApprovalSubject, seed: u8) -> Ticket {
        let spec = Self::ticket_spec(subject, seed);
        let registry = self.registry_for_approving();
        Ticket::register(spec, &registry, &ExclusionContext::default()).unwrap()
    }

    fn ticket_spec(subject: ApprovalSubject, seed: u8) -> TicketSpec {
        TicketSpec {
            ticket_id: TicketId::from_random([seed; 16]),
            tenant: finance(),
            subject,
            action_classes: ActionClasses::try_from(vec![ActionClass::FinancialTransaction])
                .unwrap(),
            effect: Effect::Destructive,
            holds: vec![HoldingRule {
                rule: rule(),
                approvers: Approvers::SelfUser,
                approver_count: ApproverCount::One,
                code_mode: CodeMode::Entry,
            }],
            created_at: T0,
            async_ttl: None,
            max_wrong_code_attempts: 3,
            min_read_duration: Duration::from_secs(3),
            distinct_person_across_rules: true,
        }
    }

    /// The Verifier's copy of the Registry, for collecting the signature.
    fn registry_for_approving(&self) -> Registry {
        Self::registry(&self.world, &self.user, &self.user_key).0
    }

    /// The ticket after the user signed it with their authenticator and typed the entry code.
    fn approved_ticket(&self, subject: ApprovalSubject, seed: u8) -> Ticket {
        self.approve(self.pending_ticket(subject, seed))
    }

    fn approve(&self, mut ticket: Ticket) -> Ticket {
        let registry = self.registry_for_approving();
        let (challenge_id, _) = ticket.issue_challenge(&rule(), T0).unwrap();
        let entry = registry
            .approver_by_person(&PersonId::parse("person:the-user").unwrap())
            .unwrap();
        let credential = &entry.credentials[0];
        let built = es256_assertion(
            &self.rp,
            &self.user_key,
            &challenge_id,
            ticket.h(),
            ticket.payment().map(|p| p.display()),
        );
        let ceremony = Ceremony {
            challenge_id,
            h: ticket.h(),
            rule_id: &rule(),
        };
        let response = AssertionResponse {
            credential_id: credential.credential_id.as_str(),
            authenticator_data: &built.0,
            client_data_json: &built.1,
            signature: &built.2,
        };
        let verified = match ticket.payment() {
            Some(payment) => payment.verify(&registry, 0, &ceremony, &response),
            None => verify_assertion(&self.rp, entry, credential, 0, &ceremony, &response),
        }
        .unwrap();
        let entry_key =
            EntryCodeKey::derive(&Secret::new(&[0x44; 32]), &finance(), utc_day_for(T0)).unwrap();
        let code = entry_key.code_for(ticket.h());
        let progress = ticket
            .record_assertion(
                verified,
                Some(code.expose()),
                Some(&entry_key),
                &registry,
                &ExclusionContext::default(),
                T0.plus(Duration::from_secs(5)),
            )
            .unwrap();
        assert_eq!(progress, TicketProgress::AllRulesApproved);
        assert_eq!(ticket.state(), &TicketState::Approved);
        ticket
    }

    /// The refund's dispatch intent, written under `approval`, as the Receipt WAL's reader
    /// gives it to the service.
    fn write_intent(&mut self, n: u8, approval: Option<Sha256Digest>) -> DispatchIntent {
        self.write_for(n, approval, CALL, |_| {})
    }

    fn write_for(
        &mut self,
        n: u8,
        approval: Option<Sha256Digest>,
        bytes: &[u8],
        change: impl FnOnce(&mut DispatchIntent),
    ) -> DispatchIntent {
        let mut statement = DispatchIntent {
            txn: self.root.claims.txn.clone(),
            sub: Subject::User(self.user.clone()),
            actor: spiffe("finance", "specialist-agent"),
            request_digest: sha256(bytes),
            approval_h: approval,
            registry_version: 1,
            tool_pin: self.subject().tool_pin,
            idempotency_key_digest: Some(sha256(br#""refund-7""#)),
            ..intent(&engine(), n, T0)
        };
        change(&mut statement);
        assert_eq!(
            self.svc
                .register_durable_intent(&self.wal.attest(statement.clone()), T0),
            Ok(IntentRegistration::Stored)
        );
        statement
    }

    /// The specialist's exchange for the refund of intent `n`, carrying `approval`.
    fn exchange(
        &mut self,
        n: u8,
        approval: Option<ApprovalEvidence>,
    ) -> Result<MintedToken, MintError> {
        self.exchange_for(n, approval, CALL)
    }

    fn exchange_for(
        &mut self,
        n: u8,
        approval: Option<ApprovalEvidence>,
        bytes: &[u8],
    ) -> Result<MintedToken, MintError> {
        self.exchange_scopes(n, approval, bytes, &["payments:refund"])
    }

    fn exchange_scopes(
        &mut self,
        n: u8,
        approval: Option<ApprovalEvidence>,
        bytes: &[u8],
        requested: &[&str],
    ) -> Result<MintedToken, MintError> {
        self.svc.exchange(
            ExchangeRequest {
                canonical_request: Some(bytes.to_vec()),
                subject_token: self.root.compact_jws.clone(),
                caller: ExchangeCaller::Direct(self.specialist.clone()),
                target_backend: name("payments-mcp"),
                target_tool: Some(refund_tool()),
                requested_scopes: scopes(requested),
                operation_binding: Some((op(n), sha256(bytes))),
                approval,
            },
            &self.world.roots,
            &RevocationSet::new(),
            T0.plus(Duration::from_secs(10)),
        )
    }

    fn charged(&self) -> u32 {
        self.svc
            .txn_record(&self.root.claims.txn)
            .unwrap()
            .calls_minted
    }
}

/// A WebAuthn Level 2 ES256 assertion over `(challenge_id, h)` at the Verifier's origin:
/// authenticator data, client data JSON and the DER signature.
fn es256_assertion(
    rp: &RelyingParty,
    key: &SigningKey,
    challenge_id: &ChallengeId,
    h: &Sha256Digest,
    payment: Option<&Value>,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let client_data_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}","crossOrigin":false}}"#,
        encoded_webauthn_challenge(challenge_id, h),
        rp.origin()
    )
    .into_bytes();
    let client_data_json = if let Some(display) = payment {
        let mut data: serde_json::Value = serde_json::from_slice(&client_data_json).unwrap();
        data["type"] = "payment.get".into();
        data["payment"] = tatarus_canon::to_serde_json(display).unwrap();
        serde_json::to_vec(&data).unwrap()
    } else {
        client_data_json
    };
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(rp.rp_id_hash());
    auth_data.push(UP_UV);
    auth_data.extend_from_slice(&1_u32.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(sha256(&client_data_json).as_bytes());
    let fixed = key.sign(&signed).unwrap();
    (auth_data, client_data_json, der_signature(&fixed))
}

/// Minimal DER `ECDSA-Sig-Value` of a fixed `r || s` signature.
fn der_signature(fixed: &[u8]) -> Vec<u8> {
    fn integer(raw: &[u8]) -> Vec<u8> {
        let first = raw.iter().position(|&b| b != 0).unwrap_or(31);
        let trimmed = &raw[first..];
        let pad = (trimmed[0] & 0x80) != 0;
        let len = trimmed.len().checked_add(usize::from(pad)).unwrap();
        let mut out = vec![0x02, u8::try_from(len).unwrap()];
        if pad {
            out.push(0x00);
        }
        out.extend_from_slice(trimmed);
        out
    }
    let (r, s) = (integer(&fixed[..32]), integer(&fixed[32..]));
    let body = r.len().checked_add(s.len()).unwrap();
    let mut out = vec![0x30, u8::try_from(body).unwrap()];
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    out
}

fn refused(refusal: ApprovalRefusal) -> MintError {
    MintError::Approval(refusal)
}

#[test]
fn an_approved_call_is_minted_with_the_approval_it_was_held_for_and_the_ticket_is_spent() {
    let mut world = Approved::new();
    let subject = world.subject();
    let ticket = world.approved_ticket(subject.clone(), 0x42);
    let h = *ticket.h();
    let ticket_id = ticket.ticket_id().clone();
    world.svc.hold_approval_ticket(ticket).unwrap();
    world.write_intent(1, Some(h));
    let before = world.charged();

    let minted = world
        .exchange(1, Some(evidence_for(&ticket_id, subject.clone())))
        .unwrap();
    assert_eq!(minted.claims.scope.to_claim(), "payments:refund");
    assert_eq!(minted.claims.approval, Some(h));
    assert_eq!(minted.mint_record.approval_h, Some(h));
    let used = minted.approval_use.unwrap();
    assert_eq!(
        (used.h, used.ticket_id, used.operation_id),
        (h, ticket_id.clone(), op(1))
    );
    assert_eq!(used.txn, world.root.claims.txn);
    assert_eq!(used.approvers.as_slice().len(), 1);
    assert_eq!(world.charged(), before + 1);
    assert_eq!(world.svc.store_size().approval_tickets, 1);

    // The ticket is spent: a second exchange for the same call, and one for another operation
    // under the same approval, redeem nothing and mint nothing.
    let replay = world.exchange(1, Some(evidence_for(&ticket_id, subject.clone())));
    assert_eq!(
        replay.err(),
        Some(refused(ApprovalRefusal::Ticket(
            ApprovalError::AlreadyRedeemed
        )))
    );
    world.write_intent(2, Some(h));
    let reuse = world.exchange(2, Some(evidence_for(&ticket_id, subject)));
    assert_eq!(
        reuse.err(),
        Some(refused(ApprovalRefusal::Ticket(
            ApprovalError::AlreadyRedeemed
        )))
    );
    assert_eq!(world.charged(), before + 1);
}

fn evidence_for(ticket_id: &TicketId, subject: ApprovalSubject) -> ApprovalEvidence {
    ApprovalEvidence {
        ticket_id: ticket_id.clone(),
        subject,
    }
}

#[test]
fn without_a_redeemed_approval_the_destructive_scope_is_refused_as_before() {
    let mut world = Approved::new();
    let before = world.charged();

    // An intent written under no approval, and an exchange that carries none: rule 11.
    world.write_intent(1, None);
    assert_eq!(
        world.exchange(1, None).err(),
        Some(MintError::CoreMint(CoreMintError::Refused(
            ExchangeError::ApprovalRequired
        )))
    );

    // An intent written under an approval the exchange does not carry: the token would not
    // carry what the node says the call was approved under.
    let subject = world.subject();
    let ticket = world.approved_ticket(subject, 0x43);
    world.write_intent(2, Some(*ticket.h()));
    assert_eq!(
        world.exchange(2, None).err(),
        Some(MintError::CoreMint(CoreMintError::IntentMismatch(
            IntentField::Approval
        )))
    );
    assert_eq!(world.charged(), before);
}

#[test]
fn an_approval_admits_the_external_sink_the_service_cannot_see_the_taint_toward() {
    let mut world = Approved::toward_an_external_sink();
    let before = world.charged();

    // The service reads no taint record, and a tree whose taint is not known is fully tainted
    // toward a sink: without an approval the call is refused (`DEL-068`), as the destructive
    // scope is.
    world.write_intent(1, None);
    assert_eq!(
        world.exchange(1, None).err(),
        Some(MintError::CoreMint(CoreMintError::Refused(
            ExchangeError::ApprovalRequired
        )))
    );
    assert_eq!(world.charged(), before);

    // With the approval the service redeemed, the token toward the sink is minted and carries
    // `H`, under the same unknown taint.
    let subject = world.subject();
    let ticket = world.approved_ticket(subject.clone(), 0x47);
    let h = *ticket.h();
    let ticket_id = ticket.ticket_id().clone();
    world.svc.hold_approval_ticket(ticket).unwrap();
    world.write_intent(2, Some(h));
    let minted = world
        .exchange(2, Some(evidence_for(&ticket_id, subject)))
        .unwrap();
    assert_eq!(minted.claims.approval, Some(h));
    assert_eq!(minted.claims.aud, payments());
    assert_eq!(world.charged(), before + 1);
}

#[test]
fn a_digest_the_node_wrote_is_never_taken_in_place_of_the_subject() {
    let mut world = Approved::new();
    let subject = world.subject();
    let ticket = world.approved_ticket(subject.clone(), 0x44);
    let h = *ticket.h();
    let ticket_id = ticket.ticket_id().clone();
    world.svc.hold_approval_ticket(ticket).unwrap();
    let before = world.charged();

    // The intent says the call was approved under the ticket's H, but the subject the
    // exchange carries is for other arguments: the service computes H from the subject, and
    // the two disagree before the ticket is touched.
    world.write_intent(1, Some(h));
    let mut other_arguments = subject.clone();
    other_arguments.arguments = parse(
        br#"{"amount_minor":600000,"currency":"USD","payment":"pay_7f3a"}"#,
        &Limits::DEFAULT,
    )
    .unwrap();
    assert_eq!(
        world
            .exchange(1, Some(evidence_for(&ticket_id, other_arguments)))
            .err(),
        Some(MintError::CoreMint(CoreMintError::IntentMismatch(
            IntentField::Approval
        )))
    );

    // The intent names a digest that is not the ticket's: the same refusal.
    world.write_intent(2, Some(sha256(b"a digest the node made up")));
    assert_eq!(
        world
            .exchange(2, Some(evidence_for(&ticket_id, subject.clone())))
            .err(),
        Some(MintError::CoreMint(CoreMintError::IntentMismatch(
            IntentField::Approval
        )))
    );

    // Nothing was charged and the ticket is still approved: the call it is for is minted.
    assert_eq!(world.charged(), before);
    world.write_intent(3, Some(h));
    world
        .exchange(3, Some(evidence_for(&ticket_id, subject)))
        .unwrap();
}

#[test]
fn approval_omitting_the_upstream_actor_cannot_authorize_the_same_caller() {
    let mut world = Approved::new();
    let mut subject = world.subject();
    // The parent token delegates from the planner. Approve a different path
    // to the same specialist and bind the durable intent to that exact ticket.
    subject.actor_chain = vec![spiffe("finance", "specialist-agent")];
    let ticket = world.approved_ticket(subject.clone(), 0x46);
    let h = *ticket.h();
    let ticket_id = ticket.ticket_id().clone();
    world.svc.hold_approval_ticket(ticket).unwrap();
    world.write_intent(1, Some(h));
    let before = world.charged();
    assert_eq!(
        world
            .exchange(1, Some(evidence_for(&ticket_id, subject)))
            .err(),
        Some(refused(ApprovalRefusal::OtherCall))
    );
    assert_eq!(world.charged(), before);
}

#[test]
fn an_approval_for_another_call_is_refused_before_the_ticket_is_touched() {
    let mut world = Approved::new();
    let subject = world.subject();
    let ticket = world.approved_ticket(subject.clone(), 0x45);
    let h = *ticket.h();
    let ticket_id = ticket.ticket_id().clone();
    world.svc.hold_approval_ticket(ticket).unwrap();
    world.write_intent(1, Some(h));
    let before = world.charged();

    let other_tree = ApprovalSubject {
        txn: Txn::from_random([0xEE; 16]),
        ..subject.clone()
    };
    let other_user = ApprovalSubject {
        sub: Subject::User(UserHandle::parse("usr_fedcba9876543210").unwrap()),
        ..subject.clone()
    };
    let other_caller = ApprovalSubject {
        actor_chain: vec![spiffe("finance", "sub-specialist")],
        ..subject.clone()
    };
    let other_upstream = ApprovalSubject {
        actor_chain: vec![
            spiffe("finance", "sub-specialist"),
            spiffe("finance", "specialist-agent"),
        ],
        ..subject.clone()
    };
    let other_target = ApprovalSubject {
        target: ResourceUri::parse("https://ledger.internal/mcp").unwrap(),
        ..subject.clone()
    };
    let other_tool = ApprovalSubject {
        tool: ToolName::parse("refund.preview").unwrap(),
        ..subject.clone()
    };
    for (label, other) in [
        ("tree", other_tree),
        ("user", other_user),
        ("caller", other_caller),
        ("upstream", other_upstream),
        ("target", other_target),
        ("tool", other_tool),
    ] {
        assert_eq!(
            world
                .exchange(1, Some(evidence_for(&ticket_id, other)))
                .err(),
            Some(refused(ApprovalRefusal::OtherCall)),
            "{label}"
        );
    }
    // A ticket the service does not hold, and an exchange that names no operation.
    assert_eq!(
        world
            .exchange(
                1,
                Some(evidence_for(
                    &TicketId::from_random([0x99; 16]),
                    subject.clone()
                ))
            )
            .err(),
        Some(refused(ApprovalRefusal::UnknownTicket))
    );
    let no_operation = world.svc.exchange(
        ExchangeRequest {
            canonical_request: None,
            subject_token: world.root.compact_jws.clone(),
            caller: ExchangeCaller::Direct(world.specialist.clone()),
            target_backend: name("payments-mcp"),
            target_tool: Some(refund_tool()),
            requested_scopes: scopes(&["payments:refund"]),
            operation_binding: None,
            approval: Some(evidence_for(&ticket_id, subject.clone())),
        },
        &world.world.roots,
        &RevocationSet::new(),
        T0.plus(Duration::from_secs(10)),
    );
    assert_eq!(
        no_operation.err(),
        Some(refused(ApprovalRefusal::NoOperation))
    );
    assert_eq!(world.charged(), before);

    // The ticket was not touched: the call it is for is minted.
    world
        .exchange(1, Some(evidence_for(&ticket_id, subject)))
        .unwrap();
}

#[test]
fn timed_handoff_reclaims_an_abandoned_approval_only_at_expiry() {
    let mut world = Approved::new();
    let ttl = Duration::from_secs(8);
    let expires_at = T0.plus(ttl);
    let spec = TicketSpec {
        async_ttl: Some(ttl),
        ..Approved::ticket_spec(
            ApprovalSubject {
                expires_at,
                ..world.subject()
            },
            0x42,
        )
    };
    let short_ticket = || {
        world.approve(
            Ticket::register(
                spec.clone(),
                &world.registry_for_approving(),
                &ExclusionContext::default(),
            )
            .unwrap(),
        )
    };
    let abandoned = short_ticket();
    let stale = short_ticket();
    let before = T0.plus(Duration::from_secs(7));
    world
        .svc
        .hold_approval_ticket_at(abandoned, before)
        .unwrap();
    let duplicate = world.approved_ticket(world.subject(), 0x42);
    assert_eq!(
        world.svc.hold_approval_ticket_at(duplicate, before).err(),
        Some(refused(ApprovalRefusal::DuplicateTicket))
    );
    assert_eq!(
        world.svc.hold_approval_ticket_at(stale, expires_at).err(),
        Some(refused(ApprovalRefusal::Ticket(ApprovalError::Expired)))
    );
    // No mint or other state transition has marked the abandoned ticket expired.
    let replacement = world.approved_ticket(world.subject(), 0x42);
    let h = *replacement.h();
    world
        .svc
        .hold_approval_ticket_at(replacement, expires_at)
        .unwrap();
    assert_eq!(world.svc.store_size().approval_tickets, 1);
    world.write_intent(1, Some(h));
    assert_eq!(world.exchange(1, None).unwrap().approval_use.unwrap().h, h);
}

#[test]
fn a_ticket_that_is_not_approved_or_a_service_with_no_registry_redeems_nothing() {
    let mut world = Approved::new();
    let subject = world.subject();
    let pending = world.pending_ticket(subject.clone(), 0x46);
    let pending_id = pending.ticket_id().clone();
    let pending_h = *pending.h();
    world.svc.hold_approval_ticket(pending).unwrap();
    world.write_intent(1, Some(pending_h));
    let before = world.charged();
    assert_eq!(
        world
            .exchange(1, Some(evidence_for(&pending_id, subject.clone())))
            .err(),
        Some(refused(ApprovalRefusal::Ticket(ApprovalError::NotApproved)))
    );
    // The same ticket is not held twice.
    let again = world.pending_ticket(subject.clone(), 0x46);
    assert_eq!(
        world.svc.hold_approval_ticket(again).err(),
        Some(refused(ApprovalRefusal::DuplicateTicket))
    );
    assert_eq!(world.charged(), before);

    // A service that was given no Registry redeems no ticket, approved or not.
    let mut bare = Approved::without_approver_registry();
    let subject = bare.subject();
    let approved = bare.approved_ticket(subject.clone(), 0x47);
    let h = *approved.h();
    let approved_id = approved.ticket_id().clone();
    bare.svc.hold_approval_ticket(approved).unwrap();
    bare.write_intent(1, Some(h));
    assert_eq!(
        bare.exchange(1, Some(evidence_for(&approved_id, subject)))
            .err(),
        Some(refused(ApprovalRefusal::NoRegistry))
    );
}

fn payment_route(world: &Approved) -> tatarus_approval::payment::PaymentRoute {
    let registry = world.registry_for_approving();
    let user = registry
        .approver_by_person(&PersonId::parse("person:the-user").unwrap())
        .unwrap();
    tatarus_approval::payment::PaymentRoute {
        tenant: finance(),
        backend: name("payments-mcp"),
        tool: refund_tool(),
        tool_pin: pin_tool_definition(&tool_def("refund.create"))
            .unwrap()
            .digest,
        target: payments(),
        rp: world.rp.clone(),
        instrument: "Treasury 1234".to_owned(),
        credential_ids: [user.credentials[0].credential_id.clone()].into(),
    }
}

#[test]
fn a_protected_payment_refuses_an_ordinary_approved_ticket_without_charging() {
    let mut world = Approved::new();
    let route = payment_route(&world);
    world.svc = world
        .svc
        .with_required_payment(route, ScopeName::parse("payments:refund").unwrap())
        .unwrap();
    let subject = world.subject();
    let ticket = world.approved_ticket(subject.clone(), 0x42);
    let ticket_id = ticket.ticket_id().clone();
    world.write_intent(1, Some(*ticket.h()));
    world.svc.hold_approval_ticket(ticket).unwrap();
    let before = world.charged();
    for _ in 0..2 {
        assert_eq!(
            world
                .exchange(1, Some(evidence_for(&ticket_id, subject.clone())))
                .err(),
            Some(refused(ApprovalRefusal::PaymentRequired))
        );
        assert_eq!(world.charged(), before);
    }
    assert_eq!(
        world.exchange(1, None).err(),
        Some(refused(ApprovalRefusal::PaymentRequired))
    );
    assert_eq!(world.charged(), before);
}

#[test]
fn payment_approval_is_verified_against_the_service_route_and_redeemed_once() {
    let mut world = Approved::new();
    let route = payment_route(&world);
    world.svc = world
        .svc
        .with_required_payment(route, ScopeName::parse("payments:refund").unwrap())
        .unwrap();
    let subject = world.subject();
    let before = world.charged();
    let registry = world.registry_for_approving();
    // The same H, signer, user and operation. Only the instrument selected at
    // ticket registration differs. A rejected substitution must leave the
    // intent spendable by the matching ticket.
    world.write_intent(1, Some(subject.digest().unwrap()));
    for (seed, instrument) in [(0x41, "Treasury 9999"), (0x42, "Treasury 1234")] {
        let mut verification_route = payment_route(&world);
        verification_route.instrument = instrument.into();
        let ticket = world.approve(
            Ticket::register_payment(
                Approved::ticket_spec(subject.clone(), seed),
                &verification_route,
                &registry,
                &ExclusionContext::default(),
            )
            .unwrap(),
        );
        let ticket_id = ticket.ticket_id().clone();
        world.svc.hold_approval_ticket(ticket).unwrap();
        let evidence = evidence_for(&ticket_id, subject.clone());
        let result = world.exchange(1, Some(evidence.clone()));
        if seed == 0x41 {
            assert_eq!(
                result.err(),
                Some(refused(ApprovalRefusal::PaymentRequired))
            );
            assert_eq!(world.charged(), before);
            continue;
        }
        let minted = result.unwrap();
        assert_eq!(minted.claims.approval, Some(subject.digest().unwrap()));
        let used = minted.approval_use.unwrap();
        assert_eq!(used.ticket_id, ticket_id);
        assert_eq!(used.operation_id, op(1));
        assert_eq!(minted.mint_record.approval_h, Some(used.h));
        assert_eq!(world.charged(), before + 1);
        assert!(world.exchange(1, Some(evidence)).is_err());
        assert_eq!(world.charged(), before + 1);
    }
}

#[test]
fn protected_payment_backend_cannot_be_detached_or_reached_by_root() {
    let mut world = Approved::new();
    let route = payment_route(&world);
    world.svc = world
        .svc
        .with_required_payment(route, ScopeName::parse("payments:refund").unwrap())
        .unwrap();
    let mut replacement = world.world.default_catalog_doc();
    let version = world.svc.catalog().version();
    replacement.version = version.checked_add(1).unwrap();
    let catalog = world.world.sign_and_load_catalog(&replacement).1;
    assert_eq!(
        world.svc.update_catalog(catalog),
        Err(refused(ApprovalRefusal::PaymentRequired))
    );
    assert_eq!(world.svc.catalog().version(), version);
    let request = support::service_root(
        &world.world,
        "specialist-agent",
        &pod(2),
        cnf_for(b"specialist"),
        "payments-mcp",
        &["payments:refund"],
    );
    let result = world
        .svc
        .mint_root(request, &world.world.roots, &RevocationSet::new(), T0);
    assert_eq!(
        result.err(),
        Some(refused(ApprovalRefusal::PaymentRequired))
    );
}

#[test]
fn a_token_minted_before_payment_activation_cannot_be_renewed_afterward() {
    let fixture = Approved::new();
    let world = &fixture.world;
    let mut svc = world.new_service();
    let root = svc
        .mint_root(
            support::service_root(
                world,
                "planner-agent",
                &pod(1),
                cnf_for(b"planner"),
                "specialist-agent",
                &["a2a:invoke"],
            ),
            &world.roots,
            &RevocationSet::new(),
            T0,
        )
        .unwrap();
    let current = svc
        .exchange(
            ExchangeRequest {
                canonical_request: None,
                subject_token: root.compact_jws,
                caller: ExchangeCaller::Direct(fixture.specialist.clone()),
                target_backend: name("payments-mcp"),
                target_tool: None,
                requested_scopes: scopes(&["payments:refund"]),
                operation_binding: None,
                approval: None,
            },
            &world.roots,
            &RevocationSet::new(),
            T0,
        )
        .unwrap();
    let mut next = world.default_catalog_doc();
    next.version = next.version.checked_add(1).unwrap();
    next.backends
        .iter_mut()
        .find(|entry| entry.name == name("payments-mcp"))
        .unwrap()
        .destructive_scopes = scopes(&["payments:refund"]);
    svc.update_catalog(world.sign_and_load_catalog(&next).1)
        .unwrap();
    svc = svc
        .with_required_payment(
            payment_route(&fixture),
            ScopeName::parse("payments:refund").unwrap(),
        )
        .unwrap();
    let before = svc.store_size().lineages;
    let result = svc.renew(
        tatarus_token_service::RenewalRequest {
            current_token: current.compact_jws,
            target_backend: name("payments-mcp"),
            caller: fixture.specialist,
        },
        &world.roots,
        &RevocationSet::new(),
        T0.plus(Duration::from_secs(5)),
    );
    assert_eq!(
        result.err(),
        Some(refused(ApprovalRefusal::PaymentRequired))
    );
    assert_eq!(svc.store_size().lineages, before);
}

mod token_service_ceremony {
    use super::*;
    use tatarus_approval::{
        DisplayInput, EntryCode, IndependentNoticeView, NoticeCode,
        verifier::{Counters, Delivery, Login, Notifier},
    };
    use tatarus_core::ManualClock;

    #[derive(Default)]
    struct Channel {
        code: Option<EntryCode>,
        delivered: bool,
    }

    impl Notifier for Channel {
        fn deliver(
            &mut self,
            expected: &Delivery,
            notice: &IndependentNoticeView,
        ) -> Option<(Delivery, tatarus_core::UnixMillis)> {
            assert_eq!(expected.tenant, finance());
            assert_eq!(expected.recipient.as_str(), "person:the-user");
            let NoticeCode::Entry(code) = &notice.code else {
                panic!("expected the independent entry code")
            };
            self.code = Some(code.clone());
            self.delivered.then(|| (expected.clone(), T0))
        }
    }

    #[derive(Default)]
    struct Counter(u32);

    impl Counters for Counter {
        fn current(&self, _: &CredentialId) -> Option<u32> {
            Some(self.0)
        }
        fn advance(&mut self, _: &CredentialId, previous: u32, next: u32) -> bool {
            if previous != self.0 {
                return false;
            }
            self.0 = next;
            true
        }
    }

    #[test]
    fn registration_checks_the_live_tree_tenant_and_tool_before_taking_a_slot() {
        let mut w = Approved::new();
        let spec = Approved::ticket_spec(w.subject(), 90);
        assert_eq!(
            w.svc
                .register_approval(spec.clone(), DisplayInput::default(), T0),
            Err(ApprovalRefusal::CeremonyMode)
        );
        w.svc = w.svc.with_approval_origin(w.rp.clone()).unwrap();
        let mut tenant = spec.clone();
        tenant.tenant = Namespace::parse("unrelated").unwrap();
        let mut user = spec.clone();
        user.subject.sub = Subject::User(UserHandle::parse("usr_0123456789abcdee").unwrap());
        let mut pin = spec.clone();
        pin.subject.tool_pin = sha256(b"obsolete tool");
        for mismatched in [tenant, user, pin] {
            assert_eq!(
                w.svc
                    .register_approval(mismatched, DisplayInput::default(), T0),
                Err(ApprovalRefusal::OtherCall)
            );
            assert_eq!(w.svc.store_size().approval_tickets, 0);
        }
        let first = w
            .svc
            .register_approval(spec.clone(), DisplayInput::default(), T0)
            .unwrap();
        assert!(!format!("{first:?}").contains("acct_991"));
        let mut second = spec;
        second.ticket_id = TicketId::from_random([91; 16]);
        let second = w
            .svc
            .register_approval(second, DisplayInput::default(), T0)
            .unwrap();
        assert_ne!(
            first.subject.digest().unwrap(),
            second.subject.digest().unwrap()
        );
        assert_eq!(w.svc.store_size().approval_tickets, 2);
    }

    #[test]
    fn only_the_service_challenge_and_confirmed_notice_allow_one_mint() {
        let mut w = Approved::new();
        let route = payment_route(&w);
        w.svc = w
            .svc
            .with_required_payment(route, ScopeName::parse("payments:refund").unwrap())
            .unwrap()
            .with_approval_origin(w.rp.clone())
            .unwrap();
        let subject = w.subject();
        let sibling = w.approved_ticket(subject.clone(), 92);
        assert_eq!(
            w.svc.hold_approval_ticket(sibling),
            Err(refused(ApprovalRefusal::CeremonyMode))
        );
        let spec = Approved::ticket_spec(subject.clone(), 91);
        let evidence = w
            .svc
            .register_approval(spec.clone(), DisplayInput::default(), T0)
            .unwrap();
        assert_ne!(evidence.subject.ticket_nonce, subject.ticket_nonce);
        assert_eq!(
            w.svc.register_approval(spec, DisplayInput::default(), T0),
            Err(ApprovalRefusal::DuplicateTicket)
        );
        let h = evidence.subject.digest().unwrap();
        let ticket = &evidence.ticket_id;
        let before = w.charged();
        w.write_intent(1, Some(h));
        assert_eq!(
            w.exchange(1, Some(evidence.clone())).err(),
            Some(refused(ApprovalRefusal::UnknownTicket))
        );
        assert_eq!(w.charged(), before);
        let clock = ManualClock::new(T0);
        let key =
            EntryCodeKey::derive_for_timestamp(&Secret::new(&[0x44; 32]), &finance(), T0).unwrap();
        let tenant = finance();
        let person = PersonId::parse("person:the-user").unwrap();
        let login = |tenant| Login {
            origin: ORIGIN,
            tenant,
            person: &person,
            session: sha256(b"first-party approval"),
            expires: T0.plus(Duration::from_secs(60)),
        };
        let mut channel = Channel::default();
        let wrong = Namespace::parse("unrelated").unwrap();
        assert!(
            w.svc
                .signing_request(ticket, login(&wrong), &clock, Some(&key))
                .and_then(|r| r.open(&rule(), &mut channel))
                .is_err()
        );
        assert!(channel.code.is_none());
        assert!(
            w.svc
                .signing_request(ticket, login(&tenant), &clock, Some(&key))
                .and_then(|r| r.open(&rule(), &mut channel))
                .is_err()
        );
        assert!(channel.code.is_some());
        channel.delivered = true;
        let page = w
            .svc
            .signing_request(ticket, login(&tenant), &clock, Some(&key))
            .unwrap()
            .open(&rule(), &mut channel)
            .unwrap();
        assert!(page.payment.is_some());
        assert_eq!(
            page.challenge,
            encoded_webauthn_challenge(&page.challenge_id, &h)
        );
        let signed = es256_assertion(
            &w.rp,
            &w.user_key,
            &page.challenge_id,
            &h,
            page.payment.as_ref(),
        );
        let response = AssertionResponse {
            credential_id: page.credentials[0].as_str(),
            authenticator_data: &signed.0,
            client_data_json: &signed.1,
            signature: &signed.2,
        };
        let code = Some(channel.code.as_ref().unwrap().expose());
        let mut counters = Counter::default();
        let mut changed = login(&tenant);
        changed.session = sha256(b"different login");
        assert!(
            w.svc
                .signing_request(ticket, changed, &clock, Some(&key))
                .unwrap()
                .submit(page.challenge_id, &response, code, &mut counters)
                .is_err()
        );
        let mut altered = signed.2.clone();
        altered[0] ^= 1;
        let invalid = AssertionResponse {
            signature: &altered,
            ..response
        };
        assert!(
            w.svc
                .signing_request(ticket, login(&tenant), &clock, Some(&key))
                .unwrap()
                .submit(page.challenge_id, &invalid, code, &mut counters)
                .is_err()
        );
        assert_eq!(counters.0, 0);
        assert_eq!(w.charged(), before);
        assert_eq!(
            w.svc
                .signing_request(ticket, login(&tenant), &clock, Some(&key))
                .unwrap()
                .submit(page.challenge_id, &response, code, &mut counters)
                .unwrap(),
            TicketProgress::AllRulesApproved
        );
        assert_eq!(counters.0, 1);
        assert!(
            w.svc
                .signing_request(ticket, login(&tenant), &clock, Some(&key))
                .and_then(|r| r.submit(page.challenge_id, &response, code, &mut counters))
                .is_err()
        );
        let mut changed = evidence.clone();
        changed.subject.arguments = parse(br#"{"amount_minor":602,"currency":"USD","destination":"acct_991","idempotencyKey":"refund-7"}"#, &Limits::DEFAULT).unwrap();
        assert_eq!(
            w.exchange(1, Some(changed)).err(),
            Some(MintError::CoreMint(CoreMintError::IntentMismatch(
                IntentField::Approval
            )))
        );
        assert_eq!(w.charged(), before);
        let mint = w.exchange(1, Some(evidence.clone())).unwrap();
        assert_eq!(mint.claims.approval, Some(h));
        let envelope = mint.claims.operation.unwrap();
        assert_eq!(envelope.operation_id, op(1));
        assert_eq!(envelope.request_digest, sha256(CALL));
        assert_eq!(
            envelope.expected_preview.as_ref(),
            evidence.subject.preview.digest()
        );
        assert_eq!(mint.approval_use.unwrap().ticket_id, *ticket);
        assert_eq!(
            w.exchange(1, Some(evidence)).err(),
            Some(refused(ApprovalRefusal::Ticket(
                ApprovalError::AlreadyRedeemed
            )))
        );
        assert_eq!(w.charged(), before + 1);
        assert_eq!(w.svc.store_size().approval_tickets, 1);
    }
}

#[test]
fn approval_redeems_the_gateway_rebuilt_modern_call() {
    use http::{HeaderMap, HeaderValue};
    use tatarus_mcp::{
        HeaderBindings, Implementation, Request, Upstream, classify, forward_tools_call,
    };

    let mut message: serde_json::Value = serde_json::from_slice(CALL).unwrap();
    message["params"]["_meta"] = serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name":"client", "version":"1.0"},
        "traceparent": "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        "progressToken": 5
    });
    let inbound = canonical_bytes_of(&message).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "mcp-protocol-version",
        HeaderValue::from_static("2026-07-28"),
    );
    headers.insert("mcp-method", HeaderValue::from_static("tools/call"));
    headers.insert("mcp-name", HeaderValue::from_static("refund.create"));
    let Request::ToolsCall(call) = classify(&headers, &inbound).unwrap().into_request() else {
        panic!("expected a tools/call");
    };
    let verified = call
        .verify_headers(&headers, &HeaderBindings::none())
        .unwrap();
    let gateway = Implementation::new("gateway", "1.0").unwrap();
    let upstream = Upstream::new(verified.call().revision(), None, &gateway);
    let forwarded = forward_tools_call(&verified, &upstream).unwrap();

    let mut world = Approved::new();
    let ticket = world.approved_ticket(world.subject(), 0x47);
    let h = *ticket.h();
    world.svc.hold_approval_ticket(ticket).unwrap();
    let before = world.charged();
    // A client progress token does not belong in a forwarded call. Its
    // rejection leaves the ticket available for the rebuilt request.
    world.write_for(1, Some(h), &inbound, |_| {});
    assert_eq!(
        world.exchange_for(1, None, &inbound).err(),
        Some(refused(ApprovalRefusal::OtherCall))
    );
    assert_eq!(world.charged(), before);
    world.write_for(2, Some(h), forwarded.body(), |_| {});
    let minted = world.exchange_for(2, None, forwarded.body()).unwrap();
    assert_eq!(minted.approval_use.unwrap().h, h);
    assert_eq!(
        minted.claims.operation.unwrap().request_digest,
        sha256(forwarded.body())
    );
}

#[test]
fn a_verified_subject_is_held_to_the_body_pin_registry_policy_and_precondition() {
    let mut world = Approved::new();
    let subject = world.subject();
    let ticket = world.approved_ticket(subject.clone(), 0x47);
    let h = *ticket.h();
    world.svc.hold_approval_ticket(ticket).unwrap();
    let before = world.charged();

    // The service is offered a consistent WAL and request digest for a
    // different payee. The verified ticket still covers only the original.
    let changed = std::str::from_utf8(CALL)
        .unwrap()
        .replace("acct_991", "acct_992");
    world.write_for(1, Some(h), changed.as_bytes(), |_| {});
    assert_eq!(
        world.exchange_for(1, None, changed.as_bytes()).err(),
        Some(refused(ApprovalRefusal::OtherCall))
    );

    for n in 2..=5 {
        world.write_for(n, Some(h), CALL, |intent| match n {
            2 => intent.tool_pin = sha256(b"different tool"),
            3 => intent.registry_version = 2,
            4 => {
                intent.policy_bundle_versions = tatarus_wal::statement::BundleVersions::new(
                    [(Namespace::parse("platform").unwrap(), 5)].into(),
                )
                .unwrap()
            }
            _ => intent.idempotency_key_digest = None,
        });
        assert_eq!(
            world.exchange(n, None).err(),
            Some(refused(ApprovalRefusal::OtherCall))
        );
    }
    assert_eq!(world.charged(), before);

    // A wire request carries no caller-selected ticket. H identifies the
    // matching ticket in service custody, which it must redeem itself.
    world.write_intent(6, Some(h));
    let minted = world.exchange(6, None).unwrap();
    assert_eq!(minted.approval_use.unwrap().h, h);
    let envelope = minted.claims.operation.unwrap();
    assert_eq!(envelope.request_digest, sha256(CALL));
    assert_eq!(envelope.expected_preview.as_ref(), subject.preview.digest());
    assert_eq!(envelope.operation_id, op(6));

    // Even a second ticket identifier with the same signed nonce and H
    // cannot move the approval to a new operation.
    let second = world.approved_ticket(subject.clone(), 0x48);
    let id = second.ticket_id().clone();
    world
        .svc
        .hold_approval_ticket_at(second, T0.plus(Duration::from_secs(10)))
        .unwrap();
    world.write_intent(7, Some(h));
    assert_eq!(
        world.exchange(7, Some(evidence_for(&id, subject))).err(),
        Some(refused(ApprovalRefusal::Ticket(
            ApprovalError::AlreadyRedeemed
        )))
    );
    assert_eq!(world.charged(), before + 1);
}

#[test]
fn approved_writes_require_enforced_preview_and_expire_with_the_ticket() {
    for preview in [
        PreviewBinding::NotSupported,
        PreviewBinding::NotRequired,
        PreviewBinding::Digest {
            digest: sha256(b"preview"),
            enforced_at_commit: false,
        },
    ] {
        let mut world = Approved::new();
        let subject = ApprovalSubject {
            preview,
            ..world.subject()
        };
        let ticket = world.approved_ticket(subject, 0x42);
        world.write_intent(1, Some(*ticket.h()));
        world.svc.hold_approval_ticket(ticket).unwrap();
        let before = world.charged();
        assert_eq!(
            world.exchange(1, None).err(),
            Some(refused(ApprovalRefusal::OtherCall))
        );
        assert_eq!(world.charged(), before);
    }

    let mut world = Approved::new();
    let short = Duration::from_secs(25);
    let expires_at = T0.plus(short);
    let spec = TicketSpec {
        async_ttl: Some(short),
        ..Approved::ticket_spec(
            ApprovalSubject {
                expires_at,
                ..world.subject()
            },
            0x42,
        )
    };
    let ticket = world.approve(
        Ticket::register(
            spec,
            &world.registry_for_approving(),
            &ExclusionContext::default(),
        )
        .unwrap(),
    );
    world.write_intent(1, Some(*ticket.h()));
    world.svc.hold_approval_ticket(ticket).unwrap();
    let minted = world.exchange(1, None).unwrap();
    assert_eq!(minted.claims.exp, expires_at.as_secs());
}

#[test]
fn approval_for_one_scope_cannot_mint_another_granted_scope() {
    // B1 walkthrough, non-payment route: the approval binds
    // {payments:refund}; payments:read is granted to the specialist, so the
    // grant check passes. Both the singleton rule and exact scope binding
    // prohibit substitution. The subset case below isolates exact binding.
    let mut world = Approved::new();
    let subject = world.subject();
    let ticket = world.approved_ticket(subject.clone(), 0x42);
    let h = *ticket.h();
    let ticket_id = ticket.ticket_id().clone();
    world.svc.hold_approval_ticket(ticket).unwrap();
    world.write_intent(1, Some(h));
    let before = world.charged();
    let refused_exchange = world.exchange_scopes(
        1,
        Some(evidence_for(&ticket_id, subject)),
        CALL,
        &["payments:read"],
    );
    assert_eq!(
        refused_exchange.err(),
        Some(refused(ApprovalRefusal::OtherCall))
    );
    assert_eq!(world.charged(), before);
}

#[test]
fn scope_set_mismatch_in_either_direction_is_refused() {
    // Superset: approved {payments:refund}, requested both granted scopes.
    let mut world = Approved::new();
    let subject = world.subject();
    let ticket = world.approved_ticket(subject.clone(), 0x42);
    let h = *ticket.h();
    let ticket_id = ticket.ticket_id().clone();
    world.svc.hold_approval_ticket(ticket).unwrap();
    world.write_intent(1, Some(h));
    let before = world.charged();
    assert_eq!(
        world
            .exchange_scopes(
                1,
                Some(evidence_for(&ticket_id, subject)),
                CALL,
                &["payments:refund", "payments:read"],
            )
            .err(),
        Some(refused(ApprovalRefusal::OtherCall))
    );
    assert_eq!(world.charged(), before);

    // Subset: approved {payments:refund, payments:read}, requested one.
    let mut world = Approved::new();
    let mut subject = world.subject();
    subject.scopes = scopes(&["payments:refund", "payments:read"]);
    let ticket = world.approved_ticket(subject.clone(), 0x42);
    let h = *ticket.h();
    let ticket_id = ticket.ticket_id().clone();
    world.svc.hold_approval_ticket(ticket).unwrap();
    world.write_intent(1, Some(h));
    let before = world.charged();
    assert_eq!(
        world
            .exchange(1, Some(evidence_for(&ticket_id, subject)))
            .err(),
        Some(refused(ApprovalRefusal::OtherCall))
    );
    assert_eq!(world.charged(), before);
}
