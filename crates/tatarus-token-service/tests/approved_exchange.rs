//! Approval binding at the mint (`ADR 0012`, `APR-017`, `APR-036`, `RMP-031`): a call the
//! Engine held for approval is minted for only through `TokenService::exchange_approved`, which
//! redeems the ticket whose `H` the dispatch intent names for that one call, checks the ticket
//! against what the service verified about the call, and writes `H` into the token's `approval`
//! claim and mint record. A ticket for another request, another tenant or another digest spends
//! nothing; a redeemed ticket never pays for a second token.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::collections::BTreeSet;
use std::time::Duration;

use support::approval::{
    Approver, SignedRegistry, UP_UV, build_es256_assertion, payments_backend, relying_party,
    world_agents,
};
use support::wal::{ReceiptWal, engine, intent, op};
use support::{
    Phase1World, T0, cnf_for, edge_peer, name, pod, scopes, service_root, spiffe, tls_peer,
};
use tatarus_approval::{
    ApprovalSubject, ApproverCount, Approvers, AssertionResponse, Ceremony, CodeMode,
    DEFAULT_DISTINCT_PERSON_ACROSS_RULES, EntryCodeKey, HoldingRule, PreviewBinding,
    SINGLE_APPROVER_TTL, TicketProgress, TicketSpec, TicketState, verify_assertion,
};
use tatarus_canon::{Limits, Value, parse, to_canonical_bytes};
use tatarus_core::{
    ActionClass, ActionClasses, Effect, Namespace, ResourceUri, RuleId, Sha256Digest, Subject,
    TicketId, ToolName, UnixMillis, UserHandle,
};
use tatarus_crypto::{Secret, sha256};
use tatarus_net::PeerIdentity;
use tatarus_token_service::{
    ApprovalError, ApprovedCall, ApprovedExchange, ApprovedExchangeError, ExchangeCaller,
    ExchangeRequest, ExclusionContext, IntentRegistration, MintError, MintedToken, RenewalRequest,
    RevocationSet, RootMintRequest, Ticket, TokenService,
};
use tatarus_wal::statement::DispatchIntent;

const IDP: &str = "https://idp.example.com";
const PERSON: &str = "alice";
const RULE: &str = "finance::self";
const REFUND: &str = "refund.create";
const HOUR: Duration = Duration::from_secs(3600);
/// The pin of the tool definition the Engine checked, as the WAL fixture's intents carry it.
const TOOL_PIN: [u8; 32] = [50; 32];

fn finance() -> Namespace {
    Namespace::parse("finance").unwrap()
}

fn tool() -> ToolName {
    ToolName::parse(REFUND).unwrap()
}

fn target() -> ResourceUri {
    ResourceUri::parse("https://payments.internal/mcp").unwrap()
}

fn rule() -> RuleId {
    RuleId::parse(RULE).unwrap()
}

fn at(seconds: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(seconds))
}

/// The canonical bytes of a `tools/call` of `refund.create` with `arguments`, written as JSON.
fn request(arguments: &str) -> Vec<u8> {
    let text = format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{REFUND}","arguments":{arguments}}}}}"#
    );
    to_canonical_bytes(&parse(text.as_bytes(), &Limits::DEFAULT).unwrap())
}

fn arguments(arguments: &str) -> Value {
    parse(arguments.as_bytes(), &Limits::DEFAULT).unwrap()
}

const REFUND_ARGS: &str = r#"{"amount_minor":300000,"currency":"EUR"}"#;
const OTHER_ARGS: &str = r#"{"amount_minor":999999,"currency":"EUR"}"#;

/// A tree of `alice` from the planner to the specialist, over a service whose Registry
/// enrols `alice` as an approver of her own calls.
struct Approved {
    world: Phase1World,
    wal: ReceiptWal,
    svc: TokenService,
    specialist: PeerIdentity,
    root: MintedToken,
    registry: SignedRegistry,
    alice: Approver,
    user: UserHandle,
}

impl Approved {
    fn new() -> Self {
        let world = Phase1World::new();
        let mut svc = world.new_service();
        let user = svc
            .derive_user_handle(&world.km, &finance(), IDP, PERSON)
            .unwrap();
        let alice = Approver::new("person:alice", 0x01);
        let registry = SignedRegistry::load(&world, |mut file| {
            for agent in world_agents() {
                file = file.with_agent(agent);
            }
            file.with_backend(payments_backend())
                .with_approver(alice.entry(Some(user.clone())))
        });
        let wal = ReceiptWal::new(&world);
        let specialist = tls_peer(
            &world.transport_ca,
            &spiffe("finance", "specialist-agent"),
            &pod(2),
        );
        let root = svc
            .mint_root(
                RootMintRequest {
                    sub: Subject::User(user.clone()),
                    session_started_at: Some(T0),
                    session_ends_at: Some(T0.plus(HOUR)),
                    ..service_root(
                        &world,
                        "planner-agent",
                        &pod(1),
                        cnf_for(b"planner"),
                        "specialist-agent",
                        &["a2a:invoke"],
                    )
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
            specialist,
            root,
            registry,
            alice,
            user,
        }
    }

    /// The approval subject of a refund with `args` by this tree, as the Engine computes it:
    /// the actor chain of the token the specialist will hold, nearest first.
    fn subject(&self, args: &str, idempotency_key: Option<&str>) -> ApprovalSubject {
        ApprovalSubject {
            backend: name("payments-mcp"),
            tool: tool(),
            tool_pin: Sha256Digest::from_bytes(TOOL_PIN),
            arguments: arguments(args),
            idempotency_key: idempotency_key.map(str::to_owned),
            target: target(),
            sub: Subject::User(self.user.clone()),
            actor_chain: vec![
                spiffe("finance", "specialist-agent"),
                spiffe("finance", "planner-agent"),
            ],
            txn: self.root.claims.txn.clone(),
            policy_version: "floor:v1+finance:v4".to_owned(),
            holding_rules: BTreeSet::from([rule()]),
            ticket_nonce: [0x5a; 32],
            expires_at: T0.plus(SINGLE_APPROVER_TTL),
            preview: PreviewBinding::NotRequired,
        }
    }

    /// A ticket for `subject`, held by one rule the user approves herself, registered at `T0`.
    fn ticket(&self, subject: ApprovalSubject) -> Ticket {
        let spec = TicketSpec {
            ticket_id: TicketId::from_random([0x42; 16]),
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
            distinct_person_across_rules: DEFAULT_DISTINCT_PERSON_ACROSS_RULES,
        };
        Ticket::register(spec, &self.registry.registry, &ExclusionContext::default()).unwrap()
    }

    /// `alice` approves `ticket` with her credential and the entry code of the day.
    fn approve(&self, ticket: &mut Ticket) {
        let rp = relying_party();
        let (challenge_id, _) = ticket.issue_challenge(&rule(), at(5)).unwrap();
        let entry = self
            .registry
            .registry
            .approver_by_person(&self.alice.person)
            .unwrap();
        let built =
            build_es256_assertion(&rp, &self.alice.key, &challenge_id, ticket.h(), UP_UV, 1);
        let verified = verify_assertion(
            &rp,
            entry,
            &entry.credentials[0],
            0,
            &Ceremony {
                challenge_id,
                h: ticket.h(),
                rule_id: &rule(),
            },
            &AssertionResponse {
                credential_id: self.alice.credential_id.as_str(),
                authenticator_data: &built.auth_data,
                client_data_json: &built.client_data_json,
                signature: &built.signature_der,
            },
        )
        .unwrap();
        let master = Secret::new(&[0x71; 32]);
        let key = EntryCodeKey::derive(&master, ticket.tenant(), ticket.created_utc_day()).unwrap();
        let code = key.code_for(ticket.h());
        let progress = ticket
            .record_assertion(
                verified,
                Some(code.expose()),
                Some(&key),
                &self.registry.registry,
                &ExclusionContext::default(),
                at(10),
            )
            .unwrap();
        assert_eq!(progress, TicketProgress::AllRulesApproved);
        assert_eq!(ticket.state(), &TicketState::Approved);
    }

    /// An approved ticket for a refund with `args`.
    fn approved_ticket(&self, args: &str, idempotency_key: Option<&str>) -> Ticket {
        let mut ticket = self.ticket(self.subject(args, idempotency_key));
        self.approve(&mut ticket);
        ticket
    }

    /// The enforcement point's intent for operation `n`: a refund with `request` whose decision
    /// named the approval `approval_h`, written at `now`.
    fn intent(
        &self,
        n: u8,
        request: &[u8],
        approval_h: Option<Sha256Digest>,
        now: UnixMillis,
    ) -> DispatchIntent {
        DispatchIntent {
            txn: self.root.claims.txn.clone(),
            sub: self.root.claims.sub.clone(),
            actor: self.specialist.spiffe_id().clone(),
            tool: tool(),
            request_digest: sha256(request),
            approval_h,
            ..intent(&engine(), n, now)
        }
    }

    fn register(&mut self, statement: DispatchIntent, now: UnixMillis) {
        let registration = self
            .svc
            .register_durable_intent(&self.wal.attest(statement), now);
        assert!(
            matches!(
                registration,
                Ok(IntentRegistration::Stored | IntentRegistration::AlreadyHeld)
            ),
            "{registration:?}"
        );
    }

    /// The specialist's exchange for operation `n` with `request`, toward `refund.create`.
    fn exchange_request(&self, n: u8, request: &[u8]) -> ExchangeRequest {
        ExchangeRequest {
            subject_token: self.root.compact_jws.clone(),
            caller: ExchangeCaller::Direct(self.specialist.clone()),
            target_backend: name("payments-mcp"),
            target_tool: Some(tool()),
            requested_scopes: scopes(&["payments:refund"]),
            operation_binding: Some((op(n), sha256(request))),
            canonical_request: Some(request.to_vec()),
        }
    }

    fn exchange_approved(
        &mut self,
        req: ExchangeRequest,
        ticket: &mut Ticket,
        now: UnixMillis,
    ) -> Result<ApprovedExchange, Box<ApprovedExchangeError>> {
        self.svc.exchange_approved(
            req,
            ApprovedCall {
                ticket,
                registry: &self.registry.registry,
                exclusions: &ExclusionContext::default(),
            },
            &self.world.roots,
            &RevocationSet::new(),
            now,
        )
    }

    fn exchange(
        &mut self,
        req: ExchangeRequest,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        self.svc
            .exchange(req, &self.world.roots, &RevocationSet::new(), now)
    }
}

#[test]
fn an_approved_call_is_minted_with_the_approval_in_its_token_and_record() {
    let mut t = Approved::new();
    let mut ticket = t.approved_ticket(REFUND_ARGS, None);
    let h = *ticket.h();
    let request = request(REFUND_ARGS);
    let statement = t.intent(1, &request, Some(h), at(20));
    t.register(statement, at(20));

    let req = t.exchange_request(1, &request);
    let minted = t.exchange_approved(req, &mut ticket, at(20)).unwrap();

    assert_eq!(minted.token.claims.approval, Some(h));
    assert_eq!(minted.token.mint_record.approval_h, Some(h));
    assert_eq!(minted.token.mint_record.operation_id, Some(op(1)));
    assert_eq!(minted.approval_use.h, h);
    assert_eq!(minted.approval_use.operation_id, op(1));
    assert_eq!(minted.approval_use.txn, t.root.claims.txn);
    assert_eq!(minted.approval_use.time, at(20));
    assert_eq!(minted.approval_use.ticket_id, *ticket.ticket_id());
    assert_eq!(
        minted
            .approval_use
            .approvers
            .as_slice()
            .iter()
            .map(|a| &a.person)
            .collect::<Vec<_>>(),
        vec![&t.alice.person]
    );
    assert!(matches!(ticket.state(), TicketState::Redeemed { .. }));

    // The token stands for that one call and is not renewed, as a bound token is not.
    let renewed = t.svc.renew(
        RenewalRequest {
            current_token: minted.token.compact_jws.clone(),
            target_backend: name("payments-mcp"),
            caller: edge_peer(&t.world),
        },
        &t.world.roots,
        &RevocationSet::new(),
        at(25),
    );
    assert!(
        matches!(renewed, Err(MintError::OperationBoundTokenNotRenewable)),
        "{renewed:?}"
    );
}

#[test]
fn a_redeemed_approval_pays_for_no_second_token() {
    let mut t = Approved::new();
    let mut ticket = t.approved_ticket(REFUND_ARGS, None);
    let h = *ticket.h();
    let request = request(REFUND_ARGS);
    for n in [1, 2] {
        let statement = t.intent(n, &request, Some(h), at(20));
        t.register(statement, at(20));
    }
    let first = t.exchange_request(1, &request);
    t.exchange_approved(first, &mut ticket, at(20)).unwrap();

    // The same ticket offered for another operation of the same call is refused as redeemed,
    // and nothing more is spent or minted.
    let second = t.exchange_request(2, &request);
    let refused = t
        .exchange_approved(second, &mut ticket, at(21))
        .unwrap_err();
    assert_eq!(
        refused.error,
        MintError::Approval(ApprovalError::AlreadyRedeemed)
    );
    assert_eq!(refused.approval_use, None);
}

#[test]
fn a_call_whose_intent_names_an_approval_is_not_minted_without_it() {
    let mut t = Approved::new();
    let ticket = t.approved_ticket(REFUND_ARGS, None);
    let request = request(REFUND_ARGS);
    let statement = t.intent(1, &request, Some(*ticket.h()), at(20));
    t.register(statement, at(20));

    let req = t.exchange_request(1, &request);
    let refused = t.exchange(req, at(20)).unwrap_err();
    assert_eq!(refused, MintError::ApprovalRequired(op(1)));
    // The ticket was never offered, so it still stands for the call.
    assert_eq!(ticket.state(), &TicketState::Approved);
}

#[test]
fn an_approval_is_not_redeemed_for_a_call_whose_intent_names_none() {
    let mut t = Approved::new();
    let mut ticket = t.approved_ticket(REFUND_ARGS, None);
    let request = request(REFUND_ARGS);
    let statement = t.intent(1, &request, None, at(20));
    t.register(statement, at(20));

    let req = t.exchange_request(1, &request);
    let refused = t.exchange_approved(req, &mut ticket, at(20)).unwrap_err();
    assert_eq!(refused.error, MintError::ApprovalNotNamed(op(1)));
    assert_eq!(refused.approval_use, None);
    assert_eq!(ticket.state(), &TicketState::Approved);

    // Without the approval the call is minted as any bound call is, and carries none.
    let req = t.exchange_request(1, &request);
    let minted = t.exchange(req, at(20)).unwrap();
    assert_eq!(minted.claims.approval, None);
    assert_eq!(minted.mint_record.approval_h, None);
}

#[test]
fn a_ticket_other_than_the_one_the_intent_names_spends_nothing() {
    let mut t = Approved::new();
    let mut ticket = t.approved_ticket(REFUND_ARGS, None);
    let request = request(REFUND_ARGS);
    let other = Sha256Digest::from_bytes([0x99; 32]);
    let statement = t.intent(1, &request, Some(other), at(20));
    t.register(statement, at(20));

    let req = t.exchange_request(1, &request);
    let refused = t.exchange_approved(req, &mut ticket, at(20)).unwrap_err();
    assert_eq!(refused.error, MintError::ApprovalMismatch(op(1)));
    assert_eq!(refused.approval_use, None);
    assert_eq!(ticket.state(), &TicketState::Approved);
}

#[test]
fn a_request_other_than_the_one_approved_spends_nothing_and_the_approved_one_still_mints() {
    let mut t = Approved::new();
    let mut ticket = t.approved_ticket(REFUND_ARGS, None);
    let h = *ticket.h();
    let approved = request(REFUND_ARGS);
    let other = request(OTHER_ARGS);
    // The Engine wrote the other request under the approval's digest: the ticket does not
    // hash to that call, so it is left as it was.
    let statement = t.intent(1, &other, Some(h), at(20));
    t.register(statement, at(20));
    let req = t.exchange_request(1, &other);
    let refused = t.exchange_approved(req, &mut ticket, at(20)).unwrap_err();
    assert_eq!(refused.error, MintError::ApprovalMismatch(op(1)));
    assert_eq!(refused.approval_use, None);
    assert_eq!(ticket.state(), &TicketState::Approved);

    let statement = t.intent(2, &approved, Some(h), at(21));
    t.register(statement, at(21));
    let req = t.exchange_request(2, &approved);
    let minted = t.exchange_approved(req, &mut ticket, at(21)).unwrap();
    assert_eq!(minted.token.claims.approval, Some(h));
}

#[test]
fn the_idempotency_key_the_approvers_saw_is_the_one_the_intent_recorded() {
    let mut t = Approved::new();
    let mut ticket = t.approved_ticket(REFUND_ARGS, Some("idem-001"));
    let h = *ticket.h();
    let request = request(REFUND_ARGS);

    // The intent records no key: not the call the approvers saw.
    let statement = t.intent(1, &request, Some(h), at(20));
    t.register(statement, at(20));
    let req = t.exchange_request(1, &request);
    let refused = t.exchange_approved(req, &mut ticket, at(20)).unwrap_err();
    assert_eq!(refused.error, MintError::ApprovalMismatch(op(1)));
    assert_eq!(ticket.state(), &TicketState::Approved);

    // The intent records the digest of the key the approvers saw.
    let statement = DispatchIntent {
        idempotency_key_digest: Some(sha256(b"idem-001")),
        ..t.intent(2, &request, Some(h), at(21))
    };
    t.register(statement, at(21));
    let req = t.exchange_request(2, &request);
    let minted = t.exchange_approved(req, &mut ticket, at(21)).unwrap();
    assert_eq!(minted.token.claims.approval, Some(h));
}

#[test]
fn a_ticket_of_another_tenant_spends_nothing() {
    let mut t = Approved::new();
    let subject = t.subject(REFUND_ARGS, None);
    let spec_tenant = Namespace::parse("treasury").unwrap();
    let mut ticket = {
        let spec = TicketSpec {
            ticket_id: TicketId::from_random([0x43; 16]),
            tenant: spec_tenant,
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
            distinct_person_across_rules: DEFAULT_DISTINCT_PERSON_ACROSS_RULES,
        };
        Ticket::register(spec, &t.registry.registry, &ExclusionContext::default()).unwrap()
    };
    t.approve(&mut ticket);
    let request = request(REFUND_ARGS);
    let statement = t.intent(1, &request, Some(*ticket.h()), at(20));
    t.register(statement, at(20));

    let req = t.exchange_request(1, &request);
    let refused = t.exchange_approved(req, &mut ticket, at(20)).unwrap_err();
    assert_eq!(refused.error, MintError::ApprovalMismatch(op(1)));
    assert_eq!(ticket.state(), &TicketState::Approved);
}

#[test]
fn an_approval_is_redeemed_only_under_an_operation_binding() {
    let mut t = Approved::new();
    let mut ticket = t.approved_ticket(REFUND_ARGS, None);
    let req = ExchangeRequest {
        operation_binding: None,
        canonical_request: None,
        ..t.exchange_request(1, &request(REFUND_ARGS))
    };
    let refused = t.exchange_approved(req, &mut ticket, at(20)).unwrap_err();
    assert!(
        matches!(refused.error, MintError::InvalidParameter(_)),
        "{refused:?}"
    );
    assert_eq!(refused.approval_use, None);
    assert_eq!(ticket.state(), &TicketState::Approved);
}

#[test]
fn an_approval_is_spent_when_the_mint_fails_after_it_was_redeemed() {
    let mut t = Approved::new();
    let request = request(REFUND_ARGS);
    // Two tickets for the one request, with the same nonce: the same `H`. The Engine wrote one
    // intent naming it.
    let mut first = t.approved_ticket(REFUND_ARGS, None);
    let mut second = t.approved_ticket(REFUND_ARGS, None);
    let h = *first.h();
    assert_eq!(second.h(), &h);
    let statement = t.intent(1, &request, Some(h), at(20));
    t.register(statement, at(20));

    let req = t.exchange_request(1, &request);
    t.exchange_approved(req, &mut first, at(20)).unwrap();

    // The operation already has its token, which the store says after the second ticket was
    // redeemed: nothing is minted, and the approval is spent, with its use to write.
    let req = t.exchange_request(1, &request);
    let refused = t.exchange_approved(req, &mut second, at(21)).unwrap_err();
    assert_eq!(refused.error, MintError::OperationAlreadyMinted(op(1)));
    let spent = refused.approval_use.expect("the redeemed approval's use");
    assert_eq!(spent.h, h);
    assert_eq!(spent.operation_id, op(1));
    assert!(matches!(second.state(), TicketState::Redeemed { .. }));
}
