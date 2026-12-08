//! End-to-end and adversarial tests for single-use approval tickets, Cedar policy holds, Registry eligibility, and WAL statements.
#![cfg(test)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde_json::json;
use tatarus_approval::{
    ApprovalError, ApproverCount, AssertionResponse, CHALLENGE_TTL, Ceremony, CodeMode,
    EntryCodeKey, ExclusionContext, HoldingRule, MAX_ASYNC_TTL, PauseSignal, PreviewBinding,
    ProtocolSurface, RetryCaller, Ticket, TicketProgress, TicketState, VoidReason,
    check_on_duty_availability, pause_signal_for_ticket, verify_assertion,
};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, GroupName,
    JSONRPC_REFUSAL, JSONRPC_URL_ELICITATION_REQUIRED, KeyCustody, Namespace, OperationId,
    PersonId, Reason, ScopeName, SpiffeId, Subject, TaintFlags, TaintView, ToolName, TrustDomain,
    TrustTier, Txn,
};
use tatarus_crypto::{Secret, SigningKey, sha256};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, CallContext, Decision,
    DecisionInput, PlatformFloor, PolicyAction, PolicySchema, PolicyStore, Principal, TeamPolicy,
    Tool, VerifiedApprovals, evaluate,
};
use tatarus_wal::Statement;

use crate::common::{HOUR, ORIGIN, T0, TestWorld, build_es256_assertion, group_hold, self_hold};

const UP_UV: u8 = 0x01 | 0x04;

fn verify_for_person(
    world: &TestWorld,
    person_id: &str,
    cred_idx: usize,
    signing_key: &SigningKey,
    ticket: &mut Ticket,
    rule_id: &tatarus_core::RuleId,
    at: tatarus_core::UnixMillis,
) -> tatarus_approval::VerifiedAssertion {
    let (challenge_id, _) = ticket.issue_challenge(at).unwrap();
    verify_with_challenge(
        world,
        person_id,
        cred_idx,
        signing_key,
        ticket.h(),
        challenge_id,
        rule_id,
    )
}

fn verify_with_challenge(
    world: &TestWorld,
    person_id: &str,
    cred_idx: usize,
    signing_key: &SigningKey,
    h: &tatarus_core::Sha256Digest,
    challenge_id: tatarus_approval::ChallengeId,
    rule_id: &tatarus_core::RuleId,
) -> tatarus_approval::VerifiedAssertion {
    let entry = world
        .registry
        .approver_by_person(&PersonId::parse(person_id).unwrap())
        .unwrap();
    let cred = &entry.credentials[cred_idx];
    let built = build_es256_assertion(&world.rp, signing_key, &challenge_id, h, UP_UV, 1);
    let ceremony = Ceremony {
        challenge_id,
        h,
        rule_id,
    };
    verify_assertion(
        &world.rp,
        entry,
        cred,
        0,
        &ceremony,
        &AssertionResponse {
            credential_id: cred.credential_id.as_str(),
            authenticator_data: &built.auth_data,
            client_data_json: &built.client_data_json,
            signature: &built.signature_der,
        },
    )
    .unwrap()
}

#[test]
fn end_to_end_cedar_hold_to_two_person_webauthn_approval_permit_and_single_use_wal_record() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let master = Secret::new(&[0x44; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();

    // 1. Load real Cedar platform floor and finance team policy with a 2-approver hold.
    let schema = PolicySchema::parse(
        &BASE_SCHEMA
            .replace("input: {},", "input: { amount_minor?: Long },")
            .replace("arg_zones: {},", "arg_zones: { amount_minor?: Long },"),
    )
    .unwrap();
    let floor_src = r#"
        @id("forbid-eval-custody-high-impact")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.high_impact && context.key_custody == "evaluation" };
    "#;
    let team_src = r#"
        @id("allow-transfer")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.backend == "ledger" && resource.name == "transfer_funds" };

        @id("wire-over-100k")
        @effect("require_approval")
        @approvers("group:finance-approvers")
        @rota("finance-oncall")
        @approver_count("2")
        @code_mode("entry")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
            if context.input has amount_minor
            then context.input.amount_minor > 100000
            else true
        }
        unless { context.approved_rules.contains("finance::wire-over-100k") };
    "#;
    let floor = PlatformFloor::load(&BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema: &schema,
        policies: floor_src,
    })
    .unwrap();
    let team = TeamPolicy::load(
        Namespace::parse("finance").unwrap(),
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(4),
            schema: &schema,
            policies: team_src,
        },
    )
    .unwrap();
    let store =
        PolicyStore::new(TrustDomain::parse("eval.example").unwrap(), floor, [team]).unwrap();

    let actor_spiffe = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap();
    let mut decision_input = DecisionInput {
        principal: Principal {
            id: actor_spiffe.clone(),
            entry: BackendName::parse("reconciler").unwrap(),
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L4,
        },
        action: PolicyAction::ToolsCall,
        resource: Tool {
            namespace: Namespace::parse("finance").unwrap(),
            backend: BackendName::parse("ledger").unwrap(),
            name: ToolName::parse("transfer_funds").unwrap(),
            classes: ActionClasses::try_from(vec![ActionClass::FinancialTransaction]).unwrap(),
            effect: Effect::Destructive,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        },
        context: CallContext {
            sub: Subject::User(world.requester_user.clone()),
            scope: BTreeSet::from([ScopeName::parse("ledger:transfer").unwrap()]),
            tree: TaintView::Known(TaintFlags::CLEAN),
            input: json!({ "amount_minor": 250_000 }),
            arg_zones: json!({ "amount_minor": 2 }),
            record_in_task_scope: true,
            mode: EnforcementMode::Gateway,
            high_assurance: true,
            hops_left: 2,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
        },
    };

    // 2. First evaluation returns RequireApproval with the two-person group hold.
    let Decision::RequireApproval(holds) = evaluate(&store, &decision_input) else {
        panic!("expected RequireApproval");
    };
    let holding_rules: Vec<HoldingRule> = holds.iter().map(HoldingRule::from).collect();
    assert_eq!(holding_rules.len(), 1);
    let rule_id = holding_rules[0].rule.clone();
    assert_eq!(rule_id.as_str(), "finance::wire-over-100k");

    // 3. Register ticket from Cedar's Hold.
    let spec = world.default_spec(holding_rules);
    let recomputed_copy = spec.subject.clone();
    let mut ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    assert_eq!(ticket.code_mode(), CodeMode::Entry);

    // 4. First approver (Alice) signs 5s after loading the page -> StillPending(1) doesn't apply;
    //    this single rule needs 2 distinct people, so 1 rule remains unsatisfied.
    let code = entry_key.code_for(ticket.h());
    let alice_va = verify_for_person(
        &world,
        "person:alice",
        0,
        &world.keys.alice_primary,
        &mut ticket,
        &rule_id,
        T0,
    );
    let p1 = ticket
        .record_assertion(
            alice_va,
            Some(code.expose()),
            Some(&entry_key),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap();
    assert_eq!(
        p1,
        TicketProgress::StillPending {
            unsatisfied_rules: 1
        }
    );
    assert_eq!(ticket.state(), &TicketState::Pending);
    assert!(!ticket.fast_decision_flagged());

    // Alice trying to satisfy the 2nd slot using her SECONDARY hardware credential must be rejected!
    let alice_va2 = verify_for_person(
        &world,
        "person:alice",
        1,
        &world.keys.alice_secondary,
        &mut ticket,
        &rule_id,
        T0.plus(Duration::from_secs(6)),
    );
    assert_eq!(
        ticket.record_assertion(
            alice_va2,
            Some(code.expose()),
            Some(&entry_key),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(10)),
        ),
        Err(ApprovalError::DuplicateApproverForRule)
    );

    // 5. Second distinct approver (Bob) signs -> ticket reaches Approved!
    let bob_va = verify_for_person(
        &world,
        "person:bob",
        0,
        &world.keys.bob,
        &mut ticket,
        &rule_id,
        T0.plus(Duration::from_secs(12)),
    );
    let p2 = ticket
        .record_assertion(
            bob_va,
            Some(code.expose()),
            Some(&entry_key),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(20)),
        )
        .unwrap();
    assert_eq!(p2, TicketProgress::AllRulesApproved);
    assert_eq!(ticket.state(), &TicketState::Approved);

    // 6. Engine retry verifies ticket, recomputing H, and feeds VerifiedApprovals back into Cedar.
    let verified_for_policy = ticket
        .verify_for_engine(
            &recomputed_copy,
            RetryCaller {
                sub: &Subject::User(world.requester_user.clone()),
                actor: &actor_spiffe,
                txn: &Txn::from_random([0xab; 16]),
            },
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(25)),
        )
        .unwrap();
    decision_input.context.approved_rules = verified_for_policy;
    let Decision::Allow(permit) = evaluate(&store, &decision_input) else {
        panic!("expected Allow after verified approvals");
    };
    assert!(permit.covers(&decision_input));

    // 7. Token Service redeems ticket ONCE, producing a canonical WAL ApprovalUse statement.
    let op_id = OperationId::from_random([0x99; 16]);
    let redemption = ticket
        .redeem_at_mint(
            &recomputed_copy,
            op_id.clone(),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(26)),
        )
        .unwrap();
    assert_eq!(&redemption.h, ticket.h());
    assert_eq!(redemption.approval_use.approvers.as_slice().len(), 2);

    let wal_stmt = Statement::ApprovalUse(redemption.approval_use);
    assert!(wal_stmt.is_high_impact());
    let wal_bytes = wal_stmt.canonical_payload().unwrap();
    let decoded = Statement::parse(wal_stmt.kind(), &wal_bytes).unwrap();
    assert_eq!(decoded, wal_stmt);

    // 8. Second redemption attempt MUST fail closed (eliminates replay vulnerability!).
    let second_op = OperationId::from_random([0xaa; 16]);
    let replay_err = ticket
        .redeem_at_mint(
            &recomputed_copy,
            second_op,
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(27)),
        )
        .unwrap_err();
    assert_eq!(replay_err, ApprovalError::AlreadyRedeemed);
    assert_eq!(replay_err.reason(), Reason::ApprovalVoid);
}

#[test]
fn challenge_single_use_and_five_minute_boundary_are_enforced() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let hold = self_hold("finance::own_confirm", CodeMode::Compare);
    let rule_id = hold.rule.clone();
    let mut spec = world.default_spec(vec![hold]);
    spec.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    spec.effect = Effect::Additive;
    let mut ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    assert_eq!(ticket.code_mode(), CodeMode::Compare);

    // Challenge expired by 1 ms (`5m + 1ms`) is rejected.
    let (ch_expired, _) = ticket.issue_challenge(T0).unwrap();
    let va_late = verify_with_challenge(
        &world,
        "person:requester",
        0,
        &world.keys.requester,
        ticket.h(),
        ch_expired,
        &rule_id,
    );
    assert_eq!(
        ticket.record_assertion(
            va_late,
            None,
            None,
            &world.registry,
            &exclusions,
            T0.plus(CHALLENGE_TTL).plus(Duration::from_millis(1)),
        ),
        Err(ApprovalError::ChallengeInvalid)
    );

    // Exact 5m boundary succeeds, and fast-decision flag is checked separately below.
    let (ch_exact, _) = ticket.issue_challenge(T0).unwrap();
    let va_exact = verify_with_challenge(
        &world,
        "person:requester",
        0,
        &world.keys.requester,
        ticket.h(),
        ch_exact,
        &rule_id,
    );
    assert_eq!(
        ticket
            .record_assertion(
                va_exact.clone(),
                None,
                None,
                &world.registry,
                &exclusions,
                T0.plus(CHALLENGE_TTL),
            )
            .unwrap(),
        TicketProgress::AllRulesApproved
    );
    // Replaying the same challenge on a multi-rule ticket fails: verify on a 2-rule ticket!
    let mut spec2 = world.default_spec(vec![
        self_hold("finance::r1", CodeMode::Compare),
        self_hold("finance::r2", CodeMode::Compare),
    ]);
    spec2.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    spec2.effect = Effect::Additive;
    let mut t2 = Ticket::register(spec2, &world.registry, &exclusions).unwrap();
    assert!(matches!(
        t2.issue_challenge(T0),
        Err(ApprovalError::Invalid(_))
    ));
    let r1 = tatarus_core::RuleId::parse("finance::r1").unwrap();
    let r2 = tatarus_core::RuleId::parse("finance::r2").unwrap();
    let (ch_once, _) = t2.issue_challenge_for_rule(&r1, T0).unwrap();
    assert_eq!(t2.challenge_rule(&ch_once), Some(&r1));
    let va_r1 = verify_with_challenge(
        &world,
        "person:requester",
        0,
        &world.keys.requester,
        t2.h(),
        ch_once,
        &r1,
    );
    // Fast decision (< 3s) sets fast_decision_flagged!
    assert_eq!(
        t2.record_assertion(
            va_r1,
            None,
            None,
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_millis(500)),
        )
        .unwrap(),
        TicketProgress::StillPending {
            unsatisfied_rules: 1
        }
    );
    assert!(t2.fast_decision_flagged());

    // Attempting to reuse `ch_once` for rule `r2` fails closed (`ChallengeInvalid`).
    let va_r2_reused = verify_with_challenge(
        &world,
        "person:requester",
        0,
        &world.keys.requester,
        t2.h(),
        ch_once,
        &r2,
    );
    assert_eq!(
        t2.record_assertion(
            va_r2_reused,
            None,
            None,
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(5)),
        ),
        Err(ApprovalError::ChallengeInvalid)
    );
}

#[test]
fn separation_of_duties_linked_trees_rota_availability_and_wrong_code_voiding() {
    let world = TestWorld::new();
    let master = Secret::new(&[0x88; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();

    // 1. Workload service `sub` cannot register a `SelfUser` hold (`APR-090`).
    let mut service_spec = world.default_spec(vec![self_hold("finance::self", CodeMode::Entry)]);
    service_spec.subject.sub =
        Subject::Service(SpiffeId::parse("spiffe://eval.example/ns/finance/sa/cron").unwrap());
    assert_eq!(
        Ticket::register(service_spec, &world.registry, &ExclusionContext::default()),
        Err(ApprovalError::WorkloadCannotSelfApprove)
    );

    // 2. Unregistered actor in chain is refused (`UnknownActorInChain`).
    let mut unknown_actor_spec = world.default_spec(vec![group_hold(
        "finance::grp",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    )]);
    unknown_actor_spec.subject.actor_chain =
        vec![SpiffeId::parse("spiffe://eval.example/ns/finance/sa/shadow-bot").unwrap()];
    assert_eq!(
        Ticket::register(
            unknown_actor_spec,
            &world.registry,
            &ExclusionContext::default()
        ),
        Err(ApprovalError::UnknownActorInChain)
    );

    // 3. Rota availability excludes ineligible approvers (`APR-115`, `APR-116`):
    //    At `T0 + 18h`, ONLY `person:owner-reconciler` is on shift in `finance-oncall`.
    //    Because `reconciler` is in `actor_chain`, its owner is excluded -> `ApproverUnavailable`!
    let hold_one = group_hold(
        "finance::grp",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    );
    let late_time = T0.plus(HOUR.saturating_mul(18));
    let late_subject =
        world.sample_subject(&["finance::grp"], late_time.plus(Duration::from_secs(900)));
    assert_eq!(
        check_on_duty_availability(
            &world.registry,
            std::slice::from_ref(&hold_one),
            &late_subject,
            &ExclusionContext::default(),
            late_time,
        ),
        Err(ApprovalError::ApproverUnavailable)
    );
    assert_eq!(
        ApprovalError::ApproverUnavailable.reason(),
        Reason::ApproverUnavailable
    );

    // 4. Transitive linked-tree `sub` AND linked-tree agent owner are excluded (`APR-091..093`).
    let exclusions = ExclusionContext {
        linked_subjects: BTreeSet::from([world.linked_user_handle.clone()]),
        linked_actor_chains: vec![
            SpiffeId::parse("spiffe://eval.example/ns/finance/sa/linked-worker").unwrap(),
        ],
        ..ExclusionContext::default()
    };
    let rule_id = hold_one.rule.clone();
    let mut ticket = Ticket::register(
        world.default_spec(vec![hold_one]),
        &world.registry,
        &exclusions,
    )
    .unwrap();

    for (ineligible_person, key) in [
        ("person:requester", &world.keys.requester),
        ("person:owner-reconciler", &world.keys.owner_reconciler),
        ("person:linked-user", &world.keys.linked_user),
        ("person:owner-linked", &world.keys.owner_linked),
    ] {
        let va = verify_for_person(&world, ineligible_person, 0, key, &mut ticket, &rule_id, T0);
        let err = ticket
            .record_assertion(
                va,
                Some("00000000"), // wrong code, yet must NOT increment wrong_code_attempts!
                Some(&entry_key),
                &world.registry,
                &exclusions,
                T0.plus(Duration::from_secs(4)),
            )
            .unwrap_err();
        assert!(
            matches!(err, ApprovalError::NotEligible(_)),
            "{ineligible_person} should be rejected as NotEligible, got {err:?}"
        );
        assert_eq!(
            ticket.wrong_code_attempts(),
            0,
            "ineligible outsiders must not burn wrong-code budget"
        );
    }

    // 5. Three wrong entry codes by an eligible approver void the ticket (`VoidReason::TooManyWrongCodes`).
    for attempt in 1_u64..=2 {
        let va = verify_for_person(
            &world,
            "person:alice",
            0,
            &world.keys.alice_primary,
            &mut ticket,
            &rule_id,
            T0.plus(Duration::from_secs(attempt.saturating_mul(5))),
        );
        assert_eq!(
            ticket.record_assertion(
                va,
                Some("ZZZZZZZZ"),
                Some(&entry_key),
                &world.registry,
                &exclusions,
                T0.plus(Duration::from_secs(
                    attempt.saturating_mul(5).saturating_add(4)
                )),
            ),
            Err(ApprovalError::EntryCodeInvalid)
        );
        assert_eq!(ticket.wrong_code_attempts(), u8::try_from(attempt).unwrap());
    }
    let va3 = verify_for_person(
        &world,
        "person:alice",
        0,
        &world.keys.alice_primary,
        &mut ticket,
        &rule_id,
        T0.plus(Duration::from_secs(20)),
    );
    assert_eq!(
        ticket.record_assertion(
            va3,
            Some("ZZZZZZZZ"),
            Some(&entry_key),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(25)),
        ),
        Err(ApprovalError::Void(VoidReason::TooManyWrongCodes))
    );
    assert_eq!(
        ticket.state(),
        &TicketState::Void(VoidReason::TooManyWrongCodes)
    );
}

#[test]
fn mid_flight_group_removal_deactivation_preview_drift_and_pause_signals() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let master = Secret::new(&[0x99; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();

    let hold = group_hold(
        "finance::grp",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    );
    let rule_id = hold.rule.clone();
    let spec = world.default_spec(vec![hold]);
    let recomputed = spec.subject.clone();
    let mut ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();

    // Pause signal for group hold NEVER exposes an approval link (`APR-057`, `APR-060`).
    for surface in [
        ProtocolSurface::Mcp2026_07_28,
        ProtocolSurface::Mcp2025_11_25,
        ProtocolSurface::LegacyMcpOrA2a,
    ] {
        let sig = pause_signal_for_ticket(&ticket, surface, ORIGIN, 5_000).unwrap();
        assert!(matches!(
            sig,
            PauseSignal::GroupPending {
                jsonrpc_code: JSONRPC_REFUSAL,
                reason: Reason::ApprovalPendingGroup,
                poll_after_ms: 5_000,
                ..
            }
        ));
    }

    // Pause signals for SelfUser holds across the three protocol surfaces (`APR-055`, `APR-056`, `APR-059`).
    let mut self_spec = world.default_spec(vec![self_hold("finance::self", CodeMode::Entry)]);
    self_spec.async_ttl = Some(MAX_ASYNC_TTL);
    self_spec.subject.expires_at = T0.plus(MAX_ASYNC_TTL);
    let self_ticket = Ticket::register(self_spec, &world.registry, &exclusions).unwrap();
    assert!(matches!(
        pause_signal_for_ticket(&self_ticket, ProtocolSurface::Mcp2026_07_28, ORIGIN, 5_000)
            .unwrap(),
        PauseSignal::McpInputRequiredUrlElicitation { .. }
    ));
    assert!(matches!(
        pause_signal_for_ticket(&self_ticket, ProtocolSurface::Mcp2025_11_25, ORIGIN, 5_000)
            .unwrap(),
        PauseSignal::McpUrlElicitationError {
            jsonrpc_code: JSONRPC_URL_ELICITATION_REQUIRED,
            ..
        }
    ));
    assert!(matches!(
        pause_signal_for_ticket(&self_ticket, ProtocolSurface::LegacyMcpOrA2a, ORIGIN, 5_000)
            .unwrap(),
        PauseSignal::RefusalWithLink {
            reason: Reason::ApprovalRequired,
            ..
        }
    ));

    // Alice approves the group ticket -> `Approved`.
    let code = entry_key.code_for(ticket.h());
    let alice_va = verify_for_person(
        &world,
        "person:alice",
        0,
        &world.keys.alice_primary,
        &mut ticket,
        &rule_id,
        T0,
    );
    ticket
        .record_assertion(
            alice_va,
            Some(code.expose()),
            Some(&entry_key),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap();
    assert_eq!(ticket.state(), &TicketState::Approved);

    // Live IdP removes Alice from `finance-approvers` BEFORE mint (`APR-095`):
    // `redeem_at_mint` withdraws Alice's approval and reverts ticket to `Pending`!
    let mut live_groups = BTreeMap::new();
    live_groups.insert(
        GroupName::parse("finance-approvers").unwrap(),
        BTreeSet::from([PersonId::parse("person:bob").unwrap()]),
    );
    let updated_exclusions = ExclusionContext {
        live_group_members: Some(live_groups),
        ..ExclusionContext::default()
    };
    assert_eq!(
        ticket.redeem_at_mint(
            &recomputed,
            OperationId::from_random([0x01; 16]),
            &world.registry,
            &updated_exclusions,
            T0.plus(Duration::from_secs(10)),
        ),
        Err(ApprovalError::NotApproved)
    );
    assert_eq!(ticket.state(), &TicketState::Pending);

    // Bob now approves -> `Approved` again; then preview drifts on retry (`APR-035`) -> `Void(PreviewChanged)`!
    let bob_va = verify_for_person(
        &world,
        "person:bob",
        0,
        &world.keys.bob,
        &mut ticket,
        &rule_id,
        T0.plus(Duration::from_secs(12)),
    );
    ticket
        .record_assertion(
            bob_va,
            Some(code.expose()),
            Some(&entry_key),
            &world.registry,
            &updated_exclusions,
            T0.plus(Duration::from_secs(18)),
        )
        .unwrap();
    assert_eq!(ticket.state(), &TicketState::Approved);

    let mut drifted_preview = recomputed;
    drifted_preview.preview = PreviewBinding::Digest {
        digest: sha256(b"modified-database-row-version-2"),
        enforced_at_commit: true,
    };
    assert_eq!(
        ticket.verify_for_engine(
            &drifted_preview,
            RetryCaller {
                sub: &Subject::User(world.requester_user.clone()),
                actor: &SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap(),
                txn: &Txn::from_random([0xab; 16]),
            },
            &world.registry,
            &updated_exclusions,
            T0.plus(Duration::from_secs(20)),
        ),
        Err(ApprovalError::Void(VoidReason::PreviewChanged))
    );
    assert_eq!(
        ticket.state(),
        &TicketState::Void(VoidReason::PreviewChanged)
    );

    // Deactivating a SelfUser approver voids their unredeemed ticket (`APR-097`).
    let mut self_t2 = Ticket::register(
        world.default_spec(vec![self_hold("finance::s", CodeMode::Entry)]),
        &world.registry,
        &exclusions,
    )
    .unwrap();
    self_t2.deactivate_person(
        &PersonId::parse("person:requester").unwrap(),
        &world.registry,
    );
    assert_eq!(
        self_t2.state(),
        &TicketState::Void(VoidReason::ApproverDeactivated)
    );
}

#[test]
fn group_hold_fails_closed_when_approver_lacks_user_handle_cc_swarm_026() {
    use tatarus_crypto::{SignatureAlgorithm, b64url_encode};
    use tatarus_registry::{ApproverEntry, Credential, CredentialId, RotaSchedule};

    let world = TestWorld::new();
    let no_handle_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let no_handle_person = PersonId::parse("person:no-handle-frank").unwrap();
    let reg = world.rebuild_registry(|file| {
        file.approvers.push(ApproverEntry {
            person: no_handle_person.clone(),
            user: None,
            credentials: vec![Credential {
                credential_id: CredentialId::parse(&b64url_encode(&[0x55; 16])).unwrap(),
                public_key: no_handle_key.public_key(),
                rp_id: crate::common::RP_ID.to_owned(),
                enrolled_at: T0,
            }],
            revoked: false,
        });
        file.groups
            .iter_mut()
            .find(|g| g.name.as_str() == "finance-approvers")
            .unwrap()
            .members
            .push(no_handle_person.clone());
        // Make a dedicated rota where ONLY the user:None approver is on duty.
        file.rotas.push(tatarus_registry::RotaEntry {
            name: GroupName::parse("no-handle-oncall").unwrap(),
            schedule: RotaSchedule::AlwaysOn(vec![no_handle_person.clone()]),
        });
    });

    let exclusions = ExclusionContext::default();
    let master = Secret::new(&[0x61; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();

    // 1. On-duty check MUST NOT count a user:None approver for a Subject::User call.
    let no_handle_hold = group_hold(
        "finance::only_no_handle",
        "finance-approvers",
        "no-handle-oncall",
        ApproverCount::One,
    );
    let user_subj = world.sample_subject(
        &["finance::only_no_handle"],
        T0.plus(Duration::from_secs(900)),
    );
    assert_eq!(
        check_on_duty_availability(
            &reg,
            std::slice::from_ref(&no_handle_hold),
            &user_subj,
            &exclusions,
            T0,
        ),
        Err(ApprovalError::ApproverUnavailable)
    );

    // 2. Submitting an assertion from the user:None approver on a Subject::User call
    //    fails closed as NotEligible.
    let hold = group_hold(
        "finance::grp",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    );
    let rule_id = hold.rule.clone();
    let mut ticket = Ticket::register(world.default_spec(vec![hold]), &reg, &exclusions).unwrap();
    let (ch, _) = ticket.issue_challenge(T0).unwrap();
    let frank_entry = reg.approver_by_person(&no_handle_person).unwrap();
    let frank_cred = &frank_entry.credentials[0];
    let built = build_es256_assertion(&world.rp, &no_handle_key, &ch, ticket.h(), UP_UV, 1);
    let va = verify_assertion(
        &world.rp,
        frank_entry,
        frank_cred,
        0,
        &Ceremony {
            challenge_id: ch,
            h: ticket.h(),
            rule_id: &rule_id,
        },
        &AssertionResponse {
            credential_id: frank_cred.credential_id.as_str(),
            authenticator_data: &built.auth_data,
            client_data_json: &built.client_data_json,
            signature: &built.signature_der,
        },
    )
    .unwrap();
    let code = entry_key.code_for(ticket.h());
    let err = ticket
        .record_assertion(
            va,
            Some(code.expose()),
            Some(&entry_key),
            &reg,
            &exclusions,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap_err();
    assert!(matches!(err, ApprovalError::NotEligible(_)));
    assert_eq!(ticket.state(), &TicketState::Pending);

    // 3. Even on a Subject::Service call, if linked_subjects is non-empty, user:None fails closed.
    let mut svc_spec = world.default_spec(vec![no_handle_hold]);
    svc_spec.subject.sub =
        Subject::Service(SpiffeId::parse("spiffe://eval.example/ns/finance/sa/cron").unwrap());
    let linked_excl = ExclusionContext {
        linked_subjects: BTreeSet::from([world.linked_user_handle.clone()]),
        ..ExclusionContext::default()
    };
    assert_eq!(
        Ticket::register(svc_spec, &reg, &linked_excl),
        Err(ApprovalError::ApproverUnavailable)
    );
}

#[test]
fn mint_time_recheck_withdraws_approval_when_signing_credential_is_removed_cca_032() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let master = Secret::new(&[0x62; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();

    let hold = group_hold(
        "finance::grp",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    );
    let rule_id = hold.rule.clone();
    let spec = world.default_spec(vec![hold]);
    let recomputed = spec.subject.clone();
    let mut ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    let code = entry_key.code_for(ticket.h());

    // Alice signs with her PRIMARY credential (index 0) -> Ticket reaches Approved.
    let alice_va = verify_for_person(
        &world,
        "person:alice",
        0,
        &world.keys.alice_primary,
        &mut ticket,
        &rule_id,
        T0,
    );
    let primary_cred_id = alice_va.credential_id().clone();
    assert_eq!(
        ticket
            .record_assertion(
                alice_va,
                Some(code.expose()),
                Some(&entry_key),
                &world.registry,
                &exclusions,
                T0.plus(Duration::from_secs(5)),
            )
            .unwrap(),
        TicketProgress::AllRulesApproved
    );
    assert_eq!(ticket.state(), &TicketState::Approved);

    // Operator removes Alice's compromised primary credential from Registry while
    // keeping Alice unrevoked with her secondary credential.
    let rotated_registry = world.rebuild_registry(|file| {
        let alice = file
            .approvers
            .iter_mut()
            .find(|a| a.person.as_str() == "person:alice")
            .unwrap();
        assert!(!alice.revoked);
        alice
            .credentials
            .retain(|c| c.credential_id != primary_cred_id);
        assert_eq!(alice.credentials.len(), 1);
    });

    // At mint redemption, the removed credential MUST be rejected and ticket reverted to Pending!
    let err = ticket
        .redeem_at_mint(
            &recomputed,
            OperationId::from_random([0x32; 16]),
            &rotated_registry,
            &exclusions,
            T0.plus(Duration::from_secs(10)),
        )
        .unwrap_err();
    assert_eq!(err, ApprovalError::NotApproved);
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn multi_rule_ticket_binds_challenges_to_rules_and_rejects_same_person_across_rules_cca_033() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let master = Secret::new(&[0x63; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();

    // Enroll Alice in BOTH `finance-approvers` and `audit-leads`.
    let reg = world.rebuild_registry(|file| {
        file.groups
            .iter_mut()
            .find(|g| g.name.as_str() == "audit-leads")
            .unwrap()
            .members
            .push(PersonId::parse("person:alice").unwrap());
    });

    let hold_fin = group_hold(
        "finance::rule_fin",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    );
    let hold_audit = group_hold(
        "finance::rule_audit",
        "audit-leads",
        "audit-oncall",
        ApproverCount::One,
    );
    let r_fin = hold_fin.rule.clone();
    let r_audit = hold_audit.rule.clone();

    let mut ticket = Ticket::register(
        world.default_spec(vec![hold_fin, hold_audit]),
        &reg,
        &exclusions,
    )
    .unwrap();
    assert!(ticket.distinct_approvers_across_rules());
    let code = entry_key.code_for(ticket.h());

    // 1. Challenge issued for rule_fin MUST fail when presented for rule_audit!
    let (ch_fin, _) = ticket.issue_challenge_for_rule(&r_fin, T0).unwrap();
    assert_eq!(ticket.challenge_rule(&ch_fin), Some(&r_fin));
    let wrong_rule_va = verify_with_challenge(
        &world,
        "person:alice",
        0,
        &world.keys.alice_primary,
        ticket.h(),
        ch_fin,
        &r_audit,
    );
    assert_eq!(
        ticket.record_assertion(
            wrong_rule_va,
            Some(code.expose()),
            Some(&entry_key),
            &reg,
            &exclusions,
            T0.plus(Duration::from_secs(5)),
        ),
        Err(ApprovalError::ChallengeInvalid)
    );

    // 2. Presenting ch_fin for the intended rule_fin succeeds.
    let right_rule_va = verify_with_challenge(
        &world,
        "person:alice",
        0,
        &world.keys.alice_primary,
        ticket.h(),
        ch_fin,
        &r_fin,
    );
    assert_eq!(
        ticket
            .record_assertion(
                right_rule_va,
                Some(code.expose()),
                Some(&entry_key),
                &reg,
                &exclusions,
                T0.plus(Duration::from_secs(6)),
            )
            .unwrap(),
        TicketProgress::StillPending {
            unsatisfied_rules: 1
        }
    );

    // 3. Alice attempting to ALSO satisfy rule_audit with a fresh challenge fails
    //    with DuplicateApproverAcrossRules by default!
    let (ch_audit, _) = ticket
        .issue_challenge_for_rule(&r_audit, T0.plus(Duration::from_secs(7)))
        .unwrap();
    let alice_audit_va = verify_with_challenge(
        &world,
        "person:alice",
        1,
        &world.keys.alice_secondary,
        ticket.h(),
        ch_audit,
        &r_audit,
    );
    assert_eq!(
        ticket.record_assertion(
            alice_audit_va,
            Some(code.expose()),
            Some(&entry_key),
            &reg,
            &exclusions,
            T0.plus(Duration::from_secs(12)),
        ),
        Err(ApprovalError::DuplicateApproverAcrossRules)
    );
    assert_eq!(ticket.state(), &TicketState::Pending);

    // 4. A distinct eligible approver (Carol) satisfies rule_audit -> Approved!
    let (ch_carol, _) = ticket
        .issue_challenge_for_rule(&r_audit, T0.plus(Duration::from_secs(13)))
        .unwrap();
    let carol_va = verify_with_challenge(
        &world,
        "person:carol",
        0,
        &world.keys.carol,
        ticket.h(),
        ch_carol,
        &r_audit,
    );
    assert_eq!(
        ticket
            .record_assertion(
                carol_va,
                Some(code.expose()),
                Some(&entry_key),
                &reg,
                &exclusions,
                T0.plus(Duration::from_secs(18)),
            )
            .unwrap(),
        TicketProgress::AllRulesApproved
    );
    assert_eq!(ticket.state(), &TicketState::Approved);
}

#[test]
fn cross_midnight_previous_day_entry_code_grace_window_works_and_expires_cleanly() {
    use tatarus_approval::{
        DEFAULT_CROSS_MIDNIGHT_GRACE, SINGLE_APPROVER_TTL, duration_since_utc_midnight, utc_day_for,
    };

    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let master = Secret::new(&[0xaa; 32]);
    let tenant = Namespace::parse("finance").unwrap();

    // T0 is 2027-01-15T08:00:00Z (`1_800_000_000_000 ms`, day 20_833).
    // Compute 23:55 UTC on day D = 20_833 (`15h 55m` after T0) and 00:05 UTC on day D + 1 = 20_834.
    let day_d_2355 = T0.plus(Duration::from_secs(15 * 3600 + 55 * 60));
    let day_d = utc_day_for(day_d_2355);
    let day_d1_0005 = day_d_2355.plus(Duration::from_secs(10 * 60));
    assert_eq!(utc_day_for(day_d1_0005), day_d + 1);
    assert_eq!(
        duration_since_utc_midnight(day_d1_0005),
        Duration::from_secs(5 * 60)
    );

    let key_d = EntryCodeKey::derive(&master, &tenant, day_d).unwrap();
    let key_d1 = EntryCodeKey::derive(&master, &tenant, day_d + 1).unwrap();
    let key_d1_with_grace = EntryCodeKey::derive_for_timestamp_with_grace(
        &master,
        &tenant,
        day_d1_0005,
        Duration::from_secs(30 * 60),
    )
    .unwrap();
    assert_eq!(key_d1_with_grace.previous_utc_day(), Some(day_d));

    // Register ticket at 23:55 UTC on day D (within alice/bob's 12h shift? Use Carol in audit-oncall AlwaysOn!).
    let hold = group_hold(
        "finance::audit_hold",
        "audit-leads",
        "audit-oncall",
        ApproverCount::One,
    );
    let rule_id = hold.rule.clone();
    let mut spec = world.default_spec(vec![hold.clone()]);
    spec.created_at = day_d_2355;
    spec.subject.expires_at = day_d_2355.plus(SINGLE_APPROVER_TTL);
    let mut ticket_a = Ticket::register(spec.clone(), &world.registry, &exclusions).unwrap();
    assert_eq!(ticket_a.created_utc_day(), day_d);

    let code_d = key_d.code_for(ticket_a.h());

    // 1. At 00:05 UTC (D+1), standard `record_assertion` with `key_d1_with_grace` accepts day-D code!
    let va_a = verify_for_person(
        &world,
        "person:carol",
        0,
        &world.keys.carol,
        &mut ticket_a,
        &rule_id,
        day_d1_0005,
    );
    assert_eq!(
        ticket_a
            .record_assertion(
                va_a,
                Some(code_d.expose()),
                Some(&key_d1_with_grace),
                &world.registry,
                &exclusions,
                day_d1_0005.plus(Duration::from_secs(5)),
            )
            .unwrap(),
        TicketProgress::AllRulesApproved
    );

    // 2. Explicit `record_assertion_with_grace` with separate `(key_d1, key_d)` also succeeds at 00:05 UTC!
    let mut spec_b = spec.clone();
    spec_b.ticket_id = tatarus_core::TicketId::from_random([0x43; 16]);
    let mut ticket_b = Ticket::register(spec_b, &world.registry, &exclusions).unwrap();
    let code_b = key_d.code_for(ticket_b.h());
    let va_b = verify_for_person(
        &world,
        "person:carol",
        0,
        &world.keys.carol,
        &mut ticket_b,
        &rule_id,
        day_d1_0005,
    );
    assert_eq!(
        ticket_b
            .record_assertion_with_grace(
                va_b,
                Some(code_b.expose()),
                Some(&key_d1),
                Some(&key_d),
                Duration::from_secs(30 * 60),
                &world.registry,
                &exclusions,
                day_d1_0005.plus(Duration::from_secs(5)),
            )
            .unwrap(),
        TicketProgress::AllRulesApproved
    );

    // 3. Past grace window (00:31 UTC with 30m grace), day-D code is refused under `key_d1_with_grace`.
    let day_d1_0031 = day_d_2355.plus(Duration::from_secs(36 * 60));
    let mut spec_c = spec;
    spec_c.ticket_id = tatarus_core::TicketId::from_random([0x44; 16]);
    spec_c.async_ttl = Some(MAX_ASYNC_TTL);
    spec_c.subject.expires_at = day_d_2355.plus(MAX_ASYNC_TTL);
    let mut ticket_c = Ticket::register(spec_c, &world.registry, &exclusions).unwrap();
    let code_c = key_d.code_for(ticket_c.h());
    let va_c = verify_for_person(
        &world,
        "person:carol",
        0,
        &world.keys.carol,
        &mut ticket_c,
        &rule_id,
        day_d1_0031,
    );
    assert_eq!(
        ticket_c.record_assertion_with_grace(
            va_c,
            Some(code_c.expose()),
            Some(&key_d1),
            Some(&key_d),
            Duration::from_secs(30 * 60),
            &world.registry,
            &exclusions,
            day_d1_0031.plus(Duration::from_secs(5)),
        ),
        Err(ApprovalError::EntryCodeInvalid)
    );

    // 4. A ticket created AFTER midnight (day D+1) NEVER accepts day-D's key even within the grace window!
    let mut spec_d1 = world.default_spec(vec![hold]);
    spec_d1.ticket_id = tatarus_core::TicketId::from_random([0x45; 16]);
    spec_d1.created_at = day_d1_0005;
    spec_d1.subject.expires_at = day_d1_0005.plus(SINGLE_APPROVER_TTL);
    let mut ticket_d1 = Ticket::register(spec_d1, &world.registry, &exclusions).unwrap();
    let code_wrong_day = key_d.code_for(ticket_d1.h());
    let va_d1 = verify_for_person(
        &world,
        "person:carol",
        0,
        &world.keys.carol,
        &mut ticket_d1,
        &rule_id,
        day_d1_0005,
    );
    assert_eq!(
        ticket_d1.record_assertion(
            va_d1,
            Some(code_wrong_day.expose()),
            Some(&key_d1_with_grace),
            &world.registry,
            &exclusions,
            day_d1_0005.plus(Duration::from_secs(5)),
        ),
        Err(ApprovalError::EntryCodeInvalid)
    );

    // 5. Cross-tenant or non-adjacent `with_previous_day` fails closed.
    let other_tenant = Namespace::parse("hr").unwrap();
    let wrong_tenant_prev = EntryCodeKey::derive(&master, &other_tenant, day_d).unwrap();
    assert!(matches!(
        EntryCodeKey::derive(&master, &tenant, day_d + 1)
            .unwrap()
            .with_previous_day(wrong_tenant_prev, DEFAULT_CROSS_MIDNIGHT_GRACE),
        Err(ApprovalError::Invalid(_))
    ));
    let stale_prev = EntryCodeKey::derive(&master, &tenant, day_d - 1).unwrap();
    assert!(matches!(
        EntryCodeKey::derive(&master, &tenant, day_d + 1)
            .unwrap()
            .with_previous_day(stale_prev, DEFAULT_CROSS_MIDNIGHT_GRACE),
        Err(ApprovalError::Invalid(_))
    ));
}
