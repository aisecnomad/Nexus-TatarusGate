//! Restrict-only External OPA Policy Advisor integration and `proptest` monotonicity tests
//! (`POL-009`, `POL-015`, `POL-018`, `POL-020`, `POL-023`, `POL-029..037`, `POL-043`,
//! `POL-044`, `POL-047`, `RMP-048`).

#![cfg(test)]

mod common;

use std::cell::Cell;
use std::num::NonZeroU32;

use common::{make_keyring, make_payments_backend, make_refund_input};
use proptest::prelude::*;
use serde_json::json;
use tatarus_core::{Namespace, Reason, RuleId, TaintFlags, TaintView};
use tatarus_pap::advisor::AdvisorReply;
use tatarus_pap::{
    ADVISOR_REQUEST_SCHEMA, ADVISOR_RESPONSE_SCHEMA, AdvisorConfig, AdvisorConfigError,
    AdvisorPort, AdvisorRequest, AdvisorTransportError, ComposedDecision, ComposedOutcome,
    MAX_REMOTE_DEADLINE_MS, SAME_HOST_DEADLINE_MS, TeamInventory, evaluate_with_advisor,
    generate_policy_schema_from_backends,
};
use tatarus_policy::{ApproverCount, BundleVersion, CodeMode};

type AdvisorHandler = Box<dyn Fn(&AdvisorRequest) -> Result<AdvisorReply, AdvisorTransportError>>;

struct StubAdvisor {
    calls: Cell<usize>,
    last_request: std::cell::RefCell<Option<Vec<u8>>>,
    behaviour: AdvisorHandler,
}

impl StubAdvisor {
    fn new(
        f: impl Fn(&AdvisorRequest) -> Result<AdvisorReply, AdvisorTransportError> + 'static,
    ) -> Self {
        Self {
            calls: Cell::new(0),
            last_request: std::cell::RefCell::new(None),
            behaviour: Box::new(f),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.get()
    }
}

impl AdvisorPort for StubAdvisor {
    fn consult(
        &self,
        request: &AdvisorRequest,
        _deadline_ms: u64,
    ) -> Result<AdvisorReply, AdvisorTransportError> {
        self.calls.set(self.calls.get().saturating_add(1));
        *self.last_request.borrow_mut() = Some(request.canonical_bytes().to_vec());
        (self.behaviour)(request)
    }
}

#[test]
fn advisor_is_strictly_restrict_only_never_called_on_cedar_deny_and_enforces_deadlines() {
    let keyring = make_keyring();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let finance = Namespace::parse("finance").unwrap();
    let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);

    let floor_cedar = r#"
        @id("block-over-1000")
        forbid (principal, action, resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("1000.0000"))
            else
                true
        };

        @id("floor-hold-over-500")
        @effect("require_approval")
        @approvers("group:finance-leads")
        @rota("finance-oncall")
        @approver_count("1")
        @code_mode("compare")
        forbid (principal, action, resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("500.0000"))
            else
                true
        }
        unless { context.approved_rules.contains("platform::floor-hold-over-500") };
    "#;

    // Scoped Cedar permit for Rego-restricting team (`POL-032`).
    let team_cedar = r#"
        @id("scoped-payments-route")
        permit (
            principal,
            action == Tatarus::Action::"tools/call",
            resource == Tatarus::Tool::"payments-mcp/issue_refund"
        )
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;

    let (store, _) = tatarus_pap::prove_platform_bundle(&tatarus_pap::proofs::PlatformProofInput {
        trust_domain: &keyring.trust_domain,
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar,
        teams: &[(finance, team_cedar.to_owned())],
        previous_floor: None,
        floor_exceptions: &[],
        distinct_signer_count: 2,
        inventory: &inventory,
        recorded_corpus: &[],
    })
    .unwrap();

    // 1. Deadline validation (`POL-033`): same-host is 5 ms; remote > 50 ms or 0 ms is rejected!
    let retry = NonZeroU32::new(3).unwrap();
    let same_host = AdvisorConfig::same_host(retry);
    assert_eq!(same_host.deadline_ms(), SAME_HOST_DEADLINE_MS);
    assert_eq!(
        AdvisorConfig::remote(MAX_REMOTE_DEADLINE_MS, retry)
            .unwrap()
            .deadline_ms(),
        50
    );
    assert!(matches!(
        AdvisorConfig::remote(51, retry),
        Err(AdvisorConfigError::DeadlineOutOfRange { configured_ms: 51 })
    ));
    assert!(matches!(
        AdvisorConfig::remote(0, retry),
        Err(AdvisorConfigError::DeadlineOutOfRange { configured_ms: 0 })
    ));

    // 2. With no advisor configured (`POL-009`), Cedar Allow returns a genuine `Permit` covering `input`.
    let small_input = make_refund_input("100.0000");
    let no_adv_out = evaluate_with_advisor::<StubAdvisor>(&store, &small_input, None);
    let ComposedOutcome::Decision(ComposedDecision::Allow(permit)) = no_adv_out else {
        panic!("expected Allow, got {no_adv_out:?}");
    };
    assert!(permit.covers(&small_input));

    // 3. Cedar Deny + Advisor `allow` (`POL-020`, `POL-031`, `POL-043`):
    //    Advisor is NOT called (`call_count == 0`) and decision remains Deny!
    let allow_all_advisor = StubAdvisor::new(|_| {
        Ok(AdvisorReply {
            raw_body: serde_json::to_vec(&json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "allow"
            }))
            .unwrap(),
            elapsed_ms: 1,
        })
    });
    let denied_by_floor = make_refund_input("1500.0000");
    let out_denied = evaluate_with_advisor(
        &store,
        &denied_by_floor,
        Some((&same_host, &allow_all_advisor)),
    );
    assert_eq!(allow_all_advisor.call_count(), 0);
    assert!(matches!(
        out_denied,
        ComposedOutcome::Decision(ComposedDecision::Deny {
            reason: Reason::PolicyDenied,
            ..
        })
    ));

    // 4. Cedar RequireApproval + Advisor `allow` (`POL-031`, `POL-047`, `AG-AUD-027`):
    //    Advisor is called on Pass 1 (`POL-043`) AND re-consulted in Step 5 (`POL-047`)
    //    with simulated approvals before opening a ticket, its request contains
    //    `ADVISOR_REQUEST_SCHEMA` (`POL-029`), and its `allow` does NOT lift Cedar's
    //    `platform::floor-hold-over-500`!
    let held_by_floor = make_refund_input("750.0000");
    let out_held = evaluate_with_advisor(
        &store,
        &held_by_floor,
        Some((&same_host, &allow_all_advisor)),
    );
    assert_eq!(allow_all_advisor.call_count(), 2);
    let sent_json: serde_json::Value =
        serde_json::from_slice(allow_all_advisor.last_request.borrow().as_ref().unwrap()).unwrap();
    assert_eq!(sent_json["schema"], ADVISOR_REQUEST_SCHEMA);
    assert_eq!(sent_json["resource"]["name"], "issue_refund");
    let ComposedOutcome::Decision(ComposedDecision::RequireApproval(holds)) = out_held else {
        panic!("expected RequireApproval, got {out_held:?}");
    };
    assert_eq!(holds.len(), 1);
    assert_eq!(
        holds.first().unwrap().rule.as_str(),
        "platform::floor-hold-over-500"
    );
    // FinancialTransaction escalates compare -> Entry!
    assert_eq!(holds.first().unwrap().code_mode, CodeMode::Entry);

    // 5. Advisor timeout / missed 5 ms deadline -> HTTP `503` + `Retry-After` (`POL-018`, `POL-034`), NOT `policy_error`!
    let slow_advisor = StubAdvisor::new(|_| {
        Ok(AdvisorReply {
            raw_body: serde_json::to_vec(&json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "allow"
            }))
            .unwrap(),
            elapsed_ms: 6, // 6 ms > 5 ms same-host deadline!
        })
    });
    assert_eq!(
        evaluate_with_advisor(&store, &small_input, Some((&same_host, &slow_advisor))),
        ComposedOutcome::DependencyUnavailable {
            http_status: 503,
            retry_after_secs: retry,
            reason: Reason::DependencyUnavailable,
        }
    );

    // 6. Malformed JSON, unknown decision `"maybe"`, `require_approval` with no rule, and `platform::` impersonation
    //    all return `Deny` with `Reason::PolicyError` (NEVER `503`, `POL-035`, `POL-036`)!
    for bad_payload in [
        b"{not json".to_vec(),
        serde_json::to_vec(&json!({ "schema": ADVISOR_RESPONSE_SCHEMA, "decision": "maybe" }))
            .unwrap(),
        serde_json::to_vec(
            &json!({ "schema": ADVISOR_RESPONSE_SCHEMA, "decision": "require_approval" }),
        )
        .unwrap(),
        serde_json::to_vec(&json!({
            "schema": ADVISOR_RESPONSE_SCHEMA,
            "decision": "require_approval",
            "holds": [{ "approvers": "self" }]
        }))
        .unwrap(),
        serde_json::to_vec(&json!({
            "schema": ADVISOR_RESPONSE_SCHEMA,
            "decision": "require_approval",
            "holds": [{ "rule": "platform::spoofed", "approvers": "self" }]
        }))
        .unwrap(),
    ] {
        let bad_adv = StubAdvisor::new(move |_| {
            Ok(AdvisorReply {
                raw_body: bad_payload.clone(),
                elapsed_ms: 1,
            })
        });
        assert_eq!(
            evaluate_with_advisor(&store, &small_input, Some((&same_host, &bad_adv))),
            ComposedOutcome::Decision(ComposedDecision::Deny {
                reason: Reason::PolicyError,
                deciding_rule: None,
            })
        );
    }

    // 7. Union of holds `R = R_floor ∪ R_advisor` (`POL-044`) + "nobody is asked in vain" (`POL-047`)!
    let union_advisor = StubAdvisor::new(|_| {
        Ok(AdvisorReply {
            raw_body: serde_json::to_vec(&json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "require_approval",
                "holds": [{
                    "rule": "rego::cfo-review",
                    "approvers": "group:cfo-office",
                    "rota": "cfo-oncall",
                    "approver_count": 2,
                    "code_mode": "entry"
                }]
            }))
            .unwrap(),
            elapsed_ms: 2,
        })
    });
    let out_union =
        evaluate_with_advisor(&store, &held_by_floor, Some((&same_host, &union_advisor)));
    let ComposedOutcome::Decision(ComposedDecision::RequireApproval(holds)) = out_union else {
        panic!("expected union RequireApproval, got {out_union:?}");
    };
    assert_eq!(holds.len(), 2);
    assert_eq!(
        holds.first().unwrap().rule.as_str(),
        "platform::floor-hold-over-500"
    );
    assert_eq!(holds.get(1).unwrap().rule.as_str(), "rego::cfo-review");
    assert_eq!(holds.get(1).unwrap().approver_count, ApproverCount::Two);

    // `POL-047`: If the advisor initially returns `require_approval`, but on second-pass simulated
    // approval re-evaluation still denies, the Engine denies immediately without opening an approval!
    let vain_advisor = StubAdvisor::new(|req| {
        let parsed: serde_json::Value = serde_json::from_slice(req.canonical_bytes()).unwrap();
        let approved = parsed["context"]["approved_rules"].as_array().unwrap();
        let decision_json = if approved.is_empty() {
            json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "require_approval",
                "holds": [{ "rule": "rego::trap", "approvers": "self" }]
            })
        } else {
            json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "deny",
                "rule": "rego::hard-block"
            })
        };
        Ok(AdvisorReply {
            raw_body: serde_json::to_vec(&decision_json).unwrap(),
            elapsed_ms: 1,
        })
    });
    assert_eq!(
        evaluate_with_advisor(&store, &small_input, Some((&same_host, &vain_advisor))),
        ComposedOutcome::Decision(ComposedDecision::Deny {
            reason: Reason::PolicyDenied,
            deciding_rule: Some(RuleId::parse("rego::hard-block").unwrap()),
        })
    );

    // 8. Open question C-5: on a tree whose taint has `untrusted_content` set, an advisor hold
    //    that names the self user alone is a deny naming the rule, the same as a Cedar hold
    //    (`DenialDetail::SelfApprovalUnderUntrustedContent` in `tatarus-policy`). A hold with a
    //    group approver on the same tree is still held for the group, and the same self hold on
    //    a clean tree is still held for the user.
    let mut tainted_input = small_input.clone();
    tainted_input.context.tree = TaintView::Known(TaintFlags {
        untrusted_content: true,
        sensitive_data: false,
    });
    let self_hold_advisor = StubAdvisor::new(|_| {
        Ok(AdvisorReply {
            raw_body: serde_json::to_vec(&json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "require_approval",
                "holds": [{ "rule": "rego::self-check", "approvers": "self" }]
            }))
            .unwrap(),
            elapsed_ms: 1,
        })
    });
    assert_eq!(
        evaluate_with_advisor(
            &store,
            &tainted_input,
            Some((&same_host, &self_hold_advisor))
        ),
        ComposedOutcome::Decision(ComposedDecision::Deny {
            reason: Reason::PolicyError,
            deciding_rule: Some(RuleId::parse("rego::self-check").unwrap()),
        })
    );
    let mut unknown_input = small_input.clone();
    unknown_input.context.tree = TaintView::Unknown;
    assert_eq!(
        evaluate_with_advisor(
            &store,
            &unknown_input,
            Some((&same_host, &self_hold_advisor))
        ),
        ComposedOutcome::Decision(ComposedDecision::Deny {
            reason: Reason::PolicyError,
            deciding_rule: Some(RuleId::parse("rego::self-check").unwrap()),
        })
    );
    let out_clean_self =
        evaluate_with_advisor(&store, &small_input, Some((&same_host, &self_hold_advisor)));
    let ComposedOutcome::Decision(ComposedDecision::RequireApproval(holds)) = out_clean_self else {
        panic!("expected the self hold to be held on a clean tree, got {out_clean_self:?}");
    };
    assert_eq!(holds.len(), 1);
    assert_eq!(holds.first().unwrap().rule.as_str(), "rego::self-check");
    let group_hold_advisor = StubAdvisor::new(|_| {
        Ok(AdvisorReply {
            raw_body: serde_json::to_vec(&json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "require_approval",
                "holds": [{
                    "rule": "rego::cfo-review",
                    "approvers": "group:cfo-office",
                    "rota": "cfo-oncall",
                    "approver_count": 2,
                    "code_mode": "entry"
                }]
            }))
            .unwrap(),
            elapsed_ms: 1,
        })
    });
    let out_tainted_group = evaluate_with_advisor(
        &store,
        &tainted_input,
        Some((&same_host, &group_hold_advisor)),
    );
    let ComposedOutcome::Decision(ComposedDecision::RequireApproval(holds)) = out_tainted_group
    else {
        panic!("expected the group hold to be held on a tainted tree, got {out_tainted_group:?}");
    };
    assert_eq!(holds.len(), 1);
    assert_eq!(holds.first().unwrap().rule.as_str(), "rego::cfo-review");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_advisor_never_widens_any_cedar_decision(
        amount_cents in 1_u32..250_000_u32,
        adv_kind in 0_u8..6_u8,
    ) {
        let keyring = make_keyring();
        let backend = make_payments_backend(true);
        let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
        let finance = Namespace::parse("finance").unwrap();
        let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);

        let floor_cedar = r#"
            @id("block-over-1500")
            forbid (principal, action, resource)
            when {
                if context.input has amount_usd then
                    context.input.amount_usd.greaterThan(decimal("1500.0000"))
                else
                    true
            };

            @id("hold-over-500")
            @effect("require_approval")
            @approvers("self")
            forbid (principal, action, resource)
            when {
                if context.input has amount_usd then
                    context.input.amount_usd.greaterThan(decimal("500.0000"))
                else
                    true
            }
            unless { context.approved_rules.contains("platform::hold-over-500") };
        "#;
        let team_cedar = r#"
            @id("allow-refund")
            permit (principal, action, resource)
            when {
                principal.namespace == "finance" &&
                resource.namespace == "finance"
            };
        "#;

        let (store, _) = tatarus_pap::prove_platform_bundle(&tatarus_pap::proofs::PlatformProofInput {
            trust_domain: &keyring.trust_domain,
            version: BundleVersion(1),
            schema: &schema,
            floor_cedar,
            teams: &[(finance, team_cedar.to_owned())],
            previous_floor: None,
            floor_exceptions: &[],
            distinct_signer_count: 2,
            inventory: &inventory,
            recorded_corpus: &[],
        })
        .unwrap();

        let dollars = amount_cents / 100;
        let rem_cents = amount_cents % 100;
        let dec_str = format!("{dollars}.{rem_cents:02}00");
        let input = make_refund_input(&dec_str);

        let cedar_only = tatarus_policy::evaluate(&store, &input);
        let cfg = AdvisorConfig::same_host(NonZeroU32::new(2).unwrap());
        let stub = StubAdvisor::new(move |_| match adv_kind {
            0 => Ok(AdvisorReply {
                raw_body: serde_json::to_vec(&json!({
                    "schema": ADVISOR_RESPONSE_SCHEMA,
                    "decision": "allow"
                }))
                .unwrap(),
                elapsed_ms: 1,
            }),
            1 => Ok(AdvisorReply {
                raw_body: serde_json::to_vec(&json!({
                    "schema": ADVISOR_RESPONSE_SCHEMA,
                    "decision": "deny"
                }))
                .unwrap(),
                elapsed_ms: 1,
            }),
            2 => Ok(AdvisorReply {
                raw_body: serde_json::to_vec(&json!({
                    "schema": ADVISOR_RESPONSE_SCHEMA,
                    "decision": "require_approval",
                    "holds": [{ "rule": "rego::extra", "approvers": "self" }]
                }))
                .unwrap(),
                elapsed_ms: 1,
            }),
            3 => Ok(AdvisorReply {
                raw_body: b"corrupt".to_vec(),
                elapsed_ms: 1,
            }),
            4 => Ok(AdvisorReply {
                raw_body: serde_json::to_vec(&json!({
                    "schema": ADVISOR_RESPONSE_SCHEMA,
                    "decision": "allow"
                }))
                .unwrap(),
                elapsed_ms: 10, // past 5 ms deadline
            }),
            _ => Err(AdvisorTransportError::Unreachable("down".to_owned())),
        });

        let composed = evaluate_with_advisor(&store, &input, Some((&cfg, &stub)));

        match (&cedar_only, &composed) {
            (tatarus_policy::Decision::Deny(_), ComposedOutcome::Decision(ComposedDecision::Deny { .. })) => {
                prop_assert_eq!(stub.call_count(), 0);
            }
            (tatarus_policy::Decision::Deny(_), other) => {
                prop_assert!(false, "Cedar Deny widened to {other:?}");
            }
            (tatarus_policy::Decision::RequireApproval(_), ComposedOutcome::Decision(ComposedDecision::Allow(_))) => {
                prop_assert!(false, "Cedar RequireApproval widened to Allow");
            }
            _ => {}
        }
    }
}

#[test]
fn advisor_enforces_shared_step3_step5_budget_and_preapproved_collision_denial() {
    let keyring = make_keyring();
    let backend = make_payments_backend(true);
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let finance = Namespace::parse("finance").unwrap();
    let inventory = TeamInventory::from_owned_backends([(finance.clone(), backend)]);
    let team_cedar = r#"
        @id("allow-refund")
        permit (principal, action, resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;
    let (store, _) = tatarus_pap::prove_platform_bundle(&tatarus_pap::proofs::PlatformProofInput {
        trust_domain: &keyring.trust_domain,
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar: "",
        teams: &[(finance, team_cedar.to_owned())],
        previous_floor: None,
        floor_exceptions: &[],
        distinct_signer_count: 2,
        inventory: &inventory,
        recorded_corpus: &[],
    })
    .unwrap();

    let cfg = AdvisorConfig::same_host(NonZeroU32::new(2).unwrap()); // 5 ms total budget

    // 1. Shared budget across Step 3 (3 ms) + Step 5 (3 ms) = 6 ms > 5 ms -> 503 DependencyUnavailable (`F105-5`, `AG-AUD-027`).
    let two_pass_slow = StubAdvisor::new(|_| {
        Ok(AdvisorReply {
            raw_body: serde_json::to_vec(&json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "require_approval",
                "holds": [{ "rule": "opa::hold-one", "approvers": "self" }]
            }))
            .unwrap(),
            elapsed_ms: 3,
        })
    });
    let small = make_refund_input("50.0000");
    assert!(matches!(
        evaluate_with_advisor(&store, &small, Some((&cfg, &two_pass_slow))),
        ComposedOutcome::DependencyUnavailable {
            http_status: 503,
            ..
        }
    ));

    // 2. Duplicate advisor rule IDs MUST fail closed (`PolicyError`) even when pre-approved in `approved_rules` (`AG-AUD-027`, `NTG-SWARM-004`).
    let mut preapproved_input = make_refund_input("50.0000");
    let mut approved_set = std::collections::BTreeSet::new();
    approved_set.insert(tatarus_core::RuleId::parse("opa::dup-hold").unwrap());
    preapproved_input.context.approved_rules =
        tatarus_policy::VerifiedApprovals::from_verified_assertions(approved_set);
    let dup_advisor = StubAdvisor::new(|_| {
        Ok(AdvisorReply {
            raw_body: serde_json::to_vec(&json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "require_approval",
                "holds": [
                    { "rule": "opa::dup-hold", "approvers": "self" },
                    { "rule": "opa::dup-hold", "approvers": "self" }
                ]
            }))
            .unwrap(),
            elapsed_ms: 1,
        })
    });
    assert!(matches!(
        evaluate_with_advisor(&store, &preapproved_input, Some((&cfg, &dup_advisor))),
        ComposedOutcome::Decision(ComposedDecision::Deny {
            reason: tatarus_core::Reason::PolicyError,
            ..
        })
    ));

    // 3. Pass-2 advisor escalating `approver_count` on the same rule ID fails closed (`PolicyError`, `AG-AUD-027`).
    let calls = std::cell::Cell::new(0_u32);
    let mutating_advisor = StubAdvisor::new(move |_| {
        let n = calls.get();
        calls.set(n + 1);
        let body = if n == 0 {
            json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "require_approval",
                "holds": [{
                    "rule": "opa::escalating",
                    "approvers": { "group": "sec-leads", "rota": "sec-oncall" },
                    "approver_count": 1
                }]
            })
        } else {
            json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "require_approval",
                "holds": [{
                    "rule": "opa::escalating",
                    "approvers": { "group": "sec-leads", "rota": "sec-oncall" },
                    "approver_count": 2
                }]
            })
        };
        Ok(AdvisorReply {
            raw_body: serde_json::to_vec(&body).unwrap(),
            elapsed_ms: 1,
        })
    });
    assert!(matches!(
        evaluate_with_advisor(&store, &small, Some((&cfg, &mutating_advisor))),
        ComposedOutcome::Decision(ComposedDecision::Deny {
            reason: tatarus_core::Reason::PolicyError,
            ..
        })
    ));

    // 4. AG-AUD-027: When Cedar returns RequireApproval and Pass-1 Advisor returns
    // NoObjection, Step 5 (`POL-047`) MUST still re-consult the Advisor with the
    // simulated post-approval input and deny at once if Pass-2 Advisor denies.
    let floor_hold_cedar = r#"
        @id("floor-hold-over-500")
        @effect("require_approval")
        @approvers("group:finance-leads")
        @rota("finance-oncall")
        @approver_count("1")
        @code_mode("compare")
        forbid (principal, action, resource)
        when {
            if context.input has amount_usd then
                context.input.amount_usd.greaterThan(decimal("500.0000"))
            else
                true
        }
        unless { context.approved_rules.contains("platform::floor-hold-over-500") };
    "#;
    let (store_with_hold, _) =
        tatarus_pap::prove_platform_bundle(&tatarus_pap::proofs::PlatformProofInput {
            trust_domain: &keyring.trust_domain,
            version: BundleVersion(2),
            schema: &schema,
            floor_cedar: floor_hold_cedar,
            teams: &[(Namespace::parse("finance").unwrap(), team_cedar.to_owned())],
            previous_floor: None,
            floor_exceptions: &[],
            distinct_signer_count: 2,
            inventory: &inventory,
            recorded_corpus: &[],
        })
        .unwrap();
    let held_by_cedar = make_refund_input("750.0000");
    let pass_calls = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let pass_calls_cb = std::sync::Arc::clone(&pass_calls);
    let post_approval_denying_advisor = StubAdvisor::new(move |req| {
        let n = pass_calls_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let body = if n == 0 {
            json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "allow"
            })
        } else {
            let parsed: serde_json::Value = serde_json::from_slice(req.canonical_bytes()).unwrap();
            let approved = parsed["context"]["approved_rules"].as_array().unwrap();
            assert!(
                approved
                    .iter()
                    .any(|r| r == "platform::floor-hold-over-500"),
                "Step 5 must simulate Cedar hold satisfaction on Pass-2 advisor call"
            );
            json!({
                "schema": ADVISOR_RESPONSE_SCHEMA,
                "decision": "deny",
                "rule": "opa::post-approval-block"
            })
        };
        Ok(AdvisorReply {
            raw_body: serde_json::to_vec(&body).unwrap(),
            elapsed_ms: 1,
        })
    });
    assert!(matches!(
        evaluate_with_advisor(
            &store_with_hold,
            &held_by_cedar,
            Some((&cfg, &post_approval_denying_advisor))
        ),
        ComposedOutcome::Decision(ComposedDecision::Deny {
            reason: tatarus_core::Reason::PolicyDenied,
            deciding_rule: Some(ref r),
        }) if r.as_str() == "opa::post-approval-block"
    ));
    assert_eq!(pass_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}
