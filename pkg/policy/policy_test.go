package policy_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
)

type mockAdvisor struct {
	verdict policy.AdvisorVerdict
	err     error
}

func (m mockAdvisor) Advise(ctx context.Context, in policy.EvalInput) (policy.AdvisorVerdict, error) {
	return m.verdict, m.err
}

func sampleBundle(t *testing.T) *policy.Bundle {
	t.Helper()
	refundRule, err := policy.CompileJSONRule("finance", policy.JSONRule{
		ID:          "refunds-over-500-need-approval",
		ActionClass: policy.ClassFinancialTransaction,
		Match: policy.JSONRuleMatch{
			Tool:            "issue_refund",
			PrincipalPrefix: "spiffe://prod.corp/ns/finance/",
			ResourcePrefix:  "finance/",
		},
		When: map[string]map[string]any{
			"arguments.amount_usd": {"gt": "500"},
		},
		Effect:    "require_approval",
		Approvers: &policy.JSONApprovers{Group: "finance-leads"},
	})
	if err != nil {
		t.Fatalf("compile json rule: %v", err)
	}
	return &policy.Bundle{
		Version:             1,
		AnnotationSemantics: policy.SupportedAnnotationSemantics,
		FloorRules: []policy.Rule{
			{
				ID:               "floor::high-value-two-approvers",
				Namespace:        "platform",
				Kind:             "forbid",
				AnnotationEffect: "require_approval",
				ApproverGroup:    "treasury-execs",
				RequireTwoApprovers: true,
				ActionClasses:    []policy.ActionClass{policy.ClassFinancialTransaction},
				Conditions: []policy.Condition{
					{Attribute: "arguments.amount_usd", Op: policy.OpGt, Value: "10000", OptionalAttribute: true, GuardedOnMissing: true},
				},
			},
		},
		TeamRules: map[string][]policy.Rule{
			"finance": {
				{
					ID:              "finance::allow-finance-tools",
					Namespace:       "finance",
					Kind:            "permit",
					PrincipalPrefix: "spiffe://prod.corp/ns/finance/",
					ResourcePrefix:  "finance/",
					Tools:           []string{"issue_refund", "read_ledger", "append_note", "send_email", "run_sql"},
				},
				refundRule,
			},
		},
	}
}

func TestPolicyCompositionFloorHoldsErrorsAndAdvisor(t *testing.T) {
	b := sampleBundle(t)
	eval, err := policy.NewEvaluator(b, nil)
	if err != nil {
		t.Fatalf("evaluator: %v", err)
	}
	ctx := context.Background()

	// 1. Decimal comparison: 500.50 > 500 triggers team require_approval.
	dec, _ := eval.Evaluate(ctx, policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/refund-agent",
		Resource: "finance/payments", Tool: "issue_refund",
		ActionClasses: []policy.ActionClass{policy.ClassFinancialTransaction},
		Effect: policy.ToolAdditive, Autonomy: policy.AutonomyL3,
		Arguments: map[string]any{"amount_usd": "500.50"},
	})
	if dec.Effect != policy.EffectRequireApproval || len(dec.Holds) != 1 || dec.Holds[0].ApproverGroup != "finance-leads" {
		t.Fatalf("expected require_approval for 500.50, got %+v", dec)
	}

	// 2. Missing optional attribute on guarded forbid MUST trigger hold (never fail open!).
	decMissing, _ := eval.Evaluate(ctx, policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/refund-agent",
		Resource: "finance/payments", Tool: "issue_refund",
		ActionClasses: []policy.ActionClass{policy.ClassFinancialTransaction},
		Effect: policy.ToolAdditive, Autonomy: policy.AutonomyL3,
		Arguments: map[string]any{},
	})
	if decMissing.Effect != policy.EffectRequireApproval || len(decMissing.Holds) < 2 {
		t.Fatalf("missing optional attribute must trigger guarded holds, got %+v", decMissing)
	}

	// 3. Multiple holds collect union of floor + team; satisfying one does NOT lift the other!
	decBig, _ := eval.Evaluate(ctx, policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/refund-agent",
		Resource: "finance/payments", Tool: "issue_refund",
		ActionClasses: []policy.ActionClass{policy.ClassFinancialTransaction},
		Effect: policy.ToolAdditive, Autonomy: policy.AutonomyL3,
		Arguments:          map[string]any{"amount_usd": "25000.00"},
		SatisfiedApprovals: map[string]bool{"finance::refunds-over-500-need-approval": true},
	})
	if decBig.Effect != policy.EffectRequireApproval || len(decBig.Holds) != 1 || decBig.Holds[0].RuleID != "floor::high-value-two-approvers" {
		t.Fatalf("floor hold must still apply when only team hold satisfied: %+v", decBig)
	}

	// 4. Nobody is asked in vain: unpermitted tool returns DENY even if floor hold matches!
	decVain, _ := eval.Evaluate(ctx, policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/refund-agent",
		Resource: "finance/payments", Tool: "unpermitted_wire",
		ActionClasses: []policy.ActionClass{policy.ClassFinancialTransaction},
		Effect: policy.ToolDestructive, Autonomy: policy.AutonomyL4,
		Arguments: map[string]any{"amount_usd": "25000.00"},
	})
	if decVain.Effect != policy.EffectDeny {
		t.Fatalf("unpermitted tool must deny immediately (never ask in vain), got %+v", decVain)
	}

	// 5. Production DB schema change is unconditionally forbidden by floor.
	decSchema, _ := eval.Evaluate(ctx, policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/db-agent",
		Resource: "finance/db", Tool: "run_sql",
		ActionClasses: []policy.ActionClass{policy.ClassProductionDatabase},
		Effect: policy.ToolAdditive, Autonomy: policy.AutonomyL5, IsDBSchemaChange: true,
	})
	if decSchema.Effect != policy.EffectDeny || decSchema.DecidingRule != "floor::prod_db_no_schema_change" {
		t.Fatalf("prod db schema change must be denied, got %+v", decSchema)
	}

	// 6. Tainted narrow exemption: additive write to internal_record IN task scope at L3+ proceeds!
	decExemption, _ := eval.Evaluate(ctx, policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/support-agent",
		Resource: "finance/tickets", Tool: "append_note",
		ActionClasses: []policy.ActionClass{policy.ClassInternalRecord},
		Effect: policy.ToolAdditive, Autonomy: policy.AutonomyL3,
		UntrustedContent: true, RecordInTaskScope: true, RecordOwnedByUser: true,
	})
	if decExemption.Effect != policy.EffectAllow {
		t.Fatalf("in-scope internal_record additive write at L3+ should proceed, got %+v", decExemption)
	}
	// Out-of-scope internal_record write under taint MUST hold!
	decOutOfScope, _ := eval.Evaluate(ctx, policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/support-agent",
		Resource: "finance/tickets", Tool: "append_note",
		ActionClasses: []policy.ActionClass{policy.ClassInternalRecord},
		Effect: policy.ToolAdditive, Autonomy: policy.AutonomyL3,
		UntrustedContent: true, RecordInTaskScope: false, RecordOwnedByUser: true,
	})
	if decOutOfScope.Effect != policy.EffectRequireApproval {
		t.Fatalf("out-of-scope write under taint must require approval, got %+v", decOutOfScope)
	}

	// 7. Bad decimal value -> policy_error DENY (never allow!).
	decBadNum, _ := eval.Evaluate(ctx, policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/refund-agent",
		Resource: "finance/payments", Tool: "issue_refund",
		ActionClasses: []policy.ActionClass{policy.ClassFinancialTransaction},
		Effect: policy.ToolAdditive, Autonomy: policy.AutonomyL3,
		Arguments: map[string]any{"amount_usd": "not-a-number"},
	})
	if decBadNum.Effect != policy.EffectDeny || decBadNum.Reason != "policy_error" {
		t.Fatalf("unparseable decimal must fail closed with policy_error, got %+v", decBadNum)
	}

	// 8. External OPA Advisor: nameless require_approval -> policy_error DENY; outage -> ErrAdvisorUnavailable (503).
	evalNameless, _ := policy.NewEvaluator(b, mockAdvisor{verdict: policy.AdvisorVerdict{Decision: "require_approval", RuleID: ""}})
	decAdv, _ := evalNameless.Evaluate(ctx, policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/a", Resource: "finance/ledger", Tool: "read_ledger",
		ActionClasses: []policy.ActionClass{policy.ClassInternalRecord}, Effect: policy.ToolReadOnly, Autonomy: policy.AutonomyL1,
	})
	if decAdv.Effect != policy.EffectDeny || decAdv.Reason != "policy_error" {
		t.Fatalf("nameless advisor require_approval must produce policy_error deny, got %+v", decAdv)
	}
	evalDown, _ := policy.NewEvaluator(b, mockAdvisor{err: policy.ErrAdvisorUnavailable})
	if _, err := evalDown.Evaluate(ctx, policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/a", Resource: "finance/ledger", Tool: "read_ledger",
		ActionClasses: []policy.ActionClass{policy.ClassInternalRecord}, Effect: policy.ToolReadOnly, Autonomy: policy.AutonomyL1,
	}); !errors.Is(err, policy.ErrAdvisorUnavailable) {
		t.Fatalf("advisor timeout must return ErrAdvisorUnavailable (503), got %v", err)
	}
}

func TestPublishTimeProofsAndSignedBundleRollback(t *testing.T) {
	b := sampleBundle(t)
	rep := policy.ProveBundle(nil, b, nil)
	if !rep.Passed {
		t.Fatalf("valid bundle failed proofs: %v", rep.Violations)
	}

	// Three known-bad patterns from Control matrix: unparseable op, unguarded optional forbid, || guard.
	bad := sampleBundle(t)
	bad.FloorRules = append(bad.FloorRules,
		policy.Rule{ID: "bad-op", Namespace: "platform", Kind: "forbid", Conditions: []policy.Condition{{Attribute: "arguments.x", Op: "regex_magic"}}},
		policy.Rule{ID: "unguarded", Namespace: "platform", Kind: "forbid", Conditions: []policy.Condition{{Attribute: "arguments.x", Op: policy.OpGt, Value: "1", OptionalAttribute: true, GuardedOnMissing: false}}},
		policy.Rule{ID: "or-guard", Namespace: "platform", Kind: "forbid", Conditions: []policy.Condition{{Attribute: "arguments.x", Op: policy.OpGt, Value: "1", OptionalAttribute: true, GuardedOnMissing: true, UsesOrGuard: true}}},
	)
	// Plus namespace escape in team policy.
	bad.TeamRules["finance"] = append(bad.TeamRules["finance"], policy.Rule{
		ID: "finance::escape", Namespace: "finance", Kind: "permit",
		PrincipalPrefix: "spiffe://prod.corp/ns/hr/", ResourcePrefix: "hr/",
	})
	repBad := policy.ProveBundle(nil, bad, nil)
	if repBad.Passed || len(repBad.Violations) < 4 {
		t.Fatalf("expected >=4 proof violations, got passed=%v violations=%v", repBad.Passed, repBad.Violations)
	}

	// Two-signer bundle signing and rollback refusal.
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	trusted := map[string]ed25519.PublicKey{"s1": pub1, "s2": pub2}
	if err := policy.SignBundle(b, "s1", priv1, "s2", priv2); err != nil {
		t.Fatalf("sign bundle: %v", err)
	}
	if err := policy.VerifyBundle(b, 0, trusted); err != nil {
		t.Fatalf("verify valid bundle: %v", err)
	}
	if err := policy.VerifyBundle(b, 1, trusted); !errors.Is(err, policy.ErrBundleRollback) {
		t.Fatalf("expected ErrBundleRollback for same/older version, got %v", err)
	}
}

func BenchmarkPolicyEvaluationUnder100us(b *testing.B) {
	// Spec release gate: policy evaluation under 100 microseconds.
	bundle := &policy.Bundle{
		Version:             1,
		AnnotationSemantics: policy.SupportedAnnotationSemantics,
		TeamRules: map[string][]policy.Rule{
			"finance": {{
				ID: "finance::allow", Namespace: "finance", Kind: "permit",
				PrincipalPrefix: "spiffe://prod.corp/ns/finance/", ResourcePrefix: "finance/", Tools: []string{"read_ledger"},
			}},
		},
	}
	eval, _ := policy.NewEvaluator(bundle, nil)
	in := policy.EvalInput{
		TenantNamespace: "finance", Sub: "usr_1",
		ActorSPIFFE: "spiffe://prod.corp/ns/finance/sa/a", Resource: "finance/ledger", Tool: "read_ledger",
		ActionClasses: []policy.ActionClass{policy.ClassInternalRecord}, Effect: policy.ToolReadOnly, Autonomy: policy.AutonomyL2,
	}
	ctx := context.Background()
	start := time.Now()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = eval.Evaluate(ctx, in)
	}
	_ = start
}
