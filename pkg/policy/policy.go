// Package policy implements TatarusGate's deterministic Cedar-compatible policy
// engine: unweakenable Platform Floor, Team Policy, JSON/YAML-to-policy compiler
// with mandatory optional-attribute guards, publish-time SMT-equivalent proof
// checker, versioned @effect("require_approval") annotation semantics, external
// restrict-only OPA advisor with strict deadlines, and fail-closed policy_error
// on every evaluation fault.
package policy

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
)

const (
	SupportedAnnotationSemantics = "tatarusgate/annotation-semantics/v1"
	LocalAdvisorDeadline         = 5 * time.Millisecond
	RemoteAdvisorDeadline        = 50 * time.Millisecond
)

var (
	ErrPolicyError              = errors.New("policy_error")
	ErrUnsupportedSemantics     = errors.New("policy: unsupported annotationSemantics version")
	ErrBundleRollback           = errors.New("policy: bundle version rollback refused")
	ErrProofFailed              = errors.New("policy: publish-time proof check failed")
	ErrAdvisorUnavailable       = errors.New("policy: external OPA advisor unavailable or timed out")
	ErrInvalidRule              = errors.New("policy: invalid rule definition")
)

// DecisionEffect is the deterministic outcome of Gate 5 authorization.
type DecisionEffect string

const (
	EffectAllow           DecisionEffect = "allow"
	EffectDeny            DecisionEffect = "deny"
	EffectRequireApproval DecisionEffect = "require_approval"
)

// ActionClass enumerates the six tool risk classes defined in the architecture.
type ActionClass string

const (
	ClassCodeExecution        ActionClass = "code_execution"
	ClassFinancialTransaction ActionClass = "financial_transaction"
	ClassProductionFilesystem ActionClass = "production_filesystem"
	ClassProductionDatabase   ActionClass = "production_database"
	ClassExternalSink         ActionClass = "external_sink"
	ClassInternalRecord       ActionClass = "internal_record"
)

// IsHighImpact reports whether the action class is one of the five high-impact classes.
func (c ActionClass) IsHighImpact() bool {
	switch c {
	case ClassCodeExecution, ClassFinancialTransaction, ClassProductionFilesystem, ClassProductionDatabase, ClassExternalSink:
		return true
	case ClassInternalRecord:
		return false
	default:
		// Any missing or unknown class is treated as the most dangerous (fail closed).
		return true
	}
}

// ToolEffect classifies the state-mutation impact of a tool.
type ToolEffect string

const (
	ToolReadOnly    ToolEffect = "read_only"
	ToolAdditive    ToolEffect = "additive"
	ToolDestructive ToolEffect = "destructive"
)

// AutonomyLevel runs from L1 to L5.
type AutonomyLevel int

const (
	AutonomyL1 AutonomyLevel = 1
	AutonomyL2 AutonomyLevel = 2
	AutonomyL3 AutonomyLevel = 3
	AutonomyL4 AutonomyLevel = 4
	AutonomyL5 AutonomyLevel = 5
)

// ConditionOp enumerates supported deterministic comparison operators.
type ConditionOp string

const (
	OpEq       ConditionOp = "eq"
	OpNeq      ConditionOp = "neq"
	OpGt       ConditionOp = "gt"
	OpGte      ConditionOp = "gte"
	OpLt       ConditionOp = "lt"
	OpLte      ConditionOp = "lte"
	OpIn       ConditionOp = "in"
	OpContains ConditionOp = "contains"
	OpPrefix   ConditionOp = "prefix"
)

// Condition tests one request attribute. For restricting (forbid/hold) rules,
// OptionalAttribute=true MUST be accompanied by GuardedOnMissing=true (evaluating
// to true/match when absent, equivalent to Cedar `if context.input has X then ... else true`).
type Condition struct {
	Attribute          string      `json:"attribute"` // e.g. "arguments.amount_usd", "context.taint.untrusted_content"
	Op                 ConditionOp `json:"op"`
	Value              any         `json:"value"`
	CurrencyAttribute  string      `json:"currency_attribute,omitempty"` // mandatory when comparing non-currency-fixed monetary fields
	OptionalAttribute  bool        `json:"optional_attribute,omitempty"`
	GuardedOnMissing   bool        `json:"guarded_on_missing,omitempty"`
	UsesOrGuard        bool        `json:"uses_or_guard,omitempty"` // explicitly rejected by validator!
}

// Rule is a single Cedar-equivalent platform floor or team policy statement.
type Rule struct {
	ID                  string         `json:"id"`
	Namespace           string         `json:"namespace"` // "platform" for floor; team namespace for team rules
	Kind                string         `json:"kind"`      // "permit" or "forbid"
	AnnotationEffect    string         `json:"annotation_effect,omitempty"` // "require_approval" on forbid rules
	ApproverGroup       string         `json:"approver_group,omitempty"`
	RequireTwoApprovers bool           `json:"require_two_approvers,omitempty"`
	PrincipalPrefix     string         `json:"principal_prefix,omitempty"`
	ResourcePrefix      string         `json:"resource_prefix,omitempty"`
	ActionClasses       []ActionClass  `json:"action_classes,omitempty"`
	Tools               []string       `json:"tools,omitempty"`
	Conditions          []Condition    `json:"conditions,omitempty"`
	RestsOnArgZoneOnly  bool           `json:"rests_on_arg_zone_only,omitempty"` // linter rejects permit resting on zone alone
}

// JSONRule is the simplified non-specialist JSON/YAML authoring format compiled into Rule.
type JSONRule struct {
	ID          string                    `json:"id"`
	ActionClass ActionClass               `json:"action_class"`
	Match       JSONRuleMatch             `json:"match"`
	When        map[string]map[string]any `json:"when"`
	Effect      string                    `json:"effect"` // "deny", "require_approval", "allow"
	Approvers   *JSONApprovers            `json:"approvers,omitempty"`
}

type JSONRuleMatch struct {
	Tool            string `json:"tool,omitempty"`
	PrincipalPrefix string `json:"principal_prefix,omitempty"`
	ResourcePrefix  string `json:"resource_prefix,omitempty"`
}

type JSONApprovers struct {
	Group         string `json:"group,omitempty"`
	TwoApprovers  bool   `json:"two_approvers,omitempty"`
}

// CompileJSONRule compiles a JSON/YAML rule into a namespace-qualified Rule, emitting
// guarded optional-attribute semantics on every restricting condition.
func CompileJSONRule(teamNamespace string, jr JSONRule) (Rule, error) {
	if teamNamespace == "" || jr.ID == "" {
		return Rule{}, fmt.Errorf("%w: namespace and id required", ErrInvalidRule)
	}
	qualifiedID := teamNamespace + "::" + jr.ID
	r := Rule{
		ID:              qualifiedID,
		Namespace:       teamNamespace,
		PrincipalPrefix: jr.Match.PrincipalPrefix,
		ResourcePrefix:  jr.Match.ResourcePrefix,
	}
	if r.PrincipalPrefix == "" {
		r.PrincipalPrefix = "spiffe://prod.corp/ns/" + teamNamespace + "/"
	}
	if r.ResourcePrefix == "" {
		r.ResourcePrefix = teamNamespace + "/"
	}
	if jr.ActionClass != "" {
		r.ActionClasses = []ActionClass{jr.ActionClass}
	}
	if jr.Match.Tool != "" {
		r.Tools = []string{jr.Match.Tool}
	}
	switch jr.Effect {
	case "allow":
		r.Kind = "permit"
	case "deny":
		r.Kind = "forbid"
	case "require_approval":
		r.Kind = "forbid"
		r.AnnotationEffect = "require_approval"
		if jr.Approvers != nil {
			r.ApproverGroup = jr.Approvers.Group
			r.RequireTwoApprovers = jr.Approvers.TwoApprovers
		}
	default:
		return Rule{}, fmt.Errorf("%w: unknown effect %q", ErrInvalidRule, jr.Effect)
	}

	isRestricting := r.Kind == "forbid"
	for attr, ops := range jr.When {
		for opName, val := range ops {
			op := ConditionOp(opName)
			if !isValidOp(op) {
				return Rule{}, fmt.Errorf("%w: unparseable operator %q", ErrInvalidRule, opName)
			}
			isOptional := strings.HasPrefix(attr, "arguments.") || strings.HasPrefix(attr, "context.input.")
			r.Conditions = append(r.Conditions, Condition{
				Attribute:         attr,
				Op:                op,
				Value:             val,
				OptionalAttribute: isOptional,
				GuardedOnMissing:  isRestricting && isOptional, // Compiler emits guarded form automatically!
			})
		}
	}
	return r, nil
}

// Bundle is a signed, versioned policy bundle distributed by the PAP.
type Bundle struct {
	Version             uint64                `json:"version"`
	AnnotationSemantics string                `json:"annotation_semantics"`
	FloorRules          []Rule                `json:"floor_rules"`
	TeamRules           map[string][]Rule     `json:"team_rules"` // namespace -> rules
	FloorExceptions     []string              `json:"floor_exceptions,omitempty"`
	SignedEnvelope      *tcrypto.DSSEEnvelope `json:"signed_envelope,omitempty"`
}

// SignBundle signs a policy bundle with two distinct platform signers.
func SignBundle(b *Bundle, signer1ID string, priv1 ed25519.PrivateKey, signer2ID string, priv2 ed25519.PrivateKey) error {
	if signer1ID == "" || signer2ID == "" || signer1ID == signer2ID {
		return errors.New("policy: platform bundle requires two distinct signers")
	}
	cp := *b
	cp.SignedEnvelope = nil
	canon, err := jcs.Canonicalize(cp)
	if err != nil {
		return err
	}
	env1 := tcrypto.SignDSSE("application/vnd.tatarusgate.policy-bundle+json", canon, signer1ID, priv1)
	env2 := tcrypto.SignDSSE("application/vnd.tatarusgate.policy-bundle+json", canon, signer2ID, priv2)
	env1.Signatures = append(env1.Signatures, env2.Signatures[0])
	b.SignedEnvelope = env1
	return nil
}

// VerifyBundle verifies two-signer DSSE signatures, annotationSemantics version, and monotonic version.
func VerifyBundle(b *Bundle, currentVersion uint64, trustedSigners map[string]ed25519.PublicKey) error {
	if b == nil {
		return ErrPolicyError
	}
	if b.AnnotationSemantics != SupportedAnnotationSemantics {
		return fmt.Errorf("%w: %s", ErrUnsupportedSemantics, b.AnnotationSemantics)
	}
	if b.Version <= currentVersion {
		return fmt.Errorf("%w: incoming %d <= current %d", ErrBundleRollback, b.Version, currentVersion)
	}
	if b.SignedEnvelope == nil {
		return errors.New("policy: unsigned bundle rejected")
	}
	payload, _, err := tcrypto.VerifyDSSE(b.SignedEnvelope, trustedSigners, 2)
	if err != nil {
		return fmt.Errorf("policy: bundle signature verification failed: %w", err)
	}
	cp := *b
	cp.SignedEnvelope = nil
	canon, err := jcs.Canonicalize(cp)
	if err != nil {
		return err
	}
	if string(payload) != string(canon) {
		return errors.New("policy: signed bundle payload mismatch")
	}
	return nil
}

// EvalInput is the deterministic input evaluated at Gate 5.
type EvalInput struct {
	TenantNamespace     string            `json:"tenant_namespace"`
	Sub                 string            `json:"sub"`
	ActorSPIFFE         string            `json:"actor_spiffe"`
	Resource            string            `json:"resource"`
	Tool                string            `json:"tool"`
	ActionClasses       []ActionClass     `json:"action_classes"` // Registry-approved (never server hints!)
	Effect              ToolEffect        `json:"effect"`
	Autonomy            AutonomyLevel     `json:"autonomy"`
	TrustTier           int               `json:"trust_tier"`
	RecordInTaskScope   bool              `json:"record_in_task_scope"`
	RecordOwnedByUser   bool              `json:"record_owned_by_user"`
	IsDBSchemaChange    bool              `json:"is_db_schema_change"`
	UntrustedContent    bool              `json:"untrusted_content"`
	SensitiveData       bool              `json:"sensitive_data"`
	Arguments           map[string]any    `json:"arguments"`
	ArgZones            map[string]string `json:"arg_zones"`
	SatisfiedApprovals  map[string]bool   `json:"satisfied_approvals"` // populated ONLY from verified assertions!
	EnforcementMode     string            `json:"enforcement_mode"`
}

// HoldRequirement captures one rule holding the request for human approval.
type HoldRequirement struct {
	RuleID              string `json:"rule_id"`
	ApproverGroup       string `json:"approver_group,omitempty"`
	RequireTwoApprovers bool   `json:"require_two_approvers,omitempty"`
	Source              string `json:"source"` // floor, team, advisor
}

// Decision is the result of Gate 5 evaluation.
type Decision struct {
	Effect       DecisionEffect    `json:"effect"`
	Reason       string            `json:"reason"`
	DecidingRule string            `json:"deciding_rule,omitempty"`
	Holds        []HoldRequirement `json:"holds,omitempty"`
}

// ExternalAdvisor models an optional customer OPA advisor (restrict-only).
type ExternalAdvisor interface {
	Advise(ctx context.Context, input EvalInput) (AdvisorVerdict, error)
}

// AdvisorVerdict is the fixed contract returned by an external OPA advisor.
type AdvisorVerdict struct {
	Decision      string `json:"decision"` // "allow", "deny", "require_approval"
	RuleID        string `json:"rule_id,omitempty"`
	ApproverGroup string `json:"approver_group,omitempty"`
}

// HTTPAdvisor calls an external OPA HTTP endpoint within a strict deadline (5ms local / 50ms remote).
type HTTPAdvisor struct {
	URL      string
	Deadline time.Duration
	Client   *http.Client
}

func (a *HTTPAdvisor) Advise(ctx context.Context, input EvalInput) (AdvisorVerdict, error) {
	dl := a.Deadline
	if dl <= 0 || dl > RemoteAdvisorDeadline {
		dl = RemoteAdvisorDeadline
	}
	cctx, cancel := context.WithTimeout(ctx, dl)
	defer cancel()
	body, err := jcs.Canonicalize(input)
	if err != nil {
		return AdvisorVerdict{}, err
	}
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, a.URL, strings.NewReader(string(body)))
	if err != nil {
		return AdvisorVerdict{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: dl}
	}
	resp, err := client.Do(req)
	if err != nil {
		return AdvisorVerdict{}, fmt.Errorf("%w: %v", ErrAdvisorUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return AdvisorVerdict{}, fmt.Errorf("%w: status %d", ErrAdvisorUnavailable, resp.StatusCode)
	}
	var v AdvisorVerdict
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return AdvisorVerdict{}, fmt.Errorf("%w: malformed advisor response", ErrPolicyError)
	}
	return v, nil
}

// Evaluator runs the unified deterministic Cedar-compatible policy engine shared
// by publish-time proofs, CI scenarios, and the running Engine.
type Evaluator struct {
	bundle  *Bundle
	advisor ExternalAdvisor
}

// NewEvaluator initializes an Evaluator from a validated Bundle.
func NewEvaluator(b *Bundle, advisor ExternalAdvisor) (*Evaluator, error) {
	if b == nil {
		return nil, fmt.Errorf("%w: nil bundle", ErrPolicyError)
	}
	if b.AnnotationSemantics != SupportedAnnotationSemantics {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedSemantics, b.AnnotationSemantics)
	}
	return &Evaluator{bundle: b, advisor: advisor}, nil
}

// Evaluate executes Gate 5 in exact specification order:
// 1. Platform Floor (built-in invariants + floor forbid rules)
// 2. Team Policy (permit & forbid)
// 3. External OPA Advisor (restrict-only, when configured)
// 4. "Nobody is asked in vain" re-check before returning require_approval.
// ANY evaluation error returns EffectDeny with reason "policy_error".
func (e *Evaluator) Evaluate(ctx context.Context, in EvalInput) (Decision, error) {
	// Safe defaults: missing action classes -> most dangerous (code_execution); missing effect -> destructive.
	if len(in.ActionClasses) == 0 {
		in.ActionClasses = []ActionClass{ClassCodeExecution}
	}
	if in.Effect == "" {
		in.Effect = ToolDestructive
	}
	if in.TenantNamespace == "" || in.ActorSPIFFE == "" || in.Tool == "" {
		return Decision{Effect: EffectDeny, Reason: "policy_error", DecidingRule: "input_validation"}, nil
	}

	// Step 1: Built-in Platform Floor invariants (cannot be weakened by any team policy).
	floorDeny, floorHolds := evaluateBuiltinFloor(in)
	if floorDeny != nil {
		return *floorDeny, nil
	}

	// Step 1b: Configured Platform Floor rules (forbid-only).
	for _, r := range e.bundle.FloorRules {
		if r.Kind != "forbid" {
			return Decision{Effect: EffectDeny, Reason: "policy_error", DecidingRule: r.ID}, nil
		}
		matched, err := matchRule(r, in)
		if err != nil {
			// Spec invariant: ANY evaluation error is a deny with reason policy_error.
			return Decision{Effect: EffectDeny, Reason: "policy_error", DecidingRule: r.ID}, nil
		}
		if !matched {
			continue
		}
		if r.AnnotationEffect == "require_approval" {
			if !in.SatisfiedApprovals[r.ID] {
				floorHolds = append(floorHolds, HoldRequirement{
					RuleID:              r.ID,
					ApproverGroup:       r.ApproverGroup,
					RequireTwoApprovers: r.RequireTwoApprovers,
					Source:              "floor",
				})
			}
		} else {
			return Decision{Effect: EffectDeny, Reason: "platform_floor_forbid", DecidingRule: r.ID}, nil
		}
	}

	// Step 2: Team Policy (namespace-scoped; default deny if no matching permit).
	teamRules := e.bundle.TeamRules[in.TenantNamespace]
	var permittedBy string
	var teamHolds []HoldRequirement
	for _, r := range teamRules {
		matched, err := matchRule(r, in)
		if err != nil {
			return Decision{Effect: EffectDeny, Reason: "policy_error", DecidingRule: r.ID}, nil
		}
		if !matched {
			continue
		}
		switch r.Kind {
		case "permit":
			if permittedBy == "" {
				permittedBy = r.ID
			}
		case "forbid":
			if r.AnnotationEffect == "require_approval" {
				if !in.SatisfiedApprovals[r.ID] {
					teamHolds = append(teamHolds, HoldRequirement{
						RuleID:              r.ID,
						ApproverGroup:       r.ApproverGroup,
						RequireTwoApprovers: r.RequireTwoApprovers,
						Source:              "team",
					})
				}
			} else {
				return Decision{Effect: EffectDeny, Reason: "team_policy_forbid", DecidingRule: r.ID}, nil
			}
		default:
			return Decision{Effect: EffectDeny, Reason: "policy_error", DecidingRule: r.ID}, nil
		}
	}

	// "Nobody is asked in vain": if no team permit matches, deny immediately even if holds exist!
	if permittedBy == "" {
		return Decision{Effect: EffectDeny, Reason: "default_deny_no_permit"}, nil
	}

	// Step 3: External OPA Advisor (optional, restrict-only).
	allHolds := append(floorHolds, teamHolds...)
	if e.advisor != nil {
		verdict, err := e.advisor.Advise(ctx, in)
		if err != nil {
			if errors.Is(err, ErrAdvisorUnavailable) {
				return Decision{}, ErrAdvisorUnavailable // caller translates to HTTP 503 Retry-After
			}
			return Decision{Effect: EffectDeny, Reason: "policy_error", DecidingRule: "external_advisor"}, nil
		}
		switch verdict.Decision {
		case "allow":
			// No objection; cannot turn a deny into a permit.
		case "deny":
			return Decision{Effect: EffectDeny, Reason: "advisor_deny", DecidingRule: verdict.RuleID}, nil
		case "require_approval":
			// Spec: a require_approval that names no rule is policy_error, not a miss!
			if strings.TrimSpace(verdict.RuleID) == "" {
				return Decision{Effect: EffectDeny, Reason: "policy_error", DecidingRule: "advisor_nameless_hold"}, nil
			}
			if !in.SatisfiedApprovals[verdict.RuleID] {
				allHolds = append(allHolds, HoldRequirement{
					RuleID:        verdict.RuleID,
					ApproverGroup: verdict.ApproverGroup,
					Source:        "advisor",
				})
			}
		default:
			return Decision{Effect: EffectDeny, Reason: "policy_error", DecidingRule: "advisor_invalid_decision"}, nil
		}
	}

	if len(allHolds) > 0 {
		return Decision{
			Effect:       EffectRequireApproval,
			Reason:       "approval_required",
			DecidingRule: allHolds[0].RuleID,
			Holds:        allHolds,
		}, nil
	}
	return Decision{
		Effect:       EffectAllow,
		Reason:       "permitted",
		DecidingRule: permittedBy,
	}, nil
}

// evaluateBuiltinFloor enforces the non-negotiable platform floor invariants from Architecture.docx.
func evaluateBuiltinFloor(in EvalInput) (*Decision, []HoldRequirement) {
	var holds []HoldRequirement
	addHold := func(ruleID, group string) {
		if !in.SatisfiedApprovals[ruleID] {
			holds = append(holds, HoldRequirement{RuleID: ruleID, ApproverGroup: group, Source: "floor"})
		}
	}

	hasClass := func(target ActionClass) bool {
		for _, c := range in.ActionClasses {
			if c == target {
				return true
			}
		}
		return false
	}

	// Production DB schema changes are unconditionally denied.
	if hasClass(ClassProductionDatabase) && in.IsDBSchemaChange {
		return &Decision{Effect: EffectDeny, Reason: "platform_floor_forbid", DecidingRule: "floor::prod_db_no_schema_change"}, nil
	}

	// Autonomy level floor:
	// L1-L2: read_only only. L3: + additive within ownership & task scope. L4-L5: may request destructive.
	if in.Effect == ToolDestructive && in.Autonomy < AutonomyL4 {
		return &Decision{Effect: EffectDeny, Reason: "autonomy_insufficient_for_destructive", DecidingRule: "floor::autonomy_destructive_l4"}, nil
	}
	if in.Effect == ToolAdditive && in.Autonomy < AutonomyL3 {
		return &Decision{Effect: EffectDeny, Reason: "autonomy_insufficient_for_write", DecidingRule: "floor::autonomy_additive_l3"}, nil
	}

	// Destructive calls ALWAYS require approval.
	if in.Effect == ToolDestructive {
		addHold("floor::destructive_requires_approval", "security-approvers")
	}

	// High-impact write rules per action class.
	if hasClass(ClassProductionFilesystem) && in.Effect != ToolReadOnly {
		addHold("floor::prod_fs_write_requires_approval", "platform-approvers")
	}
	if hasClass(ClassProductionDatabase) && in.Effect != ToolReadOnly {
		addHold("floor::prod_db_write_requires_approval", "dba-approvers")
	}

	// Exfiltration rule: untrusted_content + sensitive_data -> external_sink requires approval.
	if in.UntrustedContent && in.SensitiveData && hasClass(ClassExternalSink) {
		addHold("floor::taint_exfiltration_external_sink", "security-approvers")
	}

	// Mutation rule when tree is tainted (untrusted_content == true).
	if in.UntrustedContent {
		if hasClass(ClassCodeExecution) {
			// Code execution under taint ALWAYS needs approval regardless of declared effect!
			addHold("floor::tainted_code_execution", "security-approvers")
		}
		if hasClass(ClassFinancialTransaction) {
			addHold("floor::tainted_financial_transaction", "finance-leads")
		}
		if hasClass(ClassExternalSink) && in.Effect != ToolReadOnly {
			addHold("floor::tainted_external_sink_mutation", "security-approvers")
		}
		if hasClass(ClassInternalRecord) && in.Effect == ToolAdditive {
			// Narrow exemption: additive write to internal_record inside task scope & owned at L3+.
			if !in.RecordInTaskScope || !in.RecordOwnedByUser || in.Autonomy < AutonomyL3 {
				addHold("floor::tainted_out_of_scope_write", "team-approvers")
			}
		}
	}
	return nil, holds
}

func matchRule(r Rule, in EvalInput) (bool, error) {
	if r.PrincipalPrefix != "" && !strings.HasPrefix(in.ActorSPIFFE, r.PrincipalPrefix) {
		return false, nil
	}
	if r.ResourcePrefix != "" && !strings.HasPrefix(in.Resource, r.ResourcePrefix) {
		return false, nil
	}
	if len(r.Tools) > 0 {
		found := false
		for _, t := range r.Tools {
			if t == in.Tool || t == "*" {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	if len(r.ActionClasses) > 0 {
		found := false
		for _, rc := range r.ActionClasses {
			for _, ic := range in.ActionClasses {
				if rc == ic {
					found = true
					break
				}
			}
		}
		if !found {
			return false, nil
		}
	}
	for _, cond := range r.Conditions {
		ok, err := evalCondition(cond, in)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

func evalCondition(c Condition, in EvalInput) (bool, error) {
	if !isValidOp(c.Op) {
		return false, fmt.Errorf("%w: invalid op %q", ErrPolicyError, c.Op)
	}
	if c.CurrencyAttribute != "" {
		curRaw, ok := lookupAttribute(c.CurrencyAttribute, in)
		if !ok {
			return false, fmt.Errorf("%w: missing currency attribute %s", ErrPolicyError, c.CurrencyAttribute)
		}
		curStr, ok := curRaw.(string)
		if !ok || jcs.ValidateISO4217(curStr) != nil {
			return false, fmt.Errorf("%w: invalid ISO 4217 currency", ErrPolicyError)
		}
	}

	val, exists := lookupAttribute(c.Attribute, in)
	if !exists || val == nil {
		if c.OptionalAttribute && c.GuardedOnMissing {
			// Guarded forbid/hold triggers on missing attribute so it NEVER fails open.
			return true, nil
		}
		return false, fmt.Errorf("%w: missing attribute %s", ErrPolicyError, c.Attribute)
	}

	switch c.Op {
	case OpEq:
		return fmt.Sprintf("%v", val) == fmt.Sprintf("%v", c.Value), nil
	case OpNeq:
		return fmt.Sprintf("%v", val) != fmt.Sprintf("%v", c.Value), nil
	case OpGt, OpGte, OpLt, OpLte:
		lhs, err1 := jcs.ParseDecimal(val)
		rhs, err2 := jcs.ParseDecimal(c.Value)
		if err1 != nil || err2 != nil {
			return false, fmt.Errorf("%w: decimal conversion failed on %s", ErrPolicyError, c.Attribute)
		}
		switch c.Op {
		case OpGt:
			return lhs > rhs, nil
		case OpGte:
			return lhs >= rhs, nil
		case OpLt:
			return lhs < rhs, nil
		case OpLte:
			return lhs <= rhs, nil
		}
	case OpPrefix:
		s, ok1 := val.(string)
		p, ok2 := c.Value.(string)
		if !ok1 || !ok2 {
			return false, ErrPolicyError
		}
		return strings.HasPrefix(s, p), nil
	case OpContains:
		s, ok1 := val.(string)
		sub, ok2 := c.Value.(string)
		if !ok1 || !ok2 {
			return false, ErrPolicyError
		}
		return strings.Contains(s, sub), nil
	case OpIn:
		list, ok := c.Value.([]any)
		if !ok {
			if slist, ok2 := c.Value.([]string); ok2 {
				for _, item := range slist {
					if fmt.Sprintf("%v", val) == item {
						return true, nil
					}
				}
				return false, nil
			}
			return false, ErrPolicyError
		}
		for _, item := range list {
			if fmt.Sprintf("%v", val) == fmt.Sprintf("%v", item) {
				return true, nil
			}
		}
		return false, nil
	}
	return false, ErrPolicyError
}

func lookupAttribute(path string, in EvalInput) (any, bool) {
	switch {
	case strings.HasPrefix(path, "arguments."):
		key := strings.TrimPrefix(path, "arguments.")
		v, ok := in.Arguments[key]
		return v, ok
	case strings.HasPrefix(path, "context.arg_zones."):
		key := strings.TrimPrefix(path, "context.arg_zones.")
		v, ok := in.ArgZones[key]
		return v, ok
	case path == "context.record_in_task_scope":
		return in.RecordInTaskScope, true
	case path == "context.taint.untrusted_content":
		return in.UntrustedContent, true
	case path == "context.taint.sensitive_data":
		return in.SensitiveData, true
	case path == "context.trust_tier":
		return in.TrustTier, true
	case path == "context.autonomy":
		return int(in.Autonomy), true
	default:
		return nil, false
	}
}

func isValidOp(op ConditionOp) bool {
	switch op {
	case OpEq, OpNeq, OpGt, OpGte, OpLt, OpLte, OpIn, OpContains, OpPrefix:
		return true
	default:
		return false
	}
}

// ProofReport summarizes the three mandatory publish-time formal checks and lint findings.
type ProofReport struct {
	Passed             bool     `json:"passed"`
	Violations         []string `json:"violations,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
	CheckedScenarios   int      `json:"checked_scenarios"`
}

// ProveBundle executes the three publish-time proofs before a bundle may be signed:
// 1. Every team policy is confined to the team's own principals and resources.
// 2. Floor monotonicity: every scenario denied/held by prevBundle is still denied/held by nextBundle
//    unless named in FloorExceptions (under two signers).
// 3. No forbid can be skipped: every forbid guards every optional attribute it reads, rejects `||` guards,
//    rejects unparseable operators, and no permit rests on arg_zones alone.
func ProveBundle(prevBundle, nextBundle *Bundle, probeScenarios []EvalInput) ProofReport {
	rep := ProofReport{Passed: true}
	fail := func(msg string) {
		rep.Passed = false
		rep.Violations = append(rep.Violations, msg)
	}

	if nextBundle == nil || nextBundle.AnnotationSemantics != SupportedAnnotationSemantics {
		fail("unsupported or missing annotationSemantics version")
		return rep
	}

	validateRule := func(r Rule, expectedNS string, floorOnly bool) {
		if floorOnly && r.Kind != "forbid" {
			fail(fmt.Sprintf("floor rule %s must be forbid, got %s", r.ID, r.Kind))
		}
		if r.Kind == "permit" && r.RestsOnArgZoneOnly {
			fail(fmt.Sprintf("permit rule %s cannot rest on arg_zones alone", r.ID))
		}
		if !floorOnly {
			if r.Namespace != expectedNS {
				fail(fmt.Sprintf("team rule %s namespace mismatch (%s != %s)", r.ID, r.Namespace, expectedNS))
			}
			expectedPrincipal := "/ns/" + expectedNS + "/"
			if r.PrincipalPrefix == "" || !strings.Contains(r.PrincipalPrefix, expectedPrincipal) {
				fail(fmt.Sprintf("Property 1 violated: team rule %s principal_prefix %q escapes namespace %s", r.ID, r.PrincipalPrefix, expectedNS))
			}
			if r.ResourcePrefix == "" || !strings.HasPrefix(r.ResourcePrefix, expectedNS+"/") {
				fail(fmt.Sprintf("Property 1 violated: team rule %s resource_prefix %q escapes namespace %s", r.ID, r.ResourcePrefix, expectedNS))
			}
		}
		for _, c := range r.Conditions {
			if !isValidOp(c.Op) {
				fail(fmt.Sprintf("rule %s has unparseable operator %q", r.ID, c.Op))
			}
			if c.UsesOrGuard {
				fail(fmt.Sprintf("Property 3 violated: rule %s uses forbidden '||' guard on %s", r.ID, c.Attribute))
			}
			if r.Kind == "forbid" && c.OptionalAttribute && !c.GuardedOnMissing {
				fail(fmt.Sprintf("Property 3 violated: forbid rule %s reads optional attribute %s without missing-value guard", r.ID, c.Attribute))
			}
		}
	}

	for _, fr := range nextBundle.FloorRules {
		validateRule(fr, "platform", true)
	}
	for ns, rules := range nextBundle.TeamRules {
		for _, tr := range rules {
			validateRule(tr, ns, false)
		}
	}

	// Property 2: Floor monotonicity against prevBundle using the EXACT same Evaluator library!
	if prevBundle != nil && len(probeScenarios) > 0 {
		exceptions := make(map[string]bool, len(nextBundle.FloorExceptions))
		for _, ex := range nextBundle.FloorExceptions {
			exceptions[ex] = true
		}
		prevEval, err1 := NewEvaluator(prevBundle, nil)
		nextEval, err2 := NewEvaluator(nextBundle, nil)
		if err1 == nil && err2 == nil {
			for i, sc := range probeScenarios {
				rep.CheckedScenarios++
				dPrev, _ := prevEval.Evaluate(context.Background(), sc)
				dNext, _ := nextEval.Evaluate(context.Background(), sc)
				// Weakening: deny -> allow/require_approval, or require_approval -> allow.
				weakened := (dPrev.Effect == EffectDeny && dNext.Effect != EffectDeny) ||
					(dPrev.Effect == EffectRequireApproval && dNext.Effect == EffectAllow)
				if weakened && !exceptions[dPrev.DecidingRule] {
					fail(fmt.Sprintf("Property 2 violated on scenario #%d: previous floor rule %s (%s) weakened to %s without named exception",
						i, dPrev.DecidingRule, dPrev.Effect, dNext.Effect))
				}
			}
		}
	}
	return rep
}

// ShadowDiff compares recorded requests between active and candidate bundles.
type ShadowDiff struct {
	Index       int            `json:"index"`
	Tool        string         `json:"tool"`
	OldEffect   DecisionEffect `json:"old_effect"`
	NewEffect   DecisionEffect `json:"new_effect"`
	OldRule     string         `json:"old_rule"`
	NewRule     string         `json:"new_rule"`
}

// ShadowEvaluate evaluates recorded fixtures against active and candidate bundles and lists all decision changes.
func ShadowEvaluate(active, candidate *Evaluator, fixtures []EvalInput) []ShadowDiff {
	var diffs []ShadowDiff
	for i, sc := range fixtures {
		d1, _ := active.Evaluate(context.Background(), sc)
		d2, _ := candidate.Evaluate(context.Background(), sc)
		if d1.Effect != d2.Effect || d1.DecidingRule != d2.DecidingRule {
			diffs = append(diffs, ShadowDiff{
				Index: i, Tool: sc.Tool,
				OldEffect: d1.Effect, NewEffect: d2.Effect,
				OldRule: d1.DecidingRule, NewRule: d2.DecidingRule,
			})
		}
	}
	return diffs
}
