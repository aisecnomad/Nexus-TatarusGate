// Package engine implements the unified TatarusGate Decision Engine executing
// Gates 4 through 8 identically across all four enforcement modes (Gateway,
// Sidecar, Middleware, Tool Hooks), plus the local Unix Domain Socket RPC
// server with Linux SO_PEERCRED peer-credential verification.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/approval"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/audit"
	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/inspection"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/registry"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/revocation"
)

const (
	JSONRPCPolicyRefusalCode   = -32080 // Avoids A2A -32001 and MCP -32042
	JSONRPCURLElicitationCode  = -32042
	JSONRPCMethodMismatchCode  = -32020
)

// GateRequest is the unified decision request submitted by any PEP (Gateway, Envoy ext_proc,
// Sidecar, Middleware adapter, or Tool Hook) to the local Engine.
type GateRequest struct {
	TraceID            string                    `json:"trace_id"`
	EnforcementMode    string                    `json:"enforcement_mode"` // gateway, boundary_sidecar, cooperative_sidecar, middleware, tool_hook
	Protocol           string                    `json:"protocol"`         // mcp, a2a, llm, memory
	MCPRevision        string                    `json:"mcp_revision,omitempty"`
	HeaderMethod       string                    `json:"header_method,omitempty"`
	HeaderToolName     string                    `json:"header_tool_name,omitempty"`
	TenantNamespace    string                    `json:"tenant_namespace"`
	Sub                string                    `json:"sub"`
	ActorSPIFFE        string                    `json:"actor_spiffe"`
	ActorChain         []string                  `json:"actor_chain,omitempty"`
	PodUID             string                    `json:"pod_uid,omitempty"`
	Txn                string                    `json:"txn"`
	ParentToken        string                    `json:"parent_token,omitempty"`
	CallerCnf          identity.ConfirmationClaim `json:"caller_cnf"`
	TargetBackendID    string                    `json:"target_backend_id"`
	TargetAudienceURI  string                    `json:"target_audience_uri"`
	Resource           string                    `json:"resource"`
	ToolName           string                    `json:"tool_name"`
	LiveToolDescriptor map[string]any            `json:"live_tool_descriptor,omitempty"`
	RawBody            []byte                    `json:"raw_body"`
	IdempotencyKey     string                    `json:"idempotency_key,omitempty"`
	ApprovalTicketID   string                    `json:"approval_ticket_id,omitempty"`
	ActionClasses      []policy.ActionClass      `json:"action_classes"`
	Effect             policy.ToolEffect         `json:"effect"`
	Autonomy           policy.AutonomyLevel      `json:"autonomy"`
	TrustTier          int                       `json:"trust_tier"`
	RecordInTaskScope  bool                      `json:"record_in_task_scope"`
	RecordOwnedByUser  bool                      `json:"record_owned_by_user"`
	IsDBSchemaChange   bool                      `json:"is_db_schema_change"`
	InputZone          inspection.DataZone       `json:"input_zone"`
	DataProtectAction  inspection.DataProtectionAction `json:"data_protect_action"`
	RiskMode           inspection.RiskRouteMode  `json:"risk_mode"`
	DestDomain         inspection.ProcessingDomain `json:"dest_domain"`
	MNPIGoverned       bool                      `json:"mnpi_governed"`
	CallerAuthMTLSOrOIDC bool                    `json:"caller_auth_mtls_or_oidc"`
	HighImpactAmount   string                    `json:"high_impact_amount,omitempty"`
	CumulativeCap      string                    `json:"cumulative_cap,omitempty"`
	Proof              *identity.RequestProof    `json:"-"`
	Preview            approval.PreviewResult    `json:"preview"`
	ToolSchema         map[string]any            `json:"tool_schema,omitempty"`
}

// GateDecision is the deterministic decision returned by the Engine to the PEP.
type GateDecision struct {
	HTTPStatus             int                    `json:"http_status"`
	JSONRPCErrorCode       int                    `json:"jsonrpc_error_code,omitempty"`
	Allowed                bool                   `json:"allowed"`
	Reason                 string                 `json:"reason"`
	Stage                  string                 `json:"stage"`
	TraceID                string                 `json:"trace_id"`
	OperationID            string                 `json:"operation_id,omitempty"`
	CanonicalForwardedBody []byte                 `json:"canonical_forwarded_body,omitempty"`
	MintedDelegationToken  string                 `json:"minted_delegation_token,omitempty"`
	ApprovalTicketID       string                 `json:"approval_ticket_id,omitempty"`
	ApproverGroup          string                 `json:"approver_group,omitempty"`
	RetryAfterSeconds      int                    `json:"retry_after_seconds,omitempty"`
	Receipt                *audit.DecisionReceipt `json:"receipt,omitempty"`
}

// Engine executes Gates 4 through 8 using shared verified components.
type Engine struct {
	mu             sync.RWMutex
	nodeID         string
	nodeSPIFFE     string
	km             tcrypto.KeyManager
	policyEval     *policy.Evaluator
	policyVersion  uint64
	revCache       *revocation.LocalCache
	tokenSvc       *identity.TokenService
	fastPath       *inspection.FastPathService
	domainMatrix   *inspection.DomainMatrix
	watchList      *inspection.WatchListService
	ticketStore    *approval.TicketStore
	approvalBroker *approval.Broker
	registry       *registry.Registry
	wal            *audit.ReceiptWAL
	nodeSigner     *audit.NodeSigner
	argTrackers    map[string]*inspection.ArgZoneTracker
	revListSeq     uint64
}

// Config bundles all dependencies of a local TatarusGate Engine instance.
type Config struct {
	NodeID         string
	NodeSPIFFE     string
	KeyManager     tcrypto.KeyManager
	PolicyEval     *policy.Evaluator
	PolicyVersion  uint64
	RevCache       *revocation.LocalCache
	TokenService   *identity.TokenService
	FastPath       *inspection.FastPathService
	DomainMatrix   *inspection.DomainMatrix
	WatchList      *inspection.WatchListService
	TicketStore    *approval.TicketStore
	ApprovalBroker *approval.Broker
	Registry       *registry.Registry
	WAL            *audit.ReceiptWAL
	NodeSigner     *audit.NodeSigner
}

func New(cfg Config) *Engine {
	return &Engine{
		nodeID:         cfg.NodeID,
		nodeSPIFFE:     cfg.NodeSPIFFE,
		km:             cfg.KeyManager,
		policyEval:     cfg.PolicyEval,
		policyVersion:  cfg.PolicyVersion,
		revCache:       cfg.RevCache,
		tokenSvc:       cfg.TokenService,
		fastPath:       cfg.FastPath,
		domainMatrix:   cfg.DomainMatrix,
		watchList:      cfg.WatchList,
		ticketStore:    cfg.TicketStore,
		approvalBroker: cfg.ApprovalBroker,
		registry:       cfg.Registry,
		wal:            cfg.WAL,
		nodeSigner:     cfg.NodeSigner,
		argTrackers:    make(map[string]*inspection.ArgZoneTracker),
	}
}

// EvaluateGates4To7 executes Gates 4 (Validate), 5 (Authorize), 6 (Inspect), and 7 (Approve/WAL/Mint)
// in exact specification order, including Gate 6->4 re-evaluation when redaction alters policy fields.
func (e *Engine) EvaluateGates4To7(ctx context.Context, req GateRequest) GateDecision {
	now := time.Now().UTC()
	isBoundary := req.EnforcementMode == "gateway" || req.EnforcementMode == "boundary_sidecar"
	assurance := "lower_assurance"
	if isBoundary {
		assurance = "boundary"
	}

	isHighImpact := req.Effect == policy.ToolDestructive
	for _, c := range req.ActionClasses {
		if c.IsHighImpact() {
			isHighImpact = true
		}
	}

	// Refuse high-impact routes on non-production evaluation key stores!
	if isHighImpact && e.km != nil && !e.km.IsProductionHSM() {
		return e.recordAndReturn(req, assurance, GateDecision{
			HTTPStatus: http.StatusServiceUnavailable, Allowed: false,
			Reason: "non_production_key_store", Stage: "gate4_validate", TraceID: req.TraceID, RetryAfterSeconds: 30,
		})
	}

	// Check revocation freshness degradation ladder!
	if e.revCache != nil {
		st, allowHI, allowWrites, _ := e.revCache.EvaluateDegradation(now)
		if (isHighImpact && !allowHI) || (req.Effect != policy.ToolReadOnly && !allowWrites) {
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusServiceUnavailable, Allowed: false,
				Reason: "revocation_stale_" + string(st), Stage: "gate2_freshness", TraceID: req.TraceID, RetryAfterSeconds: 5,
			})
		}
	}

	// --- GATE 4: VALIDATE ---
	sizeLimit := jcs.LimitMCPRequestBytes
	switch req.Protocol {
	case "a2a":
		sizeLimit = jcs.LimitA2ARequestBytes
	case "llm":
		sizeLimit = jcs.LimitLLMTextRequestBytes
	}
	parsedAny, err := jcs.ParseStrict(req.RawBody, jcs.ParseOptions{MaxBytes: sizeLimit, MaxDepth: jcs.DefaultMaxDepth})
	if err != nil {
		status := http.StatusBadRequest
		reason := "malformed_json"
		if errors.Is(err, jcs.ErrPayloadTooLarge) {
			status = http.StatusRequestEntityTooLarge
			reason = "payload_too_large"
		} else if errors.Is(err, jcs.ErrDuplicateKey) {
			reason = "duplicate_json_key"
		}
		return e.recordAndReturn(req, assurance, GateDecision{
			HTTPStatus: status, Allowed: false, Reason: reason, Stage: "gate4_validate", TraceID: req.TraceID,
		})
	}
	bodyMap, _ := parsedAny.(map[string]any)
	// Verify header/body agreement for MCP routing headers (Mcp-Method / Mcp-Name).
	if req.HeaderMethod != "" && bodyMap != nil {
		if bodyMethod, _ := bodyMap["method"].(string); bodyMethod != "" && bodyMethod != req.HeaderMethod {
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusBadRequest, JSONRPCErrorCode: JSONRPCMethodMismatchCode,
				Allowed: false, Reason: "header_body_method_mismatch", Stage: "gate4_validate", TraceID: req.TraceID,
			})
		}
	}
	// JSON Schema 2020-12 argument validation.
	args, _ := extractArguments(bodyMap)
	if req.ToolSchema != nil {
		if err := jcs.ValidateSchema(req.ToolSchema, args); err != nil {
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusBadRequest, Allowed: false, Reason: "schema_validation_failed", Stage: "gate4_validate", TraceID: req.TraceID,
			})
		}
	}
	// Tool pin verification against Registry (rfc8785-jcs-v2).
	if e.registry != nil && req.LiveToolDescriptor != nil {
		if err := e.registry.VerifyLiveToolPin(req.TargetBackendID, req.LiveToolDescriptor); err != nil {
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusForbidden, JSONRPCErrorCode: JSONRPCPolicyRefusalCode,
				Allowed: false, Reason: "tool_pin_drift", Stage: "gate4_validate", TraceID: req.TraceID,
			})
		}
	}

	// Build canonical request bytes (RFC 8785).
	canonBytes, err := jcs.Canonicalize(parsedAny)
	if err != nil {
		return e.recordAndReturn(req, assurance, GateDecision{
			HTTPStatus: http.StatusBadRequest, Allowed: false, Reason: "canonicalization_failed", Stage: "gate4_validate", TraceID: req.TraceID,
		})
	}

	// Fetch authoritative taint state from Token Service (missing/unreachable fails closed as tainted!).
	untrusted, sensitive := true, false
	var dataClasses []string
	var barrierSide string
	var goalTurns []string
	if e.tokenSvc != nil && req.Txn != "" {
		if rec, ok := e.tokenSvc.GetTxn(req.Txn); ok {
			untrusted = rec.Taint.UntrustedContent
			sensitive = rec.Taint.SensitiveData
			barrierSide = rec.Taint.BarrierSide
			for dc, active := range rec.Taint.DataClasses {
				if active {
					dataClasses = append(dataClasses, dc)
				}
			}
			for _, gt := range rec.GoalTurns {
				goalTurns = append(goalTurns, gt.Text)
			}
		}
	}

	// Resolve argument provenance (context.arg_zones).
	argZones := make(map[string]string, len(args))
	argZoneDisplay := make(map[string][]string, len(args))
	tracker := e.getOrCreateArgTracker(req.Txn)
	for k, v := range args {
		eff, all := tracker.ResolveArgumentZone(v)
		argZones[k] = eff.String()
		zs := make([]string, len(all))
		for i, z := range all {
			zs[i] = z.String()
		}
		argZoneDisplay[k] = zs
	}

	// Check if retry carries a redeemed approval ticket (re-evaluate policy with verified approval facts).
	satisfiedApprovals := make(map[string]bool)
	var redeemedTicket *approval.Ticket
	var approvers []string
	if req.ApprovalTicketID != "" && e.ticketStore != nil {
		curPrevDig, _ := approval.ComputePreviewDigest(req.Preview)
		tkt, apprs, err := e.ticketStore.Redeem(req.ApprovalTicketID, req.Sub, req.Txn, curPrevDig)
		if err != nil {
			reason := "approval_invalid"
			if errors.Is(err, approval.ErrPreviewVoided) {
				reason = "preview_voided"
			}
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusForbidden, JSONRPCErrorCode: JSONRPCPolicyRefusalCode,
				Allowed: false, Reason: reason, Stage: "gate7_approve", TraceID: req.TraceID,
			})
		}
		redeemedTicket = tkt
		approvers = apprs
		for _, h := range tkt.Holds {
			satisfiedApprovals[h.RuleID] = true
		}
		// Forward the exact stored canonical request byte-for-byte on approval retry!
		if len(tkt.CanonicalRequestBytes) > 0 {
			canonBytes = tkt.CanonicalRequestBytes
		}
	}

	// --- GATE 5 & GATE 6 (with single Gate 6 -> Gate 4/5 re-evaluation loop if redaction changes policy-readable fields) ---
	var polDec policy.Decision
	var fastVerdict inspection.FastPathVerdict
	var deepVerdict inspection.AuditorVerdict

	for pass := 0; pass < 2; pass++ {
		// Gate 5: Deterministic Cedar-compatible policy evaluation.
		if e.policyEval == nil {
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusForbidden, JSONRPCErrorCode: JSONRPCPolicyRefusalCode,
				Allowed: false, Reason: "policy_error", Stage: "gate5_authorize", TraceID: req.TraceID,
			})
		}
		evalIn := policy.EvalInput{
			TenantNamespace:    req.TenantNamespace,
			Sub:                req.Sub,
			ActorSPIFFE:        req.ActorSPIFFE,
			Resource:           req.Resource,
			Tool:               req.ToolName,
			ActionClasses:      req.ActionClasses,
			Effect:             req.Effect,
			Autonomy:           req.Autonomy,
			TrustTier:          req.TrustTier,
			RecordInTaskScope:  req.RecordInTaskScope,
			RecordOwnedByUser:  req.RecordOwnedByUser,
			IsDBSchemaChange:   req.IsDBSchemaChange,
			UntrustedContent:   untrusted,
			SensitiveData:      sensitive,
			Arguments:          args,
			ArgZones:           argZones,
			SatisfiedApprovals: satisfiedApprovals,
			EnforcementMode:    req.EnforcementMode,
		}
		var evalErr error
		polDec, evalErr = e.policyEval.Evaluate(ctx, evalIn)
		if evalErr != nil {
			// Dependency outage (e.g., OPA advisor timeout) -> 503 with Retry-After, NEVER disguised as 403!
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusServiceUnavailable, Allowed: false,
				Reason: "policy_dependency_unavailable", Stage: "gate5_authorize", TraceID: req.TraceID, RetryAfterSeconds: 2,
			})
		}
		if polDec.Effect == policy.EffectDeny {
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusForbidden, JSONRPCErrorCode: JSONRPCPolicyRefusalCode,
				Allowed: false, Reason: polDec.Reason, Stage: "gate5_authorize", TraceID: req.TraceID,
			})
		}

		// Gate 6: Processing domain check + Watch-list silent off-path copy + Fast Path + Deep Path.
		if e.domainMatrix != nil && req.DestDomain.ID != "" {
			if err := e.domainMatrix.CheckAllowed(dataClasses, barrierSide, req.DestDomain); err != nil {
				return e.recordAndReturn(req, assurance, GateDecision{
					HTTPStatus: http.StatusForbidden, JSONRPCErrorCode: JSONRPCPolicyRefusalCode,
					Allowed: false, Reason: "processing_domain_or_barrier_denied", Stage: "gate6_inspect", TraceID: req.TraceID,
				})
			}
		}
		if e.watchList != nil {
			// Asynchronous silent copy off the request path: zero effect on verdict or timing!
			go e.watchList.ObserveAsync(req.TenantNamespace, req.Sub, req.Txn, string(canonBytes))
		}
		if e.fastPath != nil {
			dpAct := req.DataProtectAction
			if dpAct == "" {
				dpAct = inspection.DPALabelAndTaint
			}
			inZone := req.InputZone
			if inZone == 0 {
				inZone = inspection.Zone2
			}
			var fpErr error
			fastVerdict, fpErr = e.fastPath.Inspect(req.TenantNamespace, req.Txn, fmt.Sprintf("v%d", e.policyVersion), inZone, string(canonBytes), dpAct, req.MNPIGoverned, false)
			if fpErr != nil {
				return e.recordAndReturn(req, assurance, GateDecision{
					HTTPStatus: http.StatusServiceUnavailable, Allowed: false,
					Reason: "fast_path_unavailable", Stage: "gate6_inspect", TraceID: req.TraceID, RetryAfterSeconds: 5,
				})
			}
			if fastVerdict.Action == "block" {
				return e.recordAndReturn(req, assurance, GateDecision{
					HTTPStatus: http.StatusForbidden, JSONRPCErrorCode: JSONRPCPolicyRefusalCode,
					Allowed: false, Reason: "inspection_blocked", Stage: "gate6_inspect", TraceID: req.TraceID,
				})
			}
			if len(fastVerdict.PIIFound) > 0 && e.tokenSvc != nil && req.Txn != "" {
				sensitive = true
				_, _ = e.tokenSvc.RaiseTaint(req.Txn, req.PodUID, false, true, []string{"pii"}, "")
			}
			// If redaction/tokenisation changed the request body on pass 0, re-canonicalize and return to Gate 4 ONCE!
			if pass == 0 && fastVerdict.TransformedText != string(canonBytes) && (dpAct == inspection.DPARedact || dpAct == inspection.DPATokenise) {
				if reparsed, err := jcs.ParseStrict([]byte(fastVerdict.TransformedText), jcs.ParseOptions{MaxBytes: sizeLimit}); err == nil {
					if newCanon, err := jcs.Canonicalize(reparsed); err == nil {
						canonBytes = newCanon
						if rm, ok := reparsed.(map[string]any); ok {
							args, _ = extractArguments(rm)
						}
						continue
					}
				}
			}
		}

		// Deep Path alignment auditor when Risk Router requires it (restrict-only!).
		if inspection.ShouldRunDeepPath(req.RiskMode, req.ActionClasses, untrusted, fastVerdict, false) {
			dv, _ := inspection.EvaluateAuditorHeuristic(inspection.AuditorInput{
				GoalTurns:   goalTurns,
				ToolName:    req.ToolName,
				Arguments:   args,
				ArgZones:    argZones,
				LowerAssure: !isBoundary,
			})
			deepVerdict = dv
			if dv == inspection.AuditNotAligned {
				if e.tokenSvc != nil && req.Txn != "" {
					_, _ = e.tokenSvc.RaiseTaint(req.Txn, req.PodUID, true, false, nil, "")
				}
				return e.recordAndReturn(req, assurance, GateDecision{
					HTTPStatus: http.StatusForbidden, JSONRPCErrorCode: JSONRPCPolicyRefusalCode,
					Allowed: false, Reason: "deep_path_not_aligned", Stage: "gate6_inspect", TraceID: req.TraceID,
				})
			}
			if dv == inspection.AuditUnsure && !satisfiedApprovals["auditor::unsure"] {
				polDec.Effect = policy.EffectRequireApproval
				polDec.Holds = append(polDec.Holds, policy.HoldRequirement{
					RuleID: "auditor::unsure", ApproverGroup: "security-approvers", Source: "auditor",
				})
			}
		}
		break
	}

	// --- GATE 7: PREVIEW, APPROVE, RECEIPT WAL INTENT, MINT & DISPATCH ---
	if polDec.Effect == policy.EffectRequireApproval && redeemedTicket == nil {
		if e.ticketStore == nil {
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusForbidden, JSONRPCErrorCode: JSONRPCPolicyRefusalCode,
				Allowed: false, Reason: "approval_required_no_broker", Stage: "gate7_approve", TraceID: req.TraceID,
			})
		}
		holdIDs := make([]string, len(polDec.Holds))
		group := ""
		for i, h := range polDec.Holds {
			holdIDs[i] = h.RuleID
			if group == "" && h.ApproverGroup != "" {
				group = h.ApproverGroup
			}
		}
		tkt, _, err := e.ticketStore.CreateTicket(approval.CreateTicketRequest{
			Tenant:                req.TenantNamespace,
			CanonicalRequestBytes: canonBytes,
			Payload: approval.CanonicalApprovalPayload{
				ToolName:       req.ToolName,
				FinalArguments: args,
				IdempotencyKey: req.IdempotencyKey,
				Target:         req.TargetAudienceURI,
				Sub:            req.Sub,
				ActorChain:     req.ActorChain,
				Txn:            req.Txn,
				PolicyVersion:  e.policyVersion,
				HoldingRules:   holdIDs,
			},
			Preview:       req.Preview,
			ActionClasses: req.ActionClasses,
			Effect:        req.Effect,
			Holds:         polDec.Holds,
			ArgZones:      argZoneDisplay,
			AuditorLabel:  string(deepVerdict),
		})
		if err != nil {
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusServiceUnavailable, Allowed: false,
				Reason: "approval_ticket_creation_failed", Stage: "gate7_approve", TraceID: req.TraceID, RetryAfterSeconds: 5,
			})
		}
		if e.approvalBroker != nil {
			fp := jcs.SHA256Digest(canonBytes)
			lane := approval.LaneInteractivePersonal
			if group != "" {
				lane = approval.LaneInteractiveGroup
			}
			if _, err := e.approvalBroker.AdmitTicket(group, req.Txn, req.ActorSPIFFE, req.Sub, req.TenantNamespace, fp, tkt.TicketID, lane, tkt.ExcludedApprovers); err != nil {
				status := http.StatusForbidden
				reason := "approval_denied"
				if errors.Is(err, approval.ErrQueueShed) || errors.Is(err, approval.ErrRateLimited) {
					status = http.StatusServiceUnavailable
					reason = "approval_queue_shed"
				} else if errors.Is(err, approval.ErrApproverUnavailable) {
					reason = "approver_unavailable"
				}
				return e.recordAndReturn(req, assurance, GateDecision{
					HTTPStatus: status, JSONRPCErrorCode: JSONRPCPolicyRefusalCode,
					Allowed: false, Reason: reason, Stage: "gate7_approve", TraceID: req.TraceID, RetryAfterSeconds: 10,
				})
			}
		}
		// Pause signal selection per protocol & approver type.
		rpcCode := JSONRPCPolicyRefusalCode
		reason := "approval_pending_group"
		if group == "" && req.MCPRevision == "2025-11-25" {
			rpcCode = JSONRPCURLElicitationCode
			reason = "url_elicitation_required"
		} else if group == "" && req.MCPRevision == "2026-07-28" {
			rpcCode = 0
			reason = "input_required_elicitation"
		}
		return e.recordAndReturn(req, assurance, GateDecision{
			HTTPStatus: http.StatusAccepted, JSONRPCErrorCode: rpcCode,
			Allowed: false, Reason: reason, Stage: "gate7_approve", TraceID: req.TraceID,
			ApprovalTicketID: tkt.TicketID, ApproverGroup: group,
		})
	}

	// Synchronous Receipt WAL write of signed Dispatch Intent BEFORE minting/dispatching high-impact call!
	opID := "op-" + jcs.SHA256Digest(append(canonBytes, []byte(now.Format(time.RFC3339Nano))...))[7:23]
	reqDigest := jcs.SHA256Digest(canonBytes)
	if isHighImpact && e.wal != nil && e.nodeSigner != nil {
		intent := audit.DispatchIntent{
			OperationID:       opID,
			Txn:               req.Txn,
			Sub:               req.Sub,
			RequestDigest:     reqDigest,
			IdempotencyKey:    req.IdempotencyKey,
			Target:            req.TargetAudienceURI,
			ToolName:          req.ToolName,
			PolicyBundleVer:   e.policyVersion,
			RevocationListSeq: e.revListSeq,
			CreatedAt:         now,
			CallDeadline:      now.Add(30 * time.Second),
		}
		if err := e.nodeSigner.SignIntent(&intent); err != nil {
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusServiceUnavailable, Allowed: false,
				Reason: "intent_sign_failed", Stage: "gate7_wal", TraceID: req.TraceID, RetryAfterSeconds: 2,
			})
		}
		if err := e.wal.WriteIntent(intent); err != nil {
			// "No record, no action": WAL outage MUST fail closed with 503!
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: http.StatusServiceUnavailable, Allowed: false,
				Reason: "receipt_wal_unavailable", Stage: "gate7_wal", TraceID: req.TraceID, RetryAfterSeconds: 2,
			})
		}
	}

	// Mint narrowing delegation token LAST at Gate 7!
	mintedTok := ""
	if e.tokenSvc != nil && req.ParentToken != "" && req.TargetAudienceURI != "" {
		var hiAmt, capAmt jcs.Decimal
		if req.HighImpactAmount != "" {
			hiAmt, _ = jcs.ParseDecimal(req.HighImpactAmount)
		}
		if req.CumulativeCap != "" {
			capAmt, _ = jcs.ParseDecimal(req.CumulativeCap)
		}
		var apprVer *identity.ApprovalVerification
		if redeemedTicket != nil {
			apprVer = &identity.ApprovalVerification{
				DigestH: redeemedTicket.DigestH, ApproverSubs: approvers, VerifiedByCore: true,
			}
		}
		tok, _, err := e.tokenSvc.Exchange(identity.ExchangeRequest{
			ParentToken:      req.ParentToken,
			CallerSPIFFE:     req.ActorSPIFFE,
			CallerPodUID:     req.PodUID,
			CallerCnf:        req.CallerCnf,
			TargetResources:  []string{req.TargetAudienceURI},
			ToolName:         req.ToolName,
			IsDestructive:    req.Effect == policy.ToolDestructive,
			IsHighImpact:     isHighImpact,
			OperationID:      opID,
			RequestDigest:    reqDigest,
			IdempotencyKey:   req.IdempotencyKey,
			HighImpactAmount: hiAmt,
			CumulativeCap:    capAmt,
			Approval:         apprVer,
			Proof:            req.Proof,
			NodeID:           e.nodeID,
		})
		if err != nil {
			// Close WAL intent as not_sent since mint failed and nothing left the PEP!
			if isHighImpact && e.wal != nil && e.nodeSigner != nil {
				cl := audit.IntentClosure{OperationID: opID, Outcome: audit.OutcomeNotSent, ClosedAt: time.Now().UTC()}
				_ = e.nodeSigner.SignClosure(&cl)
				_ = e.wal.WriteClosure(cl)
			}
			status := http.StatusForbidden
			if errors.Is(err, identity.ErrOpenMintHold) {
				status = http.StatusGatewayTimeout
			}
			return e.recordAndReturn(req, assurance, GateDecision{
				HTTPStatus: status, JSONRPCErrorCode: JSONRPCPolicyRefusalCode,
				Allowed: false, Reason: err.Error(), Stage: "gate7_mint", TraceID: req.TraceID, OperationID: opID,
			})
		}
		mintedTok = tok
	}

	return e.recordAndReturn(req, assurance, GateDecision{
		HTTPStatus:             http.StatusOK,
		Allowed:                true,
		Reason:                 "permitted",
		Stage:                  "gate7_dispatch",
		TraceID:                req.TraceID,
		OperationID:            opID,
		CanonicalForwardedBody: canonBytes,
		MintedDelegationToken:  mintedTok,
	})
}

// CompleteGate8 inspects the backend response (stripping secrets, tracking Zone 3 arguments,
// raising taint), closes the WAL dispatch intent & open mint, and emits the final signed receipt.
func (e *Engine) CompleteGate8(req GateRequest, operationID string, outcome audit.DispatchOutcome, backendRef string, rawResponse []byte, responseZone inspection.DataZone) ([]byte, *audit.DecisionReceipt, error) {
	outBytes := rawResponse
	withheld := false

	if e.fastPath != nil && len(rawResponse) > 0 {
		v, err := e.fastPath.Inspect(req.TenantNamespace, req.Txn, fmt.Sprintf("v%d", e.policyVersion), responseZone, string(rawResponse), inspection.DPALabelAndTaint, req.MNPIGoverned, true)
		if err == nil {
			outBytes = []byte(v.TransformedText)
			if v.Action == "block" {
				withheld = true
				outBytes = nil
			}
		}
	}

	// Track identifiers returned in response for argument provenance & raise taint if Zone 3!
	if len(outBytes) > 0 {
		tracker := e.getOrCreateArgTracker(req.Txn)
		tracker.ObserveContent(string(outBytes), responseZone)
	}
	if responseZone == inspection.Zone3 && e.tokenSvc != nil && req.Txn != "" {
		_, _ = e.tokenSvc.RaiseTaint(req.Txn, req.PodUID, true, false, nil, "")
	}

	// Close WAL intent & Token Service open mint.
	if e.wal != nil && e.nodeSigner != nil && operationID != "" {
		cl := audit.IntentClosure{
			OperationID: operationID, Outcome: outcome, BackendRef: backendRef,
			ResponseWithheld: withheld, ClosedAt: time.Now().UTC(),
		}
		_ = e.nodeSigner.SignClosure(&cl)
		_ = e.wal.WriteClosure(cl)
	}
	if e.tokenSvc != nil && req.Txn != "" && operationID != "" {
		var refund jcs.Decimal
		if req.HighImpactAmount != "" {
			refund, _ = jcs.ParseDecimal(req.HighImpactAmount)
		}
		_ = e.tokenSvc.CloseHighImpactOutcome(req.Txn, operationID, string(outcome), refund, req.ActorSPIFFE)
	}

	var rec *audit.DecisionReceipt
	if e.nodeSigner != nil {
		callerAssur := ""
		if req.CallerAuthMTLSOrOIDC {
			callerAssur = "provider-authenticated-field"
		}
		r, err := e.nodeSigner.AppendReceipt(audit.DecisionReceipt{
			Admitted: !withheld, Reason: "gate8_" + string(outcome),
			ServerID: req.TargetBackendID, ToolName: req.ToolName, Action: "invoke", Resource: req.Resource,
			Tenant: req.TenantNamespace, Sub: req.Sub, Txn: req.Txn, TraceID: req.TraceID,
			EnforcementMode: req.EnforcementMode, AssuranceLevel: "boundary",
			OperationID: operationID, Outcome: outcome, CallerAuthAssurance: callerAssur,
			PolicyBundleVersion: e.policyVersion,
		})
		if err == nil {
			rec = &r
		}
	}
	return outBytes, rec, nil
}

func (e *Engine) getOrCreateArgTracker(txn string) *inspection.ArgZoneTracker {
	e.mu.Lock()
	defer e.mu.Unlock()
	if tr, ok := e.argTrackers[txn]; ok {
		return tr
	}
	tr := inspection.NewArgZoneTracker([]byte("node-arg-key-"+e.nodeID), nil, false)
	e.argTrackers[txn] = tr
	return tr
}

func (e *Engine) recordAndReturn(req GateRequest, assurance string, dec GateDecision) GateDecision {
	if e.nodeSigner != nil {
		callerAssur := ""
		if req.CallerAuthMTLSOrOIDC {
			callerAssur = "provider-authenticated-field"
		}
		r, err := e.nodeSigner.AppendReceipt(audit.DecisionReceipt{
			Admitted:            dec.Allowed,
			Reason:              dec.Reason,
			ServerID:            req.TargetBackendID,
			ToolName:            req.ToolName,
			Action:              "invoke",
			Resource:            req.Resource,
			RequestDigest:       jcs.SHA256Digest(req.RawBody),
			Tenant:              req.TenantNamespace,
			AgentID:             req.ActorSPIFFE,
			WorkloadIdentity:    req.ActorSPIFFE,
			TraceID:             req.TraceID,
			Txn:                 req.Txn,
			Sub:                 req.Sub,
			ActorChain:          req.ActorChain,
			EnforcementMode:     req.EnforcementMode,
			AssuranceLevel:      assurance,
			PolicyBundleVersion: e.policyVersion,
			ApprovalTicketID:    dec.ApprovalTicketID,
			OperationID:         dec.OperationID,
			CallerAuthAssurance: callerAssur,
		})
		if err == nil {
			dec.Receipt = &r
		}
	}
	return dec
}

func extractArguments(body map[string]any) (map[string]any, bool) {
	if body == nil {
		return map[string]any{}, false
	}
	if params, ok := body["params"].(map[string]any); ok {
		if args, ok := params["arguments"].(map[string]any); ok {
			return args, true
		}
		return params, true
	}
	if args, ok := body["arguments"].(map[string]any); ok {
		return args, true
	}
	return body, true
}

// ServeUnixSocket starts the local Engine HTTP-over-Unix-domain-socket server,
// enforcing Linux SO_PEERCRED UID verification on every accepted connection!
func (e *Engine) ServeUnixSocket(ctx context.Context, socketPath string, allowedUIDs map[uint32]bool) error {
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		_ = ln.Close()
		return err
	}
	credLn := &peerCredListener{Listener: ln, allowedUIDs: allowedUIDs}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/engine/evaluate", func(w http.ResponseWriter, r *http.Request) {
		var req GateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"reason":"malformed_json"}`, http.StatusBadRequest)
			return
		}
		dec := e.EvaluateGates4To7(r.Context(), req)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(dec.HTTPStatus)
		_ = json.NewEncoder(w).Encode(dec)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
		_ = os.Remove(socketPath)
	}()
	err = srv.Serve(credLn)
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// peerCredListener wraps a Unix listener and enforces SO_PEERCRED UID allowlist before handing off.
type peerCredListener struct {
	net.Listener
	allowedUIDs map[uint32]bool
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if len(l.allowedUIDs) == 0 {
			return conn, nil
		}
		uconn, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		raw, err := uconn.SyscallConn()
		if err != nil {
			_ = conn.Close()
			continue
		}
		var peerUID uint32
		var credErr error
		_ = raw.Control(func(fd uintptr) {
			ucred, gerr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			if gerr != nil {
				credErr = gerr
				return
			}
			peerUID = ucred.Uid
		})
		if credErr != nil || !l.allowedUIDs[peerUID] {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}
