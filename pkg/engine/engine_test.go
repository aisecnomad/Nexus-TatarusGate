package engine_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/approval"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/audit"
	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/engine"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/inspection"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/revocation"
)

func TestFullEightGatePipelineEndToEnd(t *testing.T) {
	const (
		tsID   = "spiffe://prod/ns/trust/sa/token-service"
		revID  = "spiffe://prod/ns/trust/sa/revocation"
		agID   = "spiffe://prod/ns/finance/sa/refund-agent"
		agAud  = "https://refund-agent.corp/a2a"
		erpAud = "https://erp.corp/mcp"
		origin = "https://approve.tatarus.corp"
		rpid   = "approve.tatarus.corp"
	)
	km, _ := tcrypto.NewHSMKeyManager(true, "FIPS-140-3-L3", nil)
	revSvc, _ := revocation.NewService("us-east-1", revID, km, nil)
	revPub, freshPub := revSvc.PublicKeys()
	revCache := revocation.NewLocalCache(revocation.ModeGatewayStream, revPub, freshPub, 1)
	hb, _ := revSvc.SignHeartbeat()
	_ = revCache.ApplyHeartbeat(hb, time.Now().UTC())

	tokenSvc, _ := identity.NewTokenService("https://tokens.corp", tsID, km, revSvc)
	_ = tokenSvc.RegisterWorkload(identity.RegisteredWorkload{
		AgentID: "refund-agent", SPIFFEID: agID, AudienceURI: agAud, TenantNamespace: "finance",
		Kind: identity.CalleeAgent, StateIsolation: identity.IsolationPerRequest,
	})
	_ = tokenSvc.RegisterWorkload(identity.RegisteredWorkload{
		AgentID: "erp", SPIFFEID: "spiffe://prod/ns/finance/sa/erp", AudienceURI: erpAud, TenantNamespace: "finance",
		Kind: identity.CalleeToolServer, HighImpactTarget: true,
	})

	refundRule, _ := policy.CompileJSONRule("finance", policy.JSONRule{
		ID: "refunds-over-500", ActionClass: policy.ClassFinancialTransaction,
		Match:     policy.JSONRuleMatch{Tool: "issue_refund", PrincipalPrefix: "spiffe://prod/ns/finance/", ResourcePrefix: "finance/"},
		When:      map[string]map[string]any{"arguments.amount_usd": {"gt": "500"}},
		Effect:    "require_approval",
		Approvers: &policy.JSONApprovers{Group: "finance-leads"},
	})
	bundle := &policy.Bundle{
		Version: 1, AnnotationSemantics: policy.SupportedAnnotationSemantics,
		TeamRules: map[string][]policy.Rule{
			"finance": {
				{ID: "finance::allow", Namespace: "finance", Kind: "permit", PrincipalPrefix: "spiffe://prod/ns/finance/", ResourcePrefix: "finance/", Tools: []string{"issue_refund"}},
				refundRule,
			},
		},
	}
	eval, _ := policy.NewEvaluator(bundle, nil)
	fp := inspection.NewFastPathService("fp-v1", []string{"Project-TopSecret"}, time.Hour)
	store := approval.NewTicketStore(origin, rpid, tsID, km)
	verifier := approval.NewVerifier(origin, store)
	broker := approval.NewBroker()
	broker.SetRota("finance-leads", []string{"usr_carol"})

	pubCarol, privCarol, _ := ed25519.GenerateKey(rand.Reader)
	store.EnrollApprover(approval.ApproverAuthenticator{
		ApproverSub: "usr_carol", PublicKey: pubCarol, Groups: map[string]bool{"finance-leads": true}, Active: true,
	})

	wal := audit.NewReceiptWAL("")
	nodeSigner, _ := audit.NewNodeSigner("gw-1", "spiffe://prod/ns/gw/sa/edge")
	ledger, _ := audit.NewAuditLedger("spiffe://prod/ns/admin/sa/ledger", km)
	ledger.EnrollNodeKey(nodeSigner.KeyID(), nodeSigner.PublicKey())

	eng := engine.New(engine.Config{
		NodeID: "gw-1", NodeSPIFFE: "spiffe://prod/ns/gw/sa/edge",
		KeyManager: km, PolicyEval: eval, PolicyVersion: 1, RevCache: revCache,
		TokenService: tokenSvc, FastPath: fp, TicketStore: store, ApprovalBroker: broker,
		WAL: wal, NodeSigner: nodeSigner,
	})

	rootTok, txn, err := tokenSvc.StartRoot(identity.StartRootRequest{
		IDPIssuer: "https://idp.corp", IDPSubject: "alice", SessionID: "s1",
		SessionExpiresAt: time.Now().UTC().Add(time.Hour), ClientID: "app",
		InitialGoal: "Refund duplicate charge of $750 for invoice INV-99", GoalInputMethod: "typed",
		RequestedTargets: []string{agAud, erpAud}, PresenterCnf: identity.ConfirmationClaim{X5TS256: "thumb-ag"}, PodUID: "pod-1",
	})
	if err != nil {
		t.Fatalf("start root: %v", err)
	}

	rawReq := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"issue_refund","arguments":{"amount_usd":"750.00","invoice":"INV-99"}}}`)
	baseReq := engine.GateRequest{
		TraceID: "trace-1", EnforcementMode: "gateway", Protocol: "mcp", MCPRevision: "2026-07-28",
		HeaderMethod: "tools/call", TenantNamespace: "finance", Sub: txn.Sub, ActorSPIFFE: agID,
		PodUID: "pod-1", Txn: txn.Txn, ParentToken: rootTok, CallerCnf: identity.ConfirmationClaim{X5TS256: "thumb-ag"},
		TargetBackendID: "erp", TargetAudienceURI: erpAud, Resource: "finance/payments", ToolName: "issue_refund",
		RawBody: rawReq, IdempotencyKey: "idem-750", ActionClasses: []policy.ActionClass{policy.ClassFinancialTransaction},
		Effect: policy.ToolAdditive, Autonomy: policy.AutonomyL3, RiskMode: inspection.RouteDeepOnRisk,
		HighImpactAmount: "750.00", CumulativeCap: "2000.00", CallerAuthMTLSOrOIDC: true,
		Preview: approval.PreviewResult{Supported: true, BackendEnforcesAtCommit: true, MatchedRecords: []string{"INV-99"}},
	}

	// Step 1: First call triggers Gate 7 approval hold with ticket ID!
	dec1 := eng.EvaluateGates4To7(context.Background(), baseReq)
	if dec1.Allowed || dec1.ApprovalTicketID == "" || dec1.Reason != "approval_pending_group" {
		t.Fatalf("expected approval_pending_group hold, got %+v", dec1)
	}

	// Step 2: Carol views separate-origin Verifier page & receives Token Service independent notice with 8-char entry MAC!
	page, err := verifier.RenderSigningPage(dec1.ApprovalTicketID)
	if err != nil {
		t.Fatalf("render verifier: %v", err)
	}
	notice, ok := store.GetNotice(dec1.ApprovalTicketID)
	if !ok || len(notice.EntryCode) != 8 {
		t.Fatalf("expected independent notice with 8-char entry MAC")
	}
	// Carol signs WebAuthn assertion at Verifier origin with typed 8-char entry code.
	carolAssertion, err := approval.SignAssertion(privCarol, approval.SignedAssertion{
		TicketID: dec1.ApprovalTicketID, ApproverSub: "usr_carol", RuleID: "finance::refunds-over-500",
		Origin: origin, RPID: rpid, UserVerified: true, ChallengeB64: page.ChallengeB64,
		SignedAt: time.Now().UTC().Add(3 * time.Second), EntryCodeTyped: notice.EntryCode,
	})
	if err != nil {
		t.Fatalf("sign carol assertion: %v", err)
	}
	if _, err := store.SubmitAssertion(carolAssertion); err != nil {
		t.Fatalf("submit carol assertion: %v", err)
	}

	// Agent retries $750 call with X-Tatarus-Approval-Ticket + HA proof -> Engine redeems H, writes WAL intent, mints token carrying H!
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	retryReq := baseReq
	retryReq.ApprovalTicketID = dec1.ApprovalTicketID
	canon750, _ := jcs.CanonicalizeJSON(rawReq, jcs.ParseOptions{})
	haProof750, _ := identity.SignRequestProof(priv, erpAud, jcs.SHA256Digest(canon750), jcs.SHA256Digest([]byte(rootTok)), "nonce-750-approved", time.Now().UTC())
	retryReq.Proof = haProof750

	decApproved := eng.EvaluateGates4To7(context.Background(), retryReq)
	if !decApproved.Allowed || decApproved.MintedDelegationToken == "" || decApproved.OperationID == "" {
		t.Fatalf("approved $750 retry should succeed: %+v", decApproved)
	}
	mintedClaims, err := tokenSvc.VerifyToken(decApproved.MintedDelegationToken, erpAud, retryReq.CallerCnf)
	if err != nil || mintedClaims.Approval == "" {
		t.Fatalf("minted token must carry verified approval digest H: err=%v claims=%+v", err, mintedClaims)
	}
	// Close $750 open mint at Gate 8 so subsequent calls to erpAud are not held!
	_, _, _ = eng.CompleteGate8(retryReq, decApproved.OperationID, audit.OutcomeCommitted, "stripe-ref-750", []byte(`{"refunded":750}`), inspection.Zone2)

	// Test Unix socket SO_PEERCRED transport directly!
	sockPath := filepath.Join(t.TempDir(), "engine.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	uid := uint32(os.Getuid())
	go func() {
		_ = eng.ServeUnixSocket(ctx, sockPath, map[uint32]bool{uid: true})
	}()
	time.Sleep(50 * time.Millisecond)

	unixClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", sockPath)
			},
		},
	}
	// Duplicate key smuggling over Unix socket MUST be rejected at Gate 4 with 400!
	badReq := baseReq
	badReq.RawBody = []byte(`{"amount_usd":"10","amount_usd":"99999"}`)
	payload, _ := json.Marshal(badReq)
	resp, err := unixClient.Post("http://unix/v1/engine/evaluate", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("unix socket call failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate key over unix socket, got %d", resp.StatusCode)
	}

	// Step 3: Under-$500 payment with High-Assurance proof succeeds through Gate 7 (WAL + Mint) and Gate 8 (secret strip + closure)!
	smallReq := baseReq
	smallReq.RawBody = []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"issue_refund","arguments":{"amount_usd":"100.00","invoice":"INV-99"}}}`)
	smallReq.HighImpactAmount = "100.00"
	smallReq.IdempotencyKey = "idem-100"
	smallCanon, _ := jcs.CanonicalizeJSON(smallReq.RawBody, jcs.ParseOptions{})
	haProof, _ := identity.SignRequestProof(priv, erpAud, jcs.SHA256Digest(smallCanon), jcs.SHA256Digest([]byte(rootTok)), "nonce-small", time.Now().UTC())
	smallReq.Proof = haProof

	decAllow := eng.EvaluateGates4To7(context.Background(), smallReq)
	if !decAllow.Allowed || decAllow.MintedDelegationToken == "" || decAllow.OperationID == "" {
		t.Fatalf("valid under-500 call with HA proof should be allowed: %+v", decAllow)
	}

	// Gate 8: strips secret leaked by backend in tool result and closes WAL intent as committed!
	cleanResp, rec8, err := eng.CompleteGate8(smallReq, decAllow.OperationID, audit.OutcomeCommitted, "stripe-ref-1", []byte(`{"ok":true,"debug":"AKIAIOSFODNN7EXAMPLE"}`), inspection.Zone3)
	if err != nil || rec8 == nil || bytes.Contains(cleanResp, []byte("AKIAIOSFODNN7EXAMPLE")) {
		t.Fatalf("Gate 8 failed to strip leaked secret: resp=%q err=%v", string(cleanResp), err)
	}
}
