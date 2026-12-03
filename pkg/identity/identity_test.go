package identity_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/revocation"
)

func setupTokenService(t *testing.T) (*identity.TokenService, *revocation.Service, time.Time) {
	t.Helper()
	const (
		tsID  = "spiffe://prod.corp/ns/trust/sa/token-service"
		revID = "spiffe://prod.corp/ns/trust/sa/revocation"
	)
	km, err := tcrypto.NewHSMKeyManager(true, "HSM", map[tcrypto.RootKeyClass][]string{
		tcrypto.RootIssuer:     {tsID},
		tcrypto.RootRevocation: {revID},
		tcrypto.RootFreshness:  {revID},
	})
	if err != nil {
		t.Fatalf("km: %v", err)
	}
	revSvc, err := revocation.NewService("us-east-1", revID, km, nil)
	if err != nil {
		t.Fatalf("rev: %v", err)
	}
	ts, err := identity.NewTokenService("https://tokens.tatarusgate.example", tsID, km, revSvc)
	if err != nil {
		t.Fatalf("ts: %v", err)
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	ts.SetClock(func() time.Time { return now })
	revSvc.SetClock(func() time.Time { return now })
	return ts, revSvc, now
}

func TestDelegationChainNarrowingHopsAndSecurityRules(t *testing.T) {
	ts, revSvc, now := setupTokenService(t)

	const (
		coordSPIFFE  = "spiffe://prod.corp/ns/agents/sa/finops-coordinator"
		reconSPIFFE  = "spiffe://prod.corp/ns/agents/sa/reconciliation-agent"
		siblingSPIFFE = "spiffe://prod.corp/ns/agents/sa/sibling-rogue"
		erpSPIFFE    = "spiffe://prod.corp/ns/tools/sa/erp-billing"
		sinkSPIFFE   = "spiffe://prod.corp/ns/tools/sa/external-mailer"

		coordAud = "https://finops-coordinator.agents.corp/a2a"
		reconAud = "https://reconciliation.agents.corp/a2a"
		erpAud   = "https://erp-billing.tools.corp/mcp"
		sinkAud  = "https://mailer.external.corp/mcp"
	)

	ownerSub := ts.MapOpaqueSub("https://idp.corp", "owner-bob")
	_ = ts.RegisterWorkload(identity.RegisteredWorkload{
		AgentID: "finops-coordinator", SPIFFEID: coordSPIFFE, AudienceURI: coordAud,
		TenantNamespace: "finance", OwnerSub: ownerSub, Kind: identity.CalleeAgent, StateIsolation: identity.IsolationPerRequest,
	})
	_ = ts.RegisterWorkload(identity.RegisteredWorkload{
		AgentID: "reconciliation-agent", SPIFFEID: reconSPIFFE, AudienceURI: reconAud,
		TenantNamespace: "finance", OwnerSub: ownerSub, Kind: identity.CalleeAgent, StateIsolation: identity.IsolationPerRequest,
	})
	_ = ts.RegisterWorkload(identity.RegisteredWorkload{
		AgentID: "sibling-rogue", SPIFFEID: siblingSPIFFE, AudienceURI: "https://sibling.corp/a2a",
		TenantNamespace: "finance", Kind: identity.CalleeAgent, StateIsolation: identity.IsolationPerRequest,
	})
	_ = ts.RegisterWorkload(identity.RegisteredWorkload{
		AgentID: "erp-billing", SPIFFEID: erpSPIFFE, AudienceURI: erpAud,
		TenantNamespace: "finance", Kind: identity.CalleeToolServer, StateIsolation: identity.IsolationPerRequest,
		AllowedTypedGrants: []identity.TypedGrant{
			{Audience: erpAud, Tool: "ledger", Resource: "ledger", Action: "read"},
			{Audience: erpAud, Tool: "issue_refund", Resource: "payments", Action: "destructive", Destructive: true},
		},
	})
	_ = ts.RegisterWorkload(identity.RegisteredWorkload{
		AgentID: "external-mailer", SPIFFEID: sinkSPIFFE, AudienceURI: sinkAud,
		TenantNamespace: "finance", Kind: identity.CalleeToolServer, ExternalSink: true, StateIsolation: identity.IsolationPerRequest,
	})

	// Admission refuses duplicate SPIFFE ID.
	if err := ts.RegisterWorkload(identity.RegisteredWorkload{AgentID: "dup", SPIFFEID: coordSPIFFE}); !errors.Is(err, identity.ErrDuplicateSPIFFE) {
		t.Fatalf("expected ErrDuplicateSPIFFE, got %v", err)
	}

	// Start root token for Alice -> finops-coordinator.
	rootTok, txn, err := ts.StartRoot(identity.StartRootRequest{
		IDPIssuer:          "https://idp.corp",
		IDPSubject:         "alice@corp.example",
		SessionID:          "sess-1",
		SessionExpiresAt:   now.Add(2 * time.Hour),
		ClientID:           "web-app",
		InitialGoal:        "Reconcile Q4 invoice",
		GoalInputMethod:    "typed",
		RequestedTargets:   []string{coordAud, reconAud, erpAud, sinkAud},
		RequestedHopBudget: 2,
		PresenterCnf:       identity.ConfirmationClaim{X5TS256: "coord-svid-thumb"},
		PodUID:             "pod-coord-1",
	})
	if err != nil {
		t.Fatalf("start root: %v", err)
	}
	if strings.Contains(txn.Sub, "alice") {
		t.Fatalf("sub MUST be opaque, never PII: %s", txn.Sub)
	}

	// Sibling workload trying to exchange coordinator's stolen token MUST FAIL (Rule 2).
	_, _, err = ts.Exchange(identity.ExchangeRequest{
		ParentToken:     rootTok,
		CallerSPIFFE:    siblingSPIFFE,
		CallerPodUID:    "pod-sib-1",
		CallerCnf:       identity.ConfirmationClaim{X5TS256: "sib-thumb"},
		TargetResources: []string{reconAud},
	})
	if !errors.Is(err, identity.ErrOnlyAudienceExchange) {
		t.Fatalf("expected ErrOnlyAudienceExchange for sibling replay, got %v", err)
	}

	// Hop 1: coordinator -> reconciliation-agent (spends 1 hop: 2 -> 1).
	tok2, claims2, err := ts.Exchange(identity.ExchangeRequest{
		ParentToken:     rootTok,
		CallerSPIFFE:    coordSPIFFE,
		CallerPodUID:    "pod-coord-1",
		CallerCnf:       identity.ConfirmationClaim{X5TS256: "coord-svid-thumb"},
		TargetResources: []string{reconAud},
	})
	if err != nil {
		t.Fatalf("hop 1 failed: %v", err)
	}
	if claims2.HopsLeft != 1 || claims2.Act == nil || claims2.Act.Sub != coordSPIFFE {
		t.Fatalf("unexpected hop 1 claims: hops=%d act=%+v", claims2.HopsLeft, claims2.Act)
	}

	// Hop 2 (deeper hop): reconciliation-agent -> erp-billing tool server.
	// Deeper hop REQUIRES High-Assurance request-bound proof! Without proof, must fail.
	_, _, err = ts.Exchange(identity.ExchangeRequest{
		ParentToken:     tok2,
		CallerSPIFFE:    reconSPIFFE,
		CallerPodUID:    "pod-recon-1",
		CallerCnf:       identity.ConfirmationClaim{X5TS256: "recon-svid-thumb"},
		TargetResources: []string{erpAud},
		RequestedGrants: []identity.TypedGrant{{Audience: erpAud, Tool: "ledger", Resource: "ledger", Action: "read"}},
	})
	if !errors.Is(err, identity.ErrHighAssuranceNeeded) {
		t.Fatalf("deeper hop without proof must fail with ErrHighAssuranceNeeded, got %v", err)
	}

	// With High-Assurance proof, tool server call succeeds and spends NO hop (hops_left stays 1!).
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	proof, _ := identity.SignRequestProof(agentPriv, erpAud, "sha256:body1", jcs.SHA256Digest([]byte(tok2)), "nonce-1", now)
	tok3, claims3, err := ts.Exchange(identity.ExchangeRequest{
		ParentToken:     tok2,
		CallerSPIFFE:    reconSPIFFE,
		CallerPodUID:    "pod-recon-1",
		CallerCnf:       identity.ConfirmationClaim{X5TS256: "recon-svid-thumb"},
		TargetResources: []string{erpAud},
		RequestedGrants: []identity.TypedGrant{{Audience: erpAud, Tool: "ledger", Resource: "ledger", Action: "read"}},
		RequestDigest:   "sha256:body1",
		Proof:           proof,
	})
	if err != nil {
		t.Fatalf("hop 2 with HA proof failed: %v", err)
	}
	if claims3.HopsLeft != 1 {
		t.Fatalf("tool server must NOT spend a hop; want 1 got %d", claims3.HopsLeft)
	}
	if claims3.Act.Sub != reconSPIFFE || claims3.Act.Act.Sub != coordSPIFFE {
		t.Fatalf("nested act chain broken: %+v", claims3.Act)
	}

	// Replaying the same HA proof MUST fail!
	_, _, err = ts.Exchange(identity.ExchangeRequest{
		ParentToken:     tok2,
		CallerSPIFFE:    reconSPIFFE,
		CallerPodUID:    "pod-recon-1",
		CallerCnf:       identity.ConfirmationClaim{X5TS256: "recon-svid-thumb"},
		TargetResources: []string{erpAud},
		RequestDigest:   "sha256:body1",
		Proof:           proof,
	})
	if !errors.Is(err, identity.ErrProofReplay) {
		t.Fatalf("expected ErrProofReplay, got %v", err)
	}

	// Algorithm confusion / wrong typ rejection on VerifyToken.
	badHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	tokParts := strings.Split(tok3, ".")
	if _, err := ts.VerifyToken(badHeader+"."+tokParts[1]+".", erpAud, identity.ConfirmationClaim{X5TS256: "recon-svid-thumb"}); err == nil {
		t.Fatalf("alg=none / typ=JWT must be rejected")
	}

	// Authoritative taint + external sink exfiltration requires verified approval AND excludes agent owner/sub!
	_, err = ts.RaiseTaint(txn.Txn, "pod-recon-1", true, true, []string{"pii"}, "")
	if err != nil {
		t.Fatalf("raise taint: %v", err)
	}
	proofSink1, _ := identity.SignRequestProof(agentPriv, sinkAud, "sha256:mail1", jcs.SHA256Digest([]byte(tok2)), "nonce-sink-1", now)
	_, _, err = ts.Exchange(identity.ExchangeRequest{
		ParentToken:     tok2,
		CallerSPIFFE:    reconSPIFFE,
		CallerPodUID:    "pod-recon-1",
		CallerCnf:       identity.ConfirmationClaim{X5TS256: "recon-svid-thumb"},
		TargetResources: []string{sinkAud},
		RequestDigest:   "sha256:mail1",
		Proof:           proofSink1,
	})
	if !errors.Is(err, identity.ErrApprovalRequired) {
		t.Fatalf("tainted+sensitive -> external sink without approval must fail, got %v", err)
	}

	// Agent owner attempting to approve their own agent's call MUST be excluded!
	proofSink2, _ := identity.SignRequestProof(agentPriv, sinkAud, "sha256:mail1", jcs.SHA256Digest([]byte(tok2)), "nonce-sink-2", now)
	_, _, err = ts.Exchange(identity.ExchangeRequest{
		ParentToken:     tok2,
		CallerSPIFFE:    reconSPIFFE,
		CallerPodUID:    "pod-recon-1",
		CallerCnf:       identity.ConfirmationClaim{X5TS256: "recon-svid-thumb"},
		TargetResources: []string{sinkAud},
		RequestDigest:   "sha256:mail1",
		Proof:           proofSink2,
		Approval:        &identity.ApprovalVerification{DigestH: "sha256:H1", ApproverSubs: []string{ownerSub}, VerifiedByCore: true},
	})
	if !errors.Is(err, identity.ErrApproverExcluded) {
		t.Fatalf("agent owner must be excluded as approver, got %v", err)
	}

	// Independent approver succeeds!
	proofSink3, _ := identity.SignRequestProof(agentPriv, sinkAud, "sha256:mail1", jcs.SHA256Digest([]byte(tok2)), "nonce-sink-3", now)
	_, claimsSink, err := ts.Exchange(identity.ExchangeRequest{
		ParentToken:     tok2,
		CallerSPIFFE:    reconSPIFFE,
		CallerPodUID:    "pod-recon-1",
		CallerCnf:       identity.ConfirmationClaim{X5TS256: "recon-svid-thumb"},
		TargetResources: []string{sinkAud},
		RequestDigest:   "sha256:mail1",
		Proof:           proofSink3,
		Approval:        &identity.ApprovalVerification{DigestH: "sha256:H1", ApproverSubs: []string{"usr_finlead_carol"}, VerifiedByCore: true},
	})
	if err != nil || claimsSink.Approval != "sha256:H1" {
		t.Fatalf("independent approver exchange failed: err=%v approval=%s", err, claimsSink.Approval)
	}

	// IdP session revocation terminates the user's trees immediately at mint time.
	_, err = ts.IngestIDPRevocationEvent("https://idp.corp", "alice@corp.example", "employee terminated")
	if err != nil {
		t.Fatalf("idp revocation: %v", err)
	}
	if !revSvc.IsRevoked(revocation.KindSub, txn.Sub) {
		t.Fatalf("expected user sub revoked")
	}
	proofAfterKill, _ := identity.SignRequestProof(agentPriv, erpAud, "sha256:body2", jcs.SHA256Digest([]byte(tok2)), "nonce-kill", now)
	_, _, err = ts.Exchange(identity.ExchangeRequest{
		ParentToken:     tok2,
		CallerSPIFFE:    reconSPIFFE,
		CallerPodUID:    "pod-recon-1",
		CallerCnf:       identity.ConfirmationClaim{X5TS256: "recon-svid-thumb"},
		TargetResources: []string{erpAud},
		RequestDigest:   "sha256:body2",
		Proof:           proofAfterKill,
	})
	if !errors.Is(err, identity.ErrTreeExpiredOrRevoked) {
		t.Fatalf("expected ErrTreeExpiredOrRevoked after IdP termination, got %v", err)
	}
}

func TestCumulativeLimitsOpenMintHoldAndLinkedRoots(t *testing.T) {
	ts, _, now := setupTokenService(t)
	const (
		agentSPIFFE = "spiffe://prod.corp/ns/agents/sa/pay-agent"
		agentAud    = "https://pay-agent.corp/a2a"
		payAud      = "https://payments.tools.corp/mcp"
	)
	_ = ts.RegisterWorkload(identity.RegisteredWorkload{
		AgentID: "pay-agent", SPIFFEID: agentSPIFFE, AudienceURI: agentAud,
		TenantNamespace: "finance", Kind: identity.CalleeAgent, StateIsolation: identity.IsolationSharedMutable,
	})
	_ = ts.RegisterWorkload(identity.RegisteredWorkload{
		AgentID: "payments", SPIFFEID: "spiffe://prod.corp/ns/tools/sa/payments", AudienceURI: payAud,
		TenantNamespace: "finance", Kind: identity.CalleeToolServer, HighImpactTarget: true,
	})

	rootTok, txn, err := ts.StartRoot(identity.StartRootRequest{
		IDPIssuer: "https://idp.corp", IDPSubject: "alice", SessionID: "s1",
		SessionExpiresAt: now.Add(time.Hour), ClientID: "app",
		RequestedTargets: []string{agentAud, payAud},
		PresenterCnf:     identity.ConfirmationClaim{X5TS256: "t1"}, PodUID: "pod-pay-1",
	})
	if err != nil {
		t.Fatalf("root: %v", err)
	}

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	amt300, _ := jcs.ParseDecimal("300.00")
	cap500, _ := jcs.ParseDecimal("500.00")

	// First payment of $300 succeeds and leaves mint open.
	p1, _ := identity.SignRequestProof(priv, payAud, "sha256:r1", jcs.SHA256Digest([]byte(rootTok)), "n1", now)
	_, _, err = ts.Exchange(identity.ExchangeRequest{
		ParentToken: rootTok, CallerSPIFFE: agentSPIFFE, CallerPodUID: "pod-pay-1",
		CallerCnf: identity.ConfirmationClaim{X5TS256: "t1"}, TargetResources: []string{payAud},
		ToolName: "transfer", IsHighImpact: true, OperationID: "op-1",
		CanonicalNoIdemHash: "sha256:same-transfer", RequestDigest: "sha256:r1", IdempotencyKey: "idem-1",
		HighImpactAmount: amt300, CumulativeCap: cap500, Proof: p1,
	})
	if err != nil {
		t.Fatalf("first transfer failed: %v", err)
	}

	// Duplicate request differing ONLY in idempotency key while op-1 is open MUST be held!
	pDup, _ := identity.SignRequestProof(priv, payAud, "sha256:r1-dup", jcs.SHA256Digest([]byte(rootTok)), "n-dup", now)
	_, _, err = ts.Exchange(identity.ExchangeRequest{
		ParentToken: rootTok, CallerSPIFFE: agentSPIFFE, CallerPodUID: "pod-pay-1",
		CallerCnf: identity.ConfirmationClaim{X5TS256: "t1"}, TargetResources: []string{payAud},
		ToolName: "transfer", IsHighImpact: true, OperationID: "op-2",
		CanonicalNoIdemHash: "sha256:same-transfer", RequestDigest: "sha256:r1-dup", IdempotencyKey: "idem-2",
		HighImpactAmount: amt300, CumulativeCap: cap500, Proof: pDup,
	})
	if !errors.Is(err, identity.ErrOpenMintHold) {
		t.Fatalf("expected ErrOpenMintHold for duplicate idem key, got %v", err)
	}

	// Close op-1 as committed; second distinct $300 transfer exceeds $500 cumulative cap!
	_ = ts.CloseHighImpactOutcome(txn.Txn, "op-1", "committed", 0, agentSPIFFE)
	p2, _ := identity.SignRequestProof(priv, payAud, "sha256:r2", jcs.SHA256Digest([]byte(rootTok)), "n2", now)
	_, _, err = ts.Exchange(identity.ExchangeRequest{
		ParentToken: rootTok, CallerSPIFFE: agentSPIFFE, CallerPodUID: "pod-pay-1",
		CallerCnf: identity.ConfirmationClaim{X5TS256: "t1"}, TargetResources: []string{payAud},
		ToolName: "transfer", IsHighImpact: true, OperationID: "op-3",
		CanonicalNoIdemHash: "sha256:other-transfer", RequestDigest: "sha256:r2", IdempotencyKey: "idem-3",
		HighImpactAmount: amt300, CumulativeCap: cap500, Proof: p2,
	})
	if !errors.Is(err, identity.ErrCumulativeLimit) {
		t.Fatalf("expected ErrCumulativeLimit ($600 > $500), got %v", err)
	}

	// Linked root on shared_mutable pod inherits taint from tainted parent!
	_, _ = ts.RaiseTaint(txn.Txn, "pod-pay-1", true, false, nil, "")
	_, childTxn, err := ts.StartRoot(identity.StartRootRequest{
		IDPIssuer: "https://idp.corp", IDPSubject: "bob", SessionID: "s2",
		SessionExpiresAt: now.Add(time.Hour), ClientID: "app",
		RequestedTargets: []string{payAud}, PresenterCnf: identity.ConfirmationClaim{X5TS256: "t2"},
		PodUID: "pod-pay-1", ActorSPIFFE: agentSPIFFE,
	})
	if err != nil {
		t.Fatalf("linked root: %v", err)
	}
	if !childTxn.Taint.UntrustedContent {
		t.Fatalf("linked root on shared_mutable pod MUST inherit untrusted_content taint")
	}
}
