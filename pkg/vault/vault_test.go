package vault_test

import (
	"errors"
	"testing"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/registry"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/revocation"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/vault"
)

func TestVaultFiveTupleKeyingOperationTemplatesAndCallHandles(t *testing.T) {
	const (
		tsID    = "spiffe://prod/ns/trust/sa/token-service"
		revID   = "spiffe://prod/ns/trust/sa/revocation"
		vaultID = "spiffe://prod/ns/trust/sa/vault"
		srvID   = "spiffe://prod/ns/sandbox/sa/stripe-mcp"
	)
	km, _ := tcrypto.NewHSMKeyManager(true, "HSM", nil)
	revSvc, _ := revocation.NewService("us-east-1", revID, km, nil)
	tokenSvc, _ := identity.NewTokenService("https://tokens.corp", tsID, km, revSvc)
	v := vault.NewNativeTokenVault(vaultID, km, tokenSvc)

	_, txn, err := tokenSvc.StartRoot(identity.StartRootRequest{
		IDPIssuer: "https://idp.corp", IDPSubject: "alice", SessionID: "s1",
		SessionExpiresAt: time.Now().UTC().Add(time.Hour), ClientID: "cli-1",
		RequestedTargets: []string{"https://stripe-mcp.corp/mcp"},
		PresenterCnf:     identity.ConfirmationClaim{X5TS256: "thumb-1"},
	})
	if err != nil {
		t.Fatalf("start root: %v", err)
	}

	grantKey := vault.GrantKey{
		Tenant: "finance", UserSub: txn.Sub, ClientID: "cli-1", AgentID: "refund-agent",
		Resource: "stripe", Scopes: []string{"refunds:write"},
	}
	if err := v.StoreGrant(grantKey, "https://api.stripe.com", "sk_live_shortlived_token", 15*time.Minute); err != nil {
		t.Fatalf("store grant: %v", err)
	}

	// Reserve POST api.stripe.com/v1/refunds exclusively for tool "issue_refund" (maxUses: 1).
	v.RegisterOperationTemplate(registry.OperationTemplate{
		ToolName: "issue_refund", Method: "POST", Host: "api.stripe.com",
		PathPrefix: "/v1/refunds", BoundArgs: []string{"charge_id", "amount"}, MaxUses: 1,
	})

	// 1. Different agent MUST NOT reuse refund-agent's 5-tuple consent grant!
	otherAgentKey := grantKey
	otherAgentKey.AgentID = "rogue-agent"
	if _, err := v.ReleaseCredential(vault.ReleaseRequest{Key: otherAgentKey, DestinationURL: "https://api.stripe.com/v1/charges", HTTPMethod: "GET"}); !errors.Is(err, vault.ErrGrantNotFound) {
		t.Fatalf("5-tuple isolation failed: %v", err)
	}

	// 2. Sandbox server holding a READ-ONLY call handle attempting to hit reserved POST /v1/refunds MUST FAIL and raise a finding!
	readHandle, _ := tokenSvc.MintCallHandle(srvID, "svid-thumb", txn.Txn, "get_charge", "charges:read", "https://api.stripe.com", "", "op-r", 30*time.Second)
	if _, err := v.ReleaseCredential(vault.ReleaseRequest{
		Key: grantKey, DestinationURL: "https://api.stripe.com/v1/refunds", HTTPMethod: "POST",
		CallHandle: readHandle, PresenterSVIDThumb: "svid-thumb",
	}); !errors.Is(err, vault.ErrOperationTemplateDeny) {
		t.Fatalf("expected ErrOperationTemplateDeny for template usurpation, got %v", err)
	}
	if len(v.Findings()) != 1 {
		t.Fatalf("expected security finding raised on template usurpation")
	}

	// 3. Proper refund Call Handle with approval H and matching bound args succeeds ONCE, then fails on second use!
	refundHandle, _ := tokenSvc.MintCallHandle(srvID, "svid-thumb", txn.Txn, "issue_refund", "refunds:write", "https://api.stripe.com", "sha256:H123", "op-w", 30*time.Second)
	relReq := vault.ReleaseRequest{
		Key: grantKey, DestinationURL: "https://api.stripe.com/v1/refunds", HTTPMethod: "POST",
		CallHandle: refundHandle, PresenterSVIDThumb: "svid-thumb", RequiresApproval: true,
		ApprovedArgs: map[string]string{"charge_id": "ch_1", "amount": "5000"},
		OutboundArgs: map[string]string{"charge_id": "ch_1", "amount": "5000"},
	}
	res, err := v.ReleaseCredential(relReq)
	if err != nil || res.AccessToken != "sk_live_shortlived_token" {
		t.Fatalf("valid release failed: err=%v res=%+v", err, res)
	}
	if _, err := v.ReleaseCredential(relReq); !errors.Is(err, vault.ErrHandleUsesExceeded) {
		t.Fatalf("second use of single-use handle must fail with ErrHandleUsesExceeded, got %v", err)
	}
}
