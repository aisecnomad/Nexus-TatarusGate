package registry_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/inspection"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/registry"
)

// TestPhase0ShadowScanContractFixtureReplay replays every committed Phase 0
// ShadowScan fixture (exit codes 0, 1, 2, 3 and all 4 must-not-hold invariants)
// plus the Capability Card schema_version: 2 contract fixture.
func TestPhase0ShadowScanContractFixtureReplay(t *testing.T) {
	// 1. Validate Capability Card v2 fixture shape.
	cardBytes, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "shadowscan", "capability-card-v2.json"))
	if err != nil {
		t.Fatalf("read capability card fixture: %v", err)
	}
	var card registry.CapabilityCard
	if err := json.Unmarshal(cardBytes, &card); err != nil {
		t.Fatalf("unmarshal capability card: %v", err)
	}
	if card.SchemaVersion != 2 || card.AutonomyProfile.Level != 3 || card.Governance == nil || card.Governance.EUAIActRiskClass != "high" {
		t.Fatalf("unexpected capability card fixture: %+v", card)
	}

	// 2. Replay all ShadowScan findings fixtures against a live Registry at generation 2.
	revPub1, revPriv1, _ := ed25519.GenerateKey(rand.Reader)
	revPub2, revPriv2, _ := ed25519.GenerateKey(rand.Reader)
	scanPub, scanPriv, _ := ed25519.GenerateKey(rand.Reader)

	reg := registry.NewRegistry(
		map[string]ed25519.PublicKey{"rev1": revPub1, "rev2": revPub2},
		map[string]ed25519.PublicKey{"shadowscan": scanPub},
	)
	reg.SetNamespacePolicy("finance", registry.NamespaceSupplyChainPolicy{Regulated: true})

	// Admit one remote_saas_mcp entry to advance inventory generation from 1 -> 2.
	g := registry.SignedGrants{
		Version: 1, TrustTier: 2, AutonomyLevel: policy.AutonomyL2,
		DataZone: inspection.Zone3, ProcessingDomain: "eu-west",
		StateIsolation: identity.IsolationPerRequest,
	}
	_ = registry.SignGrants(&g, "rev1", revPriv1, "rev2", revPriv2)
	if err := reg.Admit(registry.Entry{
		ID: "saas-erp", TenantNamespace: "finance", Track: registry.TrackRemoteSaaSMCP,
		PinnedHTTPSOrigin: "https://erp.saas.example", PinnedIssuerOrKey: "https://idp.saas.example",
		Grants: g,
	}); err != nil {
		t.Fatalf("admit saas entry: %v", err)
	}
	if reg.Generation() != 2 {
		t.Fatalf("expected generation 2, got %d", reg.Generation())
	}

	rawSuite, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "shadowscan", "findings-contract-suite.json"))
	if err != nil {
		t.Fatalf("read findings suite: %v", err)
	}
	var suite struct {
		Cases []struct {
			Name         string                  `json:"name"`
			ExpectHolds  int                     `json:"expect_holds"`
			ExpectFrozen bool                    `json:"expect_frozen"`
			Report       registry.FindingsReport `json:"report"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(rawSuite, &suite); err != nil {
		t.Fatalf("parse findings suite: %v", err)
	}
	if len(suite.Cases) != 7 {
		t.Fatalf("expected 7 contract fixture cases, got %d", len(suite.Cases))
	}

	for _, tc := range suite.Cases {
		payload, _ := json.Marshal(tc.Report)
		env := tcrypto.SignDSSE("application/vnd.shadowscan.findings+json", payload, "shadowscan", scanPriv)
		resp, err := reg.IngestFindings(env)
		if err != nil {
			t.Fatalf("case %s failed: %v", tc.Name, err)
		}
		if len(resp.HoldsPlaced) != tc.ExpectHolds {
			t.Errorf("case %s: got %d holds (%v), want %d", tc.Name, len(resp.HoldsPlaced), resp.HoldsPlaced, tc.ExpectHolds)
		}
		if resp.PromotionsFrozen != tc.ExpectFrozen {
			t.Errorf("case %s: promotions_frozen=%v, want %v", tc.Name, resp.PromotionsFrozen, tc.ExpectFrozen)
		}
	}
}
