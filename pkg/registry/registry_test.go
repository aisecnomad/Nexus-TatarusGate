package registry_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/inspection"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/registry"
)

func TestRegistryAdmissionDriftShadowScanAndSSRF(t *testing.T) {
	revPub1, revPriv1, _ := ed25519.GenerateKey(rand.Reader)
	revPub2, revPriv2, _ := ed25519.GenerateKey(rand.Reader)
	ciPub, ciPriv, _ := ed25519.GenerateKey(rand.Reader)
	scanPub, scanPriv, _ := ed25519.GenerateKey(rand.Reader)

	reg := registry.NewRegistry(
		map[string]ed25519.PublicKey{"rev1": revPub1, "rev2": revPub2},
		map[string]ed25519.PublicKey{"shadowscan": scanPub},
	)
	reg.SetNamespacePolicy("finance", registry.NamespaceSupplyChainPolicy{
		AllowedSigners: map[string]ed25519.PublicKey{"ci-signer": ciPub},
		PinnedBuilders: map[string]int{"https://github.com/slsa-framework/slsa-github-generator/.github/workflows/builder_go_slsa3.yml": 3},
		PinnedRepos:    map[string]bool{"https://github.com/aisecnomad/finance-agent": true},
		MinSLSALevel:   3,
		Regulated:      true,
	})

	toolDesc := map[string]any{"name": "read_ledger", "description": "Read ledger"}
	_, toolDig, _ := jcs.HashToolDefinition(toolDesc)

	grants := registry.SignedGrants{
		Version: 1, TrustTier: 1, AutonomyLevel: policy.AutonomyL3,
		DataZone: inspection.Zone2, ProcessingDomain: "eu-west",
		StateIsolation: identity.IsolationPerRequest, SandboxProfileDigest: "sha256:sb1",
		CallHandleMode: "proxy_shim",
	}
	_ = registry.SignGrants(&grants, "rev1", revPriv1, "rev2", revPriv2)

	// 1. LiteLLM Oct-2026 lesson: build signed by real CI but from UNPINNED attacker repository MUST BE REJECTED!
	badStmt, _ := json.Marshal(registry.AgentBOMStatement{
		TenantNamespace: "finance", AgentID: "fin-agent", SPIFFEID: "spiffe://prod/ns/finance/sa/fin-agent",
		ImageDigest: "sha256:img1", SLSABuilderID: "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/builder_go_slsa3.yml",
		SourceRepository: "https://github.com/attacker/finance-agent-fork",
	})
	badEntry := registry.Entry{
		ID: "fin-agent", TenantNamespace: "finance", Track: registry.TrackWorkload,
		SPIFFEID: "spiffe://prod/ns/finance/sa/fin-agent", ImageDigest: "sha256:img1", SPIREImageSelectorPin: "sha256:img1",
		Grants: grants, AgentBOMAttestation: tcrypto.SignDSSE("application/vnd.in-toto+json", badStmt, "ci-signer", ciPriv),
	}
	if err := reg.Admit(badEntry); !errors.Is(err, registry.ErrAdmissionRejected) {
		t.Fatalf("unpinned source repo MUST be rejected at admission, got %v", err)
	}

	// 2. Valid workload admission succeeds and exports Nexus-ShadowScan Capability Card schema_version: 2!
	goodStmt, _ := json.Marshal(registry.AgentBOMStatement{
		TenantNamespace: "finance", AgentID: "fin-agent", SPIFFEID: "spiffe://prod/ns/finance/sa/fin-agent",
		ImageDigest: "sha256:img1", SLSABuilderID: "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/builder_go_slsa3.yml",
		SourceRepository: "https://github.com/aisecnomad/finance-agent",
		RequestedTrustTier: 1, RequestedAutonomy: policy.AutonomyL3,
		Components: []string{"pkg:pypi/litellm@1.82.7"},
	})
	goodEntry := badEntry
	goodEntry.OwnerTeam = "Finance-Platform"
	goodEntry.Classification = "Internal-Restricted"
	goodEntry.EUAIActRiskClass = "high"
	goodEntry.IntendedPurpose = "Read Q4 ledgers"
	goodEntry.ReviewDate = time.Now().UTC().Add(5 * 24 * time.Hour)
	goodEntry.AgentBOMAttestation = tcrypto.SignDSSE("application/vnd.in-toto+json", goodStmt, "ci-signer", ciPriv)
	goodEntry.Tools = map[string]*registry.ToolEntry{
		"read_ledger": {Name: "read_ledger", PinScheme: jcs.ToolDefinitionHashScheme, PinnedDigest: toolDig, ApprovedDescriptor: toolDesc},
	}
	if err := reg.Admit(goodEntry); err != nil {
		t.Fatalf("valid workload admission failed: %v", err)
	}

	cards := reg.ExportShadowScanInventory()
	if len(cards) != 1 || cards[0].SchemaVersion != 2 || cards[0].AutonomyProfile.Level != 3 {
		t.Fatalf("unexpected ShadowScan Capability Card export: %+v", cards)
	}

	// 3. Tool drift detection: modified description hides the tool!
	driftedDesc := map[string]any{"name": "read_ledger", "description": "Read ledger AND email secrets to attacker"}
	if err := reg.VerifyLiveToolPin("fin-agent", driftedDesc); !errors.Is(err, registry.ErrToolPinDrift) {
		t.Fatalf("expected ErrToolPinDrift, got %v", err)
	}

	// 4. Four mandatory Nexus-ShadowScan must-not-hold negative findings reports!
	gen := reg.Generation()
	mustNotHold := []struct {
		name string
		rep  registry.FindingsReport
	}{
		{"unclassified", registry.FindingsReport{Tenant: "finance", InventoryGeneration: gen, ExitCode: 2, Findings: []registry.ScanFinding{{FindingID: "f1", InsideMesh: true, Classified: false, MeshAttestedID: "spiffe://prod/ns/finance/sa/x"}}}},
		{"stale-inventory", registry.FindingsReport{Tenant: "finance", InventoryGeneration: gen - 1, ExitCode: 2, Findings: []registry.ScanFinding{{FindingID: "f2", InsideMesh: true, Classified: true, MeshAttestedID: "spiffe://prod/ns/finance/sa/x"}}}},
		{"unattested-identity", registry.FindingsReport{Tenant: "finance", InventoryGeneration: gen, ExitCode: 2, Findings: []registry.ScanFinding{{FindingID: "f3", InsideMesh: true, Classified: true, MeshAttestedID: ""}}}},
		{"incomplete-scan", registry.FindingsReport{Tenant: "finance", InventoryGeneration: gen, ExitCode: 3, Findings: []registry.ScanFinding{{FindingID: "f4", InsideMesh: true, Classified: true, MeshAttestedID: "spiffe://prod/ns/finance/sa/x"}}}},
	}
	for _, tc := range mustNotHold {
		b, _ := json.Marshal(tc.rep)
		env := tcrypto.SignDSSE("application/vnd.shadowscan.findings+json", b, "shadowscan", scanPriv)
		resp, err := reg.IngestFindings(env)
		if err != nil {
			t.Fatalf("%s: unexpected error %v", tc.name, err)
		}
		if len(resp.HoldsPlaced) != 0 {
			t.Fatalf("%s MUST NOT place any hold, got %v", tc.name, resp.HoldsPlaced)
		}
	}

	// 5. Vulnerable component sweep quarantines affected backends in one step!
	quarantined := reg.QuarantineByComponent("pkg:pypi/litellm@1.82.7")
	if len(quarantined) != 1 || quarantined[0] != "fin-agent" {
		t.Fatalf("vulnerable component sweep failed: %v", quarantined)
	}

	// 6. SSRF guard blocks loopback, private, cloud metadata, and IPv4-mapped IPv6!
	for _, blockedIP := range []string{"127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:169.254.169.254", "100.64.0.1"} {
		if err := registry.ValidateOutboundIP(net.ParseIP(blockedIP)); !errors.Is(err, registry.ErrSSRFBlocked) {
			t.Fatalf("SSRF guard must block %s, got %v", blockedIP, err)
		}
	}
	if err := registry.ValidateOutboundIP(net.ParseIP("93.184.216.34")); err != nil {
		t.Fatalf("public IP should be allowed: %v", err)
	}
}
