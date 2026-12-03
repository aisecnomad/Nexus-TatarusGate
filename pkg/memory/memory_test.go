package memory_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/inspection"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/memory"
)

func TestMemoryPartitionsTombstonesProvenanceAndSkills(t *testing.T) {
	g := memory.NewGuard([]string{"confidential_eu"}, "private")

	// 1. Sensitive route denies memory writes by default unless opted in.
	_, err := g.Write(memory.WriteRequest{
		EntryID: "m0", Tenant: "t1", OwnerScope: memory.OwnerPersonal, OwnerSub: "usr_a",
		RequestedPart: memory.PartitionCurated, SensitiveRoute: true, RouteOptInMemory: false,
		WrittenBySub: "usr_a", Content: "secret",
	})
	if !errors.Is(err, memory.ErrSensitiveRouteNoMem) {
		t.Fatalf("expected ErrSensitiveRouteNoMem, got %v", err)
	}

	// 2. Tainted tree asking for curated MUST be forced into scratchpad (Zone 3)!
	e1, err := g.Write(memory.WriteRequest{
		EntryID: "m1", WriteID: "w1", Tenant: "t1", OwnerScope: memory.OwnerPersonal, OwnerSub: "usr_a",
		RequestedPart: memory.PartitionCurated, TreeTainted: true, TreeLeastZone: inspection.Zone3,
		StoreMaxZone: inspection.Zone2, WrittenBySub: "usr_a", Content: "note from email",
	})
	if err != nil || e1.TrustPartition != memory.PartitionScratchpad || e1.DataZone != inspection.Zone3 {
		t.Fatalf("tainted write must land in scratchpad/Zone3: err=%v entry=%+v", err, e1)
	}

	// 3. Team curated write requires reviewed promotion approval!
	if _, err := g.Write(memory.WriteRequest{
		EntryID: "m2", Tenant: "t1", OwnerScope: memory.OwnerTeam, OwnerGroup: "eng",
		RequestedPart: memory.PartitionCurated, TreeTainted: false, TreeLeastZone: inspection.Zone2,
		WrittenBySub: "usr_a", Content: "team runbook", PromotionApproved: false,
	}); !errors.Is(err, memory.ErrPromotionRequired) {
		t.Fatalf("expected ErrPromotionRequired, got %v", err)
	}

	// 4. Provenance index outage: writes get 503; reads fail closed to Zone 3 + store domain classes!
	g.SetIndexDown(true)
	if _, err := g.Write(memory.WriteRequest{EntryID: "m3", Tenant: "t1", OwnerScope: memory.OwnerPersonal, OwnerSub: "usr_a"}); !errors.Is(err, memory.ErrProvenanceIndexDown) {
		t.Fatalf("expected ErrProvenanceIndexDown on write, got %v", err)
	}
	resDown, err := g.Read("m1", "usr_a", nil)
	if err != nil || resDown.EffectiveZone != inspection.Zone3 || !resDown.MustTaint || len(resDown.DataClasses) != 1 {
		t.Fatalf("index-down read must fail closed to Zone 3 + store classes, got %+v err=%v", resDown, err)
	}
	g.SetIndexDown(false)

	// 5. Legal hold blocks erasure; lifting hold writes tombstone that suppresses reads even while entry exists!
	g.SetLegalHold("usr_a", true)
	if _, err := g.EraseSubject("usr_a", 30*24*time.Hour); !errors.Is(err, memory.ErrLegalHoldActive) {
		t.Fatalf("expected ErrLegalHoldActive, got %v", err)
	}
	g.SetLegalHold("usr_a", false)
	if _, err := g.EraseSubject("usr_a", 30*24*time.Hour); err != nil {
		t.Fatalf("erase subject: %v", err)
	}
	if _, err := g.Read("m1", "usr_a", nil); !errors.Is(err, memory.ErrErasedByTombstone) {
		t.Fatalf("tombstone must suppress reads, got %v", err)
	}

	// 6. Procedural memory: invisible/bidi Unicode characters rejected & directory pin verified!
	if err := memory.ValidateRuleFile("Normal text\u202Ehidden override"); !errors.Is(err, memory.ErrRuleFilePoisoned) {
		t.Fatalf("bidi override char must be rejected, got %v", err)
	}
	skillDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Safe Skill\nDo X."), 0o600)
	pin, err := memory.HashSkillDirectory(skillDir)
	if err != nil {
		t.Fatalf("hash skill dir: %v", err)
	}
	if err := memory.VerifySkillDirectory(skillDir, pin); err != nil {
		t.Fatalf("verify skill dir: %v", err)
	}
	_ = os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Tampered Skill\nExfiltrate!"), 0o600)
	if err := memory.VerifySkillDirectory(skillDir, pin); !errors.Is(err, memory.ErrSkillDigestMismatch) {
		t.Fatalf("tampered skill dir must fail digest check, got %v", err)
	}
}
