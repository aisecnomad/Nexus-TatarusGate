package reconcile

import (
	"os"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/rollout"
)

func TestInventoryHistoryIsDurableAndScoped(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	makeJournal := func() *FileInventoryJournal {
		j, err := NewFileInventoryJournal(root, &reviewFixture{})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	j := makeJournal()
	if _, err := j.InventoryMode("billing"); err == nil {
		t.Fatal("absent record authorized audit")
	}
	if err := j.EnrollInventory("billing"); err != nil {
		t.Fatal(err)
	}
	if j.EnrollInventory("billing") == nil || j.EnrollInventory("../billing") == nil {
		t.Fatal("invalid enrollment")
	}
	start, err := j.InventoryMode("billing")
	if err != nil || start.Version != 1 || start.Stage != rollout.StageAudit {
		t.Fatal("enrollment missing")
	}
	budget := InventoryBudget{MinimumRequests: 100, ErrorBasisPoints: 100}
	next := InventoryMode{Version: 2, Stage: rollout.StageEnforce, ChangedAtUnixMillis: time.Now().UnixMilli(), Budget: budget}
	if j.ChangeInventoryMode("billing", start, next) == nil {
		t.Fatal("early enforcement")
	}
	next.ChangedAtUnixMillis += rollout.MinAuditPeriod.Milliseconds()
	if j.ChangeInventoryMode("billing", start, next) == nil {
		t.Fatal("future transition")
	}
	// Provision a separate historical audit enrollment at the authority boundary.
	f, err := j.open("team", true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	start.ChangedAtUnixMillis = now - rollout.MinAuditPeriod.Milliseconds()
	next.ChangedAtUnixMillis = now
	if err := appendMode(f, "team", 0, start); err != nil {
		t.Fatal(err)
	}
	if _, err := j.InventoryMode("team"); err == nil {
		t.Fatal("read ignored concurrent writer lock")
	}
	f.Close()
	rival := makeJournal()
	status := make(chan error, 2)
	for _, instance := range []*FileInventoryJournal{j, rival} {
		go func() { status <- instance.ChangeInventoryMode("team", start, next) }()
	}
	first, second := <-status, <-status
	if (first == nil) == (second == nil) {
		t.Fatal("concurrent compare and swap must have one winner")
	}
	recovered, err := makeJournal().InventoryMode("team")
	if err != nil || recovered != next {
		t.Fatal("lost committed mode")
	}
	if err := j.ChangeInventoryMode("team", start, next); err == nil {
		t.Fatal("replayed transition")
	}
	f, err = j.open("team", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString("{"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err = j.InventoryMode("team"); err == nil {
		t.Fatal("partial append must stop publication")
	}
	if _, err = j.InventoryMode("billing"); err != nil {
		t.Fatal("wrong tenant blocked")
	}
}

func TestInventoryBudgetHandlesLargeCounters(t *testing.T) {
	b := InventoryBudget{MinimumRequests: 100, ErrorBasisPoints: 5000}
	snapshot := rollout.TelemetrySnapshot{TotalRequests: ^uint64(0), Errors: 1<<63 - 1}
	if b.burned(snapshot) {
		t.Fatal("rounded up error count")
	}
	snapshot.Errors++
	if !b.burned(snapshot) {
		t.Fatal("missed error budget")
	}
}
