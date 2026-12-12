package reconcile

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/rollout"
)

func TestStagedFileJournalRestart(t *testing.T) {
	// Run both transition paths on the same durable history with a shared
	// clock, then reopen through the public constructor.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	now := time.Unix(1600000000, 0)
	clock := func() time.Time { return now }
	reviewers, _ := discoveryKeys(t)
	public, _ := deterministicEd25519Key(t, 0x49)
	pins := map[string]ReviewPin{"billing": {KeyID: "verifier", PublicKey: public, AuditInventory: true}}
	coverage := map[string]NamespaceCoverage{"billing": {AllBackends: []string{"runtime"}}}
	read := func(string) (DiscoveryView, error) { return DiscoveryView{}, nil }
	journal := func() *FileInventoryJournal {
		j, err := NewFileInventoryJournal(root, &reviewFixture{})
		if err != nil {
			t.Fatal(err)
		}
		j.clock = clock
		return j
	}
	j := journal()
	if err := j.EnrollInventory("billing"); err != nil {
		t.Fatal(err)
	}
	r, err := newStagedReconciler(time.Minute, reviewers, coverage, read, nil, pins, j, clock)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(rollout.MinAuditPeriod)
	budget := InventoryBudget{MinimumRequests: 100, ErrorBasisPoints: 100}
	if err := r.PromoteInventory("billing", 1, budget); err != nil {
		t.Fatal(err)
	}
	restarted, err := newStagedReconciler(time.Minute, reviewers, coverage, read, nil, pins, journal(), clock)
	if err != nil {
		t.Fatal(err)
	}
	mode, err := restarted.CurrentInventoryMode("billing")
	if err != nil || mode.Version != 2 || mode.Stage != rollout.StageEnforce || mode.Budget != budget {
		t.Fatalf("lost enforcement on restart: %+v %v", mode, err)
	}
	now = now.Add(time.Second)
	if err := restarted.ObserveInventory("billing", 2, rollout.TelemetrySnapshot{
		ObservedAt: now, TotalRequests: 100, Errors: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CurrentInventoryMode("billing"); err == nil {
		t.Fatal("stale controller reported an authoritative mode")
	}
	reopen := func() (*ControlPlaneReconciler, error) {
		return NewStagedReconciler(time.Minute, reviewers, coverage, read, nil, pins, journal())
	}
	recovered, err := reopen()
	if err != nil {
		t.Fatal(err)
	}
	mode, err = recovered.CurrentInventoryMode("billing")
	if err != nil || mode.Version != 3 || mode.Stage != rollout.StageAudit {
		t.Fatalf("missing rollback: %+v %v", mode, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agentbom-billing.jsonl"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := reopen(); err == nil {
		t.Fatal("restarted on truncated history")
	}
}

func TestInventoryJournalRequiresDirectRegularFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	j, err := NewFileInventoryJournal(root, &reviewFixture{})
	if err != nil {
		t.Fatal(err)
	}
	if err := j.EnrollInventory("billing"); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "agentbom-billing.jsonl")
	if err := os.Rename(name, filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("moved", name); err != nil {
		t.Fatal(err)
	}
	if _, err := j.InventoryMode("billing"); err == nil {
		t.Fatal("indirect inventory history accepted")
	}
}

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
