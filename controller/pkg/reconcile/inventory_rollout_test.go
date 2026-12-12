package reconcile

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/rollout"
)

type stageFixture struct {
	reviewFixture
	modes       map[string]InventoryMode
	lost        bool
	unavailable bool
}

func (s *stageFixture) InventoryMode(ns string) (InventoryMode, error) {
	v, ok := s.modes[ns]
	if !ok || s.unavailable {
		return InventoryMode{}, errors.New("missing state")
	}
	return v, nil
}
func (s *stageFixture) ChangeInventoryMode(ns string, prev, next InventoryMode) error {
	if s.modes[ns] != prev {
		return errors.New("conflict")
	}
	s.modes[ns] = next
	if s.lost {
		return errors.New("lost acknowledgement")
	}
	return nil
}

func TestPerNamespaceInventoryPromotion(t *testing.T) {
	reviewers, signers := discoveryKeys(t)
	public, secret := deterministicEd25519Key(t, 0x49)
	now := time.Now().UTC().Truncate(time.Millisecond)
	coverage := map[string]NamespaceCoverage{"billing": {AllBackends: []string{"runtime"}}, "other": {AllBackends: []string{"runtime"}}}
	read := func(digest string) (DiscoveryView, error) {
		state := ScopeState{LastSeen: now, Generation: 1, CompleteGeneration: 1, Enforcing: true}
		return DiscoveryView{
			PayloadDigestHex: digest, ObservedAt: now, ValidUntil: now.Add(time.Minute),
			Scopes: map[DiscoveryScope]ScopeState{
				{Namespace: "billing", Scope: "runtime"}: state,
				{Namespace: "other", Scope: "runtime"}:   state,
			},
		}, nil
	}
	initial := InventoryMode{Version: 1, Stage: rollout.StageAudit, ChangedAtUnixMillis: now.UnixMilli()}
	store := &stageFixture{modes: map[string]InventoryMode{"billing": initial, "other": initial}}
	pin := ReviewPin{KeyID: "verifier", PublicKey: public, AuditInventory: true}
	pins := map[string]ReviewPin{"billing": pin, "other": pin}
	init := func(checkpoint *RegistryCheckpoint) *ControlPlaneReconciler {
		r, err := newStagedReconciler(time.Minute, reviewers, coverage, read, checkpoint, pins, store, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := init(nil)
	snap := buildSignedRegistrySnapshot(t, 1, "", []string{"books"}, map[string]string{"books": "billing"}, signers)
	target := WorkloadTarget{RegistryDigest: snap.PayloadDigestHex, Namespace: "billing", Backend: "books"}
	serve := func(result string) { store.envelope = signReview(t, secret, target, result, now) }
	serve("inventory_refused")
	if err := r.ApplyRegistrySnapshot(snap); err != nil {
		t.Fatal(err)
	}
	route := validBufferedRoute("books")
	if got, _ := r.ReconcileRoute(route); got == nil {
		t.Fatal("audit should allow the independently signed route")
	}
	if len(store.events) != 2 || !store.events[1].AuditOnly {
		t.Fatalf("missing durable audit: %+v", store.events)
	}
	before := r.ExportRegistryCheckpoint()
	budget := InventoryBudget{MinimumRequests: 100, ErrorBasisPoints: 100}
	now = now.Add(rollout.MinAuditPeriod - time.Second)
	if err := r.PromoteInventory("billing", 1, budget); !errors.Is(err, rollout.ErrAuditWindowIncomplete) {
		t.Fatalf("early promotion: %v", err)
	}
	now = now.Add(time.Second)
	if err := r.PromoteInventory("billing", 1, InventoryBudget{}); err == nil {
		t.Fatal("no rollback budget")
	}
	if err := r.PromoteInventory("billing", 1, budget); err != nil {
		t.Fatal(err)
	}
	if store.modes["other"].Stage != rollout.StageAudit || store.modes["billing"].Stage != rollout.StageEnforce {
		t.Fatal("promotion leaked across namespaces")
	}
	// The identical failing workload remains admissible in the audit namespace.
	other := init(nil)
	otherSnap := buildSignedRegistrySnapshot(t, 1, "", []string{"books"}, map[string]string{"books": "other"}, signers)
	otherTarget := WorkloadTarget{RegistryDigest: otherSnap.PayloadDigestHex, Namespace: "other", Backend: "books"}
	store.envelope = signReview(t, secret, otherTarget, "inventory_refused", now)
	if err := other.ApplyRegistrySnapshot(otherSnap); err != nil {
		t.Fatalf("neighbor's enrollment changed: %v", err)
	}
	if got, _ := other.ReconcileRoute(route); got != nil {
		t.Fatal("audit bypassed route ownership")
	}
	otherRoute := route
	otherRoute.Namespace = "other"
	if got, _ := other.ReconcileRoute(otherRoute); got == nil {
		t.Fatal("audit namespace lost route")
	}
	if event := store.events[len(store.events)-1]; event.Target != otherTarget || !event.AuditOnly {
		t.Fatal("wrong audit target")
	}
	next := buildSignedRegistrySnapshot(t, 2, snap.PayloadDigestHex, []string{"books"}, map[string]string{"books": "billing"}, signers)
	nextTarget := target
	nextTarget.RegistryDigest = next.PayloadDigestHex
	store.envelope = signReview(t, secret, nextTarget, "inventory_refused", now)
	if err := r.ApplyRegistrySnapshot(next); !errors.Is(err, ErrWorkloadReview) {
		t.Fatalf("enforcing Registry promotion: %v", err)
	}
	serve("verified")
	if got, err := r.SnapshotForPublication(); err != nil || len(got.Routes) != 1 {
		t.Fatalf("denied replacement disrupted prior verified route: %v", err)
	}
	serve("inventory_refused")
	checkRefusal := func() {
		if got, _ := r.ReconcileRoute(route); got != nil {
			t.Fatal("denied review reached route")
		}
		if x, err := r.SnapshotForPublication(); !errors.Is(err, ErrWorkloadReview) || x.DigestSHA256 != "" {
			t.Fatal("denied review reached publication")
		}
		if !reflect.DeepEqual(before, r.ExportRegistryCheckpoint()) {
			t.Fatal("refusal advanced Registry")
		}
	}
	checkRefusal()
	if store.events[len(store.events)-1].AuditOnly {
		t.Fatal("enforcing refusal marked audit")
	}
	cp := r.ExportRegistryCheckpoint()
	restarted := init(&cp)
	if got, _ := restarted.ReconcileRoute(route); got != nil {
		t.Fatal("restart reopened audit")
	}
	serve("verified")
	if got, _ := restarted.ReconcileRoute(route); got == nil {
		t.Fatal("verified route refused after restart")
	}
	serve("inventory_refused")
	for _, invalid := range []rollout.TelemetrySnapshot{
		{ObservedAt: now.Add(time.Minute), TotalRequests: 100, Errors: 3},
		{ObservedAt: now.Add(-time.Second), TotalRequests: 100, Errors: 3},
		{ObservedAt: now, TotalRequests: 100, Errors: 3, Refusals: 99},
	} {
		if err := restarted.ObserveInventory("billing", 2, invalid); !errors.Is(err, rollout.ErrInvalidTelemetry) {
			t.Fatalf("invalid telemetry: %v", err)
		}
	}
	refusals := rollout.TelemetrySnapshot{ObservedAt: now, TotalRequests: 100, Refusals: 100}
	if err := restarted.ObserveInventory("billing", 2, refusals); err != nil || store.modes["billing"].Stage != rollout.StageEnforce {
		t.Fatal("refusals must not force a rollback")
	}
	unhealthy := rollout.TelemetrySnapshot{ObservedAt: now, TotalRequests: 100, Errors: 3}
	if err := restarted.ObserveInventory("billing", 2, unhealthy); err != nil {
		t.Fatal(err)
	}
	if store.modes["billing"].Stage != rollout.StageAudit {
		t.Fatal("rollback failed")
	}
	checkRefusal() // the old instance cannot operate on a stale epoch
	r = restarted
	if got, _ := r.ReconcileRoute(route); got == nil {
		t.Fatal("automatic rollback should return to audit")
	}
	if err := r.PromoteInventory("billing", 3, budget); !errors.Is(err, rollout.ErrAuditWindowIncomplete) {
		t.Fatal("rollback failed to reset audit period")
	}
	serve("builder_refused")
	checkRefusal()
	now = now.Add(rollout.MinAuditPeriod)
	store.lost = true
	if err := r.PromoteInventory("billing", 3, budget); err == nil {
		t.Fatal("ambiguous transition acknowledged")
	}
	serve("inventory_refused")
	checkRefusal()
	store.unavailable = true
	serve("verified")
	checkRefusal()
}
