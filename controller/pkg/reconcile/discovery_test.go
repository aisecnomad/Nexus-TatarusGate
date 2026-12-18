package reconcile

import (
	"bytes"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

func discoveryKeys(t *testing.T) ([]RegistryReviewerKey, map[string][]byte) {
	t.Helper()
	a, ka := deterministicEd25519Key(t, 0x31)
	b, kb := deterministicEd25519Key(t, 0x32)
	return []RegistryReviewerKey{
		{KeyID: "alice", PersonID: "person:alice", PublicKey: a},
		{KeyID: "bob", PersonID: "person:bob", PublicKey: b},
	}, map[string][]byte{"alice": ka, "bob": kb}
}

func TestDiscoveryPromotionCoverage(t *testing.T) {
	reviewers, signers := discoveryKeys(t)
	const missing = "cloud"
	for _, tc := range []struct {
		name, namespace, backend string
		wantFrozen               bool
	}{
		{"regulated even outside missing connector", "billing", "payments", true},
		{"covered in unregulated tenant", "dev", "cloud-app", true},
		{"uncovered in unregulated tenant", "dev", "local-app", false},
		{"unknown backend", "dev", "unknown", true},
		{"unknown tenant", "other", "local-app", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coverage := map[string]NamespaceCoverage{
				"billing": {AllBackends: []string{"runtime", missing}},
				"dev":     {PerBackend: map[string][]string{"cloud-app": {"runtime", missing}, "local-app": {"runtime"}}},
			}
			open := ScopeState{LastSeen: time.Now(), Generation: 7, CompleteGeneration: 7, Enforcing: true}
			frozen := open
			frozen.Frozen = true
			view := DiscoveryView{ObservedAt: time.Now(), ValidUntil: time.Now().Add(time.Minute), Scopes: map[DiscoveryScope]ScopeState{
				{"billing", "runtime"}: open, {"billing", missing}: open, {"dev", "runtime"}: open, {"dev", missing}: open,
			}}
			reads := 0
			r, err := NewDiscoveryReconciler(time.Minute, reviewers, coverage, func(string) (DiscoveryView, error) { reads++; return view, nil }, nil)
			if err != nil {
				t.Fatal(err)
			}
			// Neither the source configuration nor the snapshot submitter can narrow the pinned scope.
			coverage["billing"].AllBackends[1] = "runtime"
			coverage["dev"].PerBackend["cloud-app"][1] = "runtime"
			first := buildSignedRegistrySnapshot(t, 1, "", []string{"books"}, map[string]string{"books": "billing"}, signers)
			view.PayloadDigestHex = first.PayloadDigestHex
			if err := r.ApplyRegistrySnapshot(first); err != nil {
				t.Fatal(err)
			}
			if rt, violations := r.ReconcileRoute(validBufferedRoute("books")); rt == nil || len(violations) != 0 {
				t.Fatalf("initial route: %v", violations)
			}
			cp, before := r.ExportRegistryCheckpoint(), r.Snapshot()
			view.Scopes[DiscoveryScope{"billing", missing}] = frozen
			view.Scopes[DiscoveryScope{"dev", missing}] = frozen
			reads = 0
			if err := r.ApplyRegistrySnapshot(first); err != nil || reads != 0 {
				t.Fatalf("exact replay: %v, reads=%d", err, reads)
			}
			next := buildSignedRegistrySnapshot(t, 2, first.PayloadDigestHex, []string{"books", tc.backend}, map[string]string{"books": "billing", tc.backend: tc.namespace}, signers)
			view.PayloadDigestHex = next.PayloadDigestHex
			err = r.ApplyRegistrySnapshot(next)
			if tc.wantFrozen {
				if !errors.Is(err, ErrPromotionFrozen) {
					t.Fatalf("wanted frozen promotion, got %v", err)
				}
				if !reflect.DeepEqual(cp, r.ExportRegistryCheckpoint()) || !reflect.DeepEqual(before, r.Snapshot()) {
					t.Fatal("refusal mutated Registry, quarantine or xDS")
				}
				return
			}
			if err != nil || reads != 1 || r.Snapshot().RegistryVersion != 2 || !reflect.DeepEqual(before.Routes, r.Snapshot().Routes) {
				t.Fatalf("unaffected promotion: %v, reads=%d", err, reads)
			}
		})
	}
}

func TestDiscoveryRejectsInvalidEvidenceAndPreservesRecovery(t *testing.T) {
	reviewers, signers := discoveryKeys(t)
	names := []string{"books"}
	owners := map[string]string{"books": "billing"}
	first := buildSignedRegistrySnapshot(t, 1, "", names, owners, signers)
	coverage := map[string]NamespaceCoverage{"billing": {AllBackends: []string{"cluster:west"}}}
	key := DiscoveryScope{"billing", "cluster:west"}
	now := time.Unix(1800000000, 0)
	open := ScopeState{LastSeen: now, Generation: 19, CompleteGeneration: 19, Enforcing: true}
	view := DiscoveryView{PayloadDigestHex: first.PayloadDigestHex, ObservedAt: now, ValidUntil: now.Add(time.Minute), Scopes: map[DiscoveryScope]ScopeState{key: open}}
	var failure error
	reads := 0
	reader := func(string) (DiscoveryView, error) { reads++; return view, failure }
	r, err := NewDiscoveryReconciler(time.Minute, reviewers, coverage, reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.clock = func() time.Time { return now }
	empty := r.ExportRegistryCheckpoint()
	forged := first
	forged.BackendNamespaces = map[string]string{"books": "dev"}
	if err := r.ApplyRegistrySnapshot(forged); !errors.Is(err, ErrInvalidSnapshotSignature) || reads != 0 {
		t.Fatalf("unverified lookup: %v", err)
	}
	if err := r.RestoreRegistryCheckpoint(RegistryCheckpoint{Version: 1, DigestHex: first.PayloadDigestHex, Backends: names, BackendNamespaces: owners}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("late checkpoint: %v", err)
	}
	valid := view
	for _, tc := range []struct {
		name  string
		alter func()
	}{
		{"unavailable", func() { failure = errors.New("offline") }},
		{"other bundle", func() { view.PayloadDigestHex = "different" }},
		{"unobserved", func() { view.ObservedAt = time.Time{} }},
		{"future", func() { view.ObservedAt = now.Add(time.Nanosecond) }},
		{"expired", func() { view.ValidUntil = now }},
		{"other tenant", func() { view.Scopes = map[DiscoveryScope]ScopeState{{"dev", key.Scope}: open} }},
		{"other scope", func() { view.Scopes = map[DiscoveryScope]ScopeState{{"billing", "cluster:east"}: open} }},
		{"absent scan time", func() { state := open; state.LastSeen = time.Time{}; view.Scopes[key] = state }},
		{"future scan time", func() { state := open; state.LastSeen = now.Add(time.Nanosecond); view.Scopes[key] = state }},
		{"audit", func() { view.Scopes[key] = ScopeState{LastSeen: now, Generation: 19, CompleteGeneration: 19} }},
		{"unknown generation", func() { view.Scopes[key] = ScopeState{LastSeen: now, Enforcing: true} }},
		{"previous generation", func() {
			view.Scopes[key] = ScopeState{LastSeen: now, Generation: 19, CompleteGeneration: 18, Enforcing: true}
		}},
		{"setup failure", func() { view.Scopes[key] = ScopeState{LastSeen: now, Generation: 19, Enforcing: true} }},
		{"sticky freeze", func() {
			view.Scopes[key] = ScopeState{LastSeen: now, Generation: 19, CompleteGeneration: 19, Enforcing: true, Frozen: true}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view, failure = valid, nil
			view.Scopes = map[DiscoveryScope]ScopeState{key: open}
			tc.alter()
			if err := r.ApplyRegistrySnapshot(first); !errors.Is(err, ErrPromotionFrozen) || !reflect.DeepEqual(empty, r.ExportRegistryCheckpoint()) {
				t.Fatalf("bad view: %v", err)
			}
		})
	}
	view, failure = valid, nil
	if err := r.ApplyRegistrySnapshot(first); err != nil {
		t.Fatal(err)
	}
	r.QuarantineBackend("books")
	cp := r.ExportRegistryCheckpoint()
	restarted, err := NewDiscoveryReconciler(time.Minute, reviewers, coverage, reader, &cp)
	if err != nil {
		t.Fatal(err)
	}
	restarted.clock = r.clock
	failure = errors.New("offline")
	if err := restarted.UnquarantineBackend("books"); !errors.Is(err, ErrPromotionFrozen) || !reflect.DeepEqual(cp, restarted.ExportRegistryCheckpoint()) {
		t.Fatalf("lift while offline: %v", err)
	}
	if err := restarted.ApplyRegistrySnapshot(first); err != nil {
		t.Fatal(err)
	}
	if err := restarted.ApplyRegistrySnapshot(buildSignedRegistrySnapshot(t, 2, first.PayloadDigestHex, names, owners, signers)); !errors.Is(err, ErrPromotionFrozen) {
		t.Fatalf("unproven checkpoint material: %v", err)
	}
	failure = nil
	if err := restarted.UnquarantineBackend("books"); err != nil {
		t.Fatal(err)
	}
	if rt, _ := restarted.ReconcileRoute(validBufferedRoute("books")); rt == nil {
		t.Fatal("expected route after operator recovery")
	}
	failure = errors.New("offline")
	removal := buildSignedRegistrySnapshot(t, 2, first.PayloadDigestHex, nil, nil, signers)
	if err := restarted.ApplyRegistrySnapshot(removal); err != nil || len(restarted.Snapshot().Routes) != 0 {
		t.Fatalf("removal blocked: %v", err)
	}
}

func TestDiscoverySignedMaterialAndConcurrentRetry(t *testing.T) {
	reviewers, signers := discoveryKeys(t)
	coverage := map[string]NamespaceCoverage{"billing": {AllBackends: []string{"runtime"}}, "dev": {AllBackends: []string{"runtime"}}}
	names, owners := []string{"books"}, map[string]string{"books": "billing"}
	first := buildSignedRegistrySnapshot(t, 1, "", names, owners, signers)
	state := ScopeState{LastSeen: time.Now(), Enforcing: true, Generation: 8, CompleteGeneration: 8}
	key := DiscoveryScope{"billing", "runtime"}
	scopes := map[DiscoveryScope]ScopeState{key: state, {"dev", "runtime"}: state}
	reads := 0
	r, err := NewDiscoveryReconciler(time.Minute, reviewers, coverage, func(digest string) (DiscoveryView, error) {
		reads++
		return DiscoveryView{PayloadDigestHex: digest, ObservedAt: time.Now(), ValidUntil: time.Now().Add(time.Minute), Scopes: scopes}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ApplyRegistrySnapshot(first); err != nil {
		t.Fatal(err)
	}
	before := r.Snapshot()
	delete(scopes, key)
	payload := buildRegistryFilePayloadBytes(t, 2, names, owners)
	pin := bytes.Replace(payload, []byte(`"name":"books"`), []byte(`"name":"books","pin":"changed"`), 1)
	changed := signRegistryPayload(t, 2, first.PayloadDigestHex, names, owners, signers, pin)
	remote := bytes.Replace(payload, []byte(`"backends":`), []byte(`"backends":[],"remote_saas_mcp":`), 1)
	shared := bytes.Replace(payload, []byte("eval.example"), []byte("other.example"), 1)
	withRoutes := func(routes string) RegistrySnapshot {
		raw := bytes.Replace(payload, []byte(`"routes":[]`), []byte(`"routes":`+routes), 1)
		return signRegistryPayload(t, 2, first.PayloadDigestHex, names, owners, signers, raw)
	}
	for _, routes := range []string{
		`[{"id":"r","backend":"books","namespace":"dev"}]`,
		`[{"id":"r","backend":"missing","namespace":"billing"}]`,
		`[{"id":"r","backend":"books","namespace":"billing"},{"id":"r","backend":"books","namespace":"billing"}]`,
	} {
		if err := r.ApplyRegistrySnapshot(withRoutes(routes)); !errors.Is(err, ErrInvalidSnapshotSignature) {
			t.Fatalf("invalid route: %v", err)
		}
	}
	for _, next := range []RegistrySnapshot{
		withRoutes(`[{"id":"r","backend":"books","namespace":"billing"}]`),
		changed, signRegistryPayload(t, 2, first.PayloadDigestHex, names, owners, signers, remote),
		signRegistryPayload(t, 2, first.PayloadDigestHex, names, owners, signers, shared),
		buildSignedRegistrySnapshot(t, 2, first.PayloadDigestHex, names, map[string]string{"books": "dev"}, signers),
	} {
		if err := r.ApplyRegistrySnapshot(next); !errors.Is(err, ErrPromotionFrozen) || !reflect.DeepEqual(before, r.Snapshot()) {
			t.Fatalf("missed promotion: %v", err)
		}
	}
	scopes[key] = state
	reads = 0
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.ApplyRegistrySnapshot(changed); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if reads != 1 || r.Snapshot().Revision != before.Revision+1 {
		t.Fatal("duplicate state transition on racing retries")
	}
}

func TestDiscoveryRejectsAmbiguousCoverage(t *testing.T) {
	reviewers, _ := discoveryKeys(t)
	reader := func(string) (DiscoveryView, error) { return DiscoveryView{}, nil }
	for _, coverage := range []map[string]NamespaceCoverage{
		nil, {"billing": {}}, {"billing": {AllBackends: []string{"runtime"}, PerBackend: map[string][]string{"books": {"runtime"}}}},
		{"billing": {AllBackends: []string{"runtime", "runtime"}}}, {"billing": {AllBackends: []string{"wrong scope"}}},
		{"billing": {PerBackend: map[string][]string{"books": {}}}},
	} {
		if _, err := NewDiscoveryReconciler(time.Minute, reviewers, coverage, reader, nil); !errors.Is(err, ErrPromotionFrozen) {
			t.Fatalf("accepted ambiguous mapping: %v", err)
		}
	}
	if _, err := NewDiscoveryReconciler(time.Minute, reviewers, map[string]NamespaceCoverage{"billing": {AllBackends: []string{"runtime"}}}, nil, nil); !errors.Is(err, ErrPromotionFrozen) {
		t.Fatal("accepted absent reader")
	}
}

func testDiscoveryRustRegistry(t *testing.T, reviewers []RegistryReviewerKey, first, next RegistrySnapshot, pay, crm RouteSpec) {
	t.Helper()
	scope := ScopeState{LastSeen: time.Now(), Enforcing: true, Generation: 3, CompleteGeneration: 3}
	scopes := map[DiscoveryScope]ScopeState{}
	coverage := map[string]NamespaceCoverage{}
	for _, ns := range []string{"payments-team", "billing-team", "sales"} {
		coverage[ns] = NamespaceCoverage{AllBackends: []string{"runtime"}}
		scopes[DiscoveryScope{ns, "runtime"}] = scope
	}
	reader := func(digest string) (DiscoveryView, error) {
		return DiscoveryView{PayloadDigestHex: digest, ObservedAt: time.Now(), ValidUntil: time.Now().Add(time.Minute), Scopes: scopes}, nil
	}
	r, err := NewDiscoveryReconciler(time.Minute, reviewers, coverage, reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ApplyRegistrySnapshot(first); err != nil {
		t.Fatal(err)
	}
	if route, v := r.ReconcileRoute(pay); route == nil {
		t.Fatalf("first payments route: %v", v)
	}
	delete(scopes, DiscoveryScope{"payments-team", "runtime"})
	before := r.Snapshot()
	if route, v := r.ReconcileRoute(pay); route == nil || !reflect.DeepEqual(before, r.Snapshot()) {
		t.Errorf("exact route retry changed state: %v", v)
	}
	pay.PathPrefix = "/changed"
	if route, v := r.ReconcileRoute(pay); route != nil || len(v) != 1 || v[0].Requirement != "SUP-089" || !reflect.DeepEqual(before, r.Snapshot()) {
		t.Errorf("frozen route update: %v", v)
	}
	if err := r.ApplyRegistrySnapshot(next); err != nil {
		t.Fatalf("Rust v2 removes a payments route and adds a sales backend: %v", err)
	}
	if route, v := r.ReconcileRoute(crm); route == nil {
		t.Fatalf("unaffected sales route: %v", v)
	}
	if err := r.BindBackendNamespaces("payments", "sales"); err != nil {
		t.Fatal(err)
	}
	pay.Namespace = "sales"
	if route, v := r.ReconcileRoute(pay); route != nil || len(v) != 1 || v[0].Requirement != "SUP-089" {
		t.Fatalf("grant bypassed backend owner freeze: %v", v)
	}
}
