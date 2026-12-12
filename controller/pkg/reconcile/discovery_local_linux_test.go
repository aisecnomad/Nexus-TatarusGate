package reconcile

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestLocalDiscoveryPublisherRecovery(t *testing.T) {
	now := time.Now().UTC().Add(-time.Second)
	feed, key := feedFixture(t, &now, new(cursorFixture))
	reviewers, signers := discoveryKeys(t)
	coverage := map[string]NamespaceCoverage{"billing": {AllBackends: []string{"runtime"}}}
	path := filepath.Join(t.TempDir(), "stream")
	open := func(floor DiscoveryCursor, checkpoint *RegistryCheckpoint) (*LocalDiscoveryPublisher, error) {
		return OpenLocalDiscoveryPublisher(path, floor, feed.pin, time.Minute, reviewers, coverage, checkpoint)
	}
	if _, err := open(DiscoveryCursor{}, nil); err == nil {
		t.Fatal("initialized missing state")
	}
	if err := ProvisionDiscoveryStream(path, "east"); err != nil {
		t.Fatal(err)
	}
	if err := ProvisionDiscoveryStream(path, "east"); err == nil {
		t.Fatal("reinitialized state")
	}
	bad := feed.pin
	bad.PublicKey = reviewers[0].PublicKey
	if _, err := OpenLocalDiscoveryPublisher(path, DiscoveryCursor{}, bad, time.Minute, reviewers, coverage, nil); err == nil {
		t.Fatal("reviewer key used as ledger key")
	}
	p, err := open(DiscoveryCursor{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := open(DiscoveryCursor{}, nil); err == nil {
		t.Fatal("second writer acquired stream")
	}
	snap := buildSignedRegistrySnapshot(t, 1, "", []string{"books"}, map[string]string{"books": "billing"}, signers)
	spec := validBufferedRoute("books")
	refuse := func() {
		t.Helper()
		before := p.r.Snapshot()
		if route, v := p.PublishRoute(spec); route != nil || len(v) != 1 || v[0].Requirement != "SUP-089" || !reflect.DeepEqual(before, p.r.Snapshot()) {
			t.Fatalf("unverified publication or mutation: %v", v)
		}
	}
	publish := func() {
		t.Helper()
		if route, v := p.PublishRoute(spec); route == nil || len(v) != 0 {
			t.Fatalf("route blocked: %v", v)
		}
	}
	update := func(seq uint64) []byte { return signedProjection(t, key, now, snap.PayloadDigestHex, seq, nil) }
	if !errors.Is(p.ApplyRegistrySnapshot(snap), ErrPromotionFrozen) {
		t.Fatal("promotion while disconnected")
	}
	if err := p.Accept(update(1)); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyRegistrySnapshot(snap); err != nil {
		t.Fatal(err)
	}
	publish()
	p.Disconnect()
	refuse()
	if err := p.Accept(signedProjection(t, key, now, snap.PayloadDigestHex, 2, func(_, row map[string]any) { row["frozen"] = true })); err != nil {
		t.Fatal(err)
	}
	refuse()
	floor, checkpoint := p.Checkpoints()
	if floor.Sequence != 2 || floor.ObservedAt != now {
		t.Fatal("incorrect cursor")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	refuse()
	if p.Accept(update(3)) == nil || p.ApplyRegistrySnapshot(snap) == nil {
		t.Fatal("closed publisher reused")
	}

	// A power loss before rename can leave only a partial staging file.
	staging := filepath.Join(path, "pending")
	if err := os.WriteFile(staging, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	// A separately stored UTC floor may deserialize with a distinct location.
	restored := floor
	restored.ObservedAt = floor.ObservedAt.In(time.FixedZone("UTC", 0))
	p, err = open(restored, &checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	refuse()
	for _, seq := range []uint64{1, 2} {
		if p.Accept(update(seq)) == nil {
			t.Fatal("replay after restart")
		}
		refuse()
	}
	if err := p.Accept(update(3)); err != nil {
		t.Fatal(err)
	}
	publish()
	if _, err := os.Stat(staging); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staging not replaced")
	}
	// Force a failed staging attempt and retry the uncommitted sequence.
	if err := os.Mkdir(staging, 0700); err != nil {
		t.Fatal(err)
	}
	if p.Accept(update(4)) == nil {
		t.Fatal("published an uncommitted receipt")
	}
	refuse()
	if c, _ := p.Checkpoints(); c.Sequence != 3 {
		t.Fatal("failure advanced cursor")
	}
	if err := os.Remove(staging); err != nil {
		t.Fatal(err)
	}
	if err := p.Accept(update(4)); err != nil {
		t.Fatal(err)
	}
	publish()

	a, b := update(5), update(6)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i != 0 {
				if err := p.Accept(a); err != nil && !errors.Is(err, ErrPromotionFrozen) {
					t.Error(err)
				}
			} else if err := p.Accept(b); err != nil {
				t.Error(err)
			}
			_, _ = p.PublishRoute(spec)
		}()
	}
	wg.Wait()
	// A late older receipt may withdraw the view but cannot lower the cursor.
	latest, _ := p.Checkpoints()
	if latest.Sequence != 6 {
		t.Fatal("concurrent receipt lost")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	newerTime := floor
	newerTime.ObservedAt = latest.ObservedAt.Add(time.Nanosecond)
	if _, err := open(newerTime, &checkpoint); !errors.Is(err, ErrPromotionFrozen) {
		t.Fatal("accepted local cursor older than the trusted observation floor")
	}
	p, err = open(floor, &checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if c, _ := p.Checkpoints(); c != latest || p.Accept(b) == nil {
		t.Fatal("lost durable position after restart")
	}
	refuse()
	if err := p.Accept(update(7)); err != nil {
		t.Fatal(err)
	}
	publish()
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}

	file := filepath.Join(path, "cursor")
	for _, record := range [][]byte{cursorRecord("east", floor), cursorRecord("other", latest), []byte("partial")} {
		if err := os.WriteFile(file, record, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := open(latest, &checkpoint); err == nil {
			t.Fatal("accepted rollback or damage")
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, err := open(DiscoveryCursor{}, nil); err == nil {
		t.Fatal("reset deleted cursor")
	}
}

func TestLocalDiscoveryPublisherRechecksCursor(t *testing.T) {
	now := time.Now().UTC().Add(-time.Second)
	feed, key := feedFixture(t, &now, new(cursorFixture))
	reviewers, signers := discoveryKeys(t)
	coverage := map[string]NamespaceCoverage{"billing": {AllBackends: []string{"runtime"}}}
	snap := buildSignedRegistrySnapshot(t, 1, "", []string{"books"}, map[string]string{"books": "billing"}, signers)
	spec := validBufferedRoute("books")
	path := filepath.Join(t.TempDir(), "stream")
	if err := ProvisionDiscoveryStream(path, feed.pin.Stream); err != nil {
		t.Fatal(err)
	}
	p, err := OpenLocalDiscoveryPublisher(path, DiscoveryCursor{}, feed.pin, time.Minute, reviewers, coverage, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	accept := func(seq uint64) {
		t.Helper()
		if err := p.Accept(signedProjection(t, key, now, snap.PayloadDigestHex, seq, nil)); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(path, "cursor")
	checkLoss := func(damage []byte, refuse func()) {
		t.Helper()
		before := p.r.Snapshot()
		committed, _ := p.Checkpoints()
		// Restoring the file alone must not restore the disconnected view.
		for _, data := range [][]byte{damage, cursorRecord(feed.pin.Stream, committed)} {
			if err := os.WriteFile(file, data, 0600); err != nil {
				t.Fatal(err)
			}
			refuse()
			if !reflect.DeepEqual(before, p.r.Snapshot()) {
				t.Fatal("refusal changed configuration")
			}
		}
	}

	accept(1)
	checkLoss(cursorRecord(feed.pin.Stream, DiscoveryCursor{}), func() {
		if err := p.ApplyRegistrySnapshot(snap); !errors.Is(err, ErrPromotionFrozen) {
			t.Fatalf("promotion after cursor rollback: %v", err)
		}
	})
	accept(2)
	if err := p.ApplyRegistrySnapshot(snap); err != nil {
		t.Fatal(err)
	}
	if route, v := p.PublishRoute(spec); route == nil || len(v) != 0 {
		t.Fatal(v)
	}
	checkLoss([]byte("partial"), func() {
		if route, v := p.PublishRoute(spec); route != nil || len(v) != 1 || v[0].Requirement != "SUP-089" {
			t.Fatalf("route retry after cursor damage: %v", v)
		}
	})
	accept(3)
	if route, v := p.PublishRoute(spec); route == nil || len(v) != 0 {
		t.Fatalf("fresh projection could not resume delivery: %v", v)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	removal := buildSignedRegistrySnapshot(t, 2, snap.PayloadDigestHex, nil, nil, signers)
	if err := p.ApplyRegistrySnapshot(removal); err != nil || len(p.RouteKeys()) != 0 {
		t.Fatalf("removal blocked after cursor loss: %v", err)
	}
	if route, v := p.PublishRoute(spec); route != nil || len(v) != 1 || v[0].Requirement != "RMP-051" {
		t.Fatalf("removed backend reported as a temporary freeze: %v", v)
	}
}

func TestLocalDiscoveryPublisherWithdrawals(t *testing.T) {
	now := time.Now().UTC().Add(-time.Second)
	feed, key := feedFixture(t, &now, new(cursorFixture))
	reviewers, signers := discoveryKeys(t)
	coverage := map[string]NamespaceCoverage{"billing": {AllBackends: []string{"runtime"}}}
	path := filepath.Join(t.TempDir(), "stream")
	if err := ProvisionDiscoveryStream(path, feed.pin.Stream); err != nil {
		t.Fatal(err)
	}
	p, err := OpenLocalDiscoveryPublisher(path, DiscoveryCursor{}, feed.pin, time.Minute, reviewers, coverage, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	snap := buildSignedRegistrySnapshot(t, 1, "", []string{"books", "payments"}, map[string]string{"books": "billing", "payments": "billing"}, signers)
	if err := p.Accept(signedProjection(t, key, now, snap.PayloadDigestHex, 1, nil)); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyRegistrySnapshot(snap); err != nil {
		t.Fatal(err)
	}
	books, payments := validBufferedRoute("books"), validBufferedRoute("payments")
	payments.Name, payments.PathPrefix = "payments", "/v1/payments"
	for _, spec := range []RouteSpec{books, payments} {
		if route, v := p.PublishRoute(spec); route == nil || len(v) > 0 {
			t.Fatal(v)
		}
	}
	keys := p.RouteKeys()
	if !slices.Equal(keys, []string{"billing/payments", "billing/refunds-mcp"}) {
		t.Fatalf("unexpected routes: %v", keys)
	}
	clear(keys)
	p.Disconnect()
	refuse := func(spec RouteSpec, requirement string) {
		t.Helper()
		if route, v := p.PublishRoute(spec); route != nil || len(v) != 1 || v[0].Requirement != requirement {
			t.Fatalf("expected %s refusal, got %v", requirement, v)
		}
	}
	other := books
	other.Namespace = "other"
	refuse(other, "RMP-051")
	refuse(books, "SUP-089")
	if err := p.QuarantineBackend("!"); err == nil || len(p.RouteKeys()) != 2 {
		t.Fatal("invalid quarantine or failed delivery changed the route set")
	}
	if err := p.QuarantineBackend("books"); err != nil {
		t.Fatal(err)
	}
	_, checkpoint := p.Checkpoints()
	if !slices.Equal(checkpoint.Quarantined, []string{"books"}) || !slices.Equal(p.RouteKeys(), []string{"billing/payments"}) {
		t.Fatal("quarantine did not withdraw exactly the affected route")
	}
	refuse(books, "RMP-051")
	refuse(payments, "SUP-089")
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.QuarantineBackend("payments"); !errors.Is(err, ErrPromotionFrozen) {
		t.Fatal("closed publisher changed quarantine")
	}
}

func TestLocalDiscoveryPublisherCursorCAS(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "stream")
	if err := ProvisionDiscoveryStream(dir, "east"); err != nil {
		t.Fatal(err)
	}
	store, err := lockStream(dir, "east")
	if err != nil {
		t.Fatal(err)
	}
	defer store.dir.Close()
	now := time.Unix(1800000000, 0).UTC()
	first := DiscoveryCursor{Sequence: 1, ObservedAt: now}
	if err := store.CompareAndSwap("east", DiscoveryCursor{}, first); err != nil {
		t.Fatal(err)
	}
	wrong := first
	wrong.Digest[0] = 1
	second := DiscoveryCursor{Sequence: 2, ObservedAt: now}
	for _, tc := range []struct{ old, next DiscoveryCursor }{
		{wrong, second},
		{first, first},
		{first, DiscoveryCursor{Sequence: 2, ObservedAt: now.Add(-time.Nanosecond)}},
	} {
		if !errors.Is(store.CompareAndSwap("east", tc.old, tc.next), ErrPromotionFrozen) {
			t.Fatal("invalid cursor swap accepted")
		}
		if got, err := store.Load("east"); err != nil || !got.samePosition(first) {
			t.Fatal("rejected swap changed storage")
		}
	}
	if err := os.Link(filepath.Join(dir, "cursor"), filepath.Join(dir, "duplicate")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load("east"); !errors.Is(err, ErrPromotionFrozen) {
		t.Fatal("accepted hard-linked cursor")
	}
}
