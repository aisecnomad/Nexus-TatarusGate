package reconcile

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"
)

type reviewFixture struct {
	envelope []byte
	events   []ReviewFailure
	fail     bool
	onRead   func()
}

func (s *reviewFixture) ReadReview(WorkloadTarget) ([]byte, error) {
	if s.onRead != nil {
		s.onRead()
	}
	return s.envelope, nil
}
func (s *reviewFixture) RecordFailure(f ReviewFailure) error {
	if s.fail {
		return errors.New("ledger offline")
	}
	s.events = append(s.events, f)
	return nil
}

func signReview(t *testing.T, key ed25519.PrivateKey, target WorkloadTarget, result string, at time.Time) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]string{
		"registry": target.RegistryDigest, "backend": target.Backend, "namespace": target.Namespace,
		"issued_at": at.UTC().Format(time.RFC3339Nano), "expires_at": at.Add(time.Minute).UTC().Format(time.RFC3339Nano),
		"result": result,
	})
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(key, dssePAE(workloadReviewType, payload))
	encoded, err := json.Marshal(registryDSSEEnvelope{
		PayloadType: workloadReviewType, Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []registryDSSESignature{{KeyID: "verifier", Sig: base64.StdEncoding.EncodeToString(signature)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestWorkloadReviewBeforeSnapshotAndRoute(t *testing.T) {
	reviewers, signers := discoveryKeys(t)
	public, secret := deterministicEd25519Key(t, 0x49)
	_, untrusted := deterministicEd25519Key(t, 0x50)
	now := time.Now().UTC().Truncate(time.Millisecond)
	scope := DiscoveryScope{Namespace: "billing", Scope: "runtime"}
	coverage := map[string]NamespaceCoverage{"billing": {AllBackends: []string{"runtime"}}}
	read := func(digest string) (DiscoveryView, error) {
		return DiscoveryView{PayloadDigestHex: digest, ObservedAt: now, ValidUntil: now.Add(30 * time.Second),
			Scopes: map[DiscoveryScope]ScopeState{scope: {LastSeen: now, Generation: 1, CompleteGeneration: 1, Enforcing: true}}}, nil
	}
	snap := buildSignedRegistrySnapshot(t, 1, "", []string{"books"}, map[string]string{"books": "billing"}, signers)
	target := WorkloadTarget{RegistryDigest: snap.PayloadDigestHex, Namespace: "billing", Backend: "books"}
	good := signReview(t, secret, target, "verified", now)
	badInventory := signReview(t, secret, target, "inventory_refused", now)
	wrong := target
	wrong.Namespace = "dev"
	changed := target
	changed.RegistryDigest = string(make([]byte, 64))
	for _, tc := range []struct {
		name                   string
		review                 []byte
		audit, offline, permit bool
	}{
		{"valid", good, false, false, true},
		{"audit records without granting new trust", badInventory, true, false, true},
		{"same submission under enforcement", badInventory, false, false, false},
		{"audit ledger unavailable", badInventory, true, true, false},
		{"unpinned builder even during migration", signReview(t, secret, target, "builder_refused", now), true, false, false},
		{"signature from unrelated authority", signReview(t, untrusted, target, "verified", now), true, false, false},
		{"wrong tenant", signReview(t, secret, wrong, "verified", now), false, false, false},
		{"different snapshot", signReview(t, secret, changed, "verified", now), false, false, false},
		{"exclusive expiry", signReview(t, secret, target, "verified", now.Add(-time.Minute)), false, false, false},
		{"missing", nil, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &reviewFixture{envelope: tc.review, fail: tc.offline}
			pins := map[string]ReviewPin{"billing": {KeyID: "verifier", PublicKey: public, AuditInventory: tc.audit}}
			r, err := NewGovernedReconciler(time.Minute, reviewers, coverage, read, nil, pins, store)
			if err != nil {
				t.Fatal(err)
			}
			r.clock = func() time.Time { return now }
			delete(pins, "billing")
			before, checkpoint := r.Snapshot(), r.ExportRegistryCheckpoint()
			err = r.ApplyRegistrySnapshot(snap)
			if tc.name != "valid" && !tc.offline && (len(store.events) != 1 || store.events[0].Target != target || store.events[0].AuditOnly != tc.permit) {
				t.Fatalf("missing or misbound refusal: %+v", store.events)
			}
			if !tc.permit {
				if !errors.Is(err, ErrWorkloadReview) || !reflect.DeepEqual(before, r.Snapshot()) || !reflect.DeepEqual(checkpoint, r.ExportRegistryCheckpoint()) {
					t.Fatalf("denied proposal altered configuration or missed guard: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if route, violations := r.ReconcileRoute(validBufferedRoute("books")); route == nil || len(violations) != 0 {
				t.Fatalf("route refused: %v", violations)
			}
			before = r.Snapshot()
			if len(before.Routes) != 1 || before.DigestSHA256 == "" {
				t.Fatal("approved configuration was not distributable")
			}
			store.envelope = nil
			if route, violations := r.ReconcileRoute(validBufferedRoute("books")); route != nil || len(violations) == 0 {
				t.Fatal("missing review must stop xDS emission")
			}
			if stale := r.Snapshot(); len(stale.Routes) != 0 || stale.DigestSHA256 != "" {
				t.Error("cached xDS distribution continued after review loss")
			}
			if stale, err := r.SnapshotForPublication(); !errors.Is(err, ErrWorkloadReview) || stale.DigestSHA256 != "" {
				t.Fatalf("missing publication refusal: %v", err)
			}
			store.envelope = tc.review
			// The review is still valid when the scan expires during this read.
			instant := now
			r.clock = func() time.Time { return instant }
			store.onRead = func() { instant = now.Add(30 * time.Second) }
			if stale, err := r.SnapshotForPublication(); !errors.Is(err, ErrPromotionFrozen) || stale.DigestSHA256 != "" {
				t.Fatalf("scan expired before distribution: %v", err)
			}
			store.onRead = nil
			instant = now
			if !reflect.DeepEqual(before, r.Snapshot()) {
				t.Fatal("refusal changed stored routes or revision")
			}
			r.QuarantineBackend("books")
			checkpoint = r.ExportRegistryCheckpoint()
			store.envelope = nil
			if err := r.UnquarantineBackend("books"); !errors.Is(err, ErrWorkloadReview) || !reflect.DeepEqual(checkpoint, r.ExportRegistryCheckpoint()) {
				t.Fatalf("quarantine lifted without review: %v", err)
			}
			store.envelope = tc.review
			if err := r.UnquarantineBackend("books"); err != nil {
				t.Fatal(err)
			}
		})
	}
}
