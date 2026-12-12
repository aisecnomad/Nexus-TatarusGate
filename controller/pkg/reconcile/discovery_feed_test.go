package reconcile

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

type cursorFixture struct {
	current            DiscoveryCursor
	offline, loseReply bool
	beforeCommit       func()
}

func (s *cursorFixture) Load(stream string) (DiscoveryCursor, error) {
	if s.offline || stream != "east" {
		return DiscoveryCursor{}, ErrPromotionFrozen
	}
	return s.current, nil
}
func (s *cursorFixture) CompareAndSwap(stream string, old, next DiscoveryCursor) error {
	if s.beforeCommit != nil {
		s.beforeCommit()
	}
	if stream != "east" || s.current != old {
		return ErrPromotionFrozen
	}
	s.current = next
	if s.loseReply {
		return errors.New("lost commit response")
	}
	return nil
}

func feedFixture(t *testing.T, now *time.Time, store *cursorFixture) (*DiscoveryFeed, ed25519.PrivateKey) {
	t.Helper()
	pub, key := deterministicEd25519Key(t, 0x52)
	pin := DiscoveryPin{Stream: "east", KeyID: "ledger", PublicKey: pub, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour),
		Generations: map[DiscoveryScope]uint64{{"billing", "runtime"}: 7}}
	feed, err := NewDiscoveryFeed(pin, store)
	if err != nil {
		t.Fatal(err)
	}
	// Caller-owned configuration cannot subsequently change verification.
	clear(pub)
	clear(pin.Generations)
	feed.now = func() time.Time { return *now }
	return feed, key
}

func signedProjection(t *testing.T, key ed25519.PrivateKey, now time.Time, digest string, seq uint64, change func(map[string]any, map[string]any)) []byte {
	t.Helper()
	row := map[string]any{"namespace": "billing", "scope": "runtime", "generation": 7, "complete_generation": 7, "last_seen": now, "enforcing": true, "frozen": false}
	obj := map[string]any{"stream": "east", "sequence": seq, "registry": digest, "observed_at": now, "valid_until": now.Add(time.Minute), "scopes": []any{row}}
	if change != nil {
		change(obj, row)
	}
	body, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, dssePAE(DiscoveryProjectionType, body))
	raw, err := json.Marshal(registryDSSEEnvelope{PayloadType: DiscoveryProjectionType, Payload: base64.StdEncoding.EncodeToString(body),
		Signatures: []registryDSSESignature{{KeyID: "ledger", Sig: base64.StdEncoding.EncodeToString(sig)}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDiscoveryFeedPromotionAndRoute(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	store := new(cursorFixture)
	feed, key := feedFixture(t, &now, store)
	reviewers, signers := discoveryKeys(t)
	coverage := map[string]NamespaceCoverage{"billing": {AllBackends: []string{"runtime"}}}
	shared := append([]RegistryReviewerKey(nil), reviewers...)
	shared[0].PublicKey = feed.pin.PublicKey
	if _, err := feed.NewReconciler(time.Minute, shared, coverage, nil); !errors.Is(err, ErrPromotionFrozen) {
		t.Fatal("ledger key accepted as Registry reviewer")
	}
	r, err := feed.NewReconciler(time.Minute, reviewers, coverage, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.clock = feed.now
	snap := buildSignedRegistrySnapshot(t, 1, "", []string{"books"}, map[string]string{"books": "billing"}, signers)
	send := func(seq uint64, change func(map[string]any, map[string]any)) {
		t.Helper()
		if err := feed.Accept(signedProjection(t, key, now, snap.PayloadDigestHex, seq, change)); err != nil {
			t.Fatal(err)
		}
	}
	initial := r.ExportRegistryCheckpoint()
	send(1, func(_, row map[string]any) { row["complete_generation"] = 6 })
	if !errors.Is(r.ApplyRegistrySnapshot(snap), ErrPromotionFrozen) || !reflect.DeepEqual(r.ExportRegistryCheckpoint(), initial) {
		t.Fatal("incomplete inventory changed registry")
	}
	send(2, nil)
	if err := r.ApplyRegistrySnapshot(snap); err != nil {
		t.Fatal(err)
	}
	spec := validBufferedRoute("books")
	if route, violations := r.ReconcileRoute(spec); route == nil || len(violations) != 0 {
		t.Fatal(violations)
	}
	before, checkpoint := r.Snapshot(), r.ExportRegistryCheckpoint()
	spec.PathPrefix = "/updated"
	assertStopped := func() {
		t.Helper()
		route, v := r.ReconcileRoute(spec)
		if route != nil || len(v) != 1 || v[0].Requirement != "SUP-089" || !reflect.DeepEqual(r.Snapshot(), before) || !reflect.DeepEqual(r.ExportRegistryCheckpoint(), checkpoint) {
			t.Fatalf("refusal emitted or mutated configuration: %v", v)
		}
	}
	send(3, func(_, row map[string]any) { row["frozen"] = true })
	assertStopped()
	send(4, func(_, row map[string]any) { row["last_seen"] = now.Add(-5 * time.Minute) })
	assertStopped()
	send(5, nil)
	feed.Disconnect()
	assertStopped()
	send(6, nil)
	if route, v := r.ReconcileRoute(spec); route == nil || len(v) > 0 || r.Snapshot().Revision != before.Revision+1 {
		t.Fatal("restored evidence should publish one change")
	}
}

func TestDiscoveryFeedRefusesInvalidEvidence(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	digest := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name   string
		change func(map[string]any, map[string]any)
	}{
		{"wrong tenant", func(_, r map[string]any) { r["namespace"] = "other" }},
		{"wrong scope", func(_, r map[string]any) { r["scope"] = "other" }},
		{"wrong stream", func(o, _ map[string]any) { o["stream"] = "elsewhere" }},
		{"wrong generation", func(_, r map[string]any) { r["generation"] = 8; r["complete_generation"] = 8 }},
		{"completion ahead", func(_, r map[string]any) { r["complete_generation"] = 8 }},
		{"future scan", func(_, r map[string]any) { r["last_seen"] = now.Add(time.Nanosecond) }},
		{"extra row field", func(_, r map[string]any) { r["unknown"] = true }},
		{"duplicate scope", func(o, r map[string]any) { o["scopes"] = []any{r, r} }},
		{"missing freeze", func(_, r map[string]any) { delete(r, "frozen") }},
		{"wrong type", func(_, r map[string]any) { r["enforcing"] = "true" }},
		{"extra field", func(o, _ map[string]any) { o["extra"] = true }},
		{"invalid digest", func(o, _ map[string]any) { o["registry"] = "bad" }},
		{"expired", func(o, _ map[string]any) { o["valid_until"] = now }},
		{"future", func(o, _ map[string]any) { o["observed_at"] = now.Add(time.Second) }},
		{"long validity", func(o, _ map[string]any) { o["valid_until"] = now.Add(6 * time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := new(cursorFixture)
			f, key := feedFixture(t, &now, store)
			if err := f.Accept(signedProjection(t, key, now, digest, 1, nil)); err != nil {
				t.Fatal(err)
			}
			if !errors.Is(f.Accept(signedProjection(t, key, now, digest, 2, tc.change)), ErrPromotionFrozen) {
				t.Fatal("invalid view accepted")
			}
			if _, err := f.Read(digest); err == nil || store.current.Sequence != 1 {
				t.Fatal("failed update retained authority or advanced cursor")
			}
		})
	}
}

func TestDiscoveryFeedKeyLimits(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	digest := strings.Repeat("a", 64)
	for _, name := range []string{"before key validity", "after key expiry", "wrong key ID"} {
		t.Run(name, func(t *testing.T) {
			store := new(cursorFixture)
			f, key := feedFixture(t, &now, store)
			f.pin.ValidFrom, f.pin.ValidUntil = now, now.Add(time.Minute)
			raw := signedProjection(t, key, now, digest, 1, func(o, r map[string]any) {
				switch name {
				case "before key validity":
					o["observed_at"] = now.Add(-time.Nanosecond)
					r["last_seen"] = o["observed_at"]
				case "after key expiry":
					o["valid_until"] = f.pin.ValidUntil.Add(time.Nanosecond)
				}
			})
			if name == "wrong key ID" {
				raw = bytes.Replace(raw, []byte(`"ledger"`), []byte(`"other"`), 1)
			}
			if !errors.Is(f.Accept(raw), ErrPromotionFrozen) || store.current.Sequence != 0 {
				t.Fatal("invalid key binding advanced cursor")
			}
			if err := f.Accept(signedProjection(t, key, now, digest, 1, nil)); err != nil {
				t.Fatalf("exact key boundaries refused: %v", err)
			}
		})
	}
}

func TestDiscoveryFeedCursorContinuity(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	digest := strings.Repeat("a", 64)
	for _, name := range []string{"rollback and replay", "changed position", "older observation", "store advanced", "disconnected retry"} {
		t.Run(name, func(t *testing.T) {
			store := new(cursorFixture)
			f, key := feedFixture(t, &now, store)
			projection := func(seq uint64, observed time.Time) []byte {
				return signedProjection(t, key, observed, digest, seq, nil)
			}
			if err := f.Accept(projection(1, now)); err != nil {
				t.Fatal(err)
			}
			first := store.current
			second := projection(2, now)
			if err := f.Accept(second); err != nil {
				t.Fatal(err)
			}
			next := projection(3, now)
			switch name {
			case "rollback and replay":
				if err := f.Accept(next); err != nil {
					t.Fatal(err)
				}
				store.current, next = first, second
			case "changed position":
				store.current.Digest[0] ^= 1
			case "older observation":
				next = projection(3, now.Add(-time.Nanosecond))
			case "store advanced":
				// A different writer already committed this exact projection.
				other, _ := feedFixture(t, &now, store)
				if err := other.Accept(next); err != nil {
					t.Fatal(err)
				}
			case "disconnected retry":
				f.Disconnect()
				next = second
			}
			stored, acknowledged := store.current, f.cursor
			if !errors.Is(f.Accept(next), ErrPromotionFrozen) || stored != store.current || acknowledged != f.cursor {
				t.Fatal("invalid transition accepted or changed cursor")
			}
			if _, err := f.Read(digest); !errors.Is(err, ErrPromotionFrozen) {
				t.Fatal("refused transition retained authority")
			}
		})
	}
}

func TestDiscoveryFeedRequiresFreshCommit(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	digest := strings.Repeat("a", 64)
	store := new(cursorFixture)
	f, key := feedFixture(t, &now, store)
	_, other := deterministicEd25519Key(t, 0x61)
	if f.Accept(signedProjection(t, other, now, digest, 1, nil)) == nil {
		t.Fatal("untrusted ledger accepted")
	}
	first := signedProjection(t, key, now, digest, 1, nil)
	if f.Accept(first) != nil || f.Accept(first) != nil {
		t.Fatal("exact live retry refused")
	}
	// A store may decode UTC instants with a different location object.
	store.current.ObservedAt = store.current.ObservedAt.In(time.FixedZone("UTC", 0))
	if err := f.Accept(first); err != nil {
		t.Fatalf("same cursor instant refused: %v", err)
	}
	v, err := f.Read(digest)
	if err != nil {
		t.Fatal(err)
	}
	clear(v.Scopes)
	if again, err := f.Read(digest); err != nil || len(again.Scopes) != 1 {
		t.Fatal("reader mutated state")
	}
	if _, err := f.Read(strings.Repeat("b", 64)); err == nil {
		t.Fatal("wrong candidate authorized")
	}
	if f.Accept(signedProjection(t, key, now, digest, 1, func(_, r map[string]any) { r["frozen"] = true })) == nil {
		t.Fatal("conflicting sequence accepted")
	}
	f.Disconnect()
	if f.Accept(first) == nil {
		t.Fatal("disconnected view replayed")
	}
	second := signedProjection(t, key, now, digest, 2, nil)
	store.loseReply = true
	if f.Accept(second) == nil {
		t.Fatal("uncertain commit accepted")
	}
	if _, err := f.Read(digest); err == nil {
		t.Fatal("uncertain commit visible")
	}
	store.loseReply = false
	restarted, _ := feedFixture(t, &now, store)
	if restarted.Accept(first) == nil || restarted.Accept(second) == nil {
		t.Fatal("replay after restart")
	}
	store.offline = true
	third := signedProjection(t, key, now, digest, 3, nil)
	if restarted.Accept(third) == nil {
		t.Fatal("unavailable checkpoint accepted")
	}
	store.offline = false
	store.beforeCommit = func() {
		if _, err := restarted.Read(digest); err == nil {
			t.Error("in-flight commit visible")
		}
		now = now.Add(time.Minute)
	}
	if restarted.Accept(third) == nil {
		t.Fatal("view expired during checkpoint write")
	}
	store.beforeCommit = nil
	if restarted.Accept(signedProjection(t, key, now, digest, 4, nil)) != nil {
		t.Fatal("fresh view refused")
	}
	now = now.Add(time.Minute)
	if _, err := restarted.Read(digest); err == nil {
		t.Fatal("expired view returned")
	}
}

func TestDiscoveryFeedClockRegressionWithdrawsAuthority(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	digest := strings.Repeat("b", 64)
	f, key := feedFixture(t, &now, new(cursorFixture))
	view := signedProjection(t, key, now, digest, 1, nil)
	if err := f.Accept(view); err != nil {
		t.Fatal(err)
	}
	f.now = nil
	if _, err := f.Read(digest); !errors.Is(err, ErrPromotionFrozen) {
		t.Fatal("read without a clock")
	}
	f.now = func() time.Time { return now }
	now = now.Add(30 * time.Second)
	if _, err := f.Read(digest); err != nil {
		t.Fatal(err)
	}
	now = now.Add(-time.Second)
	if _, err := f.Read(digest); !errors.Is(err, ErrPromotionFrozen) {
		t.Fatal("clock regression retained authority")
	}
	now = now.Add(2 * time.Second)
	if _, err := f.Read(digest); err == nil || f.Accept(view) == nil {
		t.Fatal("clock recovery revived an old view")
	}
	if err := f.Accept(signedProjection(t, key, now, digest, 2, nil)); err != nil {
		t.Fatal(err)
	}
}
