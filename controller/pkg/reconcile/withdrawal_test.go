package reconcile

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/rollout"
)

type withdrawalFixture struct {
	*ControlPlaneReconciler
	reviewFixture
	signers map[string][]byte
	secret  ed25519.PrivateKey
	digest  string
	now     time.Time
	reviews map[WorkloadTarget][]byte
	frozen  string
	offline bool
	reads   int
}

func (f *withdrawalFixture) ReadReview(t WorkloadTarget) ([]byte, error) {
	if f.onRead != nil {
		f.onRead()
	}
	data, ok := f.reviews[t]
	if !ok {
		return nil, errors.New("review unavailable")
	}
	return data, nil
}

func (f *withdrawalFixture) discoveryRead(digest string) (DiscoveryView, error) {
	f.reads++
	if f.offline {
		return DiscoveryView{}, errors.New("offline")
	}
	scopes := map[DiscoveryScope]ScopeState{}
	for _, ns := range []string{"billing", "geo", "support"} {
		scopes[DiscoveryScope{ns, "runtime"}] = ScopeState{LastSeen: f.now, Generation: 1, CompleteGeneration: 1, Enforcing: true, Frozen: ns == f.frozen}
	}
	return DiscoveryView{PayloadDigestHex: digest, ObservedAt: f.now, ValidUntil: f.now.Add(time.Minute), Scopes: scopes}, nil
}

func newWithdrawalFixture(t *testing.T) *withdrawalFixture {
	t.Helper()
	return startWithdrawalFixture(t, nil)
}

// Only geo is staged. Its journal can change while the controller is
// confirming a withdrawal for a different namespace.
type withdrawalJournal struct {
	WorkloadReviews
	mode   InventoryMode
	onRead func()
}

func (j *withdrawalJournal) InventoryMode(ns string) (InventoryMode, error) {
	if ns != "geo" {
		return InventoryMode{}, ErrWorkloadReview
	}
	if j.onRead != nil {
		j.onRead()
	}
	return j.mode, nil
}

func (*withdrawalJournal) ChangeInventoryMode(string, InventoryMode, InventoryMode) error {
	return ErrWorkloadReview
}

func startWithdrawalFixture(t *testing.T, journal *withdrawalJournal) *withdrawalFixture {
	t.Helper()
	reviewers, signers := discoveryKeys(t)
	pub, secret := deterministicEd25519Key(t, 0x49)
	owners := map[string]string{"books": "billing", "maps": "geo", "help": "support"}
	snap := buildSignedRegistrySnapshot(t, 1, "", []string{"books", "maps", "help"}, owners, signers)
	f := &withdrawalFixture{signers: signers, secret: secret, digest: snap.PayloadDigestHex, now: time.Unix(1800000000, 0), reviews: map[WorkloadTarget][]byte{}}
	coverage := map[string]NamespaceCoverage{}
	pins := map[string]ReviewPin{}
	for backend, ns := range owners {
		coverage[ns] = NamespaceCoverage{AllBackends: []string{"runtime"}}
		pins[ns] = ReviewPin{KeyID: "verifier", PublicKey: pub}
		target := WorkloadTarget{f.digest, ns, backend}
		f.reviews[target] = signReview(t, secret, target, "verified", f.now)
	}
	var r *ControlPlaneReconciler
	var err error
	if journal == nil {
		r, err = NewGovernedReconciler(time.Minute, reviewers, coverage, f.discoveryRead, nil, pins, f)
	} else {
		journal.WorkloadReviews = f
		journal.mode = InventoryMode{Version: 1, Stage: rollout.StageAudit, ChangedAtUnixMillis: f.now.UnixMilli()}
		pins["geo"] = ReviewPin{KeyID: "verifier", PublicKey: pub, AuditInventory: true}
		r, err = newStagedReconciler(time.Minute, reviewers, coverage, f.discoveryRead, nil, pins, journal, func() time.Time { return f.now })
	}
	if err != nil {
		t.Fatal(err)
	}
	f.ControlPlaneReconciler = r
	r.clock = func() time.Time { return f.now }
	if err := r.ApplyRegistrySnapshot(snap); err != nil {
		t.Fatal(err)
	}
	for backend, ns := range owners {
		spec := validBufferedRoute(backend)
		spec.Namespace, spec.Host = ns, backend+".example.com"
		if route, v := r.ReconcileRoute(spec); route == nil || len(v) > 0 {
			t.Fatal(v)
		}
	}
	if snap, err := r.SnapshotForPublication(); err != nil || len(snap.Routes) != 3 {
		t.Fatalf("baseline: %+v %v", snap, err)
	}
	f.reads = 0
	return f
}

func checkWithdrawal(t *testing.T, f *withdrawalFixture, want ...string) XdsClusterSnapshot {
	t.Helper()
	snap, err := f.SnapshotForPublication()
	if err != nil || snap.DigestSHA256 == "" {
		t.Fatalf("withdrawal refused: %v", err)
	}
	var got []string
	for _, rt := range snap.Routes {
		got = append(got, rt.BackendCluster)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("published %v, want %v", got, want)
	}
	body := snap
	body.DigestSHA256 = ""
	data, err := json.Marshal(body)
	sum := sha256.Sum256(data)
	if err != nil || hex.EncodeToString(sum[:]) != snap.DigestSHA256 {
		t.Fatal("digest did not cover the issued routes")
	}
	return snap
}

func TestStagedWithdrawal(t *testing.T) {
	for _, tc := range []string{"audit", "stale at start", "changed during check", "expired during check"} {
		t.Run(tc, func(t *testing.T) {
			j := &withdrawalJournal{}
			f := startWithdrawalFixture(t, j)
			target := WorkloadTarget{f.digest, "geo", "maps"}
			f.reviews[target] = signReview(t, f.secret, target, "inventory_refused", f.now.Add(-59*time.Second))
			before := j.mode
			want := []string{"tatarus_help"}
			switch tc {
			case "audit":
				want = append(want, "tatarus_maps")
			case "stale at start":
				j.mode.Version++
				if snap, err := f.SnapshotForPublication(); !errors.Is(err, ErrWorkloadReview) || snap.DigestSHA256 != "" {
					t.Fatalf("stale journal authorized normal publication: %v", err)
				}
			default:
				reads := 0
				j.onRead = func() {
					reads++
					if reads == 2 {
						if tc == "changed during check" {
							j.mode.Version++
						} else {
							f.now = f.now.Add(time.Second)
						}
					}
				}
			}
			f.QuarantineBackend("books")
			first := checkWithdrawal(t, f, want...)
			if retry := checkWithdrawal(t, f, want...); !reflect.DeepEqual(retry, first) {
				t.Fatal("withdrawal changed on retry")
			}
			j.mode = before
			f.reviews[target] = signReview(t, f.secret, target, "verified", f.now)
			recovered := checkWithdrawal(t, f, "tatarus_help", "tatarus_maps")
			if len(want) == 1 && recovered.Revision <= first.Revision {
				t.Fatal("recovery reused the filtered revision")
			}
		})
	}
}

func TestGovernedWithdrawal(t *testing.T) {
	for _, tc := range []string{"missing", "frozen tenant", "expired", "enforced inventory", "journal failure", "backend grant", "host grant", "feed loss", "expires during check"} {
		t.Run(tc, func(t *testing.T) {
			f := newWithdrawalFixture(t)
			target := WorkloadTarget{f.digest, "geo", "maps"}
			want := []string{"tatarus_help"}
			switch tc {
			case "frozen tenant":
				f.frozen = "geo"
			case "expired":
				f.reviews[target] = signReview(t, f.secret, target, "verified", f.now.Add(-time.Minute))
			case "enforced inventory":
				f.reviews[target] = signReview(t, f.secret, target, "inventory_refused", f.now)
			case "feed loss":
				f.offline = true
				want = nil
			case "expires during check":
				start := f.now
				f.onRead = func() { f.now = start.Add(time.Minute) }
				want = nil
			default:
				delete(f.reviews, target)
				f.fail = tc == "journal failure"
			}
			switch tc {
			case "backend grant":
				if err := f.BindBackendNamespaces("books", "nobody"); err != nil {
					t.Fatal(err)
				}
			case "host grant":
				if err := f.BindHostNamespaces("books.example.com", "nobody"); err != nil {
					t.Fatal(err)
				}
			default:
				f.QuarantineBackend("books")
			}
			after := checkWithdrawal(t, f, want...)
			if f.reads != 1 {
				t.Fatalf("withdrawal consulted %d views", f.reads)
			}
			if tc == "missing" && (len(f.events) != 1 || f.events[0].Target != target || f.events[0].Reason != "missing_review") {
				t.Fatal("missing refusal receipt")
			}
			if retry := checkWithdrawal(t, f, want...); !reflect.DeepEqual(retry, after) {
				t.Fatal("unstable withdrawal retry")
			}
			f.frozen, f.offline, f.fail, f.onRead = "", false, false, nil
			for key := range f.reviews {
				f.reviews[key] = signReview(t, f.secret, key, "verified", f.now)
			}
			f.reviews[target] = signReview(t, f.secret, target, "verified", f.now)
			recovered := checkWithdrawal(t, f, "tatarus_help", "tatarus_maps")
			if recovered.Revision <= after.Revision {
				t.Fatal("recovered route set reused a revision")
			}
		})
	}
}

func TestGovernedWithdrawalRetryAfterUnacknowledgedRead(t *testing.T) {
	f := newWithdrawalFixture(t)
	f.QuarantineBackend("books")
	issued := f.Snapshot()
	if len(issued.Routes) != 2 || issued.DigestSHA256 == "" {
		t.Fatal("failed to prepare initial withdrawal")
	}
	// No transport acknowledgement. The next read must still be able to
	// withdraw books if unrelated evidence is lost in the meantime.
	delete(f.reviews, WorkloadTarget{f.digest, "geo", "maps"})
	if retry := checkWithdrawal(t, f, "tatarus_help"); retry.Revision <= issued.Revision {
		t.Fatal("changed withdrawal reused the prior revision")
	}
}

func TestGovernedWithdrawalRequiresEviction(t *testing.T) {
	f := newWithdrawalFixture(t)
	delete(f.reviews, WorkloadTarget{f.digest, "geo", "maps"})
	if err := f.BindBackendNamespaces("books", "billing"); err != nil {
		t.Fatal(err)
	}
	if snap, err := f.SnapshotForPublication(); !errors.Is(err, ErrWorkloadReview) || snap.DigestSHA256 != "" {
		t.Fatalf("no-op grant enabled a partial update: %v", err)
	}
}

func TestGovernedWithdrawalChecksGrantee(t *testing.T) {
	f := newWithdrawalFixture(t)
	if err := f.BindBackendNamespaces("help", "support", "geo"); err != nil {
		t.Fatal(err)
	}
	spec := validBufferedRoute("help")
	spec.Namespace, spec.Host, spec.Name = "geo", "shared.example.com", "shared"
	if route, v := f.ReconcileRoute(spec); route == nil || len(v) > 0 {
		t.Fatal(v)
	}
	f.frozen = "geo"
	f.QuarantineBackend("books")
	if snap := checkWithdrawal(t, f, "tatarus_help"); snap.Routes[0].Namespace != "support" {
		t.Fatal("grantee route published with a frozen scope")
	}
}

func TestGovernedRemovalOnlyRegistry(t *testing.T) {
	f := newWithdrawalFixture(t)
	owners := map[string]string{"maps": "geo", "help": "support"}
	removal := buildSignedRegistrySnapshot(t, 2, f.digest, []string{"maps", "help"}, owners, f.signers)
	f.offline = true
	if err := f.ApplyRegistrySnapshot(removal); err != nil {
		t.Fatal(err)
	}
	if f.reads != 0 || len(f.events) != 0 {
		t.Fatal("removal required unrelated authority")
	}
	cp := f.ExportRegistryCheckpoint()
	if cp.Version != 2 || !reflect.DeepEqual(cp.BackendNamespaces, owners) {
		t.Fatal("removal did not commit")
	}
	checkWithdrawal(t, f)
	f.offline = false
	key := WorkloadTarget{removal.PayloadDigestHex, "geo", "maps"}
	f.reviews[key] = signReview(t, f.secret, key, "verified", f.now)
	checkWithdrawal(t, f, "tatarus_maps")
	owners["books"] = "billing"
	add := buildSignedRegistrySnapshot(t, 3, removal.PayloadDigestHex, []string{"maps", "help", "books"}, owners, f.signers)
	if err := f.ApplyRegistrySnapshot(add); !errors.Is(err, ErrWorkloadReview) || !reflect.DeepEqual(cp, f.ExportRegistryCheckpoint()) {
		t.Fatalf("unreviewed re-add: %v", err)
	}
	promoted := WorkloadTarget{add.PayloadDigestHex, "billing", "books"}
	f.reviews[promoted] = signReview(t, f.secret, promoted, "verified", f.now)
	if err := f.ApplyRegistrySnapshot(add); err != nil {
		t.Fatalf("reviewed addition held by unchanged backend: %v", err)
	}
}
