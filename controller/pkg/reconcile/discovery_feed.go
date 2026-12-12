package reconcile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"maps"
	"sync"
	"time"
)

// DiscoveryProjectionType separates the ledger's decision from a scanner's report.
const DiscoveryProjectionType = "application/vnd.tatarusgate.discovery.projection.v1+json"

const (
	maxProjectionBytes  = 256 << 10
	maxProjectionScopes = 1024
	maxProjectionAge    = 5 * time.Minute // tatarus-governance MAX_REPORT_AGE
)

// DiscoveryPin is installed by the operator. Generations come from the active
// inventory, independently of both the submitting workload and the scanner.
type DiscoveryPin struct {
	Stream, KeyID         string
	PublicKey             ed25519.PublicKey
	ValidFrom, ValidUntil time.Time
	Generations           map[DiscoveryScope]uint64
}

// DiscoveryCursor is the durable high-water mark for one stream across key
// rotations, inventory changes and restarts. Only a new stream starts at zero.
type DiscoveryCursor struct {
	Sequence   uint64
	ObservedAt time.Time
	Digest     [sha256.Size]byte
}

// Persisted timestamps identify an instant, independent of Go's location object.
func (c DiscoveryCursor) samePosition(other DiscoveryCursor) bool {
	return c.Sequence == other.Sequence && c.Digest == other.Digest && c.ObservedAt.Equal(other.ObservedAt)
}

// DiscoveryCursors must linearize Load and CompareAndSwap on a fenced,
// rollback-protected store. A missing existing stream, compare failure,
// loss of ownership or uncertain commit must return an error.
type DiscoveryCursors interface {
	Load(stream string) (DiscoveryCursor, error)
	CompareAndSwap(stream string, old, next DiscoveryCursor) error
}

// DiscoveryFeed publishes a single immutable view. A replacement or a failed
// update withdraws the previous view, including when a write loses its reply.
type DiscoveryFeed struct {
	mu      sync.Mutex
	pin     DiscoveryPin
	cursors DiscoveryCursors
	now     func() time.Time
	checked time.Time
	cursor  DiscoveryCursor
	view    DiscoveryView
}

// NewDiscoveryFeed starts disconnected. Use feed.NewReconciler to bind
// Registry reviewers. Replace the feed when the operator changes a pin.
func NewDiscoveryFeed(pin DiscoveryPin, cursors DiscoveryCursors) (*DiscoveryFeed, error) {
	if cursors == nil || !discoveryScopeName.MatchString(pin.Stream) || pin.KeyID == "" || len(pin.KeyID) > 256 ||
		len(pin.PublicKey) != ed25519.PublicKeySize || !isCanonicalEd25519(pin.PublicKey) || isSmallOrderEd25519(pin.PublicKey) ||
		pin.ValidFrom.IsZero() || !pin.ValidUntil.After(pin.ValidFrom) || len(pin.Generations) == 0 || len(pin.Generations) > maxProjectionScopes {
		return nil, ErrPromotionFrozen
	}
	for scope, generation := range pin.Generations {
		if !isSafeLabel(scope.Namespace) || !discoveryScopeName.MatchString(scope.Scope) || generation == 0 {
			return nil, ErrPromotionFrozen
		}
	}
	pin.PublicKey = append(ed25519.PublicKey(nil), pin.PublicKey...)
	pin.Generations = maps.Clone(pin.Generations)
	return &DiscoveryFeed{pin: pin, cursors: cursors, now: time.Now}, nil
}

// NewReconciler binds this feed to a Registry with independent reviewer keys.
func (f *DiscoveryFeed) NewReconciler(window time.Duration, reviewers []RegistryReviewerKey,
	coverage map[string]NamespaceCoverage, checkpoint *RegistryCheckpoint) (*ControlPlaneReconciler, error) {
	for _, reviewer := range reviewers {
		if bytes.Equal(f.pin.PublicKey, reviewer.PublicKey) {
			return nil, ErrPromotionFrozen
		}
	}
	return NewDiscoveryReconciler(window, reviewers, coverage, f.Read, checkpoint)
}

// Disconnect withdraws cached authority. Call on transport or ownership loss
// before reconnecting. A new signed sequence is required to resume.
func (f *DiscoveryFeed) Disconnect() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.view = DiscoveryView{}
}

// Compare wall-clock timestamps because the signer uses UTC instants. A
// backward step invalidates the view, even if both readings precede expiry.
func (f *DiscoveryFeed) checkTime() (time.Time, bool) {
	if f.now == nil {
		return time.Time{}, false
	}
	now := f.now().UTC()
	if now.Before(f.checked) {
		f.view = DiscoveryView{}
		return now, false
	}
	f.checked = now
	return now, true
}

// Read never waits for checkpoint I/O under the reconciler's lock.
func (f *DiscoveryFeed) Read(digest string) (DiscoveryView, error) {
	if !f.mu.TryLock() {
		return DiscoveryView{}, ErrPromotionFrozen
	}
	defer f.mu.Unlock()
	now, ok := f.checkTime()
	v := f.view
	if !ok || v.PayloadDigestHex != digest || v.ObservedAt.IsZero() || now.Before(v.ObservedAt) || !now.Before(v.ValidUntil) {
		return DiscoveryView{}, ErrPromotionFrozen
	}
	v.Scopes = maps.Clone(v.Scopes)
	return v, nil
}

// Accept verifies an authenticated projection and commits its position before
// making it visible. Only retries of a still-connected identical update are
// idempotent. After an ambiguous write, read the durable cursor on the next
// attempt and require a newer projection if the write actually committed.
func (f *DiscoveryFeed) Accept(envelope []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	active := !f.view.ObservedAt.IsZero()
	f.view = DiscoveryView{}
	payload, ok := f.pin.verify(envelope)
	if !ok {
		return ErrPromotionFrozen
	}
	v, next, ok := f.pin.decode(payload)
	now, trusted := f.checkTime()
	if !ok || !trusted || now.Before(v.ObservedAt) || !now.Before(v.ValidUntil) {
		return ErrPromotionFrozen
	}
	old, err := f.cursors.Load(f.pin.Stream)
	if err != nil || old.Sequence < f.cursor.Sequence || (old.Sequence == f.cursor.Sequence && !old.samePosition(f.cursor)) ||
		next.ObservedAt.Before(old.ObservedAt) {
		return ErrPromotionFrozen
	}
	if next.Sequence > old.Sequence {
		if f.cursors.CompareAndSwap(f.pin.Stream, old, next) != nil {
			return ErrPromotionFrozen
		}
	} else if !active || !next.samePosition(old) || !old.samePosition(f.cursor) {
		return ErrPromotionFrozen
	}
	f.cursor = next
	after, trusted := f.checkTime()
	if !trusted || !after.Before(v.ValidUntil) {
		return ErrPromotionFrozen
	}
	f.view = v
	return nil
}

func (p DiscoveryPin) verify(raw []byte) ([]byte, bool) {
	if len(raw) > maxProjectionBytes*2 {
		return nil, false
	}
	env, err := parseStrictDSSEEnvelope(raw)
	if err != nil || env.PayloadType != DiscoveryProjectionType || len(env.Signatures) != 1 || env.Signatures[0].KeyID != p.KeyID {
		return nil, false
	}
	body, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil || len(body) > maxProjectionBytes || base64.StdEncoding.EncodeToString(body) != env.Payload {
		return nil, false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(env.Signatures[0].Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != env.Signatures[0].Sig || !ed25519.Verify(p.PublicKey, dssePAE(DiscoveryProjectionType, body), sig) {
		return nil, false
	}
	return body, true
}

func projectionTime(value any) time.Time {
	s, _ := value.(string)
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func (p DiscoveryPin) decode(data []byte) (DiscoveryView, DiscoveryCursor, bool) {
	raw, err := parseStrictJSON(data, maxProjectionBytes, 5, 20*maxProjectionScopes)
	obj, _ := raw.(map[string]any)
	digest, _ := obj["registry"].(string)
	seq, valid := parseStrictUint64(obj["sequence"], false)
	start, end := projectionTime(obj["observed_at"]), projectionTime(obj["valid_until"])
	scopes, _ := obj["scopes"].([]any)
	if err != nil || len(obj) != 6 || obj["stream"] != p.Stream || !isCanonicalSHA256Hex(digest) || !valid ||
		start.IsZero() || start.Before(p.ValidFrom) || end.After(p.ValidUntil) || !start.Before(end) ||
		end.Sub(start) > maxProjectionAge || len(scopes) != len(p.Generations) {
		return DiscoveryView{}, DiscoveryCursor{}, false
	}
	states := make(map[DiscoveryScope]ScopeState, len(scopes))
	for _, item := range scopes {
		row, _ := item.(map[string]any)
		ns, _ := row["namespace"].(string)
		name, _ := row["scope"].(string)
		key := DiscoveryScope{Namespace: ns, Scope: name}
		gen, genOK := parseStrictUint64(row["generation"], false)
		complete, completeOK := parseStrictUint64(row["complete_generation"], true)
		enforcing, modeOK := row["enforcing"].(bool)
		frozen, freezeOK := row["frozen"].(bool)
		seen := projectionTime(row["last_seen"])
		if _, dup := states[key]; dup || len(row) != 7 || !genOK || gen != p.Generations[key] || !completeOK || complete > gen ||
			!modeOK || !freezeOK || seen.IsZero() || seen.After(start) {
			return DiscoveryView{}, DiscoveryCursor{}, false
		}
		// A fresh wrapper cannot extend an old scan. Freeze only the scopes
		// whose scan would expire before the signed view does.
		states[key] = ScopeState{Generation: gen, CompleteGeneration: complete, Enforcing: enforcing,
			LastSeen: seen, Frozen: frozen || end.After(seen.Add(maxProjectionAge))}
	}
	return DiscoveryView{PayloadDigestHex: digest, ObservedAt: start, ValidUntil: end, Scopes: states},
		DiscoveryCursor{Sequence: seq, ObservedAt: start, Digest: sha256.Sum256(data)}, true
}
