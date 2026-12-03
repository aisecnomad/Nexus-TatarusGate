// Package revocation implements TatarusGate's signed, monotonically numbered
// revocation list, 1-second signed freshness heartbeats (using a key separate
// from the controller), clock-skew enforcement (>500ms -> stale), mode-aware
// degradation ladder, two-admin partition mode with kill-wins reconciliation,
// and continuous kill-drill measurement.
package revocation

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
)

const (
	MaxClockSkew            = 500 * time.Millisecond
	GatewayWarnStaleness    = 2500 * time.Millisecond
	GatewayRestrictStale    = 5 * time.Second
	GatewayPartitionStale   = 30 * time.Second
	GatewayContainedStale   = 15 * time.Minute
	SidecarWarnStaleness    = 30 * time.Second
	SidecarRestrictStale    = 60 * time.Second
	CoopWarnStaleness       = 450 * time.Second // 7.5 minutes
	CoopRestrictStale       = 15 * time.Minute
	DefaultRolloutWindow    = 15 * time.Minute
	PartitionModeDefaultTTL = 4 * time.Hour
)

var (
	ErrProtectedIdentity = errors.New("revocation: infrastructure identity requires break-glass two-admin procedure")
	ErrTwoSignersNeeded  = errors.New("revocation: two distinct human signers required")
	ErrInvalidSignature  = errors.New("revocation: invalid revocation or heartbeat signature")
	ErrSequenceGap       = errors.New("revocation: sequence gap detected; full snapshot resync required")
)

// TargetKind enumerates every principal/entity type that can be revoked.
type TargetKind string

const (
	KindTxn          TargetKind = "txn"
	KindSPIFFEID     TargetKind = "spiffe_id"
	KindPodUID       TargetKind = "pod_uid"
	KindSub          TargetKind = "sub"
	KindTool         TargetKind = "tool"
	KindBackend      TargetKind = "backend"
	KindTenant       TargetKind = "tenant"
	KindLogicalAgent TargetKind = "logical_agent" // advisory only inside shared runtime
	KindSigningKey   TargetKind = "signing_key"
	KindNodeAuditKey TargetKind = "node_audit_key"
)

// EntryAction distinguishes revoking from lifting a revocation.
type EntryAction string

const (
	ActionRevoke EntryAction = "revoke"
	ActionLift   EntryAction = "lift"
)

// Entry is one signed, monotonically numbered entry in the durable revocation list.
type Entry struct {
	Seq          uint64      `json:"seq"`
	GlobalSeq    uint64      `json:"global_seq"`
	Action       EntryAction `json:"action"`
	Kind         TargetKind  `json:"kind"`
	Target       string      `json:"target"`
	Reason       string      `json:"reason"`
	Owner        string      `json:"owner"`
	Signers      []string    `json:"signers,omitempty"`
	Advisory     bool        `json:"advisory,omitempty"`
	IssuedAt     time.Time   `json:"issued_at"`
	ExpiresAt    *time.Time  `json:"expires_at,omitempty"`
	ReviewDate   *time.Time  `json:"review_date,omitempty"`
	WorkingKeyID string      `json:"wkid"`
	Signature    string      `json:"sig"`
}

// FreshnessHeartbeat is signed every second with RootFreshness (inaccessible to the controller).
type FreshnessHeartbeat struct {
	ClusterID         string    `json:"cluster_id"`
	ListSeq           uint64    `json:"list_seq"`
	GlobalSeq         uint64    `json:"global_seq"`
	GlobalLagMs       int64     `json:"global_lag_ms"`
	BundleVersion     uint64    `json:"bundle_version"`
	BundlePublishedAt time.Time `json:"bundle_published_at"`
	ServerTime        time.Time `json:"server_time"`
	WorkingKeyID      string    `json:"wkid"`
	Signature         string    `json:"sig"`
}

// EnforcementMode determines the staleness budget of a node.
type EnforcementMode string

const (
	ModeGatewayStream     EnforcementMode = "gateway_stream"
	ModeSidecarPull       EnforcementMode = "sidecar_pull"
	ModeMiddlewareOrHooks EnforcementMode = "middleware_or_hooks"
)

// DegradationState represents the node's position on the freshness degradation ladder.
type DegradationState string

const (
	StateFresh              DegradationState = "fresh"
	StateWarning            DegradationState = "warning"
	StateRestricted         DegradationState = "restricted"          // refuses high-impact & new delegations
	StateSustainedPartition DegradationState = "sustained_partition" // page on-call + restricted
	StateContained          DegradationState = "contained"           // refuses every write & new tree
	StateStaleClock         DegradationState = "stale_clock"         // >500ms skew vs signed heartbeat
)

// PartitionDeclaration records two-administrator authorization of cluster partition mode.
type PartitionDeclaration struct {
	ClusterID  string    `json:"cluster_id"`
	Admin1     string    `json:"admin_1"`
	Admin2     string    `json:"admin_2"`
	Reason     string    `json:"reason"`
	DeclaredAt time.Time `json:"declared_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Service is the authoritative in-cluster Revocation Service.
type Service struct {
	mu           sync.RWMutex
	clusterID    string
	serviceID    string
	km           tcrypto.KeyManager
	revKey       *tcrypto.CertifiedEd25519Key
	freshKey     *tcrypto.CertifiedEd25519Key
	protectedIDs map[string]struct{}

	seq               uint64
	globalSeq         uint64
	globalLag         time.Duration
	bundleVersion     uint64
	bundlePublishedAt time.Time
	entries           []Entry
	active            map[TargetKind]map[string]Entry
	partition         *PartitionDeclaration
	subscribers       map[chan Entry]struct{}
	nowFn             func() time.Time
}

// NewService constructs a Revocation Service backed by certified Ed25519 working keys.
func NewService(clusterID, serviceSPIFFE string, km tcrypto.KeyManager, protectedInfraSPIFFE []string) (*Service, error) {
	now := time.Now().UTC()
	revKey, err := km.CertifyEd25519WorkingKey(serviceSPIFFE, tcrypto.RootRevocation, now)
	if err != nil {
		return nil, fmt.Errorf("certify revocation key: %w", err)
	}
	freshKey, err := km.CertifyEd25519WorkingKey(serviceSPIFFE, tcrypto.RootFreshness, now)
	if err != nil {
		return nil, fmt.Errorf("certify freshness key: %w", err)
	}
	prot := make(map[string]struct{}, len(protectedInfraSPIFFE))
	for _, id := range protectedInfraSPIFFE {
		prot[id] = struct{}{}
	}
	return &Service{
		clusterID:         clusterID,
		serviceID:         serviceSPIFFE,
		km:                km,
		revKey:            revKey,
		freshKey:          freshKey,
		protectedIDs:      prot,
		bundleVersion:     1,
		bundlePublishedAt: now,
		active:            make(map[TargetKind]map[string]Entry),
		subscribers:       make(map[chan Entry]struct{}),
		nowFn:             func() time.Time { return time.Now().UTC() },
	}, nil
}

// SetClock overrides the service clock (used in deterministic tests).
func (s *Service) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nowFn = fn
}

// PublishBundleVersion updates the newest published policy bundle version advertised in heartbeats.
func (s *Service) PublishBundleVersion(version uint64, publishedAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version > s.bundleVersion {
		s.bundleVersion = version
		s.bundlePublishedAt = publishedAt.UTC()
	}
}

// SetGlobalLag simulates or records contact lag with the Enterprise global revocation tier.
func (s *Service) SetGlobalLag(lag time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.globalLag = lag
}

// Revoke appends a signed revocation entry and pushes it to every connected gateway subscriber.
func (s *Service) Revoke(kind TargetKind, target, owner, reason string, expiresAt *time.Time) (Entry, error) {
	s.mu.Lock()
	if kind == KindSPIFFEID {
		if _, protected := s.protectedIDs[target]; protected {
			s.mu.Unlock()
			return Entry{}, fmt.Errorf("%w: %s", ErrProtectedIdentity, target)
		}
	}
	now := s.nowFn()
	s.seq++
	s.globalSeq++
	var reviewDate *time.Time
	if kind != KindTxn {
		rd := now.Add(30 * 24 * time.Hour)
		reviewDate = &rd
	}
	entry := Entry{
		Seq:          s.seq,
		GlobalSeq:    s.globalSeq,
		Action:       ActionRevoke,
		Kind:         kind,
		Target:       target,
		Reason:       reason,
		Owner:        owner,
		Advisory:     kind == KindLogicalAgent,
		IssuedAt:     now,
		ExpiresAt:    expiresAt,
		ReviewDate:   reviewDate,
		WorkingKeyID: s.revKey.Cert.KeyID,
	}
	if err := signEntry(&entry, s.revKey.Private); err != nil {
		s.mu.Unlock()
		return Entry{}, err
	}
	s.entries = append(s.entries, entry)
	if s.active[kind] == nil {
		s.active[kind] = make(map[string]Entry)
	}
	s.active[kind][target] = entry

	subs := make([]chan Entry, 0, len(s.subscribers))
	for ch := range s.subscribers {
		subs = append(subs, ch)
	}
	s.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- entry:
		default:
		}
	}
	return entry, nil
}

// Lift removes an active revocation. Requires TWO distinct human signers for non-txn targets.
func (s *Service) Lift(kind TargetKind, target, signer1, signer2, reason string) (Entry, error) {
	if kind != KindTxn && (signer1 == "" || signer2 == "" || signer1 == signer2) {
		return Entry{}, fmt.Errorf("%w: lifting %s requires two distinct signers", ErrTwoSignersNeeded, kind)
	}
	s.mu.Lock()
	now := s.nowFn()
	s.seq++
	s.globalSeq++
	entry := Entry{
		Seq:          s.seq,
		GlobalSeq:    s.globalSeq,
		Action:       ActionLift,
		Kind:         kind,
		Target:       target,
		Reason:       reason,
		Owner:        signer1,
		Signers:      []string{signer1, signer2},
		IssuedAt:     now,
		WorkingKeyID: s.revKey.Cert.KeyID,
	}
	if err := signEntry(&entry, s.revKey.Private); err != nil {
		s.mu.Unlock()
		return Entry{}, err
	}
	s.entries = append(s.entries, entry)
	if m := s.active[kind]; m != nil {
		delete(m, target)
	}
	subs := make([]chan Entry, 0, len(s.subscribers))
	for ch := range s.subscribers {
		subs = append(subs, ch)
	}
	s.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- entry:
		default:
		}
	}
	return entry, nil
}

// DeclarePartitionMode activates cluster partition mode under two distinct administrators (max 4h).
func (s *Service) DeclarePartitionMode(admin1, admin2, reason string) (*PartitionDeclaration, error) {
	if admin1 == "" || admin2 == "" || admin1 == admin2 {
		return nil, fmt.Errorf("%w: partition mode requires two distinct administrators", ErrTwoSignersNeeded)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()
	decl := &PartitionDeclaration{
		ClusterID:  s.clusterID,
		Admin1:     admin1,
		Admin2:     admin2,
		Reason:     reason,
		DeclaredAt: now,
		ExpiresAt:  now.Add(PartitionModeDefaultTTL),
	}
	s.partition = decl
	return decl, nil
}

// EndPartitionAndMerge terminates partition mode when global contact returns, merging
// remote kills with kill-wins semantics and returning all newly merged remote kills.
func (s *Service) EndPartitionAndMerge(remoteEntries []Entry) []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.partition = nil
	s.globalLag = 0
	var newlyApplied []Entry
	for _, re := range remoteEntries {
		if re.Action != ActionRevoke {
			continue
		}
		if s.active[re.Kind] == nil {
			s.active[re.Kind] = make(map[string]Entry)
		}
		if _, already := s.active[re.Kind][re.Target]; !already {
			s.active[re.Kind][re.Target] = re
			newlyApplied = append(newlyApplied, re)
		}
	}
	return newlyApplied
}

// InPartitionMode reports whether valid (non-expired) partition mode is currently active.
func (s *Service) InPartitionMode() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.partition == nil {
		return false
	}
	return s.nowFn().Before(s.partition.ExpiresAt)
}

// IsRevoked checks whether (kind, target) is currently revoked (authoritative check for Token Service).
func (s *Service) IsRevoked(kind TargetKind, target string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.active[kind]
	if m == nil {
		return false
	}
	entry, ok := m[target]
	if !ok {
		return false
	}
	if entry.ExpiresAt != nil && s.nowFn().After(*entry.ExpiresAt) {
		return false
	}
	return true
}

// IsAnyRevoked checks all principal dimensions carried by a request at Gate 2 / mint time.
func (s *Service) IsAnyRevoked(txn, spiffeID, podUID, sub, tool, backend, tenant string) (bool, TargetKind, string) {
	checks := []struct {
		kind TargetKind
		val  string
	}{
		{KindTxn, txn},
		{KindSPIFFEID, spiffeID},
		{KindPodUID, podUID},
		{KindSub, sub},
		{KindTool, tool},
		{KindBackend, backend},
		{KindTenant, tenant},
	}
	for _, c := range checks {
		if c.val != "" && s.IsRevoked(c.kind, c.val) {
			return true, c.kind, c.val
		}
	}
	return false, "", ""
}

// SignHeartbeat issues a signed 1-second freshness heartbeat.
func (s *Service) SignHeartbeat() (FreshnessHeartbeat, error) {
	s.mu.RLock()
	hb := FreshnessHeartbeat{
		ClusterID:         s.clusterID,
		ListSeq:           s.seq,
		GlobalSeq:         s.globalSeq,
		GlobalLagMs:       s.globalLag.Milliseconds(),
		BundleVersion:     s.bundleVersion,
		BundlePublishedAt: s.bundlePublishedAt,
		ServerTime:        s.nowFn(),
		WorkingKeyID:      s.freshKey.Cert.KeyID,
	}
	priv := s.freshKey.Private
	s.mu.RUnlock()

	payload, err := heartbeatPayload(hb)
	if err != nil {
		return FreshnessHeartbeat{}, err
	}
	sig := ed25519.Sign(priv, payload)
	hb.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return hb, nil
}

// Subscribe registers an ordered push stream channel for a connected enforcement point.
func (s *Service) Subscribe() (<-chan Entry, func()) {
	ch := make(chan Entry, 256)
	s.mu.Lock()
	s.subscribers[ch] = struct{}{}
	s.mu.Unlock()
	cancel := func() {
		s.mu.Lock()
		delete(s.subscribers, ch)
		s.mu.Unlock()
	}
	return ch, cancel
}

// PullSince returns entries with Seq > afterSeq.
func (s *Service) PullSince(afterSeq uint64) []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Entry
	for _, e := range s.entries {
		if e.Seq > afterSeq {
			out = append(out, e)
		}
	}
	return out
}

// PublicKeys returns the current Ed25519 verification keys for revocation entries and heartbeats.
func (s *Service) PublicKeys() (revPub, freshPub ed25519.PublicKey) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revKey.Public, s.freshKey.Public
}

// LocalCache is the in-memory revocation set + freshness state held inside each enforcement point.
type LocalCache struct {
	mu               sync.RWMutex
	mode             EnforcementMode
	revPub           ed25519.PublicKey
	freshPub         ed25519.PublicKey
	lastSeq          uint64
	runningBundleVer uint64
	lastHeartbeat    *FreshnessHeartbeat
	lastHeartbeatAt  time.Time
	clockSkewed      bool
	active           map[TargetKind]map[string]Entry
}

// NewLocalCache initializes an enforcement point's local in-memory revocation cache.
func NewLocalCache(mode EnforcementMode, revPub, freshPub ed25519.PublicKey, runningBundleVer uint64) *LocalCache {
	return &LocalCache{
		mode:             mode,
		revPub:           revPub,
		freshPub:         freshPub,
		runningBundleVer: runningBundleVer,
		active:           make(map[TargetKind]map[string]Entry),
	}
}

// ApplyEntry verifies and applies a signed entry, detecting sequence gaps.
func (c *LocalCache) ApplyEntry(e Entry) error {
	if err := VerifyEntrySignature(e, c.revPub); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.Seq > c.lastSeq+1 {
		return fmt.Errorf("%w: have %d, got %d", ErrSequenceGap, c.lastSeq, e.Seq)
	}
	if e.Seq <= c.lastSeq {
		return nil
	}
	c.lastSeq = e.Seq
	if e.Action == ActionRevoke {
		if c.active[e.Kind] == nil {
			c.active[e.Kind] = make(map[string]Entry)
		}
		c.active[e.Kind][e.Target] = e
	} else if e.Action == ActionLift {
		if m := c.active[e.Kind]; m != nil {
			delete(m, e.Target)
		}
	}
	return nil
}

// ApplyHeartbeat verifies a signed freshness heartbeat and checks NTS clock skew (>500ms -> stale).
func (c *LocalCache) ApplyHeartbeat(hb FreshnessHeartbeat, localNow time.Time) error {
	if err := VerifyHeartbeatSignature(hb, c.freshPub); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	skew := time.Duration(math.Abs(float64(localNow.Sub(hb.ServerTime))))
	c.clockSkewed = skew > MaxClockSkew
	cp := hb
	c.lastHeartbeat = &cp
	c.lastHeartbeatAt = localNow
	return nil
}

// SetRunningBundleVersion updates the policy bundle version loaded by this Engine.
func (c *LocalCache) SetRunningBundleVersion(ver uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runningBundleVer = ver
}

// IsRevoked performs an O(1) in-memory Gate 2 lookup.
func (c *LocalCache) IsRevoked(kind TargetKind, target string, now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m := c.active[kind]
	if m == nil {
		return false
	}
	entry, ok := m[target]
	if !ok {
		return false
	}
	if entry.ExpiresAt != nil && now.After(*entry.ExpiresAt) {
		return false
	}
	return true
}

// EvaluateDegradation computes the node's freshness degradation state and whether
// high-impact calls / new delegations / writes are permitted.
func (c *LocalCache) EvaluateDegradation(now time.Time) (state DegradationState, allowHighImpact bool, allowWrites bool, alert bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.clockSkewed {
		return StateStaleClock, false, true, true
	}
	if c.lastHeartbeat == nil {
		return StateRestricted, false, true, true
	}
	age := now.Sub(c.lastHeartbeatAt)
	if age < 0 {
		age = 0
	}
	globalLag := time.Duration(c.lastHeartbeat.GlobalLagMs) * time.Millisecond
	if globalLag > age {
		age = globalLag
	}

	// Check if node is behind the revocation list sequence or past the 15m policy rollout window.
	behindList := c.lastSeq < c.lastHeartbeat.ListSeq
	bundlePastRollout := c.runningBundleVer < c.lastHeartbeat.BundleVersion &&
		now.Sub(c.lastHeartbeat.BundlePublishedAt) > DefaultRolloutWindow
	bundleHalfRollout := c.runningBundleVer < c.lastHeartbeat.BundleVersion &&
		now.Sub(c.lastHeartbeat.BundlePublishedAt) > DefaultRolloutWindow/2

	switch c.mode {
	case ModeGatewayStream:
		switch {
		case age >= GatewayContainedStale:
			return StateContained, false, false, true
		case age >= GatewayPartitionStale:
			return StateSustainedPartition, false, true, true
		case age >= GatewayRestrictStale || behindList || bundlePastRollout:
			return StateRestricted, false, true, true
		case age >= GatewayWarnStaleness || bundleHalfRollout:
			return StateWarning, true, true, true
		default:
			return StateFresh, true, true, false
		}
	case ModeSidecarPull:
		switch {
		case age >= GatewayContainedStale:
			return StateContained, false, false, true
		case age >= SidecarRestrictStale || behindList || bundlePastRollout:
			return StateRestricted, false, true, true
		case age >= SidecarWarnStaleness || bundleHalfRollout:
			return StateWarning, true, true, true
		default:
			return StateFresh, true, true, false
		}
	default: // ModeMiddlewareOrHooks
		switch {
		case age >= CoopRestrictStale || behindList || bundlePastRollout:
			return StateRestricted, false, true, true
		case age >= CoopWarnStaleness || bundleHalfRollout:
			return StateWarning, true, true, true
		default:
			return StateFresh, true, true, false
		}
	}
}

func signEntry(e *Entry, priv ed25519.PrivateKey) error {
	payload, err := entryPayload(*e)
	if err != nil {
		return err
	}
	e.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, payload))
	return nil
}

// VerifyEntrySignature verifies the Ed25519 signature over a revocation entry.
func VerifyEntrySignature(e Entry, pub ed25519.PublicKey) error {
	sig, err := base64.RawURLEncoding.DecodeString(e.Signature)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	payload, err := entryPayload(e)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyHeartbeatSignature verifies the Ed25519 signature over a freshness heartbeat.
func VerifyHeartbeatSignature(hb FreshnessHeartbeat, pub ed25519.PublicKey) error {
	sig, err := base64.RawURLEncoding.DecodeString(hb.Signature)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	payload, err := heartbeatPayload(hb)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return ErrInvalidSignature
	}
	return nil
}

func entryPayload(e Entry) ([]byte, error) {
	m := map[string]any{
		"seq":        e.Seq,
		"global_seq": e.GlobalSeq,
		"action":     string(e.Action),
		"kind":       string(e.Kind),
		"target":     e.Target,
		"reason":     e.Reason,
		"owner":      e.Owner,
		"advisory":   e.Advisory,
		"issued_at":  e.IssuedAt.UTC().Format(time.RFC3339Nano),
		"wkid":       e.WorkingKeyID,
	}
	canon, err := jcs.Canonicalize(m)
	if err != nil {
		return nil, err
	}
	return append([]byte("tatarusgate/revocation-entry/v1\n"), canon...), nil
}

func heartbeatPayload(hb FreshnessHeartbeat) ([]byte, error) {
	m := map[string]any{
		"cluster_id":          hb.ClusterID,
		"list_seq":            hb.ListSeq,
		"global_seq":          hb.GlobalSeq,
		"global_lag_ms":       hb.GlobalLagMs,
		"bundle_version":      hb.BundleVersion,
		"bundle_published_at": hb.BundlePublishedAt.UTC().Format(time.RFC3339Nano),
		"server_time":         hb.ServerTime.UTC().Format(time.RFC3339Nano),
		"wkid":                hb.WorkingKeyID,
	}
	canon, err := jcs.Canonicalize(m)
	if err != nil {
		return nil, err
	}
	return append([]byte("tatarusgate/freshness-heartbeat/v1\n"), canon...), nil
}
