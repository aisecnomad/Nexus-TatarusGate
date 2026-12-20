package reconcile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MinRegistryReviewers is the mandatory two-person quorum on signed Registry
	// snapshots verified upstream before control-plane reconciliation (RMP-051).
	MinRegistryReviewers = 2
	// RegistryBundlePayloadType is the expected DSSE payloadType for signed Registry
	// files (`crates/tatarus-trust/src/payload_type.rs`: REGISTRY).
	RegistryBundlePayloadType = "application/vnd.tatarusgate.registry.v1+json"
	// RegistryFileSchema is the expected `schema` member of a canonical RegistryFile
	// (`crates/tatarus-registry/src/file.rs`: SCHEMA).
	RegistryFileSchema       = "tatarusgate/registry/v1"
	maxRegistryPayloadBytes  = 8 << 20
	maxRegistryEnvelopeBytes = 12 << 20
	maxRegistrySignatures    = 16
	bpsScale                 = 10000
)

var (
	// ErrInsufficientReviewers is returned when a Registry snapshot carries fewer
	// than two verified distinct reviewers.
	ErrInsufficientReviewers = errors.New("reconcile: registry snapshot requires at least 2 distinct verified reviewers")
	// ErrInvalidSnapshotSignature is returned when a DSSE Registry envelope fails
	// cryptographic signature, payload-type, or payload-binding checks (F102-1).
	ErrInvalidSnapshotSignature = errors.New("reconcile: registry snapshot failed DSSE verification")
	// ErrParentDigestMismatch is returned when a Registry snapshot's caller-supplied
	// ParentDigestHex does not match the active Registry snapshot digest (optimistic
	// chain concurrency check; canonical Rust RegistryFile v1 has no signed parent_digest).
	ErrParentDigestMismatch = errors.New("reconcile: registry snapshot parent digest does not match active digest")
	// ErrRollbackRefused is returned when a Registry or policy version is older
	// than the currently active version, reuses a rejected version, or presents a conflicting digest.
	ErrRollbackRefused = errors.New("reconcile: version rollback or conflicting digest refused")
	// ErrCanaryNotPassed is returned when policy publication is attempted before
	// the canary stage has passed (POL-141).
	ErrCanaryNotPassed = errors.New("reconcile: cannot publish policy bundle before canary passes")
	// ErrInvalidTransition is returned on an invalid rollout state transition.
	ErrInvalidTransition = errors.New("reconcile: invalid rollout state transition")
	// ErrInvalidThresholds is returned when canary rollout thresholds are invalid (e.g., MinSamples == 0).
	ErrInvalidThresholds = errors.New("reconcile: canary MinSamples must be at least 1")
)

// BackendStatus represents the reconciled health/drift status of a registered backend.
type BackendStatus string

const (
	// BackendActive means the backend matches its signed Registry pin.
	BackendActive BackendStatus = "active"
	// BackendQuarantined means drift or an incident removed the backend from active routing.
	BackendQuarantined BackendStatus = "quarantined"
)

// RegistryReviewerKey pins one trusted Ed25519 reviewer key for verifying DSSE
// Registry snapshots in-process (F102-1). PersonID identifies the human reviewer
// holding the key so two keys of one person cannot satisfy the 2-reviewer quorum;
// if empty, KeyID is used as the person identifier.
type RegistryReviewerKey struct {
	KeyID     string
	PersonID  string
	PublicKey ed25519.PublicKey
}

type trustedReviewer struct {
	personID  string
	publicKey ed25519.PublicKey
}

// RegistrySnapshot represents a verified Registry state handed to the Go
// control plane after cryptographic verification (Go never signs; ADR-M001).
type RegistrySnapshot struct {
	Version               uint64
	PayloadDigestHex      string
	ParentDigestHex       string
	VerifiedReviewerCount int
	Backends              []string
	BackendNamespaces     map[string]string
	DSSEEnvelopeJSON      []byte
}

// RegistryCheckpoint captures the reconciler's in-process Registry version,
// digest chain, active/quarantined backends, and backend-namespace ownership so
// an external durable store can restore continuity across process restarts.
type RegistryCheckpoint struct {
	Version           uint64
	DigestHex         string
	PrevDigestHex     string
	Backends          []string
	BackendNamespaces map[string]string
	Quarantined       []string
}

type signedRegistryPayload struct {
	material          registryMaterial
	Schema            string
	Version           uint64
	TrustDomain       string
	GeneratedAt       uint64
	Backends          []string
	BackendNamespaces map[string]string
}

type registryDSSEEnvelope struct {
	PayloadType string                  `json:"payloadType"`
	Payload     string                  `json:"payload"`
	Signatures  []registryDSSESignature `json:"signatures"`
}

type registryDSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// TrafficMetrics holds integer request/denial/error counts for canary rollout checks (POL-135).
type TrafficMetrics struct {
	TotalRequests uint64
	Denials       uint64
	Errors        uint64
}

// DenialRateBPS computes denial rate in basis points (0..=10000).
func (m TrafficMetrics) DenialRateBPS() uint32 {
	return rateBPS(m.Denials, m.TotalRequests)
}

// ErrorRateBPS computes error rate in basis points (0..=10000).
func (m TrafficMetrics) ErrorRateBPS() uint32 {
	return rateBPS(m.Errors, m.TotalRequests)
}

func rateBPS(num, den uint64) uint32 {
	if den == 0 {
		return 0
	}
	if num > den {
		num = den
	}
	// Divide safely without overflow: num <= den, compute in float-free math.
	// Since num <= den, split q = num / den (0 or 1), r = num % den.
	if num == den {
		return bpsScale
	}
	// Use 128-bit-safe scaling for realistic counts; clamp if num > MaxUint64/10000.
	const maxSafe = ^uint64(0) / bpsScale
	if num > maxSafe {
		scaledDen := den / bpsScale
		if scaledDen == 0 {
			return bpsScale
		}
		res := num / scaledDen
		if res > bpsScale {
			return bpsScale
		}
		return uint32(res)
	}
	res := (num * bpsScale) / den
	if res > bpsScale {
		return bpsScale
	}
	return uint32(res)
}

// CanaryThresholds defines the automatic rollback thresholds (POL-135).
type CanaryThresholds struct {
	MinSamples               uint64
	MaxDenialRateIncreaseBPS uint32
	MaxErrorRateIncreaseBPS  uint32
}

// RolloutStage is the current stage of a managed policy rollout (POL-135, POL-141).
type RolloutStage string

const (
	RolloutStageIdle            RolloutStage = "idle"
	RolloutStageDraft           RolloutStage = "draft"
	RolloutStageShadowEvaluated RolloutStage = "shadow_evaluated"
	RolloutStageCanaryRunning   RolloutStage = "canary_running"
	RolloutStageCanaryPassed    RolloutStage = "canary_passed"
	RolloutStagePublished       RolloutStage = "published"
	RolloutStageRolledBack      RolloutStage = "rolled_back"
)

// RolloutStatus summarizes the active policy rollout and any rollback cause.
type RolloutStatus struct {
	Stage            RolloutStage
	LastGoodVersion  uint64
	CandidateVersion uint64
	ActiveVersion    uint64
	RollbackCause    string
	PublishedAt      time.Time
	RolledBackAt     time.Time
}

// ConvergenceResult reports whether all Engines have converged within the
// rollout window (POL-142).
type ConvergenceResult struct {
	Converged      bool
	AlertTriggered bool
	LaggingEngines []string
	AheadEngines   []string
}

// XdsClusterSnapshot is the deterministic reconciled snapshot emitted by the
// Go control plane to Envoy xDS / gateway nodes.
type XdsClusterSnapshot struct {
	Revision        uint64          `json:"revision"`
	RegistryVersion uint64          `json:"registry_version"`
	PolicyVersion   uint64          `json:"policy_version"`
	Routes          []EnvoyXdsRoute `json:"routes"`
	DigestSHA256    string          `json:"digest_sha256"`
}

// ControlPlaneReconciler is a thread-safe, stdlib-only Kubernetes/Gateway API
// reconciler for Nexus TatarusGate (ADR-M001, RMP-051).
//
// Quarantine, version/digest chain, and rejected policy version sets are held
// in process memory; callers requiring continuity across restarts should persist
// ExportRegistryCheckpoint() and restore it with RestoreRegistryCheckpoint().
//
// allowUnsignedSnapshots is false in the zero value and in every production
// constructor, so an unconfigured reconciler fails closed; only same-package
// tests may set it (see newUnsignedTestReconciler).
type ControlPlaneReconciler struct {
	mu sync.RWMutex

	registryVersion        uint64
	registryDigest         string
	prevRegistryDigest     string
	allowUnsignedSnapshots bool
	trustedReviewers       map[string]trustedReviewer
	discovery              *discoveryGuard

	backends    map[string]BackendStatus
	quarantined map[string]bool

	allowedHostNamespaces    map[string]map[string]bool
	allowedBackendNamespaces map[string]map[string]bool
	registryBackendOwner     map[string]string

	routes   map[string]EnvoyXdsRoute // key: namespace/name
	revision uint64

	rollout              RolloutStatus
	thresholds           CanaryThresholds
	rolloutWindow        time.Duration
	clock                func() time.Time
	highestPolicyVersion uint64
	rejectedVersions     map[uint64]bool
	registeredEngines    map[string]bool
	engineVersions       map[string]uint64
}

// NewControlPlaneReconciler creates an initialized reconciler with no active
// backends or routes (fail-closed empty state) using time.Now as its clock.
// Signed Registry verification is required by default; callers must pin
// reviewer trust roots via ConfigureRegistryTrust (or use
// NewSignedControlPlaneReconciler) before any Registry snapshot is accepted.
func NewControlPlaneReconciler(rolloutWindow time.Duration) *ControlPlaneReconciler {
	return NewControlPlaneReconcilerWithClock(rolloutWindow, time.Now)
}

// NewControlPlaneReconcilerWithClock creates a fail-closed reconciler with an
// explicit clock for deterministic testing; a nil clock defaults to time.Now.
// Signed Registry verification is required by default until trusted reviewer
// keys are pinned with ConfigureRegistryTrust.
func NewControlPlaneReconcilerWithClock(rolloutWindow time.Duration, clock func() time.Time) *ControlPlaneReconciler {
	if clock == nil {
		clock = time.Now
	}
	return &ControlPlaneReconciler{
		allowUnsignedSnapshots:   false,
		backends:                 make(map[string]BackendStatus),
		quarantined:              make(map[string]bool),
		allowedHostNamespaces:    make(map[string]map[string]bool),
		allowedBackendNamespaces: make(map[string]map[string]bool),
		registryBackendOwner:     make(map[string]string),
		routes:                   make(map[string]EnvoyXdsRoute),
		rolloutWindow:            rolloutWindow,
		clock:                    clock,
		rejectedVersions:         make(map[uint64]bool),
		registeredEngines:        make(map[string]bool),
		engineVersions:           make(map[string]uint64),
		rollout: RolloutStatus{
			Stage: RolloutStageIdle,
		},
	}
}

// NewSignedControlPlaneReconciler creates a production reconciler with pinned
// Registry reviewer trust roots enforced from construction so unsigned
// Registry snapshots are never accepted.
func NewSignedControlPlaneReconciler(
	rolloutWindow time.Duration,
	reviewers []RegistryReviewerKey,
) (*ControlPlaneReconciler, error) {
	r := NewControlPlaneReconciler(rolloutWindow)
	if err := r.ConfigureRegistryTrust(reviewers); err != nil {
		return nil, err
	}
	return r, nil
}

// Read the injected clock before locking because it may call Snapshot.
// Clamp the sample and apply the transition together under the write lock.
func (r *ControlPlaneReconciler) currentTime() time.Time {
	if r.clock != nil {
		return r.clock()
	}
	return time.Now()
}

// ConfigureRegistryTrust pins at least MinRegistryReviewers distinct canonical,
// non-weak Ed25519 reviewer keys (across distinct persons) and requires every
// subsequent ApplyRegistrySnapshot call to carry a cryptographically verified
// DSSE envelope over canonical RegistryFile v1 (F102-1) plus caller-supplied
// ParentDigestHex CAS matching the active digest. Trust pinning is once-only
// and refuses to enable trust after unsigned snapshots were applied or to
// silently replace already-pinned trust roots.
func normalizeReviewerPersonID(raw string) (string, error) {
	if raw == "" || len(raw) > 128 {
		return "", fmt.Errorf("%w: reviewer person id must be 1..128 printable ASCII bytes", ErrInvalidSnapshotSignature)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x21 || raw[i] > 0x7e {
			return "", fmt.Errorf("%w: reviewer person id contains invalid byte", ErrInvalidSnapshotSignature)
		}
	}
	return strings.ToLower(raw), nil
}

func (r *ControlPlaneReconciler) ConfigureRegistryTrust(reviewers []RegistryReviewerKey) error {
	if len(reviewers) < MinRegistryReviewers {
		return ErrInsufficientReviewers
	}
	pinned := make(map[string]trustedReviewer, len(reviewers))
	seenKeys := make(map[string]bool, len(reviewers))
	seenPersons := make(map[string]bool, len(reviewers))
	for _, rev := range reviewers {
		if rev.KeyID == "" || len(rev.PublicKey) != ed25519.PublicKeySize || !isCanonicalEd25519(rev.PublicKey) || isSmallOrderEd25519(rev.PublicKey) {
			return fmt.Errorf("%w: invalid or weak reviewer key %q", ErrInvalidSnapshotSignature, rev.KeyID)
		}
		if _, dupID := pinned[rev.KeyID]; dupID {
			return fmt.Errorf("%w: duplicate reviewer key id %q", ErrInvalidSnapshotSignature, rev.KeyID)
		}
		rawHex := hex.EncodeToString(rev.PublicKey)
		if seenKeys[rawHex] {
			return fmt.Errorf("%w: duplicate reviewer public key", ErrInvalidSnapshotSignature)
		}
		seenKeys[rawHex] = true
		personID, err := normalizeReviewerPersonID(rev.PersonID)
		if err != nil {
			return err
		}
		seenPersons[personID] = true
		cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(cp, rev.PublicKey)
		pinned[rev.KeyID] = trustedReviewer{personID: personID, publicKey: cp}
	}
	if len(seenPersons) < MinRegistryReviewers {
		return ErrInsufficientReviewers
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.trustedReviewers) > 0 {
		return fmt.Errorf("%w: registry trust roots are already pinned", ErrInvalidTransition)
	}
	if r.registryVersion > 0 {
		return fmt.Errorf("%w: cannot enable signed Registry verification after unsigned snapshots were applied", ErrInvalidTransition)
	}
	r.trustedReviewers = pinned
	r.allowUnsignedSnapshots = false
	return nil
}

// ExportRegistryCheckpoint returns a copy of the reconciler's in-process
// Registry version, digest chain, backends, ownership, and quarantine set so
// callers can persist them across restarts.
func (r *ControlPlaneReconciler) ExportRegistryCheckpoint() RegistryCheckpoint {
	r.mu.RLock()
	defer r.mu.RUnlock()

	backends := make([]string, 0, len(r.backends))
	for b := range r.backends {
		backends = append(backends, b)
	}
	sort.Strings(backends)

	owners := make(map[string]string, len(r.registryBackendOwner))
	for b, ns := range r.registryBackendOwner {
		owners[b] = ns
	}

	quarantined := make([]string, 0, len(r.quarantined))
	for b := range r.quarantined {
		quarantined = append(quarantined, b)
	}
	sort.Strings(quarantined)

	return RegistryCheckpoint{
		Version:           r.registryVersion,
		DigestHex:         r.registryDigest,
		PrevDigestHex:     r.prevRegistryDigest,
		Backends:          backends,
		BackendNamespaces: owners,
		Quarantined:       quarantined,
	}
}

// RestoreRegistryCheckpoint seeds a fresh reconciler (before any snapshot is
// applied) with a persisted RegistryCheckpoint so restarts preserve the
// monotonic version/digest chain and active quarantine set.
func (r *ControlPlaneReconciler) RestoreRegistryCheckpoint(cp RegistryCheckpoint) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.discovery != nil {
		return fmt.Errorf("%w: discovery checkpoint must be pinned at construction", ErrInvalidTransition)
	}
	if !r.allowUnsignedSnapshots && len(r.trustedReviewers) == 0 {
		return fmt.Errorf("%w: registry trust roots are not pinned", ErrInvalidTransition)
	}
	if r.registryVersion > 0 {
		return fmt.Errorf("%w: cannot restore checkpoint after snapshots have been applied", ErrInvalidTransition)
	}
	if cp.Version == 0 {
		if cp.DigestHex != "" || cp.PrevDigestHex != "" || len(cp.Backends) > 0 || len(cp.BackendNamespaces) > 0 {
			return ErrRollbackRefused
		}
	} else {
		if cp.DigestHex == "" {
			return ErrRollbackRefused
		}
		if !r.allowUnsignedSnapshots {
			if !isCanonicalSHA256Hex(cp.DigestHex) {
				return fmt.Errorf("%w: checkpoint digest must be canonical lowercase SHA-256 hex", ErrInvalidSnapshotSignature)
			}
			if cp.PrevDigestHex != "" && !isCanonicalSHA256Hex(cp.PrevDigestHex) {
				return fmt.Errorf("%w: checkpoint parent digest must be canonical lowercase SHA-256 hex", ErrInvalidSnapshotSignature)
			}
		}
	}

	nextQuarantined := make(map[string]bool, len(cp.Quarantined))
	for _, b := range cp.Quarantined {
		if !isSafeLabel(b) {
			return fmt.Errorf("reconcile: invalid quarantined backend name %q", b)
		}
		nextQuarantined[b] = true
	}

	nextBackends := make(map[string]BackendStatus, len(cp.Backends))
	for _, b := range cp.Backends {
		if !isSafeLabel(b) {
			return fmt.Errorf("reconcile: invalid backend name %q", b)
		}
		if nextQuarantined[b] {
			nextBackends[b] = BackendQuarantined
		} else {
			nextBackends[b] = BackendActive
		}
	}

	nextOwners := make(map[string]string, len(cp.BackendNamespaces))
	for b, ns := range cp.BackendNamespaces {
		if !isSafeLabel(b) || !isSafeLabel(ns) {
			return fmt.Errorf("reconcile: invalid backend namespace mapping %q -> %q", b, ns)
		}
		if _, ok := nextBackends[b]; !ok {
			return fmt.Errorf("reconcile: checkpoint backend namespace names unlisted backend %q", b)
		}
		nextOwners[b] = ns
	}

	r.registryVersion = cp.Version
	r.registryDigest = cp.DigestHex
	r.prevRegistryDigest = cp.PrevDigestHex
	r.quarantined = nextQuarantined
	r.backends = nextBackends
	r.registryBackendOwner = nextOwners
	r.revision++
	return nil
}

// Called only for a route that lost authority under a grant, quarantine
// or Registry change. A no-op administrative update cannot enable filtering.
func (r *ControlPlaneReconciler) withdrawLocked(key string) {
	delete(r.routes, key)
	if r.discovery != nil && r.discovery.reviews != nil {
		r.discovery.reviews.pendingWithdrawal = true
	}
}

// BindHostNamespaces restricts a virtual host to routes declared in the specified
// namespaces (Gateway API allowedRoutes host ownership; CC-SWARM-016) and immediately
// evicts any already-admitted routes on that host from unauthorized namespaces.
func (r *ControlPlaneReconciler) BindHostNamespaces(host string, namespaces ...string) error {
	if !isSafeHost(host) || len(namespaces) == 0 {
		return errors.New("reconcile: invalid host or empty namespace binding")
	}
	allowed := make(map[string]bool, len(namespaces))
	for _, ns := range namespaces {
		if !isSafeLabel(ns) {
			return fmt.Errorf("reconcile: invalid namespace %q", ns)
		}
		allowed[ns] = true
	}
	lowerHost := strings.ToLower(host)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.allowedHostNamespaces[lowerHost] = allowed
	for key, rt := range r.routes {
		if rt.Host == lowerHost && !allowed[rt.Namespace] {
			r.withdrawLocked(key)
		}
	}
	r.revision++
	return nil
}

// BindBackendNamespaces restricts which RouteSpec namespaces may target backendName
// (ReferenceGrant equivalent; CC-SWARM-016) and immediately evicts any already-admitted
// routes targeting backendName from unauthorized namespaces.
func (r *ControlPlaneReconciler) BindBackendNamespaces(backendName string, namespaces ...string) error {
	if !isSafeLabel(backendName) || len(namespaces) == 0 {
		return errors.New("reconcile: invalid backend name or empty namespace grant")
	}
	allowed := make(map[string]bool, len(namespaces))
	for _, ns := range namespaces {
		if !isSafeLabel(ns) {
			return fmt.Errorf("reconcile: invalid namespace %q", ns)
		}
		allowed[ns] = true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.allowedBackendNamespaces[backendName] = allowed
	for key, rt := range r.routes {
		if stringsTrimPrefixCluster(rt.BackendCluster) == backendName && !allowed[rt.Namespace] {
			r.withdrawLocked(key)
		}
	}
	r.revision++
	return nil
}

// ApplyRegistrySnapshot reconciles a verified Registry snapshot (RMP-051, F102-1).
// Requires at least 2 distinct verified reviewers, monotonic version progression
// (cryptographically bound to the DSSE-signed RegistryFile v1 payload when trust
// is configured), and caller-supplied ParentDigestHex CAS matching the active
// digest when signed snapshots or ParentDigestHex are supplied.
// Any existing route whose backend was removed or whose namespace lost backend grant is evicted automatically.
func (r *ControlPlaneReconciler) ApplyRegistrySnapshot(snap RegistrySnapshot) error {
	if snap.Version == 0 || snap.PayloadDigestHex == "" {
		return ErrRollbackRefused
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	var material registryMaterial
	if !r.allowUnsignedSnapshots && len(r.trustedReviewers) == 0 {
		return fmt.Errorf("%w: registry trust roots are not pinned", ErrInvalidTransition)
	}
	if !r.allowUnsignedSnapshots || len(snap.DSSEEnvelopeJSON) > 0 {
		verifiedCount, err := verifyRegistrySnapshotDSSE(&snap, r.trustedReviewers, &material)
		if err != nil {
			return err
		}
		snap.VerifiedReviewerCount = verifiedCount
	}
	if snap.VerifiedReviewerCount < MinRegistryReviewers {
		return ErrInsufficientReviewers
	}

	if snap.Version < r.registryVersion {
		return fmt.Errorf("%w: presented %d < active %d", ErrRollbackRefused, snap.Version, r.registryVersion)
	}
	if snap.Version == r.registryVersion && r.registryDigest != "" && snap.PayloadDigestHex != r.registryDigest {
		return fmt.Errorf("%w: conflicting digest at version %d", ErrRollbackRefused, snap.Version)
	}
	// Idempotent replay of exact same version & digest.
	if snap.Version == r.registryVersion && snap.PayloadDigestHex == r.registryDigest {
		if snap.ParentDigestHex != "" && snap.ParentDigestHex != r.prevRegistryDigest {
			return ErrParentDigestMismatch
		}
		return nil
	}

	// Optimistic concurrency (CAS) check on caller-supplied ParentDigestHex against
	// the active Registry digest (canonical RegistryFile v1 has no signed parent_digest;
	// cryptographic anti-rollback comes from the DSSE-signed `version` field).
	if r.registryVersion == 0 {
		if snap.ParentDigestHex != "" {
			return fmt.Errorf("%w: initial snapshot must have empty parent digest", ErrParentDigestMismatch)
		}
	} else if !r.allowUnsignedSnapshots || snap.ParentDigestHex != "" {
		if subtle.ConstantTimeCompare([]byte(snap.ParentDigestHex), []byte(r.registryDigest)) != 1 {
			return fmt.Errorf("%w: got %q, want %q", ErrParentDigestMismatch, snap.ParentDigestHex, r.registryDigest)
		}
	}

	nextBackends := make(map[string]BackendStatus, len(snap.Backends))
	for _, b := range snap.Backends {
		if !isSafeLabel(b) {
			return fmt.Errorf("reconcile: invalid backend name %q", b)
		}
		// CC-SWARM-031: Quarantine persists across snapshot drop/re-add and pre-registration quarantine.
		if r.quarantined[b] {
			nextBackends[b] = BackendQuarantined
		} else {
			nextBackends[b] = BackendActive
		}
	}

	nextBackendOwner := make(map[string]string, len(snap.BackendNamespaces))
	for b, ns := range snap.BackendNamespaces {
		if !isSafeLabel(b) || !isSafeLabel(ns) {
			return fmt.Errorf("reconcile: invalid backend namespace mapping %q -> %q", b, ns)
		}
		if _, ok := nextBackends[b]; !ok {
			return fmt.Errorf("reconcile: backend namespace mapping names unlisted backend %q", b)
		}
		nextBackendOwner[b] = ns
	}

	if r.discovery != nil {
		if r.discovery.reviews != nil && len(nextBackendOwner) != len(nextBackends) {
			return ErrWorkloadReview
		}
		if err := r.checkPromotionsLocked(snap.PayloadDigestHex, nextBackendOwner, material); err != nil {
			return err
		}
		r.discovery.active = material
	}
	r.prevRegistryDigest = r.registryDigest
	r.registryVersion = snap.Version
	r.registryDigest = snap.PayloadDigestHex
	r.backends = nextBackends
	r.registryBackendOwner = nextBackendOwner

	// Evict any route targeting a backend no longer active or no longer granted to the route's namespace.
	for key, rt := range r.routes {
		backend := stringsTrimPrefixCluster(rt.BackendCluster)
		if r.backends[backend] != BackendActive || !r.namespaceAllowedForBackendLocked(rt.Namespace, backend) {
			r.withdrawLocked(key)
		}
	}
	r.revision++
	return nil
}

// QuarantineBackend marks a drifted or compromised backend as quarantined (including
// pre-emptively before the backend appears in a Registry snapshot; CC-SWARM-031) and
// removes all active routes pointing at it from the xDS snapshot (RMP-051).
func (r *ControlPlaneReconciler) QuarantineBackend(backendName string) {
	if !isSafeLabel(backendName) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.quarantined[backendName] = true
	if _, exists := r.backends[backendName]; exists {
		r.backends[backendName] = BackendQuarantined
	}
	for key, rt := range r.routes {
		if stringsTrimPrefixCluster(rt.BackendCluster) == backendName {
			r.withdrawLocked(key)
		}
	}
	r.revision++
}

// UnquarantineBackend explicitly lifts drift/incident quarantine for backendName
// after operator verification (CC-SWARM-031).
func (r *ControlPlaneReconciler) UnquarantineBackend(backendName string) error {
	if !isSafeLabel(backendName) {
		return fmt.Errorf("reconcile: invalid backend name %q", backendName)
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.discovery != nil && r.backends[backendName] == BackendQuarantined {
		if err := r.checkRouteLocked(backendName, r.registryBackendOwner[backendName]); err != nil {
			return err
		}
	}
	delete(r.quarantined, backendName)
	if _, exists := r.backends[backendName]; exists {
		r.backends[backendName] = BackendActive
	}
	r.revision++
	return nil
}

func (r *ControlPlaneReconciler) namespaceAllowedForBackendLocked(routeNS, backend string) bool {
	if allowed, hasExplicit := r.allowedBackendNamespaces[backend]; hasExplicit {
		return allowed[routeNS]
	}
	if ownerNS, hasOwner := r.registryBackendOwner[backend]; hasOwner {
		return ownerNS == routeNS
	}
	// In signed Registry mode every backend must carry an authenticated owner or
	// explicit ReferenceGrant; unowned backends fail closed.
	return r.allowUnsignedSnapshots
}

// ReconcileRoute validates a RouteSpec against all Envoy fail-closed rules
// (MODE-074, MODE-079..083, MODE-087), active Registry backends (RMP-051),
// host/backend namespace authorization, and cross-namespace prefix shadowing (CC-SWARM-016)
// before updating the xDS snapshot.
//
// Host sharing is fail-closed across namespaces: on an unbound host (no BindHostNamespaces
// policy), once one namespace owns a route on that host, other namespaces are refused even
// for disjoint path prefixes so tenants cannot share an origin without an explicit host grant.
func (r *ControlPlaneReconciler) ReconcileRoute(spec RouteSpec) (*EnvoyXdsRoute, []AdmissionViolation) {
	r.mu.Lock()
	defer r.mu.Unlock()

	active := make(map[string]bool, len(r.backends))
	for name, status := range r.backends {
		if status == BackendActive {
			active[name] = true
		}
	}

	emitted, violations := ValidateAndEmitEnvoyRoute(spec, active)
	if len(violations) > 0 {
		return nil, violations
	}

	// CC-SWARM-016: Enforce host-to-namespace ownership when configured.
	hostPolicy, hasHostPolicy := r.allowedHostNamespaces[emitted.Host]
	if hasHostPolicy && !hostPolicy[emitted.Namespace] {
		return nil, []AdmissionViolation{{
			Requirement: "RMP-051",
			Field:       "host",
			Message:     fmt.Sprintf("namespace %q is not authorized to attach routes to host %q", emitted.Namespace, emitted.Host),
		}}
	}

	// CC-SWARM-016: Enforce backend-to-namespace grant (ReferenceGrant equivalent).
	if !r.namespaceAllowedForBackendLocked(emitted.Namespace, spec.BackendName) {
		return nil, []AdmissionViolation{{
			Requirement: "RMP-051",
			Field:       "backend_name",
			Message:     fmt.Sprintf("namespace %q is not authorized to route to backend %q", emitted.Namespace, spec.BackendName),
		}}
	}

	key := emitted.Namespace + "/" + emitted.Name
	for existingKey, existing := range r.routes {
		if existingKey == key || existing.Host != emitted.Host {
			continue
		}
		if existing.PathPrefix == emitted.PathPrefix {
			return nil, []AdmissionViolation{{
				Requirement: "RMP-051",
				Field:       "host/path_prefix",
				Message:     fmt.Sprintf("route (%s, %s) collides with existing route %s", emitted.Host, emitted.PathPrefix, existingKey),
			}}
		}
		if existing.Namespace != emitted.Namespace {
			// Cross-namespace sharing of an unbound host is denied even for disjoint prefixes;
			// multi-namespace host sharing requires an explicit BindHostNamespaces grant and
			// non-overlapping prefixes.
			if pathPrefixesOverlap(existing.PathPrefix, emitted.PathPrefix) || !hasHostPolicy {
				return nil, []AdmissionViolation{{
					Requirement: "RMP-051",
					Field:       "host/path_prefix",
					Message:     fmt.Sprintf("cross-namespace route (%s, %s) in %q shadows or shares host owned by %s (%s)", emitted.Host, emitted.PathPrefix, emitted.Namespace, existingKey, existing.PathPrefix),
				}}
			}
		}
	}

	if r.discovery != nil {
		old, ok := r.routes[key]
		unchanged := ok && reflect.DeepEqual(old, *emitted)
		// An idempotent retry still emits configuration. In the governed
		// profile, recheck live authority without advancing the revision.
		if !unchanged || r.discovery.reviews != nil {
			if err := r.checkRouteLocked(spec.BackendName, emitted.Namespace); err != nil {
				requirement := "SUP-089"
				if errors.Is(err, ErrWorkloadReview) {
					requirement = "RMP-113"
				}
				return nil, []AdmissionViolation{{Requirement: requirement, Field: "backend_name", Message: err.Error()}}
			}
		}
		if unchanged {
			return emitted, nil
		}
	}
	stored := cloneEnvoyXdsRoute(*emitted)
	r.routes[key] = stored
	r.revision++
	cp := cloneEnvoyXdsRoute(stored)
	return &cp, nil
}

// BeginPolicyRollout starts a staged rollout of candidateVersion replacing
// the currently active version (POL-135, POL-141).
func (r *ControlPlaneReconciler) BeginPolicyRollout(candidateVersion uint64, thresholds CanaryThresholds) error {
	if thresholds.MinSamples == 0 {
		return ErrInvalidThresholds
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	switch r.rollout.Stage {
	case RolloutStageIdle, RolloutStagePublished, RolloutStageRolledBack:
	default:
		return fmt.Errorf("%w: cannot start rollout while stage is %s", ErrInvalidTransition, r.rollout.Stage)
	}

	if candidateVersion == 0 ||
		candidateVersion <= r.rollout.ActiveVersion ||
		candidateVersion <= r.highestPolicyVersion ||
		r.rejectedVersions[candidateVersion] {
		return fmt.Errorf("%w: candidate %d refused (active=%d highest=%d)", ErrRollbackRefused, candidateVersion, r.rollout.ActiveVersion, r.highestPolicyVersion)
	}

	r.highestPolicyVersion = candidateVersion
	r.thresholds = thresholds
	r.rollout = RolloutStatus{
		Stage:            RolloutStageDraft,
		LastGoodVersion:  r.rollout.ActiveVersion,
		CandidateVersion: candidateVersion,
		ActiveVersion:    r.rollout.ActiveVersion,
		PublishedAt:      r.rollout.PublishedAt,
		RolledBackAt:     r.rollout.RolledBackAt,
	}
	return nil
}

// MarkShadowEvaluated advances Draft -> ShadowEvaluated.
func (r *ControlPlaneReconciler) MarkShadowEvaluated() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rollout.Stage != RolloutStageDraft {
		return ErrInvalidTransition
	}
	r.rollout.Stage = RolloutStageShadowEvaluated
	return nil
}

// StartCanary advances ShadowEvaluated -> CanaryRunning.
func (r *ControlPlaneReconciler) StartCanary() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rollout.Stage != RolloutStageShadowEvaluated {
		return ErrInvalidTransition
	}
	r.rollout.Stage = RolloutStageCanaryRunning
	return nil
}

// AbortPolicyRollout transitions an in-flight rollout back to RolloutStageRolledBack,
// marking CandidateVersion as rejected while preserving ActiveVersion and PublishedAt
// and recording RolledBackAt from the reconciler clock (clamped to never move before
// prior PublishedAt/RolledBackAt on wall-clock step-back).
func (r *ControlPlaneReconciler) AbortPolicyRollout(reason string) error {
	now := r.currentTime()
	r.mu.Lock()
	defer r.mu.Unlock()
	floor := r.rollout.latestTransition()
	if !floor.IsZero() && now.Before(floor) {
		now = floor
	}
	return r.abortPolicyRolloutLocked(reason, now)
}

// latestTransition returns the most recent recorded rollout transition time
// (the later of PublishedAt and RolledBackAt), or the zero time when neither is
// set. Every timestamped rollout transition (abort, automatic canary rollback,
// publish) uses this as its monotonic floor so the audit timeline can never be
// written out of order.
func (s RolloutStatus) latestTransition() time.Time {
	switch {
	case s.PublishedAt.IsZero():
		return s.RolledBackAt
	case s.RolledBackAt.IsZero():
		return s.PublishedAt
	case s.RolledBackAt.After(s.PublishedAt):
		return s.RolledBackAt
	default:
		return s.PublishedAt
	}
}

// precedesLatestTransition reports whether now is strictly before the latest
// recorded transition. Equal timestamps are permitted.
func (s RolloutStatus) precedesLatestTransition(now time.Time) bool {
	floor := s.latestTransition()
	return !floor.IsZero() && now.Before(floor)
}

// AbortPolicyRolloutAt transitions an in-flight rollout back to RolloutStageRolledBack
// and records the explicit monotonic rollback timestamp `now` for POL-142 convergence
// alerting (CC-SWARM-015).
func (r *ControlPlaneReconciler) AbortPolicyRolloutAt(reason string, now time.Time) error {
	if now.IsZero() {
		return ErrInvalidTransition
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.abortPolicyRolloutLocked(reason, now)
}

func (r *ControlPlaneReconciler) abortPolicyRolloutLocked(reason string, now time.Time) error {
	if now.IsZero() || r.rollout.precedesLatestTransition(now) {
		return ErrInvalidTransition
	}
	switch r.rollout.Stage {
	case RolloutStageDraft, RolloutStageShadowEvaluated, RolloutStageCanaryRunning, RolloutStageCanaryPassed:
	default:
		return ErrInvalidTransition
	}
	if reason == "" {
		reason = "operator_aborted"
	}
	r.rejectedVersions[r.rollout.CandidateVersion] = true
	r.rollout.Stage = RolloutStageRolledBack
	r.rollout.ActiveVersion = r.rollout.LastGoodVersion
	r.rollout.RollbackCause = reason
	r.rollout.RolledBackAt = now.UTC()
	r.revision++
	return nil
}

// ObserveCanary evaluates canary telemetry against baseline metrics (POL-135).
// Any denial or error rate jump triggers automatic rollback to LastGoodVersion
// with no operator action required, preserving PublishedAt, recording RolledBackAt
// from the reconciler clock (clamped to never move before prior transition times),
// and banning reuse of the rejected candidate version.
func (r *ControlPlaneReconciler) ObserveCanary(baseline, canary TrafficMetrics) (RolloutStatus, error) {
	now := r.currentTime()
	r.mu.Lock()
	defer r.mu.Unlock()
	floor := r.rollout.latestTransition()
	if !floor.IsZero() && now.Before(floor) {
		now = floor
	}
	return r.observeCanaryLocked(baseline, canary, now)
}

// ObserveCanaryAt evaluates canary telemetry at explicit monotonic timestamp `now`,
// recording RolledBackAt on automatic rollback so POL-142 convergence alerts fire
// even when LastGoodVersion == 0 had no prior PublishedAt (CC-SWARM-015).
func (r *ControlPlaneReconciler) ObserveCanaryAt(baseline, canary TrafficMetrics, now time.Time) (RolloutStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.observeCanaryLocked(baseline, canary, now)
}

func (r *ControlPlaneReconciler) observeCanaryLocked(baseline, canary TrafficMetrics, now time.Time) (RolloutStatus, error) {
	if now.IsZero() || r.rollout.precedesLatestTransition(now) {
		return r.rollout, ErrInvalidTransition
	}
	if r.rollout.Stage != RolloutStageCanaryRunning {
		return r.rollout, ErrInvalidTransition
	}
	if r.thresholds.MinSamples == 0 {
		return r.rollout, ErrInvalidThresholds
	}

	if canary.TotalRequests > 0 {
		baseErr := baseline.ErrorRateBPS()
		canErr := canary.ErrorRateBPS()
		if canErr > baseErr && (canErr-baseErr) > r.thresholds.MaxErrorRateIncreaseBPS {
			r.rejectedVersions[r.rollout.CandidateVersion] = true
			r.rollout.Stage = RolloutStageRolledBack
			r.rollout.ActiveVersion = r.rollout.LastGoodVersion
			r.rollout.RollbackCause = fmt.Sprintf("error_jump: baseline=%dbps canary=%dbps max_delta=%dbps", baseErr, canErr, r.thresholds.MaxErrorRateIncreaseBPS)
			r.rollout.RolledBackAt = now.UTC()
			r.revision++
			return r.rollout, nil
		}

		baseDeny := baseline.DenialRateBPS()
		canDeny := canary.DenialRateBPS()
		if canDeny > baseDeny && (canDeny-baseDeny) > r.thresholds.MaxDenialRateIncreaseBPS {
			r.rejectedVersions[r.rollout.CandidateVersion] = true
			r.rollout.Stage = RolloutStageRolledBack
			r.rollout.ActiveVersion = r.rollout.LastGoodVersion
			r.rollout.RollbackCause = fmt.Sprintf("denial_jump: baseline=%dbps canary=%dbps max_delta=%dbps", baseDeny, canDeny, r.thresholds.MaxDenialRateIncreaseBPS)
			r.rollout.RolledBackAt = now.UTC()
			r.revision++
			return r.rollout, nil
		}
	}

	if canary.TotalRequests >= r.thresholds.MinSamples {
		r.rollout.Stage = RolloutStageCanaryPassed
	}
	return r.rollout, nil
}

// PublishPolicy publishes the candidate bundle ONLY if the canary passed (POL-141).
//
// `now` MUST NOT precede the latest recorded transition (PublishedAt or
// RolledBackAt); an equal timestamp is accepted. Without the RolledBackAt bound a
// post-rollback publish could carry a time earlier than the rollback it
// supersedes, and because publishing clears RolledBackAt that inverted ordering
// would be silently erased from the audit timeline (CA-M9.2).
func (r *ControlPlaneReconciler) PublishPolicy(now time.Time) (RolloutStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.rollout.Stage != RolloutStageCanaryPassed {
		return r.rollout, ErrCanaryNotPassed
	}
	if now.IsZero() || r.rollout.precedesLatestTransition(now) {
		return r.rollout, ErrInvalidTransition
	}
	r.rollout.Stage = RolloutStagePublished
	r.rollout.ActiveVersion = r.rollout.CandidateVersion
	r.rollout.PublishedAt = now.UTC()
	r.rollout.RolledBackAt = time.Time{}
	r.revision++
	return r.rollout, nil
}

// RegisterEngines seeds the set of Engines whose convergence is tracked (POL-142).
func (r *ControlPlaneReconciler) RegisterEngines(engines map[string]uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, ver := range engines {
		if id == "" {
			continue
		}
		r.registeredEngines[id] = true
		r.engineVersions[id] = ver
	}
}

// ReportEngineVersion records the latest policy version reported by an enrolled
// Engine, refusing unregistered engine IDs (POL-142, CC-SWARM-015). Versions
// above highestPolicyVersion are still recorded so CheckConvergence flags the
// engine as AheadEngines / non-converged rather than masking drift.
func (r *ControlPlaneReconciler) ReportEngineVersion(engineID string, version uint64) {
	if engineID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.registeredEngines[engineID] {
		return
	}
	r.engineVersions[engineID] = version
}

// CheckConvergence checks whether all registered Engines have reached the
// active published (or rolled-back) policy version within rolloutWindow as of `now` (POL-142, CC-SWARM-015).
//
// An engine that is still lagging behind ActiveVersion (or running an unexpected version)
// is evaluated against PublishedAt (preserving alerts across rollbacks), while canary
// engines rolling back solely from the rolled-back CandidateVersion receive a full
// rolloutWindow grace period measured from RolledBackAt.
func (r *ControlPlaneReconciler) CheckConvergence(now time.Time) ConvergenceResult {
	r.mu.RLock()
	defer r.mu.RUnlock()

	pubAlert := !r.rollout.PublishedAt.IsZero() && now.Sub(r.rollout.PublishedAt) > r.rolloutWindow
	rbAlert := !r.rollout.RolledBackAt.IsZero() && now.Sub(r.rollout.RolledBackAt) > r.rolloutWindow
	if len(r.engineVersions) == 0 {
		return ConvergenceResult{
			Converged:      false,
			AlertTriggered: pubAlert || rbAlert,
		}
	}

	target := r.rollout.ActiveVersion
	inFlightCanary := r.rollout.Stage == RolloutStageCanaryRunning || r.rollout.Stage == RolloutStageCanaryPassed
	var lagging []string
	var ahead []string
	onlyRolledBackCanary := r.rollout.Stage == RolloutStageRolledBack && !r.rollout.RolledBackAt.IsZero() && r.rollout.CandidateVersion > target
	for id, ver := range r.engineVersions {
		if inFlightCanary && (ver == target || ver == r.rollout.CandidateVersion) {
			continue
		}
		if ver != target {
			lagging = append(lagging, id)
			if ver > target {
				ahead = append(ahead, id)
			}
			if ver != r.rollout.CandidateVersion {
				onlyRolledBackCanary = false
			}
		}
	}
	sort.Strings(lagging)
	sort.Strings(ahead)
	if len(lagging) == 0 {
		return ConvergenceResult{Converged: true}
	}

	alert := pubAlert || rbAlert
	if onlyRolledBackCanary {
		alert = rbAlert
	}
	return ConvergenceResult{
		Converged:      false,
		AlertTriggered: alert,
		LaggingEngines: lagging,
		AheadEngines:   ahead,
	}
}

// Snapshot returns the zero value (no digest or routes) on refusal. Governed
// publishers should use SnapshotForPublication to distinguish an error from
// an authorized withdrawal and retain their last accepted configuration.
func (r *ControlPlaneReconciler) Snapshot() XdsClusterSnapshot {
	snap, _ := r.SnapshotForPublication()
	return snap
}

// SnapshotForPublication also gates redistribution of previously admitted
// routes. Check all scopes against one view and review each backend once.
// During a withdrawal, omit routes with unavailable authority. A change
// to the published set advances the revision without evicting those routes.
func (r *ControlPlaneReconciler) SnapshotForPublication() (XdsClusterSnapshot, error) {
	if r.discovery == nil || r.discovery.reviews == nil {
		r.mu.RLock()
		defer r.mu.RUnlock()
		return r.snapshotLocked(), nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	snap := r.snapshotLocked()
	owners := make(map[string]string)
	var targets []promotionTarget
	for _, route := range snap.Routes {
		backend := stringsTrimPrefixCluster(route.BackendCluster)
		owner := r.registryBackendOwner[backend]
		if _, ok := owners[backend]; !ok {
			owners[backend] = owner
			targets = append(targets, promotionTarget{owner, backend})
		}
		if route.Namespace != owner {
			targets = append(targets, promotionTarget{route.Namespace, backend})
		}
	}
	guard := r.discovery.reviews
	// Reading a snapshot does not acknowledge it at the proxy. Keep the
	// same revision eligible for retries even after a fully authorized read.
	retrying := guard.withdrawalDigest != "" && guard.withdrawalRevision == snap.Revision
	if !guard.pendingWithdrawal && !retrying {
		if err := r.checkAuthorityLocked(r.registryDigest, targets, owners, nil); err != nil {
			return XdsClusterSnapshot{}, err
		}
		return snap, nil
	}

	// A stale tenant must neither keep another tenant's revoked route live
	// nor receive traffic itself. One invalid global view excludes all routes.
	omitted := make(map[promotionTarget]bool)
	if err := r.checkAuthorityLocked(r.registryDigest, targets, owners, omitted); err != nil {
		snap.Routes = snap.Routes[:0]
	} else {
		allowed := snap.Routes[:0]
		for _, route := range snap.Routes {
			backend := stringsTrimPrefixCluster(route.BackendCluster)
			if !omitted[promotionTarget{owners[backend], backend}] && !omitted[promotionTarget{route.Namespace, backend}] {
				allowed = append(allowed, route)
			}
		}
		snap.Routes = allowed
	}
	guard.pendingWithdrawal = len(snap.Routes) != len(r.routes)
	if guard.pendingWithdrawal {
		snap.Routes = snap.Routes[:len(snap.Routes):len(snap.Routes)]
		snap.seal()
	}
	// A change in live evidence alone can change a withdrawal's projection.
	// Identical retries keep their digest and revision.
	if retrying && guard.withdrawalDigest != snap.DigestSHA256 {
		r.revision++
		snap.Revision = r.revision
		snap.seal()
	}
	guard.withdrawalRevision, guard.withdrawalDigest = snap.Revision, snap.DigestSHA256
	return snap, nil
}

// Sort longest-prefix-first so earlier namespaces cannot shadow more
// specific routes in Envoy first-match evaluation (CC-SWARM-016).
func (r *ControlPlaneReconciler) snapshotLocked() XdsClusterSnapshot {
	routes := make([]EnvoyXdsRoute, 0, len(r.routes))
	for _, rt := range r.routes {
		routes = append(routes, cloneEnvoyXdsRoute(rt))
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Host != routes[j].Host {
			return routes[i].Host < routes[j].Host
		}
		li := len(normalizePathPrefix(routes[i].PathPrefix))
		lj := len(normalizePathPrefix(routes[j].PathPrefix))
		if li != lj {
			return li > lj
		}
		if routes[i].PathPrefix != routes[j].PathPrefix {
			return routes[i].PathPrefix < routes[j].PathPrefix
		}
		if routes[i].Namespace != routes[j].Namespace {
			return routes[i].Namespace < routes[j].Namespace
		}
		return routes[i].Name < routes[j].Name
	})

	snap := XdsClusterSnapshot{
		Revision:        r.revision,
		RegistryVersion: r.registryVersion,
		PolicyVersion:   r.rollout.ActiveVersion,
		Routes:          routes,
	}
	snap.seal()
	return snap
}

// Deterministic digest over the actual emitted routes and metadata.
func (snap *XdsClusterSnapshot) seal() {
	snap.DigestSHA256 = ""
	raw, _ := json.Marshal(snap)
	sum := sha256.Sum256(raw)
	snap.DigestSHA256 = hex.EncodeToString(sum[:])
}

func cloneEnvoyXdsRoute(rt EnvoyXdsRoute) EnvoyXdsRoute {
	if rt.RequestHeadersToRemove != nil {
		cp := make([]string, len(rt.RequestHeadersToRemove))
		copy(cp, rt.RequestHeadersToRemove)
		rt.RequestHeadersToRemove = cp
	}
	if rt.RequestHeaderPrefixesToRemove != nil {
		cp := make([]string, len(rt.RequestHeaderPrefixesToRemove))
		copy(cp, rt.RequestHeaderPrefixesToRemove)
		rt.RequestHeaderPrefixesToRemove = cp
	}
	return rt
}

func stringsTrimPrefixCluster(cluster string) string {
	const prefix = "tatarus_"
	if len(cluster) >= len(prefix) && cluster[:len(prefix)] == prefix {
		return cluster[len(prefix):]
	}
	return cluster
}

func normalizePathPrefix(p string) string {
	if p == "/" {
		return "/"
	}
	return strings.TrimRight(p, "/")
}

func pathPrefixesOverlap(a, b string) bool {
	na := normalizePathPrefix(a)
	nb := normalizePathPrefix(b)
	if na == nb || na == "/" || nb == "/" {
		return true
	}
	return strings.HasPrefix(na, nb+"/") || strings.HasPrefix(nb, na+"/")
}

// Intentionally kept local rather than importing controller/internal/ed25519util:
// tools/ci/check_go_differential.py forbids controller/pkg/** from importing
// differential packages under controller/internal/**.
var smallOrderEd25519Reconcile = [7][ed25519.PublicKeySize]byte{
	{0x00},
	{0x01},
	{
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	},
	{
		0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
	},
	{
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{
		0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{
		0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
}

// ed25519FieldPrimeReconcile is 2^255 - 19 in little-endian RFC 8032 encoding.
var ed25519FieldPrimeReconcile = [ed25519.PublicKeySize]byte{
	0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
}

func isCanonicalEd25519(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	var masked [ed25519.PublicKeySize]byte
	copy(masked[:], pub)
	masked[ed25519.PublicKeySize-1] &= 0x7f
	for i := ed25519.PublicKeySize - 1; i >= 0; i-- {
		if masked[i] < ed25519FieldPrimeReconcile[i] {
			return true
		}
		if masked[i] > ed25519FieldPrimeReconcile[i] {
			return false
		}
	}
	return false
}

func isSmallOrderEd25519(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return true
	}
	var masked [ed25519.PublicKeySize]byte
	copy(masked[:], pub)
	masked[31] &= 0x7f
	for _, weak := range smallOrderEd25519Reconcile {
		if masked == weak {
			return true
		}
	}
	return false
}

func dssePAE(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("DSSEv1 ")
	buf.WriteString(strconv.Itoa(len(payloadType)))
	buf.WriteByte(' ')
	buf.WriteString(payloadType)
	buf.WriteByte(' ')
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteByte(' ')
	buf.Write(payload)
	return buf.Bytes()
}

func verifyRegistrySnapshotDSSE(snap *RegistrySnapshot, reviewers map[string]trustedReviewer, material *registryMaterial) (int, error) {
	if len(reviewers) < MinRegistryReviewers {
		return 0, ErrInsufficientReviewers
	}
	if len(snap.DSSEEnvelopeJSON) == 0 || len(snap.DSSEEnvelopeJSON) > maxRegistryEnvelopeBytes {
		return 0, ErrInvalidSnapshotSignature
	}
	env, err := parseStrictDSSEEnvelope(snap.DSSEEnvelopeJSON)
	if err != nil {
		return 0, err
	}
	if env.PayloadType != RegistryBundlePayloadType || len(env.Signatures) < MinRegistryReviewers || len(env.Signatures) > maxRegistrySignatures {
		return 0, ErrInvalidSnapshotSignature
	}
	if !isCanonicalSHA256Hex(snap.PayloadDigestHex) {
		return 0, fmt.Errorf("%w: non-canonical payload digest", ErrInvalidSnapshotSignature)
	}
	if snap.ParentDigestHex != "" && !isCanonicalSHA256Hex(snap.ParentDigestHex) {
		return 0, fmt.Errorf("%w: non-canonical parent digest", ErrInvalidSnapshotSignature)
	}
	payloadBytes, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil || base64.StdEncoding.EncodeToString(payloadBytes) != env.Payload {
		return 0, fmt.Errorf("%w: invalid base64 payload", ErrInvalidSnapshotSignature)
	}
	if len(payloadBytes) > maxRegistryPayloadBytes {
		return 0, fmt.Errorf("%w: decoded payload exceeds %d bytes", ErrInvalidSnapshotSignature, maxRegistryPayloadBytes)
	}
	sum := sha256.Sum256(payloadBytes)
	computedDigest := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(computedDigest), []byte(snap.PayloadDigestHex)) != 1 {
		return 0, fmt.Errorf("%w: payload digest mismatch", ErrInvalidSnapshotSignature)
	}

	pae := dssePAE(env.PayloadType, payloadBytes)
	verifiedKeyIDs := make(map[string]bool, len(env.Signatures))
	verifiedPersons := make(map[string]bool, len(env.Signatures))
	for _, s := range env.Signatures {
		rev, ok := reviewers[s.KeyID]
		if !ok || verifiedKeyIDs[s.KeyID] || verifiedPersons[rev.personID] {
			continue
		}
		if len(s.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
			continue
		}
		sigBytes, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sigBytes) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sigBytes) != s.Sig {
			continue
		}
		if ed25519.Verify(rev.publicKey, pae, sigBytes) {
			verifiedKeyIDs[s.KeyID] = true
			verifiedPersons[rev.personID] = true
		}
	}
	if len(verifiedPersons) < MinRegistryReviewers {
		return len(verifiedPersons), ErrInsufficientReviewers
	}

	signed, err := parseStrictRegistryPayload(payloadBytes)
	if err != nil {
		return 0, err
	}
	if signed.Version != snap.Version || len(signed.Backends) != len(snap.Backends) {
		return 0, fmt.Errorf("%w: snapshot fields disagree with signed DSSE payload", ErrInvalidSnapshotSignature)
	}
	for i := range signed.Backends {
		if signed.Backends[i] != snap.Backends[i] {
			return 0, fmt.Errorf("%w: backend list disagrees with signed DSSE payload", ErrInvalidSnapshotSignature)
		}
	}
	if len(signed.BackendNamespaces) != len(snap.BackendNamespaces) {
		return 0, fmt.Errorf("%w: backend namespace map disagrees with signed DSSE payload", ErrInvalidSnapshotSignature)
	}
	for k, v := range signed.BackendNamespaces {
		got, ok := snap.BackendNamespaces[k]
		if !ok || got != v {
			return 0, fmt.Errorf("%w: backend namespace mapping for %q disagrees with signed DSSE payload", ErrInvalidSnapshotSignature, k)
		}
	}
	*material = signed.material
	return len(verifiedPersons), nil
}
