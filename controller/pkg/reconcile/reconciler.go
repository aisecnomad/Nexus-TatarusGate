package reconcile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/rollout"
	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/trust"
)

const (
	// MinRegistryReviewers is the mandatory two-person quorum on signed Registry
	// snapshots verified cryptographically before control-plane reconciliation (RMP-051, F102-1).
	MinRegistryReviewers = 2
	bpsScale             = 10000

	// RegistrySnapshotPayloadType is the pinned DSSE payloadType required for
	// Registry snapshot envelopes accepted by ControlPlaneReconciler.
	RegistrySnapshotPayloadType = "application/vnd.tatarusgate.registry.snapshot.v1+json"

	// GenesisDigestHex is the all-zero previous-digest sentinel permitted on
	// the initial Registry snapshot (F102-2).
	GenesisDigestHex = "0000000000000000000000000000000000000000000000000000000000000000"

	maxRegistryPayloadBytes = 1 << 20 // 1 MiB
	maxRegistryBackends     = 4096
)

var (
	// ErrInsufficientReviewers is returned when a Registry snapshot carries fewer
	// than two cryptographically verified distinct reviewers (F102-1).
	ErrInsufficientReviewers = errors.New("reconcile: registry snapshot requires at least 2 distinct verified reviewers")
	// ErrRollbackRefused is returned when a Registry or policy version is older
	// than the currently active version, reuses a rejected version, breaks
	// hash-chain continuity, or presents a conflicting digest (F102-2).
	ErrRollbackRefused = errors.New("reconcile: version rollback, broken hash chain, or conflicting digest refused")
	// ErrCanaryNotPassed is returned when policy publication is attempted before
	// the canary stage has passed (POL-141).
	ErrCanaryNotPassed = errors.New("reconcile: cannot publish policy bundle before canary passes")
	// ErrInvalidTransition is returned on an invalid rollout state transition
	// (including abandoning an active in-flight rollout; F102-5).
	ErrInvalidTransition = errors.New("reconcile: invalid rollout state transition")
	// ErrInvalidThresholds is returned when CanaryThresholds has MinSamples == 0
	// or BPS bounds exceeding 10000 (F102-4).
	ErrInvalidThresholds = errors.New("reconcile: invalid canary thresholds")
	// ErrInvalidSnapshotPayload is returned when a verified DSSE Registry
	// payload fails strict JSON schema validation.
	ErrInvalidSnapshotPayload = errors.New("reconcile: invalid signed registry snapshot payload")
	// ErrInvalidBackendName is returned when a backend name is not a valid RFC 1123 label.
	ErrInvalidBackendName = errors.New("reconcile: invalid backend name")
	// ErrInvalidHostOrNamespace is returned when binding a host owner or backend grant with invalid labels.
	ErrInvalidHostOrNamespace = errors.New("reconcile: invalid host or namespace")
	// ErrUnknownEngine is returned when ReportEngineVersion receives an empty or unregistered engine ID (CC-SWARM-015).
	ErrUnknownEngine = errors.New("reconcile: unknown or unregistered engine ID")
	// ErrInvalidEngineVersion is returned when ReportEngineVersion reports a version above the highest begun rollout (CC-SWARM-015).
	ErrInvalidEngineVersion = errors.New("reconcile: engine reported version exceeds highest policy version")
)

// BackendStatus represents the reconciled health/drift status of a registered backend.
type BackendStatus string

const (
	// BackendActive means the backend matches its signed Registry pin.
	BackendActive BackendStatus = "active"
	// BackendQuarantined means drift or an incident removed the backend from active routing.
	BackendQuarantined BackendStatus = "quarantined"
)

// RegistrySnapshotPayload is the signed JSON payload carried inside a DSSE
// envelope verified by ApplySignedRegistrySnapshot (F102-1, F102-2).
type RegistrySnapshotPayload struct {
	Version       uint64              `json:"version"`
	PrevDigestHex string              `json:"prev_digest_hex,omitempty"`
	Backends      []string            `json:"backends"`
	BackendGrants map[string][]string `json:"backend_grants,omitempty"`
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
	if num == den {
		return bpsScale
	}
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

// CanaryThresholds defines the automatic rollback thresholds (POL-135, F102-4).
type CanaryThresholds struct {
	MinSamples               uint64
	MaxDenialRateIncreaseBPS uint32
	MaxErrorRateIncreaseBPS  uint32
}

// Validate enforces fail-closed canary threshold invariants (F102-4).
func (t CanaryThresholds) Validate() error {
	if t.MinSamples == 0 {
		return fmt.Errorf("%w: MinSamples must be >= 1", ErrInvalidThresholds)
	}
	if t.MaxDenialRateIncreaseBPS > bpsScale {
		return fmt.Errorf("%w: MaxDenialRateIncreaseBPS %d > %d", ErrInvalidThresholds, t.MaxDenialRateIncreaseBPS, bpsScale)
	}
	if t.MaxErrorRateIncreaseBPS > bpsScale {
		return fmt.Errorf("%w: MaxErrorRateIncreaseBPS %d > %d", ErrInvalidThresholds, t.MaxErrorRateIncreaseBPS, bpsScale)
	}
	return nil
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
// rollout window (POL-142, CC-SWARM-015).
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
type ControlPlaneReconciler struct {
	mu sync.RWMutex

	registryVersion uint64
	registryDigest  string
	backends        map[string]BackendStatus
	// quarantined persists backend drift quarantines across snapshot
	// drop/re-add and pre-registration races until explicitly lifted (CC-SWARM-031).
	quarantined map[string]bool

	// hostOwners pins each lowercased hostname to a single owning namespace
	// (CC-SWARM-016), and backendGrants optionally restricts which namespaces
	// may route to a backend (ReferenceGrant equivalent).
	hostOwners    map[string]string
	backendGrants map[string]map[string]bool

	routes   map[string]EnvoyXdsRoute // key: namespace/name
	revision uint64

	rollout              RolloutStatus
	thresholds           CanaryThresholds
	rolloutWindow        time.Duration
	highestPolicyVersion uint64
	rejectedVersions     map[uint64]bool
	engineVersions       map[string]uint64

	clock rollout.Clock
	// Tunable control rollout lifecycle controller (M-140-1, RMP-002, RMP-003).
	tunables *rollout.Controller
}

func (r *ControlPlaneReconciler) now() time.Time {
	if r.clock != nil {
		return r.clock()
	}
	return time.Now()
}

// NewControlPlaneReconciler creates an initialized reconciler with no active
// backends or routes (fail-closed empty state) and a monotonic rollout.Controller
// anchored at the current UTC time.
func NewControlPlaneReconciler(rolloutWindow time.Duration) *ControlPlaneReconciler {
	ctrl, err := rollout.NewController(time.Now().UTC())
	if err != nil {
		panic(fmt.Sprintf("reconcile: failed to initialize system rollout controller: %v", err))
	}
	return newReconciler(rolloutWindow, ctrl, time.Now)
}

// NewControlPlaneReconcilerAt creates an initialized reconciler with a
// rollout.Controller anchored at explicit UTC time now for deterministic
// verification (M-140-1, M-140-2).
func NewControlPlaneReconcilerAt(rolloutWindow time.Duration, now time.Time) (*ControlPlaneReconciler, error) {
	return NewControlPlaneReconcilerWithClock(rolloutWindow, now, time.Now)
}

// NewControlPlaneReconcilerWithClock creates an initialized reconciler with a
// controllable clock shared across rollout lifecycle and convergence tracking.
func NewControlPlaneReconcilerWithClock(rolloutWindow time.Duration, now time.Time, clock rollout.Clock) (*ControlPlaneReconciler, error) {
	if clock == nil {
		clock = time.Now
	}
	ctrl, err := rollout.NewControllerWithClock(now, clock)
	if err != nil {
		return nil, err
	}
	return newReconciler(rolloutWindow, ctrl, clock), nil
}

func newReconciler(rolloutWindow time.Duration, ctrl *rollout.Controller, clock rollout.Clock) *ControlPlaneReconciler {
	return &ControlPlaneReconciler{
		backends:         make(map[string]BackendStatus),
		quarantined:      make(map[string]bool),
		hostOwners:       make(map[string]string),
		backendGrants:    make(map[string]map[string]bool),
		routes:           make(map[string]EnvoyXdsRoute),
		rolloutWindow:    rolloutWindow,
		rejectedVersions: make(map[uint64]bool),
		engineVersions:   make(map[string]uint64),
		rollout: RolloutStatus{
			Stage: RolloutStageIdle,
		},
		clock:    clock,
		tunables: ctrl,
	}
}

// RolloutController returns the live tunable-control rollout Controller wired
// into this control-plane reconciler (M-140-1, RMP-002, RMP-003).
func (r *ControlPlaneReconciler) RolloutController() *rollout.Controller {
	return r.tunables
}

// RegisterTunableControlFromSpec strictly parses rawSpec and registers the
// tunable control in StageOff on the reconciler's rollout.Controller (M-140-1).
func (r *ControlPlaneReconciler) RegisterTunableControlFromSpec(rawSpec []byte, now time.Time) (rollout.ControlSpec, error) {
	return r.tunables.RegisterFromSpec(rawSpec, now)
}

// EvaluateTunableControl evaluates a control against the reconciler's wired
// rollout.Controller at timestamp now (M-140-1).
func (r *ControlPlaneReconciler) EvaluateTunableControl(
	id string,
	requestID string,
	candidateWouldRefuse bool,
	refuseReason string,
	now time.Time,
) (rollout.EvaluationResult, error) {
	return r.tunables.Evaluate(id, requestID, candidateWouldRefuse, refuseReason, now)
}

// RegistryDigestHex returns the SHA-256 hex digest of the currently active
// signed Registry snapshot payload (empty before genesis).
func (r *ControlPlaneReconciler) RegistryDigestHex() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.registryDigest
}

// BindHostOwner pins a hostname to a single owning namespace so no other
// namespace may admit any route or prefix on that host (CC-SWARM-016).
// Any pre-existing routes on that host from other namespaces are evicted.
func (r *ControlPlaneReconciler) BindHostOwner(host, namespace string) error {
	if !isSafeHost(host) || !isSafeLabel(namespace) {
		return ErrInvalidHostOrNamespace
	}
	lowerHost := strings.ToLower(host)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hostOwners[lowerHost] = namespace
	evicted := false
	for key, rt := range r.routes {
		if rt.Host == lowerHost && rt.Namespace != namespace {
			delete(r.routes, key)
			evicted = true
		}
	}
	if evicted {
		r.revision++
	}
	return nil
}

// GrantBackendToNamespace restricts backendName so only granted namespaces
// may admit routes targeting it (ReferenceGrant equivalent; CC-SWARM-016).
func (r *ControlPlaneReconciler) GrantBackendToNamespace(backendName, namespace string) error {
	if !isSafeLabel(backendName) || !isSafeLabel(namespace) {
		return ErrInvalidHostOrNamespace
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	grants := r.backendGrants[backendName]
	if grants == nil {
		grants = make(map[string]bool)
		r.backendGrants[backendName] = grants
	}
	grants[namespace] = true
	return nil
}

// RevokeBackendFromNamespace removes namespace's grant for backendName and
// evicts any active routes in that namespace targeting backendName.
func (r *ControlPlaneReconciler) RevokeBackendFromNamespace(backendName, namespace string) error {
	if !isSafeLabel(backendName) || !isSafeLabel(namespace) {
		return ErrInvalidHostOrNamespace
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if grants := r.backendGrants[backendName]; grants != nil {
		delete(grants, namespace)
	}
	evicted := false
	for key, rt := range r.routes {
		if rt.Namespace == namespace && stringsTrimPrefixCluster(rt.BackendCluster) == backendName {
			delete(r.routes, key)
			evicted = true
		}
	}
	if evicted {
		r.revision++
	}
	return nil
}

// ApplySignedRegistrySnapshot cryptographically verifies a DSSE-signed Registry
// snapshot envelope against roots requiring at least MinRegistryReviewers (2)
// distinct authorized RoleRegistryReviewer signers (F102-1), strictly parses
// the payload, verifies hash-chain continuity against the active digest
// (F102-2), preserves persistent drift quarantines across snapshot edits
// (CC-SWARM-031), and evicts routes targeting removed or quarantined backends.
func (r *ControlPlaneReconciler) ApplySignedRegistrySnapshot(
	env *trust.Envelope,
	roots *trust.TrustRoots,
	now time.Time,
) ([]string, error) {
	payloadBytes, reviewers, err := roots.VerifyDSSE(
		env,
		RegistrySnapshotPayloadType,
		trust.RoleRegistryReviewer,
		MinRegistryReviewers,
		now,
	)
	if err != nil {
		if errors.Is(err, trust.ErrInsufficientQuorum) {
			return nil, fmt.Errorf("%w: %v", ErrInsufficientReviewers, err)
		}
		return nil, err
	}

	snap, err := parseRegistryPayloadStrictly(payloadBytes)
	if err != nil {
		return nil, err
	}
	if snap.Version == 0 {
		return nil, ErrRollbackRefused
	}

	sum := sha256.Sum256(payloadBytes)
	digestHex := hex.EncodeToString(sum[:])

	r.mu.Lock()
	defer r.mu.Unlock()

	if snap.Version < r.registryVersion {
		return nil, fmt.Errorf("%w: presented %d < active %d", ErrRollbackRefused, snap.Version, r.registryVersion)
	}
	if snap.Version == r.registryVersion && r.registryDigest != "" {
		if digestHex != r.registryDigest {
			return nil, fmt.Errorf("%w: conflicting digest at version %d", ErrRollbackRefused, snap.Version)
		}
		return reviewers, nil
	}

	// F102-2: Enforce hash-chain continuity across snapshot versions.
	if r.registryVersion == 0 {
		if snap.PrevDigestHex != "" && snap.PrevDigestHex != GenesisDigestHex {
			return nil, fmt.Errorf("%w: genesis snapshot must omit prev_digest_hex or use genesis zeros", ErrRollbackRefused)
		}
	} else if snap.PrevDigestHex != r.registryDigest {
		return nil, fmt.Errorf("%w: prev_digest_hex %q does not match active digest %q", ErrRollbackRefused, snap.PrevDigestHex, r.registryDigest)
	}

	nextBackends := make(map[string]BackendStatus, len(snap.Backends))
	for _, b := range snap.Backends {
		if !isSafeLabel(b) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidBackendName, b)
		}
		// CC-SWARM-031: persistent quarantine set survives drop/re-add and pre-registration races.
		if r.quarantined[b] {
			nextBackends[b] = BackendQuarantined
		} else {
			nextBackends[b] = BackendActive
		}
	}

	// Validate any explicit backend_grants shipped in the signed Registry snapshot.
	var nextGrants map[string]map[string]bool
	if len(snap.BackendGrants) > 0 {
		nextGrants = make(map[string]map[string]bool, len(snap.BackendGrants))
		for b, nsList := range snap.BackendGrants {
			if !isSafeLabel(b) {
				return nil, fmt.Errorf("%w: %q", ErrInvalidBackendName, b)
			}
			allowed := make(map[string]bool, len(nsList))
			for _, ns := range nsList {
				if !isSafeLabel(ns) {
					return nil, fmt.Errorf("%w: invalid namespace %q in backend_grants", ErrInvalidHostOrNamespace, ns)
				}
				allowed[ns] = true
			}
			nextGrants[b] = allowed
		}
	}

	r.registryVersion = snap.Version
	r.registryDigest = digestHex
	r.backends = nextBackends
	if nextGrants != nil {
		for b, allowed := range nextGrants {
			r.backendGrants[b] = allowed
		}
	}

	// Evict any route targeting a backend no longer active or no longer granted to its namespace.
	for key, rt := range r.routes {
		backend := stringsTrimPrefixCluster(rt.BackendCluster)
		if r.backends[backend] != BackendActive {
			delete(r.routes, key)
			continue
		}
		if grants := r.backendGrants[backend]; len(grants) > 0 && !grants[rt.Namespace] {
			delete(r.routes, key)
		}
	}
	r.revision++
	return reviewers, nil
}

// QuarantineBackend persistently marks a drifted or compromised backend as
// quarantined (even if it has not yet been introduced by a Registry snapshot)
// and removes all active routes pointing at it from the xDS snapshot
// (RMP-051, CC-SWARM-031). Quarantine survives snapshot drop/re-add until
// explicitly lifted via UnquarantineBackend.
func (r *ControlPlaneReconciler) QuarantineBackend(backendName string) error {
	if !isSafeLabel(backendName) {
		return fmt.Errorf("%w: %q", ErrInvalidBackendName, backendName)
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.quarantined[backendName] = true
	if _, exists := r.backends[backendName]; exists {
		r.backends[backendName] = BackendQuarantined
	}
	for key, rt := range r.routes {
		if stringsTrimPrefixCluster(rt.BackendCluster) == backendName {
			delete(r.routes, key)
		}
	}
	r.revision++
	return nil
}

// UnquarantineBackend explicitly lifts a persistent drift quarantine on
// backendName (CC-SWARM-031). If the backend is present in the active Registry
// snapshot, it returns to BackendActive.
func (r *ControlPlaneReconciler) UnquarantineBackend(backendName string) error {
	if !isSafeLabel(backendName) {
		return fmt.Errorf("%w: %q", ErrInvalidBackendName, backendName)
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	delete(r.quarantined, backendName)
	if _, exists := r.backends[backendName]; exists {
		r.backends[backendName] = BackendActive
	}
	r.revision++
	return nil
}

// IsBackendQuarantined reports whether backendName is currently in the
// persistent quarantine set (CC-SWARM-031).
func (r *ControlPlaneReconciler) IsBackendQuarantined(backendName string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.quarantined[backendName]
}

// ReconcileRoute validates a RouteSpec against all Envoy fail-closed rules
// (MODE-074, MODE-076, MODE-079..083, MODE-087), active Registry backends
// (RMP-051), per-host namespace ownership & backend grants (CC-SWARM-016), and
// segment-aware (Host, PathPrefix) collisions before updating the xDS snapshot.
func (r *ControlPlaneReconciler) ReconcileRoute(spec RouteSpec) (*EnvoyXdsRoute, []AdmissionViolation) {
	r.mu.Lock()
	defer r.mu.Unlock()

	active := make(map[string]bool, len(r.backends))
	for name, status := range r.backends {
		if status == BackendActive && !r.quarantined[name] {
			active[name] = true
		}
	}

	emitted, violations := ValidateAndEmitEnvoyRoute(spec, active)
	if len(violations) > 0 {
		return nil, violations
	}

	// CC-SWARM-016: Enforce backend namespace grants (ReferenceGrant equivalent).
	if grants := r.backendGrants[spec.BackendName]; len(grants) > 0 && !grants[emitted.Namespace] {
		return nil, []AdmissionViolation{{
			Requirement: "RMP-051",
			Field:       "backend_name",
			Message:     fmt.Sprintf("namespace %q is not granted access to backend %q", emitted.Namespace, spec.BackendName),
		}}
	}

	// CC-SWARM-016: Enforce explicit per-host namespace ownership.
	if owner, owned := r.hostOwners[emitted.Host]; owned && owner != emitted.Namespace {
		return nil, []AdmissionViolation{{
			Requirement: "RMP-051",
			Field:       "host",
			Message:     fmt.Sprintf("host %q is owned by namespace %q, refusing route from %q", emitted.Host, owner, emitted.Namespace),
		}}
	}

	key := emitted.Namespace + "/" + emitted.Name
	normPrefix := normalizePathPrefix(emitted.PathPrefix)
	for existingKey, existing := range r.routes {
		if existingKey == key {
			continue
		}
		if existing.Host != emitted.Host {
			continue
		}
		// CC-SWARM-016: Never allow another namespace to claim any prefix (even "/" or shorter) on an occupied host.
		if existing.Namespace != emitted.Namespace {
			return nil, []AdmissionViolation{{
				Requirement: "RMP-051",
				Field:       "host",
				Message:     fmt.Sprintf("host %q is already claimed by namespace %q (%s), refusing cross-namespace route from %q", emitted.Host, existing.Namespace, existingKey, emitted.Namespace),
			}}
		}
		if normalizePathPrefix(existing.PathPrefix) == normPrefix {
			return nil, []AdmissionViolation{{
				Requirement: "RMP-051",
				Field:       "host/path_prefix",
				Message:     fmt.Sprintf("route (%s, %s) collides with existing route %s", emitted.Host, emitted.PathPrefix, existingKey),
			}}
		}
	}

	stored := cloneEnvoyXdsRoute(*emitted)
	r.routes[key] = stored
	r.revision++
	cp := cloneEnvoyXdsRoute(stored)
	return &cp, nil
}

// BeginPolicyRollout starts a staged rollout of candidateVersion replacing
// the currently active version (POL-135, POL-141, F102-4, F102-5).
func (r *ControlPlaneReconciler) BeginPolicyRollout(candidateVersion uint64, thresholds CanaryThresholds) error {
	if err := thresholds.Validate(); err != nil {
		return err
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
// marking CandidateVersion as rejected while preserving ActiveVersion and PublishedAt.
func (r *ControlPlaneReconciler) AbortPolicyRollout(reason string) error {
	return r.AbortPolicyRolloutAt(reason, r.now())
}

// AbortPolicyRolloutAt is AbortPolicyRollout with an explicit UTC rollback timestamp (CC-SWARM-015).
func (r *ControlPlaneReconciler) AbortPolicyRolloutAt(reason string, now time.Time) error {
	if now.IsZero() {
		return ErrInvalidTransition
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch r.rollout.Stage {
	case RolloutStageDraft, RolloutStageShadowEvaluated, RolloutStageCanaryRunning, RolloutStageCanaryPassed:
	default:
		return ErrInvalidTransition
	}
	reason = strings.TrimSpace(reason)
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
// with no operator action required, preserving PublishedAt, recording
// RolledBackAt (CC-SWARM-015), and banning reuse of the rejected candidate version.
func (r *ControlPlaneReconciler) ObserveCanary(baseline, canary TrafficMetrics) (RolloutStatus, error) {
	return r.ObserveCanaryAt(baseline, canary, r.now())
}

// ObserveCanaryAt is ObserveCanary with an explicit timestamp recorded on automatic rollback.
func (r *ControlPlaneReconciler) ObserveCanaryAt(baseline, canary TrafficMetrics, now time.Time) (RolloutStatus, error) {
	if now.IsZero() {
		return RolloutStatus{}, ErrInvalidTransition
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.rollout.Stage != RolloutStageCanaryRunning {
		return r.rollout, ErrInvalidTransition
	}
	if err := r.thresholds.Validate(); err != nil {
		return r.rollout, err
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
func (r *ControlPlaneReconciler) PublishPolicy(now time.Time) (RolloutStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.rollout.Stage != RolloutStageCanaryPassed {
		return r.rollout, ErrCanaryNotPassed
	}
	if now.IsZero() || (!r.rollout.PublishedAt.IsZero() && now.Before(r.rollout.PublishedAt)) {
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
		r.engineVersions[id] = ver
	}
}

// ReportEngineVersion records the latest policy version reported by a
// registered Engine (POL-142, CC-SWARM-015). Unregistered engine IDs and
// versions exceeding the highest begun policy version are rejected.
func (r *ControlPlaneReconciler) ReportEngineVersion(engineID string, version uint64) error {
	if engineID == "" {
		return ErrUnknownEngine
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.engineVersions[engineID]; !exists {
		return fmt.Errorf("%w: %q", ErrUnknownEngine, engineID)
	}
	maxAllowed := r.highestPolicyVersion
	if r.rollout.ActiveVersion > maxAllowed {
		maxAllowed = r.rollout.ActiveVersion
	}
	if version > maxAllowed {
		return fmt.Errorf("%w: reported %d > highest %d", ErrInvalidEngineVersion, version, maxAllowed)
	}
	r.engineVersions[engineID] = version
	return nil
}

// CheckConvergence checks whether all registered Engines have converged to the
// expected active policy version within rolloutWindow as of `now`
// (POL-142, CC-SWARM-015).
//
// In Published and RolledBack stages, any engine running a version strictly
// below ActiveVersion is reported in LaggingEngines and any engine still
// running a newer/rolled-back version strictly above ActiveVersion is reported
// in AheadEngines (and treated as non-converged). During CanaryRunning and
// CanaryPassed, canary engines running CandidateVersion are permitted without
// flagging drift, while any other divergent version is reported.
func (r *ControlPlaneReconciler) CheckConvergence(now time.Time) ConvergenceResult {
	r.mu.RLock()
	defer r.mu.RUnlock()

	publishExpired := !r.rollout.PublishedAt.IsZero() && now.Sub(r.rollout.PublishedAt) > r.rolloutWindow
	rollbackExpired := !r.rollout.RolledBackAt.IsZero() && now.Sub(r.rollout.RolledBackAt) > r.rolloutWindow
	alert := publishExpired || rollbackExpired

	if len(r.engineVersions) == 0 {
		return ConvergenceResult{
			Converged:      false,
			AlertTriggered: alert,
		}
	}

	target := r.rollout.ActiveVersion
	allowCanaryCandidate := (r.rollout.Stage == RolloutStageCanaryRunning || r.rollout.Stage == RolloutStageCanaryPassed) && r.rollout.CandidateVersion > target

	var lagging []string
	var ahead []string
	for id, ver := range r.engineVersions {
		if ver == target {
			continue
		}
		if allowCanaryCandidate && ver == r.rollout.CandidateVersion {
			continue
		}
		if ver < target {
			lagging = append(lagging, id)
		} else {
			ahead = append(ahead, id)
		}
	}
	sort.Strings(lagging)
	sort.Strings(ahead)
	if len(lagging) == 0 && len(ahead) == 0 {
		return ConvergenceResult{Converged: true}
	}

	return ConvergenceResult{
		Converged:      false,
		AlertTriggered: alert,
		LaggingEngines: lagging,
		AheadEngines:   ahead,
	}
}

// Snapshot returns a deterministic, longest-prefix-first sorted, deep-copied
// xDS cluster snapshot for distribution (CC-SWARM-016).
func (r *ControlPlaneReconciler) Snapshot() XdsClusterSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()

	routes := make([]EnvoyXdsRoute, 0, len(r.routes))
	for _, rt := range r.routes {
		routes = append(routes, cloneEnvoyXdsRoute(rt))
	}

	// CC-SWARM-016: Sort by Host ASC, normalized PathPrefix length DESC
	// (longest-prefix-first for Envoy first-match semantics), PathPrefix ASC,
	// Namespace ASC, Name ASC — never letting an attacker's lexicographically
	// smaller namespace precede a more-specific route.
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Host != routes[j].Host {
			return routes[i].Host < routes[j].Host
		}
		pi := normalizePathPrefix(routes[i].PathPrefix)
		pj := normalizePathPrefix(routes[j].PathPrefix)
		if len(pi) != len(pj) {
			return len(pi) > len(pj)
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
	// Deterministic digest over the sorted snapshot metadata for xDS ETag/versioning.
	raw, _ := json.Marshal(snap)
	sum := sha256.Sum256(raw)
	snap.DigestSHA256 = hex.EncodeToString(sum[:])
	return snap
}

func normalizePathPrefix(prefix string) string {
	if prefix == "/" {
		return "/"
	}
	return strings.TrimRight(prefix, "/")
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

func parseRegistryPayloadStrictly(raw []byte) (RegistrySnapshotPayload, error) {
	if len(raw) == 0 || len(raw) > maxRegistryPayloadBytes {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: payload size out of bounds", ErrInvalidSnapshotPayload)
	}
	if !utf8.Valid(raw) {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: invalid UTF-8", ErrInvalidSnapshotPayload)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: expected JSON object", ErrInvalidSnapshotPayload)
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: expected '{'", ErrInvalidSnapshotPayload)
	}

	var out RegistrySnapshotPayload
	seenExact := make(map[string]struct{}, 4)
	seenLower := make(map[string]struct{}, 4)

	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return RegistrySnapshotPayload{}, fmt.Errorf("%w: %v", ErrInvalidSnapshotPayload, err)
		}
		key, ok := ktok.(string)
		if !ok {
			return RegistrySnapshotPayload{}, fmt.Errorf("%w: expected string key", ErrInvalidSnapshotPayload)
		}
		lower := strings.ToLower(key)
		if _, dup := seenExact[key]; dup {
			return RegistrySnapshotPayload{}, fmt.Errorf("%w: duplicate key %q", ErrInvalidSnapshotPayload, key)
		}
		if _, dupCase := seenLower[lower]; dupCase {
			return RegistrySnapshotPayload{}, fmt.Errorf("%w: case-colliding key %q", ErrInvalidSnapshotPayload, key)
		}
		seenExact[key] = struct{}{}
		seenLower[lower] = struct{}{}

		switch key {
		case "version":
			vtok, err := dec.Token()
			if err != nil {
				return RegistrySnapshotPayload{}, fmt.Errorf("%w: %v", ErrInvalidSnapshotPayload, err)
			}
			num, ok := vtok.(json.Number)
			if !ok || strings.ContainsAny(num.String(), ".eE-") {
				return RegistrySnapshotPayload{}, fmt.Errorf("%w: version must be a positive integer", ErrInvalidSnapshotPayload)
			}
			v, err := strconv.ParseUint(num.String(), 10, 64)
			if err != nil {
				return RegistrySnapshotPayload{}, fmt.Errorf("%w: invalid version", ErrInvalidSnapshotPayload)
			}
			out.Version = v
		case "prev_digest_hex":
			vtok, err := dec.Token()
			if err != nil {
				return RegistrySnapshotPayload{}, fmt.Errorf("%w: %v", ErrInvalidSnapshotPayload, err)
			}
			s, ok := vtok.(string)
			if !ok {
				return RegistrySnapshotPayload{}, fmt.Errorf("%w: prev_digest_hex must be a string", ErrInvalidSnapshotPayload)
			}
			if s != "" && !isLowerHex64(s) {
				return RegistrySnapshotPayload{}, fmt.Errorf("%w: prev_digest_hex must be 64 lowercase hex chars", ErrInvalidSnapshotPayload)
			}
			out.PrevDigestHex = s
		case "backends":
			vtok, err := dec.Token()
			if err != nil || vtok != json.Delim('[') {
				return RegistrySnapshotPayload{}, fmt.Errorf("%w: backends must be an array", ErrInvalidSnapshotPayload)
			}
			var backends []string
			for dec.More() {
				if len(backends) >= maxRegistryBackends {
					return RegistrySnapshotPayload{}, fmt.Errorf("%w: too many backends", ErrInvalidSnapshotPayload)
				}
				elem, err := dec.Token()
				if err != nil {
					return RegistrySnapshotPayload{}, fmt.Errorf("%w: %v", ErrInvalidSnapshotPayload, err)
				}
				name, ok := elem.(string)
				if !ok {
					return RegistrySnapshotPayload{}, fmt.Errorf("%w: backend name must be a string", ErrInvalidSnapshotPayload)
				}
				backends = append(backends, name)
			}
			endArr, err := dec.Token()
			if err != nil || endArr != json.Delim(']') {
				return RegistrySnapshotPayload{}, fmt.Errorf("%w: expected ']'", ErrInvalidSnapshotPayload)
			}
			out.Backends = backends
		case "backend_grants":
			vtok, err := dec.Token()
			if err != nil || vtok != json.Delim('{') {
				return RegistrySnapshotPayload{}, fmt.Errorf("%w: backend_grants must be an object", ErrInvalidSnapshotPayload)
			}
			grants := make(map[string][]string)
			seenGrantKeys := make(map[string]struct{})
			for dec.More() {
				if len(grants) >= maxRegistryBackends {
					return RegistrySnapshotPayload{}, fmt.Errorf("%w: too many backend_grants entries", ErrInvalidSnapshotPayload)
				}
				btok, err := dec.Token()
				if err != nil {
					return RegistrySnapshotPayload{}, fmt.Errorf("%w: %v", ErrInvalidSnapshotPayload, err)
				}
				bname, ok := btok.(string)
				if !ok {
					return RegistrySnapshotPayload{}, fmt.Errorf("%w: backend_grants key must be a string", ErrInvalidSnapshotPayload)
				}
				if _, dup := seenGrantKeys[bname]; dup {
					return RegistrySnapshotPayload{}, fmt.Errorf("%w: duplicate backend_grants key %q", ErrInvalidSnapshotPayload, bname)
				}
				seenGrantKeys[bname] = struct{}{}
				arrTok, err := dec.Token()
				if err != nil || arrTok != json.Delim('[') {
					return RegistrySnapshotPayload{}, fmt.Errorf("%w: backend_grants[%q] must be an array", ErrInvalidSnapshotPayload, bname)
				}
				var nsList []string
				for dec.More() {
					ntok, err := dec.Token()
					if err != nil {
						return RegistrySnapshotPayload{}, fmt.Errorf("%w: %v", ErrInvalidSnapshotPayload, err)
					}
					ns, ok := ntok.(string)
					if !ok {
						return RegistrySnapshotPayload{}, fmt.Errorf("%w: namespace in backend_grants must be a string", ErrInvalidSnapshotPayload)
					}
					nsList = append(nsList, ns)
				}
				endGrantArr, err := dec.Token()
				if err != nil || endGrantArr != json.Delim(']') {
					return RegistrySnapshotPayload{}, fmt.Errorf("%w: expected ']' in backend_grants", ErrInvalidSnapshotPayload)
				}
				grants[bname] = nsList
			}
			endGrants, err := dec.Token()
			if err != nil || endGrants != json.Delim('}') {
				return RegistrySnapshotPayload{}, fmt.Errorf("%w: expected '}' for backend_grants", ErrInvalidSnapshotPayload)
			}
			out.BackendGrants = grants
		default:
			return RegistrySnapshotPayload{}, fmt.Errorf("%w: unknown field %q", ErrInvalidSnapshotPayload, key)
		}
	}

	endObj, err := dec.Token()
	if err != nil || endObj != json.Delim('}') {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: expected '}'", ErrInvalidSnapshotPayload)
	}
	if _, err := dec.Token(); err != io.EOF {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: trailing data after JSON object", ErrInvalidSnapshotPayload)
	}
	if _, ok := seenExact["version"]; !ok {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: missing required field \"version\"", ErrInvalidSnapshotPayload)
	}
	if _, ok := seenExact["backends"]; !ok {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: missing required field \"backends\"", ErrInvalidSnapshotPayload)
	}
	return out, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
