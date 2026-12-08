package reconcile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	// MinRegistryReviewers is the mandatory two-person quorum on signed Registry
	// snapshots verified upstream before control-plane reconciliation (RMP-051).
	MinRegistryReviewers = 2
	bpsScale             = 10000
)

var (
	// ErrInsufficientReviewers is returned when a Registry snapshot carries fewer
	// than two verified distinct reviewers.
	ErrInsufficientReviewers = errors.New("reconcile: registry snapshot requires at least 2 distinct verified reviewers")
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

// RegistrySnapshot represents a verified Registry state handed to the Go
// control plane after cryptographic verification (Go never signs; ADR-M001).
type RegistrySnapshot struct {
	Version               uint64
	PayloadDigestHex      string
	VerifiedReviewerCount int
	Backends              []string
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
}

// ConvergenceResult reports whether all Engines have converged within the
// rollout window (POL-142).
type ConvergenceResult struct {
	Converged      bool
	AlertTriggered bool
	LaggingEngines []string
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

	routes   map[string]EnvoyXdsRoute // key: namespace/name
	revision uint64

	rollout              RolloutStatus
	thresholds           CanaryThresholds
	rolloutWindow        time.Duration
	highestPolicyVersion uint64
	rejectedVersions     map[uint64]bool
	engineVersions       map[string]uint64
}

// NewControlPlaneReconciler creates an initialized reconciler with no active
// backends or routes (fail-closed empty state).
func NewControlPlaneReconciler(rolloutWindow time.Duration) *ControlPlaneReconciler {
	return &ControlPlaneReconciler{
		backends:         make(map[string]BackendStatus),
		routes:           make(map[string]EnvoyXdsRoute),
		rolloutWindow:    rolloutWindow,
		rejectedVersions: make(map[uint64]bool),
		engineVersions:   make(map[string]uint64),
		rollout: RolloutStatus{
			Stage: RolloutStageIdle,
		},
	}
}

// ApplyRegistrySnapshot reconciles a verified Registry snapshot (RMP-051).
// Requires at least 2 verified reviewers and monotonic version progression.
// Any existing route whose backend was removed is evicted automatically.
func (r *ControlPlaneReconciler) ApplyRegistrySnapshot(snap RegistrySnapshot) error {
	if snap.VerifiedReviewerCount < MinRegistryReviewers {
		return ErrInsufficientReviewers
	}
	if snap.Version == 0 || snap.PayloadDigestHex == "" {
		return ErrRollbackRefused
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if snap.Version < r.registryVersion {
		return fmt.Errorf("%w: presented %d < active %d", ErrRollbackRefused, snap.Version, r.registryVersion)
	}
	if snap.Version == r.registryVersion && r.registryDigest != "" && snap.PayloadDigestHex != r.registryDigest {
		return fmt.Errorf("%w: conflicting digest at version %d", ErrRollbackRefused, snap.Version)
	}
	// Idempotent replay of exact same version & digest.
	if snap.Version == r.registryVersion && snap.PayloadDigestHex == r.registryDigest {
		return nil
	}

	nextBackends := make(map[string]BackendStatus, len(snap.Backends))
	for _, b := range snap.Backends {
		if !isSafeLabel(b) {
			return fmt.Errorf("reconcile: invalid backend name %q", b)
		}
		// Preserve existing quarantine status if backend was already quarantined.
		if prev, exists := r.backends[b]; exists && prev == BackendQuarantined {
			nextBackends[b] = BackendQuarantined
		} else {
			nextBackends[b] = BackendActive
		}
	}

	r.registryVersion = snap.Version
	r.registryDigest = snap.PayloadDigestHex
	r.backends = nextBackends

	// Evict any route targeting a backend no longer active.
	for key, rt := range r.routes {
		backend := stringsTrimPrefixCluster(rt.BackendCluster)
		if r.backends[backend] != BackendActive {
			delete(r.routes, key)
		}
	}
	r.revision++
	return nil
}

// QuarantineBackend marks a drifted or compromised backend as quarantined and
// removes all active routes pointing at it from the xDS snapshot (RMP-051).
func (r *ControlPlaneReconciler) QuarantineBackend(backendName string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.backends[backendName]; !exists {
		return
	}
	r.backends[backendName] = BackendQuarantined
	for key, rt := range r.routes {
		if stringsTrimPrefixCluster(rt.BackendCluster) == backendName {
			delete(r.routes, key)
		}
	}
	r.revision++
}

// ReconcileRoute validates a RouteSpec against all Envoy fail-closed rules
// (MODE-074, MODE-079..083, MODE-087) and active Registry backends (RMP-051),
// rejecting cross-namespace (Host, PathPrefix) collisions before updating the xDS snapshot.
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

	key := emitted.Namespace + "/" + emitted.Name
	for existingKey, existing := range r.routes {
		if existingKey != key && existing.Host == emitted.Host && existing.PathPrefix == emitted.PathPrefix {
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
	r.mu.Lock()
	defer r.mu.Unlock()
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
	r.revision++
	return nil
}

// ObserveCanary evaluates canary telemetry against baseline metrics (POL-135).
// Any denial or error rate jump triggers automatic rollback to LastGoodVersion
// with no operator action required, preserving PublishedAt and banning reuse
// of the rejected candidate version.
func (r *ControlPlaneReconciler) ObserveCanary(baseline, canary TrafficMetrics) (RolloutStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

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

// ReportEngineVersion records the latest policy version reported by an Engine (POL-142).
func (r *ControlPlaneReconciler) ReportEngineVersion(engineID string, version uint64) {
	if engineID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.engineVersions[engineID] = version
}

// CheckConvergence checks whether all registered Engines have reached the
// active published policy version within rolloutWindow as of `now` (POL-142).
func (r *ControlPlaneReconciler) CheckConvergence(now time.Time) ConvergenceResult {
	r.mu.RLock()
	defer r.mu.RUnlock()

	alert := !r.rollout.PublishedAt.IsZero() && now.Sub(r.rollout.PublishedAt) > r.rolloutWindow
	if len(r.engineVersions) == 0 {
		return ConvergenceResult{
			Converged:      false,
			AlertTriggered: alert,
		}
	}

	target := r.rollout.ActiveVersion
	var lagging []string
	for id, ver := range r.engineVersions {
		if ver != target {
			lagging = append(lagging, id)
		}
	}
	sort.Strings(lagging)
	if len(lagging) == 0 {
		return ConvergenceResult{Converged: true}
	}

	return ConvergenceResult{
		Converged:      false,
		AlertTriggered: alert,
		LaggingEngines: lagging,
	}
}

// Snapshot returns a deterministic, sorted xDS cluster snapshot for distribution.
func (r *ControlPlaneReconciler) Snapshot() XdsClusterSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()

	keys := make([]string, 0, len(r.routes))
	for k := range r.routes {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	routes := make([]EnvoyXdsRoute, 0, len(keys))
	for _, k := range keys {
		routes = append(routes, cloneEnvoyXdsRoute(r.routes[k]))
	}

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
