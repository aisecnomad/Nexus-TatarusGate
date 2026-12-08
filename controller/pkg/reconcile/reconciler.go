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
	// MinRegistryReviewers is the mandatory two-person quorum on cryptographically
	// verified DSSE Registry snapshots (RMP-051, F102-1).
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
	// than the currently active version, breaks hash-chain continuity, or
	// presents a conflicting digest (F102-2).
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
	Version       uint64   `json:"version"`
	PrevDigestHex string   `json:"prev_digest_hex,omitempty"`
	Backends      []string `json:"backends"`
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

	rollout        RolloutStatus
	thresholds     CanaryThresholds
	rolloutWindow  time.Duration
	engineVersions map[string]uint64

	// Tunable control rollout lifecycle controller (M-140-1, RMP-002, RMP-003).
	tunables *rollout.Controller
}

// NewControlPlaneReconciler creates an initialized reconciler with no active
// backends or routes (fail-closed empty state) and a monotonic rollout.Controller
// anchored at the current UTC time.
func NewControlPlaneReconciler(rolloutWindow time.Duration) *ControlPlaneReconciler {
	ctrl, err := rollout.NewController(time.Now().UTC())
	if err != nil {
		panic(fmt.Sprintf("reconcile: failed to initialize system rollout controller: %v", err))
	}
	return newReconciler(rolloutWindow, ctrl)
}

// NewControlPlaneReconcilerAt creates an initialized reconciler with a
// rollout.Controller anchored at explicit UTC time now for deterministic
// verification (M-140-1, M-140-2).
func NewControlPlaneReconcilerAt(rolloutWindow time.Duration, now time.Time) (*ControlPlaneReconciler, error) {
	ctrl, err := rollout.NewController(now)
	if err != nil {
		return nil, err
	}
	return newReconciler(rolloutWindow, ctrl), nil
}

func newReconciler(rolloutWindow time.Duration, ctrl *rollout.Controller) *ControlPlaneReconciler {
	return &ControlPlaneReconciler{
		backends:       make(map[string]BackendStatus),
		routes:         make(map[string]EnvoyXdsRoute),
		rolloutWindow:  rolloutWindow,
		engineVersions: make(map[string]uint64),
		rollout: RolloutStatus{
			Stage: RolloutStageIdle,
		},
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
	spec, err := rollout.ParseControlSpecStrictly(rawSpec)
	if err != nil {
		return rollout.ControlSpec{}, err
	}
	auditPeriod := time.Duration(spec.AuditPeriodDays) * 24 * time.Hour
	if err := r.tunables.RegisterTunable(spec.ID, auditPeriod, spec.RollbackTarget, now); err != nil {
		return rollout.ControlSpec{}, err
	}
	return spec, nil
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

// ApplySignedRegistrySnapshot cryptographically verifies a DSSE-signed Registry
// snapshot envelope against roots requiring at least MinRegistryReviewers (2)
// distinct authorized RoleRegistryReviewer signers (F102-1), strictly parses
// the payload, verifies hash-chain continuity against the active digest
// (F102-2), and reconciles active backends (evicting removed/quarantined routes).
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
		// Idempotent replay of exact same verified version & digest.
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
			return nil, fmt.Errorf("reconcile: invalid backend name %q", b)
		}
		if prev, exists := r.backends[b]; exists && prev == BackendQuarantined {
			nextBackends[b] = BackendQuarantined
		} else {
			nextBackends[b] = BackendActive
		}
	}

	r.registryVersion = snap.Version
	r.registryDigest = digestHex
	r.backends = nextBackends

	// Evict any route targeting a backend no longer active.
	for key, rt := range r.routes {
		backend := stringsTrimPrefixCluster(rt.BackendCluster)
		if r.backends[backend] != BackendActive {
			delete(r.routes, key)
		}
	}
	r.revision++
	return reviewers, nil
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
	seenExact := make(map[string]struct{}, 3)
	seenLower := make(map[string]struct{}, 3)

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
		default:
			return RegistrySnapshotPayload{}, fmt.Errorf("%w: unknown field %q", ErrInvalidSnapshotPayload, key)
		}
	}

	endObj, err := dec.Token()
	if err != nil || endObj != json.Delim('}') {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: expected '}'", ErrInvalidSnapshotPayload)
	}
	if trailing, err := dec.Token(); err != io.EOF {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: trailing token %v", ErrInvalidSnapshotPayload, trailing)
	}
	if _, hasVer := seenExact["version"]; !hasVer {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: missing version", ErrInvalidSnapshotPayload)
	}
	if _, hasBackends := seenExact["backends"]; !hasBackends {
		return RegistrySnapshotPayload{}, fmt.Errorf("%w: missing backends", ErrInvalidSnapshotPayload)
	}
	return out, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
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
// (MODE-079..083, MODE-087, TG-AUD-002), active Registry backends (RMP-051),
// and cross-namespace (Host, PathPrefix) uniqueness, updating the xDS snapshot
// on success and returning a deep copy.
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
	// Enforce unique (Host, PathPrefix) ownership across namespaces/routes.
	for existingKey, existing := range r.routes {
		if existingKey != key && existing.Host == emitted.Host && existing.PathPrefix == emitted.PathPrefix {
			return nil, []AdmissionViolation{
				{
					Requirement: "RMP-051",
					Field:       "host/path_prefix",
					Message:     fmt.Sprintf("route (%s, %s) already owned by %s", emitted.Host, emitted.PathPrefix, existingKey),
				},
			}
		}
	}

	r.routes[key] = cloneEnvoyRoute(*emitted)
	r.revision++
	cp := cloneEnvoyRoute(*emitted)
	return &cp, nil
}

// BeginPolicyRollout starts a staged rollout of candidateVersion replacing
// the currently active version (POL-135, POL-141, F102-4, F102-5).
// Refuses invalid thresholds, non-increasing versions, and abandoning an
// active in-flight rollout.
func (r *ControlPlaneReconciler) BeginPolicyRollout(candidateVersion uint64, thresholds CanaryThresholds) error {
	if err := thresholds.Validate(); err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// F102-5: Do not silently abandon an active in-flight rollout.
	switch r.rollout.Stage {
	case RolloutStageIdle, RolloutStagePublished, RolloutStageRolledBack:
	default:
		return fmt.Errorf("%w: rollout for candidate %d already in stage %s", ErrInvalidTransition, r.rollout.CandidateVersion, r.rollout.Stage)
	}

	if candidateVersion == 0 || candidateVersion <= r.rollout.ActiveVersion {
		return fmt.Errorf("%w: candidate %d <= active %d", ErrRollbackRefused, candidateVersion, r.rollout.ActiveVersion)
	}
	r.thresholds = thresholds
	r.rollout = RolloutStatus{
		Stage:            RolloutStageDraft,
		LastGoodVersion:  r.rollout.ActiveVersion,
		CandidateVersion: candidateVersion,
		ActiveVersion:    r.rollout.ActiveVersion,
		PublishedAt:      r.rollout.PublishedAt, // Preserve active publication timestamp (F102-5).
	}
	return nil
}

// AbortPolicyRollout explicitly aborts an in-flight rollout before publication,
// returning the state machine to RolloutStageRolledBack while preserving the
// active version and its PublishedAt timestamp (F102-5).
func (r *ControlPlaneReconciler) AbortPolicyRollout(reason string) error {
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
	r.rollout.Stage = RolloutStageRolledBack
	r.rollout.ActiveVersion = r.rollout.LastGoodVersion
	r.rollout.RollbackCause = reason
	r.revision++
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

// ObserveCanary evaluates canary telemetry against baseline metrics (POL-135).
// Any denial or error rate jump triggers automatic rollback to LastGoodVersion
// with no operator action required.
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
			r.rollout.Stage = RolloutStageRolledBack
			r.rollout.ActiveVersion = r.rollout.LastGoodVersion
			r.rollout.RollbackCause = fmt.Sprintf("error_jump: baseline=%dbps canary=%dbps max_delta=%dbps", baseErr, canErr, r.thresholds.MaxErrorRateIncreaseBPS)
			r.revision++
			return r.rollout, nil
		}

		baseDeny := baseline.DenialRateBPS()
		canDeny := canary.DenialRateBPS()
		if canDeny > baseDeny && (canDeny-baseDeny) > r.thresholds.MaxDenialRateIncreaseBPS {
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
		r.engineVersions[id] = ver
	}
}

// ReportEngineVersion records the latest policy version reported by an Engine (POL-142).
func (r *ControlPlaneReconciler) ReportEngineVersion(engineID string, version uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.engineVersions[engineID] = version
}

// CheckConvergence checks whether all registered Engines have reached the
// exact active published policy version within rolloutWindow as of `now` (POL-142).
// Refuses to claim convergence when target > 0 and no engines are registered,
// and flags any engine whose version differs (ver != target).
func (r *ControlPlaneReconciler) CheckConvergence(now time.Time) ConvergenceResult {
	r.mu.RLock()
	defer r.mu.RUnlock()

	target := r.rollout.ActiveVersion
	alert := !r.rollout.PublishedAt.IsZero() && now.Sub(r.rollout.PublishedAt) > r.rolloutWindow
	if target > 0 && len(r.engineVersions) == 0 {
		return ConvergenceResult{
			Converged:      false,
			AlertTriggered: alert,
		}
	}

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

// Snapshot returns a deterministic, sorted, deep-copied xDS cluster snapshot
// for distribution.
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
		routes = append(routes, cloneEnvoyRoute(r.routes[k]))
	}

	snap := XdsClusterSnapshot{
		Revision:        r.revision,
		RegistryVersion: r.registryVersion,
		PolicyVersion:   r.rollout.ActiveVersion,
		Routes:          routes,
	}
	raw, _ := json.Marshal(snap)
	sum := sha256.Sum256(raw)
	snap.DigestSHA256 = hex.EncodeToString(sum[:])
	return snap
}

func stringsTrimPrefixCluster(cluster string) string {
	const prefix = "tatarus_"
	if len(cluster) >= len(prefix) && cluster[:len(prefix)] == prefix {
		return cluster[len(prefix):]
	}
	return cluster
}
