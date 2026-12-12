package reconcile

import (
	"math"
	"math/bits"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/rollout"
)

// InventoryBudget is the security-owned error budget for one namespace.
// Refused workloads alone must never trigger rollback.
type InventoryBudget struct {
	MinimumRequests  uint64
	ErrorBasisPoints uint64
}

func (b InventoryBudget) valid() bool {
	return b.MinimumRequests > 0 && b.ErrorBasisPoints > 0 && b.ErrorBasisPoints <= bpsScale
}

func (b InventoryBudget) burned(s rollout.TelemetrySnapshot) bool {
	if s.TotalRequests < b.MinimumRequests {
		return false
	}
	hi, lo := bits.Mul64(s.Errors, bpsScale)
	thresholdHi, thresholdLo := bits.Mul64(s.TotalRequests, b.ErrorBasisPoints)
	return hi > thresholdHi || hi == thresholdHi && lo >= thresholdLo
}

// InventoryMode is the durable, security-owned record for one namespace.
// Start with version one in audit, no rollback budget and the enrollment time.
type InventoryMode struct {
	Version             uint64
	Stage               rollout.Stage
	ChangedAtUnixMillis int64
	Budget              InventoryBudget
}

// InventoryJournal must return the current authoritative record. ChangeInventoryMode
// must atomically compare the entire previous record, install the replacement and
// retain its history. Use a fenced writer. Calls are bounded and non-reentrant.
type InventoryJournal interface {
	WorkloadReviews
	InventoryMode(namespace string) (InventoryMode, error)
	ChangeInventoryMode(namespace string, previous, next InventoryMode) error
}

type inventoryRollout struct {
	journal InventoryJournal
	pinned  map[string]InventoryMode
	// The local clock when this process confirmed the stage. A restart
	// resets the audit interval or the earliest eligible telemetry instant,
	// while keeping the exact enforcement budget.
	started map[string]time.Time
}

// NewStagedReconciler applies the same signed reviews and discovery gates as
// NewGovernedReconciler. Each AuditInventory pin opts its namespace into the
// durable rollout lifecycle. All other namespaces always enforce.
func NewStagedReconciler(window time.Duration, reviewers []RegistryReviewerKey,
	coverage map[string]NamespaceCoverage, read DiscoveryReader, checkpoint *RegistryCheckpoint,
	pins map[string]ReviewPin, journal InventoryJournal) (*ControlPlaneReconciler, error) {
	return newStagedReconciler(window, reviewers, coverage, read, checkpoint, pins, journal, time.Now)
}

func newStagedReconciler(window time.Duration, reviewers []RegistryReviewerKey,
	coverage map[string]NamespaceCoverage, read DiscoveryReader, checkpoint *RegistryCheckpoint,
	pins map[string]ReviewPin, journal InventoryJournal, clock func() time.Time) (*ControlPlaneReconciler, error) {
	r, err := newReviewedReconciler(window, reviewers, coverage, read, checkpoint, pins, journal)
	if err != nil {
		return nil, err
	}
	r.clock = clock
	live := &inventoryRollout{journal: journal, pinned: make(map[string]InventoryMode), started: make(map[string]time.Time)}
	for ns, pin := range r.discovery.reviews.pins {
		if !pin.AuditInventory {
			continue
		}
		mode, err := journal.InventoryMode(ns)
		now := r.currentTime()
		if err != nil || mode.Version == 0 || mode.ChangedAtUnixMillis <= 0 || mode.ChangedAtUnixMillis > now.UnixMilli() {
			return nil, ErrWorkloadReview
		}
		switch mode.Stage {
		case rollout.StageAudit:
			if mode.Budget != (InventoryBudget{}) {
				return nil, ErrWorkloadReview
			}
		case rollout.StageEnforce:
			if !mode.Budget.valid() {
				return nil, ErrWorkloadReview
			}
		default:
			return nil, ErrWorkloadReview
		}
		live.pinned[ns] = mode
		live.started[ns] = now
	}
	r.discovery.reviews.live = live
	return r, nil
}

func (l *inventoryRollout) current(namespace string, now time.Time) (InventoryMode, error) {
	pinned, ok := l.pinned[namespace]
	if !ok || now.UnixMilli() < pinned.ChangedAtUnixMillis {
		return InventoryMode{}, ErrWorkloadReview
	}
	actual, err := l.journal.InventoryMode(namespace)
	if err != nil || pinned != actual {
		return InventoryMode{}, ErrWorkloadReview
	}
	return pinned, nil
}

// CurrentInventoryMode serializes operator reads with transitions and
// refuses an unavailable journal or an epoch different from the local pin.
func (r *ControlPlaneReconciler) CurrentInventoryMode(namespace string) (InventoryMode, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, mode, err := r.currentInventoryLocked(namespace)
	return mode, err
}

func (r *ControlPlaneReconciler) currentInventoryLocked(namespace string) (*inventoryRollout, InventoryMode, error) {
	if r.discovery == nil || r.discovery.reviews == nil || r.discovery.reviews.live == nil {
		return nil, InventoryMode{}, ErrWorkloadReview
	}
	l := r.discovery.reviews.live
	current, err := l.current(namespace, r.currentTime())
	return l, current, err
}

func (r *ControlPlaneReconciler) inventoryLocked(namespace string, version uint64) (*inventoryRollout, InventoryMode, error) {
	l, current, err := r.currentInventoryLocked(namespace)
	if err != nil || version != current.Version || version == math.MaxUint64 {
		return nil, InventoryMode{}, ErrWorkloadReview
	}
	return l, current, nil
}

func (l *inventoryRollout) change(ns string, current, next InventoryMode, clock func() time.Time) error {
	next.Version = current.Version + 1
	next.ChangedAtUnixMillis = clock().UnixMilli()
	if next.ChangedAtUnixMillis < current.ChangedAtUnixMillis {
		return rollout.ErrClockRollback
	}
	if err := l.journal.ChangeInventoryMode(ns, current, next); err != nil {
		// Ambiguous commit. Force a new read at startup before admitting more work.
		delete(l.pinned, ns)
		return ErrWorkloadReview
	}
	l.pinned[ns] = next
	// The persisted millisecond timestamp predates the journal write.
	// Start the audit or telemetry window only after confirmation.
	l.started[ns] = clock()
	return nil
}

// PromoteInventory is an operator action. It cannot be requested through
// Registry JSON. The same lock orders transitions with promotion and xDS.
func (r *ControlPlaneReconciler) PromoteInventory(namespace string, version uint64, budget InventoryBudget) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, current, err := r.inventoryLocked(namespace, version)
	if err != nil {
		return err
	}
	if current.Stage != rollout.StageAudit || !budget.valid() {
		return ErrWorkloadReview
	}
	started := l.started[namespace]
	if started.IsZero() || r.currentTime().Sub(started) < rollout.MinAuditPeriod {
		return rollout.ErrAuditWindowIncomplete
	}
	return l.change(namespace, current, InventoryMode{Stage: rollout.StageEnforce, Budget: budget}, r.currentTime)
}

// ObserveInventory takes a current sample from the trusted availability
// collector. A budget breach returns this namespace to audit and starts a
// new two-week interval. Other controls, including build provenance, stay on.
func (r *ControlPlaneReconciler) ObserveInventory(namespace string, version uint64, sample rollout.TelemetrySnapshot) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, current, err := r.inventoryLocked(namespace, version)
	if err != nil {
		return err
	}
	now := r.currentTime()
	started := l.started[namespace]
	if current.Stage != rollout.StageEnforce || started.IsZero() || sample.ObservedAt.Before(started) ||
		sample.ObservedAt.Before(time.UnixMilli(current.ChangedAtUnixMillis)) ||
		sample.ObservedAt.After(now) || now.Sub(sample.ObservedAt) > time.Minute ||
		sample.Errors > sample.TotalRequests || sample.Refusals > sample.TotalRequests-sample.Errors {
		return rollout.ErrInvalidTelemetry
	}
	if !current.Budget.burned(sample) {
		return nil
	}
	return l.change(namespace, current, InventoryMode{Stage: rollout.StageAudit}, r.currentTime)
}
