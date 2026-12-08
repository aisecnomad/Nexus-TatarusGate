// Package rollout implements the off-path control-plane rollout lifecycle for
// tunable controls (RMP-002) and the non-bypassable exclusion of Phase 0
// foundations from audit or off modes (RMP-003).
//
// DORMANT (2026-12-07, M-140-1): this package has no production caller on
// main — no Go file outside rollout_test.go imports controller/pkg/rollout.
// RMP-002 is scaffolding, not a live control. Do not rely on it until it is
// wired into an enforcement path. See docs/kernel/known-limits.md.
//
// Per ADR-0001 and ADR-M001, this Go package lives strictly in the off-path
// control plane with zero third-party dependencies and holds no signing keys.
//
// Security invariants enforced:
//  1. Phase 0 foundations (RMP-003) have no off or audit mode: they are always
//     enforced from deployment and any attempt to register them as tunable,
//     enter audit mode, or disable them fails closed with
//     ErrFoundationHasNoAuditMode.
//  2. Every newly registered tunable control ships in StageOff (RMP-002). Direct
//     registration in StageAudit or StageEnforce is refused.
//  3. StageEnforce is reachable ONLY from StageAudit after at least
//     MinAuditPeriod (default and minimum 14 days / 336 hours) of monotonic
//     elapsed time measured by the Controller's own clock — NOT by the
//     caller-supplied wall-clock timestamp (M-140-2, CCA-048) — AND only with
//     an explicit non-nil RollbackTrigger attached (leaving the
//     deployment-specific threshold predicate injectable until RMP-Q2 is
//     resolved by the maintainer).
//  4. In StageAudit, Evaluate records sanitized, bounded would-be refusals in
//     an O(1) circular ring buffer without refusing traffic.
//  5. While in StageEnforce, CheckRollback evaluates the attached
//     RollbackTrigger outside internal mutexes with panic fail-safe recovery
//     and automatically rolls the control back to its configured RollbackTarget
//     (StageAudit or StageOff), recording a RollbackEvent and resetting
//     AuditStartedAt / AuditStartedMono so a tripped control cannot immediately
//     flap back into StageEnforce without completing a fresh audit window.
//  6. A caller-supplied future wall-clock timestamp at PromoteToEnforce cannot
//     wedge Disable or CheckRollback (CCA-048).
package rollout

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// MinAuditPeriod is the non-negotiable two-week (14 days) minimum audit
	// window required by RMP-002 before any tunable control may enforce.
	MinAuditPeriod = 14 * 24 * time.Hour

	// MaxAuditPeriodDays caps declarative tunable audit windows at one year
	// so AuditPeriodDays * 24h cannot overflow signed 64-bit time.Duration
	// (~106,751 days) or create multi-decade promotion denial-of-service.
	MaxAuditPeriodDays = 365

	// MaxAuditPeriod is the maximum allowed tunable audit window (365 days).
	MaxAuditPeriod = MaxAuditPeriodDays * 24 * time.Hour

	// DefaultMaxAuditEvents bounds in-memory would-be-refusal audit records per
	// control so an adversarial traffic burst cannot exhaust control-plane RAM.
	DefaultMaxAuditEvents = 1024

	// MaxControls bounds total registered controls per Controller to prevent
	// unbounded map growth / memory exhaustion (AG-AUD-065).
	MaxControls = 4096

	// MaxAuditFieldBytes caps RequestID and WouldRefuseReason strings recorded in
	// AuditRecord so oversized caller inputs cannot amplify ring-buffer memory.
	MaxAuditFieldBytes = 512

	// MaxRolloutReasonBytes caps RollbackEvent.Reason strings emitted by triggers.
	MaxRolloutReasonBytes = 1024
)

var (
	// ErrInvalidControlID is returned for an empty, traversal-like, or malformed control name.
	ErrInvalidControlID = errors.New("rollout: control ID must be lowercase ASCII [a-z0-9._-] starting and ending with [a-z0-9] without '..'")
	// ErrFoundationHasNoAuditMode is returned when any caller attempts to
	// register a Phase 0 foundation as tunable or transition it to off/audit
	// mode (RMP-003).
	ErrFoundationHasNoAuditMode = errors.New("rollout: Phase 0 foundation controls have no off or audit mode (RMP-003)")
	// ErrControlAlreadyRegistered is returned on duplicate registration.
	ErrControlAlreadyRegistered = errors.New("rollout: control is already registered")
	// ErrControlNotFound is returned when referencing an unregistered control.
	ErrControlNotFound = errors.New("rollout: control not found")
	// ErrMaxControlsExceeded is returned when the Controller's control table is full.
	ErrMaxControlsExceeded = errors.New("rollout: maximum number of registered controls exceeded")
	// ErrInvalidTransition is returned for any disallowed stage jump (e.g.
	// Off -> Enforce directly, or starting a tunable control outside StageOff).
	ErrInvalidTransition = errors.New("rollout: invalid rollout stage transition")
	// ErrAuditPeriodTooShort is returned when a requested minimum audit period
	// is below the two-week RMP-002 floor.
	ErrAuditPeriodTooShort = errors.New("rollout: audit period cannot be shorter than 14 days (RMP-002)")
	// ErrAuditPeriodTooLong is returned when a requested audit period exceeds
	// MaxAuditPeriod (365 days), preventing duration overflow and unbounded holds.
	ErrAuditPeriodTooLong = errors.New("rollout: audit period cannot exceed 365 days")
	// ErrAuditWindowIncomplete is returned when promotion to StageEnforce is
	// attempted before MinAuditPeriod has elapsed in StageAudit.
	ErrAuditWindowIncomplete = errors.New("rollout: two-week audit window has not yet elapsed (RMP-002)")
	// ErrClockRollback is returned when a supplied timestamp is zero or precedes
	// the control's last state-transition / observation timestamp (fail closed).
	ErrClockRollback = errors.New("rollout: non-monotonic or zero timestamp refused")
	// ErrInvalidTelemetry is returned when a TelemetrySnapshot violates basic
	// accounting invariants (Errors > TotalRequests or Refusals > TotalRequests).
	ErrInvalidTelemetry = errors.New("rollout: invalid telemetry snapshot counters")
	// ErrMissingRollbackTrigger is returned when promotion to StageEnforce is
	// attempted without an automatic rollback predicate attached (RMP-002).
	ErrMissingRollbackTrigger = errors.New("rollout: automatic rollback trigger is required to enforce (RMP-002)")
	// ErrInvalidRollbackTarget is returned when a rollback target is neither
	// StageAudit nor StageOff.
	ErrInvalidRollbackTarget = errors.New("rollout: rollback target must be audit or off")
	// ErrInvalidConfig is returned when a serialized rollout configuration fails
	// strict schema validation.
	ErrInvalidConfig = errors.New("rollout: invalid or non-strict rollout configuration")
)

// ControlClass distinguishes Phase 0 always-enforced foundations (RMP-003) from
// tunable controls governed by the off -> audit -> enforce lifecycle (RMP-002).
type ControlClass string

const (
	// ClassPhase0Foundation denotes a Phase 0 foundation control that is in
	// force from deployment and statically excluded from off/audit stages.
	ClassPhase0Foundation ControlClass = "phase0_foundation"
	// ClassTunable denotes a Phase 1+ tunable control governed by RMP-002.
	ClassTunable ControlClass = "tunable"
)

// Stage is the lifecycle state of a control.
type Stage string

const (
	// StageOff is the mandatory initial state of every newly introduced tunable
	// control (RMP-002).
	StageOff Stage = "off"
	// StageAudit records would-be refusals without denying traffic (RMP-002).
	StageAudit Stage = "audit"
	// StageEnforce actively enforces refusals with automatic rollback active.
	StageEnforce Stage = "enforce"
	// StageAlwaysEnforce is the immutable state of Phase 0 foundations (RMP-003).
	StageAlwaysEnforce Stage = "always_enforce"
)

// CanonicalPhase0Foundations lists the built-in Phase 0 foundation controls
// that are statically barred from entering off or audit mode (RMP-003).
var canonicalPhase0Foundations = map[string]struct{}{
	"revocation_service":      {},
	"freshness_heartbeat":     {},
	"release_provenance_gate": {},
	"local_receipt_spool":     {},
	"telemetry_tracing":       {},
	"spiffe_workload_mtls":    {},
}

// IsCanonicalPhase0Foundation reports whether id names a built-in Phase 0
// foundation control (RMP-003).
func IsCanonicalPhase0Foundation(id string) bool {
	_, ok := canonicalPhase0Foundations[id]
	return ok
}

// TelemetrySnapshot holds operational counters fed to an enforcing control's
// injected RollbackTrigger predicate.
type TelemetrySnapshot struct {
	ObservedAt    time.Time
	TotalRequests uint64
	Refusals      uint64
	Errors        uint64
	LatencyP99Ms  uint64
}

// RollbackTrigger decides whether an enforcing control must automatically roll
// back given current telemetry. Returning (true, reason) triggers automatic
// rollback. The threshold definition itself is injected by the deployment or
// maintainer (RMP-Q2), while the state machine guarantees the trigger is
// present and honoured.
type RollbackTrigger func(snapshot TelemetrySnapshot) (shouldRollback bool, reason string)

// AuditRecord captures a single would-be refusal observed in StageAudit without
// leaking request bodies or credentials.
type AuditRecord struct {
	ControlID         string
	RequestID         string
	WouldRefuseReason string
	ObservedAt        time.Time
}

// RollbackEvent records an automatic rollback from StageEnforce.
type RollbackEvent struct {
	ControlID  string
	FromStage  Stage
	ToStage    Stage
	Reason     string
	OccurredAt time.Time
}

// EvaluationResult is the outcome of evaluating a control against a candidate
// refusal decision.
type EvaluationResult struct {
	Stage       Stage
	Allow       bool
	WouldRefuse bool
	RefuseCode  string
}

// ControlState is an immutable view of a registered control.
type ControlState struct {
	ID              string
	Class           ControlClass
	Stage           Stage
	AuditPeriod     time.Duration
	RollbackTarget  Stage
	RegisteredAt    time.Time
	LastTransition  time.Time
	AuditStartedAt  time.Time
	EnforcedAt      time.Time
	AuditEventCount uint64
	RollbackCount   uint64
	LastRollback    *RollbackEvent
}

type controlEntry struct {
	id             string
	class          ControlClass
	stage          Stage
	auditPeriod    time.Duration
	rollbackTarget Stage
	trigger        RollbackTrigger
	triggerGen     uint64
	registeredAt   time.Time
	lastTransition time.Time
	auditStartedAt time.Time
	// auditStartedMono is the Controller-clock reading captured when the
	// control entered StageAudit. The promotion window is measured from
	// this reading, never from a caller-supplied timestamp (M-140-2).
	auditStartedMono time.Time
	enforcedAt       time.Time
	lastObservedAt   time.Time
	lastAuditAt      time.Time
	auditRing        []AuditRecord
	auditHead        int
	auditLen         int
	auditEventCount  uint64
	rollbackCount    uint64
	lastRollback     *RollbackEvent
}

func (e *controlEntry) appendAuditLocked(rec AuditRecord, capLimit int) {
	if capLimit <= 0 {
		return
	}
	if len(e.auditRing) < capLimit {
		e.auditRing = append(e.auditRing, rec)
		e.auditLen = len(e.auditRing)
		return
	}
	e.auditRing[e.auditHead] = rec
	e.auditHead = (e.auditHead + 1) % capLimit
	e.auditLen = capLimit
}

func (e *controlEntry) clearAuditLocked() {
	e.auditRing = nil
	e.auditHead = 0
	e.auditLen = 0
	e.lastAuditAt = time.Time{}
}

func (e *controlEntry) snapshotAuditLocked() []AuditRecord {
	if e.auditLen == 0 {
		return nil
	}
	out := make([]AuditRecord, e.auditLen)
	if len(e.auditRing) == e.auditLen && e.auditHead > 0 {
		n := copy(out, e.auditRing[e.auditHead:])
		copy(out[n:], e.auditRing[:e.auditHead])
		return out
	}
	copy(out, e.auditRing[:e.auditLen])
	return out
}

// Clock returns the Controller's own reading of the current time. The audit
// window is measured from this clock, never from a caller-supplied timestamp,
// so a caller cannot shorten the window by passing a future wall-clock time
// (M-140-2). In production this is time.Now, whose readings carry Go's
// monotonic clock; tests inject a controllable clock.
type Clock func() time.Time

// Controller manages rollout stages for tunable controls (RMP-002) while
// enforcing the no-audit-mode invariant on Phase 0 foundations (RMP-003).
type Controller struct {
	mu             sync.RWMutex
	controls       map[string]*controlEntry
	maxAuditEvents int
	clock          Clock
}

// now returns the Controller's own current-time reading.
func (c *Controller) now() time.Time {
	if c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

// NewController creates a rollout Controller pre-populated with all canonical
// Phase 0 foundation controls pinned to StageAlwaysEnforce.
func NewController(now time.Time) (*Controller, error) {
	return NewControllerWithClock(now, time.Now)
}

// NewControllerWithClock is NewController with an explicit clock for the
// audit-window measurement. A nil clock behaves as time.Now. The clock is
// the only time source for the promotion window; the `now` arguments to the
// stage methods are record-keeping wall-clock timestamps and can no longer
// shorten the window or wedge Disable/CheckRollback (M-140-2, CCA-048).
func NewControllerWithClock(now time.Time, clock Clock) (*Controller, error) {
	if now.IsZero() {
		return nil, ErrClockRollback
	}
	if clock == nil {
		clock = time.Now
	}
	utc := now.UTC()
	c := &Controller{
		controls:       make(map[string]*controlEntry),
		maxAuditEvents: DefaultMaxAuditEvents,
		clock:          clock,
	}
	for id := range canonicalPhase0Foundations {
		c.controls[id] = &controlEntry{
			id:             id,
			class:          ClassPhase0Foundation,
			stage:          StageAlwaysEnforce,
			registeredAt:   utc,
			lastTransition: utc,
		}
	}
	return c, nil
}

// clampTransitionTime prevents a future caller-supplied wall-clock timestamp
// from pushing stored transition watermarks ahead of the Controller's own clock
// and wedging subsequent operations (CCA-048).
func (c *Controller) clampTransitionTime(callerUTC time.Time, floorUTC time.Time) time.Time {
	stamped := callerUTC
	if ctrlUTC := c.now().UTC(); !ctrlUTC.IsZero() && stamped.After(ctrlUTC) {
		stamped = ctrlUTC
	}
	if !floorUTC.IsZero() && stamped.Before(floorUTC) {
		stamped = floorUTC
	}
	return stamped
}

// RegisterFoundation registers an additional Phase 0 foundation control as
// permanently enforced (RMP-003). A `now` later than the Controller clock is
// stored as the Controller's reading (CCA-048).
func (c *Controller) RegisterFoundation(id string, now time.Time) error {
	if err := validateControlID(id); err != nil {
		return err
	}
	if now.IsZero() {
		return ErrClockRollback
	}
	utc := c.clampTransitionTime(now.UTC(), time.Time{})
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.controls[id]; exists {
		return ErrControlAlreadyRegistered
	}
	if len(c.controls) >= MaxControls {
		return ErrMaxControlsExceeded
	}
	c.controls[id] = &controlEntry{
		id:             id,
		class:          ClassPhase0Foundation,
		stage:          StageAlwaysEnforce,
		registeredAt:   utc,
		lastTransition: utc,
	}
	return nil
}

// RegisterTunable registers a new Phase 1+ tunable control in StageOff
// (RMP-002). auditPeriod must be at least MinAuditPeriod (14 days); passing 0
// selects MinAuditPeriod. rollbackTarget must be StageAudit (default when
// empty) or StageOff. A `now` later than the Controller clock is stored as the
// Controller's reading (CCA-048).
func (c *Controller) RegisterTunable(
	id string,
	auditPeriod time.Duration,
	rollbackTarget Stage,
	now time.Time,
) error {
	if err := validateControlID(id); err != nil {
		return err
	}
	if IsCanonicalPhase0Foundation(id) {
		return ErrFoundationHasNoAuditMode
	}
	if now.IsZero() {
		return ErrClockRollback
	}
	if auditPeriod == 0 {
		auditPeriod = MinAuditPeriod
	}
	if auditPeriod < MinAuditPeriod {
		return ErrAuditPeriodTooShort
	}
	if auditPeriod > MaxAuditPeriod {
		return ErrAuditPeriodTooLong
	}
	if rollbackTarget == "" {
		rollbackTarget = StageAudit
	}
	if rollbackTarget != StageAudit && rollbackTarget != StageOff {
		return ErrInvalidRollbackTarget
	}

	utc := c.clampTransitionTime(now.UTC(), time.Time{})
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, exists := c.controls[id]; exists {
		if existing.class == ClassPhase0Foundation {
			return ErrFoundationHasNoAuditMode
		}
		return ErrControlAlreadyRegistered
	}
	if len(c.controls) >= MaxControls {
		return ErrMaxControlsExceeded
	}
	c.controls[id] = &controlEntry{
		id:             id,
		class:          ClassTunable,
		stage:          StageOff,
		auditPeriod:    auditPeriod,
		rollbackTarget: rollbackTarget,
		registeredAt:   utc,
		lastTransition: utc,
	}
	return nil
}

// RegisterFromSpec strictly parses raw JSON ControlSpec bytes and registers
// the tunable control in StageOff.
func (c *Controller) RegisterFromSpec(raw []byte, now time.Time) (ControlSpec, error) {
	spec, err := ParseControlSpecStrictly(raw)
	if err != nil {
		return ControlSpec{}, err
	}
	auditPeriod := time.Duration(spec.AuditPeriodDays) * 24 * time.Hour
	if err := c.RegisterTunable(spec.ID, auditPeriod, spec.RollbackTarget, now); err != nil {
		return ControlSpec{}, err
	}
	return spec, nil
}

// EnterAudit transitions a tunable control from StageOff to StageAudit and
// records the verified audit start time. Phase 0 foundations are refused. A
// `now` before the control's last transition is refused with ErrClockRollback;
// a `now` later than the Controller clock is stored as the Controller's reading
// (CCA-048).
func (c *Controller) EnterAudit(id string, now time.Time) error {
	if now.IsZero() {
		return ErrClockRollback
	}
	utc := now.UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.controls[id]
	if !ok {
		return ErrControlNotFound
	}
	if entry.class == ClassPhase0Foundation {
		return ErrFoundationHasNoAuditMode
	}
	if entry.stage != StageOff {
		return fmt.Errorf("%w: %s is in stage %s, expected %s", ErrInvalidTransition, id, entry.stage, StageOff)
	}
	if utc.Before(entry.lastTransition) {
		return ErrClockRollback
	}
	stamped := c.clampTransitionTime(utc, entry.lastTransition)
	entry.stage = StageAudit
	entry.auditStartedAt = stamped
	entry.auditStartedMono = c.now()
	entry.lastTransition = stamped
	entry.clearAuditLocked()
	return nil
}

// PromoteToEnforce transitions a tunable control from StageAudit to
// StageEnforce after verifying:
//   - the control is not a Phase 0 foundation (already always_enforce),
//   - it is currently in StageAudit (cannot jump directly from StageOff),
//   - the clock did not roll back and at least auditPeriod of monotonic time
//     has elapsed on the Controller's own clock since audit start — the
//     caller-supplied `now` is NOT the window measurement (M-140-2: a future
//     `now` cannot satisfy the window, and CCA-048: `enforcedAt` and
//     `lastTransition` are clamped to the Controller clock),
//   - a non-nil automatic RollbackTrigger is provided.
//
// Per CCA-048, lastTransition and enforcedAt are clamped against the
// Controller-clock elapsed instant (`auditStartedAt + elapsed`) so a caller-
// supplied future timestamp can never wedge Disable or CheckRollback.
func (c *Controller) PromoteToEnforce(id string, trigger RollbackTrigger, now time.Time) error {
	if now.IsZero() {
		return ErrClockRollback
	}
	utc := now.UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.controls[id]
	if !ok {
		return ErrControlNotFound
	}
	if entry.class == ClassPhase0Foundation {
		return ErrFoundationHasNoAuditMode
	}
	if entry.stage != StageAudit {
		return fmt.Errorf("%w: %s is in stage %s, expected %s", ErrInvalidTransition, id, entry.stage, StageAudit)
	}
	if trigger == nil {
		return ErrMissingRollbackTrigger
	}
	if utc.Before(entry.auditStartedAt) || utc.Before(entry.lastTransition) {
		return ErrClockRollback
	}
	if entry.auditStartedMono.IsZero() {
		return ErrClockRollback
	}
	// The window is measured on the Controller's own clock, never on the
	// caller-supplied `now` (M-140-2).
	ctrlNow := c.now()
	elapsed := ctrlNow.Sub(entry.auditStartedMono)
	if elapsed < entry.auditPeriod {
		return fmt.Errorf(
			"%w: %s audited for %s, need %s",
			ErrAuditWindowIncomplete,
			id,
			elapsed,
			entry.auditPeriod,
		)
	}
	stamped := utc
	if ctrlUTC := ctrlNow.UTC(); !ctrlUTC.IsZero() && stamped.After(ctrlUTC) {
		stamped = ctrlUTC
	}
	if stamped.Before(entry.lastTransition) {
		stamped = entry.lastTransition
	}
	entry.stage = StageEnforce
	entry.trigger = trigger
	entry.triggerGen++
	entry.enforcedAt = stamped
	entry.lastObservedAt = time.Time{}
	entry.lastTransition = stamped
	return nil
}

// Disable transitions a tunable control back to StageOff, clearing stale
// enforcement/audit timestamps and retained audit records. Phase 0 foundations
// cannot be disabled and fail closed with ErrFoundationHasNoAuditMode. As an
// emergency safety valve, Disable never refuses a non-zero timestamp due to
// prior transition skew (CCA-048): the time stored is `now`, lowered to the
// Controller clock when later and raised to the last transition when earlier.
func (c *Controller) Disable(id string, now time.Time) error {
	if now.IsZero() {
		return ErrClockRollback
	}
	utc := now.UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.controls[id]
	if !ok {
		return ErrControlNotFound
	}
	if entry.class == ClassPhase0Foundation {
		return ErrFoundationHasNoAuditMode
	}
	stamped := c.clampTransitionTime(utc, entry.lastTransition)
	entry.stage = StageOff
	entry.trigger = nil
	entry.triggerGen++
	entry.auditStartedAt = time.Time{}
	entry.auditStartedMono = time.Time{}
	entry.enforcedAt = time.Time{}
	entry.lastObservedAt = time.Time{}
	entry.clearAuditLocked()
	entry.lastTransition = stamped
	return nil
}

// rollbackTelemetryFloor returns the earliest telemetry ObservedAt accepted by
// CheckRollback. Under a normal monotonic controller clock this is
// entry.lastTransition so stale or replayed pre-enforcement telemetry cannot
// downgrade StageEnforce; if the controller's own wall clock stepped backward
// below lastTransition, the floor tracks the current controller clock so
// genuine post-step-back telemetry is not wedged while older replays are still
// refused.
func (c *Controller) rollbackTelemetryFloor(lastTransition time.Time) time.Time {
	floor := lastTransition
	if ctrlUTC := c.now().UTC(); !ctrlUTC.IsZero() && ctrlUTC.Before(floor) {
		floor = ctrlUTC
	}
	return floor
}

// invokeTriggerSafely runs a caller-supplied RollbackTrigger outside any
// Controller lock and converts panics into a fail-safe rollback (AG-AUD-018,
// TG-AUD-071).
func invokeTriggerSafely(trig RollbackTrigger, snapshot TelemetrySnapshot) (shouldRollback bool, reason string) {
	defer func() {
		if r := recover(); r != nil {
			shouldRollback = true
			reason = "rollback trigger panicked (fail-safe)"
		}
	}()
	return trig(snapshot)
}

// CheckRollback evaluates an enforcing control's RollbackTrigger against
// snapshot. The user-supplied RollbackTrigger is invoked outside c.mu so a
// trigger inspecting Controller state (State, AuditEvents, ControlIDs) cannot
// deadlock and slow triggers cannot stall concurrent Evaluate calls, and any
// panic is converted to a fail-safe rollback. Stale telemetry older than
// min(lastTransition, controllerClock) or prior lastObservedAt is refused with
// ErrClockRollback so replayed snapshots cannot downgrade enforcement, while
// clamped transition timestamps and step-back tolerance prevent CCA-048 wedges.
// The event time is ObservedAt, lowered to the Controller clock and, after a
// clock step-back, raised to the last transition, so RollbackEvent.OccurredAt
// can differ from snapshot.ObservedAt.
func (c *Controller) CheckRollback(id string, snapshot TelemetrySnapshot) (*RollbackEvent, error) {
	if snapshot.ObservedAt.IsZero() {
		return nil, ErrClockRollback
	}
	if snapshot.Errors > snapshot.TotalRequests || snapshot.Refusals > snapshot.TotalRequests {
		return nil, ErrInvalidTelemetry
	}
	utc := snapshot.ObservedAt.UTC()
	snapshot.ObservedAt = utc

	c.mu.RLock()
	entry, ok := c.controls[id]
	if !ok {
		c.mu.RUnlock()
		return nil, ErrControlNotFound
	}
	if entry.class == ClassPhase0Foundation {
		c.mu.RUnlock()
		return nil, ErrFoundationHasNoAuditMode
	}
	if entry.stage != StageEnforce {
		c.mu.RUnlock()
		return nil, nil
	}
	if utc.Before(c.rollbackTelemetryFloor(entry.lastTransition)) || (!entry.lastObservedAt.IsZero() && utc.Before(entry.lastObservedAt)) {
		c.mu.RUnlock()
		return nil, ErrClockRollback
	}
	trigger := entry.trigger
	gen := entry.triggerGen
	c.mu.RUnlock()

	if trigger == nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		entry, ok = c.controls[id]
		if !ok {
			return nil, ErrControlNotFound
		}
		if entry.stage != StageEnforce || entry.trigger != nil {
			return nil, nil
		}
		if utc.Before(c.rollbackTelemetryFloor(entry.lastTransition)) || (!entry.lastObservedAt.IsZero() && utc.Before(entry.lastObservedAt)) {
			return nil, ErrClockRollback
		}
		stamped := c.clampTransitionTime(utc, entry.lastTransition)
		return c.applyRollbackLocked(entry, "missing rollback trigger", stamped), nil
	}

	shouldRollback, rawReason := invokeTriggerSafely(trigger, snapshot)

	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok = c.controls[id]
	if !ok {
		return nil, ErrControlNotFound
	}
	if entry.stage != StageEnforce || entry.triggerGen != gen {
		return nil, nil
	}
	if utc.Before(c.rollbackTelemetryFloor(entry.lastTransition)) || (!entry.lastObservedAt.IsZero() && utc.Before(entry.lastObservedAt)) {
		return nil, ErrClockRollback
	}
	entry.lastObservedAt = utc
	if !shouldRollback {
		return nil, nil
	}
	reason := sanitizeText(rawReason, MaxRolloutReasonBytes)
	if reason == "" {
		reason = "rollback trigger fired"
	}
	stamped := c.clampTransitionTime(utc, entry.lastTransition)
	return c.applyRollbackLocked(entry, reason, stamped), nil
}

func (c *Controller) applyRollbackLocked(entry *controlEntry, reason string, now time.Time) *RollbackEvent {
	event := RollbackEvent{
		ControlID:  entry.id,
		FromStage:  entry.stage,
		ToStage:    entry.rollbackTarget,
		Reason:     reason,
		OccurredAt: now,
	}
	entry.stage = entry.rollbackTarget
	entry.trigger = nil
	entry.triggerGen++
	entry.enforcedAt = time.Time{}
	entry.lastObservedAt = time.Time{}
	entry.lastTransition = now
	if entry.rollbackTarget == StageAudit {
		entry.auditStartedAt = now
		entry.auditStartedMono = c.now()
		entry.clearAuditLocked()
	} else {
		entry.auditStartedAt = time.Time{}
		entry.auditStartedMono = time.Time{}
		entry.clearAuditLocked()
	}
	entry.rollbackCount++
	eventCopy := event
	entry.lastRollback = &eventCopy
	return &event
}

// Evaluate applies the control's current stage to a candidate decision:
//   - StageOff: allows traffic without recording an audit refusal.
//   - StageAudit: allows traffic; if candidateWouldRefuse is true, records a
//     sanitized, bounded AuditRecord and marks WouldRefuse=true.
//   - StageEnforce / StageAlwaysEnforce: refuses when candidateWouldRefuse is
//     true, otherwise allows.
//
// Read-only evaluation paths use RLock so concurrent checks never serialize
// behind a write lock (L-140-4).
func (c *Controller) Evaluate(
	id string,
	requestID string,
	candidateWouldRefuse bool,
	refuseReason string,
	now time.Time,
) (EvaluationResult, error) {
	if now.IsZero() {
		return EvaluationResult{}, ErrClockRollback
	}
	utc := now.UTC()
	boundedReason := sanitizeText(refuseReason, MaxAuditFieldBytes)

	c.mu.RLock()
	entry, ok := c.controls[id]
	if !ok {
		c.mu.RUnlock()
		return EvaluationResult{}, ErrControlNotFound
	}
	if utc.Before(entry.lastTransition) {
		c.mu.RUnlock()
		return EvaluationResult{}, ErrClockRollback
	}
	stage := entry.stage
	if stage != StageAudit || !candidateWouldRefuse {
		c.mu.RUnlock()
		switch stage {
		case StageOff:
			return EvaluationResult{
				Stage: StageOff,
				Allow: true,
			}, nil
		case StageAudit:
			return EvaluationResult{
				Stage: StageAudit,
				Allow: true,
			}, nil
		case StageEnforce, StageAlwaysEnforce:
			if candidateWouldRefuse {
				return EvaluationResult{
					Stage:       stage,
					Allow:       false,
					WouldRefuse: true,
					RefuseCode:  boundedReason,
				}, nil
			}
			return EvaluationResult{
				Stage: stage,
				Allow: true,
			}, nil
		default:
			return EvaluationResult{
				Stage:      stage,
				Allow:      false,
				RefuseCode: "invalid_rollout_stage",
			}, ErrInvalidTransition
		}
	}
	c.mu.RUnlock()

	boundedReqID := sanitizeText(requestID, MaxAuditFieldBytes)
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok = c.controls[id]
	if !ok {
		return EvaluationResult{}, ErrControlNotFound
	}
	if utc.Before(entry.lastTransition) {
		return EvaluationResult{}, ErrClockRollback
	}
	switch entry.stage {
	case StageOff:
		return EvaluationResult{
			Stage: StageOff,
			Allow: true,
		}, nil
	case StageAudit:
		if !entry.lastAuditAt.IsZero() && utc.Before(entry.lastAuditAt) {
			return EvaluationResult{}, ErrClockRollback
		}
		entry.lastAuditAt = utc
		entry.auditEventCount++
		entry.appendAuditLocked(AuditRecord{
			ControlID:         entry.id,
			RequestID:         boundedReqID,
			WouldRefuseReason: boundedReason,
			ObservedAt:        utc,
		}, c.maxAuditEvents)
		return EvaluationResult{
			Stage:       StageAudit,
			Allow:       true,
			WouldRefuse: true,
			RefuseCode:  boundedReason,
		}, nil
	case StageEnforce, StageAlwaysEnforce:
		return EvaluationResult{
			Stage:       entry.stage,
			Allow:       false,
			WouldRefuse: true,
			RefuseCode:  boundedReason,
		}, nil
	default:
		// Fail closed on any impossible stage.
		return EvaluationResult{
			Stage:      entry.stage,
			Allow:      false,
			RefuseCode: "invalid_rollout_stage",
		}, ErrInvalidTransition
	}
}

// State returns an immutable snapshot of a registered control.
func (c *Controller) State(id string) (ControlState, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.controls[id]
	if !ok {
		return ControlState{}, ErrControlNotFound
	}
	var lastRB *RollbackEvent
	if entry.lastRollback != nil {
		cp := *entry.lastRollback
		lastRB = &cp
	}
	return ControlState{
		ID:              entry.id,
		Class:           entry.class,
		Stage:           entry.stage,
		AuditPeriod:     entry.auditPeriod,
		RollbackTarget:  entry.rollbackTarget,
		RegisteredAt:    entry.registeredAt,
		LastTransition:  entry.lastTransition,
		AuditStartedAt:  entry.auditStartedAt,
		EnforcedAt:      entry.enforcedAt,
		AuditEventCount: entry.auditEventCount,
		RollbackCount:   entry.rollbackCount,
		LastRollback:    lastRB,
	}, nil
}

// AuditEvents returns a chronological copy of recorded would-be-refusal events for a control.
func (c *Controller) AuditEvents(id string) ([]AuditRecord, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.controls[id]
	if !ok {
		return nil, ErrControlNotFound
	}
	return entry.snapshotAuditLocked(), nil
}

// ControlIDs returns all registered control IDs in sorted order.
func (c *Controller) ControlIDs() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ids := make([]string, 0, len(c.controls))
	for id := range c.controls {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// sanitizeText neutralizes terminal/log injection control bytes (< 0x20, 0x7F,
// C1 0x80..0x9F) and caps strings to maxBytes along valid UTF-8 rune boundaries.
func sanitizeText(raw string, maxBytes int) string {
	if maxBytes <= 0 || raw == "" {
		return ""
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(trimmed), maxBytes))
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F) {
			continue
		}
		if r == utf8.RuneError {
			continue
		}
		n := utf8.RuneLen(r)
		if n <= 0 || b.Len()+n > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// MaxControlSpecBytes bounds serialized ControlSpec JSON payloads to 64 KiB.
const MaxControlSpecBytes = 64 * 1024

// ControlSpec is the strict JSON configuration schema for declaring a new
// tunable control in control-plane manifests.
type ControlSpec struct {
	ID              string `json:"id"`
	InitialStage    Stage  `json:"initial_stage"`
	AuditPeriodDays int    `json:"audit_period_days"`
	RollbackTarget  Stage  `json:"rollback_target,omitempty"`
}

// ParseControlSpecStrictly decodes and validates a single JSON ControlSpec,
// rejecting payloads exceeding MaxControlSpecBytes, invalid UTF-8, BOM, lone
// surrogate escapes, non-JSON whitespace, duplicate keys, unknown or
// case-folded fields, fractional/exponent numbers, trailing JSON tokens, Phase 0
// foundation IDs, initial stages other than StageOff, explicit empty
// rollback_target, and audit windows outside [14, MaxAuditPeriodDays] days.
func ParseControlSpecStrictly(raw []byte) (ControlSpec, error) {
	if len(raw) > MaxControlSpecBytes {
		return ControlSpec{}, fmt.Errorf("%w: control spec exceeds %d bytes", ErrInvalidConfig, MaxControlSpecBytes)
	}
	if !isStrictJSONUTF8(raw) || hasLoneSurrogateEscape(raw) {
		return ControlSpec{}, fmt.Errorf("%w: invalid UTF-8, BOM, or lone surrogate", ErrInvalidConfig)
	}
	trimmed := trimJSONSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ControlSpec{}, fmt.Errorf("%w: expected JSON object", ErrInvalidConfig)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	openTok, err := dec.Token()
	if err != nil || openTok != json.Delim('{') {
		return ControlSpec{}, fmt.Errorf("%w: expected JSON object", ErrInvalidConfig)
	}

	var spec ControlSpec
	seen := make(map[string]bool, 4)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return ControlSpec{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return ControlSpec{}, fmt.Errorf("%w: expected string key", ErrInvalidConfig)
		}
		if seen[key] {
			return ControlSpec{}, fmt.Errorf("%w: duplicate field %q", ErrInvalidConfig, key)
		}
		seen[key] = true

		valTok, err := dec.Token()
		if err != nil {
			return ControlSpec{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
		if _, isDelim := valTok.(json.Delim); isDelim {
			return ControlSpec{}, fmt.Errorf("%w: unexpected nested container for field %q", ErrInvalidConfig, key)
		}

		switch key {
		case "id":
			s, ok := valTok.(string)
			if !ok {
				return ControlSpec{}, fmt.Errorf("%w: field %q must be string", ErrInvalidConfig, key)
			}
			spec.ID = s
		case "initial_stage":
			s, ok := valTok.(string)
			if !ok {
				return ControlSpec{}, fmt.Errorf("%w: field %q must be string", ErrInvalidConfig, key)
			}
			spec.InitialStage = Stage(s)
		case "rollback_target":
			s, ok := valTok.(string)
			if !ok {
				return ControlSpec{}, fmt.Errorf("%w: field %q must be string", ErrInvalidConfig, key)
			}
			spec.RollbackTarget = Stage(s)
		case "audit_period_days":
			num, ok := valTok.(json.Number)
			if !ok {
				return ControlSpec{}, fmt.Errorf("%w: field %q must be an integer", ErrInvalidConfig, key)
			}
			days, daysErr := parseStrictIntDays(num.String())
			if daysErr != nil {
				return ControlSpec{}, daysErr
			}
			spec.AuditPeriodDays = days
		default:
			return ControlSpec{}, fmt.Errorf("%w: unknown field %q", ErrInvalidConfig, key)
		}
	}

	closeTok, err := dec.Token()
	if err != nil || closeTok != json.Delim('}') {
		return ControlSpec{}, fmt.Errorf("%w: expected closing brace", ErrInvalidConfig)
	}
	if _, err := dec.Token(); err != io.EOF {
		return ControlSpec{}, fmt.Errorf("%w: trailing data after JSON object", ErrInvalidConfig)
	}

	if err := validateControlID(spec.ID); err != nil {
		return ControlSpec{}, err
	}
	if IsCanonicalPhase0Foundation(spec.ID) {
		return ControlSpec{}, ErrFoundationHasNoAuditMode
	}
	if spec.InitialStage != StageOff {
		return ControlSpec{}, fmt.Errorf("%w: new tunable control %q must ship in %q, got %q", ErrInvalidTransition, spec.ID, StageOff, spec.InitialStage)
	}
	if spec.AuditPeriodDays < 14 {
		return ControlSpec{}, ErrAuditPeriodTooShort
	}
	if spec.AuditPeriodDays > MaxAuditPeriodDays {
		return ControlSpec{}, ErrAuditPeriodTooLong
	}
	if seen["rollback_target"] {
		if spec.RollbackTarget != StageAudit && spec.RollbackTarget != StageOff {
			return ControlSpec{}, ErrInvalidRollbackTarget
		}
	} else {
		spec.RollbackTarget = StageAudit
	}
	return spec, nil
}

func trimJSONSpace(b []byte) []byte {
	isWS := func(c byte) bool {
		return c == ' ' || c == '\t' || c == '\r' || c == '\n'
	}
	start := 0
	for start < len(b) && isWS(b[start]) {
		start++
	}
	end := len(b)
	for end > start && isWS(b[end-1]) {
		end--
	}
	return b[start:end]
}

func parseStrictIntDays(raw string) (int, error) {
	if raw == "" {
		return 0, fmt.Errorf("%w: empty integer", ErrInvalidConfig)
	}
	negative := false
	digits := raw
	if raw[0] == '-' {
		negative = true
		digits = raw[1:]
		if digits == "" {
			return 0, fmt.Errorf("%w: malformed negative integer", ErrInvalidConfig)
		}
	}
	if len(digits) > 1 && digits[0] == '0' {
		return 0, fmt.Errorf("%w: leading zero in integer", ErrInvalidConfig)
	}
	val := 0
	exceeded := false
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("%w: non-integer audit_period_days %q", ErrInvalidConfig, raw)
		}
		if !exceeded {
			val = val*10 + int(c-'0')
			if val > MaxAuditPeriodDays {
				exceeded = true
			}
		}
	}
	if negative {
		if val == 0 {
			return 0, nil
		}
		return 0, ErrAuditPeriodTooShort
	}
	if exceeded {
		return 0, ErrAuditPeriodTooLong
	}
	return val, nil
}

func isStrictJSONUTF8(data []byte) bool {
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return false
	}
	for i := 0; i < len(data); {
		b := data[i]
		switch {
		case b < 0x80:
			i++
		case b >= 0xC2 && b <= 0xDF:
			if i+1 >= len(data) || data[i+1] < 0x80 || data[i+1] > 0xBF {
				return false
			}
			i += 2
		case b == 0xE0:
			if i+2 >= len(data) || data[i+1] < 0xA0 || data[i+1] > 0xBF || data[i+2] < 0x80 || data[i+2] > 0xBF {
				return false
			}
			i += 3
		case (b >= 0xE1 && b <= 0xEC) || b == 0xEE || b == 0xEF:
			if i+2 >= len(data) || data[i+1] < 0x80 || data[i+1] > 0xBF || data[i+2] < 0x80 || data[i+2] > 0xBF {
				return false
			}
			i += 3
		case b == 0xED:
			if i+2 >= len(data) || data[i+1] < 0x80 || data[i+1] > 0x9F || data[i+2] < 0x80 || data[i+2] > 0xBF {
				return false
			}
			i += 3
		case b == 0xF0:
			if i+3 >= len(data) || data[i+1] < 0x90 || data[i+1] > 0xBF || data[i+2] < 0x80 || data[i+2] > 0xBF || data[i+3] < 0x80 || data[i+3] > 0xBF {
				return false
			}
			i += 4
		case b >= 0xF1 && b <= 0xF3:
			if i+3 >= len(data) || data[i+1] < 0x80 || data[i+1] > 0xBF || data[i+2] < 0x80 || data[i+2] > 0xBF || data[i+3] < 0x80 || data[i+3] > 0xBF {
				return false
			}
			i += 4
		case b == 0xF4:
			if i+3 >= len(data) || data[i+1] < 0x80 || data[i+1] > 0x8F || data[i+2] < 0x80 || data[i+2] > 0xBF || data[i+3] < 0x80 || data[i+3] > 0xBF {
				return false
			}
			i += 4
		default:
			return false
		}
	}
	return true
}

func hasLoneSurrogateEscape(data []byte) bool {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(data) {
			return false
		}
		if data[i+1] != 'u' {
			i++
			continue
		}
		unit, ok := parseHex4(data, i+2)
		if !ok {
			return false
		}
		if unit >= 0xD800 && unit <= 0xDBFF {
			if i+11 < len(data) && data[i+6] == '\\' && data[i+7] == 'u' {
				if low, ok := parseHex4(data, i+8); ok && low >= 0xDC00 && low <= 0xDFFF {
					i += 11
					continue
				}
			}
			return true
		}
		if unit >= 0xDC00 && unit <= 0xDFFF {
			return true
		}
		i += 5
	}
	return false
}

func parseHex4(data []byte, at int) (rune, bool) {
	if at+4 > len(data) {
		return 0, false
	}
	var value rune
	for _, c := range data[at : at+4] {
		switch {
		case c >= '0' && c <= '9':
			value = value<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			value = value<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			value = value<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return value, true
}

func validateControlID(id string) error {
	if len(id) == 0 || len(id) > 128 {
		return ErrInvalidControlID
	}
	isAlnum := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
	}
	if !isAlnum(id[0]) || !isAlnum(id[len(id)-1]) {
		return ErrInvalidControlID
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		isPunct := b == '.' || b == '_' || b == '-'
		if !isAlnum(b) && !isPunct {
			return ErrInvalidControlID
		}
		if b == '.' && i > 0 && id[i-1] == '.' {
			return ErrInvalidControlID
		}
	}
	return nil
}
