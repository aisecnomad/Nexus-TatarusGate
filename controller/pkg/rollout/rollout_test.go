package rollout

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

var baseTime = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// fakeClock is a controllable Clock for lifecycle tests: the test advances it
// in step with the fake wall-clock timestamps passed to the stage methods,
// so the promotion window is measured on the injected clock (M-140-2).
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) set(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.t = t
}

func highErrorRateTrigger(maxErrorBPS uint64) RollbackTrigger {
	return func(s TelemetrySnapshot) (bool, string) {
		if s.TotalRequests == 0 {
			return false, ""
		}
		if s.Errors*10000 > s.TotalRequests*maxErrorBPS {
			return true, fmt.Sprintf("error rate exceeded %d bps", maxErrorBPS)
		}
		return false, ""
	}
}

func TestPhase0FoundationsCannotEnterOffOrAuditMode(t *testing.T) {
	c, err := NewController(baseTime)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	foundations := []string{
		"revocation_service",
		"freshness_heartbeat",
		"release_provenance_gate",
		"local_receipt_spool",
		"telemetry_tracing",
		"spiffe_workload_mtls",
	}
	for _, id := range foundations {
		st, err := c.State(id)
		if err != nil {
			t.Fatalf("State(%s): %v", id, err)
		}
		if st.Class != ClassPhase0Foundation || st.Stage != StageAlwaysEnforce {
			t.Fatalf("foundation %s has class=%s stage=%s, want always_enforce", id, st.Class, st.Stage)
		}
		if err := c.RegisterTunable(id, MinAuditPeriod, StageAudit, baseTime); !errors.Is(err, ErrFoundationHasNoAuditMode) {
			t.Fatalf("RegisterTunable(%s) = %v, want ErrFoundationHasNoAuditMode", id, err)
		}
		if err := c.EnterAudit(id, baseTime.Add(time.Minute)); !errors.Is(err, ErrFoundationHasNoAuditMode) {
			t.Fatalf("EnterAudit(%s) = %v, want ErrFoundationHasNoAuditMode", id, err)
		}
		if err := c.Disable(id, baseTime.Add(time.Minute)); !errors.Is(err, ErrFoundationHasNoAuditMode) {
			t.Fatalf("Disable(%s) = %v, want ErrFoundationHasNoAuditMode", id, err)
		}
		if _, err := c.CheckRollback(id, TelemetrySnapshot{ObservedAt: baseTime.Add(time.Minute), TotalRequests: 100, Errors: 100}); !errors.Is(err, ErrFoundationHasNoAuditMode) {
			t.Fatalf("CheckRollback(%s) = %v, want ErrFoundationHasNoAuditMode", id, err)
		}
		// Candidate refusal on a foundation MUST refuse immediately.
		res, err := c.Evaluate(id, "req-1", true, "revoked", baseTime.Add(time.Minute))
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", id, err)
		}
		if res.Allow || res.Stage != StageAlwaysEnforce {
			t.Fatalf("foundation %s did not enforce refusal: %+v", id, res)
		}
	}

	// Custom registered Phase 0 foundation is equally protected.
	if err := c.RegisterFoundation("custom_phase0_anchor", baseTime); err != nil {
		t.Fatalf("RegisterFoundation: %v", err)
	}
	if err := c.EnterAudit("custom_phase0_anchor", baseTime.Add(time.Second)); !errors.Is(err, ErrFoundationHasNoAuditMode) {
		t.Fatalf("EnterAudit(custom_phase0_anchor) = %v, want ErrFoundationHasNoAuditMode", err)
	}
}

func TestTunableControlFullLifecycleOffAuditEnforceAndAutoRollback(t *testing.T) {
	fc := &fakeClock{t: baseTime}
	c, err := NewControllerWithClock(baseTime, fc.Now)
	if err != nil {
		t.Fatalf("NewControllerWithClock: %v", err)
	}

	const ctrl = "dlp_outbound_scanner"
	if err := c.RegisterTunable(ctrl, MinAuditPeriod, StageAudit, baseTime); err != nil {
		t.Fatalf("RegisterTunable: %v", err)
	}

	// 1. Default state is StageOff; candidate refusals are allowed without audit recording.
	st, err := c.State(ctrl)
	if err != nil || st.Stage != StageOff {
		t.Fatalf("initial stage = %v (err=%v), want StageOff", st.Stage, err)
	}
	res, err := c.Evaluate(ctrl, "req-off", true, "dlp_secret_detected", baseTime.Add(time.Second))
	if err != nil || !res.Allow || res.WouldRefuse {
		t.Fatalf("StageOff Evaluate = %+v, err=%v; want Allow=true WouldRefuse=false", res, err)
	}

	// Cannot jump directly from StageOff -> StageEnforce.
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), baseTime.Add(20*24*time.Hour)); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("direct Off->Enforce = %v, want ErrInvalidTransition", err)
	}

	// 2. Enter StageAudit; would-be refusals are recorded without refusing traffic.
	tAudit := baseTime.Add(time.Hour)
	fc.set(tAudit)
	if err := c.EnterAudit(ctrl, tAudit); err != nil {
		t.Fatalf("EnterAudit: %v", err)
	}
	res, err = c.Evaluate(ctrl, "req-audit-1", true, "dlp_secret_detected", tAudit.Add(time.Minute))
	if err != nil || !res.Allow || !res.WouldRefuse || res.Stage != StageAudit {
		t.Fatalf("StageAudit Evaluate = %+v, err=%v", res, err)
	}
	events, err := c.AuditEvents(ctrl)
	if err != nil || len(events) != 1 || events[0].RequestID != "req-audit-1" {
		t.Fatalf("AuditEvents = %+v, err=%v", events, err)
	}

	// Promotion 1 second short of 14 days MUST fail closed.
	almostTwoWeeks := tAudit.Add(MinAuditPeriod - time.Second)
	fc.set(almostTwoWeeks)
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), almostTwoWeeks); !errors.Is(err, ErrAuditWindowIncomplete) {
		t.Fatalf("premature promote = %v, want ErrAuditWindowIncomplete", err)
	}

	// Promotion without a rollback trigger MUST fail closed.
	twoWeeks := tAudit.Add(MinAuditPeriod)
	fc.set(twoWeeks)
	if err := c.PromoteToEnforce(ctrl, nil, twoWeeks); !errors.Is(err, ErrMissingRollbackTrigger) {
		t.Fatalf("nil trigger promote = %v, want ErrMissingRollbackTrigger", err)
	}

	// Clock rollback before AuditStartedAt MUST fail closed.
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), tAudit.Add(-time.Minute)); !errors.Is(err, ErrClockRollback) {
		t.Fatalf("clock rollback promote = %v, want ErrClockRollback", err)
	}

	// 3. Valid promotion at exactly 14 days with rollback trigger attached.
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), twoWeeks); err != nil {
		t.Fatalf("PromoteToEnforce: %v", err)
	}
	res, err = c.Evaluate(ctrl, "req-enforce-1", true, "dlp_secret_detected", twoWeeks.Add(time.Second))
	if err != nil || res.Allow || res.Stage != StageEnforce {
		t.Fatalf("StageEnforce Evaluate = %+v, err=%v; want Allow=false", res, err)
	}

	// Healthy telemetry keeps enforcement active.
	ev, err := c.CheckRollback(ctrl, TelemetrySnapshot{
		ObservedAt:    twoWeeks.Add(time.Minute),
		TotalRequests: 1000,
		Errors:        5, // 50 bps <= 100 bps
	})
	if err != nil || ev != nil {
		t.Fatalf("healthy CheckRollback = %+v, err=%v; want nil", ev, err)
	}

	// 4. Elevated error rate trips automatic rollback to StageAudit and resets audit clock.
	tRollback := twoWeeks.Add(2 * time.Minute)
	fc.set(tRollback)
	ev, err = c.CheckRollback(ctrl, TelemetrySnapshot{
		ObservedAt:    tRollback,
		TotalRequests: 1000,
		Errors:        50, // 500 bps > 100 bps
	})
	if err != nil || ev == nil {
		t.Fatalf("tripped CheckRollback = %+v, err=%v; want RollbackEvent", ev, err)
	}
	if ev.FromStage != StageEnforce || ev.ToStage != StageAudit {
		t.Fatalf("unexpected rollback event: %+v", ev)
	}

	// Immediately attempting to re-promote after rollback MUST fail (fresh 2-week window required).
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), tRollback.Add(time.Hour)); !errors.Is(err, ErrAuditWindowIncomplete) {
		t.Fatalf("re-promote right after rollback = %v, want ErrAuditWindowIncomplete", err)
	}

	// Traffic is allowed again in StageAudit after rollback.
	res, err = c.Evaluate(ctrl, "req-post-rollback", true, "dlp_secret_detected", tRollback.Add(time.Second))
	if err != nil || !res.Allow || !res.WouldRefuse || res.Stage != StageAudit {
		t.Fatalf("post-rollback Evaluate = %+v, err=%v", res, err)
	}
}

func TestPromoteToEnforceIgnoresCallerSuppliedFutureWallClock(t *testing.T) {
	// M-140-2 regression: a caller-supplied future `now` must not satisfy the
	// 14-day audit window. Only time elapsed on the Controller's own clock
	// counts.
	fc := &fakeClock{t: baseTime}
	c, err := NewControllerWithClock(baseTime, fc.Now)
	if err != nil {
		t.Fatalf("NewControllerWithClock: %v", err)
	}

	const ctrl = "future_wall_clock_probe"
	if err := c.RegisterTunable(ctrl, MinAuditPeriod, StageAudit, baseTime); err != nil {
		t.Fatalf("RegisterTunable: %v", err)
	}
	tAudit := baseTime.Add(time.Hour)
	fc.set(tAudit)
	if err := c.EnterAudit(ctrl, tAudit); err != nil {
		t.Fatalf("EnterAudit: %v", err)
	}

	// Only 1 hour has elapsed on the Controller clock, but the caller claims
	// 15 days have passed on the wall clock. Promotion MUST fail closed.
	fc.set(tAudit.Add(time.Hour))
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), tAudit.Add(15*24*time.Hour)); !errors.Is(err, ErrAuditWindowIncomplete) {
		t.Fatalf("future wall-clock promote = %v, want ErrAuditWindowIncomplete", err)
	}

	// After a genuine 14 days on the Controller clock, promotion succeeds.
	fc.set(tAudit.Add(MinAuditPeriod))
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), tAudit.Add(MinAuditPeriod)); err != nil {
		t.Fatalf("PromoteToEnforce after genuine window: %v", err)
	}
}

func TestStrictControlSpecParserRejectsInvalidAndPhase0Specs(t *testing.T) {
	valid := []byte(`{"id":"prompt_injection_filter","initial_stage":"off","audit_period_days":14,"rollback_target":"audit"}`)
	spec, err := ParseControlSpecStrictly(valid)
	if err != nil {
		t.Fatalf("ParseControlSpecStrictly(valid): %v", err)
	}
	if spec.ID != "prompt_injection_filter" || spec.InitialStage != StageOff || spec.AuditPeriodDays != 14 {
		t.Fatalf("unexpected parsed spec: %+v", spec)
	}

	badCases := []struct {
		name string
		raw  string
		want error
	}{
		{
			name: "unknown_field",
			raw:  `{"id":"new_ctrl","initial_stage":"off","audit_period_days":14,"bypass":true}`,
			want: ErrInvalidConfig,
		},
		{
			name: "trailing_json",
			raw:  `{"id":"new_ctrl","initial_stage":"off","audit_period_days":14}{"extra":1}`,
			want: ErrInvalidConfig,
		},
		{
			name: "phase0_foundation",
			raw:  `{"id":"revocation_service","initial_stage":"off","audit_period_days":14}`,
			want: ErrFoundationHasNoAuditMode,
		},
		{
			name: "ships_directly_in_enforce",
			raw:  `{"id":"new_ctrl","initial_stage":"enforce","audit_period_days":14}`,
			want: ErrInvalidTransition,
		},
		{
			name: "ships_directly_in_audit",
			raw:  `{"id":"new_ctrl","initial_stage":"audit","audit_period_days":14}`,
			want: ErrInvalidTransition,
		},
		{
			name: "audit_period_below_two_weeks",
			raw:  `{"id":"new_ctrl","initial_stage":"off","audit_period_days":13}`,
			want: ErrAuditPeriodTooShort,
		},
		{
			name: "invalid_rollback_target",
			raw:  `{"id":"new_ctrl","initial_stage":"off","audit_period_days":14,"rollback_target":"enforce"}`,
			want: ErrInvalidRollbackTarget,
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseControlSpecStrictly([]byte(tc.raw))
			if !errors.Is(err, tc.want) {
				t.Fatalf("ParseControlSpecStrictly(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestConcurrentEvaluationAndAuditLogBound(t *testing.T) {
	c, err := NewController(baseTime)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	const ctrl = "egress_domain_classifier"
	if err := c.RegisterTunable(ctrl, MinAuditPeriod, StageOff, baseTime); err != nil {
		t.Fatalf("RegisterTunable: %v", err)
	}
	if err := c.EnterAudit(ctrl, baseTime.Add(time.Second)); err != nil {
		t.Fatalf("EnterAudit: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_, evalErr := c.Evaluate(ctrl, fmt.Sprintf("w%d-%d", worker, i), true, "egress_blocked", baseTime.Add(time.Minute))
				if evalErr != nil {
					t.Errorf("Evaluate: %v", evalErr)
				}
			}
		}(g)
	}
	wg.Wait()

	st, err := c.State(ctrl)
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	if st.AuditEventCount != 1600 {
		t.Fatalf("AuditEventCount = %d, want 1600", st.AuditEventCount)
	}
	events, err := c.AuditEvents(ctrl)
	if err != nil {
		t.Fatalf("AuditEvents: %v", err)
	}
	if len(events) != DefaultMaxAuditEvents {
		t.Fatalf("retained AuditEvents = %d, want bounded cap %d", len(events), DefaultMaxAuditEvents)
	}
}

func TestAuditPeriodUpperBoundAndNullJSONRefused(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want error
	}{
		{
			name: "top_level_null",
			raw:  "null",
			want: ErrInvalidConfig,
		},
		{
			name: "top_level_array",
			raw:  "[]",
			want: ErrInvalidConfig,
		},
		{
			name: "exceeds_max_days",
			raw:  `{"id":"new_ctrl","initial_stage":"off","audit_period_days":366}`,
			want: ErrAuditPeriodTooLong,
		},
		{
			name: "int64_duration_overflow_boundary",
			raw:  `{"id":"new_ctrl","initial_stage":"off","audit_period_days":106752}`,
			want: ErrAuditPeriodTooLong,
		},
		{
			name: "int64_duration_wraparound_to_positive",
			raw:  `{"id":"new_ctrl","initial_stage":"off","audit_period_days":213518}`,
			want: ErrAuditPeriodTooLong,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseControlSpecStrictly([]byte(tc.raw)); !errors.Is(err, tc.want) {
				t.Fatalf("ParseControlSpecStrictly(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}

	c, err := NewController(baseTime)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	if err := c.RegisterTunable("bounded_ctrl", MaxAuditPeriod+time.Second, StageAudit, baseTime); !errors.Is(err, ErrAuditPeriodTooLong) {
		t.Fatalf("RegisterTunable(> MaxAuditPeriod) = %v, want ErrAuditPeriodTooLong", err)
	}
	if err := c.RegisterTunable("max_ctrl", MaxAuditPeriod, StageAudit, baseTime); err != nil {
		t.Fatalf("RegisterTunable(MaxAuditPeriod) unexpected error: %v", err)
	}
}

func TestParseControlSpecStrictlyRejectsSmugglingAndMalformedInputs(t *testing.T) {
	pad := make([]byte, MaxControlSpecBytes)
	for i := range pad {
		pad[i] = 'a'
	}
	tooLarge := `{"id":"` + string(pad) + `","initial_stage":"off","audit_period_days":14}`
	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{
			name: "duplicate_key",
			raw:  []byte(`{"id":"ctrl_a","id":"ctrl_b","initial_stage":"off","audit_period_days":14}`),
			want: ErrInvalidConfig,
		},
		{
			name: "duplicate_escaped_key",
			raw:  []byte(`{"id":"ctrl_a","\u0069d":"ctrl_b","initial_stage":"off","audit_period_days":14}`),
			want: ErrInvalidConfig,
		},
		{
			name: "case_folded_field",
			raw:  []byte(`{"id":"ctrl_a","INITIAL_STAGE":"off","audit_period_days":14}`),
			want: ErrInvalidConfig,
		},
		{
			name: "fractional_days",
			raw:  []byte(`{"id":"ctrl_a","initial_stage":"off","audit_period_days":14.0}`),
			want: ErrInvalidConfig,
		},
		{
			name: "exponent_days",
			raw:  []byte(`{"id":"ctrl_a","initial_stage":"off","audit_period_days":1.4e1}`),
			want: ErrInvalidConfig,
		},
		{
			name: "invalid_utf8",
			raw:  []byte("{\"id\":\"ctrl_\xff\",\"initial_stage\":\"off\",\"audit_period_days\":14}"),
			want: ErrInvalidConfig,
		},
		{
			name: "lone_surrogate",
			raw:  []byte(`{"id":"ctrl_\ud800","initial_stage":"off","audit_period_days":14}`),
			want: ErrInvalidConfig,
		},
		{
			name: "non_json_formfeed_whitespace",
			raw:  []byte("\f{\"id\":\"ctrl_a\",\"initial_stage\":\"off\",\"audit_period_days\":14}"),
			want: ErrInvalidConfig,
		},
		{
			name: "oversized_payload",
			raw:  []byte(tooLarge),
			want: ErrInvalidConfig,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseControlSpecStrictly(tc.raw); !errors.Is(err, tc.want) {
				t.Fatalf("ParseControlSpecStrictly(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestCheckRollbackTriggerCanInspectControllerWithoutDeadlockAndBoundsStrings(t *testing.T) {
	fc := &fakeClock{t: baseTime}
	c, err := NewControllerWithClock(baseTime, fc.Now)
	if err != nil {
		t.Fatalf("NewControllerWithClock: %v", err)
	}

	for _, badID := range []string{".", "..", "..."} {
		if err := c.RegisterTunable(badID, MinAuditPeriod, StageAudit, baseTime); !errors.Is(err, ErrInvalidControlID) {
			t.Fatalf("RegisterTunable(%q) = %v, want ErrInvalidControlID", badID, err)
		}
	}

	const ctrl = "reentrant_trigger_probe"
	if err := c.RegisterTunable(ctrl, MinAuditPeriod, StageAudit, baseTime); err != nil {
		t.Fatalf("RegisterTunable: %v", err)
	}
	tAudit := baseTime.Add(time.Hour)
	fc.set(tAudit)
	if err := c.EnterAudit(ctrl, tAudit); err != nil {
		t.Fatalf("EnterAudit: %v", err)
	}

	// Oversized UTF-8 strings in Evaluate are truncated cleanly on rune boundaries.
	hugeReq := strings.Repeat("r", MaxAuditFieldBytes-1) + "é" + strings.Repeat("x", 64)
	hugeReason := strings.Repeat("w", MaxAuditFieldBytes-1) + "é" + strings.Repeat("y", 64)
	res, err := c.Evaluate(ctrl, hugeReq, true, hugeReason, tAudit.Add(time.Minute))
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.RefuseCode) > MaxAuditFieldBytes {
		t.Fatalf("RefuseCode len = %d, want <= %d", len(res.RefuseCode), MaxAuditFieldBytes)
	}
	events, err := c.AuditEvents(ctrl)
	if err != nil || len(events) != 1 {
		t.Fatalf("AuditEvents: len=%d err=%v", len(events), err)
	}
	if len(events[0].RequestID) != MaxAuditFieldBytes-1 || len(events[0].WouldRefuseReason) != MaxAuditFieldBytes-1 {
		t.Fatalf("expected UTF-8 rune-safe truncation at %d bytes, got req=%d reason=%d",
			MaxAuditFieldBytes-1, len(events[0].RequestID), len(events[0].WouldRefuseReason))
	}

	tEnforce := tAudit.Add(MinAuditPeriod)
	fc.set(tEnforce)
	reentrantTrigger := func(s TelemetrySnapshot) (bool, string) {
		if _, err := c.State(ctrl); err != nil {
			t.Errorf("reentrant State failed: %v", err)
		}
		if _, err := c.AuditEvents(ctrl); err != nil {
			t.Errorf("reentrant AuditEvents failed: %v", err)
		}
		_ = c.ControlIDs()
		return true, strings.Repeat("z", MaxRolloutReasonBytes+200)
	}
	if err := c.PromoteToEnforce(ctrl, reentrantTrigger, tEnforce); err != nil {
		t.Fatalf("PromoteToEnforce: %v", err)
	}

	ev, err := c.CheckRollback(ctrl, TelemetrySnapshot{
		ObservedAt:    tEnforce.Add(time.Minute),
		TotalRequests: 100,
		Errors:        50,
	})
	if err != nil || ev == nil {
		t.Fatalf("CheckRollback = (%v, %v), want rollback event", ev, err)
	}
	if len(ev.Reason) != MaxRolloutReasonBytes {
		t.Fatalf("RollbackEvent.Reason len = %d, want %d", len(ev.Reason), MaxRolloutReasonBytes)
	}
}

// auditedAndEnforcing returns a Controller whose tunable control ctrl has
// completed a genuine 14-day audit window on the injected clock and been
// promoted at the true time, plus the fake clock positioned at that time.
func auditedAndEnforcing(t *testing.T, ctrl string) (*Controller, *fakeClock, time.Time) {
	t.Helper()
	fc := &fakeClock{t: baseTime}
	c, err := NewControllerWithClock(baseTime, fc.Now)
	if err != nil {
		t.Fatalf("NewControllerWithClock: %v", err)
	}
	if err := c.RegisterTunable(ctrl, MinAuditPeriod, StageAudit, baseTime); err != nil {
		t.Fatalf("RegisterTunable: %v", err)
	}
	if err := c.EnterAudit(ctrl, baseTime); err != nil {
		t.Fatalf("EnterAudit: %v", err)
	}
	tPromote := baseTime.Add(MinAuditPeriod)
	fc.set(tPromote)
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), tPromote); err != nil {
		t.Fatalf("PromoteToEnforce: %v", err)
	}
	return c, fc, tPromote
}

func TestFutureCallerTimePromoteRefusedThenTrueTimeDisableSucceeds(t *testing.T) {
	// CCA-048 regression: a future caller-supplied `now` used to be recorded
	// as lastTransition, after which every real-time Disable and CheckRollback
	// failed with ErrClockRollback while enforcement continued. This test
	// covers the promote-then-Disable path; rollback is covered by
	// TestFutureCallerTimeCannotPoisonDisableOrRollbackTimestamp.
	const ctrl = "wedge_probe"
	fc := &fakeClock{t: baseTime}
	c, err := NewControllerWithClock(baseTime, fc.Now)
	if err != nil {
		t.Fatalf("NewControllerWithClock: %v", err)
	}
	if err := c.RegisterTunable(ctrl, MinAuditPeriod, StageAudit, baseTime); err != nil {
		t.Fatalf("RegisterTunable: %v", err)
	}
	if err := c.EnterAudit(ctrl, baseTime); err != nil {
		t.Fatalf("EnterAudit: %v", err)
	}
	tTrue := baseTime.Add(MinAuditPeriod)
	fc.set(tTrue)

	// A promotion stamped far in the future is refused and leaves the stage
	// untouched; the true-time promotion then succeeds.
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), tTrue.Add(400*24*time.Hour)); !errors.Is(err, ErrClockAhead) {
		t.Fatalf("future-stamped promote = %v; want ErrClockAhead", err)
	}
	if st, _ := c.State(ctrl); st.Stage != StageAudit {
		t.Fatalf("stage after refused promote = %v, want %v", st.Stage, StageAudit)
	}
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), tTrue); err != nil {
		t.Fatalf("true-time promote: %v", err)
	}

	// Real-time Disable succeeds.
	fc.set(tTrue.Add(time.Hour))
	if err := c.Disable(ctrl, tTrue.Add(time.Hour)); err != nil {
		t.Fatalf("Disable at true time = %v, want success", err)
	}
	if st, _ := c.State(ctrl); st.Stage != StageOff {
		t.Fatalf("stage after Disable = %v, want %v", st.Stage, StageOff)
	}
}

func TestFutureCallerTimeRefusedOnEveryTimestampedEntryPoint(t *testing.T) {
	fc := &fakeClock{t: baseTime}
	c, err := NewControllerWithClock(baseTime, fc.Now)
	if err != nil {
		t.Fatalf("NewControllerWithClock: %v", err)
	}
	future := baseTime.Add(15 * 24 * time.Hour)

	if err := c.RegisterFoundation("future_foundation", future); !errors.Is(err, ErrClockAhead) {
		t.Fatalf("RegisterFoundation with future now succeeded")
	}
	if err := c.RegisterTunable("future_tunable", MinAuditPeriod, StageAudit, future); !errors.Is(err, ErrClockAhead) {
		t.Fatalf("RegisterTunable with future now succeeded")
	}
	if _, err := c.State("future_tunable"); !errors.Is(err, ErrControlNotFound) {
		t.Fatalf("refused registration left a control behind: %v", err)
	}

	const ctrl = "future_enter_audit"
	if err := c.RegisterTunable(ctrl, MinAuditPeriod, StageAudit, baseTime); err != nil {
		t.Fatalf("RegisterTunable: %v", err)
	}
	if err := c.EnterAudit(ctrl, future); !errors.Is(err, ErrClockAhead) {
		t.Fatalf("EnterAudit with future now succeeded")
	}
	if st, _ := c.State(ctrl); st.Stage != StageOff {
		t.Fatalf("stage after refused EnterAudit = %v, want %v", st.Stage, StageOff)
	}
	// The refused call must not have poisoned the transition timestamp.
	if err := c.EnterAudit(ctrl, baseTime.Add(time.Minute)); err != nil {
		t.Fatalf("true-time EnterAudit after refused future call: %v", err)
	}
}

func TestFutureCallerTimeCannotPoisonDisableOrRollbackTimestamp(t *testing.T) {
	const ctrl = "future_disable_probe"
	c, fc, tPromote := auditedAndEnforcing(t, ctrl)

	// A future-stamped Disable is refused and does not change the stage.
	future := tPromote.Add(400 * 24 * time.Hour)
	if err := c.Disable(ctrl, future); !errors.Is(err, ErrClockAhead) {
		t.Fatalf("Disable with future now succeeded")
	}
	if st, _ := c.State(ctrl); st.Stage != StageEnforce {
		t.Fatalf("stage after refused Disable = %v, want %v", st.Stage, StageEnforce)
	}

	// A future-stamped telemetry snapshot cannot trigger rollback either.
	ev, err := c.CheckRollback(ctrl, TelemetrySnapshot{ObservedAt: future, TotalRequests: 1000, Errors: 500})
	if !errors.Is(err, ErrClockAhead) || ev != nil {
		t.Fatalf("CheckRollback with future ObservedAt = (%+v, %v), want refusal", ev, err)
	}

	// Real-time rollback still works afterwards.
	fc.set(tPromote.Add(time.Hour))
	ev, err = c.CheckRollback(ctrl, TelemetrySnapshot{ObservedAt: tPromote.Add(time.Hour), TotalRequests: 1000, Errors: 500})
	if err != nil || ev == nil {
		t.Fatalf("true-time CheckRollback = (%+v, %v), want rollback event", ev, err)
	}
}

func TestDisableAndRollbackAreNotBlockedByStaleTimestamp(t *testing.T) {
	// Disable and automatic rollback only move toward less enforcement, so a
	// timestamp inside the tolerated skew that is older than lastTransition
	// must not block them, and lastTransition must never move backwards.
	const skew = time.Minute

	t.Run("disable", func(t *testing.T) {
		const ctrl = "stale_disable_probe"
		fc := &fakeClock{t: baseTime}
		c, err := NewControllerWithClock(baseTime, fc.Now)
		if err != nil {
			t.Fatalf("NewControllerWithClock: %v", err)
		}
		if err := c.RegisterTunable(ctrl, MinAuditPeriod, StageAudit, baseTime); err != nil {
			t.Fatalf("RegisterTunable: %v", err)
		}
		if err := c.EnterAudit(ctrl, baseTime); err != nil {
			t.Fatalf("EnterAudit: %v", err)
		}
		tTrue := baseTime.Add(MinAuditPeriod)
		fc.set(tTrue)
		ahead := tTrue.Add(skew)
		if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), ahead); err != nil {
			t.Fatalf("PromoteToEnforce(ahead): %v", err)
		}
		if err := c.Disable(ctrl, tTrue); err != nil {
			t.Fatalf("Disable(stale) = %v, want success", err)
		}
		st, _ := c.State(ctrl)
		if st.Stage != StageOff || st.LastTransition.Before(ahead) {
			t.Fatalf("state after Disable(stale) = %+v", st)
		}
	})

	t.Run("rollback", func(t *testing.T) {
		const ctrl = "stale_rollback_probe"
		fc := &fakeClock{t: baseTime}
		c, err := NewControllerWithClock(baseTime, fc.Now)
		if err != nil {
			t.Fatalf("NewControllerWithClock: %v", err)
		}
		if err := c.RegisterTunable(ctrl, MinAuditPeriod, StageAudit, baseTime); err != nil {
			t.Fatalf("RegisterTunable: %v", err)
		}
		if err := c.EnterAudit(ctrl, baseTime); err != nil {
			t.Fatalf("EnterAudit: %v", err)
		}
		tTrue := baseTime.Add(MinAuditPeriod)
		fc.set(tTrue)
		// Promotion recorded slightly ahead of the controller clock.
		ahead := tTrue.Add(skew)
		if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), ahead); err != nil {
			t.Fatalf("PromoteToEnforce(ahead): %v", err)
		}
		// Telemetry observed at the true time is older than lastTransition
		// but must still be able to trip the automatic rollback.
		ev, err := c.CheckRollback(ctrl, TelemetrySnapshot{ObservedAt: tTrue, TotalRequests: 1000, Errors: 500})
		if err != nil || ev == nil {
			t.Fatalf("CheckRollback(stale) = (%+v, %v), want rollback event", ev, err)
		}
		st, _ := c.State(ctrl)
		if st.Stage != StageAudit || st.LastTransition.Before(ahead) {
			t.Fatalf("state after stale rollback = %+v", st)
		}
	})
}
