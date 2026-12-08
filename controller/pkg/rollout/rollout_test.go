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

func TestFuturePromotionTimestampCannotWedgeDisableOrCheckRollback(t *testing.T) {
	// CCA-048 regression: after advancing the Controller clock past the 14-day
	// audit window, calling PromoteToEnforce with now = controller time + 30d
	// must NOT wedge subsequent Disable or CheckRollback calls at true
	// controller time with ErrClockRollback.
	for _, tc := range []struct {
		name   string
		action string
		ctrlID string
	}{
		{"disable_at_controller_time", "disable", "cca048_disable"},
		{"check_rollback_at_controller_time", "rollback", "cca048_rollback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := &fakeClock{t: baseTime}
			c, err := NewControllerWithClock(baseTime, fc.Now)
			if err != nil {
				t.Fatalf("NewControllerWithClock: %v", err)
			}
			if err := c.RegisterTunable(tc.ctrlID, MinAuditPeriod, StageAudit, baseTime); err != nil {
				t.Fatalf("RegisterTunable: %v", err)
			}
			tAudit := baseTime.Add(time.Hour)
			fc.set(tAudit)
			if err := c.EnterAudit(tc.ctrlID, tAudit); err != nil {
				t.Fatalf("EnterAudit: %v", err)
			}
			tController := tAudit.Add(MinAuditPeriod + time.Minute)
			fc.set(tController)

			// Caller supplies wall clock 30 days in the future.
			futureCallerNow := tController.Add(30 * 24 * time.Hour)
			if err := c.PromoteToEnforce(tc.ctrlID, highErrorRateTrigger(100), futureCallerNow); err != nil {
				t.Fatalf("PromoteToEnforce: %v", err)
			}
			st, err := c.State(tc.ctrlID)
			if err != nil {
				t.Fatalf("State: %v", err)
			}
			if st.LastTransition.After(tController) || st.EnforcedAt.After(tController) {
				t.Fatalf("CCA-048: future caller timestamp leaked into state: lastTransition=%v enforcedAt=%v controller=%v",
					st.LastTransition, st.EnforcedAt, tController)
			}

			if tc.action == "disable" {
				if err := c.Disable(tc.ctrlID, tController); err != nil {
					t.Fatalf("CCA-048: Disable at controller time failed: %v", err)
				}
				stAfter, _ := c.State(tc.ctrlID)
				if stAfter.Stage != StageOff {
					t.Fatalf("expected StageOff after Disable, got %s", stAfter.Stage)
				}
			} else {
				ev, err := c.CheckRollback(tc.ctrlID, TelemetrySnapshot{
					ObservedAt:    tController,
					TotalRequests: 100,
					Errors:        50,
				})
				if err != nil || ev == nil || ev.ToStage != StageAudit {
					t.Fatalf("CCA-048: CheckRollback at controller time failed: ev=%+v err=%v", ev, err)
				}
			}
		})
	}
}

func TestTriggerPanicTelemetryValidationRingOrderAndSanitization(t *testing.T) {
	fc := &fakeClock{t: baseTime}
	c, err := NewControllerWithClock(baseTime, fc.Now)
	if err != nil {
		t.Fatalf("NewControllerWithClock: %v", err)
	}

	// Explicit empty rollback_target and traversal control IDs rejected.
	for _, tc := range []struct {
		name string
		raw  string
		want error
	}{
		{"explicit_empty_rollback_target", `{"id":"ok_ctrl","initial_stage":"off","audit_period_days":14,"rollback_target":""}`, ErrInvalidRollbackTarget},
		{"embedded_dotdot_id", `{"id":"a..b","initial_stage":"off","audit_period_days":14}`, ErrInvalidControlID},
		{"leading_dash_id", `{"id":"-bad","initial_stage":"off","audit_period_days":14}`, ErrInvalidControlID},
		{"trailing_dot_id", `{"id":"bad.","initial_stage":"off","audit_period_days":14}`, ErrInvalidControlID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := c.RegisterFromSpec([]byte(tc.raw), baseTime); !errors.Is(err, tc.want) {
				t.Fatalf("RegisterFromSpec(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}

	spec, err := c.RegisterFromSpec([]byte(`{"id":"sanitized.ctrl-1","initial_stage":"off","audit_period_days":14}`), baseTime)
	if err != nil || spec.RollbackTarget != StageAudit {
		t.Fatalf("RegisterFromSpec valid = (%+v, %v)", spec, err)
	}
	tAudit := baseTime.Add(time.Second)
	fc.set(tAudit)
	if err := c.EnterAudit(spec.ID, tAudit); err != nil {
		t.Fatalf("EnterAudit: %v", err)
	}

	// Control bytes / ANSI escapes stripped from audit records; ring buffer wraps in chronological order.
	if _, err := c.Evaluate(spec.ID, "req-1\r\n\x1b[31mFAKE", true, "reason\n\t\x1b[0m", tAudit.Add(time.Second)); err != nil {
		t.Fatalf("Evaluate sanitized: %v", err)
	}
	ev0, err := c.AuditEvents(spec.ID)
	if err != nil || len(ev0) != 1 || ev0[0].RequestID != "req-1[31mFAKE" || ev0[0].WouldRefuseReason != "reason[0m" {
		t.Fatalf("unexpected sanitized audit record: %+v err=%v", ev0, err)
	}
	for i := 0; i < DefaultMaxAuditEvents+5; i++ {
		if _, err := c.Evaluate(spec.ID, fmt.Sprintf("seq-%04d", i), true, "ok", tAudit.Add(time.Duration(i+2)*time.Second)); err != nil {
			t.Fatalf("Evaluate(%d): %v", i, err)
		}
	}
	wrapped, err := c.AuditEvents(spec.ID)
	if err != nil || len(wrapped) != DefaultMaxAuditEvents {
		t.Fatalf("wrapped len = %d err=%v", len(wrapped), err)
	}
	if wrapped[0].RequestID != "seq-0005" || wrapped[len(wrapped)-1].RequestID != fmt.Sprintf("seq-%04d", DefaultMaxAuditEvents+4) {
		t.Fatalf("ring chronology broken: first=%q last=%q", wrapped[0].RequestID, wrapped[len(wrapped)-1].RequestID)
	}

	// Promote and verify invalid telemetry rejection + panicking trigger fail-safe rollback.
	tEnf := tAudit.Add(MinAuditPeriod + 2*time.Hour)
	fc.set(tEnf)
	if err := c.PromoteToEnforce(spec.ID, highErrorRateTrigger(100), tEnf); err != nil {
		t.Fatalf("PromoteToEnforce: %v", err)
	}
	if _, err := c.CheckRollback(spec.ID, TelemetrySnapshot{ObservedAt: tEnf.Add(time.Minute), TotalRequests: 10, Errors: 11}); !errors.Is(err, ErrInvalidTelemetry) {
		t.Fatalf("Errors > TotalRequests = %v, want ErrInvalidTelemetry", err)
	}
	if _, err := c.CheckRollback(spec.ID, TelemetrySnapshot{ObservedAt: tEnf.Add(time.Minute), TotalRequests: 10, Refusals: 11}); !errors.Is(err, ErrInvalidTelemetry) {
		t.Fatalf("Refusals > TotalRequests = %v, want ErrInvalidTelemetry", err)
	}

	const panicCtrl = "panic_ctrl"
	if err := c.RegisterTunable(panicCtrl, MinAuditPeriod, StageOff, baseTime); err != nil {
		t.Fatalf("RegisterTunable(panicCtrl): %v", err)
	}
	fc.set(tAudit)
	if err := c.EnterAudit(panicCtrl, tAudit); err != nil {
		t.Fatalf("EnterAudit(panicCtrl): %v", err)
	}
	fc.set(tEnf)
	if err := c.PromoteToEnforce(panicCtrl, func(TelemetrySnapshot) (bool, string) {
		panic("simulated panic in trigger")
	}, tEnf); err != nil {
		t.Fatalf("PromoteToEnforce(panicCtrl): %v", err)
	}
	ev, err := c.CheckRollback(panicCtrl, TelemetrySnapshot{ObservedAt: tEnf.Add(time.Minute), TotalRequests: 50, Errors: 1})
	if err != nil || ev == nil || ev.ToStage != StageOff {
		t.Fatalf("panicking trigger CheckRollback = (%+v, %v), want fail-safe rollback to StageOff", ev, err)
	}
}
