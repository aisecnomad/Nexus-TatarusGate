package rollout

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

var baseTime = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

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
	c, err := NewController(baseTime)
	if err != nil {
		t.Fatalf("NewController: %v", err)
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
	if err := c.PromoteToEnforce(ctrl, highErrorRateTrigger(100), almostTwoWeeks); !errors.Is(err, ErrAuditWindowIncomplete) {
		t.Fatalf("premature promote = %v, want ErrAuditWindowIncomplete", err)
	}

	// Promotion without a rollback trigger MUST fail closed.
	twoWeeks := tAudit.Add(MinAuditPeriod)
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

func TestCheckRollbackUnlockedReentrantAndPanicFailSafeAndTelemetryGuards(t *testing.T) {
	c, err := NewController(baseTime)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	const ctrl = "reentrant_ctrl"
	if err := c.RegisterTunable(ctrl, MinAuditPeriod, StageAudit, baseTime); err != nil {
		t.Fatalf("RegisterTunable: %v", err)
	}
	tAudit := baseTime.Add(time.Minute)
	if err := c.EnterAudit(ctrl, tAudit); err != nil {
		t.Fatalf("EnterAudit: %v", err)
	}
	tEnf := tAudit.Add(MinAuditPeriod)

	// 1. Re-entrant trigger calling c.State() MUST NOT deadlock (AG-AUD-018, TG-AUD-071).
	reentrantTrigger := func(s TelemetrySnapshot) (bool, string) {
		st, stateErr := c.State(ctrl)
		if stateErr != nil || st.Stage != StageEnforce {
			return true, "unexpected state"
		}
		return false, ""
	}
	if err := c.PromoteToEnforce(ctrl, reentrantTrigger, tEnf); err != nil {
		t.Fatalf("PromoteToEnforce: %v", err)
	}

	// Invalid telemetry (Errors > TotalRequests or Refusals > TotalRequests) fails closed.
	if _, err := c.CheckRollback(ctrl, TelemetrySnapshot{
		ObservedAt:    tEnf.Add(time.Minute),
		TotalRequests: 10,
		Errors:        11,
	}); !errors.Is(err, ErrInvalidTelemetry) {
		t.Fatalf("Errors > TotalRequests = %v, want ErrInvalidTelemetry", err)
	}
	if _, err := c.CheckRollback(ctrl, TelemetrySnapshot{
		ObservedAt:    tEnf.Add(time.Minute),
		TotalRequests: 10,
		Refusals:      11,
	}); !errors.Is(err, ErrInvalidTelemetry) {
		t.Fatalf("Refusals > TotalRequests = %v, want ErrInvalidTelemetry", err)
	}

	// Non-firing CheckRollback advances lastObservedAt, blocking replay of older telemetry.
	tObs2 := tEnf.Add(2 * time.Minute)
	if ev, err := c.CheckRollback(ctrl, TelemetrySnapshot{
		ObservedAt:    tObs2,
		TotalRequests: 100,
		Errors:        1,
	}); err != nil || ev != nil {
		t.Fatalf("healthy re-entrant CheckRollback = (%v, %v), want (nil, nil)", ev, err)
	}
	if _, err := c.CheckRollback(ctrl, TelemetrySnapshot{
		ObservedAt:    tEnf.Add(time.Minute),
		TotalRequests: 100,
		Errors:        1,
	}); !errors.Is(err, ErrClockRollback) {
		t.Fatalf("replayed older telemetry = %v, want ErrClockRollback", err)
	}

	// 2. Panicking trigger fails SAFE by triggering rollback without leaking panic!
	const panicCtrl = "panic_ctrl"
	if err := c.RegisterTunable(panicCtrl, MinAuditPeriod, StageOff, baseTime); err != nil {
		t.Fatalf("RegisterTunable(panicCtrl): %v", err)
	}
	if err := c.EnterAudit(panicCtrl, tAudit); err != nil {
		t.Fatalf("EnterAudit(panicCtrl): %v", err)
	}
	panickingTrigger := func(TelemetrySnapshot) (bool, string) {
		panic("simulated nil pointer dereference in trigger")
	}
	if err := c.PromoteToEnforce(panicCtrl, panickingTrigger, tEnf); err != nil {
		t.Fatalf("PromoteToEnforce(panicCtrl): %v", err)
	}
	ev, err := c.CheckRollback(panicCtrl, TelemetrySnapshot{
		ObservedAt:    tEnf.Add(time.Minute),
		TotalRequests: 50,
		Errors:        1,
	})
	if err != nil || ev == nil || ev.ToStage != StageOff {
		t.Fatalf("panicking trigger CheckRollback = (%+v, %v), want rollback to StageOff", ev, err)
	}
	st, err := c.State(panicCtrl)
	if err != nil || st.Stage != StageOff || !st.EnforcedAt.IsZero() {
		t.Fatalf("post-panic State = (%+v, %v), want StageOff and zero EnforcedAt", st, err)
	}
}

func TestSanitizationRingOrderDisableCleanupSpecEdgeCasesAndControlID(t *testing.T) {
	c, err := NewController(baseTime)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	// RegisterFromSpec + explicit empty rollback_target + traversal control IDs rejected.
	for _, tc := range []struct {
		name string
		raw  string
		want error
	}{
		{"explicit_empty_rollback_target", `{"id":"ok_ctrl","initial_stage":"off","audit_period_days":14,"rollback_target":""}`, ErrInvalidRollbackTarget},
		{"dot_id", `{"id":".","initial_stage":"off","audit_period_days":14}`, ErrInvalidControlID},
		{"dotdot_id", `{"id":"..","initial_stage":"off","audit_period_days":14}`, ErrInvalidControlID},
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
	if err := c.EnterAudit(spec.ID, tAudit); err != nil {
		t.Fatalf("EnterAudit: %v", err)
	}

	// Evaluate strips control chars / ANSI escape sequences and caps RequestID/Reason lengths.
	dirtyReq := "req-1\r\n\x1b[31mFAKE_LOG\x00" + string(make([]byte, 200))
	dirtyReason := "reason\n\t\x1b[0m"
	res, err := c.Evaluate(spec.ID, dirtyReq, true, dirtyReason, tAudit.Add(time.Second))
	if err != nil || !res.Allow || !res.WouldRefuse {
		t.Fatalf("Evaluate sanitized = (%+v, %v)", res, err)
	}
	events, err := c.AuditEvents(spec.ID)
	if err != nil || len(events) != 1 {
		t.Fatalf("AuditEvents = (%+v, %v)", events, err)
	}
	if len(events[0].RequestID) > MaxAuditRequestIDBytes || events[0].WouldRefuseReason != "reason[0m" {
		t.Fatalf("sanitized audit record unexpected: %+v", events[0])
	}

	// Backdated Evaluate fails closed with ErrClockRollback.
	if _, err := c.Evaluate(spec.ID, "req-old", true, "r", baseTime); !errors.Is(err, ErrClockRollback) {
		t.Fatalf("backdated Evaluate = %v, want ErrClockRollback", err)
	}

	// Ring buffer preserves chronological order after wrapping past DefaultMaxAuditEvents.
	for i := 0; i < DefaultMaxAuditEvents+5; i++ {
		if _, err := c.Evaluate(spec.ID, fmt.Sprintf("seq-%04d", i), true, "ok", tAudit.Add(time.Duration(i+2)*time.Second)); err != nil {
			t.Fatalf("Evaluate(%d): %v", i, err)
		}
	}
	wrapped, err := c.AuditEvents(spec.ID)
	if err != nil || len(wrapped) != DefaultMaxAuditEvents {
		t.Fatalf("wrapped len = %d, err = %v", len(wrapped), err)
	}
	if wrapped[0].RequestID != "seq-0005" || wrapped[len(wrapped)-1].RequestID != fmt.Sprintf("seq-%04d", DefaultMaxAuditEvents+4) {
		t.Fatalf("ring chronology broken: first=%q last=%q", wrapped[0].RequestID, wrapped[len(wrapped)-1].RequestID)
	}

	// Disable clears stale audit events and enforcedAt.
	if err := c.Disable(spec.ID, tAudit.Add(time.Hour)); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	afterDisable, err := c.AuditEvents(spec.ID)
	if err != nil || len(afterDisable) != 0 {
		t.Fatalf("AuditEvents after Disable = (%d, %v), want 0", len(afterDisable), err)
	}
}
