package reconcile

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func validBufferedRoute(backend string) RouteSpec {
	return RouteSpec{
		Namespace:                 "billing",
		Name:                      "refunds-mcp",
		Host:                      "mcp.corp.example",
		PathPrefix:                "/v1/mcp",
		BackendName:               backend,
		Class:                     RouteClassMCP,
		UseInlineDeepPath:         false,
		BodyMode:                  BodyModeBuffered,
		MessageTimeoutMS:          500,
		ExtAuthzFailureModeAllow:  false,
		ExtProcFailureModeAllow:   false,
		ObservabilityMode:         false,
		DisableExtAuthzOverride:   false,
		DisableExtProcOverride:    false,
		StripInboundAuthorization: true,
	}
}

func TestValidateAndEmitEnvoyRoute_FailClosedAdmission(t *testing.T) {
	active := map[string]bool{"payments": true}

	// 1. Valid buffered route passes and emits mandatory Authorization removal (MODE-087).
	emitted, violations := ValidateAndEmitEnvoyRoute(validBufferedRoute("payments"), active)
	if len(violations) != 0 || emitted == nil {
		t.Fatalf("expected valid route to pass, got violations=%v", violations)
	}
	if emitted.ExtAuthzFailureModeAllow || emitted.ExtProcFailureModeAllow || emitted.ObservabilityMode {
		t.Fatalf("emitted route must never enable fail-open or observability settings: %+v", emitted)
	}
	foundAuthStrip := false
	for _, h := range emitted.RequestHeadersToRemove {
		if h == "authorization" {
			foundAuthStrip = true
			break
		}
	}
	if !foundAuthStrip {
		t.Fatalf("emitted route missing authorization removal (MODE-087)")
	}

	// 2. Full-duplex streamed requires ServerHoldsBodyUntilChecked=true and exempts MessageTimeoutMS (MODE-079, MODE-081).
	fd := validBufferedRoute("payments")
	fd.BodyMode = BodyModeFullDuplexStreamed
	fd.MessageTimeoutMS = 0
	fd.ServerHoldsBodyUntilChecked = false
	if _, v := ValidateAndEmitEnvoyRoute(fd, active); len(v) == 0 {
		t.Fatalf("expected full_duplex_streamed without server hold-back to fail (MODE-081)")
	}
	fd.ServerHoldsBodyUntilChecked = true
	if r, v := ValidateAndEmitEnvoyRoute(fd, active); len(v) != 0 || r == nil {
		t.Fatalf("expected full_duplex_streamed with hold-back to pass, got %v", v)
	}

	// 3. Every forbidden setting is rejected (MODE-079..083, MODE-087, RMP-051).
	cases := []struct {
		name    string
		mutate  func(*RouteSpec)
		wantReq string
	}{
		{"unregistered_backend", func(s *RouteSpec) { s.BackendName = "rogue-server" }, "RMP-051"},
		{"ext_authz_fail_open", func(s *RouteSpec) { s.ExtAuthzFailureModeAllow = true }, "MODE-080"},
		{"ext_proc_fail_open", func(s *RouteSpec) { s.ExtProcFailureModeAllow = true }, "MODE-080"},
		{"disable_ext_authz_override", func(s *RouteSpec) { s.DisableExtAuthzOverride = true }, "MODE-083"},
		{"disable_ext_proc_override", func(s *RouteSpec) { s.DisableExtProcOverride = true }, "MODE-083"},
		{"observability_mode", func(s *RouteSpec) { s.ObservabilityMode = true }, "MODE-082"},
		{"plain_streamed", func(s *RouteSpec) { s.BodyMode = BodyModeStreamed }, "MODE-082"},
		{"buffered_partial", func(s *RouteSpec) { s.BodyMode = BodyModeBufferedPartial }, "MODE-082"},
		{"inherited_200ms_default", func(s *RouteSpec) { s.MessageTimeoutMS = 0 }, "MODE-079"},
		{"timeout_below_fast_path", func(s *RouteSpec) { s.MessageTimeoutMS = 249 }, "MODE-079"},
		{"timeout_below_inline_deep_path", func(s *RouteSpec) {
			s.UseInlineDeepPath = true
			s.MessageTimeoutMS = 1249
		}, "MODE-079"},
		{"missing_inbound_auth_strip", func(s *RouteSpec) { s.StripInboundAuthorization = false }, "MODE-087"},
		{"path_traversal", func(s *RouteSpec) { s.PathPrefix = "/v1/../admin" }, "RMP-051"},
		{"path_percent_encoding", func(s *RouteSpec) { s.PathPrefix = "/v1/%2e%2e/admin" }, "RMP-051"},
		{"path_query", func(s *RouteSpec) { s.PathPrefix = "/v1/mcp?debug=1" }, "RMP-051"},
		{"path_fragment", func(s *RouteSpec) { s.PathPrefix = "/v1/mcp#frag" }, "RMP-051"},
		{"path_semicolon", func(s *RouteSpec) { s.PathPrefix = "/v1/mcp;matrix=1" }, "RMP-051"},
		{"path_dot_segment", func(s *RouteSpec) { s.PathPrefix = "/v1/./admin" }, "RMP-051"},
		{"path_trailing_dot", func(s *RouteSpec) { s.PathPrefix = "/v1/." }, "RMP-051"},
		{"path_root_dot", func(s *RouteSpec) { s.PathPrefix = "/." }, "RMP-051"},
		{"wildcard_host", func(s *RouteSpec) { s.Host = "*.corp.example" }, "RMP-051"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := validBufferedRoute("payments")
			tc.mutate(&spec)
			r, v := ValidateAndEmitEnvoyRoute(spec, active)
			if r != nil || len(v) == 0 {
				t.Fatalf("case %s: expected rejection, got route=%+v", tc.name, r)
			}
			matched := false
			for _, viol := range v {
				if viol.Requirement == tc.wantReq {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("case %s: expected requirement %s in violations %v", tc.name, tc.wantReq, v)
			}
		})
	}
}

func TestBufferedMessageTimeoutExceedsSelectedInspectionDeadlines(t *testing.T) {
	for _, tc := range []struct {
		name   string
		inline bool
		floor  uint64
	}{
		{"fast inspection", false, FastPathDeadlineMS},
		{"fast and inline deep inspection", true, FastPathDeadlineMS + InlineDeepPathDeadlineMS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := validBufferedRoute("payments")
			route.UseInlineDeepPath = tc.inline
			active := map[string]bool{"payments": true}
			route.MessageTimeoutMS = tc.floor
			if emitted, violations := ValidateAndEmitEnvoyRoute(route, active); emitted != nil || len(violations) != 1 || violations[0].Requirement != "MODE-079" {
				t.Fatalf("timeout equal to %d ms must fail MODE-079, got %v", tc.floor, violations)
			}
			route.MessageTimeoutMS++
			if emitted, violations := ValidateAndEmitEnvoyRoute(route, active); emitted == nil || len(violations) != 0 {
				t.Fatalf("timeout above %d ms must pass, got %v", tc.floor, violations)
			}
		})
	}
}

func TestControlPlaneReconciler_RegistryQuorumRollbackAndQuarantine(t *testing.T) {
	rec := NewControlPlaneReconciler(60 * time.Second)

	// 1. Single reviewer refused (RMP-051).
	err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      "aaaa",
		VerifiedReviewerCount: 1,
		Backends:              []string{"payments"},
	})
	if !errors.Is(err, ErrInsufficientReviewers) {
		t.Fatalf("expected ErrInsufficientReviewers, got %v", err)
	}

	// 2. Two reviewers accepted at v2.
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               2,
		PayloadDigestHex:      "bbbb",
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments", "crm"},
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 3. Reconciling route to registered backend succeeds.
	if _, v := rec.ReconcileRoute(validBufferedRoute("payments")); len(v) != 0 {
		t.Fatalf("expected route to reconcile, got %v", v)
	}
	if got := len(rec.Snapshot().Routes); got != 1 {
		t.Fatalf("expected 1 active route, got %d", got)
	}

	// 4. Rollback to v1 and conflicting digest at v2 are both refused.
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      "aaaa",
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments"},
	}); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused on downgrade, got %v", err)
	}
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               2,
		PayloadDigestHex:      "cccc",
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments"},
	}); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused on conflicting digest, got %v", err)
	}

	// 5. Quarantining drifted backend immediately evicts its routes from xDS snapshot!
	rec.QuarantineBackend("payments")
	if got := len(rec.Snapshot().Routes); got != 0 {
		t.Fatalf("expected quarantined backend's route to be evicted, got %d", got)
	}
	if _, v := rec.ReconcileRoute(validBufferedRoute("payments")); len(v) == 0 {
		t.Fatalf("expected new route to quarantined backend to be refused")
	}
}

func TestControlPlaneReconciler_PolicyCanaryRollbackAndConvergence(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)
	rec := NewControlPlaneReconciler(60 * time.Second)
	thresholds := CanaryThresholds{
		MinSamples:               100,
		MaxDenialRateIncreaseBPS: 200,
		MaxErrorRateIncreaseBPS:  50,
	}
	baseline := TrafficMetrics{TotalRequests: 1000, Denials: 10, Errors: 0}

	// Cannot publish before canary passes (POL-141).
	if err := rec.BeginPolicyRollout(5, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout: %v", err)
	}
	if _, err := rec.PublishPolicy(t0); !errors.Is(err, ErrCanaryNotPassed) {
		t.Fatalf("expected ErrCanaryNotPassed in draft, got %v", err)
	}
	if err := rec.MarkShadowEvaluated(); err != nil {
		t.Fatalf("MarkShadowEvaluated: %v", err)
	}
	if err := rec.StartCanary(); err != nil {
		t.Fatalf("StartCanary: %v", err)
	}

	// Denial jump triggers automatic rollback (POL-135).
	st, err := rec.ObserveCanary(baseline, TrafficMetrics{TotalRequests: 100, Denials: 10, Errors: 0})
	if err != nil {
		t.Fatalf("ObserveCanary: %v", err)
	}
	if st.Stage != RolloutStageRolledBack || st.ActiveVersion != 0 || st.RollbackCause == "" {
		t.Fatalf("expected automatic rollback on denial jump, got %+v", st)
	}
	if _, err := rec.PublishPolicy(t0); !errors.Is(err, ErrCanaryNotPassed) {
		t.Fatalf("expected publish refused after rollback, got %v", err)
	}

	// Clean canary passes and publishes v6 (POL-141).
	if err := rec.BeginPolicyRollout(6, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v6: %v", err)
	}
	_ = rec.MarkShadowEvaluated()
	_ = rec.StartCanary()
	st, err = rec.ObserveCanary(baseline, TrafficMetrics{TotalRequests: 100, Denials: 2, Errors: 0})
	if err != nil || st.Stage != RolloutStageCanaryPassed {
		t.Fatalf("expected canary passed, got %+v err=%v", st, err)
	}
	st, err = rec.PublishPolicy(t0)
	if err != nil || st.Stage != RolloutStagePublished || st.ActiveVersion != 6 {
		t.Fatalf("expected published v6, got %+v err=%v", st, err)
	}

	// Convergence within 60s rollout window (POL-142).
	rec.RegisterEngines(map[string]uint64{"engine-a": 6, "engine-b": 5})
	c1 := rec.CheckConvergence(t0.Add(30 * time.Second))
	if c1.Converged || c1.AlertTriggered {
		t.Fatalf("expected in-progress without alert at +30s, got %+v", c1)
	}
	c2 := rec.CheckConvergence(t0.Add(61 * time.Second))
	if c2.Converged || !c2.AlertTriggered || len(c2.LaggingEngines) != 1 || c2.LaggingEngines[0] != "engine-b" {
		t.Fatalf("expected lagging alert for engine-b at +61s, got %+v", c2)
	}
	rec.ReportEngineVersion("engine-b", 6)
	c3 := rec.CheckConvergence(t0.Add(62 * time.Second))
	if !c3.Converged || c3.AlertTriggered {
		t.Fatalf("expected converged after engine-b catches up, got %+v", c3)
	}
}

func TestControlPlaneReconciler_ConcurrentRaceSafety(t *testing.T) {
	rec := NewControlPlaneReconciler(30 * time.Second)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      "deadbeef",
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments"},
	}); err != nil {
		t.Fatalf("ApplyRegistrySnapshot: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_, _ = rec.ReconcileRoute(validBufferedRoute("payments"))
				_ = rec.Snapshot()
				rec.ReportEngineVersion("engine-1", 1)
				_ = rec.CheckConvergence(time.Unix(1800000000, 0))
			}
		}()
	}
	wg.Wait()
}
