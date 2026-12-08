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
		EnvoyVersion:              EnvoyVersion{Major: 1, Minor: 40, Patch: 0},
		UseInlineDeepPath:         false,
		UseHoldMode:               false,
		BodyMode:                  BodyModeBuffered,
		MessageTimeoutMS:          600,
		ExtAuthzFailureModeAllow:  false,
		ExtProcFailureModeAllow:   false,
		ObservabilityMode:         false,
		AllowModeOverride:         false,
		DisableExtAuthzOverride:   false,
		DisableExtProcOverride:    false,
		StripInboundAuthorization: true,
	}
}

func TestValidateAndEmitEnvoyRoute_FailClosedAdmission(t *testing.T) {
	active := map[string]bool{"payments": true}

	// 1. Valid buffered route passes and emits mandatory fail-closed fields and full untrusted header denylist.
	emitted, violations := ValidateAndEmitEnvoyRoute(validBufferedRoute("payments"), active)
	if len(violations) != 0 || emitted == nil {
		t.Fatalf("expected valid route to pass, got violations=%v", violations)
	}
	if emitted.ExtAuthzFailureModeAllow || emitted.ExtProcFailureModeAllow || emitted.ObservabilityMode || emitted.AllowModeOverride {
		t.Fatalf("emitted route must never enable fail-open, observability, or mode override settings: %+v", emitted)
	}
	if !emitted.EnvoyVersion.IsSupported() {
		t.Fatalf("emitted route missing supported EnvoyVersion: %+v", emitted.EnvoyVersion)
	}
	requiredRemoved := []string{
		"authorization",
		"baggage",
		"x-forwarded-client-cert",
		"x-forwarded-for",
		"x-forwarded-host",
		"x-forwarded-proto",
		"x-forwarded-user",
		"x-forwarded-email",
		"x-tatarus-subject",
		"x-tatarus-txn",
		"x-tatarus-zone",
		"x-tatarus-taint",
		"x-tatarus-approved",
		"x-tatarus-operation-id",
		"x-tatarus-trace-id",
		"x-tatarus-approval-ticket",
		"mcp-method",
		"mcp-name",
		"mcp-protocol-version",
		"mcp-session-id",
	}
	removedSet := make(map[string]bool, len(emitted.RequestHeadersToRemove))
	for _, h := range emitted.RequestHeadersToRemove {
		removedSet[h] = true
	}
	for _, want := range requiredRemoved {
		if !removedSet[want] {
			t.Fatalf("emitted route missing untrusted header removal %q", want)
		}
	}
	prefixSet := make(map[string]bool, len(emitted.RequestHeaderPrefixesToRemove))
	for _, p := range emitted.RequestHeaderPrefixesToRemove {
		prefixSet[p] = true
	}
	for _, wantPrefix := range []string{"x-tatarus-", "mcp-"} {
		if !prefixSet[wantPrefix] {
			t.Fatalf("emitted route missing untrusted header prefix removal %q", wantPrefix)
		}
	}
	for _, sampleHeader := range []string{
		"Baggage",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"X-Tatarus-Partner-Sig",
		"X-Tatarus-Operation-Id",
		"Mcp-Param-Amount",
		"Mcp-Method",
	} {
		if !IsUntrustedEdgeHeader(sampleHeader) {
			t.Fatalf("IsUntrustedEdgeHeader(%q) = false, want true", sampleHeader)
		}
	}
	if IsUntrustedEdgeHeader("content-type") {
		t.Fatal("IsUntrustedEdgeHeader(\"content-type\") = true, want false")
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

	// 3. Every forbidden setting is rejected (MODE-074, MODE-079..083, MODE-087, RMP-051).
	cases := []struct {
		name    string
		mutate  func(*RouteSpec)
		wantReq string
	}{
		{"unregistered_backend", func(s *RouteSpec) { s.BackendName = "rogue-server" }, "RMP-051"},
		{"zero_envoy_version", func(s *RouteSpec) { s.EnvoyVersion = EnvoyVersion{} }, "MODE-074"},
		{"envoy_1_39_unsupported", func(s *RouteSpec) { s.EnvoyVersion = EnvoyVersion{Major: 1, Minor: 39, Patch: 9} }, "MODE-074"},
		{"ext_authz_fail_open", func(s *RouteSpec) { s.ExtAuthzFailureModeAllow = true }, "MODE-080"},
		{"ext_proc_fail_open", func(s *RouteSpec) { s.ExtProcFailureModeAllow = true }, "MODE-080"},
		{"disable_ext_authz_override", func(s *RouteSpec) { s.DisableExtAuthzOverride = true }, "MODE-083"},
		{"disable_ext_proc_override", func(s *RouteSpec) { s.DisableExtProcOverride = true }, "MODE-083"},
		{"observability_mode", func(s *RouteSpec) { s.ObservabilityMode = true }, "MODE-082"},
		{"allow_mode_override", func(s *RouteSpec) { s.AllowModeOverride = true }, "MODE-082"},
		{"plain_streamed", func(s *RouteSpec) { s.BodyMode = BodyModeStreamed }, "MODE-082"},
		{"buffered_partial", func(s *RouteSpec) { s.BodyMode = BodyModeBufferedPartial }, "MODE-082"},
		{"inherited_200ms_default", func(s *RouteSpec) { s.MessageTimeoutMS = 0 }, "MODE-079"},
		{"legacy_251ms_timeout_rejected", func(s *RouteSpec) { s.MessageTimeoutMS = 251 }, "MODE-079"},
		{"legacy_500ms_timeout_rejected", func(s *RouteSpec) { s.MessageTimeoutMS = 500 }, "MODE-079"},
		{"timeout_equal_base_floor", func(s *RouteSpec) { s.MessageTimeoutMS = 520 }, "MODE-079"},
		{"legacy_1251ms_inline_deep_path_rejected", func(s *RouteSpec) {
			s.UseInlineDeepPath = true
			s.MessageTimeoutMS = 1251
		}, "MODE-079"},
		{"timeout_equal_hold_floor", func(s *RouteSpec) {
			s.UseHoldMode = true
			s.MessageTimeoutMS = 2520
		}, "MODE-079"},
		{"timeout_equal_inline_and_hold_floor", func(s *RouteSpec) {
			s.UseInlineDeepPath = true
			s.UseHoldMode = true
			s.MessageTimeoutMS = 3520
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
	if got := RequiredInspectionDeadlineMS(false); got != 520 {
		t.Fatalf("RequiredInspectionDeadlineMS(false) = %d, want 520", got)
	}
	if got := RequiredInspectionDeadlineMS(true); got != 1520 {
		t.Fatalf("RequiredInspectionDeadlineMS(true) = %d, want 1520", got)
	}

	for _, tc := range []struct {
		name   string
		inline bool
		hold   bool
		floor  uint64
	}{
		{"base_fast_path_and_exchange", false, false, 520},
		{"inline_deep_path", true, false, 1520},
		{"hold_mode", false, true, 2520},
		{"inline_deep_path_and_hold_mode", true, true, 3520},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RequiredRouteDeadlineMS(tc.inline, tc.hold); got != tc.floor {
				t.Fatalf("RequiredRouteDeadlineMS(%t, %t) = %d, want %d", tc.inline, tc.hold, got, tc.floor)
			}
			route := validBufferedRoute("payments")
			route.UseInlineDeepPath = tc.inline
			route.UseHoldMode = tc.hold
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

	// 3b. Cross-namespace and same-namespace duplicate (Host, PathPrefix) collisions are refused.
	crossNS := validBufferedRoute("crm")
	crossNS.Namespace = "other-ns"
	crossNS.Name = "shadow-route"
	crossNS.Host = "MCP.CORP.EXAMPLE" // case-folded host must still collide
	if emitted, v := rec.ReconcileRoute(crossNS); emitted != nil || len(v) == 0 {
		t.Fatalf("expected cross-namespace (Host, PathPrefix) collision to fail, got route=%+v", emitted)
	}
	if got := len(rec.Snapshot().Routes); got != 1 {
		t.Fatalf("colliding route must not enter snapshot, got %d routes", got)
	}
	// Updating the existing route (same namespace/name) remains allowed.
	updated := validBufferedRoute("crm")
	updated.MessageTimeoutMS = 700
	if emitted, v := rec.ReconcileRoute(updated); emitted == nil || len(v) != 0 {
		t.Fatalf("expected same route update to succeed, got %v", v)
	}
	// Re-point back to payments for quarantine check.
	if emitted, v := rec.ReconcileRoute(validBufferedRoute("payments")); emitted == nil || len(v) != 0 {
		t.Fatalf("expected same route re-update to succeed, got %v", v)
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
	// Once evicted, another route may claim the freed (Host, PathPrefix).
	if emitted, v := rec.ReconcileRoute(crossNS); emitted == nil || len(v) != 0 {
		t.Fatalf("expected freed (Host, PathPrefix) to be usable after quarantine eviction, got %v", v)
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

	// Vacuous zero-Engine convergence must be false even before any bundle is published.
	if c0 := rec.CheckConvergence(t0); c0.Converged {
		t.Fatalf("CheckConvergence with 0 registered engines must be false, got %+v", c0)
	}

	// MinSamples == 0 must be refused (prevents zero-sample canary promotion).
	if err := rec.BeginPolicyRollout(5, CanaryThresholds{MinSamples: 0}); !errors.Is(err, ErrInvalidThresholds) {
		t.Fatalf("expected ErrInvalidThresholds for MinSamples == 0, got %v", err)
	}

	// Cannot publish before canary passes (POL-141).
	if err := rec.BeginPolicyRollout(5, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout: %v", err)
	}
	// Overlapping active rollouts in Draft, ShadowEvaluated, CanaryRunning must be refused.
	if err := rec.BeginPolicyRollout(6, thresholds); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition overlapping Draft rollout, got %v", err)
	}
	if _, err := rec.PublishPolicy(t0); !errors.Is(err, ErrCanaryNotPassed) {
		t.Fatalf("expected ErrCanaryNotPassed in draft, got %v", err)
	}
	if err := rec.MarkShadowEvaluated(); err != nil {
		t.Fatalf("MarkShadowEvaluated: %v", err)
	}
	if err := rec.BeginPolicyRollout(6, thresholds); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition overlapping ShadowEvaluated rollout, got %v", err)
	}
	if err := rec.StartCanary(); err != nil {
		t.Fatalf("StartCanary: %v", err)
	}
	if err := rec.BeginPolicyRollout(6, thresholds); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition overlapping CanaryRunning rollout, got %v", err)
	}

	// Zero canary requests must never promote canary when MinSamples >= 1.
	stZero, err := rec.ObserveCanary(baseline, TrafficMetrics{TotalRequests: 0})
	if err != nil || stZero.Stage != RolloutStageCanaryRunning {
		t.Fatalf("zero canary requests changed stage unexpectedly: %+v err=%v", stZero, err)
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
	// Reusing rejected candidate version v5 must be refused.
	if err := rec.BeginPolicyRollout(5, thresholds); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused reusing rejected version 5, got %v", err)
	}
	// Starting a lower version (v4 < rejected v5) must also be refused.
	if err := rec.BeginPolicyRollout(4, thresholds); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused for version below rejected 5, got %v", err)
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
	// Overlapping rollout while in CanaryPassed must also be refused.
	if err := rec.BeginPolicyRollout(7, thresholds); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition overlapping CanaryPassed rollout, got %v", err)
	}
	st, err = rec.PublishPolicy(t0)
	if err != nil || st.Stage != RolloutStagePublished || st.ActiveVersion != 6 {
		t.Fatalf("expected published v6, got %+v err=%v", st, err)
	}

	// Zero engines with ActiveVersion > 0 must remain non-converged and alert after rolloutWindow.
	if cEmpty := rec.CheckConvergence(t0.Add(30 * time.Second)); cEmpty.Converged || cEmpty.AlertTriggered {
		t.Fatalf("expected non-converged without alert for 0 engines at +30s, got %+v", cEmpty)
	}
	if cEmptyLate := rec.CheckConvergence(t0.Add(61 * time.Second)); cEmptyLate.Converged || !cEmptyLate.AlertTriggered {
		t.Fatalf("expected non-converged WITH alert for 0 engines at +61s, got %+v", cEmptyLate)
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

	// Starting v7 and rolling back MUST preserve v6's PublishedAt so convergence alerts keep firing!
	if err := rec.BeginPolicyRollout(7, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v7: %v", err)
	}
	_ = rec.MarkShadowEvaluated()
	_ = rec.StartCanary()
	st7, err := rec.ObserveCanary(baseline, TrafficMetrics{TotalRequests: 100, Denials: 0, Errors: 50})
	if err != nil || st7.Stage != RolloutStageRolledBack || st7.ActiveVersion != 6 {
		t.Fatalf("expected rollback to v6, got %+v err=%v", st7, err)
	}
	if !st7.PublishedAt.Equal(t0) {
		t.Fatalf("PublishedAt zeroed or changed on rollback: got %v, want %v", st7.PublishedAt, t0)
	}
	cAfterRB := rec.CheckConvergence(t0.Add(61 * time.Second))
	if cAfterRB.Converged || !cAfterRB.AlertTriggered || len(cAfterRB.LaggingEngines) != 1 || cAfterRB.LaggingEngines[0] != "engine-b" {
		t.Fatalf("convergence alert silenced after rollback: %+v", cAfterRB)
	}
	// Reusing v7 after error-jump rollback must also be refused.
	if err := rec.BeginPolicyRollout(7, thresholds); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused reusing rejected version 7, got %v", err)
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

func TestEdgeHeaderStrippingSliceIsolationAndRollbackConvergence(t *testing.T) {
	// 1. Expanded headers, prefixes, and underscore-folded auth aliases from tatarus-envoy (#173).
	for _, hdr := range []string{
		"Proxy-Authorization",
		"Forwarded",
		"X-Real-Ip",
		"X-Client-Cert",
		"X-Envoy-Internal",
		"x_tatarus_subject",
		"authoriza_tion",
		"proxy_authorization",
		"mcp_method",
	} {
		if !IsUntrustedEdgeHeader(hdr) {
			t.Fatalf("IsUntrustedEdgeHeader(%q) = false, want true", hdr)
		}
	}

	// 2. Returned route and snapshot slice mutations must not alias internal state.
	rec := NewControlPlaneReconciler(30 * time.Second)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      "deadbeef",
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments"},
	}); err != nil {
		t.Fatalf("ApplyRegistrySnapshot: %v", err)
	}
	rt, violations := rec.ReconcileRoute(validBufferedRoute("payments"))
	if len(violations) != 0 || rt == nil {
		t.Fatalf("ReconcileRoute failed: %v", violations)
	}
	origFirst := rt.RequestHeadersToRemove[0]
	origPrefix := rt.RequestHeaderPrefixesToRemove[0]
	rt.RequestHeadersToRemove[0] = "tampered"
	rt.RequestHeaderPrefixesToRemove[0] = "tampered-"

	snap := rec.Snapshot()
	if snap.Routes[0].RequestHeadersToRemove[0] != origFirst || snap.Routes[0].RequestHeaderPrefixesToRemove[0] != origPrefix {
		t.Fatalf("caller mutation aliased reconciler state")
	}
	snap.Routes[0].RequestHeadersToRemove[0] = "tampered-snap"
	snap2 := rec.Snapshot()
	if snap2.Routes[0].RequestHeadersToRemove[0] != origFirst {
		t.Fatalf("snapshot mutation aliased reconciler state")
	}

	// 3. Engines stuck on a higher rolled-back canary version (ver > target) must count as non-converged (CC-SWARM-015).
	t0 := time.Unix(1800000000, 0).UTC()
	rec.RegisterEngines(map[string]uint64{"canary-engine": 7})
	thresholds := CanaryThresholds{MinSamples: 10, MaxDenialRateIncreaseBPS: 100, MaxErrorRateIncreaseBPS: 100}
	if err := rec.BeginPolicyRollout(6, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v6: %v", err)
	}
	_ = rec.MarkShadowEvaluated()
	_ = rec.StartCanary()
	base := TrafficMetrics{TotalRequests: 10, Denials: 0, Errors: 0}
	if _, err := rec.ObserveCanary(base, base); err != nil {
		t.Fatalf("ObserveCanary: %v", err)
	}
	if _, err := rec.PublishPolicy(t0); err != nil {
		t.Fatalf("PublishPolicy v6: %v", err)
	}
	conv := rec.CheckConvergence(t0.Add(31 * time.Second))
	if conv.Converged || !conv.AlertTriggered || len(conv.LaggingEngines) != 1 || conv.LaggingEngines[0] != "canary-engine" {
		t.Fatalf("expected rolled-back engine with v7 != active v6 to report non-converged, got %+v", conv)
	}
}
