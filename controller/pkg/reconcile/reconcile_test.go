package reconcile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func validBufferedRoute(backend string) RouteSpec {
	return RouteSpec{
		Namespace:                      "billing",
		Name:                           "refunds-mcp",
		Host:                           "mcp.corp.example",
		PathPrefix:                     "/v1/mcp",
		BackendName:                    backend,
		Class:                          RouteClassMCP,
		EnvoyVersion:                   EnvoyVersion{Major: 1, Minor: 40, Patch: 0},
		UseInlineDeepPath:              false,
		UseHoldMode:                    false,
		RequestHeaderMode:              HeaderModeSend,
		BodyMode:                       BodyModeBuffered,
		RequestTrailerMode:             TrailerModeSend,
		ResponseHeaderMode:             HeaderModeSend,
		ResponseBodyMode:               BodyModeBuffered,
		ResponseTrailerMode:            TrailerModeSend,
		MessageTimeoutMS:               600,
		ExtAuthzFailureModeAllow:       false,
		ExtProcFailureModeAllow:        false,
		ObservabilityMode:              false,
		AllowModeOverride:              false,
		DisableExtAuthzOverride:        false,
		DisableExtProcOverride:         false,
		PerRouteProcessingModeOverride: false,
		StripInboundAuthorization:      true,
	}
}

func TestValidateAndEmitEnvoyRoute_FailClosedAdmission(t *testing.T) {
	active := map[string]bool{"payments": true}

	// 1. Valid buffered route passes and emits mandatory fail-closed fields and full untrusted header denylist.
	emitted, violations := ValidateAndEmitEnvoyRoute(validBufferedRoute("payments"), active)
	if len(violations) != 0 || emitted == nil {
		t.Fatalf("expected valid route to pass, got violations=%v", violations)
	}
	if emitted.ExtAuthzFailureModeAllow || emitted.ExtProcFailureModeAllow || emitted.ObservabilityMode || emitted.AllowModeOverride || emitted.PerRouteProcessingModeOverride {
		t.Fatalf("emitted route must never enable fail-open, observability, or mode override settings: %+v", emitted)
	}
	if emitted.RequestHeaderMode != HeaderModeSend || emitted.RequestTrailerMode != TrailerModeSend || emitted.ResponseHeaderMode != HeaderModeSend || emitted.ResponseBodyMode != BodyModeBuffered || emitted.ResponseTrailerMode != TrailerModeSend {
		t.Fatalf("emitted route missing explicit request/response inspection modes: %+v", emitted)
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

	// 2. Full-duplex streamed requires ServerHoldsBodyUntilChecked=true on both directions
	// and Request/ResponseTrailerMode=send to exempt MessageTimeoutMS (MODE-079, MODE-081, CC-SWARM-004).
	fd := validBufferedRoute("payments")
	fd.BodyMode = BodyModeFullDuplexStreamed
	fd.ResponseBodyMode = BodyModeFullDuplexStreamed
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
		{"per_route_processing_mode_override", func(s *RouteSpec) { s.PerRouteProcessingModeOverride = true }, "MODE-083"},
		{"observability_mode", func(s *RouteSpec) { s.ObservabilityMode = true }, "MODE-082"},
		{"allow_mode_override", func(s *RouteSpec) { s.AllowModeOverride = true }, "MODE-082"},
		{"request_header_mode_skip", func(s *RouteSpec) { s.RequestHeaderMode = HeaderModeSkip }, "MODE-081"},
		{"request_header_mode_empty", func(s *RouteSpec) { s.RequestHeaderMode = "" }, "MODE-081"},
		{"request_trailer_mode_skip", func(s *RouteSpec) { s.RequestTrailerMode = TrailerModeSkip }, "MODE-081"},
		{"request_trailer_mode_empty", func(s *RouteSpec) { s.RequestTrailerMode = "" }, "MODE-081"},
		{"response_header_mode_skip", func(s *RouteSpec) { s.ResponseHeaderMode = HeaderModeSkip }, "MODE-076"},
		{"response_header_mode_empty", func(s *RouteSpec) { s.ResponseHeaderMode = "" }, "MODE-076"},
		{"response_body_mode_none", func(s *RouteSpec) { s.ResponseBodyMode = BodyModeNone }, "MODE-082"},
		{"response_body_mode_empty", func(s *RouteSpec) { s.ResponseBodyMode = "" }, "MODE-082"},
		{"response_body_mode_streamed", func(s *RouteSpec) { s.ResponseBodyMode = BodyModeStreamed }, "MODE-082"},
		{"response_body_mode_buffered_partial", func(s *RouteSpec) { s.ResponseBodyMode = BodyModeBufferedPartial }, "MODE-082"},
		{"response_trailer_mode_skip", func(s *RouteSpec) { s.ResponseTrailerMode = TrailerModeSkip }, "MODE-081"},
		{"response_trailer_mode_empty", func(s *RouteSpec) { s.ResponseTrailerMode = "" }, "MODE-081"},
		{"response_trailer_mode_unknown", func(s *RouteSpec) { s.ResponseTrailerMode = TrailerMode("bogus") }, "MODE-082"},
		{"asymmetric_full_duplex_zero_timeout", func(s *RouteSpec) {
			s.BodyMode = BodyModeFullDuplexStreamed
			s.ResponseBodyMode = BodyModeBuffered
			s.ServerHoldsBodyUntilChecked = true
			s.MessageTimeoutMS = 0
		}, "MODE-079"},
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
	rec := newUnsignedTestReconciler(60 * time.Second)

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
	// Pin the reconciler clock before t0 so the automatic v5 rollback is recorded
	// before the v6 publish at t0; a publish may never precede RolledBackAt
	// (CA-M9.2), so a wall clock here would make the test date-dependent.
	rec := newUnsignedTestReconcilerWithClock(60*time.Second, func() time.Time { return t0.Add(-time.Minute) })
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
	rec := newUnsignedTestReconciler(30 * time.Second)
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

func TestUntrustedHeaderContractParity(t *testing.T) {
	path := filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "untrusted-headers", "policy.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read untrusted-header contract: %v", err)
	}
	var policy struct {
		Exact              []string `json:"exact"`
		Prefixes           []string `json:"prefixes"`
		UntrustedSpellings []string `json:"untrusted_spellings"`
		TrustedSpellings   []string `json:"trusted_spellings"`
	}
	if err := json.Unmarshal(raw, &policy); err != nil {
		t.Fatalf("parse untrusted-header contract: %v", err)
	}
	if !reflect.DeepEqual(policy.Exact, UntrustedHeadersStrippedAtEdge) {
		t.Fatalf("exact denylist drifted from the contract\ncontract: %#v\ngo: %#v", policy.Exact, UntrustedHeadersStrippedAtEdge)
	}
	if !reflect.DeepEqual(policy.Prefixes, UntrustedHeaderPrefixesStrippedAtEdge) {
		t.Fatalf("prefix denylist drifted from the contract\ncontract: %#v\ngo: %#v", policy.Prefixes, UntrustedHeaderPrefixesStrippedAtEdge)
	}
	for _, spelling := range policy.UntrustedSpellings {
		if !IsUntrustedEdgeHeader(spelling) {
			t.Fatalf("IsUntrustedEdgeHeader(%q) = false, want true", spelling)
		}
	}
	for _, spelling := range policy.TrustedSpellings {
		if IsUntrustedEdgeHeader(spelling) {
			t.Fatalf("IsUntrustedEdgeHeader(%q) = true, want false", spelling)
		}
	}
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
	rec := newUnsignedTestReconciler(30 * time.Second)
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

func TestRegistryDSSEQuorumParentContinuityAndPersistentQuarantine(t *testing.T) {
	pubA, privA := deterministicEd25519Key(t, 0x11)
	pubB, privB := deterministicEd25519Key(t, 0x22)
	_, privRogue := deterministicEd25519Key(t, 0x33)

	rec := newUnsignedTestReconciler(30 * time.Second)
	if err := rec.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "rev-a", PersonID: "alice", PublicKey: pubA},
		{KeyID: "rev-b", PersonID: "bob", PublicKey: pubB},
	}); err != nil {
		t.Fatalf("ConfigureRegistryTrust: %v", err)
	}

	// Pre-registration quarantine (CC-SWARM-031): billing quarantined BEFORE v1 registers it!
	rec.QuarantineBackend("billing")

	// F102-1: Unsigned snapshot claiming VerifiedReviewerCount=2 is REFUSED when trust is configured.
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      "deadbeef",
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments", "billing"},
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected ErrInvalidSnapshotSignature on unsigned snapshot, got %v", err)
	}

	// Single valid reviewer + rogue signer fails 2-reviewer quorum.
	badSnap := buildSignedRegistrySnapshot(t, 1, "", []string{"payments", "billing"}, map[string]string{"payments": "payments-team", "billing": "billing"},
		map[string][]byte{"rev-a": privA, "rogue": privRogue})
	if err := rec.ApplyRegistrySnapshot(badSnap); !errors.Is(err, ErrInsufficientReviewers) {
		t.Fatalf("expected ErrInsufficientReviewers on 1-valid-1-rogue DSSE snapshot, got %v", err)
	}

	// Valid 2-reviewer v1 snapshot succeeds; pre-quarantined "billing" stays quarantined!
	v1 := buildSignedRegistrySnapshot(t, 1, "", []string{"payments", "billing"}, map[string]string{"payments": "payments-team", "billing": "billing"},
		map[string][]byte{"rev-a": privA, "rev-b": privB})
	if err := rec.ApplyRegistrySnapshot(v1); err != nil {
		t.Fatalf("ApplyRegistrySnapshot v1: %v", err)
	}
	billingRoute := validBufferedRoute("billing")
	if emitted, v := rec.ReconcileRoute(billingRoute); emitted != nil || len(v) == 0 {
		t.Fatalf("pre-quarantined billing backend must reject routes after v1 registration")
	}

	// Quarantine "payments", then v2 drops "payments", then v3 re-adds "payments" (CC-SWARM-031):
	// quarantine MUST persist until explicit UnquarantineBackend!
	rec.QuarantineBackend("payments")

	// F102-2: Wrong ParentDigestHex on v2 is refused!
	v2BadParent := buildSignedRegistrySnapshot(t, 2, "0000000000000000000000000000000000000000000000000000000000000000", []string{"billing"}, map[string]string{"billing": "billing"},
		map[string][]byte{"rev-a": privA, "rev-b": privB})
	if err := rec.ApplyRegistrySnapshot(v2BadParent); !errors.Is(err, ErrParentDigestMismatch) {
		t.Fatalf("expected ErrParentDigestMismatch on broken parent chain, got %v", err)
	}

	v2 := buildSignedRegistrySnapshot(t, 2, v1.PayloadDigestHex, []string{"billing"}, map[string]string{"billing": "billing"},
		map[string][]byte{"rev-a": privA, "rev-b": privB})
	if err := rec.ApplyRegistrySnapshot(v2); err != nil {
		t.Fatalf("ApplyRegistrySnapshot v2: %v", err)
	}
	v3 := buildSignedRegistrySnapshot(t, 3, v2.PayloadDigestHex, []string{"payments", "billing"}, map[string]string{"payments": "payments-team", "billing": "billing"},
		map[string][]byte{"rev-a": privA, "rev-b": privB})
	if err := rec.ApplyRegistrySnapshot(v3); err != nil {
		t.Fatalf("ApplyRegistrySnapshot v3: %v", err)
	}

	payRoute := validBufferedRoute("payments")
	payRoute.Namespace = "payments-team"
	if emitted, v := rec.ReconcileRoute(payRoute); emitted != nil || len(v) == 0 {
		t.Fatalf("drop/re-add across snapshots must NOT launder quarantine (CC-SWARM-031)")
	}
	if err := rec.UnquarantineBackend("payments"); err != nil {
		t.Fatalf("UnquarantineBackend: %v", err)
	}
	if emitted, v := rec.ReconcileRoute(payRoute); emitted == nil || len(v) != 0 {
		t.Fatalf("expected route admission after explicit UnquarantineBackend, got %v", v)
	}
}

func TestCrossNamespaceShadowingHostBackendGrantsAndStageConvergence(t *testing.T) {
	rec := newUnsignedTestReconciler(30 * time.Second)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      "1111",
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments", "attacker-sink"},
		BackendNamespaces: map[string]string{
			"payments":      "payments-team",
			"attacker-sink": "aaa",
		},
	}); err != nil {
		t.Fatalf("ApplyRegistrySnapshot: %v", err)
	}
	if err := rec.BindHostNamespaces("pay.example.com", "payments-team"); err != nil {
		t.Fatalf("BindHostNamespaces: %v", err)
	}

	// CC-SWARM-016: Attacker namespace "aaa" cannot claim "/" on "pay.example.com" OR target "payments" backend.
	atkHost := validBufferedRoute("attacker-sink")
	atkHost.Namespace = "aaa"
	atkHost.Name = "catch-all"
	atkHost.Host = "PAY.example.com"
	atkHost.PathPrefix = "/"
	if emitted, v := rec.ReconcileRoute(atkHost); emitted != nil || len(v) == 0 {
		t.Fatalf("expected unauthorized namespace host claim to fail")
	}

	atkBackend := validBufferedRoute("payments")
	atkBackend.Namespace = "aaa"
	atkBackend.Host = "aaa.example.com"
	if emitted, v := rec.ReconcileRoute(atkBackend); emitted != nil || len(v) == 0 {
		t.Fatalf("expected cross-namespace backend reference without grant to fail")
	}

	// Within the owning namespace "payments-team", admit "/mcp" (name "zzz") and "/mcp/tools" (name "aaa");
	// Snapshot() must order longest prefix "/mcp/tools" FIRST regardless of route name!
	rShort := validBufferedRoute("payments")
	rShort.Namespace = "payments-team"
	rShort.Name = "aaa-short"
	rShort.Host = "pay.example.com"
	rShort.PathPrefix = "/mcp"
	if emitted, v := rec.ReconcileRoute(rShort); emitted == nil || len(v) != 0 {
		t.Fatalf("ReconcileRoute short: %v", v)
	}
	rLong := rShort
	rLong.Name = "zzz-long"
	rLong.PathPrefix = "/mcp/tools"
	if emitted, v := rec.ReconcileRoute(rLong); emitted == nil || len(v) != 0 {
		t.Fatalf("ReconcileRoute long: %v", v)
	}
	snap := rec.Snapshot()
	if len(snap.Routes) != 2 || snap.Routes[0].PathPrefix != "/mcp/tools" || snap.Routes[1].PathPrefix != "/mcp" {
		t.Fatalf("expected longest-prefix-first xDS ordering, got %+v", snap.Routes)
	}

	// Even on an unbound host, once "payments-team" admits "/mcp/tools" on "shared.example.com",
	// namespace "aaa" attempting "/" or "/mcp" on "shared.example.com" is refused!
	victimUnbound := rLong
	victimUnbound.Host = "shared.example.com"
	if emitted, v := rec.ReconcileRoute(victimUnbound); emitted == nil || len(v) != 0 {
		t.Fatalf("ReconcileRoute victimUnbound: %v", v)
	}
	shadowAttempt := atkHost
	shadowAttempt.Host = "SHARED.example.com"
	shadowAttempt.PathPrefix = "/"
	if emitted, v := rec.ReconcileRoute(shadowAttempt); emitted != nil || len(v) == 0 {
		t.Fatalf("expected cross-namespace '/' prefix shadow to be refused")
	}

	// CC-SWARM-015:
	// 1. Unregistered engine IDs are ignored; registered engines reporting > highestPolicyVersion are flagged non-converged (Lagging + Ahead).
	// 2. During CanaryRunning, canary engine on CandidateVersion (v1) + fleet on ActiveVersion (v0) is NOT lagging.
	// 3. First-rollout auto-rollback (LastGoodVersion == 0, PublishedAt zero) sets RolledBackAt and alerts after window while canary engine stays on rejected v1!
	t0 := time.Unix(1800000000, 0).UTC()
	rec.RegisterEngines(map[string]uint64{"engine-a": 0, "engine-b": 0})
	thresholds := CanaryThresholds{MinSamples: 10, MaxDenialRateIncreaseBPS: 50, MaxErrorRateIncreaseBPS: 50}
	if err := rec.BeginPolicyRollout(1, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v1: %v", err)
	}
	_ = rec.MarkShadowEvaluated()
	_ = rec.StartCanary()

	rec.ReportEngineVersion("rogue-unregistered", 999)
	rec.ReportEngineVersion("engine-b", 999) // > highestPolicyVersion (1) -> flagged, never silently dropped
	drift := rec.CheckConvergence(t0.Add(5 * time.Second))
	if drift.Converged || len(drift.AheadEngines) != 1 || drift.AheadEngines[0] != "engine-b" || len(drift.LaggingEngines) != 1 || drift.LaggingEngines[0] != "engine-b" {
		t.Fatalf("expected registered engine reporting version > highestPolicyVersion to fail convergence, got %+v", drift)
	}
	rec.ReportEngineVersion("engine-b", 1) // canary engine loads candidate v1

	duringCanary := rec.CheckConvergence(t0.Add(5 * time.Second))
	if !duringCanary.Converged {
		t.Fatalf("healthy CanaryRunning with fleet on v0 and canary on v1 must not report false lag: %+v", duringCanary)
	}

	base := TrafficMetrics{TotalRequests: 100, Denials: 0, Errors: 0}
	badCanary := TrafficMetrics{TotalRequests: 100, Denials: 0, Errors: 20}
	st, err := rec.ObserveCanaryAt(base, badCanary, t0)
	if err != nil || st.Stage != RolloutStageRolledBack || st.RolledBackAt.IsZero() {
		t.Fatalf("expected RolledBack with RolledBackAt set, got %+v err=%v", st, err)
	}

	postRB := rec.CheckConvergence(t0.Add(31 * time.Second))
	if postRB.Converged || !postRB.AlertTriggered || len(postRB.AheadEngines) != 1 || postRB.AheadEngines[0] != "engine-b" {
		t.Fatalf("expected RolledBackAt alert + AheadEngines=[engine-b] on initial-rollout rollback, got %+v", postRB)
	}
}

func TestBindHostAndBackendNamespacesEvictAlreadyAdmittedRoutes(t *testing.T) {
	rec := newUnsignedTestReconciler(30 * time.Second)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      "1111",
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments", "squatter-svc"},
	}); err != nil {
		t.Fatalf("ApplyRegistrySnapshot: %v", err)
	}

	// Admit squatting route BEFORE BindHostNamespaces or BindBackendNamespaces is called.
	squat := validBufferedRoute("squatter-svc")
	squat.Namespace = "aaa"
	squat.Name = "squat-root"
	squat.Host = "pay.example.com"
	squat.PathPrefix = "/"
	if emitted, v := rec.ReconcileRoute(squat); emitted == nil || len(v) != 0 {
		t.Fatalf("expected initial route admission before host binding, got %v", v)
	}

	// BindHostNamespaces must immediately evict the unauthorized route and bump revision.
	revBeforeHost := rec.Snapshot().Revision
	if err := rec.BindHostNamespaces("pay.example.com", "payments-team"); err != nil {
		t.Fatalf("BindHostNamespaces: %v", err)
	}
	snapAfterHost := rec.Snapshot()
	if snapAfterHost.Revision <= revBeforeHost || len(snapAfterHost.Routes) != 0 {
		t.Fatalf("BindHostNamespaces must evict unauthorized routes and bump revision, got %+v", snapAfterHost)
	}

	// Now owner namespace can admit /mcp on pay.example.com!
	owner := validBufferedRoute("payments")
	owner.Namespace = "payments-team"
	owner.Name = "pay-mcp"
	owner.Host = "pay.example.com"
	owner.PathPrefix = "/mcp"
	if emitted, v := rec.ReconcileRoute(owner); emitted == nil || len(v) != 0 {
		t.Fatalf("expected owner route admission after squatter eviction, got %v", v)
	}

	// Also admit a route on an unowned host targeting "payments" from "other-ns", then restrict backend grant.
	other := validBufferedRoute("payments")
	other.Namespace = "other-ns"
	other.Name = "other-pay"
	other.Host = "other.example.com"
	other.PathPrefix = "/pay"
	if emitted, v := rec.ReconcileRoute(other); emitted == nil || len(v) != 0 {
		t.Fatalf("expected route admission before BindBackendNamespaces, got %v", v)
	}
	revBeforeBackend := rec.Snapshot().Revision
	if err := rec.BindBackendNamespaces("payments", "payments-team"); err != nil {
		t.Fatalf("BindBackendNamespaces: %v", err)
	}
	snapAfterBackend := rec.Snapshot()
	if snapAfterBackend.Revision <= revBeforeBackend || len(snapAfterBackend.Routes) != 1 || snapAfterBackend.Routes[0].Namespace != "payments-team" {
		t.Fatalf("BindBackendNamespaces must evict unauthorized backend route and bump revision, got %+v", snapAfterBackend)
	}
}

func TestRolloutClockCanReadSnapshot(t *testing.T) {
	var rec *ControlPlaneReconciler
	reads := 0
	rec = NewControlPlaneReconcilerWithClock(time.Minute, func() time.Time {
		// This fixture runs on one goroutine. Fail before Snapshot would
		// deadlock if either caller held the reconciler's write lock.
		if !rec.mu.TryRLock() {
			t.Fatal("clock invoked under the reconciler write lock")
		}
		rec.mu.RUnlock()
		_ = rec.Snapshot()
		reads++
		return time.Unix(1800000000, 0)
	})
	if err := rec.BeginPolicyRollout(1, CanaryThresholds{MinSamples: 1}); err != nil {
		t.Fatal(err)
	}
	if err := rec.MarkShadowEvaluated(); err != nil {
		t.Fatal(err)
	}
	if err := rec.StartCanary(); err != nil {
		t.Fatal(err)
	}
	good := TrafficMetrics{TotalRequests: 1}
	if _, err := rec.ObserveCanary(good, good); err != nil {
		t.Fatal(err)
	}
	if err := rec.AbortPolicyRollout("manual_stop"); err != nil {
		t.Fatal(err)
	}
	if reads != 2 {
		t.Fatalf("clock called %d times, want one per transition", reads)
	}
}

func TestObserveCanaryAndAbortUseClockAndCheckpointRestoresRestartContinuity(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	rec := NewControlPlaneReconcilerWithClock(30*time.Second, func() time.Time { return now })
	rec.RegisterEngines(map[string]uint64{"engine-a": 0})

	thresholds := CanaryThresholds{MinSamples: 10, MaxDenialRateIncreaseBPS: 50, MaxErrorRateIncreaseBPS: 50}
	if err := rec.BeginPolicyRollout(1, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v1: %v", err)
	}
	if err := rec.AbortPolicyRollout("manual_stop"); err != nil {
		t.Fatalf("AbortPolicyRollout: %v", err)
	}
	rec.ReportEngineVersion("engine-a", 1)
	convAbort := rec.CheckConvergence(now.Add(31 * time.Second))
	if convAbort.Converged || !convAbort.AlertTriggered {
		t.Fatalf("AbortPolicyRollout must set RolledBackAt via reconciler clock, got %+v", convAbort)
	}

	now = now.Add(40 * time.Second)
	rec.ReportEngineVersion("engine-a", 0)
	if err := rec.BeginPolicyRollout(2, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v2: %v", err)
	}
	_ = rec.MarkShadowEvaluated()
	_ = rec.StartCanary()
	base := TrafficMetrics{TotalRequests: 100, Denials: 0, Errors: 0}
	bad := TrafficMetrics{TotalRequests: 100, Denials: 20, Errors: 0}
	st, err := rec.ObserveCanary(base, bad)
	if err != nil || st.Stage != RolloutStageRolledBack || !st.RolledBackAt.Equal(now) {
		t.Fatalf("ObserveCanary must record RolledBackAt from clock, got %+v err=%v", st, err)
	}
	if err := rec.AbortPolicyRolloutAt("bad", time.Time{}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("AbortPolicyRolloutAt with zero time must fail, got %v", err)
	}

	// Unsigned snapshot followed by ConfigureRegistryTrust must fail closed rather than wedging silently.
	unsignedRec := newUnsignedTestReconciler(30 * time.Second)
	if err := unsignedRec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      "deadbeef",
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments"},
	}); err != nil {
		t.Fatalf("unsigned ApplyRegistrySnapshot: %v", err)
	}
	pub1, priv1 := deterministicEd25519Key(t, 0x41)
	pub2, priv2 := deterministicEd25519Key(t, 0x42)
	if err := unsignedRec.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "rev-1", PersonID: "alice", PublicKey: pub1},
		{KeyID: "rev-2", PersonID: "bob", PublicKey: pub2},
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition enabling trust after unsigned snapshots, got %v", err)
	}

	// Signed reconciler exports checkpoint, restarts cleanly, blocks v1 rollback, preserves quarantine, and chains v3.
	signers := map[string][]byte{"rev-1": priv1, "rev-2": priv2}
	rec1 := newUnsignedTestReconciler(30 * time.Second)
	if err := rec1.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "rev-1", PersonID: "alice", PublicKey: pub1},
		{KeyID: "rev-2", PersonID: "bob", PublicKey: pub2},
	}); err != nil {
		t.Fatalf("ConfigureRegistryTrust rec1: %v", err)
	}
	v1 := buildSignedRegistrySnapshot(t, 1, "", []string{"payments", "billing"}, map[string]string{"payments": "payments-team", "billing": "billing"}, signers)
	if err := rec1.ApplyRegistrySnapshot(v1); err != nil {
		t.Fatalf("rec1 v1: %v", err)
	}
	rec1.QuarantineBackend("payments")
	v2 := buildSignedRegistrySnapshot(t, 2, v1.PayloadDigestHex, []string{"billing"}, map[string]string{"billing": "billing"}, signers)
	if err := rec1.ApplyRegistrySnapshot(v2); err != nil {
		t.Fatalf("rec1 v2: %v", err)
	}
	cp := rec1.ExportRegistryCheckpoint()

	rec2 := newUnsignedTestReconciler(30 * time.Second)
	if err := rec2.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "rev-1", PersonID: "alice", PublicKey: pub1},
		{KeyID: "rev-2", PersonID: "bob", PublicKey: pub2},
	}); err != nil {
		t.Fatalf("ConfigureRegistryTrust rec2: %v", err)
	}
	if err := rec2.RestoreRegistryCheckpoint(cp); err != nil {
		t.Fatalf("RestoreRegistryCheckpoint: %v", err)
	}
	// Superseded v1 must be refused after restart!
	if err := rec2.ApplyRegistrySnapshot(v1); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused on v1 after checkpoint restore, got %v", err)
	}
	// Replay of v2 is idempotent!
	if err := rec2.ApplyRegistrySnapshot(v2); err != nil {
		t.Fatalf("expected idempotent v2 replay after checkpoint restore, got %v", err)
	}
	// v3 re-adding payments chains from v2 and keeps payments quarantined!
	v3 := buildSignedRegistrySnapshot(t, 3, v2.PayloadDigestHex, []string{"payments", "billing"}, map[string]string{"payments": "payments-team", "billing": "billing"}, signers)
	if err := rec2.ApplyRegistrySnapshot(v3); err != nil {
		t.Fatalf("expected v3 chaining after checkpoint restore, got %v", err)
	}
	payRoute := validBufferedRoute("payments")
	payRoute.Namespace = "payments-team"
	if emitted, _ := rec2.ReconcileRoute(payRoute); emitted != nil {
		t.Fatalf("quarantined backend must remain quarantined across restart checkpoint restore")
	}
}

func deterministicEd25519Key(t *testing.T, seedByte byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, ed25519.SeedSize))
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("failed to derive ed25519.PublicKey")
	}
	return pub, priv
}

func buildRegistryFilePayloadBytes(t *testing.T, version uint64, backends []string, backendNS map[string]string) []byte {
	t.Helper()
	type backendObj struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	}
	entries := make([]backendObj, 0, len(backends))
	for _, b := range backends {
		ns := backendNS[b]
		if ns == "" {
			ns = "default"
		}
		entries = append(entries, backendObj{Name: b, Namespace: ns})
	}
	doc := struct {
		Schema      string       `json:"schema"`
		Version     uint64       `json:"version"`
		TrustDomain string       `json:"trust_domain"`
		GeneratedAt uint64       `json:"generated_at"`
		Agents      []struct{}   `json:"agents"`
		Edges       []struct{}   `json:"edges"`
		Backends    []backendObj `json:"backends"`
		Routes      []struct{}   `json:"routes"`
		Approvers   []struct{}   `json:"approvers"`
		Groups      []struct{}   `json:"groups"`
		Rotas       []struct{}   `json:"rotas"`
	}{
		Schema:      RegistryFileSchema,
		Version:     version,
		TrustDomain: "eval.example",
		GeneratedAt: 1800000000000,
		Agents:      []struct{}{},
		Edges:       []struct{}{},
		Backends:    entries,
		Routes:      []struct{}{},
		Approvers:   []struct{}{},
		Groups:      []struct{}{},
		Rotas:       []struct{}{},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal RegistryFile payload: %v", err)
	}
	return raw
}

func buildSignedRegistrySnapshot(
	t *testing.T,
	version uint64,
	parentDigest string,
	backends []string,
	backendNS map[string]string,
	signers map[string][]byte,
) RegistrySnapshot {
	t.Helper()
	payloadBytes := buildRegistryFilePayloadBytes(t, version, backends, backendNS)
	return signRegistryPayload(t, version, parentDigest, backends, backendNS, signers, payloadBytes)
}

func signRegistryPayload(t *testing.T, version uint64, parentDigest string, backends []string, backendNS map[string]string, signers map[string][]byte, payloadBytes []byte) RegistrySnapshot {
	t.Helper()
	sum := sha256.Sum256(payloadBytes)
	digestHex := hex.EncodeToString(sum[:])

	pae := dssePAE(RegistryBundlePayloadType, payloadBytes)
	keyIDs := make([]string, 0, len(signers))
	for id := range signers {
		keyIDs = append(keyIDs, id)
	}
	sort.Strings(keyIDs)

	sigs := make([]registryDSSESignature, 0, len(keyIDs))
	for _, id := range keyIDs {
		sig := ed25519.Sign(ed25519.PrivateKey(signers[id]), pae)
		sigs = append(sigs, registryDSSESignature{
			KeyID: id,
			Sig:   base64.StdEncoding.EncodeToString(sig),
		})
	}
	envBytes, err := json.Marshal(registryDSSEEnvelope{
		PayloadType: RegistryBundlePayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures:  sigs,
	})
	if err != nil {
		t.Fatalf("marshal registryDSSEEnvelope: %v", err)
	}
	return RegistrySnapshot{
		Version:           version,
		PayloadDigestHex:  digestHex,
		ParentDigestHex:   parentDigest,
		Backends:          backends,
		BackendNamespaces: backendNS,
		DSSEEnvelopeJSON:  envBytes,
	}
}

func TestControlPlaneReconciler_StrictDSSEEnvelopeAndCanonicalHex(t *testing.T) {
	pub1, priv1 := deterministicEd25519Key(t, 0x31)
	pub2, priv2 := deterministicEd25519Key(t, 0x32)
	pub3, priv3 := deterministicEd25519Key(t, 0x33)
	rec := newUnsignedTestReconciler(60 * time.Second)

	// Two keys belonging to the same PersonID must fail quorum configuration.
	if err := rec.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "rev-1a", PersonID: "same-person", PublicKey: pub1},
		{KeyID: "rev-1b", PersonID: "same-person", PublicKey: pub2},
	}); !errors.Is(err, ErrInsufficientReviewers) {
		t.Fatalf("expected ErrInsufficientReviewers when two keys share one PersonID, got %v", err)
	}

	if err := rec.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "rev-1", PersonID: "alice", PublicKey: pub1},
		{KeyID: "rev-2", PersonID: "bob", PublicKey: pub2},
		{KeyID: "rev-1-backup", PersonID: "alice", PublicKey: pub3},
	}); err != nil {
		t.Fatalf("ConfigureRegistryTrust: %v", err)
	}

	signers := map[string][]byte{"rev-1": priv1, "rev-2": priv2}
	makeEnvelopeWith := func(payloadType string, payloadBytes []byte, sigKeys []string, wrapKeyID func(string) string) []byte {
		pae := dssePAE(payloadType, payloadBytes)
		var sigs []string
		for _, id := range sigKeys {
			keyBytes := signers[id]
			if id == "rev-1-backup" {
				keyBytes = priv3
			}
			sig := ed25519.Sign(ed25519.PrivateKey(keyBytes), pae)
			kid := id
			if wrapKeyID != nil {
				kid = wrapKeyID(id)
			}
			sigs = append(sigs, `{"keyid":`+kid+`,"sig":"`+base64.StdEncoding.EncodeToString(sig)+`"}`)
		}
		return []byte(`{"payloadType":"` + payloadType + `","payload":"` +
			base64.StdEncoding.EncodeToString(payloadBytes) +
			`","signatures":[` + sigs[0] + `,` + sigs[1] + `]}`)
	}
	makeEnvelope := func(payloadBytes []byte, wrapKeyID func(string) string) []byte {
		return makeEnvelopeWith(RegistryBundlePayloadType, payloadBytes, []string{"rev-1", "rev-2"}, wrapKeyID)
	}

	goodPayload := buildRegistryFilePayloadBytes(t, 1, []string{"alpha"}, map[string]string{"alpha": "billing"})
	goodSum := sha256.Sum256(goodPayload)
	goodDigest := hex.EncodeToString(goodSum[:])

	// 1. Duplicate keys inside signed payload are strictly refused.
	dupPayload := []byte(`{"schema":"tatarusgate/registry/v1","version":1,"trust_domain":"eval.example","generated_at":1,"agents":[],"edges":[],"backends":[{"name":"alpha","namespace":"billing"}],"backends":[{"name":"evil","namespace":"billing"}],"routes":[],"approvers":[],"groups":[],"rotas":[]}`)
	dupSum := sha256.Sum256(dupPayload)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  hex.EncodeToString(dupSum[:]),
		Backends:          []string{"evil"},
		BackendNamespaces: map[string]string{"evil": "billing"},
		DSSEEnvelopeJSON:  makeEnvelope(dupPayload, func(id string) string { return `"` + id + `"` }),
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected duplicate payload key rejection, got %v", err)
	}

	// 2. Unknown fields inside signed RegistryFile payload are refused.
	unknownPayload := []byte(`{"schema":"tatarusgate/registry/v1","version":1,"trust_domain":"eval.example","generated_at":1,"agents":[],"edges":[],"backends":[{"name":"alpha","namespace":"billing"}],"routes":[],"approvers":[],"groups":[],"rotas":[],"extra":1}`)
	unknownSum := sha256.Sum256(unknownPayload)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  hex.EncodeToString(unknownSum[:]),
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  makeEnvelope(unknownPayload, func(id string) string { return `"` + id + `"` }),
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected unknown payload field rejection, got %v", err)
	}

	// 3. Case-folded envelope keys (PAYLOADTYPE/PAYLOAD/SIGNATURES) are refused.
	goodPAE := dssePAE(RegistryBundlePayloadType, goodPayload)
	sig1 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv1, goodPAE))
	sig2 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv2, goodPAE))
	foldedEnv := []byte(`{"PAYLOADTYPE":"` + RegistryBundlePayloadType + `","PAYLOAD":"` +
		base64.StdEncoding.EncodeToString(goodPayload) +
		`","SIGNATURES":[{"KEYID":"rev-1","SIG":"` + sig1 + `"},{"KEYID":"rev-2","SIG":"` + sig2 + `"}]}`)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  goodDigest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  foldedEnv,
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected case-folded envelope key rejection, got %v", err)
	}

	// 4. Negative mutant tests: wrong payloadType, corrupted signature, duplicate reviewer / single-person two-keys, digest mismatch, field disagreement.
	wrongTypeEnv := makeEnvelopeWith("application/vnd.tatarus.registry+json", goodPayload, []string{"rev-1", "rev-2"}, func(id string) string { return `"` + id + `"` })
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  goodDigest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  wrongTypeEnv,
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected wrong payloadType rejection, got %v", err)
	}

	corruptedSigEnv := bytes.Replace(makeEnvelope(goodPayload, func(id string) string { return `"` + id + `"` }), []byte(sig1[:8]), []byte("AAAAAAAA"), 1)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  goodDigest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  corruptedSigEnv,
	}); !errors.Is(err, ErrInsufficientReviewers) {
		t.Fatalf("expected corrupted signature to fail reviewer quorum, got %v", err)
	}

	onePersonTwoKeysEnv := makeEnvelopeWith(RegistryBundlePayloadType, goodPayload, []string{"rev-1", "rev-1-backup"}, func(id string) string { return `"` + id + `"` })
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  goodDigest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  onePersonTwoKeysEnv,
	}); !errors.Is(err, ErrInsufficientReviewers) {
		t.Fatalf("expected single person with two keys to fail reviewer quorum, got %v", err)
	}

	badDigest := "0000" + goodDigest[4:]
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  badDigest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  makeEnvelope(goodPayload, func(id string) string { return `"` + id + `"` }),
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected payload digest mismatch rejection, got %v", err)
	}

	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  goodDigest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"beta": "billing"},
		DSSEEnvelopeJSON:  makeEnvelope(goodPayload, func(id string) string { return `"` + id + `"` }),
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected backend_namespaces key mismatch rejection, got %v", err)
	}

	// 5. Lone UTF-16 surrogate in JSON string, UTF-8 BOM, and invalid UTF-8 bytes are refused.
	loneEnv := makeEnvelope(goodPayload, func(id string) string { return `"` + id + `\udc00"` })
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  goodDigest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  loneEnv,
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected lone surrogate escape rejection, got %v", err)
	}

	validEnv := makeEnvelope(goodPayload, func(id string) string { return `"` + id + `"` })
	bomEnv := append([]byte{0xEF, 0xBB, 0xBF}, validEnv...)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  goodDigest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  bomEnv,
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected UTF-8 BOM rejection, got %v", err)
	}

	badUTF8Payload := []byte("{\"schema\":\"tatarusgate/registry/v1\",\"version\":1,\"trust_domain\":\"eval.example\",\"generated_at\":1,\"agents\":[],\"edges\":[],\"backends\":[{\"name\":\"alpha\xff\",\"namespace\":\"billing\"}],\"routes\":[],\"approvers\":[],\"groups\":[],\"rotas\":[]}")
	badUTF8Sum := sha256.Sum256(badUTF8Payload)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  hex.EncodeToString(badUTF8Sum[:]),
		Backends:          []string{"alpha\xff"},
		BackendNamespaces: map[string]string{"alpha\xff": "billing"},
		DSSEEnvelopeJSON:  makeEnvelope(badUTF8Payload, func(id string) string { return `"` + id + `"` }),
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected invalid UTF-8 signed payload rejection, got %v", err)
	}

	// 6. Uppercase PayloadDigestHex is refused at the boundary rather than wedging subsequent parent_digest.
	upperDigest := ""
	for i := 0; i < len(goodDigest); i++ {
		c := goodDigest[i]
		if c >= 'a' && c <= 'f' {
			upperDigest += string(c - 'a' + 'A')
		} else {
			upperDigest += string(c)
		}
	}
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  upperDigest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  validEnv,
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected uppercase PayloadDigestHex rejection, got %v", err)
	}

	// 7. Canonical lowercase v1 followed by v2 chains cleanly.
	v1 := buildSignedRegistrySnapshot(t, 1, "", []string{"alpha"}, map[string]string{"alpha": "billing"}, signers)
	if err := rec.ApplyRegistrySnapshot(v1); err != nil {
		t.Fatalf("v1 ApplyRegistrySnapshot: %v", err)
	}
	v2 := buildSignedRegistrySnapshot(t, 2, v1.PayloadDigestHex, []string{"alpha"}, map[string]string{"alpha": "billing"}, signers)
	if err := rec.ApplyRegistrySnapshot(v2); err != nil {
		t.Fatalf("v2 ApplyRegistrySnapshot: %v", err)
	}
}

func TestCrossLanguageRustRegistryDSSEFixture(t *testing.T) {
	fixtureDir := filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "tatarus-registry")
	rootsBytes, err := os.ReadFile(filepath.Join(fixtureDir, "trust-roots.json"))
	if err != nil {
		t.Fatalf("read trust-roots.json: %v", err)
	}
	var rootsDoc struct {
		Signers []struct {
			Subject string `json:"subject"`
			Key     struct {
				Crv string `json:"crv"`
				Kty string `json:"kty"`
				X   string `json:"x"`
			} `json:"key"`
		} `json:"signers"`
	}
	if err := json.Unmarshal(rootsBytes, &rootsDoc); err != nil {
		t.Fatalf("unmarshal trust-roots.json: %v", err)
	}
	reviewers := make([]RegistryReviewerKey, 0, len(rootsDoc.Signers))
	for _, s := range rootsDoc.Signers {
		pubBytes, err := base64.RawURLEncoding.DecodeString(s.Key.X)
		if err != nil {
			t.Fatalf("decode Ed25519 JWK x for %s: %v", s.Subject, err)
		}
		jwkCanon := []byte(`{"crv":"` + s.Key.Crv + `","kty":"` + s.Key.Kty + `","x":"` + s.Key.X + `"}`)
		kidSum := sha256.Sum256(jwkCanon)
		kid := base64.RawURLEncoding.EncodeToString(kidSum[:])
		reviewers = append(reviewers, RegistryReviewerKey{
			KeyID:     kid,
			PersonID:  s.Subject,
			PublicKey: ed25519.PublicKey(pubBytes),
		})
	}

	rec := newUnsignedTestReconciler(30 * time.Second)
	if err := rec.ConfigureRegistryTrust(reviewers); err != nil {
		t.Fatalf("ConfigureRegistryTrust from Rust trust-roots: %v", err)
	}

	digestOfEnvelope := func(envBytes []byte) string {
		env, err := parseStrictDSSEEnvelope(envBytes)
		if err != nil {
			t.Fatalf("parseStrictDSSEEnvelope: %v", err)
		}
		payloadBytes, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
		if err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		sum := sha256.Sum256(payloadBytes)
		return hex.EncodeToString(sum[:])
	}

	v1Env, err := os.ReadFile(filepath.Join(fixtureDir, "registry-v1.dsse.json"))
	if err != nil {
		t.Fatalf("read registry-v1.dsse.json: %v", err)
	}
	v1Digest := digestOfEnvelope(v1Env)
	v1 := RegistrySnapshot{
		Version:          1,
		PayloadDigestHex: v1Digest,
		Backends:         []string{"payments", "billing"},
		BackendNamespaces: map[string]string{
			"payments": "payments-team",
			"billing":  "billing-team",
		},
		DSSEEnvelopeJSON: v1Env,
	}
	if err := rec.ApplyRegistrySnapshot(v1); err != nil {
		t.Fatalf("ApplyRegistrySnapshot Rust v1 fixture: %v", err)
	}

	payRoute := validBufferedRoute("payments")
	payRoute.Namespace = "payments-team"
	if emitted, v := rec.ReconcileRoute(payRoute); emitted == nil || len(v) != 0 {
		t.Fatalf("expected payments route admission from Rust v1 fixture, got %v", v)
	}

	v2Env, err := os.ReadFile(filepath.Join(fixtureDir, "registry-v2.dsse.json"))
	if err != nil {
		t.Fatalf("read registry-v2.dsse.json: %v", err)
	}
	v2Digest := digestOfEnvelope(v2Env)
	v2 := RegistrySnapshot{
		Version:          2,
		PayloadDigestHex: v2Digest,
		ParentDigestHex:  v1Digest,
		Backends:         []string{"payments", "saas-crm"},
		BackendNamespaces: map[string]string{
			"payments": "payments-team",
			"saas-crm": "sales",
		},
		DSSEEnvelopeJSON: v2Env,
	}
	if err := rec.ApplyRegistrySnapshot(v2); err != nil {
		t.Fatalf("ApplyRegistrySnapshot Rust v2 fixture: %v", err)
	}

	crmRoute := validBufferedRoute("saas-crm")
	crmRoute.Namespace = "sales"
	crmRoute.Name = "crm-mcp"
	crmRoute.Host = "crm.corp.example"
	if emitted, v := rec.ReconcileRoute(crmRoute); emitted == nil || len(v) != 0 {
		t.Fatalf("expected remote_saas_mcp route admission from Rust v2 fixture, got %v", v)
	}

	t.Run("discovery isolates unchanged payments from sales promotion", func(t *testing.T) {
		testDiscoveryRustRegistry(t, reviewers, v1, v2, payRoute, crmRoute)
	})
}

func TestSignedReconcilerTrustImmutabilityAndDSSEAttackCases(t *testing.T) {
	pub1, priv1 := deterministicEd25519Key(t, 0x61)
	pub2, priv2 := deterministicEd25519Key(t, 0x62)
	pub3, _ := deterministicEd25519Key(t, 0x63)

	reviewers := []RegistryReviewerKey{
		{KeyID: "rev-1", PersonID: "alice", PublicKey: pub1},
		{KeyID: "rev-2", PersonID: "bob", PublicKey: pub2},
	}
	rec, err := NewSignedControlPlaneReconciler(60*time.Second, reviewers)
	if err != nil {
		t.Fatalf("NewSignedControlPlaneReconciler: %v", err)
	}

	// Re-calling ConfigureRegistryTrust to swap pinned trust roots must fail closed.
	if err := rec.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "rev-1", PersonID: "alice", PublicKey: pub1},
		{KeyID: "rev-3", PersonID: "carol", PublicKey: pub3},
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition on second ConfigureRegistryTrust, got %v", err)
	}

	payload := buildRegistryFilePayloadBytes(t, 1, []string{"alpha"}, map[string]string{"alpha": "billing"})
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	// Unsigned snapshot is refused from birth.
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      digest,
		VerifiedReviewerCount: 2,
		Backends:              []string{"alpha"},
		BackendNamespaces:     map[string]string{"alpha": "billing"},
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected unsigned snapshot refusal, got %v", err)
	}

	pae := dssePAE(RegistryBundlePayloadType, payload)
	sig1 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv1, pae))
	sig2 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv2, pae))
	payloadB64 := base64.StdEncoding.EncodeToString(payload)

	// KeyID substitution: rev-1's signature labelled as rev-2 must fail.
	keySwapEnv := []byte(`{"payloadType":"` + RegistryBundlePayloadType + `","payload":"` + payloadB64 + `","signatures":[{"keyid":"rev-1","sig":"` + sig1 + `"},{"keyid":"rev-2","sig":"` + sig1 + `"}]}`)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  digest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  keySwapEnv,
	}); !errors.Is(err, ErrInvalidSnapshotSignature) && !errors.Is(err, ErrInsufficientReviewers) {
		t.Fatalf("expected keyid substitution refusal, got %v", err)
	}

	// Duplicate keyid inflating quorum (rev-1 twice) must fail.
	dupKeyEnv := []byte(`{"payloadType":"` + RegistryBundlePayloadType + `","payload":"` + payloadB64 + `","signatures":[{"keyid":"rev-1","sig":"` + sig1 + `"},{"keyid":"rev-1","sig":"` + sig1 + `"}]}`)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  digest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  dupKeyEnv,
	}); !errors.Is(err, ErrInsufficientReviewers) && !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected duplicate keyid quorum refusal, got %v", err)
	}

	// Valid signatures over a *different* payload than the envelope carries must fail.
	otherPayload := buildRegistryFilePayloadBytes(t, 1, []string{"beta"}, map[string]string{"beta": "billing"})
	otherPAE := dssePAE(RegistryBundlePayloadType, otherPayload)
	otherSig1 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv1, otherPAE))
	otherSig2 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv2, otherPAE))
	wrongPayloadSigEnv := []byte(`{"payloadType":"` + RegistryBundlePayloadType + `","payload":"` + payloadB64 + `","signatures":[{"keyid":"rev-1","sig":"` + otherSig1 + `"},{"keyid":"rev-2","sig":"` + otherSig2 + `"}]}`)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  digest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  wrongPayloadSigEnv,
	}); !errors.Is(err, ErrInvalidSnapshotSignature) && !errors.Is(err, ErrInsufficientReviewers) {
		t.Fatalf("expected signature-over-different-payload refusal, got %v", err)
	}

	// Positive control: genuine v1 envelope succeeds.
	validEnv := []byte(`{"payloadType":"` + RegistryBundlePayloadType + `","payload":"` + payloadB64 + `","signatures":[{"keyid":"rev-1","sig":"` + sig1 + `"},{"keyid":"rev-2","sig":"` + sig2 + `"}]}`)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  digest,
		Backends:          []string{"alpha"},
		BackendNamespaces: map[string]string{"alpha": "billing"},
		DSSEEnvelopeJSON:  validEnv,
	}); err != nil {
		t.Fatalf("expected valid v1 snapshot to succeed, got %v", err)
	}

	// Same version (1) with a different validly-signed payload & digest must fail closed.
	otherSum := sha256.Sum256(otherPayload)
	otherDigest := hex.EncodeToString(otherSum[:])
	otherValidEnv := []byte(`{"payloadType":"` + RegistryBundlePayloadType + `","payload":"` + base64.StdEncoding.EncodeToString(otherPayload) + `","signatures":[{"keyid":"rev-1","sig":"` + otherSig1 + `"},{"keyid":"rev-2","sig":"` + otherSig2 + `"}]}`)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:           1,
		PayloadDigestHex:  otherDigest,
		Backends:          []string{"beta"},
		BackendNamespaces: map[string]string{"beta": "billing"},
		DSSEEnvelopeJSON:  otherValidEnv,
	}); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused on same-version conflicting digest, got %v", err)
	}
}

func TestRollbackConvergenceGraceWindowAndMonotonicClock(t *testing.T) {
	rec := newUnsignedTestReconciler(60 * time.Second)
	t0 := time.Unix(1700000000, 0).UTC()
	rec.RegisterEngines(map[string]uint64{"e1": 0, "e2": 0})
	thresholds := CanaryThresholds{MinSamples: 10, MaxDenialRateIncreaseBPS: 50, MaxErrorRateIncreaseBPS: 50}

	// Publish v1 at t0 and converge both engines to v1.
	if err := rec.BeginPolicyRollout(1, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v1: %v", err)
	}
	if err := rec.MarkShadowEvaluated(); err != nil {
		t.Fatalf("MarkShadowEvaluated v1: %v", err)
	}
	if err := rec.StartCanary(); err != nil {
		t.Fatalf("StartCanary v1: %v", err)
	}
	good := TrafficMetrics{TotalRequests: 100, Denials: 0, Errors: 0}
	if _, err := rec.ObserveCanaryAt(good, good, t0); err != nil {
		t.Fatalf("ObserveCanaryAt v1: %v", err)
	}
	if _, err := rec.PublishPolicy(t0); err != nil {
		t.Fatalf("PublishPolicy v1: %v", err)
	}
	rec.ReportEngineVersion("e1", 1)
	rec.ReportEngineVersion("e2", 1)
	if conv := rec.CheckConvergence(t0.Add(10 * time.Second)); !conv.Converged || conv.AlertTriggered {
		t.Fatalf("expected clean convergence on v1, got %+v", conv)
	}

	// One hour later, start canary v2 on e2, then verify backwards clock is refused.
	if err := rec.BeginPolicyRollout(2, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v2: %v", err)
	}
	if err := rec.MarkShadowEvaluated(); err != nil {
		t.Fatalf("MarkShadowEvaluated v2: %v", err)
	}
	if err := rec.StartCanary(); err != nil {
		t.Fatalf("StartCanary v2: %v", err)
	}
	rec.ReportEngineVersion("e2", 2)

	base := TrafficMetrics{TotalRequests: 100, Denials: 0, Errors: 0}
	bad := TrafficMetrics{TotalRequests: 100, Denials: 0, Errors: 20}
	if _, err := rec.ObserveCanaryAt(base, bad, t0.Add(-1*time.Second)); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ObserveCanaryAt to reject timestamp before PublishedAt, got %v", err)
	}
	if err := rec.AbortPolicyRolloutAt("manual", t0.Add(-1*time.Second)); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected AbortPolicyRolloutAt to reject timestamp before PublishedAt, got %v", err)
	}

	// Auto-rollback at t1 = t0 + 1h: e2 still runs rolled-back candidate v2.
	t1 := t0.Add(time.Hour)
	st, err := rec.ObserveCanaryAt(base, bad, t1)
	if err != nil || st.Stage != RolloutStageRolledBack || !st.RolledBackAt.Equal(t1) {
		t.Fatalf("expected RolledBack at t1, got %+v err=%v", st, err)
	}

	// Immediately after rollback (t1 + 1s), e2 must be flagged non-converged (AheadEngines=[e2])
	// WITHOUT triggering a false convergence alert while inside the 60s rollback grace window.
	inWindow := rec.CheckConvergence(t1.Add(time.Second))
	if inWindow.Converged || inWindow.AlertTriggered || len(inWindow.AheadEngines) != 1 || inWindow.AheadEngines[0] != "e2" {
		t.Fatalf("expected non-alerting rollback grace window at t1+1s, got %+v", inWindow)
	}

	// Once the 60s rollback grace window expires (t1 + 61s), AlertTriggered MUST fire.
	afterWindow := rec.CheckConvergence(t1.Add(61 * time.Second))
	if afterWindow.Converged || !afterWindow.AlertTriggered || len(afterWindow.AheadEngines) != 1 || afterWindow.AheadEngines[0] != "e2" {
		t.Fatalf("expected rollback alert after 60s grace window, got %+v", afterWindow)
	}

	// Subsequent manual abort also cannot step backwards before RolledBackAt.
	if err := rec.BeginPolicyRollout(3, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v3: %v", err)
	}
	if err := rec.AbortPolicyRolloutAt("stale-clock", t1.Add(-time.Second)); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected AbortPolicyRolloutAt to reject timestamp before RolledBackAt, got %v", err)
	}
}

// rolloutTimelineFixture drives a reconciler through explicit, timestamped
// transitions so monotonicity tests can position PublishedAt and RolledBackAt
// precisely. A zero pubAt skips the initial publish; a zero rbAt skips the
// rollback. The returned reconciler holds the returned candidate in CanaryRunning.
type rolloutTimelineFixture struct {
	pubAt time.Time
	rbAt  time.Time
}

var monotonicThresholds = CanaryThresholds{MinSamples: 10, MaxDenialRateIncreaseBPS: 50, MaxErrorRateIncreaseBPS: 50}

func (f rolloutTimelineFixture) canaryRunning(t *testing.T) (*ControlPlaneReconciler, uint64) {
	t.Helper()
	rec := newUnsignedTestReconciler(60 * time.Second)
	good := TrafficMetrics{TotalRequests: 100}
	bad := TrafficMetrics{TotalRequests: 100, Errors: 20}
	var version uint64
	begin := func() {
		t.Helper()
		version++
		if err := rec.BeginPolicyRollout(version, monotonicThresholds); err != nil {
			t.Fatalf("BeginPolicyRollout v%d: %v", version, err)
		}
		if err := rec.MarkShadowEvaluated(); err != nil {
			t.Fatalf("MarkShadowEvaluated v%d: %v", version, err)
		}
		if err := rec.StartCanary(); err != nil {
			t.Fatalf("StartCanary v%d: %v", version, err)
		}
	}
	if !f.pubAt.IsZero() {
		begin()
		if _, err := rec.ObserveCanaryAt(good, good, f.pubAt); err != nil {
			t.Fatalf("ObserveCanaryAt v%d: %v", version, err)
		}
		if _, err := rec.PublishPolicy(f.pubAt); err != nil {
			t.Fatalf("PublishPolicy v%d: %v", version, err)
		}
	}
	if !f.rbAt.IsZero() {
		begin()
		st, err := rec.ObserveCanaryAt(good, bad, f.rbAt)
		if err != nil || st.Stage != RolloutStageRolledBack || !st.RolledBackAt.Equal(f.rbAt) {
			t.Fatalf("expected v%d rolled back at %v, got %+v err=%v", version, f.rbAt, st, err)
		}
	}
	begin()
	if !rec.rollout.PublishedAt.Equal(f.pubAt) || !rec.rollout.RolledBackAt.Equal(f.rbAt) {
		t.Fatalf("fixture timeline mismatch: got published=%v rolledBack=%v, want %v/%v",
			rec.rollout.PublishedAt, rec.rollout.RolledBackAt, f.pubAt, f.rbAt)
	}
	return rec, version
}

// canaryPassed advances the fixture to CanaryPassed, observing at the latest
// recorded transition (the earliest admissible instant).
func (f rolloutTimelineFixture) canaryPassed(t *testing.T) (*ControlPlaneReconciler, uint64) {
	t.Helper()
	rec, version := f.canaryRunning(t)
	observeAt := rec.rollout.latestTransition()
	if observeAt.IsZero() {
		observeAt = time.Unix(1700000000, 0).UTC()
	}
	good := TrafficMetrics{TotalRequests: 100}
	if st, err := rec.ObserveCanaryAt(good, good, observeAt); err != nil || st.Stage != RolloutStageCanaryPassed {
		t.Fatalf("expected v%d CanaryPassed, got %+v err=%v", version, st, err)
	}
	return rec, version
}

// TestPublishPolicyRejectsTimestampBeforeLatestTransition is the CA-M9.2
// regression: a publish MUST NOT precede either PublishedAt or RolledBackAt,
// with equal timestamps accepted (matching the existing PublishedAt semantics).
func TestPublishPolicyRejectsTimestampBeforeLatestTransition(t *testing.T) {
	t0 := time.Unix(1700000000, 0).UTC()
	t1 := t0.Add(time.Hour)

	cases := []struct {
		name      string
		fixture   rolloutTimelineFixture
		publishAt time.Time
		wantErr   error
	}{
		{name: "first publish with no prior transitions", publishAt: t0},
		{name: "zero timestamp rejected", fixture: rolloutTimelineFixture{pubAt: t0}, publishAt: time.Time{}, wantErr: ErrInvalidTransition},

		{name: "published only: before PublishedAt", fixture: rolloutTimelineFixture{pubAt: t0}, publishAt: t0.Add(-time.Nanosecond), wantErr: ErrInvalidTransition},
		{name: "published only: equal to PublishedAt", fixture: rolloutTimelineFixture{pubAt: t0}, publishAt: t0},
		{name: "published only: after PublishedAt", fixture: rolloutTimelineFixture{pubAt: t0}, publishAt: t0.Add(time.Second)},

		{name: "rolled back after publish: before PublishedAt", fixture: rolloutTimelineFixture{pubAt: t0, rbAt: t1}, publishAt: t0.Add(-time.Second), wantErr: ErrInvalidTransition},
		{name: "rolled back after publish: equal to PublishedAt but before RolledBackAt", fixture: rolloutTimelineFixture{pubAt: t0, rbAt: t1}, publishAt: t0, wantErr: ErrInvalidTransition},
		{name: "rolled back after publish: between PublishedAt and RolledBackAt", fixture: rolloutTimelineFixture{pubAt: t0, rbAt: t1}, publishAt: t0.Add(30 * time.Minute), wantErr: ErrInvalidTransition},
		{name: "rolled back after publish: one nanosecond before RolledBackAt", fixture: rolloutTimelineFixture{pubAt: t0, rbAt: t1}, publishAt: t1.Add(-time.Nanosecond), wantErr: ErrInvalidTransition},
		{name: "rolled back after publish: equal to RolledBackAt", fixture: rolloutTimelineFixture{pubAt: t0, rbAt: t1}, publishAt: t1},
		{name: "rolled back after publish: after RolledBackAt", fixture: rolloutTimelineFixture{pubAt: t0, rbAt: t1}, publishAt: t1.Add(time.Second)},

		{name: "rolled back with no prior publish: before RolledBackAt", fixture: rolloutTimelineFixture{rbAt: t1}, publishAt: t1.Add(-time.Second), wantErr: ErrInvalidTransition},
		{name: "rolled back with no prior publish: equal to RolledBackAt", fixture: rolloutTimelineFixture{rbAt: t1}, publishAt: t1},
		{name: "non-UTC timestamp compared by instant", fixture: rolloutTimelineFixture{pubAt: t0, rbAt: t1}, publishAt: t1.Add(-time.Second).In(time.FixedZone("UTC+5", 5*3600)), wantErr: ErrInvalidTransition},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, candidate := tc.fixture.canaryPassed(t)
			before := rec.rollout
			beforeRevision := rec.revision

			st, err := rec.PublishPolicy(tc.publishAt)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("PublishPolicy(%v) error = %v, want %v", tc.publishAt, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if st != before || rec.rollout != before || rec.revision != beforeRevision {
					t.Fatalf("rejected publish mutated state: before=%+v after=%+v returned=%+v revision %d->%d",
						before, rec.rollout, st, beforeRevision, rec.revision)
				}
				return
			}
			if st.Stage != RolloutStagePublished || st.ActiveVersion != candidate ||
				!st.PublishedAt.Equal(tc.publishAt) || st.PublishedAt.Location() != time.UTC ||
				!st.RolledBackAt.IsZero() || rec.revision != beforeRevision+1 {
				t.Fatalf("unexpected published state %+v (revision %d->%d)", st, beforeRevision, rec.revision)
			}
		})
	}
}

// TestRolloutTransitionsShareMonotonicFloor pins the same before/equal
// semantics for every timestamped rollout transition so they cannot drift
// apart again.
func TestRolloutTransitionsShareMonotonicFloor(t *testing.T) {
	t0 := time.Unix(1700000000, 0).UTC()
	t1 := t0.Add(time.Hour)
	good := TrafficMetrics{TotalRequests: 100}
	bad := TrafficMetrics{TotalRequests: 100, Errors: 20}

	transitions := []struct {
		name string
		run  func(rec *ControlPlaneReconciler, now time.Time) error
	}{
		{name: "AbortPolicyRolloutAt", run: func(rec *ControlPlaneReconciler, now time.Time) error {
			return rec.AbortPolicyRolloutAt("test", now)
		}},
		{name: "ObserveCanaryAt", run: func(rec *ControlPlaneReconciler, now time.Time) error {
			_, err := rec.ObserveCanaryAt(good, bad, now)
			return err
		}},
	}
	timelines := []struct {
		name    string
		fixture rolloutTimelineFixture
		floor   time.Time
	}{
		{name: "published only", fixture: rolloutTimelineFixture{pubAt: t0}, floor: t0},
		{name: "rolled back after publish", fixture: rolloutTimelineFixture{pubAt: t0, rbAt: t1}, floor: t1},
		{name: "rolled back without publish", fixture: rolloutTimelineFixture{rbAt: t1}, floor: t1},
	}
	offsets := []struct {
		name    string
		delta   time.Duration
		wantErr error
	}{
		{name: "before floor", delta: -time.Nanosecond, wantErr: ErrInvalidTransition},
		{name: "equal to floor", delta: 0},
		{name: "after floor", delta: time.Second},
	}
	for _, tr := range transitions {
		for _, tl := range timelines {
			for _, off := range offsets {
				t.Run(tr.name+"/"+tl.name+"/"+off.name, func(t *testing.T) {
					rec, _ := tl.fixture.canaryRunning(t)
					before := rec.rollout
					now := tl.floor.Add(off.delta)
					err := tr.run(rec, now)
					if !errors.Is(err, off.wantErr) || (off.wantErr == nil && err != nil) {
						t.Fatalf("%s(%v) error = %v, want %v", tr.name, now, err, off.wantErr)
					}
					if off.wantErr != nil {
						if rec.rollout != before {
							t.Fatalf("rejected transition mutated state: before=%+v after=%+v", before, rec.rollout)
						}
						return
					}
					if rec.rollout.Stage != RolloutStageRolledBack || !rec.rollout.RolledBackAt.Equal(now) {
						t.Fatalf("expected rollback at %v, got %+v", now, rec.rollout)
					}
				})
			}
		}
	}
}

func TestRolloutStatusLatestTransition(t *testing.T) {
	t0 := time.Unix(1700000000, 0).UTC()
	t1 := t0.Add(time.Hour)
	cases := []struct {
		name string
		st   RolloutStatus
		want time.Time
	}{
		{name: "neither set", st: RolloutStatus{}, want: time.Time{}},
		{name: "published only", st: RolloutStatus{PublishedAt: t0}, want: t0},
		{name: "rolled back only", st: RolloutStatus{RolledBackAt: t1}, want: t1},
		{name: "rolled back later", st: RolloutStatus{PublishedAt: t0, RolledBackAt: t1}, want: t1},
		{name: "published later", st: RolloutStatus{PublishedAt: t1, RolledBackAt: t0}, want: t1},
		{name: "equal", st: RolloutStatus{PublishedAt: t0, RolledBackAt: t0}, want: t0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.st.latestTransition(); !got.Equal(tc.want) {
				t.Fatalf("latestTransition() = %v, want %v", got, tc.want)
			}
			if tc.want.IsZero() {
				if tc.st.precedesLatestTransition(t0) {
					t.Fatal("no recorded transition must not impose a floor")
				}
				return
			}
			if !tc.st.precedesLatestTransition(tc.want.Add(-time.Nanosecond)) {
				t.Fatal("instant before floor must be rejected")
			}
			if tc.st.precedesLatestTransition(tc.want) {
				t.Fatal("instant equal to floor must be accepted")
			}
		})
	}
}

func TestConfigureRegistryTrustRejectsNonCanonicalEd25519Key(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 0x42
	priv := ed25519.NewKeyFromSeed(seed)
	validPub := priv.Public().(ed25519.PublicKey)

	// y = 2^255 - 17 (> p = 2^255 - 19) is non-canonical per RFC 8032 / Go differential check.
	nonCanon := make(ed25519.PublicKey, ed25519.PublicKeySize)
	for i := range nonCanon {
		nonCanon[i] = 0xff
	}
	nonCanon[0] = 0xef
	nonCanon[31] = 0x7f

	rec := newUnsignedTestReconciler(30 * time.Second)
	err := rec.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "k-valid", PersonID: "alice", PublicKey: validPub},
		{KeyID: "k-noncanon", PersonID: "bob", PublicKey: nonCanon},
	})
	if !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected non-canonical Ed25519 key rejection, got %v", err)
	}
}

func TestBindBackendNamespacesExplicitGrantAndCrossNamespaceHostPolicy(t *testing.T) {
	rec := newUnsignedTestReconciler(30 * time.Second)
	if err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      "aaaa",
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments", "billing"},
		BackendNamespaces: map[string]string{
			"payments": "payments-team",
			"billing":  "billing-team",
		},
	}); err != nil {
		t.Fatalf("ApplyRegistrySnapshot: %v", err)
	}

	// Explicit BindBackendNamespaces grants cross-namespace access to "partner-team"
	// and denies ungranted "other-team" via namespaceAllowedForBackendLocked.
	if err := rec.BindBackendNamespaces("payments", "payments-team", "partner-team"); err != nil {
		t.Fatalf("BindBackendNamespaces: %v", err)
	}
	partnerRoute := validBufferedRoute("payments")
	partnerRoute.Namespace = "partner-team"
	partnerRoute.Name = "partner-pay"
	partnerRoute.Host = "partner.example.com"
	partnerRoute.PathPrefix = "/pay"
	if emitted, v := rec.ReconcileRoute(partnerRoute); emitted == nil || len(v) != 0 {
		t.Fatalf("expected explicitly granted namespace to be admitted, got %v", v)
	}

	ungrantedRoute := validBufferedRoute("payments")
	ungrantedRoute.Namespace = "other-team"
	ungrantedRoute.Name = "other-pay"
	ungrantedRoute.Host = "other.example.com"
	ungrantedRoute.PathPrefix = "/pay"
	if emitted, v := rec.ReconcileRoute(ungrantedRoute); emitted != nil || len(v) == 0 {
		t.Fatalf("expected ungranted namespace to be refused by explicit BindBackendNamespaces grant")
	}

	// Unbound host: cross-namespace route is refused fail-closed even for disjoint prefixes.
	alphaRoute := validBufferedRoute("payments")
	alphaRoute.Namespace = "payments-team"
	alphaRoute.Name = "alpha"
	alphaRoute.Host = "unbound-shared.example.com"
	alphaRoute.PathPrefix = "/alpha"
	if emitted, v := rec.ReconcileRoute(alphaRoute); emitted == nil || len(v) != 0 {
		t.Fatalf("ReconcileRoute alpha on unbound host: %v", v)
	}
	betaUnbound := validBufferedRoute("billing")
	betaUnbound.Namespace = "billing-team"
	betaUnbound.Name = "beta"
	betaUnbound.Host = "unbound-shared.example.com"
	betaUnbound.PathPrefix = "/beta"
	if emitted, v := rec.ReconcileRoute(betaUnbound); emitted != nil || len(v) == 0 {
		t.Fatalf("expected cross-namespace disjoint prefix on unbound host to be refused fail-closed")
	}

	// Bound multi-namespace host: disjoint prefixes across granted namespaces succeed,
	// while overlapping prefixes remain refused.
	if err := rec.BindHostNamespaces("shared-bound.example.com", "payments-team", "billing-team"); err != nil {
		t.Fatalf("BindHostNamespaces: %v", err)
	}
	alphaBound := alphaRoute
	alphaBound.Name = "alpha-bound"
	alphaBound.Host = "shared-bound.example.com"
	if emitted, v := rec.ReconcileRoute(alphaBound); emitted == nil || len(v) != 0 {
		t.Fatalf("ReconcileRoute alpha on bound host: %v", v)
	}
	betaBound := betaUnbound
	betaBound.Name = "beta-bound"
	betaBound.Host = "shared-bound.example.com"
	if emitted, v := rec.ReconcileRoute(betaBound); emitted == nil || len(v) != 0 {
		t.Fatalf("expected disjoint cross-namespace route on explicitly bound host to be admitted, got %v", v)
	}
	overlapBound := betaBound
	overlapBound.Name = "overlap-bound"
	overlapBound.PathPrefix = "/alpha/sub"
	if emitted, v := rec.ReconcileRoute(overlapBound); emitted != nil || len(v) == 0 {
		t.Fatalf("expected overlapping cross-namespace prefix on bound host to remain refused")
	}
}

func TestConfigureRegistryTrustRejectsEmptyCaseVariantAndInvalidPersonID(t *testing.T) {
	pub1, priv1 := deterministicEd25519Key(t, 0xa1)
	pub2, priv2 := deterministicEd25519Key(t, 0xa2)
	pub3, _ := deterministicEd25519Key(t, 0xa3)

	// Empty PersonID must be refused (no fallback to KeyID).
	rec := newUnsignedTestReconciler(30 * time.Second)
	if err := rec.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "rev-1", PersonID: "", PublicKey: pub1},
		{KeyID: "rev-2", PersonID: "bob", PublicKey: pub2},
	}); !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected ErrInvalidSnapshotSignature for empty PersonID, got %v", err)
	}

	// Whitespace / control byte PersonID must be refused.
	for _, bad := range []string{"alice smith", "alice\nbob", "alice\x00", " alice"} {
		if err := rec.ConfigureRegistryTrust([]RegistryReviewerKey{
			{KeyID: "rev-1", PersonID: bad, PublicKey: pub1},
			{KeyID: "rev-2", PersonID: "bob", PublicKey: pub2},
		}); !errors.Is(err, ErrInvalidSnapshotSignature) {
			t.Fatalf("expected ErrInvalidSnapshotSignature for invalid PersonID %q, got %v", bad, err)
		}
	}

	// Case-variant PersonIDs ("Alice" vs "alice") count as a single reviewer and fail quorum.
	if err := rec.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "rev-1", PersonID: "person:Alice", PublicKey: pub1},
		{KeyID: "rev-2", PersonID: "person:alice", PublicKey: pub2},
	}); !errors.Is(err, ErrInsufficientReviewers) {
		t.Fatalf("expected ErrInsufficientReviewers for case-variant PersonIDs, got %v", err)
	}

	// Even when a third distinct reviewer is pinned, two signatures from "person:Alice"
	// and "person:alice" must NOT satisfy two-person DSSE quorum.
	if err := rec.ConfigureRegistryTrust([]RegistryReviewerKey{
		{KeyID: "rev-1", PersonID: "person:Alice", PublicKey: pub1},
		{KeyID: "rev-2", PersonID: "person:alice", PublicKey: pub2},
		{KeyID: "rev-3", PersonID: "person:bob", PublicKey: pub3},
	}); err != nil {
		t.Fatalf("ConfigureRegistryTrust: %v", err)
	}
	snap := buildSignedRegistrySnapshot(
		t,
		1,
		"",
		[]string{"payments"},
		map[string]string{"payments": "payments-team"},
		map[string][]byte{"rev-1": priv1, "rev-2": priv2},
	)
	if err := rec.ApplyRegistrySnapshot(snap); !errors.Is(err, ErrInsufficientReviewers) {
		t.Fatalf("expected ErrInsufficientReviewers when case-variant keys sign snapshot, got %v", err)
	}
}

func TestStrictJSONAlignsWithV9CanonicalProfile(t *testing.T) {
	// 1. Version >= 2^53 is outside the V9 safe-integer profile and must be rejected.
	if _, err := parseStrictJSON([]byte(`{"version":9007199254740992}`), 1<<20, 64, 1024); err == nil {
		t.Fatal("expected parseStrictJSON to reject unsafe integer 2^53")
	}
	// 2. Number literal > 4096 bytes must be rejected.
	over4097 := []byte(`{"n":1.` + strings.Repeat("0", 4096) + `}`)
	if _, err := parseStrictJSON(over4097, 1<<20, 64, 1024); err == nil {
		t.Fatal("expected parseStrictJSON to reject >4096-byte number literal")
	}
	// 3. Reserved serde_json key must be rejected.
	if _, err := parseStrictJSON([]byte(`{"$serde_json::private::Number":"1"}`), 1<<20, 64, 1024); err == nil {
		t.Fatal("expected parseStrictJSON to reject reserved serde_json member name")
	}
	// 4. Object keys count toward maxNodes (object + 2 keys + 2 values = 5 nodes; cap 4 must fail).
	if _, err := parseStrictJSON([]byte(`{"a":1,"b":2}`), 1<<20, 64, 4); err == nil {
		t.Fatal("expected parseStrictJSON to count object keys toward maxNodes")
	}
}

// Package-test-only constructors for unit tests that exercise reconciliation
// state transitions without constructing full DSSE envelopes. No unsigned mode
// exists outside package tests.
func newUnsignedTestReconciler(rolloutWindow time.Duration) *ControlPlaneReconciler {
	return newUnsignedTestReconcilerWithClock(rolloutWindow, time.Now)
}

func newUnsignedTestReconcilerWithClock(rolloutWindow time.Duration, clock func() time.Time) *ControlPlaneReconciler {
	r := NewControlPlaneReconcilerWithClock(rolloutWindow, clock)
	r.allowUnsignedSnapshots = true
	return r
}

func TestNewControlPlaneReconcilerFailsClosedByDefault(t *testing.T) {
	rec := NewControlPlaneReconciler(30 * time.Second)
	digest := strings.Repeat("a", 64)
	err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      digest,
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments"},
		BackendNamespaces:     map[string]string{"payments": "billing"},
	})
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected unconfigured NewControlPlaneReconciler snapshot to fail with ErrInvalidTransition, got %v", err)
	}
	// Restoring a checkpoint before trust roots are pinned must also fail
	// without advancing registryVersion and locking out ConfigureRegistryTrust.
	cp := RegistryCheckpoint{
		Version:           5,
		DigestHex:         digest,
		Backends:          []string{"payments"},
		BackendNamespaces: map[string]string{"payments": "billing"},
	}
	if err := rec.RestoreRegistryCheckpoint(cp); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected unconfigured RestoreRegistryCheckpoint to fail with ErrInvalidTransition, got %v", err)
	}
	pub1, _ := deterministicEd25519Key(t, 0x71)
	pub2, _ := deterministicEd25519Key(t, 0x72)
	reviewers := []RegistryReviewerKey{
		{KeyID: "rev-1", PersonID: "alice", PublicKey: pub1},
		{KeyID: "rev-2", PersonID: "bob", PublicKey: pub2},
	}
	if err := rec.ConfigureRegistryTrust(reviewers); err != nil {
		t.Fatalf("expected once-only trust root pinning to succeed on fresh fail-closed reconciler: %v", err)
	}
	if err := rec.ConfigureRegistryTrust(reviewers); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected second ConfigureRegistryTrust to fail with ErrInvalidTransition, got %v", err)
	}
	if err := rec.RestoreRegistryCheckpoint(cp); err != nil {
		t.Fatalf("expected RestoreRegistryCheckpoint to succeed after trust roots are pinned: %v", err)
	}
	err = rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               6,
		ParentDigestHex:       digest,
		PayloadDigestHex:      strings.Repeat("b", 64),
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments"},
		BackendNamespaces:     map[string]string{"payments": "billing"},
	})
	if !errors.Is(err, ErrInsufficientReviewers) && !errors.Is(err, ErrInvalidSnapshotSignature) {
		t.Fatalf("expected unsigned snapshot after checkpoint restore to be refused, got %v", err)
	}
}

func TestZeroValueControlPlaneReconcilerFailsClosed(t *testing.T) {
	var rec ControlPlaneReconciler
	digest := strings.Repeat("a", 64)
	err := rec.ApplyRegistrySnapshot(RegistrySnapshot{
		Version:               1,
		PayloadDigestHex:      digest,
		VerifiedReviewerCount: 2,
		Backends:              []string{"payments"},
		BackendNamespaces:     map[string]string{"payments": "billing"},
	})
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected zero-value reconciler to fail closed with ErrInvalidTransition, got %v", err)
	}
	cp := RegistryCheckpoint{
		Version:           1,
		DigestHex:         digest,
		Backends:          []string{"payments"},
		BackendNamespaces: map[string]string{"payments": "billing"},
	}
	if err := rec.RestoreRegistryCheckpoint(cp); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected zero-value reconciler checkpoint restore to fail with ErrInvalidTransition, got %v", err)
	}
}
