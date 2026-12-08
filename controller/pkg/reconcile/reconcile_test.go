package reconcile

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/rollout"
	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/trust"
)

type testReviewers struct {
	roots *trust.TrustRoots
	alice ed25519.PrivateKey
	bob   ed25519.PrivateKey
	now   time.Time
}

func newTestReviewers(t *testing.T) testReviewers {
	t.Helper()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	roots := trust.NewTrustRoots()
	if err := roots.AddKey(trust.TrustedKey{
		KeyID: "rev-alice", PersonID: "alice@corp.example", Role: trust.RoleRegistryReviewer,
		Algorithm: trust.AlgEd25519, Ed25519: pubA,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := roots.AddKey(trust.TrustedKey{
		KeyID: "rev-bob", PersonID: "bob@corp.example", Role: trust.RoleRegistryReviewer,
		Algorithm: trust.AlgEd25519, Ed25519: pubB,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	return testReviewers{roots: roots, alice: privA, bob: privB, now: now}
}

func (tr testReviewers) signSnapshot(t *testing.T, payload RegistrySnapshotPayload, signers ...struct {
	id   string
	priv ed25519.PrivateKey
}) *trust.Envelope {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return tr.signRaw(raw, signers...)
}

func (tr testReviewers) signRaw(raw []byte, signers ...struct {
	id   string
	priv ed25519.PrivateKey
}) *trust.Envelope {
	pae := trust.PAE(RegistrySnapshotPayloadType, raw)
	sigs := make([]trust.Signature, 0, len(signers))
	for _, s := range signers {
		sigs = append(sigs, trust.Signature{
			KeyID: s.id,
			Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, pae)),
		})
	}
	return &trust.Envelope{
		PayloadType: RegistrySnapshotPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(raw),
		Signatures:  sigs,
	}
}

func (tr testReviewers) both() []struct {
	id   string
	priv ed25519.PrivateKey
} {
	return []struct {
		id   string
		priv ed25519.PrivateKey
	}{
		{id: "rev-alice", priv: tr.alice},
		{id: "rev-bob", priv: tr.bob},
	}
}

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

func TestValidateAndEmitEnvoyRoute_FailClosedAdmissionAndUnifiedHeaders(t *testing.T) {
	active := map[string]bool{"payments": true}

	// 1. Valid buffered route passes, emits unified TG-AUD-002 header stripping and hardening flags.
	emitted, violations := ValidateAndEmitEnvoyRoute(validBufferedRoute("payments"), active)
	if len(violations) != 0 || emitted == nil {
		t.Fatalf("expected valid route to pass, got violations=%v", violations)
	}
	if emitted.ExtAuthzFailureModeAllow || emitted.ExtProcFailureModeAllow || emitted.ObservabilityMode {
		t.Fatalf("emitted route must never enable fail-open or observability settings: %+v", emitted)
	}
	if !emitted.RejectHeadersWithUnderscores || !emitted.NormalizePath || !emitted.ForwardClientCertSanitize {
		t.Fatalf("missing Envoy boundary hardening flags: %+v", emitted)
	}

	have := make(map[string]bool, len(emitted.RequestHeadersToRemove))
	for _, h := range emitted.RequestHeadersToRemove {
		have[h] = true
	}
	for _, req := range []string{
		"authorization", "proxy-authorization", "baggage", "tracestate", "forwarded",
		"x-forwarded-client-cert", "x-forwarded-for", "x-real-ip", "x-client-cert",
		"x-ssl-client-cert", "x-original-url", "x-rewrite-url",
		"x-tatarus-spiffe-id", "x-tatarus-actor", "x-tatarus-approval-ticket",
		"x-tatarus-operation-id", "x-tatarus-trace-id",
	} {
		if !have[req] {
			t.Fatalf("emitted route missing stripped header %q (TG-AUD-002)", req)
		}
	}

	// F102-8: Mutating returned slice from UntrustedHeadersStrippedAtEdge() cannot corrupt global policy.
	hdrs := UntrustedHeadersStrippedAtEdge()
	hdrs[0] = "x-mutated"
	if UntrustedHeadersStrippedAtEdge()[0] != "authorization" {
		t.Fatal("UntrustedHeadersStrippedAtEdge returned mutable backing slice")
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

func TestControlPlaneReconciler_SignedRegistryQuorumHashChainRouteUniquenessAndQuarantine(t *testing.T) {
	tr := newTestReviewers(t)
	rec := NewControlPlaneReconciler(60 * time.Second)

	// 1. Single cryptographically signed reviewer is refused (F102-1).
	oneSig := tr.signSnapshot(t, RegistrySnapshotPayload{
		Version:  1,
		Backends: []string{"payments"},
	}, struct {
		id   string
		priv ed25519.PrivateKey
	}{id: "rev-alice", priv: tr.alice})
	if _, err := rec.ApplySignedRegistrySnapshot(oneSig, tr.roots, tr.now); !errors.Is(err, ErrInsufficientReviewers) {
		t.Fatalf("expected ErrInsufficientReviewers, got %v", err)
	}

	// 2. Two distinct verified reviewers accepted at genesis v2.
	v2Env := tr.signSnapshot(t, RegistrySnapshotPayload{
		Version:  2,
		Backends: []string{"payments", "crm"},
	}, tr.both()...)
	reviewers, err := rec.ApplySignedRegistrySnapshot(v2Env, tr.roots, tr.now)
	if err != nil || len(reviewers) != 2 {
		t.Fatalf("unexpected error=%v reviewers=%v", err, reviewers)
	}
	v2Digest := rec.RegistryDigestHex()

	// 3. Reconciling route to registered backend succeeds; cross-namespace (Host, PathPrefix) collision fails!
	rt, v := rec.ReconcileRoute(validBufferedRoute("payments"))
	if len(v) != 0 || rt == nil {
		t.Fatalf("expected route to reconcile, got %v", v)
	}
	// Mutating returned route slice must not mutate reconciler snapshot.
	rt.RequestHeadersToRemove[0] = "x-tampered"
	if rec.Snapshot().Routes[0].RequestHeadersToRemove[0] != "authorization" {
		t.Fatal("ReconcileRoute leaked mutable slice into reconciler state")
	}
	// Another namespace claiming the exact same (Host, PathPrefix) is refused!
	hijack := validBufferedRoute("crm")
	hijack.Namespace = "other-team"
	hijack.Name = "hijack-route"
	if _, v := rec.ReconcileRoute(hijack); len(v) == 0 {
		t.Fatal("cross-namespace (Host, PathPrefix) collision was admitted")
	}

	// 4. Rollback to v1, conflicting digest at v2, AND unchained v3 (F102-2) are all refused!
	v1Env := tr.signSnapshot(t, RegistrySnapshotPayload{Version: 1, Backends: []string{"payments"}}, tr.both()...)
	if _, err := rec.ApplySignedRegistrySnapshot(v1Env, tr.roots, tr.now); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused on downgrade, got %v", err)
	}
	v2Fork := tr.signSnapshot(t, RegistrySnapshotPayload{Version: 2, Backends: []string{"payments"}}, tr.both()...)
	if _, err := rec.ApplySignedRegistrySnapshot(v2Fork, tr.roots, tr.now); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused on conflicting digest, got %v", err)
	}
	v3Unchained := tr.signSnapshot(t, RegistrySnapshotPayload{
		Version:       3,
		PrevDigestHex: "1111111111111111111111111111111111111111111111111111111111111111",
		Backends:      []string{"payments", "crm"},
	}, tr.both()...)
	if _, err := rec.ApplySignedRegistrySnapshot(v3Unchained, tr.roots, tr.now); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused on broken hash chain (F102-2), got %v", err)
	}
	// Properly hash-chained v3 succeeds!
	v3Chained := tr.signSnapshot(t, RegistrySnapshotPayload{
		Version:       3,
		PrevDigestHex: v2Digest,
		Backends:      []string{"payments", "crm"},
	}, tr.both()...)
	if _, err := rec.ApplySignedRegistrySnapshot(v3Chained, tr.roots, tr.now); err != nil {
		t.Fatalf("properly hash-chained v3 rejected: %v", err)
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

func TestControlPlaneReconciler_PolicyCanaryThresholdsStageGuardsAndConvergence(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)
	rec := NewControlPlaneReconciler(60 * time.Second)
	thresholds := CanaryThresholds{
		MinSamples:               100,
		MaxDenialRateIncreaseBPS: 200,
		MaxErrorRateIncreaseBPS:  50,
	}
	baseline := TrafficMetrics{TotalRequests: 1000, Denials: 10, Errors: 0}

	// F102-4: MinSamples == 0 and BPS > 10000 are refused!
	if err := rec.BeginPolicyRollout(5, CanaryThresholds{MinSamples: 0, MaxDenialRateIncreaseBPS: 100, MaxErrorRateIncreaseBPS: 50}); !errors.Is(err, ErrInvalidThresholds) {
		t.Fatalf("MinSamples==0: got %v, want ErrInvalidThresholds", err)
	}
	if err := rec.BeginPolicyRollout(5, CanaryThresholds{MinSamples: 10, MaxDenialRateIncreaseBPS: 10001, MaxErrorRateIncreaseBPS: 50}); !errors.Is(err, ErrInvalidThresholds) {
		t.Fatalf("BPS>10000: got %v, want ErrInvalidThresholds", err)
	}

	// Cannot publish before canary passes (POL-141).
	if err := rec.BeginPolicyRollout(5, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout: %v", err)
	}
	// F102-5: Cannot silently abandon an in-flight rollout.
	if err := rec.BeginPolicyRollout(6, thresholds); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("abandoning in-flight rollout: got %v, want ErrInvalidTransition", err)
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

	// Zero registered engines must NOT claim convergence when ActiveVersion > 0!
	if c0 := rec.CheckConvergence(t0.Add(61 * time.Second)); c0.Converged || !c0.AlertTriggered {
		t.Fatalf("zero engines claimed converged or missed alert: %+v", c0)
	}

	// Convergence within 60s rollout window (POL-142); also catches ahead/divergent version (ver != target).
	rec.RegisterEngines(map[string]uint64{"engine-a": 6, "engine-b": 5, "engine-c": 7})
	c1 := rec.CheckConvergence(t0.Add(30 * time.Second))
	if c1.Converged || c1.AlertTriggered || len(c1.LaggingEngines) != 2 {
		t.Fatalf("expected engine-b and engine-c non-converged without alert at +30s, got %+v", c1)
	}
	// Starting v7 rollout preserves PublishedAt from v6!
	if err := rec.BeginPolicyRollout(7, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v7: %v", err)
	}
	c2 := rec.CheckConvergence(t0.Add(61 * time.Second))
	if c2.Converged || !c2.AlertTriggered {
		t.Fatalf("expected lagging alert at +61s preserving v6 PublishedAt, got %+v", c2)
	}
	rec.ReportEngineVersion("engine-b", 6)
	rec.ReportEngineVersion("engine-c", 6)
	c3 := rec.CheckConvergence(t0.Add(62 * time.Second))
	if !c3.Converged || c3.AlertTriggered {
		t.Fatalf("expected converged after all engines reach v6, got %+v", c3)
	}
}

func TestControlPlaneReconciler_TunableRolloutControllerWired(t *testing.T) {
	// M-140-1: rollout.Controller is wired into ControlPlaneReconciler.
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	rec, err := NewControlPlaneReconcilerAt(30*time.Second, t0)
	if err != nil {
		t.Fatalf("NewControlPlaneReconcilerAt: %v", err)
	}
	spec, err := rec.RegisterTunableControlFromSpec([]byte(`{"id":"prompt_guard","initial_stage":"off","audit_period_days":14}`), t0)
	if err != nil || spec.ID != "prompt_guard" {
		t.Fatalf("RegisterTunableControlFromSpec: spec=%+v err=%v", spec, err)
	}
	res, err := rec.EvaluateTunableControl("prompt_guard", "req-1", true, "suspect", t0.Add(time.Second))
	if err != nil || !res.Allow || res.Stage != rollout.StageOff {
		t.Fatalf("EvaluateTunableControl(off): res=%+v err=%v", res, err)
	}
	// Phase 0 foundation remains permanently enforced via the wired controller.
	foundRes, err := rec.EvaluateTunableControl("revocation_service", "req-2", true, "revoked", t0.Add(2*time.Second))
	if err != nil || foundRes.Allow || foundRes.Stage != rollout.StageAlwaysEnforce {
		t.Fatalf("Phase 0 foundation via reconciler: res=%+v err=%v", foundRes, err)
	}
}

func TestControlPlaneReconciler_ConcurrentRaceSafety(t *testing.T) {
	tr := newTestReviewers(t)
	rec := NewControlPlaneReconciler(30 * time.Second)
	env := tr.signSnapshot(t, RegistrySnapshotPayload{
		Version:  1,
		Backends: []string{"payments"},
	}, tr.both()...)
	if _, err := rec.ApplySignedRegistrySnapshot(env, tr.roots, tr.now); err != nil {
		t.Fatalf("ApplySignedRegistrySnapshot: %v", err)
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
