package reconcile

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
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
	if emitted.RequestHeaderMode != HeaderModeSend || emitted.ResponseHeaderMode != HeaderModeSend || emitted.ResponseBodyMode != BodyModeBuffered || emitted.ResponseTrailerMode != TrailerModeSend {
		t.Fatalf("emitted route missing explicit request/response inspection modes: %+v", emitted)
	}
	if !emitted.EnvoyVersion.IsSupported() {
		t.Fatalf("emitted route missing supported EnvoyVersion: %+v", emitted.EnvoyVersion)
	}
	requiredRemoved := []string{
		"authorization",
		"proxy-authorization",
		"baggage",
		"forwarded",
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
	for _, wantPrefix := range []string{"x-tatarus-", "x-envoy-", "mcp-"} {
		if !prefixSet[wantPrefix] {
			t.Fatalf("emitted route missing untrusted header prefix removal %q", wantPrefix)
		}
	}
	for _, sampleHeader := range []string{
		"Baggage",
		"Proxy-Authorization",
		"Forwarded",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"X-Tatarus-Partner-Sig",
		"X-Tatarus-Operation-Id",
		"X-Envoy-Internal",
		"x_tatarus_subject",
		"authoriza_tion",
		"proxy_authorization",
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

	// 2. Full-duplex streamed requires ServerHoldsBodyUntilChecked=true and ResponseTrailerMode=send
	// for both request and response directions to exempt MessageTimeoutMS (MODE-079, MODE-081, CC-SWARM-004).
	fd := validBufferedRoute("payments")
	fd.BodyMode = BodyModeFullDuplexStreamed
	fd.ResponseBodyMode = BodyModeFullDuplexStreamed
	fd.ResponseTrailerMode = TrailerModeSend
	fd.MessageTimeoutMS = 0
	fd.ServerHoldsBodyUntilChecked = false
	if _, v := ValidateAndEmitEnvoyRoute(fd, active); len(v) == 0 {
		t.Fatalf("expected full_duplex_streamed without server hold-back to fail (MODE-081)")
	}
	fd.ServerHoldsBodyUntilChecked = true
	if r, v := ValidateAndEmitEnvoyRoute(fd, active); len(v) != 0 || r == nil {
		t.Fatalf("expected full_duplex_streamed with hold-back to pass, got %v", v)
	}
	// Skipping response trailers in full-duplex mode must be refused (CC-SWARM-004).
	fdSkipTrailer := fd
	fdSkipTrailer.ResponseTrailerMode = TrailerModeSkip
	if r, v := ValidateAndEmitEnvoyRoute(fdSkipTrailer, active); r != nil || len(v) == 0 {
		t.Fatalf("expected full_duplex_streamed with response_trailer_mode=skip to fail")
	}

	// 3. Every forbidden setting is rejected (MODE-074, MODE-076, MODE-079..083, MODE-087, RMP-051, CC-SWARM-004).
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
		{"response_header_mode_skip", func(s *RouteSpec) { s.ResponseHeaderMode = HeaderModeSkip }, "MODE-076"},
		{"response_header_mode_empty", func(s *RouteSpec) { s.ResponseHeaderMode = "" }, "MODE-076"},
		{"response_body_mode_none", func(s *RouteSpec) { s.ResponseBodyMode = BodyModeNone }, "MODE-082"},
		{"response_body_mode_empty", func(s *RouteSpec) { s.ResponseBodyMode = "" }, "MODE-082"},
		{"response_body_mode_streamed", func(s *RouteSpec) { s.ResponseBodyMode = BodyModeStreamed }, "MODE-082"},
		{"response_body_mode_buffered_partial", func(s *RouteSpec) { s.ResponseBodyMode = BodyModeBufferedPartial }, "MODE-082"},
		{"response_trailer_mode_skip", func(s *RouteSpec) { s.ResponseTrailerMode = TrailerModeSkip }, "MODE-081"},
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

func TestControlPlaneReconciler_SignedRegistryQuorumHashChainAndPersistentQuarantine(t *testing.T) {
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

	// CC-SWARM-031b: Pre-registration quarantine on not-yet-registered "billing" is persisted and enforced once added!
	if err := rec.QuarantineBackend("billing"); err != nil {
		t.Fatalf("pre-registration QuarantineBackend: %v", err)
	}
	if !rec.IsBackendQuarantined("billing") {
		t.Fatal("pre-registration QuarantineBackend did not persist quarantine")
	}

	// 2. Two distinct verified reviewers accepted at genesis v2.
	v2Env := tr.signSnapshot(t, RegistrySnapshotPayload{
		Version:  2,
		Backends: []string{"payments", "crm", "billing"},
	}, tr.both()...)
	reviewers, err := rec.ApplySignedRegistrySnapshot(v2Env, tr.roots, tr.now)
	if err != nil || len(reviewers) != 2 {
		t.Fatalf("unexpected error=%v reviewers=%v", err, reviewers)
	}
	v2Digest := rec.RegistryDigestHex()

	// Pre-quarantined "billing" MUST remain non-routable after v2 adds it (CC-SWARM-031).
	if _, v := rec.ReconcileRoute(validBufferedRoute("billing")); len(v) == 0 {
		t.Fatal("pre-registration quarantined backend became routable after snapshot registration")
	}

	// 3. Reconciling route to active backend succeeds and protects slices against caller mutation.
	rt, v := rec.ReconcileRoute(validBufferedRoute("payments"))
	if len(v) != 0 || rt == nil {
		t.Fatalf("expected route to reconcile, got %v", v)
	}
	origFirst := rt.RequestHeadersToRemove[0]
	origPrefix := rt.RequestHeaderPrefixesToRemove[0]
	rt.RequestHeadersToRemove[0] = "tampered"
	rt.RequestHeaderPrefixesToRemove[0] = "tampered-"
	snap := rec.Snapshot()
	if snap.Routes[0].RequestHeadersToRemove[0] != origFirst || snap.Routes[0].RequestHeaderPrefixesToRemove[0] != origPrefix {
		t.Fatal("ReconcileRoute leaked mutable slices into reconciler state")
	}
	snap.Routes[0].RequestHeadersToRemove[0] = "tampered-snap"
	if rec.Snapshot().Routes[0].RequestHeadersToRemove[0] != origFirst {
		t.Fatal("Snapshot leaked mutable slices")
	}

	// 4. Rollback to v1, conflicting digest at v2, AND unchained v3 (F102-2) are all refused.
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

	// 5. Quarantine survives drop/re-add across snapshots until explicitly lifted (CC-SWARM-031a).
	if err := rec.QuarantineBackend("payments"); err != nil {
		t.Fatalf("QuarantineBackend(payments): %v", err)
	}
	if got := len(rec.Snapshot().Routes); got != 0 {
		t.Fatalf("expected quarantined backend route to be evicted, got %d", got)
	}
	// v3 drops "payments".
	v3Drop := tr.signSnapshot(t, RegistrySnapshotPayload{
		Version:       3,
		PrevDigestHex: v2Digest,
		Backends:      []string{"crm"},
	}, tr.both()...)
	if _, err := rec.ApplySignedRegistrySnapshot(v3Drop, tr.roots, tr.now); err != nil {
		t.Fatalf("v3Drop: %v", err)
	}
	// v4 re-adds "payments". Quarantine MUST survive!
	v4ReAdd := tr.signSnapshot(t, RegistrySnapshotPayload{
		Version:       4,
		PrevDigestHex: rec.RegistryDigestHex(),
		Backends:      []string{"payments", "crm"},
	}, tr.both()...)
	if _, err := rec.ApplySignedRegistrySnapshot(v4ReAdd, tr.roots, tr.now); err != nil {
		t.Fatalf("v4ReAdd: %v", err)
	}
	if _, v := rec.ReconcileRoute(validBufferedRoute("payments")); len(v) == 0 {
		t.Fatal("quarantined backend became routable after snapshot drop/re-add (CC-SWARM-031)")
	}
	// Explicit UnquarantineBackend restores routing.
	if err := rec.UnquarantineBackend("payments"); err != nil {
		t.Fatalf("UnquarantineBackend(payments): %v", err)
	}
	if emitted, v := rec.ReconcileRoute(validBufferedRoute("payments")); emitted == nil || len(v) != 0 {
		t.Fatalf("expected unquarantined backend to be routable again, got %v", v)
	}
}

func TestControlPlaneReconciler_CrossNamespaceShadowingGrantsAndLongestPrefixOrder(t *testing.T) {
	// CC-SWARM-016 regression: cross-namespace host shadowing, backend grants, and xDS route order.
	tr := newTestReviewers(t)
	rec := NewControlPlaneReconciler(60 * time.Second)

	env := tr.signSnapshot(t, RegistrySnapshotPayload{
		Version:  1,
		Backends: []string{"payments", "attacker-sink"},
		BackendGrants: map[string][]string{
			"payments": {"payments-team"},
		},
	}, tr.both()...)
	if _, err := rec.ApplySignedRegistrySnapshot(env, tr.roots, tr.now); err != nil {
		t.Fatalf("ApplySignedRegistrySnapshot: %v", err)
	}

	// payments-team admits pay.example.com /mcp/tools -> payments.
	victim := validBufferedRoute("payments")
	victim.Namespace = "payments-team"
	victim.Name = "tools"
	victim.Host = "pay.example.com"
	victim.PathPrefix = "/mcp/tools"
	if emitted, v := rec.ReconcileRoute(victim); emitted == nil || len(v) != 0 {
		t.Fatalf("victim route failed: %v", v)
	}

	// Attacker namespace "aaa" attempts catch-all "/" on pay.example.com -> MUST be refused!
	catchAll := validBufferedRoute("attacker-sink")
	catchAll.Namespace = "aaa"
	catchAll.Name = "catchall"
	catchAll.Host = "pay.example.com"
	catchAll.PathPrefix = "/"
	if emitted, v := rec.ReconcileRoute(catchAll); emitted != nil || len(v) == 0 {
		t.Fatalf("cross-namespace '/' shadowing was admitted: %+v", emitted)
	}

	// Attacker namespace "aab" attempts shorter prefix "/mcp" with uppercase host -> MUST be refused!
	shorter := validBufferedRoute("attacker-sink")
	shorter.Namespace = "aab"
	shorter.Name = "shorter"
	shorter.Host = "PAY.EXAMPLE.COM"
	shorter.PathPrefix = "/mcp"
	if emitted, v := rec.ReconcileRoute(shorter); emitted != nil || len(v) == 0 {
		t.Fatalf("cross-namespace shorter-prefix shadowing was admitted: %+v", emitted)
	}

	// Unauthorised namespace targeting granted backend "payments" on its OWN host -> MUST be refused!
	unauthBackend := validBufferedRoute("payments")
	unauthBackend.Namespace = "aaa"
	unauthBackend.Name = "steal-payments"
	unauthBackend.Host = "aaa.example.com"
	unauthBackend.PathPrefix = "/steal"
	if emitted, v := rec.ReconcileRoute(unauthBackend); emitted != nil || len(v) == 0 {
		t.Fatalf("unauthorised namespace accessed granted backend payments: %+v", emitted)
	}

	// Explicit BindHostOwner prevents another namespace from grabbing an unpopulated host first.
	if err := rec.BindHostOwner("reserved.example.com", "payments-team"); err != nil {
		t.Fatalf("BindHostOwner: %v", err)
	}
	grab := validBufferedRoute("attacker-sink")
	grab.Namespace = "aaa"
	grab.Name = "grab"
	grab.Host = "RESERVED.EXAMPLE.COM"
	grab.PathPrefix = "/"
	if emitted, v := rec.ReconcileRoute(grab); emitted != nil || len(v) == 0 {
		t.Fatalf("unowned namespace bypassed BindHostOwner: %+v", emitted)
	}

	// Within the SAME owning namespace, Snapshot() MUST order routes longest-prefix-first
	// regardless of route name lexicographic order!
	rootSameNS := validBufferedRoute("payments")
	rootSameNS.Namespace = "payments-team"
	rootSameNS.Name = "aaa-root"
	rootSameNS.Host = "pay.example.com"
	rootSameNS.PathPrefix = "/"
	if emitted, v := rec.ReconcileRoute(rootSameNS); emitted == nil || len(v) != 0 {
		t.Fatalf("same-namespace root route failed: %v", v)
	}
	midSameNS := validBufferedRoute("payments")
	midSameNS.Namespace = "payments-team"
	midSameNS.Name = "aab-mid"
	midSameNS.Host = "pay.example.com"
	midSameNS.PathPrefix = "/mcp"
	if emitted, v := rec.ReconcileRoute(midSameNS); emitted == nil || len(v) != 0 {
		t.Fatalf("same-namespace /mcp route failed: %v", v)
	}

	snap := rec.Snapshot()
	if len(snap.Routes) != 3 {
		t.Fatalf("expected 3 routes, got %d", len(snap.Routes))
	}
	wantPrefixes := []string{"/mcp/tools", "/mcp", "/"}
	for i, want := range wantPrefixes {
		if snap.Routes[i].PathPrefix != want {
			t.Fatalf("xDS route[%d] PathPrefix = %q, want %q (longest-prefix-first)", i, snap.Routes[i].PathPrefix, want)
		}
	}
}

func TestControlPlaneReconciler_PolicyCanaryRollbackAndConvergence(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)
	rec, err := NewControlPlaneReconcilerAt(60*time.Second, t0)
	if err != nil {
		t.Fatalf("NewControlPlaneReconcilerAt: %v", err)
	}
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

	// F102-4: MinSamples == 0 and BPS > 10000 are refused.
	if err := rec.BeginPolicyRollout(5, CanaryThresholds{MinSamples: 0, MaxDenialRateIncreaseBPS: 100, MaxErrorRateIncreaseBPS: 50}); !errors.Is(err, ErrInvalidThresholds) {
		t.Fatalf("MinSamples==0: got %v, want ErrInvalidThresholds", err)
	}
	if err := rec.BeginPolicyRollout(5, CanaryThresholds{MinSamples: 10, MaxDenialRateIncreaseBPS: 10001, MaxErrorRateIncreaseBPS: 50}); !errors.Is(err, ErrInvalidThresholds) {
		t.Fatalf("BPS>10000: got %v, want ErrInvalidThresholds", err)
	}

	// Cannot publish before canary passes (POL-141); overlapping rollouts refused.
	if err := rec.BeginPolicyRollout(5, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout: %v", err)
	}
	if err := rec.BeginPolicyRollout(6, thresholds); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition overlapping Draft rollout, got %v", err)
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

	// Zero canary requests must never promote canary.
	stZero, err := rec.ObserveCanaryAt(baseline, TrafficMetrics{TotalRequests: 0}, t0)
	if err != nil || stZero.Stage != RolloutStageCanaryRunning {
		t.Fatalf("zero canary requests changed stage unexpectedly: %+v err=%v", stZero, err)
	}

	// Denial jump triggers automatic rollback (POL-135) and bans reuse of v5.
	st, err := rec.ObserveCanaryAt(baseline, TrafficMetrics{TotalRequests: 100, Denials: 10, Errors: 0}, t0)
	if err != nil || st.Stage != RolloutStageRolledBack || st.ActiveVersion != 0 || st.RollbackCause == "" {
		t.Fatalf("expected automatic rollback on denial jump, got %+v err=%v", st, err)
	}
	if err := rec.BeginPolicyRollout(5, thresholds); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused reusing rejected v5, got %v", err)
	}
	if err := rec.BeginPolicyRollout(4, thresholds); !errors.Is(err, ErrRollbackRefused) {
		t.Fatalf("expected ErrRollbackRefused for v4 < rejected v5, got %v", err)
	}

	// Clean canary passes and publishes v6 (POL-141).
	if err := rec.BeginPolicyRollout(6, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v6: %v", err)
	}
	_ = rec.MarkShadowEvaluated()
	_ = rec.StartCanary()
	st, err = rec.ObserveCanaryAt(baseline, TrafficMetrics{TotalRequests: 100, Denials: 2, Errors: 0}, t0)
	if err != nil || st.Stage != RolloutStageCanaryPassed {
		t.Fatalf("expected canary passed, got %+v err=%v", st, err)
	}
	st, err = rec.PublishPolicy(t0)
	if err != nil || st.Stage != RolloutStagePublished || st.ActiveVersion != 6 {
		t.Fatalf("expected published v6, got %+v err=%v", st, err)
	}

	// CC-SWARM-015: Unregistered engine IDs and bogus future versions (MaxUint64) are rejected!
	if err := rec.ReportEngineVersion("rogue-engine", 6); !errors.Is(err, ErrUnknownEngine) {
		t.Fatalf("unregistered engine report = %v, want ErrUnknownEngine", err)
	}
	rec.RegisterEngines(map[string]uint64{"engine-a": 6, "engine-b": 6})
	if err := rec.ReportEngineVersion("engine-b", math.MaxUint64); !errors.Is(err, ErrInvalidEngineVersion) {
		t.Fatalf("MaxUint64 version report = %v, want ErrInvalidEngineVersion", err)
	}

	// CC-SWARM-015: Begin v7 canary; engine-b loads v7 during CanaryRunning (expected, converged),
	// then canary rolls back to v6 -> engine-b still on v7 MUST report non-converged in AheadEngines
	// and fire alert after rolloutWindow from RolledBackAt!
	if err := rec.BeginPolicyRollout(7, thresholds); err != nil {
		t.Fatalf("BeginPolicyRollout v7: %v", err)
	}
	_ = rec.MarkShadowEvaluated()
	_ = rec.StartCanary()
	if err := rec.ReportEngineVersion("engine-b", 7); err != nil {
		t.Fatalf("ReportEngineVersion(engine-b, 7): %v", err)
	}
	if cCanary := rec.CheckConvergence(t0.Add(10 * time.Second)); !cCanary.Converged {
		t.Fatalf("healthy canary engine on candidate v7 should not report drift during CanaryRunning: %+v", cCanary)
	}

	tRollback := t0.Add(20 * time.Second)
	st7, err := rec.ObserveCanaryAt(baseline, TrafficMetrics{TotalRequests: 100, Denials: 0, Errors: 50}, tRollback)
	if err != nil || st7.Stage != RolloutStageRolledBack || st7.ActiveVersion != 6 {
		t.Fatalf("expected rollback to v6, got %+v err=%v", st7, err)
	}
	if !st7.PublishedAt.Equal(t0) || !st7.RolledBackAt.Equal(tRollback) {
		t.Fatalf("unexpected rollback timestamps: published=%v rolledBack=%v", st7.PublishedAt, st7.RolledBackAt)
	}

	cAfterRB := rec.CheckConvergence(tRollback.Add(61 * time.Second))
	if cAfterRB.Converged || !cAfterRB.AlertTriggered || len(cAfterRB.AheadEngines) != 1 || cAfterRB.AheadEngines[0] != "engine-b" {
		t.Fatalf("CC-SWARM-015: expected engine-b stuck on rolled-back v7 to fail convergence in AheadEngines with alert, got %+v", cAfterRB)
	}
	if err := rec.ReportEngineVersion("engine-b", 6); err != nil {
		t.Fatalf("ReportEngineVersion(engine-b, 6): %v", err)
	}
	cConverged := rec.CheckConvergence(tRollback.Add(62 * time.Second))
	if !cConverged.Converged || cConverged.AlertTriggered {
		t.Fatalf("expected converged after engine-b reverted to v6, got %+v", cConverged)
	}
}

func TestControlPlaneReconciler_TunableRolloutControllerWired(t *testing.T) {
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
	rec.RegisterEngines(map[string]uint64{"engine-1": 0})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_, _ = rec.ReconcileRoute(validBufferedRoute("payments"))
				_ = rec.Snapshot()
				_ = rec.ReportEngineVersion("engine-1", 0)
				_ = rec.CheckConvergence(time.Unix(1800000000, 0))
			}
		}()
	}
	wg.Wait()
}
