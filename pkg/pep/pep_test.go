package pep_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/pep"
)

func TestPEPProtocolInvariantsAndEnvoyConformance(t *testing.T) {
	// 1. Gate 1 strips spoofed caller identity/tenant/taint headers.
	h := http.Header{}
	h.Set("X-Forwarded-User", "admin@corp.example")
	h.Set("X-Tenant-Id", "other-tenant")
	h.Set("X-Tatarus-Taint", "false")
	h.Set("Content-Type", "application/json")
	pep.StripCallerIdentityHeaders(h)
	if h.Get("X-Forwarded-User") != "" || h.Get("X-Tenant-Id") != "" || h.Get("X-Tatarus-Taint") != "" || h.Get("Content-Type") == "" {
		t.Fatalf("header stripping failed: %+v", h)
	}

	// 2. Sealed MCP session & 2026 continuation state rejects cross-user/cross-tool/version-drift replay!
	poolKey := []byte("0123456789abcdef0123456789abcdef")
	now := time.Now().UTC()
	sealed, err := pep.SealMCPSession(poolKey, pep.SealedMCPSession{
		BackendPodEndpoint: "10.0.1.5:8080", UpstreamSessionID: "up-1",
		Tenant: "finance", Sub: "usr_alice", ClientID: "cli-1", ToolName: "query",
		RegistryVersion: 3, ExpiresAt: now.Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("seal session: %v", err)
	}
	if _, err := pep.VerifyMCPSession(poolKey, sealed, "finance", "usr_alice", "cli-1", "query", 3, now); err != nil {
		t.Fatalf("valid sealed session rejected: %v", err)
	}
	if _, err := pep.VerifyMCPSession(poolKey, sealed, "finance", "usr_bob", "cli-1", "query", 3, now); err == nil {
		t.Fatalf("cross-user sealed session replay must fail")
	}
	if _, err := pep.VerifyMCPSession(poolKey, sealed, "finance", "usr_alice", "cli-1", "other_tool", 3, now); err == nil {
		t.Fatalf("cross-tool continuation replay must fail")
	}
	if _, err := pep.VerifyMCPSession(poolKey, sealed, "finance", "usr_alice", "cli-1", "query", 4, now); err == nil {
		t.Fatalf("registry version change must invalidate sealed state")
	}

	// 3. MCP 2026-07-28 unconditionally denies sampling & roots (even if registryAllows=true)!
	if err := pep.CheckMCPReverseRequest("2026-07-28", "sampling/createMessage", true, false, "", nil); err == nil {
		t.Fatalf("sampling must be unconditionally denied on MCP 2026-07-28")
	}
	if err := pep.CheckMCPReverseRequest("2025-11-25", "elicitation/create", true, true, "", nil); err == nil {
		t.Fatalf("form elicitation requesting credentials must be blocked")
	}
	if err := pep.CheckMCPReverseRequest("2026-07-28", "elicitation/url", true, false, "evil.example", map[string]bool{"erp.corp": true}); err == nil {
		t.Fatalf("URL elicitation to unregistered domain must be blocked")
	}

	// 4. A2A 1.0 + 0.3 mapping and task ownership enforcement.
	if op, err := pep.MapA2AOperation("message/send"); err != nil || op != "SendMessage" {
		t.Fatalf("A2A 0.3 mapping failed: %s %v", op, err)
	}
	if _, err := pep.MapA2AOperation("pushNotification/set"); err == nil {
		t.Fatalf("push notifications must be off by default")
	}
	tasks := pep.NewA2ATaskRegistry()
	tasks.Register("task-42", pep.A2ATaskOwner{Tenant: "finance", Sub: "usr_alice", Txn: "del-1"})
	if err := tasks.Authorize("task-42", "finance", "usr_bob", "del-2", false); err == nil {
		t.Fatalf("guessed task ID must not open another owner's task")
	}
	if err := tasks.Authorize("task-42", "finance", "usr_bob", "del-2", true); err != nil {
		t.Fatalf("kill switch CancelTask must be authorized")
	}

	// 5. Envoy conformance drift check rejects fail-open, short timeout, or missing header strip!
	goodEnvoy := pep.EnvoyConfigSnapshot{
		ExtAuthzFailureModeAllow: false, ExtProcFailureModeAllow: false,
		ExtProcBodyMode: "BUFFERED", ExtProcMessageTimeoutMs: 1500, StripsInboundAuthorization: true,
	}
	if err := pep.CheckEnvoyConformance(goodEnvoy); err != nil {
		t.Fatalf("valid Envoy config rejected: %v", err)
	}
	badTimeout := goodEnvoy
	badTimeout.ExtProcMessageTimeoutMs = 200 // Envoy's dangerous default!
	if err := pep.CheckEnvoyConformance(badTimeout); err == nil {
		t.Fatalf("200ms Envoy ext_proc timeout must fail conformance check")
	}

	// 6. RFC 9728 metadata disables Dynamic Client Registration (DCR).
	gw := &pep.GatewayServer{ResourceURL: "https://gw.corp/mcp", AuthServers: []string{"https://idp.corp"}}
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil))
	var meta pep.ProtectedResourceMetadata
	_ = json.NewDecoder(rec.Body).Decode(&meta)
	if meta.DynamicClientRegEnabled || meta.Resource != "https://gw.corp/mcp" {
		t.Fatalf("unexpected RFC 9728 metadata: %+v", meta)
	}
}
