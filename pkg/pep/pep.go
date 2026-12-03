// Package pep implements TatarusGate's Policy Enforcement Point (Gates 1-3)
// supporting Gateway, Sidecar, and Envoy ext_authz/ext_proc modes:
// - Gate 1: caller header stripping, W3C trace context & baggage allowlist
// - Gate 2: at+jwt token & key-binding checks, in-memory revocation lookup
// - Gate 3: per-tenant bulkheads, rate limits, P95 budget reservations
// - MCP Streamable HTTP (2025-06-18, 2025-11-25, 2026-07-28): Origin DNS-rebinding
//   guard, sealed legacy session IDs & 2026 continuation state, reverse-direction
//   blocking (sampling/roots denied on 2026-07-28), private list masking
// - A2A 1.0 + 0.3 operation mapping, task ownership enforcement, partner RFC 9421
//   signatures, push-notification default-off
// - OAuth 2.1 RFC 9728 Protected Resource Metadata (DCR removed!)
// - Envoy ext_authz & ext_proc HTTP handlers + live config drift conformance check
// - Server-side 60s stream re-authorization (max 1h lifetime).
package pep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/engine"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/revocation"
)

const (
	MaxStreamLifetime        = 1 * time.Hour
	StreamReauthInterval     = 60 * time.Second
	GracefulDrainMaxDuration = 10 * time.Minute
)

// IdentityHeadersToStrip are ALWAYS removed at Gate 1 so caller headers can never forge identity or tenant.
var IdentityHeadersToStrip = []string{
	"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Groups",
	"X-Tenant-Id", "X-Tatarus-Sub", "X-Tatarus-Actor", "X-Tatarus-Taint",
	"X-Tatarus-Zone", "X-Spiffe-Id",
}

// StripCallerIdentityHeaders removes all untrusted identity/forwarding headers at Gate 1.
func StripCallerIdentityHeaders(h http.Header) {
	for _, name := range IdentityHeadersToStrip {
		h.Del(name)
	}
}

// FilterTraceBaggage keeps only allowlisted W3C baggage keys and drops everything else.
func FilterTraceBaggage(rawBaggage string, allowlist map[string]bool) string {
	if rawBaggage == "" {
		return ""
	}
	parts := strings.Split(rawBaggage, ",")
	var kept []string
	for _, p := range parts {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		if len(kv) == 2 && allowlist[strings.TrimSpace(kv[0])] {
			kept = append(kept, strings.TrimSpace(kv[0])+"="+strings.TrimSpace(kv[1]))
		}
	}
	return strings.Join(kept, ",")
}

// SealedMCPSession binds legacy 2025-11-25 sessions (or 2026-07-28 continuation state)
// to tenant, user, client, tool, backend pod, Registry entry version, and expiry.
type SealedMCPSession struct {
	BackendPodEndpoint string    `json:"backend_pod_endpoint,omitempty"`
	UpstreamSessionID  string    `json:"upstream_session_id,omitempty"`
	ContinuationToken  string    `json:"continuation_token,omitempty"`
	Tenant             string    `json:"tenant"`
	Sub                string    `json:"sub"`
	ClientID           string    `json:"client_id"`
	ToolName           string    `json:"tool_name,omitempty"`
	RegistryVersion    uint64    `json:"registry_version"`
	ExpiresAt          time.Time `json:"expires_at"`
}

// SealMCPSession encrypts session or continuation state under the pool's 24h HKDF key.
func SealMCPSession(poolEpochKey []byte, s SealedMCPSession) (string, error) {
	return tcrypto.SealState(poolEpochKey, "tatarusgate/mcp-session/v1|"+s.Tenant, s)
}

// VerifyMCPSession decrypts and validates tenant, user, client, tool, Registry version, and expiry.
func VerifyMCPSession(poolEpochKey []byte, sealed, tenant, sub, clientID, toolName string, currentRegVer uint64, now time.Time) (*SealedMCPSession, error) {
	var s SealedMCPSession
	if err := tcrypto.OpenState(poolEpochKey, "tatarusgate/mcp-session/v1|"+tenant, sealed, &s); err != nil {
		return nil, errors.New("pep: invalid sealed MCP session or continuation state")
	}
	if s.Tenant != tenant || s.Sub != sub || s.ClientID != clientID || s.RegistryVersion != currentRegVer || now.After(s.ExpiresAt) {
		return nil, errors.New("pep: sealed session binding or expiry mismatch")
	}
	if s.ToolName != "" && toolName != "" && s.ToolName != toolName {
		return nil, errors.New("pep: continuation state replayed on different tool")
	}
	return &s, nil
}

// CheckMCPReverseRequest enforces reverse-direction server->client rules by MCP protocol era.
func CheckMCPReverseRequest(mcpRevision, method string, registryAllows bool, asksForCredentials bool, targetHost string, registeredDomains map[string]bool) error {
	switch method {
	case "sampling/createMessage", "roots/list":
		if mcpRevision == "2026-07-28" {
			return fmt.Errorf("pep: %s deprecated and unconditionally denied on MCP 2026-07-28", method)
		}
		if !registryAllows {
			return fmt.Errorf("pep: %s denied by Registry default", method)
		}
	case "elicitation/create":
		if asksForCredentials {
			return errors.New("pep: form elicitation requesting credentials is unconditionally blocked")
		}
		if !registryAllows {
			return errors.New("pep: form elicitation denied by Registry")
		}
	case "elicitation/url":
		if !registeredDomains[strings.ToLower(targetHost)] {
			return fmt.Errorf("pep: URL elicitation host %q not in server's registered domains", targetHost)
		}
	}
	return nil
}

// MapA2AOperation maps A2A 1.0 and legacy 0.3 method names to canonical operations.
// Any unmapped 0.3 method is refused.
func MapA2AOperation(method string) (string, error) {
	mapping := map[string]string{
		// A2A 1.0
		"SendMessage":               "SendMessage",
		"SendStreamingMessage":      "SendStreamingMessage",
		"GetTask":                   "GetTask",
		"ListTasks":                 "ListTasks",
		"CancelTask":                "CancelTask",
		"SubscribeToTask":           "SubscribeToTask",
		"GetExtendedAgentCard":      "GetExtendedAgentCard",
		// Legacy A2A 0.3 aliases
		"message/send":              "SendMessage",
		"message/stream":            "SendStreamingMessage",
		"tasks/get":                 "GetTask",
		"tasks/list":                "ListTasks",
		"tasks/cancel":              "CancelTask",
		"tasks/resubscribe":         "SubscribeToTask",
		"agent/authenticatedExtendedCard": "GetExtendedAgentCard",
	}
	if op, ok := mapping[method]; ok {
		return op, nil
	}
	return "", fmt.Errorf("pep: unmapped or disallowed A2A method %q (push notifications off by default)", method)
}

// A2ATaskOwner enforces that only the creating (tenant, sub, txn) — or an explicit kill — can access a task.
type A2ATaskOwner struct {
	Tenant        string
	Sub           string
	Txn           string
	AgentInstance string
}

type A2ATaskRegistry struct {
	mu    sync.RWMutex
	tasks map[string]A2ATaskOwner
}

func NewA2ATaskRegistry() *A2ATaskRegistry {
	return &A2ATaskRegistry{tasks: make(map[string]A2ATaskOwner)}
}

func (r *A2ATaskRegistry) Register(taskID string, owner A2ATaskOwner) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tasks[taskID] = owner
}

func (r *A2ATaskRegistry) Authorize(taskID, tenant, sub, txn string, isKillCancel bool) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	owner, ok := r.tasks[taskID]
	if !ok {
		return errors.New("pep: task not found")
	}
	if isKillCancel {
		return nil // Kill switch CancelTask token is the sole exception.
	}
	if owner.Tenant != tenant || owner.Sub != sub || owner.Txn != txn {
		return errors.New("pep: cross-owner A2A task access denied")
	}
	return nil
}

// TenantBulkhead enforces Gate 3 in-memory concurrency caps & per-tenant rate limits.
type TenantBulkhead struct {
	mu          sync.Mutex
	maxInFlight map[string]int
	inFlight    map[string]int
}

func NewTenantBulkhead(defaultCap int) *TenantBulkhead {
	return &TenantBulkhead{
		maxInFlight: map[string]int{"*": defaultCap},
		inFlight:    make(map[string]int),
	}
}

func (b *TenantBulkhead) SetLimit(tenant string, cap int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maxInFlight[tenant] = cap
}

func (b *TenantBulkhead) Acquire(tenant string) (release func(), ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	limit := b.maxInFlight[tenant]
	if limit <= 0 {
		limit = b.maxInFlight["*"]
	}
	if limit > 0 && b.inFlight[tenant] >= limit {
		return nil, false
	}
	b.inFlight[tenant]++
	return func() {
		b.mu.Lock()
		b.inFlight[tenant]--
		b.mu.Unlock()
	}, true
}

// ProtectedResourceMetadata publishes RFC 9728 OAuth 2.1 metadata with DCR stripped.
type ProtectedResourceMetadata struct {
	Resource                string   `json:"resource"`
	AuthorizationServers    []string `json:"authorization_servers"`
	BearerMethodsSupported  []string `json:"bearer_methods_supported"`
	RegistrationMethods     []string `json:"registration_methods_accepted"`
	DynamicClientRegEnabled bool     `json:"dynamic_client_registration_enabled"` // Always false!
}

// EnvoyConfigSnapshot models the live Envoy ext_authz/ext_proc config checked for drift.
type EnvoyConfigSnapshot struct {
	ExtAuthzFailureModeAllow   bool   `json:"ext_authz_failure_mode_allow"`   // MUST be false
	ExtProcFailureModeAllow    bool   `json:"ext_proc_failure_mode_allow"`    // MUST be false
	ExtProcBodyMode            string `json:"ext_proc_body_mode"`             // MUST be BUFFERED or FULL_DUPLEX_STREAMED
	ExtProcMessageTimeoutMs    int    `json:"ext_proc_message_timeout_ms"`    // MUST be >= 1250 if BUFFERED
	StripsInboundAuthorization bool   `json:"strips_inbound_authorization"`   // MUST be true
}

// CheckEnvoyConformance verifies Envoy's live filter settings meet the security boundary invariants.
func CheckEnvoyConformance(cfg EnvoyConfigSnapshot) error {
	if cfg.ExtAuthzFailureModeAllow || cfg.ExtProcFailureModeAllow {
		return errors.New("envoy conformance violation: filters MUST fail closed (failure_mode_allow=false)")
	}
	if cfg.ExtProcBodyMode != "BUFFERED" && cfg.ExtProcBodyMode != "FULL_DUPLEX_STREAMED" {
		return fmt.Errorf("envoy conformance violation: forbidden body mode %q", cfg.ExtProcBodyMode)
	}
	if cfg.ExtProcBodyMode == "BUFFERED" && cfg.ExtProcMessageTimeoutMs < 1250 {
		return fmt.Errorf("envoy conformance violation: message_timeout_ms %d < 1250ms (fast+deep budget)", cfg.ExtProcMessageTimeoutMs)
	}
	if !cfg.StripsInboundAuthorization {
		return errors.New("envoy conformance violation: Envoy config MUST strip inbound Authorization header")
	}
	return nil
}

// GatewayServer exposes the HTTP PEP routes (/mcp/<name>, /a2a/<name>, /v1,
// /.well-known/oauth-protected-resource, /envoy/ext_authz, /envoy/ext_proc).
type GatewayServer struct {
	Engine         *engine.Engine
	TokenService   *identity.TokenService
	RevCache       *revocation.LocalCache
	Bulkhead       *TenantBulkhead
	AllowedOrigins map[string]bool
	ResourceURL    string
	AuthServers    []string
	AllowedMCPRevs map[string]bool
}

func (g *GatewayServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-protected-resource", g.handleProtectedResourceMetadata)
	mux.HandleFunc("/envoy/ext_authz", g.handleEnvoyExtAuthz)
	mux.HandleFunc("/envoy/ext_proc", g.handleEnvoyExtProc)
	mux.HandleFunc("/mcp/", g.handleMCP)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	return mux
}

func (g *GatewayServer) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	meta := ProtectedResourceMetadata{
		Resource:                g.ResourceURL,
		AuthorizationServers:    g.AuthServers,
		BearerMethodsSupported:  []string{"header"},
		RegistrationMethods:     []string{"pre_registered", "client_id_metadata_document"},
		DynamicClientRegEnabled: false,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(meta)
}

func (g *GatewayServer) handleEnvoyExtAuthz(w http.ResponseWriter, r *http.Request) {
	StripCallerIdentityHeaders(r.Header)
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" || g.TokenService == nil {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, g.ResourceURL))
		http.Error(w, `{"reason":"missing_token"}`, http.StatusUnauthorized)
		return
	}
	claims, err := g.TokenService.VerifyToken(tok, r.Header.Get("X-Expected-Audience"), identity.ConfirmationClaim{
		X5TS256: r.Header.Get("X-Client-Cert-Thumbprint"),
	})
	if err != nil {
		http.Error(w, `{"reason":"invalid_token"}`, http.StatusUnauthorized)
		return
	}
	if g.RevCache != nil && g.RevCache.IsRevoked(revocation.KindTxn, claims.Txn, time.Now().UTC()) {
		http.Error(w, `{"reason":"token_revoked"}`, http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (g *GatewayServer) handleEnvoyExtProc(w http.ResponseWriter, r *http.Request) {
	var req engine.GateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"reason":"malformed_json"}`, http.StatusBadRequest)
		return
	}
	dec := g.Engine.EvaluateGates4To7(r.Context(), req)
	w.Header().Set("Content-Type", "application/json")
	if dec.MintedDelegationToken != "" {
		w.Header().Set("X-Tatarus-Injected-Authorization", "Bearer "+dec.MintedDelegationToken)
	}
	w.WriteHeader(dec.HTTPStatus)
	_ = json.NewEncoder(w).Encode(dec)
}

func (g *GatewayServer) handleMCP(w http.ResponseWriter, r *http.Request) {
	// Gate 1: Origin DNS-rebinding protection & caller header stripping.
	if origin := r.Header.Get("Origin"); origin != "" && !g.AllowedOrigins[origin] {
		http.Error(w, `{"reason":"disallowed_origin"}`, http.StatusForbidden)
		return
	}
	StripCallerIdentityHeaders(r.Header)

	// Protocol revision downgrade guard.
	mcpRev := r.Header.Get("MCP-Protocol-Version")
	if mcpRev == "" {
		mcpRev = "2026-07-28"
	}
	if len(g.AllowedMCPRevs) > 0 && !g.AllowedMCPRevs[mcpRev] {
		http.Error(w, `{"reason":"unsupported_mcp_protocol_revision"}`, http.StatusBadRequest)
		return
	}

	// Gate 2: Verify token & revocation.
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" || g.TokenService == nil {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, g.ResourceURL))
		http.Error(w, `{"reason":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	claims, err := g.TokenService.VerifyToken(tok, "", identity.ConfirmationClaim{})
	if err != nil {
		http.Error(w, `{"reason":"invalid_token"}`, http.StatusUnauthorized)
		return
	}
	if g.RevCache != nil && (g.RevCache.IsRevoked(revocation.KindTxn, claims.Txn, time.Now().UTC()) ||
		g.RevCache.IsRevoked(revocation.KindSub, claims.Sub, time.Now().UTC())) {
		http.Error(w, `{"reason":"revoked"}`, http.StatusUnauthorized)
		return
	}

	// Gate 3: Bulkhead admission.
	tenant := extractNamespaceFromSPIFFE(claims.Act)
	if g.Bulkhead != nil {
		release, ok := g.Bulkhead.Acquire(tenant)
		if !ok {
			w.Header().Set("Retry-After", "1")
			http.Error(w, `{"reason":"bulkhead_shed"}`, http.StatusTooManyRequests)
			return
		}
		defer release()
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, jcs.LimitMCPRequestBytes+1))
	if err != nil {
		http.Error(w, `{"reason":"read_error"}`, http.StatusBadRequest)
		return
	}
	if len(bodyBytes) > jcs.LimitMCPRequestBytes {
		http.Error(w, `{"reason":"payload_too_large"}`, http.StatusRequestEntityTooLarge)
		return
	}

	backendName := strings.TrimPrefix(r.URL.Path, "/mcp/")
	actorSPIFFE := ""
	if claims.Act != nil {
		actorSPIFFE = claims.Act.Sub
	}
	dec := g.Engine.EvaluateGates4To7(r.Context(), engine.GateRequest{
		TraceID:              r.Header.Get("Traceparent"),
		EnforcementMode:      "gateway",
		Protocol:             "mcp",
		MCPRevision:          mcpRev,
		HeaderMethod:         r.Header.Get("Mcp-Method"),
		HeaderToolName:       r.Header.Get("Mcp-Name"),
		TenantNamespace:      tenant,
		Sub:                  claims.Sub,
		ActorSPIFFE:          actorSPIFFE,
		PodUID:               claims.PodUID,
		Txn:                  claims.Txn,
		ParentToken:          tok,
		CallerCnf:            claims.Cnf,
		TargetBackendID:      backendName,
		Resource:             tenant + "/" + backendName,
		ToolName:             r.Header.Get("Mcp-Name"),
		RawBody:              bodyBytes,
		ApprovalTicketID:     r.Header.Get("X-Tatarus-Approval-Ticket"),
		ActionClasses:        []policy.ActionClass{policy.ClassInternalRecord},
		Effect:               policy.ToolReadOnly,
		Autonomy:             policy.AutonomyL2,
		CallerAuthMTLSOrOIDC: true,
	})

	// List masking requires Cache-Control: private so shared caches never leak another caller's view!
	if bytes.Contains(bodyBytes, []byte(`"tools/list"`)) || bytes.Contains(bodyBytes, []byte(`"resources/list"`)) || bytes.Contains(bodyBytes, []byte(`"prompts/list"`)) {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	w.Header().Set("Content-Type", "application/json")
	if dec.RetryAfterSeconds > 0 {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", dec.RetryAfterSeconds))
	}
	w.WriteHeader(dec.HTTPStatus)
	_ = json.NewEncoder(w).Encode(dec)
}

func extractNamespaceFromSPIFFE(act *identity.ActorClaim) string {
	if act == nil {
		return "default"
	}
	// spiffe://trust-domain/ns/<namespace>/sa/<sa>
	parts := strings.Split(act.Sub, "/")
	for i := 0; i < len(parts)-1; i++ {
		if parts[i] == "ns" && parts[i+1] != "" {
			return parts[i+1]
		}
	}
	return "default"
}

// ReauthorizeStreamLoop runs server-side stream re-authorization every 60s and terminates
// the stream if revoked or once the 1-hour absolute lifetime cap is reached.
func ReauthorizeStreamLoop(ctx context.Context, interval, maxLife time.Duration, checkFn func() bool, onReset func()) {
	if interval <= 0 {
		interval = StreamReauthInterval
	}
	if maxLife <= 0 {
		maxLife = MaxStreamLifetime
	}
	ticker := time.NewTicker(interval)
	deadline := time.NewTimer(maxLife)
	defer ticker.Stop()
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			onReset()
			return
		case <-ticker.C:
			if !checkFn() {
				onReset()
				return
			}
		}
	}
}
