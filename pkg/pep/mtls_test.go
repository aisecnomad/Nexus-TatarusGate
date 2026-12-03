package pep_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/audit"
	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/engine"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/pep"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/revocation"
)

func TestLiveMTLS13SPIFFECertBindingAndStolenTokenRejection(t *testing.T) {
	ca, err := pep.NewSVIDAuthority("prod.corp")
	if err != nil {
		t.Fatalf("svid ca: %v", err)
	}
	const (
		gwSPIFFE    = "spiffe://prod.corp/ns/tatarus/sa/gateway"
		agentSPIFFE = "spiffe://prod.corp/ns/finance/sa/agent-a"
		rogueSPIFFE = "spiffe://prod.corp/ns/finance/sa/rogue-b"
	)
	gwCert, _, err := ca.IssueSVID(gwSPIFFE, true, time.Hour)
	if err != nil {
		t.Fatalf("gw svid: %v", err)
	}
	agentCert, agentThumb, err := ca.IssueSVID(agentSPIFFE, false, time.Hour)
	if err != nil {
		t.Fatalf("agent svid: %v", err)
	}
	rogueCert, _, err := ca.IssueSVID(rogueSPIFFE, false, time.Hour)
	if err != nil {
		t.Fatalf("rogue svid: %v", err)
	}

	km, _ := tcrypto.NewHSMKeyManager(true, "HSM", nil)
	revSvc, _ := revocation.NewService("us-east-1", "spiffe://prod.corp/ns/trust/sa/rev", km, nil)
	revPub, freshPub := revSvc.PublicKeys()
	revCache := revocation.NewLocalCache(revocation.ModeGatewayStream, revPub, freshPub, 1)
	hb, _ := revSvc.SignHeartbeat()
	_ = revCache.ApplyHeartbeat(hb, time.Now().UTC())

	tokenSvc, _ := identity.NewTokenService("https://tokens.corp", "spiffe://prod.corp/ns/trust/sa/ts", km, revSvc)
	_ = tokenSvc.RegisterWorkload(identity.RegisteredWorkload{
		AgentID: "agent-a", SPIFFEID: agentSPIFFE, AudienceURI: "https://erp.corp/mcp",
		TenantNamespace: "finance", Kind: identity.CalleeAgent, StateIsolation: identity.IsolationPerRequest,
	})

	tok, _, err := tokenSvc.StartRoot(identity.StartRootRequest{
		IDPIssuer: "https://idp.corp", IDPSubject: "alice", SessionID: "s1",
		SessionExpiresAt: time.Now().UTC().Add(time.Hour), ClientID: "app",
		RequestedTargets: []string{"https://erp.corp/mcp"},
		PresenterCnf:     identity.ConfirmationClaim{X5TS256: agentThumb},
		PodUID:           "pod-a",
	})
	if err != nil {
		t.Fatalf("start root: %v", err)
	}

	bundle := &policy.Bundle{
		Version: 1, AnnotationSemantics: policy.SupportedAnnotationSemantics,
		TeamRules: map[string][]policy.Rule{
			"finance": {{
				ID: "finance::allow", Namespace: "finance", Kind: "permit",
				PrincipalPrefix: "spiffe://prod.corp/ns/finance/", ResourcePrefix: "finance/", Tools: []string{"read_ledger"},
			}},
		},
	}
	eval, _ := policy.NewEvaluator(bundle, nil)
	signer, _ := audit.NewNodeSigner("gw-mtls-1", gwSPIFFE)
	eng := engine.New(engine.Config{
		NodeID: "gw-mtls-1", NodeSPIFFE: gwSPIFFE, KeyManager: km, PolicyEval: eval,
		PolicyVersion: 1, RevCache: revCache, TokenService: tokenSvc, NodeSigner: signer,
	})

	// Live TLS 1.3 mTLS listener enforcing RFC 8705 x5t#S256 binding against the actual peer cert!
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerSPIFFE, peerThumb, err := pep.ExtractPeerSPIFFEAndThumbprint(r)
		if err != nil {
			http.Error(w, "no svid", http.StatusUnauthorized)
			return
		}
		bearer := r.Header.Get("Authorization")[len("Bearer "):]
		claims, err := tokenSvc.VerifyToken(bearer, "https://erp.corp/mcp", identity.ConfirmationClaim{X5TS256: peerThumb})
		if err != nil {
			http.Error(w, "cnf mismatch", http.StatusUnauthorized)
			return
		}
		dec := eng.EvaluateGates4To7(r.Context(), engine.GateRequest{
			TraceID: "t-mtls", EnforcementMode: "gateway", Protocol: "mcp",
			TenantNamespace: "finance", Sub: claims.Sub, ActorSPIFFE: peerSPIFFE,
			Txn: claims.Txn, TargetBackendID: "erp", Resource: "finance/ledger", ToolName: "read_ledger",
			RawBody: []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_ledger","arguments":{}}}`),
			ActionClasses: []policy.ActionClass{policy.ClassInternalRecord}, Effect: policy.ToolReadOnly, Autonomy: policy.AutonomyL2,
			CallerAuthMTLSOrOIDC: true,
		})
		w.WriteHeader(dec.HTTPStatus)
	}))
	srv.TLS = ca.ServerMTLSConfig(gwCert)
	srv.StartTLS()
	defer srv.Close()

	// 1. Legitimate agent-a presenting its own X.509-SVID & bound token -> 200 OK!
	clientA := &http.Client{Transport: &http.Transport{TLSClientConfig: ca.ClientMTLSConfig(agentCert, gwSPIFFE)}}
	reqA, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp/erp", bytes.NewReader([]byte(`{}`)))
	reqA.Header.Set("Authorization", "Bearer "+tok)
	respA, err := clientA.Do(reqA)
	if err != nil {
		t.Fatalf("mTLS clientA failed: %v", err)
	}
	respA.Body.Close()
	if respA.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for valid mTLS + cnf-bound token, got %d", respA.StatusCode)
	}

	// 2. Rogue workload presenting STOLEN token over rogue-b's X.509-SVID -> 401 Unauthorized!
	clientRogue := &http.Client{Transport: &http.Transport{TLSClientConfig: ca.ClientMTLSConfig(rogueCert, gwSPIFFE)}}
	reqR, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp/erp", bytes.NewReader([]byte(`{}`)))
	reqR.Header.Set("Authorization", "Bearer "+tok)
	respR, err := clientRogue.Do(reqR)
	if err != nil {
		t.Fatalf("mTLS clientRogue failed: %v", err)
	}
	respR.Body.Close()
	if respR.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stolen token over different SVID MUST return 401, got %d", respR.StatusCode)
	}

	// 3. Client pinning WRONG gateway SPIFFE ID fails TLS handshake!
	clientBadPin := &http.Client{Transport: &http.Transport{TLSClientConfig: ca.ClientMTLSConfig(agentCert, "spiffe://prod.corp/ns/tatarus/sa/wrong-gw")}}
	if _, err := clientBadPin.Get(srv.URL); err == nil {
		t.Fatalf("mismatched server SPIFFE pin MUST fail TLS handshake")
	}
}
