// Command tatarusgate runs the Nexus-TatarusGate AI Agent Security Gateway
// (standalone or cluster mode), exposing:
//   - Policy Enforcement Point (MCP/A2A/LLM/Envoy ext_authz+ext_proc)
//   - Local Engine over Unix domain socket with SO_PEERCRED verification
//   - Separate-origin Approval Verifier signing ceremony listener
//   - Supply Chain Registry (/v1/inventory/shadowscan, /v1/inventory/attestations, /v1/findings)
//   - IdP Session Revocation webhook (/v1/revocations/idp-events)
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/approval"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/audit"
	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/engine"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/inspection"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/pep"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/registry"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/revocation"
)

const Version = "0.1.0"

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8443", "PEP gateway HTTP listen address")
	verifierAddr := flag.String("verifier-listen", "127.0.0.1:8444", "Separate-origin Approval Verifier listen address")
	engineSock := flag.String("engine-sock", "", "Optional Unix domain socket path for local Engine RPC")
	walPath := flag.String("wal-path", "", "Path to synchronous Receipt WAL file")
	clusterID := flag.String("cluster-id", "standalone-local", "Cluster identifier")
	productionHSM := flag.Bool("production-hsm", false, "Mark KeyManager as FIPS 140-3 L3 HSM-backed (evaluation mode refuses high-impact routes)")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("tatarusgate %s\n", Version)
		return
	}

	const (
		tsSPIFFE     = "spiffe://tatarusgate.local/ns/trust/sa/token-service"
		revSPIFFE    = "spiffe://tatarusgate.local/ns/trust/sa/revocation"
		gwSPIFFE     = "spiffe://tatarusgate.local/ns/gateway/sa/edge"
		ledgerSPIFFE = "spiffe://tatarusgate.local/ns/admin/sa/ledger"
	)

	moduleLabel := "software-evaluation-non-production"
	if *productionHSM {
		moduleLabel = "fips-140-3-level-3-hsm"
	}
	km, err := tcrypto.NewHSMKeyManager(*productionHSM, moduleLabel, map[tcrypto.RootKeyClass][]string{
		tcrypto.RootIssuer:     {tsSPIFFE},
		tcrypto.RootRevocation: {revSPIFFE},
		tcrypto.RootFreshness:  {revSPIFFE},
		tcrypto.RootCheckpoint: {ledgerSPIFFE},
	})
	if err != nil {
		log.Fatalf("init key manager: %v", err)
	}

	revSvc, err := revocation.NewService(*clusterID, revSPIFFE, km, []string{gwSPIFFE, tsSPIFFE})
	if err != nil {
		log.Fatalf("init revocation service: %v", err)
	}
	revPub, freshPub := revSvc.PublicKeys()
	revCache := revocation.NewLocalCache(revocation.ModeGatewayStream, revPub, freshPub, 1)
	hb, _ := revSvc.SignHeartbeat()
	_ = revCache.ApplyHeartbeat(hb, time.Now().UTC())

	tokenSvc, err := identity.NewTokenService("https://tokens.tatarusgate.local", tsSPIFFE, km, revSvc)
	if err != nil {
		log.Fatalf("init token service: %v", err)
	}

	defaultBundle := &policy.Bundle{
		Version:             1,
		AnnotationSemantics: policy.SupportedAnnotationSemantics,
		TeamRules:           map[string][]policy.Rule{},
	}
	polEval, err := policy.NewEvaluator(defaultBundle, nil)
	if err != nil {
		log.Fatalf("init policy evaluator: %v", err)
	}

	fp := inspection.NewFastPathService("open-default-v1", nil, 24*time.Hour)
	verifierOrigin := "http://" + *verifierAddr
	ticketStore := approval.NewTicketStore(verifierOrigin, *verifierAddr, tsSPIFFE, km)
	verifier := approval.NewVerifier(verifierOrigin, ticketStore)
	broker := approval.NewBroker()
	reg := registry.NewRegistry(nil, nil)
	wal := audit.NewReceiptWAL(*walPath)
	nodeSigner, err := audit.NewNodeSigner("node-1", gwSPIFFE)
	if err != nil {
		log.Fatalf("init node signer: %v", err)
	}
	ledger, err := audit.NewAuditLedger(ledgerSPIFFE, km)
	if err != nil {
		log.Fatalf("init audit ledger: %v", err)
	}
	ledger.EnrollNodeKey(nodeSigner.KeyID(), nodeSigner.PublicKey())

	eng := engine.New(engine.Config{
		NodeID: "node-1", NodeSPIFFE: gwSPIFFE, KeyManager: km, PolicyEval: polEval,
		PolicyVersion: 1, RevCache: revCache, TokenService: tokenSvc, FastPath: fp,
		TicketStore: ticketStore, ApprovalBroker: broker, Registry: reg, WAL: wal, NodeSigner: nodeSigner,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 1-second signed freshness heartbeat loop.
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if beat, err := revSvc.SignHeartbeat(); err == nil {
					_ = revCache.ApplyHeartbeat(beat, time.Now().UTC())
				}
			}
		}
	}()

	// Optional local Unix domain socket Engine RPC with SO_PEERCRED enforcement.
	if *engineSock != "" {
		uid := uint32(os.Getuid())
		go func() {
			log.Printf("tatarusgate engine listening on unix://%s (uid=%d)", *engineSock, uid)
			if err := eng.ServeUnixSocket(ctx, *engineSock, map[uint32]bool{uid: true}); err != nil {
				log.Printf("engine unix socket error: %v", err)
			}
		}()
	}

	// Separate-origin Approval Verifier HTTP server.
	verifierMux := http.NewServeMux()
	verifierMux.HandleFunc("/approve/", func(w http.ResponseWriter, r *http.Request) {
		ticketID := r.URL.Path[len("/approve/"):]
		model, err := verifier.RenderSigningPage(ticketID)
		if err != nil {
			http.Error(w, `{"error":"ticket_not_found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		_ = json.NewEncoder(w).Encode(model)
	})
	verifierSrv := &http.Server{Addr: *verifierAddr, Handler: verifierMux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		log.Printf("approval verifier listening on %s (separate origin)", *verifierAddr)
		if err := verifierSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("verifier server error: %v", err)
		}
	}()

	// Primary PEP Gateway + Governance APIs.
	gw := &pep.GatewayServer{
		Engine: eng, TokenService: tokenSvc, RevCache: revCache,
		Bulkhead: pep.NewTenantBulkhead(128), ResourceURL: "https://" + *listenAddr,
		AuthServers:    []string{"https://idp.example"},
		AllowedMCPRevs: map[string]bool{"2025-06-18": true, "2025-11-25": true, "2026-07-28": true},
	}
	rootMux := http.NewServeMux()
	rootMux.Handle("/", gw.Handler())
	rootMux.HandleFunc("/v1/inventory/shadowscan", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"generation": reg.Generation(),
			"cards":      reg.ExportShadowScanInventory(),
		})
	})
	rootMux.HandleFunc("/v1/inventory/attestations", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reg.ExportAttestations())
	})
	rootMux.HandleFunc("/v1/findings", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var env tcrypto.DSSEEnvelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			http.Error(w, `{"error":"malformed_dsse"}`, http.StatusBadRequest)
			return
		}
		resp, err := reg.IngestFindings(&env)
		if err != nil {
			http.Error(w, `{"error":"unauthorized_scanner"}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	rootMux.HandleFunc("/v1/revocations/idp-events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var ev struct {
			Issuer  string `json:"iss"`
			Subject string `json:"sub"`
			Reason  string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil || ev.Issuer == "" || ev.Subject == "" {
			http.Error(w, `{"error":"invalid_idp_event"}`, http.StatusBadRequest)
			return
		}
		opaqueSub, err := tokenSvc.IngestIDPRevocationEvent(ev.Issuer, ev.Subject, ev.Reason)
		if err != nil {
			http.Error(w, `{"error":"revocation_failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "revoked", "sub": opaqueSub})
	})

	gwSrv := &http.Server{Addr: *listenAddr, Handler: rootMux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		log.Printf("tatarusgate PEP listening on %s (cluster=%s, hsm=%v)", *listenAddr, *clusterID, *productionHSM)
		if err := gwSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("gateway server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("graceful drain started (max %s)...", pep.GracefulDrainMaxDuration)
	drainCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = gwSrv.Shutdown(drainCtx)
	_ = verifierSrv.Shutdown(drainCtx)
}
