// Command tatarus-shim implements the sandbox pod proxy_shim (default
// callHandlePropagation mode):
//   - Enforces maxConcurrency: 1 (strict serial execution per sandbox pod)
//   - Captures the per-call handle from inbound X-Tatarus-Call-Handle
//   - Presents the handle in Proxy-Authorization on outbound requests to the egress PEP
//   - Flushes the outbound HTTP connection pool (CloseIdleConnections) when each call ends
//     so two users' calls can NEVER share an upstream connection or credential.
package main

import (
	"flag"
	"io"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"
)

type SandboxShim struct {
	mu             sync.Mutex // Enforces maxConcurrency: 1 strictly!
	handleMu       sync.RWMutex
	activeHandle   string
	mcpBackendURL  *url.URL
	egressProxyURL *url.URL
	outboundClient *http.Client
	outboundTr     *http.Transport
}

func NewSandboxShim(mcpBackend, egressProxy string) (*SandboxShim, error) {
	bu, err := url.Parse(mcpBackend)
	if err != nil {
		return nil, err
	}
	eu, err := url.Parse(egressProxy)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &SandboxShim{
		mcpBackendURL:  bu,
		egressProxyURL: eu,
		outboundTr:     tr,
		outboundClient: &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// HandleInbound serializes inbound MCP calls (maxConcurrency: 1), sets the active call handle,
// forwards to the sandboxed MCP server, and flushes outbound connections on completion.
func (s *SandboxShim) HandleInbound(w http.ResponseWriter, r *http.Request) {
	handle := r.Header.Get("X-Tatarus-Call-Handle")
	if handle == "" {
		http.Error(w, `{"error":"missing_call_handle"}`, http.StatusUnauthorized)
		return
	}
	s.mu.Lock()
	s.handleMu.Lock()
	s.activeHandle = handle
	s.handleMu.Unlock()
	defer func() {
		s.handleMu.Lock()
		s.activeHandle = ""
		s.handleMu.Unlock()
		// Spec requirement: flush outbound connection pool when call ends!
		s.outboundTr.CloseIdleConnections()
		s.mu.Unlock()
	}()

	target := *s.mcpBackendURL
	target.Path = r.URL.Path
	target.RawQuery = r.URL.RawQuery
	proxyReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
	if err != nil {
		http.Error(w, `{"error":"proxy_build_failed"}`, http.StatusBadGateway)
		return
	}
	proxyReq.Header = r.Header.Clone()
	proxyReq.Header.Del("X-Tatarus-Call-Handle") // Never expose raw call handle to unmodified sandbox server.

	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(proxyReq)
	if err != nil {
		http.Error(w, `{"error":"sandbox_backend_failed"}`, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// HandleOutboundProxy attaches Proxy-Authorization: Bearer <activeHandle> to outbound calls
// made by the sandboxed server through this shim toward the egress PEP.
func (s *SandboxShim) HandleOutboundProxy(w http.ResponseWriter, r *http.Request) {
	s.handleMu.RLock()
	handle := s.activeHandle
	s.handleMu.RUnlock()
	if handle == "" {
		http.Error(w, `{"error":"no_active_call_handle"}`, http.StatusProxyAuthRequired)
		return
	}
	target := *s.egressProxyURL
	target.Path = r.URL.Path
	target.RawQuery = r.URL.RawQuery
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
	if err != nil {
		http.Error(w, `{"error":"bad_outbound_request"}`, http.StatusBadRequest)
		return
	}
	outReq.Header = r.Header.Clone()
	outReq.Header.Set("Proxy-Authorization", "Bearer "+handle)
	if r.URL.Host != "" {
		outReq.Header.Set("X-Tatarus-Target-Origin", r.URL.Scheme+"://"+r.URL.Host)
	}
	resp, err := s.outboundClient.Do(outReq)
	if err != nil {
		http.Error(w, `{"error":"egress_pep_unreachable"}`, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func main() {
	inAddr := flag.String("inbound", "127.0.0.1:9001", "Inbound MCP HTTP shim listener")
	outAddr := flag.String("outbound", "127.0.0.1:9002", "Outbound egress proxy listener for sandbox server")
	backend := flag.String("backend", "http://127.0.0.1:8080", "Local sandboxed MCP server URL")
	egress := flag.String("egress-pep", "http://127.0.0.1:8443", "Cluster egress PEP URL")
	flag.Parse()

	shim, err := NewSandboxShim(*backend, *egress)
	if err != nil {
		log.Fatalf("init shim: %v", err)
	}
	go func() {
		log.Printf("tatarus-shim outbound proxy listening on %s -> %s", *outAddr, *egress)
		log.Fatal(http.ListenAndServe(*outAddr, http.HandlerFunc(shim.HandleOutboundProxy)))
	}()
	log.Printf("tatarus-shim inbound (maxConcurrency=1) listening on %s -> %s", *inAddr, *backend)
	log.Fatal(http.ListenAndServe(*inAddr, http.HandlerFunc(shim.HandleInbound)))
}
