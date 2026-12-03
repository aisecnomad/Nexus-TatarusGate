package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSandboxShimSerialExecutionAndProxyAuthorization(t *testing.T) {
	var seenProxyAuth atomic.Value
	egressPEP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProxyAuth.Store(r.Header.Get("Proxy-Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("egress-ok"))
	}))
	defer egressPEP.Close()

	var currentInFlight atomic.Int32
	var maxObservedInFlight atomic.Int32
	var shimOutURL string

	mcpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify raw X-Tatarus-Call-Handle was stripped before reaching unmodified MCP server.
		if r.Header.Get("X-Tatarus-Call-Handle") != "" {
			t.Errorf("raw call handle leaked to sandboxed MCP server")
		}
		cur := currentInFlight.Add(1)
		for {
			prev := maxObservedInFlight.Load()
			if cur <= prev || maxObservedInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer currentInFlight.Add(-1)

		// Simulate sandbox server making an outbound request via the shim's outbound proxy!
		if shimOutURL != "" {
			resp, err := http.Get(shimOutURL + "/v1/charges")
			if err == nil {
				_, _ = io.ReadAll(resp.Body)
				resp.Body.Close()
			}
		}
		time.Sleep(20 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("mcp-ok"))
	}))
	defer mcpBackend.Close()

	shim, err := NewSandboxShim(mcpBackend.URL, egressPEP.URL)
	if err != nil {
		t.Fatalf("new shim: %v", err)
	}
	inSrv := httptest.NewServer(http.HandlerFunc(shim.HandleInbound))
	defer inSrv.Close()
	outSrv := httptest.NewServer(http.HandlerFunc(shim.HandleOutboundProxy))
	defer outSrv.Close()
	shimOutURL = outSrv.URL

	// 1. Missing call handle returns 401.
	respMissing, err := http.Get(inSrv.URL)
	if err != nil || respMissing.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing call handle must fail 401, got %v %d", err, respMissing.StatusCode)
	}
	respMissing.Body.Close()

	// 2. Concurrent inbound calls MUST be strictly serialized (maxConcurrency: 1)!
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, inSrv.URL+"/mcp", nil)
			req.Header.Set("X-Tatarus-Call-Handle", "ch-test-handle-1")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("inbound call error: %v", err)
				return
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("expected 200, got %d", resp.StatusCode)
			}
		}()
	}
	wg.Wait()

	if maxObservedInFlight.Load() != 1 {
		t.Fatalf("proxy_shim MUST enforce maxConcurrency=1, observed %d", maxObservedInFlight.Load())
	}
	if got, _ := seenProxyAuth.Load().(string); got != "Bearer ch-test-handle-1" {
		t.Fatalf("expected Proxy-Authorization 'Bearer ch-test-handle-1', got %q", got)
	}
}
