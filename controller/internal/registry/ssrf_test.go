package registry_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/registry"
)

func TestOutboundIPGuardBlocksNonPublicRanges(t *testing.T) {
	blocked := []string{
		"0.0.0.0", "0.1.2.3", "127.0.0.1", "127.255.255.254", "10.0.0.5", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "100.100.100.200", "192.0.0.1", "192.0.2.1", "198.18.0.1",
		"198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1",
		"::ffff:169.254.169.254", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
		"::a00:1",                              // IPv4-compatible 10.0.0.1
		"64:ff9b::a00:1",                       // NAT64 for 10.0.0.1
		"64:ff9b::a9fe:a9fe",                   // NAT64 for 169.254.169.254
		"64:ff9b:1::a00:1",                     // NAT64 local-use
		"2002:a9fe:a9fe::1",                    // 6to4 for 169.254.169.254
		"2001:0:4136:e378:8000:63bf:3fff:fdd2", // Teredo
		"2001:db8::1", "100::1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test address %q", s)
		}
		if err := registry.ValidateOutboundIP(ip); !errors.Is(err, registry.ErrSSRFBlocked) {
			t.Errorf("%s must be blocked, got %v", s, err)
		}
	}
	for _, s := range []string{"93.184.216.34", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888"} {
		if err := registry.ValidateOutboundIP(net.ParseIP(s)); err != nil {
			t.Errorf("public address %s refused: %v", s, err)
		}
	}
	if err := registry.ValidateOutboundIP(net.IP{1, 2, 3}); !errors.Is(err, registry.ErrSSRFBlocked) {
		t.Errorf("malformed address must be blocked, got %v", err)
	}
}

func TestFetchClientIsDenyByDefault(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	get := func(client *http.Client, url string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}

	// Not on the allow-list: refused before any connection is made.
	if err := get(registry.NewHardenedFetchClient(map[string]bool{"registry.example": true}, time.Second), "http://127.0.0.1:"+port+"/"); !errors.Is(err, registry.ErrSSRFBlocked) {
		t.Fatalf("host outside the allow-list must be refused, got %v", err)
	}
	// An allow-listed literal that is loopback is still refused: no allow-list
	// entry exempts an address from the public-address check.
	if err := get(registry.NewHardenedFetchClient(map[string]bool{"127.0.0.1": true}, time.Second), "http://127.0.0.1:"+port+"/"); !errors.Is(err, registry.ErrSSRFBlocked) {
		t.Fatalf("allow-listed loopback must still be refused, got %v", err)
	}
	if err := get(registry.NewHardenedFetchClient(map[string]bool{"localhost": true}, time.Second), "http://localhost:"+port+"/"); !errors.Is(err, registry.ErrSSRFBlocked) {
		t.Fatalf("allow-listed name resolving to loopback must still be refused, got %v", err)
	}
	if hits != 0 {
		t.Fatalf("the server received %d requests; every refusal must happen before connecting", hits)
	}
	// Entries set to false do not allow anything.
	if err := get(registry.NewHardenedFetchClient(map[string]bool{"example.com": false}, time.Second), "http://example.com/"); !errors.Is(err, registry.ErrSSRFBlocked) {
		t.Fatalf("a false entry must not allow the host, got %v", err)
	}
}
