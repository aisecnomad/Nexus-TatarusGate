// The rig runs inside a disposable container with no external network.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const endpoint = "https://127.0.0.1:3030/fixture"

var payload = bytes.Repeat([]byte("x"), 2048)

type fixture struct {
	accepted atomic.Uint64
	refused  atomic.Uint64
}

func (f *fixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2049))
	if err != nil || r.Method != http.MethodPost || r.URL.Path != "/fixture" || !bytes.Equal(body, payload) {
		f.refused.Add(1)
		http.Error(w, "invalid benchmark request", http.StatusBadRequest)
		return
	}
	f.accepted.Add(1)
	_, _ = io.WriteString(w, "fixture-ok")
}

func configuration(backend string, id *identity) ([]byte, error) {
	// Pin this private fixture's only client, alongside the token's signed
	// confirmation. Product-wide enrollment and revocation are separate.
	publicPEM, err := os.ReadFile("client.pem")
	if err != nil {
		return nil, err
	}
	// The pinned agentgateway release serializes the verified peer as RFC 7468
	// PEM with CRLF. Go's encoding/pem writes the same DER with LF.
	peerPEM := strings.ReplaceAll(string(publicPEM), "\n", "\r\n")
	require := "jwt.sub == " + strconv.Quote(actor) + " && jwt.scope == 'fixture:read' && jwt.cnf['x5t#S256'] == " + strconv.Quote(id.thumbprint) + " && source.certificate == " + strconv.Quote(peerPEM)
	policies := map[string]any{
		"jwtAuth":       map[string]any{"mode": "strict", "issuer": issuer, "audiences": []string{audience}, "jwks": map[string]string{"file": "jwks.json"}},
		"authorization": map[string]any{"rules": []any{map[string]string{"require": require}}},
	}
	return json.Marshal(map[string]any{
		"config": map[string]any{"adminAddr": "127.0.0.1:0", "statsAddr": "127.0.0.1:0", "readinessAddr": "127.0.0.1:0"},
		"gateways": map[string]any{"fixture": map[string]any{"port": 3030, "bindAddress": "127.0.0.1", "tls": map[string]string{
			"cert": "gateway.pem", "key": "gateway.key", "root": "ca.pem", "minTLSVersion": "TLS_V1_3", "maxTLSVersion": "TLS_V1_3",
		}}},
		"routes": []any{map[string]any{"name": "fixture", "gateways": "fixture", "policies": policies,
			"backends": []any{map[string]string{"host": backend}}}},
	})
}

func probe(client *http.Client, token string) (int, string, error) {
	return sendProbe(client, token, "")
}

func sendProbe(client *http.Client, token, forwarded string) (int, string, error) {
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, "", err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if forwarded != "" {
		req.Header.Set("X-Forwarded-Client-Cert", forwarded)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(data), err
}

type distribution struct {
	Count       int
	Percentiles []struct{ Percentile, Value float64 }
}
type fortioReport struct {
	ActualQPS         float64
	ActualDuration    time.Duration
	DurationHistogram distribution
	RetCodes          map[string]int
}

type sample struct {
	Variant         string  `json:"variant"`
	Requests        int     `json:"requests"`
	ActualRPS       float64 `json:"actual_rps"`
	ActualSeconds   float64 `json:"actual_seconds"`
	BackendRequests uint64  `json:"backend_requests_including_fortio_probes"`
	P50US           float64 `json:"p50_us"`
	P95US           float64 `json:"p95_us"`
	P99US           float64 `json:"p99_us"`
}

func measure(token string, rate, seconds, connections int) (sample, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds)*time.Second+25*time.Second)
	defer cancel()
	total := rate * seconds
	file, err := os.CreateTemp(".", "fortio-*.json")
	if err != nil {
		return sample{}, err
	}
	defer os.Remove(file.Name())
	if err := file.Close(); err != nil {
		return sample{}, err
	}
	args := []string{"load", "-quiet", "-stdclient", "-uniform", "-nocatchup", "-p", "50,95,99", "-r", "0.00001",
		"-cert", "client.pem", "-key", "client.key", "-cacert", "ca.pem", "-H", "Authorization: Bearer " + token,
		"-payload-file", "body", "-X", "POST", "-c", strconv.Itoa(connections), "-qps", strconv.Itoa(rate), "-n", strconv.Itoa(total), "-json", file.Name(), endpoint}
	cmd := exec.CommandContext(ctx, "/usr/bin/fortio", args...)
	// Fortio's logs may contain the synthetic Authorization header. The only
	// published output is the validated numerical report below.
	if err := cmd.Run(); err != nil {
		return sample{}, fmt.Errorf("local Fortio run failed: %w", err)
	}
	raw, err := os.ReadFile(file.Name())
	if err != nil {
		return sample{}, err
	}
	var report fortioReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return sample{}, err
	}
	if report.DurationHistogram.Count != total || len(report.RetCodes) != 1 || report.RetCodes["200"] != total || report.ActualDuration <= 0 || report.ActualQPS <= 0 || math.IsNaN(report.ActualQPS) || math.IsInf(report.ActualQPS, 0) || len(report.DurationHistogram.Percentiles) != 3 {
		return sample{}, fmt.Errorf("invalid run: %d completions, response counts %v", report.DurationHistogram.Count, report.RetCodes)
	}
	s := sample{Requests: total, ActualRPS: report.ActualQPS, ActualSeconds: report.ActualDuration.Seconds()}
	dest := map[float64]*float64{50: &s.P50US, 95: &s.P95US, 99: &s.P99US}
	for _, p := range report.DurationHistogram.Percentiles {
		out, ok := dest[p.Percentile]
		if !ok || p.Value <= 0 {
			return sample{}, errors.New("invalid histogram percentile")
		}
		*out = p.Value * 1e6
		delete(dest, p.Percentile)
	}
	if len(dest) != 0 || s.P50US > s.P95US || s.P95US > s.P99US {
		return sample{}, errors.New("incomplete or unordered percentiles")
	}
	return s, nil
}

func trial(variant string, cfg []byte, id *identity, backend *fixture, rate, warm, seconds, connections int) (result sample, err error) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	cmd := exec.CommandContext(ctx, "/rig/"+variant, "--config", string(cfg))
	cmd.Env = []string{"HOME=/tmp", "RUST_LOG=error"}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return sample{}, err
	}
	defer func() { stop(); _ = cmd.Wait() }()
	token, err := id.token("fixture:read", id.thumbprint)
	if err != nil {
		return sample{}, err
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: id.clientTLS, DisableKeepAlives: true}, Timeout: time.Second}
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, body, err := probe(client, token)
		if err == nil {
			if code != 200 || body != "fixture-ok" {
				return sample{}, fmt.Errorf("%s accepted control returned %d instead of the fixture reply", variant, code)
			}
			break
		}
		if time.Now().After(deadline) {
			return sample{}, fmt.Errorf("%s never served verified TLS: %w", variant, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	before := backend.accepted.Load()
	denied, err := id.token("fixture:other", id.thumbprint)
	if err != nil {
		return sample{}, err
	}
	wrongBinding, err := id.token("fixture:read", id.otherThumbprint)
	if err != nil {
		return sample{}, err
	}
	otherClient := &http.Client{Transport: &http.Transport{TLSClientConfig: id.otherTLS, DisableKeepAlives: true}, Timeout: time.Second}
	for _, c := range []struct {
		client *http.Client
		token  string
		status int
	}{{client, "", 401}, {client, denied, 403}, {client, wrongBinding, 403}, {otherClient, token, 403}} {
		code, _, err := probe(c.client, c.token)
		if err != nil || code != c.status {
			return sample{}, fmt.Errorf("%s refusal control got %d, expected %d", variant, code, c.status)
		}
	}
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: id.clientTLS.RootCAs}}, Timeout: time.Second}
	if _, _, err := probe(anonymous, token); err == nil {
		return sample{}, errors.New("gateway accepted a connection without a client certificate")
	}
	if backend.accepted.Load() != before {
		return sample{}, errors.New("a refusal reached the backend")
	}
	if _, err := measure(token, rate, warm, connections); err != nil {
		return sample{}, fmt.Errorf("%s warmup: %w", variant, err)
	}
	before = backend.accepted.Load()
	result, err = measure(token, rate, seconds, connections)
	if err != nil {
		return sample{}, fmt.Errorf("%s measurement: %w", variant, err)
	}
	result.BackendRequests = backend.accepted.Load() - before
	// Fortio may send one unmeasured startup probe per connection.
	if result.BackendRequests < uint64(result.Requests) || result.BackendRequests > uint64(result.Requests+connections) || backend.refused.Load() != 0 {
		return sample{}, errors.New("backend body/count verification failed")
	}
	result.Variant = variant
	return result, nil
}

func run() error {
	if len(os.Args) != 2 || (os.Args[1] != "smoke" && os.Args[1] != "reference" && os.Args[1] != "capacity" && os.Args[1] != "wire") {
		return errors.New("choose smoke, reference, capacity or wire")
	}
	hardware, err := readCapacity()
	if err != nil {
		return err
	}
	if os.Args[1] == "capacity" {
		return json.NewEncoder(os.Stdout).Encode(hardware)
	}
	if os.Args[1] == "reference" && (len(hardware.Affinity) != 8 || hardware.Effective < 8) {
		return errors.New("reference workload requires eight available and assigned vCPUs")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, i := range interfaces {
		if i.Flags&net.FlagLoopback == 0 {
			return errors.New("benchmark requires a private loopback-only network namespace")
		}
	}
	dir, err := os.MkdirTemp("/tmp", "proxy-rig-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := os.Chdir(dir); err != nil {
		return err
	}
	if err := os.WriteFile("body", payload, 0600); err != nil {
		return err
	}
	id, err := credentials()
	if err != nil {
		return err
	}
	backend := &fixture{}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: backend, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	if os.Args[1] == "wire" {
		return replay("/rig/fork", "/rig/envoy", id, backend, listener.Addr().(*net.TCPAddr).Port, os.Stdout)
	}
	cfg, err := configuration(listener.Addr().String(), id)
	if err != nil {
		return err
	}
	rate, warm, seconds, connections := 100, 1, 2, 4
	order := []string{"stock", "fork"}
	if os.Args[1] == "reference" {
		rate, warm, seconds, connections = 10000, 3, 10, 64
		order = []string{"stock", "fork", "fork", "stock", "stock", "fork"}
	}
	results := []sample{}
	for _, variant := range order {
		item, err := trial(variant, cfg, id, backend, rate, warm, seconds, connections)
		if err != nil {
			return err
		}
		results = append(results, item)
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"profile": os.Args[1], "container_cpu": hardware, "request_bytes": len(payload),
		"target_rps": rate, "warmup_nominal_seconds": warm, "measurement_nominal_seconds": seconds,
		"connections": connections, "histogram_base_bucket_us": 10, "samples": results,
	})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
