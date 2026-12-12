// Replay one set of signed requests at both loopback listeners, using the
// same credentials and backend. No token or certificate enters the report.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"
)

//go:embed replay.yaml.tmpl
var replayTemplate string

type wireCase struct {
	name      string
	token     string
	client    *tls.Config
	forwarded string
	want      int
}

type observation struct {
	Case         string `json:"case"`
	Status       int    `json:"status"`
	BackendCalls uint64 `json:"backend_calls"`
}

func wireCases(id *identity, digest string) ([]wireCase, error) {
	now := time.Now().Unix()
	const read = "fixture:read"
	var cases []wireCase
	for _, tc := range []struct {
		name, sub, aud, scope, binding string
		issued                         int64
		expected                       int
	}{
		{"authorized", actor, audience, read, id.thumbprint, now, 200},
		{"wrong-audience", actor, "https://other.rig.test/fixture", read, id.thumbprint, now, 401},
		{"other-subject", "spiffe://rig.test/ns/benchmark/sa/other", audience, read, id.thumbprint, now, 403},
		{"other-scope", actor, audience, "fixture:other", id.thumbprint, now, 403},
		{"wrong-confirmation", actor, audience, read, id.otherThumbprint, now, 403},
		{"expired", actor, audience, read, id.thumbprint, now - 3600, 401},
	} {
		token, err := id.issue(tc.sub, tc.aud, tc.scope, tc.binding, tc.issued)
		if err != nil {
			return nil, err
		}
		cases = append(cases, wireCase{tc.name, token, id.clientTLS, "", tc.expected})
	}
	valid := cases[0].token
	signature := strings.LastIndexByte(valid, '.')
	if signature < 0 {
		return nil, errors.New("invalid fixture signature")
	}
	invalid := valid[:signature+1] + encoded(make([]byte, 64))
	return append(cases,
		wireCase{"no-token", "", id.clientTLS, "", 401},
		wireCase{"bad-signature", invalid, id.clientTLS, "", 401},
		wireCase{"other-certificate", valid, id.otherTLS, "", 403},
		wireCase{"forged-forwarded-certificate", valid, id.otherTLS, "Hash=" + digest, 403},
		wireCase{"authorized-after-denials", valid, id.clientTLS, "", 200},
	), nil
}

func exercise(binary string, args []string, cases []wireCase, backend *fixture) ([]observation, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"HOME=/tmp", "RUST_LOG=error"}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp4", "127.0.0.1:3030", cases[0].client)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("listener failed verified TLS readiness: %w", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	rows := make([]observation, 0, len(cases))
	for _, tc := range cases {
		client := &http.Client{
			Transport:     &http.Transport{TLSClientConfig: tc.client, DisableKeepAlives: true},
			Timeout:       2 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		}
		before := backend.accepted.Load()
		code, body, err := sendProbe(client, tc.token, tc.forwarded)
		if err != nil {
			return nil, fmt.Errorf("%s transport failed: %w", tc.name, err)
		}
		calls := backend.accepted.Load() - before
		if code != tc.want || backend.refused.Load() != 0 ||
			(tc.want == 200 && (calls != 1 || body != "fixture-ok")) ||
			(tc.want != 200 && (calls != 0 || body == "fixture-ok")) {
			return nil, fmt.Errorf("%s expected HTTP %d, observed HTTP %d with %d accepted and %d invalid backend calls", tc.name, tc.want, code, calls, backend.refused.Load())
		}
		rows = append(rows, observation{tc.name, code, calls})
	}
	return rows, nil
}

func replay(fork, envoy string, id *identity, backend *fixture, port int, output io.Writer) error {
	cfg, err := configuration("127.0.0.1:"+strconv.Itoa(port), id)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(id.clientTLS.Certificates[0].Certificate[0])
	digest := hex.EncodeToString(sum[:])
	tmpl, err := template.New("envoy").Option("missingkey=error").Parse(replayTemplate)
	if err != nil {
		return err
	}
	var envoyCfg bytes.Buffer
	if err := tmpl.Execute(&envoyCfg, map[string]any{
		"Issuer": issuer, "Audience": audience, "Actor": actor, "Digest": digest, "Binding": id.thumbprint, "Port": port,
	}); err != nil {
		return err
	}
	cases, err := wireCases(id, digest)
	if err != nil {
		return err
	}
	left, err := exercise(fork, []string{"--config", string(cfg)}, cases, backend)
	if err != nil {
		return fmt.Errorf("agentgateway: %w", err)
	}
	right, err := exercise(envoy, []string{"--config-yaml", envoyCfg.String(), "--disable-hot-restart", "--concurrency", "1", "-l", "error"}, cases, backend)
	if err != nil {
		return fmt.Errorf("envoy: %w", err)
	}
	if !slices.Equal(left, right) || len(left) == 0 || backend.accepted.Load() != 4 || backend.refused.Load() != 0 {
		return errors.New("wire decisions or backend observations diverged")
	}
	return json.NewEncoder(output).Encode(map[string]any{
		"schema":                 "tatarus.authenticated-wire-replay.v1",
		"phase_2_exit_qualified": false, "agentgateway_fork": left, "plain_envoy": right,
	})
}
