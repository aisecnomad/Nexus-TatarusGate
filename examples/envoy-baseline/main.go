// Command envoy-baseline rehearses the stock Envoy authorization and processing filters.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"os"
	"os/exec"
	"path/filepath"
	"text/template"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	procv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
)

const (
	envoySHA      = "1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc"
	envoyRevision = "b2d89e0ae53916f28770771fbdd49c5c99c5c5a2"
	maxEnvoyBytes = 128 << 20
)

//go:embed envoy.yaml.tmpl
var envoyConfig string

type cluster struct {
	Name string
	Port int
	GRPC bool
}

func listen() (*net.TCPListener, error) {
	return net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

func port(listener *net.TCPListener) int {
	return listener.Addr().(*net.TCPAddr).Port
}

func writeConfig(directory string, hostPort int, keys credentials, clusters []cluster) (string, error) {
	config := struct {
		Port     int
		CA       string
		Cert     string
		Key      string
		Clusters []cluster
	}{hostPort, keys.caPath, keys.serverCert, keys.serverKey, clusters}
	tpl, err := template.New("envoy").Parse(envoyConfig)
	if err != nil {
		return "", err
	}
	var rendered bytes.Buffer
	if err := tpl.Execute(&rendered, config); err != nil {
		return "", err
	}
	path := filepath.Join(directory, "envoy.yaml")
	return path, os.WriteFile(path, rendered.Bytes(), 0o600)
}

func stageExecutable(source, destination string) error {
	binary, err := os.Open(source)
	if err != nil {
		return err
	}
	defer binary.Close()
	info, err := binary.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxEnvoyBytes {
		return errors.New("Envoy input must be a regular file within the fixture size limit")
	}
	staged, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	digest := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(staged, digest), io.LimitReader(binary, maxEnvoyBytes+1))
	if err := errors.Join(copyErr, staged.Close()); err != nil {
		return err
	}
	if hex.EncodeToString(digest.Sum(nil)) != envoySHA {
		return errors.New("Envoy executable differs from the pinned v1.40.2 release")
	}
	return nil
}

func awaitTLS(ctx context.Context, address string, config *tls.Config) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: time.Second}, Config: config}
	for {
		stream, err := dialer.DialContext(ctx, "tcp", address)
		if err == nil {
			return stream.Close()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Envoy TLS listener did not become ready: %w", err)
		case <-ticker.C:
		}
	}
}

type probeResponse struct {
	status     int
	retryAfter string
}

func request(ctx context.Context, client *http.Client, address string, token string) (probeResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+address+fixturePath, bytes.NewReader(fixtureBody))
	if err != nil {
		return probeResponse{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	response, err := client.Do(req)
	if err != nil {
		return probeResponse{}, err
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	return probeResponse{response.StatusCode, response.Header.Get("Retry-After")}, err
}

func run(source string) error {
	directory, err := os.MkdirTemp("", "tatarus-envoy-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	binary := filepath.Join(directory, "envoy")
	if err := stageExecutable(source, binary); err != nil {
		return err
	}
	keys, err := issueCredentials(directory)
	if err != nil {
		return err
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	credential := "Bearer " + hex.EncodeToString(nonce[:])
	check := &authorizer{clientHash: keys.clientHash}
	process := &processor{credential: credential}
	origin := &backend{credential: credential}
	authorizationListener, err := listen()
	if err != nil {
		return err
	}
	defer authorizationListener.Close()
	processingListener, err := listen()
	if err != nil {
		return err
	}
	defer processingListener.Close()
	backendListener, err := listen()
	if err != nil {
		return err
	}
	defer backendListener.Close()

	authServer := grpc.NewServer()
	defer authServer.Stop()
	authv3.RegisterAuthorizationServer(authServer, check)
	go func() { _ = authServer.Serve(authorizationListener) }()
	procServer := grpc.NewServer()
	defer procServer.Stop()
	procv3.RegisterExternalProcessorServer(procServer, process)
	go func() { _ = procServer.Serve(processingListener) }()
	backendServer := &http.Server{Handler: origin, ReadHeaderTimeout: time.Second, ReadTimeout: 2 * time.Second}
	defer backendServer.Close()
	go func() { _ = backendServer.Serve(backendListener) }()

	reservation, err := listen()
	if err != nil {
		return err
	}
	defer reservation.Close()
	address := reservation.Addr().String()
	config, err := writeConfig(directory, port(reservation), keys, []cluster{
		{Name: "authorize", Port: port(authorizationListener), GRPC: true},
		{Name: "process", Port: port(processingListener), GRPC: true},
		{Name: "backend", Port: port(backendListener)},
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(ctx, binary, "--mode", "validate", "-c", config).CombinedOutput(); err != nil {
		return fmt.Errorf("Envoy rejected the pinned fixture configuration: %w\n%s", err, output)
	}
	log, err := os.Create(filepath.Join(directory, "envoy.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	cmd := exec.CommandContext(ctx, binary, "-c", config, "--disable-hot-restart", "--concurrency", "1", "--log-level", "warning")
	cmd.Stdout, cmd.Stderr = log, log
	if err := reservation.Close(); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	if err := awaitTLS(ctx, address, keys.clientTLS); err != nil {
		logs, _ := os.ReadFile(log.Name())
		return fmt.Errorf("%w\n%s", err, logs)
	}

	transport := &http.Transport{TLSClientConfig: keys.clientTLS}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	allowed, err := request(ctx, client, address, inbound)
	if err != nil {
		return err
	}
	if allowed.status != http.StatusNoContent || origin.requests.Load() != 1 || process.exchanged.Load() != 1 {
		return fmt.Errorf("authorized request had HTTP %d, %d processed and %d backend requests",
			allowed.status, process.exchanged.Load(), origin.requests.Load())
	}
	denied, err := request(ctx, client, address, "")
	if err != nil {
		return err
	}
	if denied.status != http.StatusForbidden || origin.requests.Load() != 1 || process.exchanged.Load() != 1 {
		return fmt.Errorf("authorization refusal had HTTP %d, %d processed and %d backend requests",
			denied.status, process.exchanged.Load(), origin.requests.Load())
	}

	process.exchangeDown.Store(true)
	exchangeOutage, err := request(ctx, client, address, inbound)
	if err != nil {
		return err
	}
	if exchangeOutage.status != http.StatusServiceUnavailable || exchangeOutage.retryAfter != "1" || origin.requests.Load() != 1 || process.exchanged.Load() != 1 {
		return fmt.Errorf("exchange outage had HTTP %d, %d processed and %d backend requests",
			exchangeOutage.status, process.exchanged.Load(), origin.requests.Load())
	}
	procServer.Stop()
	outage, err := request(ctx, client, address, inbound)
	if err != nil {
		return err
	}
	if outage.status != http.StatusInternalServerError || origin.requests.Load() != 1 || check.admitted.Load() != 3 {
		return fmt.Errorf("processor outage had HTTP %d, %d admitted and %d backend requests",
			outage.status, check.admitted.Load(), origin.requests.Load())
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"envoy_revision": envoyRevision, "envoy_executable_sha256": envoySHA,
		"authorized_http_status": allowed.status, "authorization_refusal_http_status": denied.status,
		"exchange_outage_http_status": exchangeOutage.status, "exchange_outage_retry_after": exchangeOutage.retryAfter,
		"processor_outage_http_status": outage.status, "backend_requests": origin.requests.Load(),
		"backend_observed_synthetic_exchange": true,
	})
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: envoy-baseline ENVOY_LINUX_AMD64")
		os.Exit(2)
	}
	binary, err := filepath.Abs(os.Args[1])
	if err == nil {
		err = run(binary)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
