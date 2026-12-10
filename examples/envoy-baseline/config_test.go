package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestPinnedEnvoyLoadsTheHeaderContract(t *testing.T) {
	binary := pinnedEnvoy(t)
	directory := t.TempDir()
	keys, err := issueCredentials(directory)
	if err != nil {
		t.Fatalf("credentials: %v", err)
	}
	config, err := writeConfig(directory, 18080, keys, []cluster{
		{Name: "authorize", Port: 18081, GRPC: true},
		{Name: "process", Port: 18082, GRPC: true},
		{Name: "backend", Port: 18083},
	})
	if err != nil {
		t.Fatalf("render template: %v", err)
	}
	// The release asset is not executable. The rehearsal copies it before exec;
	// this test does the same so a mode-0644 download is not a false failure.
	output, err := exec.Command(executableCopy(t, binary), "--mode", "validate", "-c", config).CombinedOutput()
	if err != nil {
		t.Fatalf("pinned Envoy 1.40.2 rejected envoy.yaml.tmpl: %v\n%s", err, output)
	}
}

func executableCopy(t *testing.T, source string) string {
	t.Helper()
	input, err := os.Open(source)
	if err != nil {
		t.Fatalf("open envoy: %v", err)
	}
	defer input.Close()
	destination := filepath.Join(t.TempDir(), "envoy")
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_WRONLY, 0o700)
	if err != nil {
		t.Fatalf("stage envoy: %v", err)
	}
	if _, err := io.Copy(output, input); err != nil {
		output.Close()
		t.Fatalf("copy envoy: %v", err)
	}
	if err := output.Close(); err != nil {
		t.Fatalf("close envoy: %v", err)
	}
	return destination
}

func pinnedEnvoy(t *testing.T) string {
	t.Helper()
	if path := os.Getenv("ENVOY_BINARY"); path != "" {
		if err := checkEnvoySHA(path); err != nil {
			t.Fatalf("ENVOY_BINARY: %v", err)
		}
		return path
	}
	path := filepath.Join(os.TempDir(), "tatarus-envoy-1.40.2-linux-x86_64")
	if err := checkEnvoySHA(path); err != nil {
		if downloadErr := downloadPinnedEnvoy(path); downloadErr != nil {
			t.Fatalf("download pinned Envoy: %v", downloadErr)
		}
		if err := checkEnvoySHA(path); err != nil {
			t.Fatalf("downloaded Envoy: %v", err)
		}
	}
	return path
}

func checkEnvoySHA(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return err
	}
	if hex.EncodeToString(digest.Sum(nil)) != envoySHA {
		return fmt.Errorf("%s is not the pinned v1.40.2 release", path)
	}
	return nil
}

func downloadPinnedEnvoy(path string) error {
	client := &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if request.URL.Scheme != "https" {
				return fmt.Errorf("refusing redirect to %s", request.URL.Scheme)
			}
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}
	response, err := client.Get("https://github.com/envoyproxy/envoy/releases/download/v1.40.2/envoy-1.40.2-linux-x86_64")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("envoy release: %s", response.Status)
	}
	partial := path + ".partial"
	file, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(file, io.LimitReader(response.Body, maxEnvoyBytes+1))
	if err := file.Close(); err != nil {
		return err
	}
	if copyErr != nil {
		return copyErr
	}
	return os.Rename(partial, path)
}
