package difffuzz

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
)

func TestMain(m *testing.M) {
	if os.Getenv("JCS_DIFFFUZZ_HELPER") == "1" {
		if err := serve(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestServeProtocol(t *testing.T) {
	cases := [][]byte{
		[]byte(`{"b":1,"a":2}`),
		{},
		[]byte(`{"a":1,"a":2}`),
	}
	var payload strings.Builder
	for _, raw := range cases {
		encoded := base64.StdEncoding.EncodeToString(raw)
		if encoded == "" {
			encoded = "-"
		}
		payload.WriteString(encoded)
		payload.WriteByte('\n')
	}
	var out bytes.Buffer
	if err := serve(strings.NewReader(payload.String()), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != len(cases) {
		t.Fatalf("got %d lines: %q", len(lines), out.String())
	}
	for i, raw := range cases {
		canonical, canonErr := jcs.CanonicalizeJSON(raw, jcs.ParseOptions{})
		_, parseErr := jcs.ParseStrict(raw, jcs.ParseOptions{})
		var want string
		switch {
		case (parseErr == nil) != (canonErr == nil):
			t.Fatalf("case %d: parse and canonicalise disagree: %v vs %v", i, parseErr, canonErr)
		case canonErr != nil:
			want = "refuse " + errorClass(canonErr)
		default:
			want = "accept " + base64.StdEncoding.EncodeToString(canonical)
		}
		if lines[i] != want {
			t.Errorf("case %d:\n got %s\nwant %s", i, lines[i], want)
		}
	}
}

func TestServeRejectsBadBase64(t *testing.T) {
	err := serve(strings.NewReader("!!!!\n"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "bad base64") {
		t.Fatalf("got %v", err)
	}
}
