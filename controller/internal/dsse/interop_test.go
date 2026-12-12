package dsse

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Replays DSSE envelopes produced by Nexus-Symbiote against this verifier. The
// fixtures are owned by the Phase 0 Codex lane (tests/fixtures/contracts/); the
// test activates when they are present on the branch and skips, loudly, before
// that. It was run against the Codex branch (81c2fa0) on 2026-12-03 and passed
// for both envelopes.
func TestVerifiesNexusSymbioteEnvelopes(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "tests", "fixtures", "contracts")
	pemBytes, err := os.ReadFile(filepath.Join(dir, "symbiote-fixture.pub.pem"))
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("Nexus-Symbiote DSSE fixtures are not on this branch yet (Phase 0 Codex lane); skipping the interop replay")
	}
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("fixture public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("fixture key is %T, want Ed25519", parsed)
	}
	for _, name := range []string{"symbiote-agentbom.dsse.json", "symbiote-cyclonedx.dsse.json"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		env, err := ParseEnvelope(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		keys := make(map[string]ed25519.PublicKey, len(env.Signatures))
		for _, s := range env.Signatures {
			keys[s.KeyID] = pub
		}
		if _, ids, err := VerifyWithPayloadType(env, "application/vnd.in-toto+json", keys, 1); err != nil || len(ids) != 1 {
			t.Fatalf("%s: verify = %v, signers %v", name, err, ids)
		}
		if _, _, err := VerifyWithPayloadType(env, "application/other", keys, 1); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: mismatched payloadType accepted", name)
		}
		tampered := *env
		tampered.Payload = tampered.Payload[:10] + "A" + tampered.Payload[11:]
		if tampered.Payload == env.Payload {
			tampered.Payload = tampered.Payload[:10] + "B" + tampered.Payload[11:]
		}
		if _, _, err := Verify(&tampered, tampered.PayloadType, keys, 1); err == nil {
			t.Fatalf("%s: tampered payload accepted", name)
		}
	}
}
