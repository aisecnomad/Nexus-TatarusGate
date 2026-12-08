package receipts

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/ed25519util"
	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
)

func TestPinnedSymbioteChain(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "symbiote-receipts")
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var expected struct {
		Commit     string
		PublicKey  string `json:"public_key"`
		KeyID      string `json:"key_id"`
		Count      int
		LastHash   string `json:"last_hash"`
		MerkleRoot string `json:"merkle_root"`
	}
	if err := json.Unmarshal(read("expected.json"), &expected); err != nil {
		t.Fatal(err)
	}
	if expected.Commit != "76c28bebd417f8ea55000740bf7dd1e762b40a1a" || expected.Count != 3 {
		t.Fatal("unexpected source fixture")
	}
	pub, err := hex.DecodeString(expected.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{expected.KeyID: pub}
	data := read("chain.jsonl")
	wantRes := Result{
		Count:         expected.Count,
		LastHash:      expected.LastHash,
		MerkleRoot:    expected.MerkleRoot,
		Anchored:      false,
		SignerKeyID:   expected.KeyID,
		SignerChanges: 0,
	}
	got, err := Verify(data, keys)
	if err != nil || got != wantRes {
		t.Fatalf("fixture: %+v, %v", got, err)
	}
	wantExp := wantRes
	wantExp.Anchored = true
	if gotExp, err := VerifyExpected(data, keys, &wantRes); err != nil || gotExp != wantExp {
		t.Fatalf("VerifyExpected: %+v, %v", gotExp, err)
	}
	wantHead := Head{Count: expected.Count, Hash: expected.LastHash}
	if gotSingle, err := VerifySingleSigner(data, keys, &wantHead); err != nil || gotSingle != wantExp {
		t.Fatalf("VerifySingleSigner: %+v, %v", gotSingle, err)
	}
	for name, altered := range map[string][]byte{
		"empty":                 nil,
		"missing newline":       bytes.TrimRight(data, "\n"),
		"leading blank line":    append([]byte("\n"), data...),
		"trailing blank line":   append(append([]byte(nil), data...), '\n'),
		"space blank line":      append([]byte("   \n"), data...),
		"tab blank line":        append([]byte("\t\n"), data...),
		"crlf blank line":       append([]byte("\r\n"), data...),
		"vertical tab line":     append([]byte("\v\n"), data...),
		"form feed line":        append([]byte("\f\n"), data...),
		"vertical tab prefix":   append([]byte("\v"), data...),
		"form feed prefix":      append([]byte("\f"), data...),
		"middle blank line":     bytes.Replace(data, []byte("\n"), []byte("\n\n"), 1),
		"altered payload":       bytes.Replace(data, []byte(`"admitted":true`), []byte(`"admitted":false`), 1),
		"missing predecessor":   data[bytes.IndexByte(data, '\n')+1:],
		"sequence gap":          bytes.Replace(data, []byte(`"seq":1`), []byte(`"seq":2`), 1),
		"duplicate field":       bytes.Replace(data, []byte(`"seq":0`), []byte(`"seq":0,"seq":0`), 1),
		"unexpected field":      bytes.Replace(data, []byte(`"approval_actor":`), []byte(`"new_field":`), 1),
		"altered receipt_hash":  bytes.Replace(data, []byte(`"receipt_hash":"sha256:`), []byte(`"receipt_hash":"sha256:00`), 1),
		"unknown signer_key_id": bytes.Replace(data, []byte(`"signer_key_id":"`+expected.KeyID+`"`), []byte(`"signer_key_id":"0000000000000000000000000000000000000000000000000000000000000000"`), 1),
		"invalid timestamp":     bytes.Replace(data, []byte(`"2026-11-27T12:00:00+00:00"`), []byte(`"not-a-timestamp"`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(altered, keys); err == nil {
				t.Fatalf("Verify accepted invalid fixture (%s)", name)
			}
			if _, err := VerifyChain(bytes.NewReader(altered), pub, nil); err == nil {
				t.Fatalf("VerifyChain accepted invalid fixture (%s)", name)
			}
		})
	}
	firstLine, remaining, _ := bytes.Cut(data, []byte{'\n'})
	var first map[string]any
	if err := json.Unmarshal(firstLine, &first); err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(first["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 1
	first["signature"] = base64.StdEncoding.EncodeToString(sig)
	line, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(append(append(line, '\n'), remaining...), keys); err == nil {
		t.Fatal("changed signature accepted")
	}
	if _, err := Verify(data, nil); err == nil {
		t.Fatal("missing trust anchor accepted")
	}
	if _, err := Verify(data, map[string]ed25519.PublicKey{expected.KeyID: make(ed25519.PublicKey, ed25519.PublicKeySize)}); err == nil {
		t.Fatal("mismatched trust anchor accepted")
	}

	// Suffix truncation detection via VerifyExpected, VerifyWithExpectedHead, and VerifyChain.
	lastNL := bytes.LastIndexByte(data[:len(data)-1], '\n')
	truncated := data[:lastNL+1]
	if _, err := VerifyExpected(truncated, keys, &wantRes); err == nil {
		t.Fatal("VerifyExpected accepted suffix-truncated chain")
	}
	if _, err := VerifyWithExpectedHead(truncated, keys, &wantHead); err == nil {
		t.Fatal("VerifyWithExpectedHead accepted suffix-truncated chain")
	}
	if _, err := VerifyChain(bytes.NewReader(truncated), pub, &wantHead); err == nil {
		t.Fatal("VerifyChain accepted suffix-truncated chain")
	}
	wrongRoot := wantRes
	wrongRoot.MerkleRoot = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := VerifyExpected(data, keys, &wrongRoot); err == nil {
		t.Fatal("VerifyExpected accepted mismatched MerkleRoot")
	}
	wrongHead := Head{Count: expected.Count, Hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000"}
	if _, err := VerifyChain(bytes.NewReader(data), pub, &wrongHead); err == nil {
		t.Fatal("VerifyChain accepted mismatched expected head hash")
	}
}

func TestVerifySingleSignerRejectsMidChainSignerSwitch(t *testing.T) {
	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	idA, err := signingKeyID(pubA)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := signingKeyID(pubB)
	if err != nil {
		t.Fatal(err)
	}
	makeLine := func(seq int, prev string, signerID string, priv ed25519.PrivateKey) ([]byte, string) {
		t.Helper()
		obj := map[string]any{
			"schema_version":    schema,
			"seq":               json.Number(string(rune('0' + seq))),
			"time":              "2026-12-07T12:00:00Z",
			"prev_hash":         prev,
			"server_id":         "srv-1",
			"tool_name":         "ledger_read",
			"action":            "invoke",
			"resource":          "https://erp.example/mcp",
			"admitted":          true,
			"reason":            "ok",
			"store_id":          nil,
			"tenant":            nil,
			"deployment_id":     nil,
			"agent_id":          nil,
			"workload_identity": nil,
			"approval_actor":    nil,
			"request_digest":    nil,
			"trust_digest":      nil,
			"snapshot_digest":   nil,
			"approval_digest":   nil,
			"trust_serial":      nil,
			"snapshot_serial":   nil,
			"trust_signers":     []any{},
			"snapshot_signers":  []any{},
			"approval_signers":  []any{},
		}
		body, err := jcs.Canonicalize(obj)
		if err != nil {
			t.Fatal(err)
		}
		hash := jcs.SHA256Digest(body)
		sig := ed25519.Sign(priv, append([]byte(schema+"\n"), body...))
		obj["receipt_hash"] = hash
		obj["signer_key_id"] = signerID
		obj["signature"] = base64.StdEncoding.EncodeToString(sig)
		raw, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n'), hash
	}

	genesis := "sha256:" + strings.Repeat("0", 64)
	line0, hash0 := makeLine(0, genesis, idA, privA)
	line1, hash1 := makeLine(1, hash0, idB, privB)
	chain := append(append([]byte{}, line0...), line1...)
	ring := map[string]ed25519.PublicKey{idA: pubA, idB: pubB}

	res, err := VerifyWithExpectedHead(chain, ring, &Head{Count: 2, Hash: hash1})
	if err != nil {
		t.Fatalf("multi-signer key ring verification failed unexpectedly: %v", err)
	}
	if res.SignerChanges != 1 || res.SignerKeyID != idB {
		t.Fatalf("expected SignerChanges=1 and SignerKeyID=%s, got %+v", idB, res)
	}
	if _, err := VerifySingleSigner(chain, ring, &Head{Count: 2, Hash: hash1}); err == nil {
		t.Fatal("VerifySingleSigner accepted a chain that switched signers mid-chain (TG-AUD-080)")
	}
}

func TestRejectsSmallOrderEd25519PublicKeys(t *testing.T) {
	for i, base := range ed25519util.SmallOrderPoints() {
		for _, signBit := range []byte{0x00, 0x80} {
			pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
			copy(pub, base[:])
			pub[31] |= signBit

			if id, err := signingKeyID(pub); err == nil {
				t.Fatalf("small-order point %d (sign=%#x) produced key ID %s", i, signBit, id)
			}
			if _, err := VerifyChain(bytes.NewReader(nil), pub, nil); err == nil {
				t.Fatalf("VerifyChain accepted small-order point %d (sign=%#x)", i, signBit)
			}
			if _, err := Verify([]byte("{}\n"), map[string]ed25519.PublicKey{
				"0000000000000000000000000000000000000000000000000000000000000000": pub,
			}); err == nil {
				t.Fatalf("Verify accepted small-order point %d (sign=%#x)", i, signBit)
			}
		}
	}
}

func TestRejectsNonCanonicalEd25519PublicKeys(t *testing.T) {
	// Test y = p, y = p + 1, y = p + 2, and y = 2^255 - 1 with both sign bits.
	offsets := []byte{0xed, 0xee, 0xef, 0xff}
	for _, low := range offsets {
		for _, signBit := range []byte{0x00, 0x80} {
			pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
			fp := ed25519util.FieldPrime()
			copy(pub, fp[:])
			pub[0] = low
			pub[31] |= signBit

			if id, err := signingKeyID(pub); err == nil {
				t.Fatalf("non-canonical key (low=%#x, sign=%#x) produced key ID %s", low, signBit, id)
			}
			if _, err := VerifyChain(bytes.NewReader(nil), pub, nil); err == nil {
				t.Fatalf("VerifyChain accepted non-canonical key (low=%#x, sign=%#x)", low, signBit)
			}
			if _, err := Verify([]byte("{}\n"), map[string]ed25519.PublicKey{
				"0000000000000000000000000000000000000000000000000000000000000000": pub,
			}); err == nil {
				t.Fatalf("Verify accepted non-canonical key (low=%#x, sign=%#x)", low, signBit)
			}
		}
	}
}
