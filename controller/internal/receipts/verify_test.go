package receipts

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/ed25519util"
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
	head := ExpectedHead{Count: expected.Count, LastHash: expected.LastHash}
	wantRes := Result{
		Count:      expected.Count,
		LastHash:   expected.LastHash,
		MerkleRoot: expected.MerkleRoot,
	}
	got, err := Verify(data, keys, head)
	if err != nil || got.Count != wantRes.Count || got.LastHash != wantRes.LastHash || got.MerkleRoot != wantRes.MerkleRoot {
		t.Fatalf("fixture: %+v, %v", got, err)
	}
	if len(got.SignerSpans) != 1 || got.SignerSpans[0].KeyID != expected.KeyID || got.SignerSpans[0].From != 0 || got.SignerSpans[0].To != expected.Count {
		t.Fatalf("signer spans: %+v", got.SignerSpans)
	}
	if gotExp, err := VerifyExpected(data, keys, &wantRes); err != nil || gotExp.MerkleRoot != wantRes.MerkleRoot || gotExp.Count != wantRes.Count {
		t.Fatalf("VerifyExpected: %+v, %v", gotExp, err)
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
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(altered, keys, head); err == nil {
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
	if _, err := Verify(append(append(line, '\n'), remaining...), keys, head); err == nil {
		t.Fatal("changed signature accepted")
	}
	if _, err := Verify(data, nil, head); err == nil {
		t.Fatal("missing trust anchor accepted")
	}
	if _, err := Verify(data, map[string]ed25519.PublicKey{expected.KeyID: make(ed25519.PublicKey, ed25519.PublicKeySize)}, head); err == nil {
		t.Fatal("mismatched trust anchor accepted")
	}

	// Suffix truncation detection via VerifyExpected and VerifyChain.
	lastNL := bytes.LastIndexByte(data[:len(data)-1], '\n')
	truncated := data[:lastNL+1]
	if _, err := VerifyExpected(truncated, keys, &wantRes); err == nil {
		t.Fatal("VerifyExpected accepted suffix-truncated chain")
	}
	wantHead := Head{Count: expected.Count, Hash: expected.LastHash}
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
			}, ExpectedHead{Count: 1, LastHash: "sha256:0000000000000000000000000000000000000000000000000000000000000000"}); err == nil {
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
			}, ExpectedHead{Count: 1, LastHash: "sha256:0000000000000000000000000000000000000000000000000000000000000000"}); err == nil {
				t.Fatalf("Verify accepted non-canonical key (low=%#x, sign=%#x)", low, signBit)
			}
		}
	}
}

func TestValidFieldRejectsNegativeAndNegativeZeroSerials(t *testing.T) {
	for _, field := range []string{"trust_serial", "snapshot_serial"} {
		for _, bad := range []string{"-1", "-0", "-9007199254740991", "1.5"} {
			if validField(field, json.Number(bad)) {
				t.Fatalf("validField(%q, %q) unexpectedly returned true", field, bad)
			}
		}
		for _, good := range []string{"0", "1", "42", "9007199254740991"} {
			if !validField(field, json.Number(good)) {
				t.Fatalf("validField(%q, %q) unexpectedly returned false", field, good)
			}
		}
	}
}
