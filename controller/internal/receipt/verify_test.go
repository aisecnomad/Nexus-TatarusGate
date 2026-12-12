package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/receipts"
)

var referenceHead = Head{
	Count: 7,
	Hash:  "sha256:b797e7d95341f85cd91554b4a956c2cc271fa8fb581948ba6623f2c867ee3588",
}

func referenceExport(t *testing.T) ([]byte, ed25519.PublicKey) {
	t.Helper()
	root := filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "reference-receipts")
	raw, err := os.ReadFile(filepath.Join(root, "reference-receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := os.ReadFile(filepath.Join(root, "reference-audit.pub.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, remainder := pem.Decode(keyBytes)
	if block == nil || block.Type != "PUBLIC KEY" || len(remainder) != 0 {
		t.Fatal("fixture key is not a single PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		t.Fatal("fixture key is not Ed25519")
	}
	return raw, key
}

func TestVerifiesReferenceGatewayExport(t *testing.T) {
	raw, key := referenceExport(t)
	head, err := VerifyChain(bytes.NewReader(raw), key, &referenceHead)
	if err != nil || head != referenceHead {
		t.Fatalf("head = %+v, error = %v", head, err)
	}
}

func TestStreamingAndKeyRingAgreeOnGatewayExport(t *testing.T) {
	raw, key := referenceExport(t)
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	id := sha256.Sum256(der)
	ring := map[string]ed25519.PublicKey{hex.EncodeToString(id[:]): key}
	result, err := receipts.Verify(raw, ring, receipts.ExpectedHead{Count: referenceHead.Count, LastHash: referenceHead.Hash})
	if err != nil {
		t.Fatal(err)
	}
	head, err := VerifyChain(iotest.OneByteReader(bytes.NewReader(raw)), key, &referenceHead)
	if err != nil || result.Count != head.Count || result.LastHash != head.Hash || len(result.SignerSpans) != 1 {
		t.Fatalf("key ring %+v, streaming head %+v, error %v", result, head, err)
	}
	unavailable := errors.New("export interrupted")
	stream := io.MultiReader(bytes.NewReader(raw), iotest.ErrReader(unavailable))
	blank := append(append([]byte{}, raw...), '\n')
	if _, err := receipts.Verify(blank, ring, receipts.ExpectedHead{Count: referenceHead.Count, LastHash: referenceHead.Hash}); err == nil {
		t.Fatal("blank line was accepted")
	}
	short := receipts.ExpectedHead{Count: referenceHead.Count - 1, LastHash: referenceHead.Hash}
	if _, err := receipts.Verify(raw, ring, short); err == nil {
		t.Fatal("a shorter expected head was accepted")
	}
	if head, err := VerifyChain(stream, key, nil); head != (Head{}) || !errors.Is(err, unavailable) {
		t.Fatalf("incomplete stream returned %+v, %v", head, err)
	}
	encodedSpace := append([]byte("\u00a0\n"), raw...)
	if _, err := receipts.Verify(encodedSpace, ring, receipts.ExpectedHead{Count: referenceHead.Count, LastHash: referenceHead.Hash}); err == nil {
		t.Fatal("key-ring verifier accepted a non-JSON Unicode separator")
	}
	if _, err := VerifyChain(bytes.NewReader(encodedSpace), key, nil); err == nil {
		t.Fatal("streaming verifier accepted a non-JSON Unicode separator")
	}
}

func TestRefusesInvalidReceiptEvidence(t *testing.T) {
	raw, key := referenceExport(t)
	end := bytes.LastIndexByte(raw[:len(raw)-1], '\n') + 1
	cases := map[string][]byte{
		"empty":           nil,
		"torn tail":       raw[:len(raw)-1],
		"truncated chain": raw[:end],
		"duplicate key":   append([]byte(`{"seq":0,`), raw[1:]...),
		"changed body":    bytes.Replace(raw, []byte(`"reason":"token_mint"`), []byte(`"reason":"edited"`), 1),
		"missing signature": rewriteFirst(t, raw, func(fields map[string]any) {
			fields["signature"] = nil
		}),
		"unknown field": rewriteFirst(t, raw, func(fields map[string]any) {
			delete(fields, "tenant")
			fields["unknown"] = nil
		}),
		"oversized line": bytes.Repeat([]byte(" "), receipts.MaxLineBytes+1),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if head, err := VerifyChain(bytes.NewReader(input), key, &referenceHead); err == nil || head != (Head{}) {
				t.Fatalf("invalid evidence returned head %+v and error %v", head, err)
			}
		})
	}
}

func TestRefusesAReceiptFromAnotherSigner(t *testing.T) {
	raw, _ := referenceExport(t)
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyChain(bytes.NewReader(raw), other, nil); err == nil {
		t.Fatal("accepted receipts from an unpinned signer")
	}
}

func rewriteFirst(t *testing.T, raw []byte, edit func(map[string]any)) []byte {
	t.Helper()
	first, rest, ok := bytes.Cut(raw, []byte{'\n'})
	if !ok {
		t.Fatal("fixture has no first line")
	}
	var fields map[string]any
	if err := json.Unmarshal(first, &fields); err != nil {
		t.Fatal(err)
	}
	edit(fields)
	encoded, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return append(append(encoded, '\n'), rest...)
}
