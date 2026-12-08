package trust

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

func signEd25519(payloadType string, payload []byte, keyID string, priv ed25519.PrivateKey) Signature {
	return Signature{
		KeyID: keyID,
		Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, PAE(payloadType, payload))),
	}
}

func signES256(t *testing.T, payloadType string, payload []byte, keyID string, priv *ecdsa.PrivateKey) Signature {
	t.Helper()
	sum := sha256.Sum256(PAE(payloadType, payload))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	var raw [64]byte
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return Signature{
		KeyID: keyID,
		Sig:   base64.StdEncoding.EncodeToString(raw[:]),
	}
}

func TestEd25519CanonicalAndSmallOrderRejection(t *testing.T) {
	// 1. All 7 masked small-order points with both sign bits (14 encodings) fail with ErrWeakKey.
	for i, base := range SmallOrderEd25519Keys() {
		for _, signBit := range []byte{0x00, 0x80} {
			pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
			copy(pub, base[:])
			pub[31] |= signBit
			if err := ValidateEd25519PublicKey(pub); !errors.Is(err, ErrWeakKey) {
				t.Fatalf("small-order entry %d sign=%#x: got %v, want ErrWeakKey", i, signBit, err)
			}
		}
	}

	// 2. Non-canonical y >= 2^255 - 19 encodings (not in small-order table) fail with ErrNonCanonicalKey.
	for _, y0 := range []byte{0xef, 0xf0, 0xfe, 0xff} {
		for _, signBit := range []byte{0x00, 0x80} {
			pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
			for i := 0; i < 31; i++ {
				pub[i] = 0xff
			}
			pub[0] = y0
			pub[31] = 0x7f | signBit
			if err := ValidateEd25519PublicKey(pub); !errors.Is(err, ErrNonCanonicalKey) {
				t.Fatalf("non-canonical y0=%#x sign=%#x: got %v, want ErrNonCanonicalKey", y0, signBit, err)
			}
		}
	}

	// 3. Genuine generated Ed25519 key passes.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateEd25519PublicKey(pub); err != nil {
		t.Fatalf("valid Ed25519 key rejected: %v", err)
	}
}

func TestDecodeStrictBase64RejectsCRLFAndNonCanonical(t *testing.T) {
	good := base64.StdEncoding.EncodeToString([]byte("hello world"))
	got, err := DecodeStrictBase64(good)
	if err != nil || string(got) != "hello world" {
		t.Fatalf("valid base64 failed: got=%q err=%v", got, err)
	}
	for _, bad := range []string{
		good[:4] + "\n" + good[4:],
		good[:4] + "\r\n" + good[4:],
		"Ym9keR==", // non-zero trailing pad bits
		"not-valid!!!",
	} {
		if _, err := DecodeStrictBase64(bad); !errors.Is(err, ErrInvalidBase64) {
			t.Fatalf("DecodeStrictBase64(%q) = %v, want ErrInvalidBase64", bad, err)
		}
	}
}

func TestTrustRootsVerifyDSSE_MixedAlgorithmsQuorumDedupeExpiryAndPayloadType(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	edPub1, edPriv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub2, edPriv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	roots := NewTrustRoots()
	if err := roots.AddKey(TrustedKey{
		KeyID: "alice-ed", PersonID: "Alice@Corp.Example", Role: RoleRegistryReviewer,
		Algorithm: AlgEd25519, Ed25519: edPub1, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	// Same person (different ASCII case) holding a second distinct key — must count once!
	if err := roots.AddKey(TrustedKey{
		KeyID: "alice-ed-2", PersonID: "alice@corp.example", Role: RoleRegistryReviewer,
		Algorithm: AlgEd25519, Ed25519: edPub2, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	// Aliasing an already-registered physical public key under another KeyID/PersonID
	// must be refused at registration time so reordered signatures can never spoof
	// identities or inflate a 2-person quorum.
	if err := roots.AddKey(TrustedKey{
		KeyID: "spoof-alias", PersonID: "mallory@corp.example", Role: RoleRegistryReviewer,
		Algorithm: AlgEd25519, Ed25519: edPub1, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("duplicate physical public key alias accepted: got %v, want ErrInvalidKey", err)
	}
	// Dual-algorithm key struct and unknown role must be rejected.
	if err := roots.AddKey(TrustedKey{
		KeyID: "dual-alg", PersonID: "dan@corp.example", Role: RoleRegistryReviewer,
		Algorithm: AlgEd25519, Ed25519: edPub2, ECDSA: &ecPriv.PublicKey,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("dual-algorithm key accepted: got %v, want ErrInvalidKey", err)
	}
	if err := roots.AddKey(TrustedKey{
		KeyID: "bad-role", PersonID: "dan@corp.example", Role: Role("custom_role"),
		Algorithm: AlgES256, ECDSA: &ecPriv.PublicKey,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("unknown role accepted: got %v, want ErrInvalidKey", err)
	}
	// Genuine second reviewer using ES256 (P-256).
	if err := roots.AddKey(TrustedKey{
		KeyID: "bob-es256", PersonID: "Bob@Corp.Example", Role: RoleRegistryReviewer,
		Algorithm: AlgES256, ECDSA: &ecPriv.PublicKey, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	// Duplicate ES256 physical key must also be rejected.
	if err := roots.AddKey(TrustedKey{
		KeyID: "bob-es256-dup", PersonID: "eve@corp.example", Role: RoleRegistryReviewer,
		Algorithm: AlgES256, ECDSA: &ecPriv.PublicKey, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("duplicate ES256 public key accepted: got %v, want ErrInvalidKey", err)
	}
	// Wrong-role key must never count toward RegistryReviewer quorum.
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := roots.AddKey(TrustedKey{
		KeyID: "carol-policy", PersonID: "carol@corp.example", Role: RolePolicySigner,
		Algorithm: AlgEd25519, Ed25519: otherPub, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	const pt = "application/vnd.tatarusgate.registry.v1+json"
	payload := []byte(`{"version":1,"backends":["payments"]}`)
	encPayload := base64.StdEncoding.EncodeToString(payload)

	// 1. Alice signing with both her keys + rejected alias + wrong-role Carol still counts as 1 reviewer.
	selfSigned := &Envelope{
		PayloadType: pt,
		Payload:     encPayload,
		Signatures: []Signature{
			signEd25519(pt, payload, "spoof-alias", edPriv1),
			signEd25519(pt, payload, "alice-ed", edPriv1),
			signEd25519(pt, payload, "alice-ed-2", edPriv2),
			signEd25519(pt, payload, "carol-policy", otherPriv),
		},
	}
	if _, _, err := roots.VerifyDSSE(selfSigned, pt, RoleRegistryReviewer, 2, now); !errors.Is(err, ErrInsufficientQuorum) {
		t.Fatalf("self-review / key-alias / wrong-role inflated quorum: got %v, want ErrInsufficientQuorum", err)
	}

	// 2. Alice (Ed25519) + Bob (ES256) satisfies 2-reviewer quorum.
	validEnv := &Envelope{
		PayloadType: pt,
		Payload:     encPayload,
		Signatures: []Signature{
			signEd25519(pt, payload, "alice-ed", edPriv1),
			signES256(t, pt, payload, "bob-es256", ecPriv),
		},
	}
	gotPayload, reviewers, err := roots.VerifyDSSE(validEnv, pt, RoleRegistryReviewer, 2, now)
	if err != nil {
		t.Fatalf("valid mixed-algorithm quorum rejected: %v", err)
	}
	if string(gotPayload) != string(payload) || len(reviewers) != 2 || reviewers[0] != "alice@corp.example" || reviewers[1] != "bob@corp.example" {
		t.Fatalf("unexpected verification result: payload=%q reviewers=%v", gotPayload, reviewers)
	}

	// 3. PayloadType mismatch fails closed with ErrPayloadTypeMismatch without echoing untrusted payloadType.
	if _, _, err := roots.VerifyDSSE(validEnv, "application/vnd.other+json", RoleRegistryReviewer, 2, now); !errors.Is(err, ErrPayloadTypeMismatch) {
		t.Fatalf("payloadType mismatch: got %v, want ErrPayloadTypeMismatch", err)
	} else if strings.Contains(err.Error(), pt) {
		t.Fatalf("payloadType mismatch error echoed untrusted envelope payloadType: %v", err)
	}

	// 4. NotBefore and NotAfter boundaries fail closed.
	if _, _, err := roots.VerifyDSSE(validEnv, pt, RoleRegistryReviewer, 2, now.Add(-time.Hour-time.Second)); !errors.Is(err, ErrInsufficientQuorum) {
		t.Fatalf("not-yet-valid keys accepted: got %v, want ErrInsufficientQuorum", err)
	}
	if _, _, err := roots.VerifyDSSE(validEnv, pt, RoleRegistryReviewer, 2, now.Add(-time.Hour)); err != nil {
		t.Fatalf("keys at exact NotBefore rejected: %v", err)
	}
	if _, _, err := roots.VerifyDSSE(validEnv, pt, RoleRegistryReviewer, 2, now.Add(time.Hour)); !errors.Is(err, ErrInsufficientQuorum) {
		t.Fatalf("expired keys accepted: got %v, want ErrInsufficientQuorum", err)
	}

	// 5. Bounds checks: oversized signature list and invalid minDistinctPersons fail closed.
	tooManySigs := &Envelope{PayloadType: pt, Payload: encPayload, Signatures: make([]Signature, MaxSignatures+1)}
	if _, _, err := roots.VerifyDSSE(tooManySigs, pt, RoleRegistryReviewer, 1, now); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("oversized signatures accepted: got %v, want ErrInvalidEnvelope", err)
	}
	if _, _, err := roots.VerifyDSSE(validEnv, pt, RoleRegistryReviewer, 0, now); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("minDistinctPersons=0 accepted: got %v, want ErrInvalidEnvelope", err)
	}
}

func TestParseEnvelopeStrictAndP256NegativesAndConcurrency(t *testing.T) {
	// Strict JSON envelope parsing rejects duplicate keys, unknown fields, lone surrogates,
	// unescaped control chars, trailing tokens, and oversized payloadType.
	for _, raw := range []string{
		`{"payloadType":"a","payloadType":"b","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`,
		`{"payloadType":"a","payload":"e30=","signatures":[{"keyid":"k","keyid":"k2","sig":"AA=="}]}`,
		`{"payloadType":"a","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}],"extra":1}`,
		`{"payloadType":"a","payload":"e30=","signatures":[]}`,
		`{"payloadType":"a\uD800","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`,
		`{"payloadType":"a\uDC00","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`,
		"{\"payloadType\":\"a\x01\",\"payload\":\"e30=\",\"signatures\":[{\"keyid\":\"k\",\"sig\":\"AA==\"}]}",
		`{"payloadType":"a","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]} trailing`,
		fmt.Sprintf(`{"payloadType":"%s","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`, strings.Repeat("a", MaxPayloadTypeLen+1)),
	} {
		if _, err := ParseEnvelope([]byte(raw)); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("ParseEnvelope(%q) = %v, want ErrInvalidEnvelope", raw, err)
		}
		var env Envelope
		if err := json.Unmarshal([]byte(raw), &env); err == nil {
			t.Fatalf("json.Unmarshal(%q) unexpectedly succeeded", raw)
		} else if !strings.HasSuffix(raw, "trailing") && !strings.Contains(raw, "\x01") && !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("json.Unmarshal(%q) = %v, want ErrInvalidEnvelope", raw, err)
		}
	}
	parsed, err := ParseEnvelope([]byte(`{"payloadType":"application\/vnd.test+json","payload":"e30=","signatures":[{"keyid":"k\u0031","sig":"AA=="}]}`))
	if err != nil || parsed.PayloadType != "application/vnd.test+json" || len(parsed.Signatures) != 1 || parsed.Signatures[0].KeyID != "k1" {
		t.Fatalf("ParseEnvelope valid escaped envelope failed: parsed=%+v err=%v", parsed, err)
	}

	// P-256 boundary checks: off-curve point, negative coord, r=0, s=0, r=N, s=N.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateP256PublicKey(&ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(2)}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("off-curve P-256 point accepted: %v", err)
	}
	if _, err := ValidateP256PublicKey(&ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(-1), Y: big.NewInt(1)}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("negative P-256 coord accepted: %v", err)
	}
	n := elliptic.P256().Params().N
	var zeroSig [64]byte
	if VerifyP256Fixed(&ecPriv.PublicKey, []byte("msg"), zeroSig[:]) {
		t.Fatal("VerifyP256Fixed accepted r=0, s=0")
	}
	var nSig [64]byte
	n.FillBytes(nSig[:32])
	n.FillBytes(nSig[32:])
	if VerifyP256Fixed(&ecPriv.PublicKey, []byte("msg"), nSig[:]) {
		t.Fatal("VerifyP256Fixed accepted r=N, s=N")
	}

	// Concurrent AddKey and VerifyDSSE must be race-free under -race.
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	pub0, priv0, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	roots := NewTrustRoots()
	if err := roots.AddKey(TrustedKey{
		KeyID: "seed", PersonID: "seed@corp.example", Role: RoleRegistryReviewer,
		Algorithm: AlgEd25519, Ed25519: pub0, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	const pt = "application/vnd.tatarusgate.registry.v1+json"
	payload := []byte(`{"version":1}`)
	env := &Envelope{
		PayloadType: pt,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{signEd25519(pt, payload, "seed", priv0)},
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				pub, _, genErr := ed25519.GenerateKey(rand.Reader)
				if genErr != nil {
					t.Errorf("GenerateKey: %v", genErr)
					return
				}
				_ = roots.AddKey(TrustedKey{
					KeyID: fmt.Sprintf("w%d-k%d", worker, j), PersonID: fmt.Sprintf("u%d-%d@corp.example", worker, j),
					Role: RoleRegistryReviewer, Algorithm: AlgEd25519, Ed25519: pub,
					NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				})
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, _, verifyErr := roots.VerifyDSSE(env, pt, RoleRegistryReviewer, 1, now); verifyErr != nil {
					t.Errorf("VerifyDSSE concurrent error: %v", verifyErr)
					return
				}
			}
		}()
	}
	wg.Wait()
}
