package dsse

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
)

// sign is test-only: production Go code never signs.
func sign(t *testing.T, payloadType string, payload []byte, keyID string, priv ed25519.PrivateKey) Signature {
	t.Helper()
	return Signature{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, PAE(payloadType, payload)))}
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestPAEMatchesSpecificationExample(t *testing.T) {
	// Example from the DSSE v1 protocol document.
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Fatalf("PAE = %q, want %q", got, want)
	}
}

func TestVerifyAcceptsTwoDistinctSigners(t *testing.T) {
	pa, sa := newKey(t)
	pb, sb := newKey(t)
	keys := map[string]ed25519.PublicKey{"a": pa, "b": pb}
	payload := []byte(`{"k":1}`)
	env := &Envelope{
		PayloadType: "application/vnd.test+json",
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []Signature{
			sign(t, "application/vnd.test+json", payload, "b", sb),
			sign(t, "application/vnd.test+json", payload, "a", sa),
		},
	}
	got, ids, err := Verify(env, keys, 2)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if string(got) != string(payload) || len(ids) != 2 || ids[0] != "a" || ids[1] != "b" {
		t.Fatalf("got payload %q ids %v", got, ids)
	}
}

func TestVerifyRefusals(t *testing.T) {
	pa, sa := newKey(t)
	_, sx := newKey(t)
	keys := map[string]ed25519.PublicKey{"a": pa, "short": pa[:16]}
	payload := []byte("body")
	const pt = "application/vnd.test+json"
	good := sign(t, pt, payload, "a", sa)
	enc := base64.StdEncoding.EncodeToString(payload)

	many := make([]Signature, MaxSignatures+1)
	for i := range many {
		many[i] = good
	}
	cases := map[string]struct {
		env *Envelope
		min int
	}{
		"nil envelope":           {nil, 1},
		"zero minSigners":        {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{good}}, 0},
		"negative minSigners":    {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{good}}, -1},
		"no signatures":          {&Envelope{PayloadType: pt, Payload: enc}, 1},
		"empty payload type":     {&Envelope{Payload: enc, Signatures: []Signature{good}}, 1},
		"payload type swapped":   {&Envelope{PayloadType: "application/other", Payload: enc, Signatures: []Signature{good}}, 1},
		"payload tampered":       {&Envelope{PayloadType: pt, Payload: base64.StdEncoding.EncodeToString([]byte("bodx")), Signatures: []Signature{good}}, 1},
		"unknown key id":         {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{sign(t, pt, payload, "nobody", sa)}}, 1},
		"wrong key for id":       {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{sign(t, pt, payload, "a", sx)}}, 1},
		"trusted key too short":  {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{sign(t, pt, payload, "short", sa)}}, 1},
		"duplicate counts once":  {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{good, good}}, 2},
		"malformed base64":       {&Envelope{PayloadType: pt, Payload: "!!!", Signatures: []Signature{good}}, 1},
		"non-canonical base64":   {&Envelope{PayloadType: pt, Payload: "Ym9keR==", Signatures: []Signature{good}}, 1},
		"bad signature encoding": {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{{KeyID: "a", Sig: "%%%"}}}, 1},
		"short signature":        {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{{KeyID: "a", Sig: base64.StdEncoding.EncodeToString([]byte("short"))}}}, 1},
		"too many signatures":    {&Envelope{PayloadType: pt, Payload: enc, Signatures: many}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			payloadOut, _, err := Verify(tc.env, keys, tc.min)
			if err == nil {
				t.Fatalf("accepted; payload %q", payloadOut)
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error %v does not wrap ErrInvalid", err)
			}
			if payloadOut != nil {
				t.Fatal("a refusal must not return a payload")
			}
		})
	}
}

func TestThresholdCountsIndependentKeysAcrossAliases(t *testing.T) {
	key, private := newKey(t)
	data := []byte("fixture")
	env := Envelope{PayloadType: "application/json", Payload: base64.StdEncoding.EncodeToString(data)}
	for _, alias := range []string{"old", "current"} {
		env.Signatures = append(env.Signatures, sign(t, env.PayloadType, data, alias, private))
	}
	ring := map[string]ed25519.PublicKey{"old": key, "current": key}
	_, ids, err := Verify(&env, ring, 2)
	if err == nil || len(ids) != 1 || ids[0] != "current" {
		t.Fatalf("unexpected threshold result: ids=%v err=%v", ids, err)
	}
}

func TestVerifyRejectsSmallOrderEd25519PublicKeys(t *testing.T) {
	payload := []byte(`{"forged":true}`)
	const pt = "application/vnd.test+json"
	enc := base64.StdEncoding.EncodeToString(payload)
	// Universal forgery signature (R = identity point [0x01, 0...], S = 0).
	var forgedSig [ed25519.SignatureSize]byte
	forgedSig[0] = 0x01
	encodedSig := base64.StdEncoding.EncodeToString(forgedSig[:])

	for i, base := range smallOrderEd25519 {
		for _, signBit := range []byte{0x00, 0x80} {
			pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
			copy(pub, base[:])
			pub[31] |= signBit

			env := &Envelope{
				PayloadType: pt,
				Payload:     enc,
				Signatures:  []Signature{{KeyID: "weak", Sig: encodedSig}},
			}
			ring := map[string]ed25519.PublicKey{"weak": pub}
			if _, _, err := Verify(env, ring, 1); !errors.Is(err, ErrInvalid) {
				t.Fatalf("small-order point %d (sign=%#x) was accepted: %v", i, signBit, err)
			}
		}
	}
}
