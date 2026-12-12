package dsse

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/ed25519util"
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
	got, ids, err := Verify(env, env.PayloadType, keys, 2)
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
		"payload newline":        {&Envelope{PayloadType: pt, Payload: "Ym9k\neQ==", Signatures: []Signature{good}}, 1},
		"payload cr":             {&Envelope{PayloadType: pt, Payload: "Ym9k\ryQ==", Signatures: []Signature{good}}, 1},
		"payload crlf":           {&Envelope{PayloadType: pt, Payload: "Ym9k\r\nyQ==", Signatures: []Signature{good}}, 1},
		"payloadtype over 256":   {&Envelope{PayloadType: strings.Repeat("t", MaxPayloadTypeLen+1), Payload: enc, Signatures: []Signature{good}}, 1},
		"payloadtype bad utf8":   {&Envelope{PayloadType: "application/\xff", Payload: enc, Signatures: []Signature{good}}, 1},
		"bad signature encoding": {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{{KeyID: "a", Sig: "%%%"}}}, 1},
		"signature newline":      {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{{KeyID: "a", Sig: good.Sig[:10] + "\n" + good.Sig[11:]}}}, 1},
		"signature cr":           {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{{KeyID: "a", Sig: good.Sig[:10] + "\r" + good.Sig[11:]}}}, 1},
		"short signature":        {&Envelope{PayloadType: pt, Payload: enc, Signatures: []Signature{{KeyID: "a", Sig: base64.StdEncoding.EncodeToString([]byte("short"))}}}, 1},
		"too many signatures":    {&Envelope{PayloadType: pt, Payload: enc, Signatures: many}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			payloadOut, _, err := Verify(tc.env, pt, keys, tc.min)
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
	_, ids, err := Verify(&env, env.PayloadType, ring, 2)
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

	for i, base := range ed25519util.SmallOrderPoints() {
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
			if _, _, err := Verify(env, env.PayloadType, ring, 1); !errors.Is(err, ErrInvalid) {
				t.Fatalf("small-order point %d (sign=%#x) was accepted: %v", i, signBit, err)
			}
		}
	}
}

func TestVerifyRejectsNonCanonicalEd25519PublicKeys(t *testing.T) {
	payload := []byte(`{"forged":true}`)
	const pt = "application/vnd.test+json"
	enc := base64.StdEncoding.EncodeToString(payload)

	var forgedSig [ed25519.SignatureSize]byte
	forgedSig[0] = 0x01
	encodedSig := base64.StdEncoding.EncodeToString(forgedSig[:])

	// Test y = p, y = p + 1, y = p + 2, and y = 2^255 - 1 with both sign bits.
	offsets := []byte{0xed, 0xee, 0xef, 0xff}
	for _, low := range offsets {
		for _, signBit := range []byte{0x00, 0x80} {
			pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
			fp := ed25519util.FieldPrime()
			copy(pub, fp[:])
			pub[0] = low
			pub[31] |= signBit

			if _, ok := canonicalEd25519Key(pub); ok {
				t.Fatalf("canonicalEd25519Key accepted non-canonical y (low=%#x, sign=%#x)", low, signBit)
			}

			env := &Envelope{
				PayloadType: pt,
				Payload:     enc,
				Signatures:  []Signature{{KeyID: "noncanon", Sig: encodedSig}},
			}
			ring := map[string]ed25519.PublicKey{"noncanon": pub}
			if _, _, err := Verify(env, env.PayloadType, ring, 1); !errors.Is(err, ErrInvalid) {
				t.Fatalf("non-canonical key (low=%#x, sign=%#x) was accepted: %v", low, signBit, err)
			}
		}
	}

	// Verify p - 2 is canonical when not small-order.
	var below [ed25519.PublicKeySize]byte
	fp2 := ed25519util.FieldPrime()
	copy(below[:], fp2[:])
	below[0] = 0xeb
	if !ed25519util.IsCanonical(below) {
		t.Fatal("p - 2 should satisfy IsCanonical")
	}

	// Ensure a valid canonical key works across Verify and VerifyWithPayloadType.
	pa, sa := newKey(t)
	validEnv := &Envelope{
		PayloadType: pt,
		Payload:     enc,
		Signatures:  []Signature{sign(t, pt, payload, "good", sa)},
	}
	if _, _, err := Verify(validEnv, validEnv.PayloadType, map[string]ed25519.PublicKey{"good": pa}, 1); err != nil {
		t.Fatalf("valid canonical key failed: %v", err)
	}
}

func TestVerifyWithPayloadType(t *testing.T) {
	pa, sa := newKey(t)
	keys := map[string]ed25519.PublicKey{"a": pa}
	payload := []byte(`{"grant":true}`)
	const expectedPT = "application/vnd.tatarus.grant+json"
	env := &Envelope{
		PayloadType: expectedPT,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{sign(t, expectedPT, payload, "a", sa)},
	}

	got, ids, err := VerifyWithPayloadType(env, expectedPT, keys, 1)
	if err != nil || string(got) != string(payload) || len(ids) != 1 || ids[0] != "a" {
		t.Fatalf("VerifyWithPayloadType failed: got=%q ids=%v err=%v", got, ids, err)
	}

	// Exactly 256-byte payloadType succeeds; 257 fails.
	pt256 := strings.Repeat("a", MaxPayloadTypeLen)
	env256 := &Envelope{
		PayloadType: pt256,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{sign(t, pt256, payload, "a", sa)},
	}
	if _, _, err := VerifyWithPayloadType(env256, pt256, keys, 1); err != nil {
		t.Fatalf("256-byte payloadType rejected: %v", err)
	}

	for name, badPT := range map[string]string{
		"wrong type":     "application/vnd.tatarus.revocation+json",
		"empty expected": "",
		"over 256 bytes": strings.Repeat("a", MaxPayloadTypeLen+1),
		"invalid utf-8":  "application/\xff",
	} {
		t.Run(name, func(t *testing.T) {
			out, _, err := VerifyWithPayloadType(env, badPT, keys, 1)
			if !errors.Is(err, ErrInvalid) || out != nil {
				t.Fatalf("%s: expected ErrInvalid without payload, got out=%q err=%v", name, out, err)
			}
		})
	}
}

func TestParseEnvelopeStrictJSON(t *testing.T) {
	pa, sa := newKey(t)
	payload := []byte(`{"ok":true}`)
	const pt = "application/vnd.tatarus.test+json"
	sig := sign(t, pt, payload, "a", sa)
	enc := base64.StdEncoding.EncodeToString(payload)

	validJSON := `{"payloadType":"` + pt + `","payload":"` + enc + `","signatures":[{"keyid":"a","sig":"` + sig.Sig + `"}]}`
	env, err := ParseEnvelope([]byte(validJSON))
	if err != nil {
		t.Fatalf("ParseEnvelope valid JSON failed: %v", err)
	}
	if _, _, err := VerifyWithPayloadType(env, pt, map[string]ed25519.PublicKey{"a": pa}, 1); err != nil {
		t.Fatalf("VerifyWithPayloadType after ParseEnvelope failed: %v", err)
	}

	invalidCases := map[string]struct {
		raw        []byte
		wantErrInv bool // encoding/json rejects syntax/trailing tokens before calling UnmarshalJSON
	}{
		"array shaped":              {[]byte(`["` + pt + `","` + enc + `",[]]`), true},
		"unknown top-level key":     {[]byte(`{"payloadType":"` + pt + `","payload":"` + enc + `","signatures":[],"extra":1}`), true},
		"unknown signature key":     {[]byte(`{"payloadType":"` + pt + `","payload":"` + enc + `","signatures":[{"keyid":"a","sig":"` + sig.Sig + `","alg":"ed25519"}]}`), true},
		"duplicate payloadType key": {[]byte(`{"payloadType":"other","payloadType":"` + pt + `","payload":"` + enc + `","signatures":[]}`), true},
		"duplicate sig key":         {[]byte(`{"payloadType":"` + pt + `","payload":"` + enc + `","signatures":[{"keyid":"a","sig":"bad","sig":"` + sig.Sig + `"}]}`), true},
		"case-folded field":         {[]byte(`{"payloadtype":"` + pt + `","payload":"` + enc + `","signatures":[]}`), true},
		"missing signatures":        {[]byte(`{"payloadType":"` + pt + `","payload":"` + enc + `"}`), true},
		"null signatures":           {[]byte(`{"payloadType":"` + pt + `","payload":"` + enc + `","signatures":null}`), true},
		"trailing token":            {[]byte(validJSON + `{}`), false},
		"lone surrogate":            {[]byte(`{"payloadType":"` + pt + `","payload":"` + enc + `","signatures":[{"keyid":"\ud800","sig":"` + sig.Sig + `"}]}`), true},
		"invalid utf8 byte":         {[]byte("{\"payloadType\":\"app\xff\",\"payload\":\"" + enc + "\",\"signatures\":[]}"), true},
		"payloadType over 256":      {[]byte(`{"payloadType":"` + strings.Repeat("x", MaxPayloadTypeLen+1) + `","payload":"` + enc + `","signatures":[]}`), true},
		"too many signatures":       {[]byte(`{"payloadType":"` + pt + `","payload":"` + enc + `","signatures":[` + strings.Repeat(`{"keyid":"a","sig":"`+sig.Sig+`"},`, MaxSignatures) + `{"keyid":"a","sig":"` + sig.Sig + `"}]}`), true},
	}
	for name, tc := range invalidCases {
		t.Run(name, func(t *testing.T) {
			if got, err := ParseEnvelope(tc.raw); !errors.Is(err, ErrInvalid) || got != nil {
				t.Fatalf("ParseEnvelope(%s): expected ErrInvalid, got %+v err=%v", name, got, err)
			}
			var unmarshaled Envelope
			err := json.Unmarshal(tc.raw, &unmarshaled)
			if err == nil {
				t.Fatalf("json.Unmarshal(%s): expected error, got nil", name)
			}
			if tc.wantErrInv && !errors.Is(err, ErrInvalid) {
				t.Fatalf("json.Unmarshal(%s): expected ErrInvalid, got %v", name, err)
			}
		})
	}
}
