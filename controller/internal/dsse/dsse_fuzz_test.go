package dsse

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzEnvelope parses arbitrary bytes as a DSSE envelope and verifies the
// result against a fixed trust ring, checking both against references written
// here: canonical base64 by decoding and re-encoding, PAE spelled out with
// strconv, a key screen of its own (see referenceKey), and one crypto/ed25519
// check per signature entry. Run it from controller/ with
//
//	go test ./internal/dsse -run '^$' -fuzz=FuzzEnvelope -fuzztime=90s
//
// It asserts that
//   - a refusal is always ErrInvalid, without an envelope or a payload;
//   - ParseEnvelope and encoding/json (through UnmarshalJSON) agree, and an
//     accepted envelope re-serialises to one that parses back the same;
//   - Verify accepts exactly when the reference finds the envelope well formed
//     and at least minSigners distinct canonical keys with a valid signature,
//     and then returns the reference payload and exactly minSigners sorted key
//     IDs, each backed by a valid signature and no two naming the same key;
//   - VerifyWithPayloadType agrees with Verify when the type matches and
//     refuses when it does not, and an accepted envelope is refused once its
//     payload or its payload type is changed;
//   - Verify, given envelopes that only a lenient decoder accepts, still agrees
//     with the reference, so verification never relies on the parser's checks.
//
// The seed corpus mirrors the cases in dsse_test.go.
func FuzzEnvelope(f *testing.F) {
	keys := newFuzzKeys()
	// The ring's bad entries must be ones the reference refuses and that a
	// forged signature (R = identity, S = 0) verifies under, or the seeds
	// that use them would not test the key screen in Verify.
	forged := make([]byte, ed25519.SignatureSize)
	forged[0] = 0x01
	for id, pub := range keys.ring {
		_, usable := referenceKey(pub)
		if usable != (id == "a" || id == "b" || id == "old" || id == "current") {
			f.Fatalf("the reference screens ring entry %q as usable=%v", id, usable)
		}
		if (id == "weak" || id == "weak-signed" || id == "noncanon") &&
			!ed25519.Verify(pub, []byte("any message"), forged) {
			f.Fatalf("a forged signature does not verify under ring entry %q", id)
		}
	}
	for _, seed := range fuzzSeeds(keys) {
		if seed.accept {
			// The seeds that should verify must, or the fixture is broken and
			// the fuzzer would never reach the accepting path.
			env, err := ParseEnvelope(seed.raw)
			if err == nil {
				_, _, err = Verify(env, keys.ring, int(seed.threshold%5)-1)
			}
			if err != nil {
				f.Fatalf("seed %s is refused: %v", seed.raw, err)
			}
		}
		f.Add(seed.raw, seed.threshold)
	}
	f.Fuzz(func(t *testing.T, raw []byte, threshold uint8) {
		// -1 and 0 are refused outright; 1 to 3 need that many distinct keys.
		minSigners := int(threshold%5) - 1
		env, err := ParseEnvelope(raw)
		checkParse(t, raw, env, err)
		if err == nil {
			checkVerify(t, keys, env, minSigners)
		}
		var loose struct {
			PayloadType string      `json:"payloadType"`
			Payload     string      `json:"payload"`
			Signatures  []Signature `json:"signatures"`
		}
		if json.Unmarshal(raw, &loose) == nil {
			checkVerify(t, keys, &Envelope{
				PayloadType: loose.PayloadType,
				Payload:     loose.Payload,
				Signatures:  loose.Signatures,
			}, minSigners)
		}
	})
}

// fuzzKeys is FuzzEnvelope's trust ring: three signers, one of them under two
// aliases, and entries that must never count: a short key, points of small
// order and a non-canonical encoding. crypto/ed25519 accepts all of the last
// three, and the signature R = identity, S = 0 verifies under "weak",
// "weak-signed" and "noncanon" for every message and under "order8" for one
// in eight, so only a key screen keeps them out. The keys are derived from
// fixed seeds so that a corpus entry means the same thing in every run.
type fuzzKeys struct {
	a, b, c ed25519.PrivateKey
	ring    map[string]ed25519.PublicKey
}

func newFuzzKeys() fuzzKeys {
	derive := func(label string) ed25519.PrivateKey {
		seed := sha256.Sum256([]byte("tatarus dsse fuzz key " + label))
		return ed25519.NewKeyFromSeed(seed[:])
	}
	public := func(private ed25519.PrivateKey) ed25519.PublicKey {
		pub, ok := private.Public().(ed25519.PublicKey)
		if !ok {
			panic("ed25519 private key without an ed25519 public key")
		}
		return pub
	}
	encoded := func(hexKey string) ed25519.PublicKey {
		key, err := hex.DecodeString(hexKey)
		if err != nil || len(key) != ed25519.PublicKeySize {
			panic("bad key in the fuzz ring: " + hexKey)
		}
		return key
	}
	k := fuzzKeys{a: derive("a"), b: derive("b"), c: derive("c")}
	weakSigned := encoded(smallOrderEncodings[1])
	weakSigned[ed25519.PublicKeySize-1] |= 0x80 // the identity with x's sign bit set
	k.ring = map[string]ed25519.PublicKey{
		"a":           public(k.a),
		"b":           public(k.b),
		"old":         public(k.c),
		"current":     public(k.c),
		"short":       public(k.a)[:16],
		"weak":        encoded(smallOrderEncodings[1]), // the identity
		"weak-signed": weakSigned,
		"order8":      encoded(smallOrderEncodings[2]),
		"noncanon":    encoded(smallOrderEncodings[6]), // y = p+1, which decodes to the identity
	}
	return k
}

// smallOrderEncodings are the encodings, with the sign bit cleared, of the
// eight edwards25519 points of small order (y = 0, y = 1, y = p-1 and the
// two y-coordinates of order 8) and the two non-canonical spellings y = p and
// y = p+1, which decode to y = 0 and y = 1. The list is libsodium's
// blocklist in ge25519_has_small_order
// (src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c), which also
// compares with the sign bit cleared; see also Chalkias, Garillot and
// Nikolaenko, "Taming the many EdDSAs" (SSR 2020). It is written out here,
// not taken from ed25519util, so that the reference does not share the key
// screen it checks.
var smallOrderEncodings = [...]string{
	"0000000000000000000000000000000000000000000000000000000000000000", // y = 0, order 4
	"0100000000000000000000000000000000000000000000000000000000000000", // y = 1, the identity
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p-1, order 2
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p, non-canonical 0
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p+1, non-canonical 1
}

// edwardsPrime is p = 2^255 - 19, the order of the field edwards25519 is over.
var edwardsPrime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// referenceKey is the reference's own key screen. A ring entry counts only if
// it is 32 bytes long, its y-coordinate (the encoding with the sign bit
// cleared, read little-endian) is below p, which is the canonical encoding
// RFC 8032 section 5.1.3 requires, and it is not in smallOrderEncodings. The
// key is returned whole, as the identity of the signer.
func referenceKey(pub ed25519.PublicKey) ([ed25519.PublicKeySize]byte, bool) {
	var key [ed25519.PublicKeySize]byte
	if len(pub) != ed25519.PublicKeySize {
		return key, false
	}
	copy(key[:], pub)
	y := key
	y[ed25519.PublicKeySize-1] &= 0x7f
	bigEndian := make([]byte, ed25519.PublicKeySize)
	for i, b := range y {
		bigEndian[ed25519.PublicKeySize-1-i] = b
	}
	if new(big.Int).SetBytes(bigEndian).Cmp(edwardsPrime) >= 0 {
		return key, false
	}
	for _, weak := range smallOrderEncodings {
		if hex.EncodeToString(y[:]) == weak {
			return key, false
		}
	}
	return key, true
}

func referencePAE(payloadType string, payload []byte) []byte {
	return []byte("DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " +
		strconv.Itoa(len(payload)) + " " + string(payload))
}

// referenceBase64 accepts only the one spelling standard base64 gives the
// decoded bytes, which also rules out line breaks and non-zero padding bits.
func referenceBase64(encoded string) ([]byte, bool) {
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	return decoded, err == nil && base64.StdEncoding.EncodeToString(decoded) == encoded
}

func fuzzSign(private ed25519.PrivateKey, payloadType string, payload []byte, keyID string) Signature {
	sig := ed25519.Sign(private, referencePAE(payloadType, payload))
	return Signature{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}
}

type fuzzSeed struct {
	raw       []byte
	threshold uint8
	accept    bool
}

// Thresholds for f.Add: minSigners = threshold%5 - 1.
const (
	seedNegative uint8 = 0
	seedZero     uint8 = 1
	seedOne      uint8 = 2
	seedTwo      uint8 = 3
	seedThree    uint8 = 4
)

func fuzzSeeds(k fuzzKeys) []fuzzSeed {
	marshal := func(env *Envelope) []byte {
		raw, err := json.Marshal(env)
		if err != nil {
			panic(err)
		}
		return raw
	}
	var seeds []fuzzSeed
	add := func(threshold uint8, raws ...[]byte) {
		for _, raw := range raws {
			seeds = append(seeds, fuzzSeed{raw: raw, threshold: threshold})
		}
	}
	accepted := func(threshold uint8, raw []byte) {
		seeds = append(seeds, fuzzSeed{raw: raw, threshold: threshold, accept: true})
	}

	// TestParseEnvelopeStrictJSON.
	const pt = "application/vnd.tatarus.test+json"
	payload := []byte(`{"ok":true}`)
	enc := base64.StdEncoding.EncodeToString(payload)
	sig := fuzzSign(k.a, pt, payload, "a")
	valid := `{"payloadType":"` + pt + `","payload":"` + enc + `","signatures":[{"keyid":"a","sig":"` + sig.Sig + `"}]}`
	accepted(seedOne, []byte(valid))
	add(seedOne,
		[]byte(`["`+pt+`","`+enc+`",[]]`),
		[]byte(`{"payloadType":"`+pt+`","payload":"`+enc+`","signatures":[],"extra":1}`),
		[]byte(`{"payloadType":"`+pt+`","payload":"`+enc+`","signatures":[{"keyid":"a","sig":"`+sig.Sig+`","alg":"ed25519"}]}`),
		[]byte(`{"payloadType":"other","payloadType":"`+pt+`","payload":"`+enc+`","signatures":[]}`),
		[]byte(`{"payloadType":"`+pt+`","payload":"`+enc+`","signatures":[{"keyid":"a","sig":"bad","sig":"`+sig.Sig+`"}]}`),
		[]byte(`{"payloadtype":"`+pt+`","payload":"`+enc+`","signatures":[]}`),
		[]byte(`{"payloadType":"`+pt+`","payload":"`+enc+`"}`),
		[]byte(`{"payloadType":"`+pt+`","payload":"`+enc+`","signatures":null}`),
		[]byte(valid+`{}`),
		[]byte(`{"payloadType":"`+pt+`","payload":"`+enc+`","signatures":[{"keyid":"\ud800","sig":"`+sig.Sig+`"}]}`),
		[]byte("{\"payloadType\":\"app\xff\",\"payload\":\""+enc+"\",\"signatures\":[]}"),
		[]byte(`{"payloadType":"`+strings.Repeat("x", MaxPayloadTypeLen+1)+`","payload":"`+enc+`","signatures":[]}`),
		[]byte(`{"payloadType":"`+pt+`","payload":"`+enc+`","signatures":[`+
			strings.Repeat(`{"keyid":"a","sig":"`+sig.Sig+`"},`, MaxSignatures)+
			`{"keyid":"a","sig":"`+sig.Sig+`"}]}`),
	)

	// TestVerifyRefusals, as the JSON a peer would send.
	const vpt = "application/vnd.test+json"
	body := []byte("body")
	benc := base64.StdEncoding.EncodeToString(body)
	good := fuzzSign(k.a, vpt, body, "a")
	envelope := func(payloadType, payload string, sigs ...Signature) []byte {
		return marshal(&Envelope{PayloadType: payloadType, Payload: payload, Signatures: sigs})
	}
	many := make([]Signature, MaxSignatures+1)
	for i := range many {
		many[i] = good
	}
	accepted(seedOne, envelope(vpt, benc, good))
	add(seedNegative, envelope(vpt, benc, good))
	add(seedZero, envelope(vpt, benc, good))
	add(seedTwo, envelope(vpt, benc, good, good))
	add(seedOne,
		[]byte("null"),
		envelope(vpt, benc),
		envelope("", benc, good),
		envelope("application/other", benc, good),
		envelope(vpt, base64.StdEncoding.EncodeToString([]byte("bodx")), good),
		envelope(vpt, benc, fuzzSign(k.a, vpt, body, "nobody")),
		envelope(vpt, benc, fuzzSign(k.b, vpt, body, "a")),
		envelope(vpt, benc, fuzzSign(k.a, vpt, body, "short")),
		envelope(vpt, "!!!", good),
		envelope(vpt, "Ym9keR==", good),
		envelope(vpt, "Ym9k\neQ==", good),
		envelope(vpt, "Ym9k\ryQ==", good),
		envelope(vpt, "Ym9k\r\nyQ==", good),
		envelope(strings.Repeat("t", MaxPayloadTypeLen+1), benc, good),
		envelope(vpt, benc, Signature{KeyID: "a", Sig: "%%%"}),
		envelope(vpt, benc, Signature{KeyID: "a", Sig: good.Sig[:10] + "\n" + good.Sig[11:]}),
		envelope(vpt, benc, Signature{KeyID: "a", Sig: base64.StdEncoding.EncodeToString([]byte("short"))}),
		envelope(vpt, benc, many...),
	)

	// TestVerifyAcceptsTwoDistinctSigners, the alias threshold, and all three keys.
	grant := []byte(`{"k":1}`)
	genc := base64.StdEncoding.EncodeToString(grant)
	accepted(seedTwo, envelope(vpt, genc, fuzzSign(k.b, vpt, grant, "b"), fuzzSign(k.a, vpt, grant, "a")))
	add(seedTwo, envelope("application/json", genc, fuzzSign(k.c, "application/json", grant, "old"),
		fuzzSign(k.c, "application/json", grant, "current")))
	accepted(seedThree, envelope(vpt, genc, fuzzSign(k.a, vpt, grant, "a"),
		fuzzSign(k.b, vpt, grant, "b"), fuzzSign(k.c, vpt, grant, "current")))

	// The small-order and non-canonical key tests: R = identity, S = 0.
	forged := make([]byte, ed25519.SignatureSize)
	forged[0] = 0x01
	forgedSig := base64.StdEncoding.EncodeToString(forged)
	forgedPayload := base64.StdEncoding.EncodeToString([]byte(`{"forged":true}`))
	add(seedOne,
		envelope(vpt, forgedPayload, Signature{KeyID: "weak", Sig: forgedSig}),
		envelope(vpt, forgedPayload, Signature{KeyID: "weak-signed", Sig: forgedSig}),
		envelope(vpt, forgedPayload, Signature{KeyID: "order8", Sig: forgedSig}),
		envelope(vpt, forgedPayload, Signature{KeyID: "noncanon", Sig: forgedSig}),
	)
	add(seedTwo, envelope(vpt, forgedPayload, Signature{KeyID: "weak", Sig: forgedSig},
		Signature{KeyID: "noncanon", Sig: forgedSig}))

	// TestVerifyWithPayloadType: the longest payload type that is accepted.
	pt256 := strings.Repeat("a", MaxPayloadTypeLen)
	accepted(seedOne, envelope(pt256, genc, fuzzSign(k.a, pt256, grant, "a")))
	return seeds
}

func checkParse(t *testing.T, raw []byte, env *Envelope, err error) {
	t.Helper()
	if err != nil {
		if env != nil || !errors.Is(err, ErrInvalid) {
			t.Fatalf("a refusal must be ErrInvalid without an envelope: env=%+v err=%v", env, err)
		}
	} else {
		if env == nil {
			t.Fatal("ParseEnvelope returned neither an envelope nor an error")
		}
		if env.PayloadType == "" || len(env.PayloadType) > MaxPayloadTypeLen ||
			!utf8.ValidString(env.PayloadType) || !utf8.ValidString(env.Payload) {
			t.Fatalf("accepted an invalid payloadType or payload: %+v", env)
		}
		if env.Signatures == nil || len(env.Signatures) > MaxSignatures {
			t.Fatalf("accepted %d signatures (nil: %v)", len(env.Signatures), env.Signatures == nil)
		}
		for _, s := range env.Signatures {
			if !utf8.ValidString(s.KeyID) || !utf8.ValidString(s.Sig) {
				t.Fatalf("accepted a signature entry that is not UTF-8: %+v", s)
			}
		}
		again, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("an accepted envelope does not serialise: %v", err)
		}
		if len(again) <= MaxEnvelopeBytes {
			back, err := ParseEnvelope(again)
			if err != nil || !reflect.DeepEqual(back, env) {
				t.Fatalf("re-serialised envelope reads back as %+v (%v), want %+v", back, err, env)
			}
		}
	}
	// encoding/json hands the value, without surrounding whitespace, to
	// UnmarshalJSON, so both paths reach the same strict parser.
	if len(raw) <= MaxEnvelopeBytes {
		var viaJSON Envelope
		jsonErr := json.Unmarshal(raw, &viaJSON)
		if (jsonErr == nil) != (err == nil) {
			t.Fatalf("ParseEnvelope and json.Unmarshal disagree: %v vs %v", err, jsonErr)
		}
		if err == nil && !reflect.DeepEqual(&viaJSON, env) {
			t.Fatalf("json.Unmarshal read %+v, ParseEnvelope %+v", viaJSON, *env)
		}
	}
}

type referenceResult struct {
	wellFormed bool
	payload    []byte
	// distinct canonical keys with at least one valid signature
	keys map[[ed25519.PublicKeySize]byte]bool
	// key ID of every entry whose signature is valid, to its canonical key
	verifiedBy map[string][ed25519.PublicKeySize]byte
}

func referenceVerify(t *testing.T, env *Envelope, ring map[string]ed25519.PublicKey) referenceResult {
	t.Helper()
	var r referenceResult
	if env == nil || env.PayloadType == "" || env.Payload == "" || len(env.Signatures) == 0 ||
		len(env.Signatures) > MaxSignatures || len(env.PayloadType) > MaxPayloadTypeLen ||
		!utf8.ValidString(env.PayloadType) || len(env.Payload) > MaxEncodedPayloadBytes {
		return r
	}
	payload, ok := referenceBase64(env.Payload)
	if !ok {
		return r
	}
	message := referencePAE(env.PayloadType, payload)
	if got := PAE(env.PayloadType, payload); !bytes.Equal(got, message) {
		t.Fatalf("PAE = %q, want %q", got, message)
	}
	r.wellFormed, r.payload = true, payload
	r.keys = make(map[[ed25519.PublicKeySize]byte]bool)
	r.verifiedBy = make(map[string][ed25519.PublicKeySize]byte)
	for _, s := range env.Signatures {
		pub, known := ring[s.KeyID]
		key, usable := referenceKey(pub) // also false for a missing key
		sig, decoded := referenceBase64(s.Sig)
		if !known || !usable || !decoded || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, message, sig) {
			r.keys[key] = true
			r.verifiedBy[s.KeyID] = key
		}
	}
	return r
}

func checkVerify(t *testing.T, k fuzzKeys, env *Envelope, minSigners int) {
	t.Helper()
	payload, ids, err := Verify(env, k.ring, minSigners)
	want := referenceVerify(t, env, k.ring)
	accept := minSigners >= 1 && want.wellFormed && len(want.keys) >= minSigners
	if (err == nil) != accept {
		t.Fatalf("Verify = %v; reference accepts = %v (well formed %v, %d distinct keys, threshold %d)",
			err, accept, want.wellFormed, len(want.keys), minSigners)
	}
	if err != nil {
		if !errors.Is(err, ErrInvalid) || payload != nil {
			t.Fatalf("a refusal must be ErrInvalid without a payload: payload=%q err=%v", payload, err)
		}
		if (minSigners >= 1 && len(ids) >= minSigners) || (minSigners < 1 && ids != nil) {
			t.Fatalf("a refusal reported signers %v for threshold %d", ids, minSigners)
		}
	} else {
		if !bytes.Equal(payload, want.payload) {
			t.Fatalf("Verify returned payload %q, want %q", payload, want.payload)
		}
		if len(ids) != minSigners || !sort.StringsAreSorted(ids) {
			t.Fatalf("Verify returned signers %v for threshold %d", ids, minSigners)
		}
		seen := make(map[[ed25519.PublicKeySize]byte]bool, len(ids))
		for _, id := range ids {
			key, ok := want.verifiedBy[id]
			if !ok {
				t.Fatalf("signer %q has no valid signature in the envelope", id)
			}
			if seen[key] {
				t.Fatalf("signers %v count one key twice", ids)
			}
			seen[key] = true
		}
	}

	if env == nil {
		return
	}
	bound, boundIDs, boundErr := VerifyWithPayloadType(env, env.PayloadType, k.ring, minSigners)
	if (boundErr == nil) != (err == nil) || !bytes.Equal(bound, payload) ||
		(err == nil && !reflect.DeepEqual(boundIDs, ids)) {
		t.Fatalf("VerifyWithPayloadType with the envelope's own type = (%q, %v, %v), Verify = (%q, %v, %v)",
			bound, boundIDs, boundErr, payload, ids, err)
	}
	if err != nil {
		return
	}
	if out, _, err := VerifyWithPayloadType(env, env.PayloadType+"x", k.ring, minSigners); err == nil || out != nil {
		t.Fatalf("VerifyWithPayloadType accepted a different payload type")
	}
	if len(env.PayloadType) < MaxPayloadTypeLen {
		retyped := *env
		retyped.PayloadType += "x"
		if _, _, err := Verify(&retyped, k.ring, minSigners); err == nil {
			t.Fatalf("Verify accepted the signatures under another payload type %q", retyped.PayloadType)
		}
	}
	changed := bytes.Clone(payload)
	changed[len(changed)-1] ^= 0x01
	tampered := *env
	tampered.Payload = base64.StdEncoding.EncodeToString(changed)
	if _, _, err := Verify(&tampered, k.ring, minSigners); err == nil {
		t.Fatalf("Verify accepted a changed payload %q", changed)
	}
}
