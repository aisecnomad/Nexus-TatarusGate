// Package dsse verifies DSSE v1 envelopes signed with Ed25519.
//
// This off-path differential implementation authenticates externally produced envelopes.
package dsse

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
)

const (
	// MaxSignatures bounds the work a single envelope can demand.
	MaxSignatures = 16
	// MaxEncodedPayloadBytes bounds the base64 payload accepted for decoding.
	MaxEncodedPayloadBytes = 1 << 20
	// MaxPayloadTypeLen matches tatarus-crypto::dsse::MAX_PAYLOAD_TYPE_LEN (256 B).
	MaxPayloadTypeLen = 256
	// MaxEnvelopeBytes bounds the serialized JSON envelope read by ParseEnvelope.
	MaxEnvelopeBytes = MaxEncodedPayloadBytes + (64 << 10)
)

// ErrInvalid is returned for every verification failure. Callers must treat it
// as a refusal; the wrapped message is for operators and never for peers.
var ErrInvalid = errors.New("dsse: invalid envelope or signature")

// Envelope is a Dead Simple Signing Envelope.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"` // standard base64
	Signatures  []Signature `json:"signatures"`
}

// Signature is one signature entry of an Envelope.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"` // standard base64
}

// ParseEnvelope parses a raw JSON DSSE envelope strictly, rejecting non-objects,
// unknown or duplicate fields at every depth, oversized payloads/signatures,
// invalid UTF-8, lone surrogates, and trailing tokens.
func ParseEnvelope(raw []byte) (*Envelope, error) {
	val, err := jcs.ParseStrict(raw, jcs.ParseOptions{
		MaxBytes: MaxEnvelopeBytes,
		MaxDepth: 8,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: envelope must be a JSON object", ErrInvalid)
	}
	if len(obj) != 3 {
		return nil, fmt.Errorf("%w: envelope must contain exact keys payloadType, payload, signatures", ErrInvalid)
	}
	ptRaw, ok := obj["payloadType"]
	if !ok {
		return nil, fmt.Errorf("%w: missing payloadType", ErrInvalid)
	}
	pt, ok := ptRaw.(string)
	if !ok || pt == "" || len(pt) > MaxPayloadTypeLen || !utf8.ValidString(pt) {
		return nil, fmt.Errorf("%w: invalid payloadType", ErrInvalid)
	}
	payloadRaw, ok := obj["payload"]
	if !ok {
		return nil, fmt.Errorf("%w: missing payload", ErrInvalid)
	}
	payload, ok := payloadRaw.(string)
	if !ok {
		return nil, fmt.Errorf("%w: payload must be a string", ErrInvalid)
	}
	sigsRaw, ok := obj["signatures"]
	if !ok {
		return nil, fmt.Errorf("%w: missing signatures", ErrInvalid)
	}
	sigsList, ok := sigsRaw.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: signatures must be an array", ErrInvalid)
	}
	if len(sigsList) > MaxSignatures {
		return nil, fmt.Errorf("%w: %d signatures exceed the limit of %d", ErrInvalid, len(sigsList), MaxSignatures)
	}
	sigs := make([]Signature, 0, len(sigsList))
	for _, item := range sigsList {
		sigObj, ok := item.(map[string]any)
		if !ok || len(sigObj) != 2 {
			return nil, fmt.Errorf("%w: signature entry must have exact keys keyid and sig", ErrInvalid)
		}
		keyIDRaw, ok := sigObj["keyid"]
		if !ok {
			return nil, fmt.Errorf("%w: signature missing keyid", ErrInvalid)
		}
		keyID, ok := keyIDRaw.(string)
		if !ok {
			return nil, fmt.Errorf("%w: signature keyid must be a string", ErrInvalid)
		}
		sigStrRaw, ok := sigObj["sig"]
		if !ok {
			return nil, fmt.Errorf("%w: signature missing sig", ErrInvalid)
		}
		sigStr, ok := sigStrRaw.(string)
		if !ok {
			return nil, fmt.Errorf("%w: signature sig must be a string", ErrInvalid)
		}
		sigs = append(sigs, Signature{KeyID: keyID, Sig: sigStr})
	}
	return &Envelope{
		PayloadType: pt,
		Payload:     payload,
		Signatures:  sigs,
	}, nil
}

// UnmarshalJSON enforces strict DSSE parsing even when callers invoke encoding/json.
func (e *Envelope) UnmarshalJSON(data []byte) error {
	parsed, err := ParseEnvelope(data)
	if err != nil {
		return err
	}
	*e = *parsed
	return nil
}

// PAE returns the DSSE v1 Pre-Authentication Encoding:
// "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body, with decimal lengths.
func PAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out
}

// ed25519FieldPrime is 2^255 - 19 in little-endian RFC 8032 encoding.
var ed25519FieldPrime = [ed25519.PublicKeySize]byte{
	0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
}

var smallOrderEd25519 = [7][ed25519.PublicKeySize]byte{
	{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	},
	{
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	},
	{
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	},
	{
		0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
	},
	{
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{
		0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{
		0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
}

func isCanonicalEd25519(key [ed25519.PublicKeySize]byte) bool {
	key[ed25519.PublicKeySize-1] &= 0x7f
	for i := ed25519.PublicKeySize - 1; i >= 0; i-- {
		if key[i] < ed25519FieldPrime[i] {
			return true
		}
		if key[i] > ed25519FieldPrime[i] {
			return false
		}
	}
	return false
}

func isSmallOrderEd25519(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	var masked [ed25519.PublicKeySize]byte
	copy(masked[:], pub)
	masked[31] &= 0x7f
	for _, weak := range smallOrderEd25519 {
		if masked == weak {
			return true
		}
	}
	return false
}

func canonicalEd25519Key(pub ed25519.PublicKey) ([ed25519.PublicKeySize]byte, bool) {
	var canonical [ed25519.PublicKeySize]byte
	if len(pub) != ed25519.PublicKeySize {
		return canonical, false
	}
	copy(canonical[:], pub)
	if !isCanonicalEd25519(canonical) || isSmallOrderEd25519(pub) {
		return canonical, false
	}
	return canonical, true
}

func decodeBase64Strict(encoded string) ([]byte, bool) {
	// Go's base64.StdEncoding.Strict() still strips \r and \n; reject them so
	// every payload and signature has one unique canonical base64 spelling.
	if strings.ContainsAny(encoded, "\r\n") {
		return nil, false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, false
	}
	if base64.StdEncoding.EncodeToString(decoded) != encoded {
		return nil, false
	}
	return decoded, true
}

// Verify checks env against trustedKeys and returns the decoded payload and the
// sorted key IDs that verified. Signatures are checked in envelope order until
// minSigners distinct public keys have verified; the entries after that are not
// examined, so the returned list is the signers that met the threshold, not
// every valid signature in the envelope. A public key counts once across all of
// its trusted aliases, and minSigners must be at least 1: a verifier that
// accepts zero signers accepts unsigned payloads. Callers expecting a specific
// payload type should use VerifyWithPayloadType.
func Verify(env *Envelope, trustedKeys map[string]ed25519.PublicKey, minSigners int) ([]byte, []string, error) {
	if minSigners < 1 {
		return nil, nil, fmt.Errorf("%w: minSigners must be at least 1", ErrInvalid)
	}
	if env == nil || env.PayloadType == "" || env.Payload == "" || len(env.Signatures) == 0 {
		return nil, nil, fmt.Errorf("%w: incomplete envelope", ErrInvalid)
	}
	if len(env.PayloadType) > MaxPayloadTypeLen || !utf8.ValidString(env.PayloadType) {
		return nil, nil, fmt.Errorf("%w: invalid payloadType", ErrInvalid)
	}
	if len(env.Signatures) > MaxSignatures {
		return nil, nil, fmt.Errorf("%w: %d signatures exceed the limit of %d", ErrInvalid, len(env.Signatures), MaxSignatures)
	}
	if len(env.Payload) > MaxEncodedPayloadBytes {
		return nil, nil, fmt.Errorf("%w: payload too large", ErrInvalid)
	}
	payload, ok := decodeBase64Strict(env.Payload)
	if !ok {
		return nil, nil, fmt.Errorf("%w: invalid base64 payload", ErrInvalid)
	}
	pae := PAE(env.PayloadType, payload)
	signers := make(map[[ed25519.PublicKeySize]byte]string, len(env.Signatures))
	for _, s := range env.Signatures {
		pub, ok := trustedKeys[s.KeyID]
		if !ok || len(s.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
			continue
		}
		canonicalKey, ok := canonicalEd25519Key(pub)
		if !ok {
			continue
		}
		sig, ok := decodeBase64Strict(s.Sig)
		if !ok || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae, sig) {
			if current, exists := signers[canonicalKey]; !exists || s.KeyID < current {
				signers[canonicalKey] = s.KeyID
			}
			if len(signers) >= minSigners {
				break
			}
		}
	}
	verified := make([]string, 0, len(signers))
	for _, id := range signers {
		verified = append(verified, id)
	}
	sort.Strings(verified)
	if len(verified) < minSigners {
		return nil, verified, fmt.Errorf("%w: verified %d signers, need %d", ErrInvalid, len(verified), minSigners)
	}
	return payload, verified, nil
}

// VerifyWithPayloadType verifies env just like Verify and additionally binds
// env.PayloadType to expectedPayloadType, failing closed on empty, oversized,
// or mismatched payload types.
func VerifyWithPayloadType(env *Envelope, expectedPayloadType string, trustedKeys map[string]ed25519.PublicKey, minSigners int) ([]byte, []string, error) {
	if expectedPayloadType == "" || len(expectedPayloadType) > MaxPayloadTypeLen || !utf8.ValidString(expectedPayloadType) {
		return nil, nil, fmt.Errorf("%w: invalid expected payloadType", ErrInvalid)
	}
	if env == nil || env.PayloadType != expectedPayloadType {
		return nil, nil, fmt.Errorf("%w: payloadType mismatch", ErrInvalid)
	}
	return Verify(env, trustedKeys, minSigners)
}
