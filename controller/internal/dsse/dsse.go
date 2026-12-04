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
)

const (
	// MaxSignatures bounds the work a single envelope can demand.
	MaxSignatures = 16
	// MaxEncodedPayloadBytes bounds the base64 payload accepted for decoding.
	MaxEncodedPayloadBytes = 8 << 20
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

// PAE returns the DSSE v1 Pre-Authentication Encoding:
// "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body, with decimal lengths.
func PAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out
}

// Verify checks env against trustedKeys and returns the decoded payload and the
// sorted key IDs that verified. A public key counts once across all of its trusted aliases,
// and minSigners must be at least 1: a verifier that accepts zero signers
// accepts unsigned payloads.
func Verify(env *Envelope, trustedKeys map[string]ed25519.PublicKey, minSigners int) ([]byte, []string, error) {
	if minSigners < 1 {
		return nil, nil, fmt.Errorf("%w: minSigners must be at least 1", ErrInvalid)
	}
	if env == nil || env.PayloadType == "" || env.Payload == "" || len(env.Signatures) == 0 {
		return nil, nil, fmt.Errorf("%w: incomplete envelope", ErrInvalid)
	}
	if len(env.Signatures) > MaxSignatures {
		return nil, nil, fmt.Errorf("%w: %d signatures exceed the limit of %d", ErrInvalid, len(env.Signatures), MaxSignatures)
	}
	if len(env.Payload) > MaxEncodedPayloadBytes {
		return nil, nil, fmt.Errorf("%w: payload too large", ErrInvalid)
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid base64 payload", ErrInvalid)
	}
	pae := PAE(env.PayloadType, payload)
	signers := make(map[[ed25519.PublicKeySize]byte]string, len(env.Signatures))
	for _, s := range env.Signatures {
		pub, ok := trustedKeys[s.KeyID]
		if !ok || len(pub) != ed25519.PublicKeySize || len(s.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
			continue
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae, sig) {
			fingerprint := [ed25519.PublicKeySize]byte(pub)
			if current, exists := signers[fingerprint]; !exists || s.KeyID < current {
				signers[fingerprint] = s.KeyID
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
