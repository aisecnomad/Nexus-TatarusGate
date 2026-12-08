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
	MaxEncodedPayloadBytes = 1 << 20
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
		if !ok || len(pub) != ed25519.PublicKeySize || isSmallOrderEd25519(pub) || len(s.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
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
