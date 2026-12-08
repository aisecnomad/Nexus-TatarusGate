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

	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/trust"
)

const (
	// MaxSignatures bounds the work a single envelope can demand.
	MaxSignatures = trust.MaxSignatures
	// MaxEncodedPayloadBytes bounds the base64 payload accepted for decoding.
	MaxEncodedPayloadBytes = trust.MaxEncodedPayloadBytes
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
	return trust.PAE(payloadType, payload)
}

// Verify checks env against expectedPayloadType and trustedKeys, returning the
// decoded payload and the sorted key IDs that verified.
//
// Invariants enforced:
//   - expectedPayloadType must be non-empty and must match env.PayloadType
//     before PAE computation (TG-AUD-079).
//   - Ed25519 public keys must be canonical (y < 2^255 - 19) and not small-order
//     points, matching tatarus-crypto (TG-AUD-052, L-138-1).
//   - A canonical public key counts once across all of its trusted key ID aliases.
//   - minSigners must be at least 1: a verifier that accepts zero signers accepts
//     unsigned payloads.
func Verify(env *Envelope, expectedPayloadType string, trustedKeys map[string]ed25519.PublicKey, minSigners int) ([]byte, []string, error) {
	if minSigners < 1 {
		return nil, nil, fmt.Errorf("%w: minSigners must be at least 1", ErrInvalid)
	}
	if expectedPayloadType == "" {
		return nil, nil, fmt.Errorf("%w: expectedPayloadType must be non-empty", ErrInvalid)
	}
	if env == nil || env.PayloadType == "" || env.Payload == "" || len(env.Signatures) == 0 {
		return nil, nil, fmt.Errorf("%w: incomplete envelope", ErrInvalid)
	}
	if env.PayloadType != expectedPayloadType {
		return nil, nil, fmt.Errorf("%w: payloadType %q does not match expected %q", ErrInvalid, env.PayloadType, expectedPayloadType)
	}
	if len(env.Signatures) > MaxSignatures {
		return nil, nil, fmt.Errorf("%w: %d signatures exceed the limit of %d", ErrInvalid, len(env.Signatures), MaxSignatures)
	}
	if len(env.Payload) > MaxEncodedPayloadBytes {
		return nil, nil, fmt.Errorf("%w: payload too large", ErrInvalid)
	}
	payload, err := trust.DecodeStrictBase64(env.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid base64 payload", ErrInvalid)
	}
	pae := PAE(expectedPayloadType, payload)
	signers := make(map[[ed25519.PublicKeySize]byte]string, len(env.Signatures))
	for _, s := range env.Signatures {
		pub, ok := trustedKeys[s.KeyID]
		if !ok {
			continue
		}
		canonicalPub, err := trust.CanonicalEd25519Bytes(pub)
		if err != nil || len(s.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
			continue
		}
		sig, err := trust.DecodeStrictBase64(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae, sig) {
			if current, exists := signers[canonicalPub]; !exists || s.KeyID < current {
				signers[canonicalPub] = s.KeyID
			}
		}
	}
	verified := make([]string, 0, len(signers))
	for _, id := range signers {
		verified = append(verified, id)
	}
	sort.Strings(verified)
	if len(verified) < minSigners {
		return nil, nil, fmt.Errorf("%w: verified %d signers, need %d", ErrInvalid, len(verified), minSigners)
	}
	return payload, verified, nil
}
