// Package trust provides off-path cryptographic verification primitives and
// DSSE v1 trust-root quorum verification for the Go control plane (ADR-M001).
//
// Invariants:
//   - Verification only: production Go code never signs and holds no private keys.
//   - Zero dependencies outside the Go standard library.
//   - Strict Ed25519 public-key validation: rejects small-order points and
//     non-canonical field encodings (y >= 2^255 - 19), matching Rust's
//     tatarus-crypto::PublicKey byte-for-byte.
//   - Strict base64 decoding: refuses CR/LF characters (which Go's
//     base64.StdEncoding.Strict otherwise strips) and non-canonical encodings.
//   - Explicit payloadType binding before DSSE PAE verification.
package trust

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
)

const (
	// MaxSignatures bounds the number of signatures inspected on one DSSE envelope.
	MaxSignatures = 16
	// MaxDecodedPayloadBytes matches Rust tatarus-trust and controller/pkg/reconcile (8 MiB decoded).
	MaxDecodedPayloadBytes = 8 << 20
	// MaxEncodedPayloadBytes bounds the standard base64 payload encoding for MaxDecodedPayloadBytes.
	MaxEncodedPayloadBytes = ((MaxDecodedPayloadBytes + 2) / 3) * 4
	// MaxPayloadTypeLen matches tatarus-crypto::dsse::MAX_PAYLOAD_TYPE_LEN (256 B).
	MaxPayloadTypeLen = 256
	// MaxEnvelopeBytes bounds the serialized JSON envelope read by ParseEnvelope.
	MaxEnvelopeBytes = MaxEncodedPayloadBytes + (64 << 10)

	p256CoordLen = 32
	p256PointLen = 65
	fixedSigLen  = 64
)

var (
	// ErrInvalidEnvelope is returned whenever DSSE verification fails.
	ErrInvalidEnvelope = errors.New("trust: invalid DSSE envelope or signature")
	// ErrPayloadTypeMismatch is returned when an envelope carries an unexpected payloadType.
	ErrPayloadTypeMismatch = errors.New("trust: DSSE payloadType mismatch")
	// ErrInsufficientQuorum is returned when fewer than the required distinct
	// authorized principals signed an envelope.
	ErrInsufficientQuorum = errors.New("trust: insufficient verified quorum")
	// ErrInvalidKey is returned for malformed, weak, or non-canonical public keys.
	ErrInvalidKey = errors.New("trust: invalid public key")
	// ErrWeakKey is returned when an Ed25519 public key is a small-order curve point.
	ErrWeakKey = errors.New("trust: small-order Ed25519 public key rejected")
	// ErrNonCanonicalKey is returned when an Ed25519 public key encodes y >= 2^255 - 19.
	ErrNonCanonicalKey = errors.New("trust: non-canonical Ed25519 public key encoding rejected")
	// ErrInvalidBase64 is returned for malformed, CR/LF-containing, or non-canonical base64.
	ErrInvalidBase64 = errors.New("trust: invalid or non-canonical base64")
)

// smallOrderEd25519 holds the 7 sign-bit-masked encodings covering all 8
// small-order points (14 encodings including non-canonical forms and both sign
// bits) on Curve25519/Ed25519. Mirrors crates/tatarus-crypto/src/sig/public.rs.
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

// ed25519FieldPrime is 2^255 - 19 in little-endian byte order.
var ed25519FieldPrime = [ed25519.PublicKeySize]byte{
	0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
}

// SmallOrderEd25519Keys returns a defensive copy of the 7 sign-bit-masked
// small-order Ed25519 public-key encodings for conformance testing.
func SmallOrderEd25519Keys() [][ed25519.PublicKeySize]byte {
	out := make([][ed25519.PublicKeySize]byte, len(smallOrderEd25519))
	copy(out, smallOrderEd25519[:])
	return out
}

// IsSmallOrderEd25519 reports whether pub encodes one of the small-order points
// on Ed25519 (regardless of sign bit).
func IsSmallOrderEd25519(pub ed25519.PublicKey) bool {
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

// IsCanonicalEd25519 reports whether pub has 32 bytes and its little-endian
// y-coordinate (with sign bit cleared) is strictly less than p = 2^255 - 19.
func IsCanonicalEd25519(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	for i := ed25519.PublicKeySize - 1; i >= 0; i-- {
		b := pub[i]
		if i == ed25519.PublicKeySize-1 {
			b &= 0x7f
		}
		if b < ed25519FieldPrime[i] {
			return true
		}
		if b > ed25519FieldPrime[i] {
			return false
		}
	}
	// Equal to p (non-canonical encoding of y = 0).
	return false
}

// ValidateEd25519PublicKey enforces length, small-order exclusion, and canonical
// field encoding (y < 2^255 - 19), guaranteeing a unique 32-byte key encoding.
func ValidateEd25519PublicKey(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid Ed25519 key length %d", ErrInvalidKey, len(pub))
	}
	if IsSmallOrderEd25519(pub) {
		return ErrWeakKey
	}
	if !IsCanonicalEd25519(pub) {
		return ErrNonCanonicalKey
	}
	return nil
}

// CanonicalEd25519Bytes validates pub and returns its unique canonical 32-byte encoding.
func CanonicalEd25519Bytes(pub ed25519.PublicKey) ([ed25519.PublicKeySize]byte, error) {
	if err := ValidateEd25519PublicKey(pub); err != nil {
		return [ed25519.PublicKeySize]byte{}, err
	}
	var out [ed25519.PublicKeySize]byte
	copy(out[:], pub)
	return out, nil
}

// ValidateP256PublicKey checks that pub is a valid non-infinity point on P-256
// and returns its canonical 65-byte uncompressed SEC1 encoding (0x04 || X || Y).
func ValidateP256PublicKey(pub *ecdsa.PublicKey) ([p256PointLen]byte, error) {
	var sec1 [p256PointLen]byte
	if pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil {
		return sec1, fmt.Errorf("%w: not a P-256 ECDSA public key", ErrInvalidKey)
	}
	if pub.X.Sign() < 0 || pub.Y.Sign() < 0 {
		return sec1, fmt.Errorf("%w: negative P-256 coordinate", ErrInvalidKey)
	}
	xb := pub.X.Bytes()
	yb := pub.Y.Bytes()
	if len(xb) > p256CoordLen || len(yb) > p256CoordLen {
		return sec1, fmt.Errorf("%w: P-256 coordinate exceeds 32 bytes", ErrInvalidKey)
	}
	sec1[0] = 0x04
	copy(sec1[1+p256CoordLen-len(xb):1+p256CoordLen], xb)
	copy(sec1[1+2*p256CoordLen-len(yb):p256PointLen], yb)
	if _, err := ecdh.P256().NewPublicKey(sec1[:]); err != nil {
		return [p256PointLen]byte{}, fmt.Errorf("%w: P-256 point not on curve", ErrInvalidKey)
	}
	return sec1, nil
}

// ParseP256Uncompressed parses a strict 65-byte uncompressed SEC1 P-256 public key.
func ParseP256Uncompressed(sec1 []byte) (*ecdsa.PublicKey, error) {
	if len(sec1) != p256PointLen || sec1[0] != 0x04 {
		return nil, fmt.Errorf("%w: expected 65-byte uncompressed SEC1 P-256 key", ErrInvalidKey)
	}
	if _, err := ecdh.P256().NewPublicKey(sec1); err != nil {
		return nil, fmt.Errorf("%w: P-256 point not on curve", ErrInvalidKey)
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(sec1[1 : 1+p256CoordLen]),
		Y:     new(big.Int).SetBytes(sec1[1+p256CoordLen : p256PointLen]),
	}, nil
}

// VerifyP256Fixed verifies a fixed-width 64-byte (r || s) ES256 signature over
// SHA-256(message), enforcing 0 < r < N and 0 < s < N.
//
// Matching Rust aws-lc-rs (tatarus-crypto), high-S ECDSA signatures are
// accepted; callers must never key deduplication or digests on raw ES256
// signature bytes.
func VerifyP256Fixed(pub *ecdsa.PublicKey, message, sig []byte) bool {
	if len(sig) != fixedSigLen {
		return false
	}
	if _, err := ValidateP256PublicKey(pub); err != nil {
		return false
	}
	n := elliptic.P256().Params().N
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if r.Sign() <= 0 || r.Cmp(n) >= 0 || s.Sign() <= 0 || s.Cmp(n) >= 0 {
		return false
	}
	sum := sha256.Sum256(message)
	return ecdsa.Verify(pub, sum[:], r, s)
}

// DecodeStrictBase64 decodes standard padded base64 while rejecting embedded
// CR/LF characters (which Go's base64.StdEncoding.Strict otherwise ignores)
// and any non-canonical encoding.
func DecodeStrictBase64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, ErrInvalidBase64
	}
	out, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, ErrInvalidBase64
	}
	if base64.StdEncoding.EncodeToString(out) != s {
		return nil, ErrInvalidBase64
	}
	return out, nil
}

// PAE returns the DSSE v1 Pre-Authentication Encoding:
// "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body.
func PAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out
}

// Envelope is a Dead Simple Signing Envelope (DSSE v1).
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signature is one signature entry inside a DSSE Envelope.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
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
		return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: envelope must be a JSON object", ErrInvalidEnvelope)
	}
	if len(obj) != 3 {
		return nil, fmt.Errorf("%w: envelope must contain exact keys payloadType, payload, signatures", ErrInvalidEnvelope)
	}
	ptRaw, ok := obj["payloadType"]
	if !ok {
		return nil, fmt.Errorf("%w: missing payloadType", ErrInvalidEnvelope)
	}
	pt, ok := ptRaw.(string)
	if !ok || pt == "" || len(pt) > MaxPayloadTypeLen || !utf8.ValidString(pt) {
		return nil, fmt.Errorf("%w: invalid payloadType", ErrInvalidEnvelope)
	}
	payloadRaw, ok := obj["payload"]
	if !ok {
		return nil, fmt.Errorf("%w: missing payload", ErrInvalidEnvelope)
	}
	payload, ok := payloadRaw.(string)
	if !ok || payload == "" || len(payload) > MaxEncodedPayloadBytes {
		return nil, fmt.Errorf("%w: invalid payload", ErrInvalidEnvelope)
	}
	sigsRaw, ok := obj["signatures"]
	if !ok {
		return nil, fmt.Errorf("%w: missing signatures", ErrInvalidEnvelope)
	}
	sigsList, ok := sigsRaw.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: signatures must be an array", ErrInvalidEnvelope)
	}
	if len(sigsList) == 0 || len(sigsList) > MaxSignatures {
		return nil, fmt.Errorf("%w: signature count %d outside 1..=%d", ErrInvalidEnvelope, len(sigsList), MaxSignatures)
	}
	sigs := make([]Signature, 0, len(sigsList))
	for _, item := range sigsList {
		sigObj, ok := item.(map[string]any)
		if !ok || len(sigObj) != 2 {
			return nil, fmt.Errorf("%w: signature entry must have exact keys keyid and sig", ErrInvalidEnvelope)
		}
		keyIDRaw, ok := sigObj["keyid"]
		if !ok {
			return nil, fmt.Errorf("%w: signature missing keyid", ErrInvalidEnvelope)
		}
		keyID, ok := keyIDRaw.(string)
		if !ok {
			return nil, fmt.Errorf("%w: signature keyid must be a string", ErrInvalidEnvelope)
		}
		sigStrRaw, ok := sigObj["sig"]
		if !ok {
			return nil, fmt.Errorf("%w: signature missing sig", ErrInvalidEnvelope)
		}
		sigStr, ok := sigStrRaw.(string)
		if !ok {
			return nil, fmt.Errorf("%w: signature sig must be a string", ErrInvalidEnvelope)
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

// Role names the trust-root role a signing key is authorized to perform.
type Role string

const (
	// RoleRegistryReviewer authorizes a human reviewer to co-sign Registry snapshots.
	RoleRegistryReviewer Role = "registry_reviewer"
	// RolePolicySigner authorizes signing policy bundles.
	RolePolicySigner Role = "policy_signer"
)

func isValidRole(r Role) bool {
	return r == RoleRegistryReviewer || r == RolePolicySigner
}

// Algorithm identifies a pinned signature algorithm supported by TrustRoots.
type Algorithm string

const (
	AlgEd25519 Algorithm = "ed25519"
	AlgES256   Algorithm = "es256"
)

// TrustedKey binds a public signing key to a distinct human/service principal,
// role, algorithm, and bounded validity window.
type TrustedKey struct {
	KeyID     string
	PersonID  string
	Role      Role
	Algorithm Algorithm
	Ed25519   ed25519.PublicKey
	ECDSA     *ecdsa.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
}

type storedKey struct {
	keyID       string
	personLower string
	role        Role
	alg         Algorithm
	ed25519Key  ed25519.PublicKey
	ecdsaKey    *ecdsa.PublicKey
	fingerprint [sha256.Size]byte
	notBefore   time.Time
	notAfter    time.Time
}

// TrustRoots holds validated signing keys used to verify DSSE quorums.
// All methods are safe for concurrent use.
type TrustRoots struct {
	mu            sync.RWMutex
	keys          map[string]storedKey
	byFingerprint map[[sha256.Size]byte]string
}

// NewTrustRoots creates an empty fail-closed TrustRoots bundle.
func NewTrustRoots() *TrustRoots {
	return &TrustRoots{
		keys:          make(map[string]storedKey),
		byFingerprint: make(map[[sha256.Size]byte]string),
	}
}

// AddKey validates and registers a TrustedKey. Rejects weak/non-canonical keys,
// missing validity windows, invalid PersonID/KeyID/Role, dual-algorithm key
// structs, duplicate KeyIDs, and duplicate physical public keys (preventing
// key-alias quorum inflation and signer audit-identity spoofing).
func (tr *TrustRoots) AddKey(k TrustedKey) error {
	if tr == nil {
		return fmt.Errorf("%w: nil TrustRoots", ErrInvalidKey)
	}
	if !isPrintableASCII(k.KeyID, 128) {
		return fmt.Errorf("%w: invalid key ID", ErrInvalidKey)
	}
	if !isPrintableASCII(k.PersonID, 256) {
		return fmt.Errorf("%w: invalid person ID", ErrInvalidKey)
	}
	if !isValidRole(k.Role) {
		return fmt.Errorf("%w: unsupported role", ErrInvalidKey)
	}
	if k.NotBefore.IsZero() || k.NotAfter.IsZero() || !k.NotAfter.After(k.NotBefore) {
		return fmt.Errorf("%w: invalid key validity window", ErrInvalidKey)
	}

	entry := storedKey{
		keyID:       k.KeyID,
		personLower: asciiToLower(k.PersonID),
		role:        k.Role,
		alg:         k.Algorithm,
		notBefore:   k.NotBefore.UTC(),
		notAfter:    k.NotAfter.UTC(),
	}

	switch k.Algorithm {
	case AlgEd25519:
		if k.ECDSA != nil {
			return fmt.Errorf("%w: ed25519 key must not also set ECDSA field", ErrInvalidKey)
		}
		canon, err := CanonicalEd25519Bytes(k.Ed25519)
		if err != nil {
			return err
		}
		pubCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(pubCopy, canon[:])
		entry.ed25519Key = pubCopy
		h := sha256.New()
		h.Write([]byte("ed25519:"))
		h.Write(canon[:])
		copy(entry.fingerprint[:], h.Sum(nil))
	case AlgES256:
		if len(k.Ed25519) != 0 {
			return fmt.Errorf("%w: es256 key must not also set Ed25519 field", ErrInvalidKey)
		}
		sec1, err := ValidateP256PublicKey(k.ECDSA)
		if err != nil {
			return err
		}
		parsed, err := ParseP256Uncompressed(sec1[:])
		if err != nil {
			return err
		}
		entry.ecdsaKey = parsed
		h := sha256.New()
		h.Write([]byte("es256:"))
		h.Write(sec1[:])
		copy(entry.fingerprint[:], h.Sum(nil))
	default:
		return fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidKey, k.Algorithm)
	}

	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.keys == nil {
		tr.keys = make(map[string]storedKey)
	}
	if tr.byFingerprint == nil {
		tr.byFingerprint = make(map[[sha256.Size]byte]string)
	}
	if _, exists := tr.keys[k.KeyID]; exists {
		return fmt.Errorf("%w: duplicate key ID %q", ErrInvalidKey, k.KeyID)
	}
	if prevKeyID, dupKey := tr.byFingerprint[entry.fingerprint]; dupKey {
		return fmt.Errorf("%w: physical public key already registered under key ID %q", ErrInvalidKey, prevKeyID)
	}
	tr.keys[k.KeyID] = entry
	tr.byFingerprint[entry.fingerprint] = k.KeyID
	return nil
}

// VerifyDSSE authenticates env against expectedPayloadType and requiredRole at
// time now, counting distinct verified principals (ASCII-lowercased PersonID)
// AND distinct physical public keys so neither key aliasing nor multi-key
// self-review can inflate the quorum.
func (tr *TrustRoots) VerifyDSSE(
	env *Envelope,
	expectedPayloadType string,
	requiredRole Role,
	minDistinctPersons int,
	now time.Time,
) ([]byte, []string, error) {
	if tr == nil {
		return nil, nil, fmt.Errorf("%w: no trust roots configured", ErrInsufficientQuorum)
	}
	if minDistinctPersons < 1 {
		return nil, nil, fmt.Errorf("%w: minDistinctPersons must be >= 1", ErrInvalidEnvelope)
	}
	if expectedPayloadType == "" || len(expectedPayloadType) > MaxPayloadTypeLen || !utf8.ValidString(expectedPayloadType) || !isValidRole(requiredRole) || now.IsZero() {
		return nil, nil, fmt.Errorf("%w: invalid expectedPayloadType, role, or verification time", ErrInvalidEnvelope)
	}
	if env == nil || env.PayloadType == "" || env.Payload == "" || len(env.Signatures) == 0 {
		return nil, nil, fmt.Errorf("%w: incomplete envelope", ErrInvalidEnvelope)
	}
	if len(env.PayloadType) > MaxPayloadTypeLen || !utf8.ValidString(env.PayloadType) {
		return nil, nil, fmt.Errorf("%w: invalid envelope payloadType", ErrInvalidEnvelope)
	}
	if env.PayloadType != expectedPayloadType {
		return nil, nil, fmt.Errorf("%w: expected %q", ErrPayloadTypeMismatch, expectedPayloadType)
	}
	if len(env.Signatures) > MaxSignatures {
		return nil, nil, fmt.Errorf("%w: %d signatures exceed limit %d", ErrInvalidEnvelope, len(env.Signatures), MaxSignatures)
	}
	if len(env.Payload) > MaxEncodedPayloadBytes {
		return nil, nil, fmt.Errorf("%w: encoded payload exceeds limit", ErrInvalidEnvelope)
	}
	payload, err := DecodeStrictBase64(env.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if len(payload) > MaxDecodedPayloadBytes {
		return nil, nil, fmt.Errorf("%w: decoded payload exceeds limit", ErrInvalidEnvelope)
	}

	// Snapshot candidate keys under RLock so signature verification never holds
	// the lock and concurrent AddKey calls cannot race on tr.keys.
	tr.mu.RLock()
	if len(tr.keys) == 0 {
		tr.mu.RUnlock()
		return nil, nil, fmt.Errorf("%w: no trust roots configured", ErrInsufficientQuorum)
	}
	matchedKeys := make([]*storedKey, len(env.Signatures))
	for i, s := range env.Signatures {
		if k, ok := tr.keys[s.KeyID]; ok {
			cp := k
			matchedKeys[i] = &cp
		}
	}
	tr.mu.RUnlock()

	nowUTC := now.UTC()
	pae := PAE(expectedPayloadType, payload)
	seenPersons := make(map[string]struct{}, len(env.Signatures))
	seenKeys := make(map[[sha256.Size]byte]struct{}, len(env.Signatures))

	for i, s := range env.Signatures {
		k := matchedKeys[i]
		if k == nil || k.role != requiredRole {
			continue
		}
		if nowUTC.Before(k.notBefore) || !nowUTC.Before(k.notAfter) {
			continue
		}
		if len(s.Sig) != base64.StdEncoding.EncodedLen(fixedSigLen) {
			continue
		}
		rawSig, err := DecodeStrictBase64(s.Sig)
		if err != nil || len(rawSig) != fixedSigLen {
			continue
		}
		var valid bool
		switch k.alg {
		case AlgEd25519:
			valid = ed25519.Verify(k.ed25519Key, pae, rawSig)
		case AlgES256:
			valid = VerifyP256Fixed(k.ecdsaKey, pae, rawSig)
		}
		if !valid {
			continue
		}
		// Deduplicate both physical key material and human principal identity.
		if _, dupKey := seenKeys[k.fingerprint]; dupKey {
			continue
		}
		if _, dupPerson := seenPersons[k.personLower]; dupPerson {
			continue
		}
		seenKeys[k.fingerprint] = struct{}{}
		seenPersons[k.personLower] = struct{}{}
	}

	verified := make([]string, 0, len(seenPersons))
	for p := range seenPersons {
		verified = append(verified, p)
	}
	sort.Strings(verified)
	if len(verified) < minDistinctPersons {
		return nil, nil, fmt.Errorf("%w: verified %d distinct %s signers, need %d", ErrInsufficientQuorum, len(verified), requiredRole, minDistinctPersons)
	}
	return payload, verified, nil
}

func asciiToLower(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isPrintableASCII(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}
