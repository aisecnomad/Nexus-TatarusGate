// Package receipts verifies the signed Nexus-Symbiote runtime-receipt/v1
// profile for differential tests. Trust anchors are supplied by the caller.
package receipts

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
)

const (
	schema = "nexus-symbiote/runtime-receipt/v1"
	// MaxLineBytes includes the terminating newline.
	MaxLineBytes = 128 << 10
	maxFile      = 64 << 20
	maxRecords   = 250_000
)

var (
	keyID  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Result describes an entire authenticated chain, including the odd-leaf
// promotion used by the upstream RFC 6962 Merkle root.
//
// Merkle leaf preimages use 0x00 || ASCII(receipt_hash) (e.g.
// 0x00 || "sha256:<64hex>") to match Nexus-Symbiote's upstream Merkle tree
// definition (L-46-1). Anchored is true only when verified against a caller-
// supplied expected head or result (TG-AUD-033). SignerKeyID records the final
// authenticated signer key ID and SignerChanges counts mid-chain signer
// transitions (TG-AUD-080).
type Result struct {
	Count         int
	LastHash      string
	MerkleRoot    string
	Anchored      bool
	SignerKeyID   string
	SignerChanges int
}

// Verify checks every record against a pinned public-key ring without an
// expected head anchor (Result.Anchored will be false). Callers requiring
// suffix-truncation detection must use VerifyWithExpectedHead, VerifyExpected,
// or VerifyChain with a trusted anchor (TG-AUD-033); callers requiring strict
// single-signer continuity across the chain should use VerifySingleSigner
// (TG-AUD-080).
func Verify(data []byte, trusted map[string]ed25519.PublicKey) (Result, error) {
	return VerifyWithExpectedHead(data, trusted, nil)
}

// VerifySingleSigner checks every record against a pinned public-key ring,
// optionally anchors the final head to expected, and rejects any chain that
// switches signer_key_id mid-chain (TG-AUD-080).
func VerifySingleSigner(data []byte, trusted map[string]ed25519.PublicKey, expected *Head) (Result, error) {
	res, err := VerifyWithExpectedHead(data, trusted, expected)
	if err != nil {
		return Result{}, err
	}
	if res.SignerChanges > 0 {
		return Result{}, errors.New("receipt chain switched signers mid-chain")
	}
	return res, nil
}

// VerifyWithExpectedHead checks every record against a pinned public-key ring
// and, when expected is non-nil, requires the final authenticated head to match
// expected (detecting suffix truncation; TG-AUD-033). A failure returns no
// partial result.
func VerifyWithExpectedHead(data []byte, trusted map[string]ed25519.PublicKey, expected *Head) (Result, error) {
	if len(data) > maxFile {
		return Result{}, errors.New("receipt log exceeds the size limit")
	}
	if len(trusted) == 0 {
		return Result{}, errors.New("no trusted public keys")
	}
	seenKeys := make(map[[ed25519.PublicKeySize]byte]struct{}, len(trusted))
	for id, key := range trusted {
		canonicalKey, ok := canonicalEd25519Key(key)
		if !ok {
			return Result{}, errors.New("invalid or non-canonical Ed25519 public key")
		}
		if _, dup := seenKeys[canonicalKey]; dup {
			return Result{}, errors.New("duplicate canonical Ed25519 public key in trust ring")
		}
		seenKeys[canonicalKey] = struct{}{}
		actual, err := signingKeyID(key)
		if err != nil || actual != id {
			return Result{}, errors.New("public key does not match trusted key ID")
		}
	}
	var level [][sha256.Size]byte
	var lastSigner string
	signerChanges := 0
	head, err := verifyStream(bytes.NewReader(data), trusted, func(hash, signer string) {
		level = append(level, sha256.Sum256(append([]byte{0}, hash...)))
		if lastSigner != "" && signer != lastSigner {
			signerChanges++
		}
		lastSigner = signer
	})
	if err != nil {
		return Result{}, err
	}
	if expected != nil && head != *expected {
		return Result{}, errors.New("receipt chain differs from the expected head")
	}
	for len(level) > 1 {
		next := level[:0]
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				break
			}
			var node [1 + 2*sha256.Size]byte
			node[0] = 1
			copy(node[1:], level[i][:])
			copy(node[1+sha256.Size:], level[i+1][:])
			next = append(next, sha256.Sum256(node[:]))
		}
		level = next
	}
	return Result{
		Count:         head.Count,
		LastHash:      head.Hash,
		MerkleRoot:    "sha256:" + hex.EncodeToString(level[0][:]),
		Anchored:      expected != nil,
		SignerKeyID:   lastSigner,
		SignerChanges: signerChanges,
	}, nil
}

// VerifyExpected verifies a receipt log against trusted and additionally checks
// an optional expected Result to detect suffix truncation in key-ring mode.
func VerifyExpected(data []byte, trusted map[string]ed25519.PublicKey, expected *Result) (Result, error) {
	res, err := VerifyWithExpectedHead(data, trusted, nil)
	if err != nil {
		return Result{}, err
	}
	if expected != nil {
		if res.Count != expected.Count || res.LastHash != expected.LastHash || res.MerkleRoot != expected.MerkleRoot {
			return Result{}, errors.New("receipt chain differs from the expected result")
		}
		if expected.SignerKeyID != "" && res.SignerKeyID != expected.SignerKeyID {
			return Result{}, errors.New("receipt chain signer differs from the expected result")
		}
		res.Anchored = true
	}
	return res, nil
}

// Head records the authenticated chain length and final receipt hash.
type Head struct {
	Count int
	Hash  string
}

// VerifyChain authenticates a JSONL stream against a pinned key.
// A trusted expected head also detects removal of a valid suffix.
func VerifyChain(input io.Reader, key ed25519.PublicKey, expected *Head) (Head, error) {
	signer, err := signingKeyID(key)
	if err != nil {
		return Head{}, err
	}
	head, err := verifyStream(input, map[string]ed25519.PublicKey{signer: key}, nil)
	if err != nil {
		return Head{}, err
	}
	if expected != nil && head != *expected {
		return Head{}, errors.New("receipt chain differs from the expected head")
	}
	return head, nil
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

func signingKeyID(key ed25519.PublicKey) (string, error) {
	if len(key) != ed25519.PublicKeySize {
		return "", errors.New("invalid Ed25519 public key size")
	}
	canonical, ok := canonicalEd25519Key(key)
	if !ok {
		if isSmallOrderEd25519(key) {
			return "", errors.New("small-order Ed25519 public key rejected")
		}
		return "", errors.New("non-canonical Ed25519 public key rejected")
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(canonical[:]))
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(der)
	return hex.EncodeToString(hash[:]), nil
}

func verifyStream(input io.Reader, trusted map[string]ed25519.PublicKey, onVerified func(hash, signer string)) (Head, error) {
	if input == nil {
		return Head{}, errors.New("missing receipt stream")
	}
	reader := bufio.NewReaderSize(input, MaxLineBytes)
	head := Head{Hash: "sha256:" + strings.Repeat("0", 64)}
	total := 0
	for {
		line, err := reader.ReadSlice('\n')
		switch {
		case errors.Is(err, io.EOF) && len(line) == 0:
			if head.Count == 0 {
				return Head{}, errors.New("empty receipt chain")
			}
			return head, nil
		case errors.Is(err, io.EOF):
			return Head{}, errors.New("receipt lacks its terminating newline")
		case errors.Is(err, bufio.ErrBufferFull):
			return Head{}, errors.New("receipt exceeds the line limit")
		case err != nil:
			return Head{}, fmt.Errorf("read receipt: %w", err)
		}
		total += len(line)
		if total > maxFile {
			return Head{}, errors.New("receipt log exceeds the size limit")
		}
		if bytes.ContainsAny(line, "\v\f") {
			return Head{}, fmt.Errorf("receipt %d: non-JSON whitespace rejected", head.Count)
		}
		if len(bytes.Trim(line, " \t\r\n\v\f")) == 0 {
			return Head{}, fmt.Errorf("receipt %d: blank line in receipt chain", head.Count)
		}
		if head.Count == maxRecords {
			return Head{}, errors.New("receipt count exceeds limit")
		}
		hash, signer, err := verifyRecord(line, head.Count, head.Hash, trusted)
		if err != nil {
			return Head{}, fmt.Errorf("receipt %d: %w", head.Count, err)
		}
		head = Head{Count: head.Count + 1, Hash: hash}
		if onVerified != nil {
			onVerified(hash, signer)
		}
	}
}

func verifyRecord(line []byte, seq int, prev string, trusted map[string]ed25519.PublicKey) (string, string, error) {
	value, err := jcs.ParseStrict(line, jcs.ParseOptions{MaxBytes: MaxLineBytes, MaxDepth: 4})
	if err != nil {
		return "", "", err
	}
	obj, ok := value.(map[string]any)
	if !ok || len(obj) != 28 {
		return "", "", errors.New("invalid v1 field set")
	}
	for name, v := range obj {
		if !validField(name, v) {
			return "", "", fmt.Errorf("invalid v1 field %q", name)
		}
	}
	if obj["schema_version"] != schema || obj["seq"] != json.Number(strconv.Itoa(seq)) || obj["prev_hash"] != prev {
		return "", "", errors.New("receipt schema, sequence or previous hash mismatch")
	}
	wanted := obj["receipt_hash"].(string)
	signerID := obj["signer_key_id"].(string)
	key, ok := trusted[signerID]
	if !ok {
		return "", "", errors.New("receipt signer key is not trusted")
	}
	encoded := obj["signature"].(string)
	delete(obj, "receipt_hash")
	delete(obj, "signer_key_id")
	delete(obj, "signature")
	body, err := jcs.Canonicalize(obj)
	if err != nil {
		return "", "", err
	}
	if jcs.SHA256Digest(body) != wanted {
		return "", "", errors.New("receipt hash mismatch")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != encoded {
		return "", "", errors.New("invalid encoded Ed25519 signature")
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(schema+"\n"), body...), sig) {
		return "", "", errors.New("receipt signature is not authenticated")
	}
	return wanted, signerID, nil
}

func validField(name string, value any) bool {
	text, isString := value.(string)
	switch name {
	case "schema_version", "server_id", "tool_name", "action", "resource":
		return isString
	case "reason":
		return isString && text != "" && utf8.RuneCountInString(text) <= 128
	case "time":
		if !isString || text == "" || utf8.RuneCountInString(text) > 64 {
			return false
		}
		_, err := time.Parse(time.RFC3339Nano, text)
		return err == nil
	case "seq":
		_, ok := value.(json.Number)
		return ok
	case "admitted":
		_, ok := value.(bool)
		return ok
	case "prev_hash", "receipt_hash":
		return isString && digest.MatchString(text)
	case "signature":
		return isString && len(text) == base64.StdEncoding.EncodedLen(ed25519.SignatureSize)
	case "signer_key_id":
		return isString && keyID.MatchString(text)
	case "store_id", "tenant", "deployment_id", "agent_id", "workload_identity", "approval_actor":
		return value == nil || isString
	case "request_digest", "trust_digest", "snapshot_digest", "approval_digest":
		return value == nil || (isString && digest.MatchString(text))
	case "trust_serial", "snapshot_serial":
		if value == nil {
			return true
		}
		n, ok := value.(json.Number)
		if !ok {
			return false
		}
		_, err := n.Int64()
		return err == nil
	case "trust_signers", "snapshot_signers", "approval_signers":
		list, ok := value.([]any)
		if !ok {
			return false
		}
		for _, entry := range list {
			id, ok := entry.(string)
			if !ok || !keyID.MatchString(id) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
