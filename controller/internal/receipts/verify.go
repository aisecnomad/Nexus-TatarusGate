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
type Result struct {
	Count      int
	LastHash   string
	MerkleRoot string
}

// Verify checks every record against a pinned public-key ring. A failure
// returns no partial result. Limits and newline framing follow the v1 verifier.
func Verify(data []byte, trusted map[string]ed25519.PublicKey) (Result, error) {
	if len(data) > maxFile {
		return Result{}, errors.New("receipt log exceeds the size limit")
	}
	if len(trusted) == 0 {
		return Result{}, errors.New("no trusted public keys")
	}
	for id, key := range trusted {
		actual, err := signingKeyID(key)
		if err != nil || actual != id {
			return Result{}, errors.New("public key does not match trusted key ID")
		}
	}
	var level [][sha256.Size]byte
	head, err := verifyStream(bytes.NewReader(data), trusted, func(hash string) {
		level = append(level, sha256.Sum256(append([]byte{0}, hash...)))
	})
	if err != nil {
		return Result{}, err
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
	return Result{Count: head.Count, LastHash: head.Hash, MerkleRoot: "sha256:" + hex.EncodeToString(level[0][:])}, nil
}

// Head records the authenticated chain length and final receipt hash.
type Head struct {
	Count int
	Hash  string
}

// VerifyChain authenticates a bounded JSONL stream against a pinned key.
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

func signingKeyID(key ed25519.PublicKey) (string, error) {
	if len(key) != ed25519.PublicKeySize {
		return "", errors.New("invalid Ed25519 public key size")
	}
	if isSmallOrderEd25519(key) {
		return "", errors.New("small-order Ed25519 public key rejected")
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(der)
	return hex.EncodeToString(hash[:]), nil
}

func verifyStream(input io.Reader, trusted map[string]ed25519.PublicKey, onVerified func(string)) (Head, error) {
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
		if len(bytes.Trim(line, " \t\r\n\v\f")) == 0 {
			continue
		}
		if head.Count == maxRecords {
			return Head{}, errors.New("receipt count exceeds limit")
		}
		hash, err := verifyRecord(line, head.Count, head.Hash, trusted)
		if err != nil {
			return Head{}, fmt.Errorf("receipt %d: %w", head.Count, err)
		}
		head = Head{Count: head.Count + 1, Hash: hash}
		if onVerified != nil {
			onVerified(hash)
		}
	}
}

func verifyRecord(line []byte, seq int, prev string, trusted map[string]ed25519.PublicKey) (string, error) {
	value, err := jcs.ParseStrict(line, jcs.ParseOptions{MaxBytes: MaxLineBytes, MaxDepth: 4})
	if err != nil {
		return "", err
	}
	obj, ok := value.(map[string]any)
	if !ok || len(obj) != 28 {
		return "", errors.New("invalid v1 field set")
	}
	for name, v := range obj {
		if !validField(name, v) {
			return "", fmt.Errorf("invalid v1 field %q", name)
		}
	}
	if obj["schema_version"] != schema || obj["seq"] != json.Number(strconv.Itoa(seq)) || obj["prev_hash"] != prev {
		return "", errors.New("receipt schema, sequence or previous hash mismatch")
	}
	wanted := obj["receipt_hash"].(string)
	key := trusted[obj["signer_key_id"].(string)]
	encoded := obj["signature"].(string)
	delete(obj, "receipt_hash")
	delete(obj, "signer_key_id")
	delete(obj, "signature")
	body, err := jcs.Canonicalize(obj)
	if err != nil {
		return "", err
	}
	if jcs.SHA256Digest(body) != wanted {
		return "", errors.New("receipt hash mismatch")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != encoded {
		return "", errors.New("invalid encoded Ed25519 signature")
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(schema+"\n"), body...), sig) {
		return "", errors.New("receipt signature is not authenticated")
	}
	return wanted, nil
}

func validField(name string, value any) bool {
	text, isString := value.(string)
	switch name {
	case "schema_version", "server_id", "tool_name", "action", "resource":
		return isString
	case "reason":
		return isString && text != "" && utf8.RuneCountInString(text) <= 128
	case "time":
		return isString && text != "" && utf8.RuneCountInString(text) <= 64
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
