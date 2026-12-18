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

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/ed25519util"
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
// The input of a leaf is not the 32 raw bytes of a receipt's digest. It is
// the receipt_hash string as the record carries it: the 71 ASCII bytes
// "sha256:" followed by 64 lower-case hex digits. A leaf is therefore
// SHA-256(0x00 || those 71 bytes), as Nexus-Symbiote computes it, and an
// interior node is SHA-256(0x01 || left || right) over raw 32-byte hashes.
// A verifier that hashes the raw digest gets a different root.
type Result struct {
	Count       int
	LastHash    string
	MerkleRoot  string
	SignerSpans []SignerSpan
}

// SignerSpan is a maximal run of records signed by one key, in chain order.
// From is inclusive and To is exclusive, both counts of records.
type SignerSpan struct {
	From  int
	To    int
	KeyID string
}

// ExpectedHead is the chain length and final receipt hash a caller must
// already know. Verify refuses a log that does not end there, including one
// whose valid suffix was removed.
type ExpectedHead struct {
	Count    int
	LastHash string
}

// Verify checks every record against a pinned public-key ring and expected.
// expected.Count must be positive and expected.LastHash must be set. A failure
// returns no partial result. Limits and newline framing follow the v1 verifier.
func Verify(data []byte, trusted map[string]ed25519.PublicKey, expected ExpectedHead) (Result, error) {
	if expected.Count <= 0 || expected.LastHash == "" {
		return Result{}, errors.New("receipt verification requires an expected head")
	}
	res, err := verifyUnanchored(data, trusted)
	if err != nil {
		return Result{}, err
	}
	if res.Count != expected.Count || res.LastHash != expected.LastHash {
		return Result{}, errors.New("receipt chain differs from the expected head")
	}
	if err := monotonicSigners(res.SignerSpans); err != nil {
		return Result{}, err
	}
	return res, nil
}

func verifyUnanchored(data []byte, trusted map[string]ed25519.PublicKey) (Result, error) {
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
	var spans []SignerSpan
	head, err := verifyStream(bytes.NewReader(data), trusted, func(hash string) {
		level = append(level, sha256.Sum256(append([]byte{0}, hash...)))
	}, &spans)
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
	return Result{
		Count:       head.Count,
		LastHash:    head.Hash,
		MerkleRoot:  "sha256:" + hex.EncodeToString(level[0][:]),
		SignerSpans: spans,
	}, nil
}

func monotonicSigners(spans []SignerSpan) error {
	seen := make(map[string]struct{}, len(spans))
	var previous string
	for _, span := range spans {
		if span.KeyID == previous {
			continue
		}
		if _, back := seen[span.KeyID]; back {
			return errors.New("signer key returned after a later key")
		}
		if previous != "" {
			seen[previous] = struct{}{}
		}
		previous = span.KeyID
	}
	return nil
}

// VerifyExpected verifies a receipt log against trusted and additionally checks
// an optional expected Result to detect suffix truncation in key-ring mode.
func VerifyExpected(data []byte, trusted map[string]ed25519.PublicKey, expected *Result) (Result, error) {
	if expected == nil || expected.Count <= 0 || expected.LastHash == "" {
		return Result{}, errors.New("receipt verification requires an expected head")
	}
	res, err := Verify(data, trusted, ExpectedHead{Count: expected.Count, LastHash: expected.LastHash})
	if err != nil {
		return Result{}, err
	}
	if res.MerkleRoot != expected.MerkleRoot && expected.MerkleRoot != "" {
		return Result{}, errors.New("receipt chain differs from the expected result")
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
	head, err := verifyStream(input, map[string]ed25519.PublicKey{signer: key}, nil, nil)
	if err != nil {
		return Head{}, err
	}
	if expected != nil && head != *expected {
		return Head{}, errors.New("receipt chain differs from the expected head")
	}
	return head, nil
}

func canonicalEd25519Key(pub ed25519.PublicKey) ([ed25519.PublicKeySize]byte, bool) {
	return ed25519util.CanonicalKey(pub)
}

func signingKeyID(key ed25519.PublicKey) (string, error) {
	if len(key) != ed25519.PublicKeySize {
		return "", errors.New("invalid Ed25519 public key size")
	}
	canonical, ok := canonicalEd25519Key(key)
	if !ok {
		if ed25519util.IsSmallOrder(key) {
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

func verifyStream(input io.Reader, trusted map[string]ed25519.PublicKey, onVerified func(string), spans *[]SignerSpan) (Head, error) {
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
		if len(bytes.TrimSpace(bytes.TrimRight(line, "\n"))) == 0 {
			return Head{}, fmt.Errorf("receipt %d: blank line", head.Count)
		}
		if head.Count == maxRecords {
			return Head{}, errors.New("receipt count exceeds limit")
		}
		hash, signerID, err := verifyRecord(line, head.Count, head.Hash, trusted)
		if err != nil {
			return Head{}, fmt.Errorf("receipt %d: %w", head.Count, err)
		}
		if spans != nil {
			if len(*spans) == 0 || (*spans)[len(*spans)-1].KeyID != signerID {
				*spans = append(*spans, SignerSpan{From: head.Count, To: head.Count + 1, KeyID: signerID})
			} else {
				(*spans)[len(*spans)-1].To = head.Count + 1
			}
		}
		head = Head{Count: head.Count + 1, Hash: hash}
		if onVerified != nil {
			onVerified(hash)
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
	signerID, _ := obj["signer_key_id"].(string)
	key := trusted[signerID]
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
		raw := string(n)
		if raw == "" || strings.HasPrefix(raw, "-") {
			return false
		}
		parsed, err := strconv.ParseUint(raw, 10, 64)
		return err == nil && parsed <= jcs.MaxSafeInteger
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
