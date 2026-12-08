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
	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/trust"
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
// supplied expected head via VerifyWithExpectedHead or VerifySingleSigner
// (TG-AUD-033). SignerKeyID records the authenticated signer key ID of the
// chain (and SignerChanges counts mid-chain signer transitions; TG-AUD-080).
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
// suffix-truncation detection must use VerifyWithExpectedHead or VerifyChain
// with a trusted *Head (TG-AUD-033); callers requiring strict single-signer
// continuity across the chain should use VerifySingleSigner (TG-AUD-080).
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
	for id, key := range trusted {
		actual, err := signingKeyID(key)
		if err != nil {
			return Result{}, fmt.Errorf("invalid trusted public key for %q: %w", id, err)
		}
		if actual != id {
			return Result{}, errors.New("public key does not match trusted key ID")
		}
	}
	var level [][sha256.Size]byte
	var lastSigner string
	signerChanges := 0
	head, err := verifyStream(bytes.NewReader(data), trusted, func(hash, signer string) {
		// Upstream Nexus-Symbiote leaf preimage: 0x00 || ASCII("sha256:<hex>") (L-46-1).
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

func signingKeyID(key ed25519.PublicKey) (string, error) {
	if err := trust.ValidateEd25519PublicKey(key); err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(key)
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
		// Refuse blank or whitespace-only lines rather than silently skipping them (TG-AUD-033).
		if len(bytes.Trim(line, " \t\r\n\v\f")) == 0 {
			return Head{}, errors.New("blank line in receipt chain")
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
	sig, err := trust.DecodeStrictBase64(encoded)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", "", errors.New("invalid encoded Ed25519 signature")
	}
	if err := trust.ValidateEd25519PublicKey(key); err != nil {
		return "", "", errors.New("receipt signer key is invalid or weak")
	}
	if !ed25519.Verify(key, append([]byte(schema+"\n"), body...), sig) {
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
