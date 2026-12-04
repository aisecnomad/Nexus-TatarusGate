// Package receipt verifies the signed Nexus-Symbiote runtime receipt
// projection for differential tests.
package receipt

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
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
)

const (
	schema            = "nexus-symbiote/runtime-receipt/v1"
	genesis           = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	maxLineBytes      = 128 * 1024
	maxLogBytes       = 64 * 1024 * 1024
	maxReceiptCount   = 250_000
	receiptFieldCount = 28
)

// Head identifies the authenticated count and final hash of a receipt chain.
type Head struct {
	Count int
	Hash  string
}

// VerifyChain checks a JSONL receipt export against an independently pinned key.
// Supplying a trusted expected head also detects removal of a valid suffix.
func VerifyChain(input io.Reader, key ed25519.PublicKey, expected *Head) (Head, error) {
	if len(key) != ed25519.PublicKeySize {
		return Head{}, errors.New("receipt: invalid trusted Ed25519 key")
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return Head{}, fmt.Errorf("receipt: encode trusted key: %w", err)
	}
	keyDigest := sha256.Sum256(der)
	signer := hex.EncodeToString(keyDigest[:])

	reader := bufio.NewReaderSize(input, maxLineBytes)
	head := Head{Hash: genesis}
	total := 0
	for {
		line, err := reader.ReadSlice('\n')
		switch {
		case errors.Is(err, io.EOF) && len(line) == 0:
			// The EOF is the only point where a complete head may be returned.
			if head.Count == 0 {
				return Head{}, errors.New("receipt: empty chain")
			}
			if expected != nil && head != *expected {
				return Head{}, errors.New("receipt: chain differs from the expected head")
			}
			return head, nil
		case errors.Is(err, io.EOF):
			return Head{}, errors.New("receipt: final entry lacks its newline")
		case errors.Is(err, bufio.ErrBufferFull):
			return Head{}, errors.New("receipt: entry exceeds the line limit")
		case err != nil:
			return Head{}, fmt.Errorf("receipt: read: %w", err)
		}
		total += len(line)
		if total > maxLogBytes {
			return Head{}, errors.New("receipt: log exceeds the size limit")
		}
		if len(bytes.Trim(line, " \t\r\n\v\f")) == 0 {
			continue
		}
		if head.Count == maxReceiptCount {
			return Head{}, errors.New("receipt: chain exceeds the entry limit")
		}
		digest, err := verifyEntry(line, head, key, signer)
		if err != nil {
			return Head{}, fmt.Errorf("receipt %d: %w", head.Count, err)
		}
		head = Head{Count: head.Count + 1, Hash: digest}
	}
}

func verifyEntry(line []byte, previous Head, key ed25519.PublicKey, signer string) (string, error) {
	raw, err := jcs.ParseStrict(line, jcs.ParseOptions{MaxBytes: maxLineBytes, MaxDepth: 4})
	if err != nil {
		return "", fmt.Errorf("parse entry: %w", err)
	}
	fields, ok := raw.(map[string]any)
	if !ok || !validFields(fields) {
		return "", errors.New("invalid v1 receipt fields")
	}
	if fields["seq"] != json.Number(strconv.Itoa(previous.Count)) ||
		fields["prev_hash"] != previous.Hash {
		return "", errors.New("sequence or predecessor does not match")
	}
	if fields["signer_key_id"] != signer {
		return "", errors.New("signer does not match the trusted key")
	}
	encoded := fields["signature"].(string)
	signature, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		base64.StdEncoding.EncodeToString(signature) != encoded {
		return "", errors.New("invalid Ed25519 signature encoding")
	}
	digest := fields["receipt_hash"].(string)
	delete(fields, "receipt_hash")
	delete(fields, "signer_key_id")
	delete(fields, "signature")
	body, err := jcs.Canonicalize(fields)
	if err != nil {
		return "", err
	}
	if jcs.SHA256Digest(body) != digest {
		return "", errors.New("receipt hash does not match")
	}
	if !ed25519.Verify(key, append([]byte(schema+"\n"), body...), signature) {
		return "", errors.New("invalid Ed25519 signature")
	}
	return digest, nil
}

func validFields(fields map[string]any) bool {
	if len(fields) != receiptFieldCount || fields["schema_version"] != schema {
		return false
	}
	if _, ok := fields["admitted"].(bool); !ok {
		return false
	}
	if _, ok := fields["seq"].(json.Number); !ok {
		return false
	}
	if !boundedText(fields["reason"], 128) || !boundedText(fields["time"], 64) ||
		!boundedText(fields["signature"], 1024) || !hexDigest(fields["signer_key_id"]) {
		return false
	}
	for _, name := range []string{"server_id", "tool_name", "action", "resource"} {
		if _, ok := fields[name].(string); !ok {
			return false
		}
	}
	for _, name := range []string{"store_id", "tenant", "deployment_id", "agent_id", "workload_identity", "approval_actor"} {
		value, present := fields[name]
		_, isText := value.(string)
		if !present || (value != nil && !isText) {
			return false
		}
	}
	for _, name := range []string{"prev_hash", "receipt_hash"} {
		if !receiptDigest(fields[name]) {
			return false
		}
	}
	for _, name := range []string{"request_digest", "trust_digest", "snapshot_digest", "approval_digest"} {
		value, present := fields[name]
		if !present || (value != nil && !receiptDigest(value)) {
			return false
		}
	}
	for _, name := range []string{"trust_serial", "snapshot_serial"} {
		value, present := fields[name]
		if !present || (value != nil && !integer(value)) {
			return false
		}
	}
	for _, name := range []string{"trust_signers", "snapshot_signers", "approval_signers"} {
		keys, ok := fields[name].([]any)
		if !ok {
			return false
		}
		for _, key := range keys {
			if !hexDigest(key) {
				return false
			}
		}
	}
	return true
}

func boundedText(value any, limit int) bool {
	text, ok := value.(string)
	return ok && text != "" && utf8.RuneCountInString(text) <= limit
}

func integer(value any) bool {
	number, ok := value.(json.Number)
	if !ok {
		return false
	}
	_, err := number.Int64()
	return err == nil
}

func receiptDigest(value any) bool {
	text, ok := value.(string)
	digest, prefixed := strings.CutPrefix(text, "sha256:")
	return ok && prefixed && hexDigest(digest)
}

func hexDigest(value any) bool {
	text, ok := value.(string)
	if !ok || len(text) != 64 {
		return false
	}
	for _, char := range text {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}
