// The TatarusGate Audit Ledger wire format (ADR 0009, amendment of 2026-12-09).
//
// VerifyExport checks one replica's exported chain the way the Rust ledger
// (crates/tatarus-audit-ledger, export.rs) does: the node's certificate chain
// against the pinned trust roots, every receipt as a DSSE envelope signed by
// the enrolled Ed25519 node key over an RFC 8785 canonical payload, the hash
// chain (contiguous sequence numbers, prev_receipt_hash continuity, so no gap
// and no fork), the receipt_hash rule, the RFC 6962 Merkle tree over the
// canonical payload bytes, and every checkpoint record with its ES256 ledger
// countersignature when one is present. Both verifiers run the corpus under
// tests/fixtures/receipts and must agree on every case.

package receipts

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/dsse"
	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/ed25519util"
	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/controller/pkg/trust"
)

// Schema identifiers and DSSE payload types of the ledger's records. They are
// the constants of the same names in tatarus-audit-ledger and tatarus-trust.
const (
	ExportSchema     = "tatarusgate/chain-export/v1"
	ReceiptSchema    = "tatarusgate/receipt/v1"
	CheckpointSchema = "tatarusgate/audit-checkpoint/v1"

	countersignatureSchema = "tatarusgate/ledger-countersignature/v1"
	trustRootsSchema       = "tatarusgate/trust-roots/v1"
	keyCertificateSchema   = "tatarusgate/key-certificate/v1"

	receiptPayloadType          = "application/vnd.tatarusgate.receipt.v1+json"
	checkpointPayloadType       = "application/vnd.tatarusgate.checkpoint.v1+json"
	keyCertificatePayloadType   = "application/vnd.tatarusgate.key-certificate.v1+json"
	countersignaturePayloadType = "application/vnd.tatarusgate.ledger-countersignature.v1+json"

	classEnrolmentRoot    = "enrolment"
	classLedgerCheckpoint = "ledger_checkpoint"
	classEnrolmentSigning = "enrolment_signing"
	classNodeAudit        = "node_audit"
)

// Bounds, as the Rust side has them.
const (
	maxExportBytes            = 64 << 20
	maxTrustRootsBytes        = 1 << 20
	maxAuditPayloadBytes      = 64 << 10 // tatarus-audit-ledger MAX_AUDIT_ENVELOPE_BYTES
	maxCertificatePayload     = 16 << 10 // tatarus-trust MAX_CERTIFICATE_BYTES
	maxSignatures             = 16       // tatarus-crypto dsse MAX_SIGNATURES
	maxReceiptClockSkewMillis = 60_000   // MAX_RECEIPT_CLOCK_SKEW
	checkpointIntervalMillis  = 10_000   // CHECKPOINT_INTERVAL
	workingKeyTTLMillis       = 12 * 60 * 60 * 1000
	nodeAuditKeyMaxLifeMillis = 30 * 24 * 60 * 60 * 1000
	maxJSONDepth              = 16
	maxReceiptsPerExport      = 1 << 24 // ReplicaLimits::DEFAULT max_receipts
)

// ErrRefused is wrapped by every refusal of VerifyExport. The text after it
// names the record and the rule for an operator; a peer learns only that the
// export was refused.
var ErrRefused = errors.New("receipts: export refused")

var (
	hexDigest  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hexSerial  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	keyIDShape = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
)

// ExportSummary is what a verified export established.
type ExportSummary struct {
	NodeID       string
	PodUID       string // empty when the replica is not pod-bound
	Count        int
	LastLinkHash string // 64 lowercase hex characters
	MerkleRoot   string // 64 lowercase hex characters
	Checkpoints  int
}

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))
}

// VerifyExport verifies a tatarusgate/chain-export/v1 document against a
// tatarusgate/trust-roots/v1 document. It returns no partial result.
func VerifyExport(trustRootsDoc, export []byte) (ExportSummary, error) {
	roots, err := parseTrustRoots(trustRootsDoc)
	if err != nil {
		return ExportSummary{}, err
	}
	if len(export) > maxExportBytes {
		return ExportSummary{}, refuse("export exceeds %d bytes", maxExportBytes)
	}
	top, err := parseObject(export, maxExportBytes, maxJSONDepth, 0)
	if err != nil {
		return ExportSummary{}, refuse("export: %v", err)
	}
	if err := exactKeys(top, []string{"schema", "enrolled_at", "as_of", "node_chain", "receipts", "checkpoints"}, nil); err != nil {
		return ExportSummary{}, refuse("export: %v", err)
	}
	if s, ok := top["schema"].(string); !ok || s != ExportSchema {
		return ExportSummary{}, refuse("export schema is not %s", ExportSchema)
	}
	enrolledAt, err := millis(top["enrolled_at"])
	if err != nil {
		return ExportSummary{}, refuse("enrolled_at: %v", err)
	}
	asOf, err := millis(top["as_of"])
	if err != nil {
		return ExportSummary{}, refuse("as_of: %v", err)
	}
	receipts, ok := top["receipts"].([]any)
	if !ok {
		return ExportSummary{}, refuse("receipts must be an array")
	}
	checkpoints, ok := top["checkpoints"].([]any)
	if !ok {
		return ExportSummary{}, refuse("checkpoints must be an array")
	}
	if len(receipts) == 0 {
		return ExportSummary{}, refuse("an export must hold at least one receipt")
	}
	if len(receipts) > maxReceiptsPerExport {
		return ExportSummary{}, refuse("more receipts than one replica may hold")
	}

	// The node chain, judged at enrolment and at the instant of the export,
	// as the ledger judges it when it registers the chain and appends live.
	chain, err := verifyNodeChain(top["node_chain"], roots, enrolledAt)
	if err != nil {
		return ExportSummary{}, err
	}
	if _, err := verifyNodeChain(top["node_chain"], roots, asOf); err != nil {
		return ExportSummary{}, err
	}

	state := &chainState{}
	for i, raw := range receipts {
		if err := state.appendReceipt(raw, chain, asOf); err != nil {
			return ExportSummary{}, refuse("receipt %d: %v", i+1, err)
		}
	}

	var prev *checkpointRecord
	for i, raw := range checkpoints {
		record, err := state.verifyCheckpoint(raw, chain, roots, prev, enrolledAt)
		if err != nil {
			return ExportSummary{}, refuse("checkpoint %d: %v", i+1, err)
		}
		prev = record
	}

	root := merkleRoot(state.leaves)
	summary := ExportSummary{
		NodeID:       chain.node.subject,
		Count:        len(state.links),
		LastLinkHash: hex.EncodeToString(state.links[len(state.links)-1][:]),
		MerkleRoot:   hex.EncodeToString(root[:]),
		Checkpoints:  len(checkpoints),
	}
	if chain.node.podUID != nil {
		summary.PodUID = *chain.node.podUID
	}
	return summary, nil
}

// ---- strict JSON helpers ----

func parseObject(raw []byte, maxBytes, maxDepth, maxNodes int) (map[string]any, error) {
	v, err := jcs.ParseStrict(raw, jcs.ParseOptions{MaxBytes: maxBytes, MaxDepth: maxDepth, MaxNodes: maxNodes})
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	return obj, nil
}

// exactKeys refuses an object with a required key missing or a key outside
// required and optional, as serde's deny_unknown_fields does.
func exactKeys(obj map[string]any, required, optional []string) error {
	for _, k := range required {
		if _, ok := obj[k]; !ok {
			return fmt.Errorf("missing member %q", k)
		}
	}
	for k := range obj {
		known := false
		for _, r := range required {
			if k == r {
				known = true
			}
		}
		for _, o := range optional {
			if k == o {
				known = true
			}
		}
		if !known {
			return fmt.Errorf("unknown member %q", k)
		}
	}
	return nil
}

func millis(v any) (int64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("not a number")
	}
	i, err := n.Int64()
	if err != nil {
		return 0, errors.New("not a 64-bit integer")
	}
	if i < 0 {
		return 0, errors.New("negative instant")
	}
	return i, nil
}

func unsigned(v any) (uint64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("not a number")
	}
	if strings.ContainsAny(string(n), "-.eE") {
		return 0, errors.New("not an unsigned integer")
	}
	var u uint64
	if _, err := fmt.Sscan(string(n), &u); err != nil {
		return 0, errors.New("not an unsigned integer")
	}
	return u, nil
}

func text(obj map[string]any, key string) (string, error) {
	s, ok := obj[key].(string)
	if !ok || s == "" {
		return "", fmt.Errorf("%s must be a non-empty string", key)
	}
	return s, nil
}

func optionalText(obj map[string]any, key string) (*string, error) {
	v, present := obj[key]
	if !present {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return nil, fmt.Errorf("%s must be a non-empty string when present", key)
	}
	return &s, nil
}

func digestText(obj map[string]any, key string) (string, error) {
	s, err := text(obj, key)
	if err != nil {
		return "", err
	}
	if !hexDigest.MatchString(s) {
		return "", fmt.Errorf("%s must be 64 lowercase hex characters", key)
	}
	return s, nil
}

func optionalDigest(obj map[string]any, key string) (*string, error) {
	v, present := obj[key]
	if !present {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok || !hexDigest.MatchString(s) {
		return nil, fmt.Errorf("%s must be 64 lowercase hex characters when present", key)
	}
	return &s, nil
}

func oneOf(obj map[string]any, key string, allowed ...string) (string, error) {
	s, err := text(obj, key)
	if err != nil {
		return "", err
	}
	for _, a := range allowed {
		if s == a {
			return s, nil
		}
	}
	return "", fmt.Errorf("%s has an unknown value", key)
}

func samePointer(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func hexOf(sum [sha256.Size]byte) string {
	return hex.EncodeToString(sum[:])
}

// ---- public keys: JWK form, RFC 7638 thumbprint, Ed25519 or ES256 ----

type publicKey struct {
	kid string
	ed  ed25519.PublicKey
	ec  *ecdsa.PublicKey
}

func parseJWK(v any) (*publicKey, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("key must be a JWK object")
	}
	kty, _ := obj["kty"].(string)
	crv, _ := obj["crv"].(string)
	x, _ := obj["x"].(string)
	switch {
	case kty == "OKP" && crv == "Ed25519":
		if err := exactKeys(obj, []string{"crv", "kty", "x"}, nil); err != nil {
			return nil, err
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(x)
		if err != nil || base64.RawURLEncoding.EncodeToString(raw) != x || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("Ed25519 JWK x is not a 32-byte base64url value")
		}
		canonical, ok := ed25519util.CanonicalKey(ed25519.PublicKey(raw))
		if !ok {
			return nil, errors.New("Ed25519 key is small-order or non-canonical")
		}
		thumb := fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, x)
		return &publicKey{kid: thumbprint(thumb), ed: ed25519.PublicKey(canonical[:])}, nil
	case kty == "EC" && crv == "P-256":
		if err := exactKeys(obj, []string{"crv", "kty", "x", "y"}, nil); err != nil {
			return nil, err
		}
		y, _ := obj["y"].(string)
		xb, err := base64.RawURLEncoding.Strict().DecodeString(x)
		if err != nil || base64.RawURLEncoding.EncodeToString(xb) != x || len(xb) != 32 {
			return nil, errors.New("P-256 JWK x is not a 32-byte base64url value")
		}
		yb, err := base64.RawURLEncoding.Strict().DecodeString(y)
		if err != nil || base64.RawURLEncoding.EncodeToString(yb) != y || len(yb) != 32 {
			return nil, errors.New("P-256 JWK y is not a 32-byte base64url value")
		}
		sec1 := make([]byte, 0, 65)
		sec1 = append(sec1, 0x04)
		sec1 = append(sec1, xb...)
		sec1 = append(sec1, yb...)
		ec, err := trust.ParseP256Uncompressed(sec1)
		if err != nil {
			return nil, err
		}
		thumb := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, x, y)
		return &publicKey{kid: thumbprint(thumb), ec: ec}, nil
	default:
		return nil, errors.New("key is neither an Ed25519 nor a P-256 JWK")
	}
}

func thumbprint(canonicalJWK string) string {
	sum := sha256.Sum256([]byte(canonicalJWK))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// verify checks a DSSE signature over message: Ed25519 directly, ES256 as the
// fixed-width r||s form over SHA-256 of the message, which is what the Rust
// signer produces.
func (k *publicKey) verify(message, sig []byte) bool {
	switch {
	case k.ed != nil:
		return len(sig) == ed25519.SignatureSize && ed25519.Verify(k.ed, message, sig)
	case k.ec != nil:
		return trust.VerifyP256Fixed(k.ec, message, sig)
	default:
		return false
	}
}

// ---- DSSE envelopes ----

type signature struct {
	keyID string
	sig   []byte
}

type envelope struct {
	payloadType string
	payload     []byte
	signatures  []signature
}

func parseEnvelope(v any, maxPayload int) (*envelope, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("envelope must be an object")
	}
	if err := exactKeys(obj, []string{"payloadType", "payload", "signatures"}, nil); err != nil {
		return nil, err
	}
	pt, ok := obj["payloadType"].(string)
	if !ok || pt == "" || len(pt) > dsse.MaxPayloadTypeLen {
		return nil, errors.New("invalid payloadType")
	}
	encoded, ok := obj["payload"].(string)
	if !ok {
		return nil, errors.New("payload must be a string")
	}
	payload, err := trust.DecodeStrictBase64(encoded)
	if err != nil {
		return nil, errors.New("payload is not canonical base64")
	}
	if len(payload) > maxPayload {
		return nil, fmt.Errorf("payload exceeds %d bytes", maxPayload)
	}
	list, ok := obj["signatures"].([]any)
	if !ok {
		return nil, errors.New("signatures must be an array")
	}
	if len(list) == 0 || len(list) > maxSignatures {
		return nil, errors.New("envelope must carry 1 to 16 signatures")
	}
	env := &envelope{payloadType: pt, payload: payload}
	for _, item := range list {
		sobj, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("signature entry must be an object")
		}
		if err := exactKeys(sobj, []string{"keyid", "sig"}, nil); err != nil {
			return nil, err
		}
		kid, ok := sobj["keyid"].(string)
		if !ok || !keyIDShape.MatchString(kid) {
			return nil, errors.New("signature keyid is not a key identifier")
		}
		encodedSig, ok := sobj["sig"].(string)
		if !ok {
			return nil, errors.New("signature sig must be a string")
		}
		sig, err := trust.DecodeStrictBase64(encodedSig)
		if err != nil {
			return nil, errors.New("signature is not canonical base64")
		}
		env.signatures = append(env.signatures, signature{keyID: kid, sig: sig})
	}
	return env, nil
}

// signers returns the key identifiers whose signature verified, resolving
// each keyid through resolve, as tatarus_crypto::dsse::verify does. At least
// one must verify.
func (e *envelope) signers(resolve func(kid string) *publicKey) ([]string, error) {
	pae := dsse.PAE(e.payloadType, e.payload)
	var verified []string
	for _, s := range e.signatures {
		key := resolve(s.keyID)
		if key == nil || !key.verify(pae, s.sig) {
			continue
		}
		verified = append(verified, s.keyID)
	}
	if len(verified) == 0 {
		return nil, errors.New("no signature verifies under a resolvable key")
	}
	sort.Strings(verified)
	return verified, nil
}

// verifiedByExactly requires the envelope to carry one signature, by key, as a
// receipt or checkpoint must.
func (e *envelope) verifiedByExactly(key *publicKey) (signature, error) {
	if len(e.signatures) != 1 {
		return signature{}, errors.New("envelope must carry exactly 1 signature")
	}
	only := e.signatures[0]
	if only.keyID != key.kid {
		return signature{}, errors.New("signature keyid is not the replica's enrolled audit key")
	}
	if !key.verify(dsse.PAE(e.payloadType, e.payload), only.sig) {
		return signature{}, errors.New("signature does not verify")
	}
	return only, nil
}

// canonicalObject parses payload strictly and refuses it unless it is
// byte-for-byte its own RFC 8785 canonical form, as the ledger does.
func canonicalObject(payload []byte, maxBytes int) (map[string]any, error) {
	obj, err := parseObject(payload, maxBytes, maxJSONDepth, 0)
	if err != nil {
		return nil, err
	}
	canonical, err := jcs.Canonicalize(obj)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, payload) {
		return nil, errors.New("payload is not RFC 8785 canonical JSON")
	}
	return obj, nil
}

// ---- trust roots ----

type trustRoot struct {
	class     string
	key       *publicKey
	notBefore int64
	notAfter  int64
}

type trustRoots struct {
	domain string
	roots  []trustRoot
}

func parseTrustRoots(raw []byte) (*trustRoots, error) {
	obj, err := parseObject(raw, maxTrustRootsBytes, 8, 0)
	if err != nil {
		return nil, refuse("trust roots: %v", err)
	}
	if err := exactKeys(obj, []string{"schema", "trust_domain", "version", "custody", "roots", "signers"}, nil); err != nil {
		return nil, refuse("trust roots: %v", err)
	}
	if s, _ := obj["schema"].(string); s != trustRootsSchema {
		return nil, refuse("trust roots schema is not %s", trustRootsSchema)
	}
	domain, err := text(obj, "trust_domain")
	if err != nil {
		return nil, refuse("trust roots: %v", err)
	}
	if _, err := oneOf(obj, "custody", "hardware", "evaluation"); err != nil {
		return nil, refuse("trust roots: %v", err)
	}
	list, ok := obj["roots"].([]any)
	if !ok || len(list) == 0 || len(list) > 64 {
		return nil, refuse("trust roots must list 1 to 64 roots")
	}
	tr := &trustRoots{domain: domain}
	seen := map[string]bool{}
	for _, item := range list {
		robj, ok := item.(map[string]any)
		if !ok {
			return nil, refuse("trust root must be an object")
		}
		if err := exactKeys(robj, []string{"class", "key", "not_before", "not_after"}, nil); err != nil {
			return nil, refuse("trust root: %v", err)
		}
		class, err := oneOf(robj, "class", "issuer", "revocation", "freshness", "enrolment", "ledger_checkpoint", "agent_card")
		if err != nil {
			return nil, refuse("trust root: %v", err)
		}
		key, err := parseJWK(robj["key"])
		if err != nil {
			return nil, refuse("trust root key: %v", err)
		}
		if key.ec == nil {
			return nil, refuse("trust root %s is not an ES256 key", class)
		}
		nb, err := millis(robj["not_before"])
		if err != nil {
			return nil, refuse("trust root not_before: %v", err)
		}
		na, err := millis(robj["not_after"])
		if err != nil {
			return nil, refuse("trust root not_after: %v", err)
		}
		if nb >= na {
			return nil, refuse("trust root %s has an empty window", class)
		}
		if seen[key.kid] {
			return nil, refuse("trust root key reused")
		}
		seen[key.kid] = true
		tr.roots = append(tr.roots, trustRoot{class: class, key: key, notBefore: nb, notAfter: na})
	}
	return tr, nil
}

func (tr *trustRoots) rootOfClass(class, kid string) *trustRoot {
	for i := range tr.roots {
		if tr.roots[i].class == class && tr.roots[i].key.kid == kid {
			return &tr.roots[i]
		}
	}
	return nil
}

func (r *trustRoot) validAt(at int64) bool {
	return r.notBefore <= at && at < r.notAfter
}

// ---- key certificates and the node chain ----

type certificate struct {
	class     string
	key       *publicKey
	subject   string
	podUID    *string
	issuedAt  int64
	notBefore int64
	notAfter  int64
}

func parseCertificate(payload []byte) (*certificate, error) {
	obj, err := canonicalObject(payload, maxCertificatePayload)
	if err != nil {
		return nil, err
	}
	if err := exactKeys(obj,
		[]string{"schema", "class", "key", "subject", "issued_at", "not_before", "not_after", "custody", "serial"},
		[]string{"pod_uid", "custody_attestation"}); err != nil {
		return nil, err
	}
	if s, _ := obj["schema"].(string); s != keyCertificateSchema {
		return nil, errors.New("certificate schema is not " + keyCertificateSchema)
	}
	class, err := oneOf(obj, "class", "token_signing", "revocation_entry", "freshness", classEnrolmentSigning, classNodeAudit)
	if err != nil {
		return nil, err
	}
	key, err := parseJWK(obj["key"])
	if err != nil {
		return nil, err
	}
	subject, err := text(obj, "subject")
	if err != nil {
		return nil, err
	}
	pod, err := optionalText(obj, "pod_uid")
	if err != nil {
		return nil, err
	}
	if _, err := oneOf(obj, "custody", "hardware", "evaluation"); err != nil {
		return nil, err
	}
	if v, present := obj["custody_attestation"]; present {
		if err := checkCustodyAttestationRef(v); err != nil {
			return nil, fmt.Errorf("custody_attestation: %v", err)
		}
	}
	serial, err := text(obj, "serial")
	if err != nil || !hexSerial.MatchString(serial) {
		return nil, errors.New("certificate serial is not 32 hex characters")
	}
	issuedAt, err := millis(obj["issued_at"])
	if err != nil {
		return nil, err
	}
	nb, err := millis(obj["not_before"])
	if err != nil {
		return nil, err
	}
	na, err := millis(obj["not_after"])
	if err != nil {
		return nil, err
	}
	c := &certificate{class: class, key: key, subject: subject, podUID: pod, issuedAt: issuedAt, notBefore: nb, notAfter: na}
	return c, c.checkShape()
}

// checkCustodyAttestationRef mirrors the shape of
// tatarus_trust::CustodyAttestationRef, which an issued certificate carries to
// name the custody attestation its custody was written on: exactly a digest
// (64 lowercase hex characters) and the attester's key id, with no other
// member. A null is refused, as the Rust verifier refuses it as non-canonical.
// This verifier does not decide on custody (it checks only that the custody
// member is a known value), so the reference is checked for shape and nothing
// else.
func checkCustodyAttestationRef(v any) error {
	obj, ok := v.(map[string]any)
	if !ok {
		return errors.New("must be an object")
	}
	if err := exactKeys(obj, []string{"digest", "attester"}, nil); err != nil {
		return err
	}
	if _, err := digestText(obj, "digest"); err != nil {
		return err
	}
	if s, _ := obj["attester"].(string); !keyIDShape.MatchString(s) {
		return errors.New("attester is not a key id")
	}
	return nil
}

// checkCustodyAttestation mirrors the shape of
// tatarus_crypto::CustodyAttestation, which a node chain carries for the
// consumers that decide on custody: exactly custody (hardware or evaluation),
// key_id, not_after (milliseconds), attester and signature (unpadded
// base64url), with no other member; a null is refused, as the Rust side
// refuses it. As for the reference, this verifier does not decide on custody
// and so does not verify the attestation; neither does the Rust ledger when
// it registers a chain.
func checkCustodyAttestation(v any) error {
	obj, ok := v.(map[string]any)
	if !ok {
		return errors.New("must be an object")
	}
	if err := exactKeys(obj, []string{"custody", "key_id", "not_after", "attester", "signature"}, nil); err != nil {
		return err
	}
	if _, err := oneOf(obj, "custody", "hardware", "evaluation"); err != nil {
		return err
	}
	for _, k := range []string{"key_id", "attester"} {
		if s, _ := obj[k].(string); !keyIDShape.MatchString(s) {
			return fmt.Errorf("%s is not a key id", k)
		}
	}
	if _, err := millis(obj["not_after"]); err != nil {
		return fmt.Errorf("not_after: %v", err)
	}
	sig, ok := obj["signature"].(string)
	if !ok {
		return errors.New("signature must be a string")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(sig)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != sig {
		return errors.New("signature is not unpadded base64url")
	}
	return nil
}

// checkShape mirrors tatarus_trust::certificate::check_shape.
func (c *certificate) checkShape() error {
	longest := int64(workingKeyTTLMillis)
	if c.class == classNodeAudit {
		longest = nodeAuditKeyMaxLifeMillis
	}
	switch {
	case c.notBefore >= c.notAfter:
		return errors.New("certificate window is empty")
	case c.issuedAt > c.notAfter:
		return errors.New("certificate issued after its expiry")
	case c.notAfter-c.notBefore > longest:
		return errors.New("certificate lifetime too long")
	case c.notBefore-c.issuedAt > longest:
		return errors.New("certificate issued too early")
	case c.class == classNodeAudit && c.notAfter-c.issuedAt > longest:
		return errors.New("node certificate valid too long after issue")
	}
	return nil
}

func (c *certificate) checkWindow(at int64) error {
	switch {
	case c.issuedAt > at:
		return errors.New("certificate issued in the future")
	case at < c.notBefore:
		return errors.New("certificate not yet valid")
	case at >= c.notAfter:
		return errors.New("certificate expired")
	}
	return nil
}

func trustDomainOf(spiffeID string) string {
	rest, ok := strings.CutPrefix(spiffeID, "spiffe://")
	if !ok {
		return ""
	}
	domain, _, _ := strings.Cut(rest, "/")
	return domain
}

// nodeChain is a verified replica key: the node certificate and the
// enrolment certificate that signed it.
type nodeChain struct {
	node      *certificate
	enrolment *certificate
	// activatedAt is when the ledger starts accepting records under the key:
	// the earlier of the certificate's not_before and issued_at.
	activatedAt int64
}

// verifyNodeChain mirrors tatarus_trust::verify_node_chain at asOf.
func verifyNodeChain(v any, roots *trustRoots, asOf int64) (*nodeChain, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, refuse("node_chain must be an object")
	}
	if err := exactKeys(obj, []string{"enrolment_certificate", "node_certificate"}, []string{"custody_attestation"}); err != nil {
		return nil, refuse("node_chain: %v", err)
	}
	if v, present := obj["custody_attestation"]; present {
		if err := checkCustodyAttestation(v); err != nil {
			return nil, refuse("node_chain custody_attestation: %v", err)
		}
	}
	enrolmentEnv, err := parseEnvelope(obj["enrolment_certificate"], maxCertificatePayload)
	if err != nil {
		return nil, refuse("enrolment certificate: %v", err)
	}
	if enrolmentEnv.payloadType != keyCertificatePayloadType {
		return nil, refuse("enrolment certificate payloadType is not %s", keyCertificatePayloadType)
	}
	signers, err := enrolmentEnv.signers(func(kid string) *publicKey {
		if root := roots.rootOfClass(classEnrolmentRoot, kid); root != nil {
			return root.key
		}
		return nil
	})
	if err != nil {
		return nil, refuse("enrolment certificate: %v", err)
	}
	enrolment, err := parseCertificate(enrolmentEnv.payload)
	if err != nil {
		return nil, refuse("enrolment certificate: %v", err)
	}
	if enrolment.class != classEnrolmentSigning {
		return nil, refuse("enrolment certificate has class %s", enrolment.class)
	}
	if trustDomainOf(enrolment.subject) != roots.domain {
		return nil, refuse("enrolment certificate subject is outside the trust domain")
	}
	inForce := false
	for _, kid := range signers {
		if root := roots.rootOfClass(classEnrolmentRoot, kid); root != nil && root.validAt(enrolment.issuedAt) {
			inForce = true
		}
	}
	if !inForce {
		return nil, refuse("no enrolment root was in force when the enrolment certificate was issued")
	}

	nodeEnv, err := parseEnvelope(obj["node_certificate"], maxCertificatePayload)
	if err != nil {
		return nil, refuse("node certificate: %v", err)
	}
	if nodeEnv.payloadType != keyCertificatePayloadType {
		return nil, refuse("node certificate payloadType is not %s", keyCertificatePayloadType)
	}
	if _, err := nodeEnv.signers(func(kid string) *publicKey {
		if kid == enrolment.key.kid {
			return enrolment.key
		}
		return nil
	}); err != nil {
		return nil, refuse("node certificate: %v", err)
	}
	node, err := parseCertificate(nodeEnv.payload)
	if err != nil {
		return nil, refuse("node certificate: %v", err)
	}
	if node.class != classNodeAudit {
		return nil, refuse("node certificate has class %s", node.class)
	}
	if node.key.ed == nil {
		return nil, refuse("node audit key is not Ed25519")
	}
	if trustDomainOf(node.subject) != roots.domain {
		return nil, refuse("node certificate subject is outside the trust domain")
	}
	if err := enrolment.checkWindow(node.issuedAt); err != nil {
		return nil, refuse("enrolment key was not in force when it signed the node certificate: %v", err)
	}
	if err := node.checkWindow(asOf); err != nil {
		return nil, refuse("node certificate at %d: %v", asOf, err)
	}
	activated := node.notBefore
	if node.issuedAt < activated {
		activated = node.issuedAt
	}
	return &nodeChain{node: node, enrolment: enrolment, activatedAt: activated}, nil
}

// ---- receipts ----

type chainState struct {
	links  [][sha256.Size]byte // link hash of receipt i+1: SHA-256 of its payload bytes
	leaves [][sha256.Size]byte // RFC 6962 leaf of receipt i+1: SHA-256(0x00 || payload bytes)
}

func (s *chainState) appendReceipt(raw any, chain *nodeChain, asOf int64) error {
	env, err := parseEnvelope(raw, maxAuditPayloadBytes)
	if err != nil {
		return err
	}
	if env.payloadType != receiptPayloadType {
		return errors.New("payloadType is not " + receiptPayloadType)
	}
	if _, err := env.verifiedByExactly(chain.node.key); err != nil {
		return err
	}
	payload, err := canonicalObject(env.payload, maxAuditPayloadBytes)
	if err != nil {
		return err
	}
	if err := exactKeys(payload, []string{"body", "receipt_hash"}, []string{"prev_receipt_hash"}); err != nil {
		return err
	}
	body, ok := payload["body"].(map[string]any)
	if !ok {
		return errors.New("body must be an object")
	}
	if err := checkReceiptBody(body, chain); err != nil {
		return err
	}
	seq, _ := unsigned(body["seq"])
	expected := uint64(len(s.links)) + 1
	if seq != expected {
		return fmt.Errorf("sequence gap or replay: expected %d, got %d", expected, seq)
	}
	timestamp, _ := millis(body["timestamp"])
	if timestamp > asOf+maxReceiptClockSkewMillis {
		return errors.New("timestamp is later than as_of allows")
	}
	if timestamp < chain.activatedAt {
		return errors.New("timestamp precedes the key's activation")
	}

	prev, err := optionalDigest(payload, "prev_receipt_hash")
	if err != nil {
		return err
	}
	if len(s.links) == 0 {
		if prev != nil {
			return errors.New("the first receipt must carry no prev_receipt_hash")
		}
	} else {
		want := hexOf(s.links[len(s.links)-1])
		if prev == nil || *prev != want {
			return fmt.Errorf("broken prev_receipt_hash link at seq %d", seq)
		}
	}

	wantHash, err := digestText(payload, "receipt_hash")
	if err != nil {
		return err
	}
	bodyCanonical, err := jcs.Canonicalize(body)
	if err != nil {
		return err
	}
	if hexOf(sha256.Sum256(bodyCanonical)) != wantHash {
		return fmt.Errorf("receipt_hash does not match the canonical body at seq %d", seq)
	}

	s.links = append(s.links, sha256.Sum256(env.payload))
	leaf := make([]byte, 0, 1+len(env.payload))
	leaf = append(leaf, 0x00)
	leaf = append(leaf, env.payload...)
	s.leaves = append(s.leaves, sha256.Sum256(leaf))
	return nil
}

// checkReceiptBody holds a body to the member set and types of
// tatarus_audit_ledger::ReceiptBody and to the replica of the node chain.
func checkReceiptBody(body map[string]any, chain *nodeChain) error {
	required := []string{"schema", "node_id", "seq", "timestamp", "trace_id", "txn", "sub", "actor", "mode",
		"lower_assurance", "arguments_keyed_hash", "policy_bundle_version", "decision", "partition_mode"}
	optional := []string{"pod_uid", "backend", "tool", "tool_pin", "deciding_rule", "refusal_reason",
		"operation_id", "dispatch_outcome", "minted_jti"}
	if err := exactKeys(body, required, optional); err != nil {
		return err
	}
	if s, _ := body["schema"].(string); s != ReceiptSchema {
		return errors.New("body schema is not " + ReceiptSchema)
	}
	nodeID, err := text(body, "node_id")
	if err != nil {
		return err
	}
	if nodeID != chain.node.subject {
		return errors.New("node_id is not the replica of the node certificate")
	}
	pod, err := optionalText(body, "pod_uid")
	if err != nil {
		return err
	}
	if !samePointer(pod, chain.node.podUID) {
		return errors.New("pod_uid is not the replica of the node certificate")
	}
	if seq, err := unsigned(body["seq"]); err != nil || seq == 0 {
		return errors.New("seq must be a positive integer")
	}
	if _, err := millis(body["timestamp"]); err != nil {
		return fmt.Errorf("timestamp: %v", err)
	}
	for _, key := range []string{"trace_id", "txn", "sub", "actor"} {
		if _, err := text(body, key); err != nil {
			return err
		}
	}
	for _, key := range []string{"backend", "tool", "deciding_rule", "refusal_reason", "operation_id", "minted_jti"} {
		if _, err := optionalText(body, key); err != nil {
			return err
		}
	}
	if _, err := oneOf(body, "mode", "gateway", "boundary_sidecar", "cooperative_sidecar", "middleware", "tool_hook"); err != nil {
		return err
	}
	if _, err := oneOf(body, "decision", "allow", "deny", "require_approval", "token_mint", "revocation", "admin_action"); err != nil {
		return err
	}
	if _, present := body["dispatch_outcome"]; present {
		if _, err := oneOf(body, "dispatch_outcome", "committed", "rejected", "not_sent", "unknown"); err != nil {
			return err
		}
	}
	for _, key := range []string{"lower_assurance", "partition_mode"} {
		if _, ok := body[key].(bool); !ok {
			return fmt.Errorf("%s must be a boolean", key)
		}
	}
	if _, err := digestText(body, "arguments_keyed_hash"); err != nil {
		return err
	}
	if _, err := optionalDigest(body, "tool_pin"); err != nil {
		return err
	}
	if _, err := unsigned(body["policy_bundle_version"]); err != nil {
		return fmt.Errorf("policy_bundle_version: %v", err)
	}
	return nil
}

// ---- RFC 6962 ----

func merkleRoot(leaves [][sha256.Size]byte) [sha256.Size]byte {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	left := merkleRoot(leaves[:k])
	right := merkleRoot(leaves[k:])
	var node [1 + 2*sha256.Size]byte
	node[0] = 0x01
	copy(node[1:], left[:])
	copy(node[1+sha256.Size:], right[:])
	return sha256.Sum256(node[:])
}

// ---- checkpoints ----

type checkpointRecord struct {
	seq        uint64
	treeSize   uint64
	merkleRoot string
	lastLink   *string
	signedAt   int64
	receivedAt int64
}

func (s *chainState) verifyCheckpoint(raw any, chain *nodeChain, roots *trustRoots, prev *checkpointRecord, enrolledAt int64) (*checkpointRecord, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("checkpoint record must be an object")
	}
	if err := exactKeys(obj, []string{"payload", "node_envelope", "received_at", "arrived_late", "status"}, nil); err != nil {
		return nil, err
	}
	payloadObj, ok := obj["payload"].(map[string]any)
	if !ok {
		return nil, errors.New("payload must be an object")
	}
	if err := exactKeys(payloadObj, []string{"schema", "node_id", "checkpoint_seq", "tree_size", "merkle_root", "signed_at"}, []string{"pod_uid", "last_receipt_link_hash"}); err != nil {
		return nil, err
	}
	if sch, _ := payloadObj["schema"].(string); sch != CheckpointSchema {
		return nil, errors.New("payload schema is not " + CheckpointSchema)
	}
	nodeID, err := text(payloadObj, "node_id")
	if err != nil {
		return nil, err
	}
	pod, err := optionalText(payloadObj, "pod_uid")
	if err != nil {
		return nil, err
	}
	if nodeID != chain.node.subject || !samePointer(pod, chain.node.podUID) {
		return nil, errors.New("checkpoint names another replica")
	}
	record := &checkpointRecord{}
	if record.seq, err = unsigned(payloadObj["checkpoint_seq"]); err != nil {
		return nil, fmt.Errorf("checkpoint_seq: %v", err)
	}
	if record.treeSize, err = unsigned(payloadObj["tree_size"]); err != nil {
		return nil, fmt.Errorf("tree_size: %v", err)
	}
	if record.merkleRoot, err = digestText(payloadObj, "merkle_root"); err != nil {
		return nil, err
	}
	if record.lastLink, err = optionalDigest(payloadObj, "last_receipt_link_hash"); err != nil {
		return nil, err
	}
	if record.signedAt, err = millis(payloadObj["signed_at"]); err != nil {
		return nil, fmt.Errorf("signed_at: %v", err)
	}
	if record.receivedAt, err = millis(obj["received_at"]); err != nil {
		return nil, fmt.Errorf("received_at: %v", err)
	}
	arrivedLate, ok := obj["arrived_late"].(bool)
	if !ok {
		return nil, errors.New("arrived_late must be a boolean")
	}

	// The node's envelope: one signature by the enrolled key, over the canonical
	// form of exactly this payload.
	nodeEnv, err := parseEnvelope(obj["node_envelope"], maxAuditPayloadBytes)
	if err != nil {
		return nil, fmt.Errorf("node_envelope: %v", err)
	}
	if nodeEnv.payloadType != checkpointPayloadType {
		return nil, errors.New("node_envelope payloadType is not " + checkpointPayloadType)
	}
	canonical, err := jcs.Canonicalize(payloadObj)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, nodeEnv.payload) {
		return nil, errors.New("node_envelope payload is not the canonical form of the record's payload")
	}
	if record.signedAt < chain.activatedAt {
		return nil, errors.New("signed_at precedes the key's activation")
	}
	if err := chain.node.checkWindow(record.signedAt); err != nil {
		return nil, fmt.Errorf("node certificate at signed_at: %v", err)
	}
	nodeSig, err := nodeEnv.verifiedByExactly(chain.node.key)
	if err != nil {
		return nil, fmt.Errorf("node_envelope: %v", err)
	}

	// Shape and order.
	if (record.treeSize == 0) != (record.lastLink == nil) {
		return nil, errors.New("last_receipt_link_hash must be present exactly when tree_size is not 0")
	}
	if record.signedAt > record.receivedAt+maxReceiptClockSkewMillis {
		return nil, errors.New("signed_at is later than received_at allows")
	}
	var expectedSeq uint64 = 1
	prevArrival := enrolledAt
	if prev != nil {
		expectedSeq = prev.seq + 1
		prevArrival = prev.receivedAt
		if record.treeSize < prev.treeSize {
			return nil, errors.New("split view: tree_size shrank")
		}
		if record.treeSize == prev.treeSize && (record.merkleRoot != prev.merkleRoot || !samePointer(record.lastLink, prev.lastLink)) {
			return nil, errors.New("split view: two checkpoints disagree on the same tree size")
		}
		if record.signedAt < prev.signedAt {
			return nil, errors.New("split view: signed_at went backwards")
		}
	}
	if record.seq != expectedSeq {
		return nil, fmt.Errorf("checkpoint_seq: expected %d, got %d", expectedSeq, record.seq)
	}
	if arrivedLate != (record.receivedAt >= prevArrival+2*checkpointIntervalMillis) {
		return nil, errors.New("arrived_late does not follow from received_at")
	}

	// The root and the link against the receipts.
	if record.treeSize > uint64(len(s.leaves)) {
		return nil, errors.New("checkpoint claims receipts the export does not hold")
	}
	root := merkleRoot(s.leaves[:record.treeSize])
	if hexOf(root) != record.merkleRoot {
		return nil, fmt.Errorf("merkle_root mismatch at tree_size %d", record.treeSize)
	}
	if record.treeSize > 0 && *record.lastLink != hexOf(s.links[record.treeSize-1]) {
		return nil, fmt.Errorf("last_receipt_link_hash mismatch at tree_size %d", record.treeSize)
	}

	// The status, and the ledger's countersignature when there is one.
	switch status := obj["status"].(type) {
	case string:
		if status != "pending_receipt_verification" && status != "pending_countersignature" {
			return nil, errors.New("unknown checkpoint status")
		}
	case map[string]any:
		if err := exactKeys(status, []string{"countersigned"}, nil); err != nil {
			return nil, fmt.Errorf("status: %v", err)
		}
		inner, ok := status["countersigned"].(map[string]any)
		if !ok {
			return nil, errors.New("status.countersigned must be an object")
		}
		if err := exactKeys(inner, []string{"ledger_countersignature", "countersigned_at"}, nil); err != nil {
			return nil, fmt.Errorf("status.countersigned: %v", err)
		}
		countersignedAt, err := millis(inner["countersigned_at"])
		if err != nil {
			return nil, fmt.Errorf("countersigned_at: %v", err)
		}
		if err := verifyCountersignature(inner["ledger_countersignature"], roots, canonical, nodeSig, record.receivedAt, arrivedLate, countersignedAt, record.signedAt); err != nil {
			return nil, fmt.Errorf("countersignature: %v", err)
		}
	default:
		return nil, errors.New("status must be a string or an object")
	}
	return record, nil
}

// verifyCountersignature mirrors the countersigned branch of
// CountersignedCheckpoint::verify_signatures.
func verifyCountersignature(raw any, roots *trustRoots, nodePayload []byte, nodeSig signature, receivedAt int64, arrivedLate bool, countersignedAt, signedAt int64) error {
	env, err := parseEnvelope(raw, maxAuditPayloadBytes)
	if err != nil {
		return err
	}
	if env.payloadType != countersignaturePayloadType {
		return errors.New("payloadType is not " + countersignaturePayloadType)
	}
	signers, err := env.signers(func(kid string) *publicKey {
		if root := roots.rootOfClass(classLedgerCheckpoint, kid); root != nil {
			return root.key
		}
		return nil
	})
	if err != nil {
		return err
	}
	body, err := canonicalObject(env.payload, maxAuditPayloadBytes)
	if err != nil {
		return err
	}
	if err := exactKeys(body, []string{"schema", "ledger_id", "ledger_key_id", "node_payload_digest", "node_key_id",
		"node_signature_digest", "received_at", "arrived_late", "countersigned_at"}, nil); err != nil {
		return err
	}
	if s, _ := body["schema"].(string); s != countersignatureSchema {
		return errors.New("schema is not " + countersignatureSchema)
	}
	if _, err := text(body, "ledger_id"); err != nil {
		return err
	}
	ledgerKeyID, err := text(body, "ledger_key_id")
	if err != nil {
		return err
	}
	nodePayloadDigest, err := digestText(body, "node_payload_digest")
	if err != nil {
		return err
	}
	if nodePayloadDigest != hexOf(sha256.Sum256(nodePayload)) {
		return errors.New("names a different checkpoint payload")
	}
	nodeKeyID, err := text(body, "node_key_id")
	if err != nil {
		return err
	}
	nodeSigDigest, err := digestText(body, "node_signature_digest")
	if err != nil {
		return err
	}
	if nodeKeyID != nodeSig.keyID || nodeSigDigest != hexOf(sha256.Sum256(nodeSig.sig)) {
		return errors.New("names a different node signature")
	}
	bodyReceived, err := millis(body["received_at"])
	if err != nil {
		return err
	}
	if bodyReceived != receivedAt {
		return errors.New("received_at differs from the countersigned received_at")
	}
	bodyLate, ok := body["arrived_late"].(bool)
	if !ok || bodyLate != arrivedLate {
		return errors.New("arrived_late differs from the countersigned arrived_late")
	}
	bodyCountersigned, err := millis(body["countersigned_at"])
	if err != nil {
		return err
	}
	if bodyCountersigned != countersignedAt {
		return errors.New("countersigned_at differs from the countersigned countersigned_at")
	}
	if signedAt > bodyReceived+maxReceiptClockSkewMillis {
		return errors.New("checkpoint signed_at is later than its countersigned arrival allows")
	}
	if bodyCountersigned < bodyReceived {
		return errors.New("countersigned_at precedes received_at")
	}
	signedByNamed := false
	for _, kid := range signers {
		if kid == ledgerKeyID {
			signedByNamed = true
		}
	}
	if !signedByNamed {
		return errors.New("not made by the ledger key it names")
	}
	root := roots.rootOfClass(classLedgerCheckpoint, ledgerKeyID)
	if root == nil || !root.validAt(bodyCountersigned) {
		return errors.New("ledger root was not in force when the ledger signed")
	}
	return nil
}
