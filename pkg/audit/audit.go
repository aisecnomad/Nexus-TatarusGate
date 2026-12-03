// Package audit implements TatarusGate's durable Receipt WAL ("No record, no action"),
// signed RFC 8785 hash-chained Decision Receipts compatible with
// nexus-symbiote/runtime-receipt/v1, RFC 6962 Merkle Checkpoints, Audit Ledger
// reconciliation against dispatch intents and the Token Service mint log,
// OCSF AI-profile export with caller_identity_assurance, and signed Evidence Packs.
package audit

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
)

const (
	ReceiptSchemaVersion = "nexus-symbiote/runtime-receipt/v1"
	GenesisHash          = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	ReceiptSigningPrefix = "nexus-symbiote/runtime-receipt/v1\n"
	CheckpointInterval   = 10 * time.Second
	CheckpointAlertLag   = 30 * time.Second
	DefaultRetentionDays = 400
)

var (
	ErrWALUnavailable    = errors.New("audit: Receipt WAL write failed (503 — no record, no action)")
	ErrInvalidChain      = errors.New("audit: receipt hash chain or signature verification failed")
	ErrUnenrolledNodeKey = errors.New("audit: node audit key not enrolled in Audit Ledger")
)

// DispatchOutcome classifies Gate 8 closure of a high-impact dispatch intent.
type DispatchOutcome string

const (
	OutcomeCommitted DispatchOutcome = "committed"
	OutcomeRejected  DispatchOutcome = "rejected"
	OutcomeNotSent   DispatchOutcome = "not_sent"
	OutcomeUnknown   DispatchOutcome = "unknown"
)

// DispatchIntent is written synchronously to the Receipt WAL BEFORE mint/dispatch of any high-impact call.
type DispatchIntent struct {
	OperationID        string    `json:"operation_id"`
	Txn                string    `json:"txn"`
	Sub                string    `json:"sub"`
	NodeID             string    `json:"node_id"`
	RequestDigest      string    `json:"request_digest"`
	IdempotencyKey     string    `json:"idempotency_key,omitempty"`
	Target             string    `json:"target"`
	ToolName           string    `json:"tool_name"`
	ToolPin            string    `json:"tool_pin"`
	RegistryVersion    uint64    `json:"registry_version"`
	PolicyBundleVer    uint64    `json:"policy_bundle_version"`
	RevocationListSeq  uint64    `json:"revocation_list_seq"`
	CreatedAt          time.Time `json:"created_at"`
	CallDeadline       time.Time `json:"call_deadline"`
	SignerKeyID        string    `json:"signer_key_id"`
	Signature          string    `json:"signature"`
}

// IntentClosure records the Gate 8 outcome closing a DispatchIntent.
type IntentClosure struct {
	OperationID      string          `json:"operation_id"`
	Outcome          DispatchOutcome `json:"outcome"`
	BackendRef       string          `json:"backend_ref,omitempty"`
	ResponseWithheld bool            `json:"response_withheld,omitempty"`
	ClosedAt         time.Time       `json:"closed_at"`
	SignerKeyID      string          `json:"signer_key_id"`
	Signature        string          `json:"signature"`
}

// DecisionReceipt is compatible with nexus-symbiote/runtime-receipt/v1 plus TatarusGate extensions.
type DecisionReceipt struct {
	SchemaVersion          string              `json:"schema_version"`
	Seq                    uint64              `json:"seq"`
	PrevHash               string              `json:"prev_hash"`
	ReceiptHash            string              `json:"receipt_hash"`
	Admitted               bool                `json:"admitted"`
	Reason                 string              `json:"reason"`
	Time                   string              `json:"time"`
	ServerID               string              `json:"server_id"`
	ToolName               string              `json:"tool_name"`
	Action                 string              `json:"action"`
	Resource               string              `json:"resource"`
	RequestDigest          string              `json:"request_digest,omitempty"`
	Tenant                 string              `json:"tenant,omitempty"`
	AgentID                string              `json:"agent_id,omitempty"`
	WorkloadIdentity       string              `json:"workload_identity,omitempty"`
	TraceID                string              `json:"trace_id,omitempty"`
	Txn                    string              `json:"txn,omitempty"`
	Sub                    string              `json:"sub,omitempty"`
	ActorChain             []string            `json:"actor_chain,omitempty"`
	EnforcementMode        string              `json:"enforcement_mode,omitempty"`
	AssuranceLevel         string              `json:"assurance_level,omitempty"` // boundary or lower_assurance
	ToolPin                string              `json:"tool_pin,omitempty"`
	RegistryVersion        uint64              `json:"registry_version,omitempty"`
	AgentBOMDigest         string              `json:"agentbom_digest,omitempty"`
	ArgKeyedHash           string              `json:"arg_keyed_hash,omitempty"`
	DataZones              []string            `json:"data_zones,omitempty"`
	ArgZones               map[string][]string `json:"arg_zones,omitempty"`
	PolicyBundleVersion    uint64              `json:"policy_bundle_version,omitempty"`
	DecidingRule           string              `json:"deciding_rule,omitempty"`
	FastPathVerdict        string              `json:"fast_path_verdict,omitempty"`
	DeepPathVerdict        string              `json:"deep_path_verdict,omitempty"`
	InspectionCompleteness string              `json:"inspection_completeness,omitempty"`
	HostedToolUsed         bool                `json:"hosted_tool_used,omitempty"`
	ApprovalTicketID       string              `json:"approval_ticket_id,omitempty"`
	ApprovalH              string              `json:"approval_h,omitempty"`
	Approvers              []string            `json:"approvers,omitempty"`
	OperationID            string              `json:"operation_id,omitempty"`
	Outcome                DispatchOutcome     `json:"outcome,omitempty"`
	SettledCostUSD         string              `json:"settled_cost_usd,omitempty"`
	PartitionMode          bool                `json:"partition_mode,omitempty"`
	FallbackKey            bool                `json:"fallback_key,omitempty"`
	OfflineTainted         bool                `json:"offline_tainted,omitempty"`
	CallerAuthAssurance    string              `json:"caller_identity_assurance,omitempty"`
	SignerKeyID            string              `json:"signer_key_id"`
	Signature              string              `json:"signature"`
}

// ReceiptWAL provides durable synchronous logging for high-impact dispatch intents & outcomes.
type ReceiptWAL struct {
	mu       sync.Mutex
	filePath string
	fault    bool
	intents  map[string]DispatchIntent
	closures map[string]IntentClosure
}

// NewReceiptWAL creates a WAL backed by an optional fsynced JSONL file (empty path = memory).
func NewReceiptWAL(filePath string) *ReceiptWAL {
	return &ReceiptWAL{
		filePath: filePath,
		intents:  make(map[string]DispatchIntent),
		closures: make(map[string]IntentClosure),
	}
}

// SetFault injects a WAL outage to verify fail-closed 503 behavior ("No record, no action").
func (w *ReceiptWAL) SetFault(down bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.fault = down
}

// WriteIntent durably persists a signed DispatchIntent BEFORE mint/dispatch.
func (w *ReceiptWAL) WriteIntent(intent DispatchIntent) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fault {
		return ErrWALUnavailable
	}
	if err := w.appendDiskLocked("intent", intent); err != nil {
		return fmt.Errorf("%w: %v", ErrWALUnavailable, err)
	}
	w.intents[intent.OperationID] = intent
	return nil
}

// WriteClosure durably closes a DispatchIntent at Gate 8.
func (w *ReceiptWAL) WriteClosure(cl IntentClosure) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fault {
		return ErrWALUnavailable
	}
	if err := w.appendDiskLocked("closure", cl); err != nil {
		return fmt.Errorf("%w: %v", ErrWALUnavailable, err)
	}
	w.closures[cl.OperationID] = cl
	return nil
}

func (w *ReceiptWAL) appendDiskLocked(kind string, v any) error {
	if w.filePath == "" {
		return nil
	}
	f, err := os.OpenFile(w.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line, err := json.Marshal(map[string]any{"kind": kind, "record": v})
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// NodeSigner holds one enforcement point's enrolled Ed25519 audit key and hash-chained receipt state.
type NodeSigner struct {
	mu       sync.Mutex
	nodeID   string
	spiffeID string
	keyID    string
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	seq      uint64
	lastHash string
	chain    []DecisionReceipt
}

// NewNodeSigner generates an ephemeral Ed25519 audit key for a node.
func NewNodeSigner(nodeID, spiffeID string) (*NodeSigner, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &NodeSigner{
		nodeID:   nodeID,
		spiffeID: spiffeID,
		keyID:    tcrypto.KeyFingerprint(pub),
		priv:     priv,
		pub:      pub,
		lastHash: GenesisHash,
	}, nil
}

func (n *NodeSigner) KeyID() string               { return n.keyID }
func (n *NodeSigner) PublicKey() ed25519.PublicKey { return n.pub }

// SignIntent signs a DispatchIntent with the node's enrolled audit key.
func (n *NodeSigner) SignIntent(intent *DispatchIntent) error {
	intent.NodeID = n.nodeID
	intent.SignerKeyID = n.keyID
	payload, err := intentSigningPayload(*intent)
	if err != nil {
		return err
	}
	intent.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(n.priv, payload))
	return nil
}

// SignClosure signs a Gate 8 IntentClosure.
func (n *NodeSigner) SignClosure(cl *IntentClosure) error {
	cl.SignerKeyID = n.keyID
	payload, err := closureSigningPayload(*cl)
	if err != nil {
		return err
	}
	cl.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(n.priv, payload))
	return nil
}

// AppendReceipt computes prev_hash, RFC 8785 JCS receipt_hash, and Ed25519 signature.
func (n *NodeSigner) AppendReceipt(r DecisionReceipt) (DecisionReceipt, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	r.SchemaVersion = ReceiptSchemaVersion
	r.Seq = n.seq
	r.PrevHash = n.lastHash
	if r.Time == "" {
		r.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	r.SignerKeyID = n.keyID
	r.ReceiptHash = ""
	r.Signature = ""

	canon, err := jcs.Canonicalize(r)
	if err != nil {
		return DecisionReceipt{}, err
	}
	r.ReceiptHash = jcs.SHA256Digest(canon)
	sigMsg := append([]byte(ReceiptSigningPrefix), canon...)
	r.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(n.priv, sigMsg))

	n.seq++
	n.lastHash = r.ReceiptHash
	n.chain = append(n.chain, r)
	return r, nil
}

// BuildCheckpoint builds a node-signed RFC 6962 Merkle checkpoint over all receipts in this node's chain.
func (n *NodeSigner) BuildCheckpoint() (MerkleCheckpoint, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	leaves := make([][]byte, len(n.chain))
	for i, r := range n.chain {
		leaves[i] = []byte(r.ReceiptHash)
	}
	cp := MerkleCheckpoint{
		NodeID:      n.nodeID,
		SignerKeyID: n.keyID,
		Count:       uint64(len(n.chain)),
		MerkleRoot:  tcrypto.MerkleRoot(leaves),
		CreatedAt:   time.Now().UTC(),
	}
	payload, err := checkpointPayload(cp)
	if err != nil {
		return MerkleCheckpoint{}, err
	}
	cp.NodeSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(n.priv, payload))
	return cp, nil
}

// MerkleCheckpoint is signed every 10s by a node and countersigned by the Audit Ledger.
type MerkleCheckpoint struct {
	NodeID          string    `json:"node_id"`
	SignerKeyID     string    `json:"signer_key_id"`
	Count           uint64    `json:"count"`
	MerkleRoot      string    `json:"merkle_root"`
	CreatedAt       time.Time `json:"created_at"`
	Late            bool      `json:"late,omitempty"`
	NodeSignature   string    `json:"node_signature"`
	LedgerKeyID     string    `json:"ledger_key_id,omitempty"`
	LedgerSignature string    `json:"ledger_signature,omitempty"`
}

// ReconciliationFinding reports a discrepancy found when joining intents, mint log, and receipts.
type ReconciliationFinding struct {
	Kind        string `json:"kind"` // orphan_mint, unclosed_intent, missing_receipt, bad_intent_signature
	OperationID string `json:"operation_id"`
	Detail      string `json:"detail"`
}

// OCSFEvent represents an exported OCSF AI-profile security event linked to its receipt hash.
type OCSFEvent struct {
	OCSFVersion            string `json:"ocsf_version"`
	Category               string `json:"category"`
	ReceiptHash            string `json:"receipt_hash"`
	Time                   string `json:"time"`
	Tenant                 string `json:"tenant"`
	Sub                    string `json:"sub"`
	ToolName               string `json:"tool_name"`
	Admitted               bool   `json:"admitted"`
	Reason                 string `json:"reason"`
	AssuranceLevel         string `json:"assurance_level"`
	CallerIdentityAssurance string `json:"caller_identity_assurance,omitempty"`
}

// EvidencePack is the signed bundle produced by `tatarusctl evidence export` (zero payloads, zero watch-list).
type EvidencePack struct {
	PeriodStart         time.Time               `json:"period_start"`
	PeriodEnd           time.Time               `json:"period_end"`
	ReceiptCount        int                     `json:"receipt_count"`
	CheckpointsVerified int                     `json:"checkpoints_verified"`
	Gaps                []string                `json:"gaps,omitempty"`
	Reconciliation      []ReconciliationFinding `json:"reconciliation_findings,omitempty"`
	Receipts            []DecisionReceipt       `json:"receipts"`
	LedgerKeyID         string                  `json:"ledger_key_id"`
	Signature           string                  `json:"signature"`
}

// AuditLedger verifies node receipt chains, countersigns Merkle checkpoints, reconciles
// intents/mints/receipts, exports OCSF events, and builds signed Evidence Packs.
type AuditLedger struct {
	mu            sync.RWMutex
	serviceSPIFFE string
	km            tcrypto.KeyManager
	ledgerKey     *tcrypto.CertifiedEd25519Key
	enrolledKeys  map[string]ed25519.PublicKey // keyID -> pub
	receipts      []DecisionReceipt
	checkpoints   []MerkleCheckpoint
	gaps          []string
	legalHolds    map[string]bool // sub or txn under legal hold
}

func NewAuditLedger(serviceSPIFFE string, km tcrypto.KeyManager) (*AuditLedger, error) {
	ck, err := km.CertifyEd25519WorkingKey(serviceSPIFFE, tcrypto.RootCheckpoint, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	return &AuditLedger{
		serviceSPIFFE: serviceSPIFFE,
		km:            km,
		ledgerKey:     ck,
		enrolledKeys:  make(map[string]ed25519.PublicKey),
		legalHolds:    make(map[string]bool),
	}, nil
}

// EnrollNodeKey registers a node's ephemeral Ed25519 audit key (attested by its SVID).
func (l *AuditLedger) EnrollNodeKey(keyID string, pub ed25519.PublicKey) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.enrolledKeys[keyID] = pub
}

// IngestChain verifies an ordered slice of receipts from a node and stores them.
func (l *AuditLedger) IngestChain(chain []DecisionReceipt) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := VerifyReceiptChain(chain, l.enrolledKeys); err != nil {
		return err
	}
	l.receipts = append(l.receipts, chain...)
	return nil
}

// CountersignCheckpoint verifies a node's checkpoint signature and countersigns it with the ledger key.
func (l *AuditLedger) CountersignCheckpoint(cp MerkleCheckpoint, now time.Time) (MerkleCheckpoint, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	pub, ok := l.enrolledKeys[cp.SignerKeyID]
	if !ok {
		return MerkleCheckpoint{}, ErrUnenrolledNodeKey
	}
	payload, err := checkpointPayload(cp)
	if err != nil {
		return MerkleCheckpoint{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(cp.NodeSignature)
	if err != nil || !ed25519.Verify(pub, payload, sig) {
		return MerkleCheckpoint{}, ErrInvalidChain
	}
	if now.Sub(cp.CreatedAt) > CheckpointAlertLag {
		cp.Late = true
	}
	cp.LedgerKeyID = l.ledgerKey.Cert.KeyID
	counterMsg := append([]byte("tatarusgate/ledger-countersign/v1\n"), payload...)
	cp.LedgerSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(l.ledgerKey.Private, counterMsg))
	l.checkpoints = append(l.checkpoints, cp)
	return cp, nil
}

// Reconcile joins ReceiptWAL intents, Token Service mint log, and Audit Ledger receipts on operation_id.
func (l *AuditLedger) Reconcile(wal *ReceiptWAL, mintLog []identity.MintLogEntry, now time.Time) []ReconciliationFinding {
	l.mu.RLock()
	enrolled := make(map[string]ed25519.PublicKey, len(l.enrolledKeys))
	for k, v := range l.enrolledKeys {
		enrolled[k] = v
	}
	receiptByOp := make(map[string]DecisionReceipt)
	for _, r := range l.receipts {
		if r.OperationID != "" {
			receiptByOp[r.OperationID] = r
		}
	}
	l.mu.RUnlock()

	var findings []ReconciliationFinding
	wal.mu.Lock()
	intents := make(map[string]DispatchIntent, len(wal.intents))
	closures := make(map[string]IntentClosure, len(wal.closures))
	for k, v := range wal.intents {
		intents[k] = v
	}
	for k, v := range wal.closures {
		closures[k] = v
	}
	wal.mu.Unlock()

	// 1. Verify every intent signature and check closure (alert if unclosed >5m after deadline).
	for opID, intent := range intents {
		pub, ok := enrolled[intent.SignerKeyID]
		sigBytes, decErr := base64.RawURLEncoding.DecodeString(intent.Signature)
		payload, _ := intentSigningPayload(intent)
		if !ok || decErr != nil || !ed25519.Verify(pub, payload, sigBytes) {
			findings = append(findings, ReconciliationFinding{
				Kind: "bad_intent_signature", OperationID: opID, Detail: "dispatch intent signature failed verification",
			})
		}
		if _, closed := closures[opID]; !closed && now.After(intent.CallDeadline.Add(5*time.Minute)) {
			findings = append(findings, ReconciliationFinding{
				Kind: "unclosed_intent", OperationID: opID, Detail: "dispatch intent has no outcome >5m after deadline",
			})
		}
		if _, hasRec := receiptByOp[opID]; !hasRec {
			findings = append(findings, ReconciliationFinding{
				Kind: "missing_receipt", OperationID: opID, Detail: "dispatch intent has no matching decision receipt",
			})
		}
	}

	// 2. Check every high-impact mint in Token Service mint log has a matching receipt!
	for _, m := range mintLog {
		if m.OperationID == "" {
			continue
		}
		if _, hasRec := receiptByOp[m.OperationID]; !hasRec {
			findings = append(findings, ReconciliationFinding{
				Kind: "orphan_mint", OperationID: m.OperationID, Detail: fmt.Sprintf("mint %s for aud %s has no decision receipt", m.JTI, m.Audience),
			})
		}
	}
	return findings
}

// ExportOCSF exports receipts in OCSF AI-profile format, emitting caller_identity_assurance
// ONLY on records authenticated via mTLS or OIDC (per Nexus-ShadowScan contract).
func (l *AuditLedger) ExportOCSF() []OCSFEvent {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]OCSFEvent, 0, len(l.receipts))
	for _, r := range l.receipts {
		out = append(out, OCSFEvent{
			OCSFVersion:             "1.4.0-ai",
			Category:                "AI Agent Authorization",
			ReceiptHash:             r.ReceiptHash,
			Time:                    r.Time,
			Tenant:                  r.Tenant,
			Sub:                     r.Sub,
			ToolName:                r.ToolName,
			Admitted:                r.Admitted,
			Reason:                  r.Reason,
			AssuranceLevel:          r.AssuranceLevel,
			CallerIdentityAssurance: r.CallerAuthAssurance,
		})
	}
	return out
}

// ExportEvidencePack produces a signed Core evidence bundle for auditors (no payloads, no watch-list).
func (l *AuditLedger) ExportEvidencePack(start, end time.Time, findings []ReconciliationFinding) (*EvidencePack, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	pack := &EvidencePack{
		PeriodStart:         start,
		PeriodEnd:           end,
		ReceiptCount:        len(l.receipts),
		CheckpointsVerified: len(l.checkpoints),
		Gaps:                append([]string(nil), l.gaps...),
		Reconciliation:      findings,
		Receipts:            append([]DecisionReceipt(nil), l.receipts...),
		LedgerKeyID:         l.ledgerKey.Cert.KeyID,
	}
	canon, err := jcs.Canonicalize(pack)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(l.ledgerKey.Private, append([]byte("tatarusgate/evidence-pack/v1\n"), canon...))
	pack.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return pack, nil
}

// VerifyReceiptChain performs full offline cryptographic verification of a receipt chain.
func VerifyReceiptChain(chain []DecisionReceipt, trustedKeys map[string]ed25519.PublicKey) error {
	expectedPrev := GenesisHash
	for i, r := range chain {
		if r.SchemaVersion != ReceiptSchemaVersion {
			return fmt.Errorf("%w: seq %d wrong schema_version %q", ErrInvalidChain, i, r.SchemaVersion)
		}
		if r.Seq != uint64(i) {
			return fmt.Errorf("%w: expected seq %d got %d", ErrInvalidChain, i, r.Seq)
		}
		if r.PrevHash != expectedPrev {
			return fmt.Errorf("%w: seq %d prev_hash mismatch", ErrInvalidChain, i)
		}
		pub, ok := trustedKeys[r.SignerKeyID]
		if !ok {
			return fmt.Errorf("%w: seq %d unknown signer %s", ErrUnenrolledNodeKey, i, r.SignerKeyID)
		}
		check := r
		check.ReceiptHash = ""
		check.Signature = ""
		canon, err := jcs.Canonicalize(check)
		if err != nil {
			return err
		}
		if jcs.SHA256Digest(canon) != r.ReceiptHash {
			return fmt.Errorf("%w: seq %d receipt_hash tampered", ErrInvalidChain, i)
		}
		sigBytes, err := base64.RawURLEncoding.DecodeString(r.Signature)
		if err != nil {
			return fmt.Errorf("%w: seq %d bad signature b64", ErrInvalidChain, i)
		}
		sigMsg := append([]byte(ReceiptSigningPrefix), canon...)
		if !ed25519.Verify(pub, sigMsg, sigBytes) {
			return fmt.Errorf("%w: seq %d signature invalid", ErrInvalidChain, i)
		}
		expectedPrev = r.ReceiptHash
	}
	return nil
}

func intentSigningPayload(i DispatchIntent) ([]byte, error) {
	cp := i
	cp.Signature = ""
	canon, err := jcs.Canonicalize(cp)
	if err != nil {
		return nil, err
	}
	return append([]byte("tatarusgate/dispatch-intent/v1\n"), canon...), nil
}

func closureSigningPayload(c IntentClosure) ([]byte, error) {
	cp := c
	cp.Signature = ""
	canon, err := jcs.Canonicalize(cp)
	if err != nil {
		return nil, err
	}
	return append([]byte("tatarusgate/intent-closure/v1\n"), canon...), nil
}

func checkpointPayload(cp MerkleCheckpoint) ([]byte, error) {
	m := map[string]any{
		"node_id":       cp.NodeID,
		"signer_key_id": cp.SignerKeyID,
		"count":         cp.Count,
		"merkle_root":   cp.MerkleRoot,
		"created_at":    cp.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
	canon, err := jcs.Canonicalize(m)
	if err != nil {
		return nil, err
	}
	return append([]byte("tatarusgate/merkle-checkpoint/v1\n"), canon...), nil
}
