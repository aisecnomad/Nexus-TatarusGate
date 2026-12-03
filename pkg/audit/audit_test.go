package audit_test

import (
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/audit"
	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
)

func TestReceiptChainWALReconciliationAndEvidencePack(t *testing.T) {
	km, _ := tcrypto.NewHSMKeyManager(true, "HSM", nil)
	ledger, err := audit.NewAuditLedger("spiffe://prod.corp/ns/admin/sa/ledger", km)
	if err != nil {
		t.Fatalf("ledger: %v", err)
	}
	node, err := audit.NewNodeSigner("gw-node-1", "spiffe://prod.corp/ns/gw/sa/edge")
	if err != nil {
		t.Fatalf("node signer: %v", err)
	}
	ledger.EnrollNodeKey(node.KeyID(), node.PublicKey())

	walPath := filepath.Join(t.TempDir(), "receipts.wal")
	wal := audit.NewReceiptWAL(walPath)
	now := time.Now().UTC()

	// 1. WAL fault -> ErrWALUnavailable ("No record, no action").
	wal.SetFault(true)
	intent := audit.DispatchIntent{
		OperationID: "op-100", Txn: "del-1", Sub: "usr_1", RequestDigest: "sha256:req1",
		Target: "https://erp.corp/mcp", ToolName: "issue_refund", ToolPin: "sha256:pin1",
		RegistryVersion: 1, PolicyBundleVer: 1, RevocationListSeq: 5,
		CreatedAt: now, CallDeadline: now.Add(30 * time.Second),
	}
	_ = node.SignIntent(&intent)
	if err := wal.WriteIntent(intent); !errors.Is(err, audit.ErrWALUnavailable) {
		t.Fatalf("expected ErrWALUnavailable during WAL fault, got %v", err)
	}

	// 2. Recover WAL, write intent, close outcome, append hash-chained receipts.
	wal.SetFault(false)
	if err := wal.WriteIntent(intent); err != nil {
		t.Fatalf("write intent: %v", err)
	}
	closure := audit.IntentClosure{OperationID: "op-100", Outcome: audit.OutcomeCommitted, BackendRef: "ref-999", ClosedAt: now.Add(time.Second)}
	_ = node.SignClosure(&closure)
	if err := wal.WriteClosure(closure); err != nil {
		t.Fatalf("write closure: %v", err)
	}

	r0, err := node.AppendReceipt(audit.DecisionReceipt{
		Admitted: true, Reason: "permitted", ServerID: "erp", ToolName: "issue_refund",
		Action: "invoke", Resource: "finance/payments", Tenant: "finance", Sub: "usr_1",
		Txn: "del-1", OperationID: "op-100", Outcome: audit.OutcomeCommitted,
		AssuranceLevel: "boundary", CallerAuthAssurance: "provider-authenticated-field",
	})
	if err != nil {
		t.Fatalf("append r0: %v", err)
	}
	r1, err := node.AppendReceipt(audit.DecisionReceipt{
		Admitted: false, Reason: "platform_floor_forbid", ServerID: "db", ToolName: "drop_table",
		Action: "invoke", Resource: "finance/db", Tenant: "finance", Sub: "usr_1",
		Txn: "del-1", AssuranceLevel: "boundary",
	})
	if err != nil {
		t.Fatalf("append r1: %v", err)
	}
	if err := ledger.IngestChain([]audit.DecisionReceipt{r0, r1}); err != nil {
		t.Fatalf("ingest chain: %v", err)
	}

	// 3. Tampering with a receipt breaks chain verification!
	tampered := r1
	tampered.Admitted = true
	if err := ledger.IngestChain([]audit.DecisionReceipt{r0, tampered}); !errors.Is(err, audit.ErrInvalidChain) {
		t.Fatalf("tampered receipt chain MUST fail verification, got %v", err)
	}

	// 4. Merkle checkpoint countersigning.
	cp, err := node.BuildCheckpoint()
	if err != nil {
		t.Fatalf("build checkpoint: %v", err)
	}
	signedCP, err := ledger.CountersignCheckpoint(cp, now.Add(5*time.Second))
	if err != nil || signedCP.LedgerSignature == "" || signedCP.Late {
		t.Fatalf("countersign failed: %v %+v", err, signedCP)
	}

	// 5. Reconciliation catches orphan mints (mint without decision receipt).
	mintLog := []identity.MintLogEntry{
		{OperationID: "op-100", JTI: "jti-1", Audience: "https://erp.corp/mcp"},
		{OperationID: "op-rogue-mint", JTI: "jti-rogue", Audience: "https://erp.corp/mcp"},
	}
	findings := ledger.Reconcile(wal, mintLog, now.Add(time.Minute))
	if len(findings) != 1 || findings[0].Kind != "orphan_mint" || findings[0].OperationID != "op-rogue-mint" {
		t.Fatalf("expected single orphan_mint finding, got %+v", findings)
	}

	// 6. OCSF export & signed Evidence Pack.
	ocsf := ledger.ExportOCSF()
	if len(ocsf) != 2 || ocsf[0].CallerIdentityAssurance != "provider-authenticated-field" || ocsf[0].ReceiptHash != r0.ReceiptHash {
		t.Fatalf("unexpected OCSF export: %+v", ocsf)
	}
	pack, err := ledger.ExportEvidencePack(now.Add(-time.Hour), now, findings)
	if err != nil || pack.Signature == "" || pack.ReceiptCount != 2 {
		t.Fatalf("evidence pack failed: %v %+v", err, pack)
	}

	// 7. Strict 28-field nexus-symbiote/runtime-receipt/v1 JSONL export & verification!
	jsonl, root, err := node.ExportSymbioteV1JSONL()
	if err != nil {
		t.Fatalf("export symbiote v1 jsonl: %v", err)
	}
	trustedRing := map[string]ed25519.PublicKey{node.KeyID(): node.PublicKey()}
	cnt, verRoot, err := audit.VerifySymbioteV1JSONL(jsonl, trustedRing)
	if err != nil || cnt != 2 || verRoot != root {
		t.Fatalf("symbiote v1 strict verification failed: err=%v cnt=%d root=%s vs %s", err, cnt, verRoot, root)
	}
}
