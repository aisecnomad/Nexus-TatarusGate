package approval_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/approval"
	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
)

func TestThreeComponentApprovalEntryModeExclusionPreviewAndDrills(t *testing.T) {
	const (
		origin = "https://approve.tatarusgate.example"
		rpid   = "approve.tatarusgate.example"
		tsID   = "spiffe://prod.corp/ns/trust/sa/token-service"
	)
	km, _ := tcrypto.NewHSMKeyManager(true, "HSM", nil)
	store := approval.NewTicketStore(origin, rpid, tsID, km)
	verifier := approval.NewVerifier(origin, store)
	broker := approval.NewBroker()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	pubAlice, privAlice, _ := ed25519.GenerateKey(rand.Reader)
	pubCarol, privCarol, _ := ed25519.GenerateKey(rand.Reader)
	store.EnrollApprover(approval.ApproverAuthenticator{
		ApproverSub: "usr_alice", PublicKey: pubAlice, EnrolledAdmin: "admin-2",
		Groups: map[string]bool{"finance-leads": true}, Active: true,
	})
	store.EnrollApprover(approval.ApproverAuthenticator{
		ApproverSub: "usr_carol", PublicKey: pubCarol, EnrolledAdmin: "admin-2",
		Groups: map[string]bool{"finance-leads": true}, Active: true,
	})

	// Create financial ticket -> MUST force CodeModeEntry!
	ticket, notice, err := store.CreateTicket(approval.CreateTicketRequest{
		Tenant:                "finance",
		CanonicalRequestBytes: []byte(`{"tool":"issue_refund","amount_usd":"750.00"}`),
		Payload: approval.CanonicalApprovalPayload{
			ToolName:       "issue_refund",
			ToolPin:        "sha256:pin1",
			FinalArguments: map[string]any{"amount_usd": "750.00"},
			IdempotencyKey: "idem-99",
			Target:         "https://erp.corp/mcp",
			Sub:            "usr_alice",
			ActorChain:     []string{"spiffe://prod.corp/ns/finance/sa/refund-agent"},
			Txn:            "del-99",
			PolicyVersion:  1,
			HoldingRules:   []string{"finance::refunds-over-500"},
		},
		Preview: approval.PreviewResult{
			Supported: true, BackendEnforcesAtCommit: true,
			MatchedRecords: []string{"inv-42"}, Versions: map[string]string{"inv-42": "v7"},
		},
		ActionClasses: []policy.ActionClass{policy.ClassFinancialTransaction},
		Effect:        policy.ToolAdditive,
		Holds:         []policy.HoldRequirement{{RuleID: "finance::refunds-over-500", ApproverGroup: "finance-leads"}},
		AuditorLabel:  "unsure",
	})
	if err != nil {
		t.Fatalf("create ticket: %v", err)
	}
	if ticket.CodeMode != approval.CodeModeEntry || len(notice.EntryCode) != 8 {
		t.Fatalf("financial call must force 8-char entry mode, got %s %q", ticket.CodeMode, notice.EntryCode)
	}

	// Broker rota check: if ONLY excluded requester Alice is on rota, must refuse with approver_unavailable!
	broker.SetRota("finance-leads", []string{"usr_alice"})
	if _, err := broker.AdmitTicket("finance-leads", "del-99", "refund-agent", "usr_alice", "finance", "fp1", ticket.TicketID, approval.LaneInteractiveGroup, ticket.ExcludedApprovers); !errors.Is(err, approval.ErrApproverUnavailable) {
		t.Fatalf("expected ErrApproverUnavailable when only excluded user on rota, got %v", err)
	}
	broker.SetRota("finance-leads", []string{"usr_alice", "usr_carol"})
	if _, err := broker.AdmitTicket("finance-leads", "del-99", "refund-agent", "usr_alice", "finance", "fp1", ticket.TicketID, approval.LaneInteractiveGroup, ticket.ExcludedApprovers); err != nil {
		t.Fatalf("broker admit with Carol on rota failed: %v", err)
	}

	// Verifier renders page on its own origin; entry code MUST NOT appear on the page!
	page, err := verifier.RenderSigningPage(ticket.TicketID)
	if err != nil {
		t.Fatalf("render page: %v", err)
	}
	if page.CompareCode != "" {
		t.Fatalf("entry mode code MUST NOT appear on Verifier signing page!")
	}

	// 1. Requester Alice attempting self-approval on group hold MUST fail (ErrApproverExcluded).
	aAlice, _ := approval.SignAssertion(privAlice, approval.SignedAssertion{
		TicketID: ticket.TicketID, ApproverSub: "usr_alice", RuleID: "finance::refunds-over-500",
		Origin: origin, RPID: rpid, UserVerified: true, ChallengeB64: page.ChallengeB64,
		SignedAt: now.Add(5 * time.Second), EntryCodeTyped: notice.EntryCode,
	})
	if _, err := store.SubmitAssertion(aAlice); !errors.Is(err, approval.ErrApproverExcluded) {
		t.Fatalf("requester self-approval must fail, got %v", err)
	}

	// 2. Wrong origin (compromised broker trying to collect assertion) MUST fail!
	aBadOrigin, _ := approval.SignAssertion(privCarol, approval.SignedAssertion{
		TicketID: ticket.TicketID, ApproverSub: "usr_carol", RuleID: "finance::refunds-over-500",
		Origin: "https://broker.evil.example", RPID: rpid, UserVerified: true, ChallengeB64: page.ChallengeB64,
		SignedAt: now.Add(5 * time.Second), EntryCodeTyped: notice.EntryCode,
	})
	if _, err := store.SubmitAssertion(aBadOrigin); !errors.Is(err, approval.ErrInvalidOriginOrRPID) {
		t.Fatalf("wrong origin must fail, got %v", err)
	}

	// 3. Wrong entry code (lying signing page attack) MUST fail!
	aBadCode, _ := approval.SignAssertion(privCarol, approval.SignedAssertion{
		TicketID: ticket.TicketID, ApproverSub: "usr_carol", RuleID: "finance::refunds-over-500",
		Origin: origin, RPID: rpid, UserVerified: true, ChallengeB64: page.ChallengeB64,
		SignedAt: now.Add(5 * time.Second), EntryCodeTyped: "WRONG123",
	})
	if _, err := store.SubmitAssertion(aBadCode); !errors.Is(err, approval.ErrInvalidEntryCode) {
		t.Fatalf("wrong entry code must fail, got %v", err)
	}

	// 4. Valid Carol assertion with independent notice entry code succeeds!
	aValid, _ := approval.SignAssertion(privCarol, approval.SignedAssertion{
		TicketID: ticket.TicketID, ApproverSub: "usr_carol", RuleID: "finance::refunds-over-500",
		Origin: origin, RPID: rpid, UserVerified: true, ChallengeB64: page.ChallengeB64,
		SignedAt: now.Add(5 * time.Second), EntryCodeTyped: notice.EntryCode,
	})
	fastClick, err := store.SubmitAssertion(aValid)
	if err != nil || fastClick {
		t.Fatalf("valid assertion failed: err=%v fastClick=%v", err, fastClick)
	}

	// 5. Preview change between approval and dispatch VOIDS the approval!
	if _, _, err := store.Redeem(ticket.TicketID, "usr_alice", "del-99", "sha256:changed-preview"); !errors.Is(err, approval.ErrPreviewVoided) {
		t.Fatalf("changed preview digest must void approval, got %v", err)
	}

	// 6. Phishing drill ticket can NEVER execute even if approver falsely accepts!
	drill, drillNotice, _ := store.CreateTicket(approval.CreateTicketRequest{
		Tenant: "finance", Payload: approval.CanonicalApprovalPayload{ToolName: "wire", Sub: "usr_test", Txn: "del-drill"},
		ActionClasses: []policy.ActionClass{policy.ClassFinancialTransaction},
		Holds:         []policy.HoldRequirement{{RuleID: "r1", ApproverGroup: "finance-leads"}},
		IsDrill: true, DrillShouldRefuse: true,
	})
	dPage, _ := verifier.RenderSigningPage(drill.TicketID)
	dAssert, _ := approval.SignAssertion(privCarol, approval.SignedAssertion{
		TicketID: drill.TicketID, ApproverSub: "usr_carol", RuleID: "r1",
		Origin: origin, RPID: rpid, UserVerified: true, ChallengeB64: dPage.ChallengeB64,
		SignedAt: now.Add(5 * time.Second), EntryCodeTyped: drillNotice.EntryCode,
	})
	_, _ = store.SubmitAssertion(dAssert)
	if _, _, err := store.Redeem(drill.TicketID, "usr_test", "del-drill", ""); !errors.Is(err, approval.ErrDrillCannotExecute) {
		t.Fatalf("drill ticket must NEVER execute, got %v", err)
	}
	fa, tot, rate := store.DrillFalseAcceptRate("finance-leads")
	if fa != 1 || tot != 1 || rate != 1.0 {
		t.Fatalf("expected 1/1 false accept rate on drill, got %d/%d (%v)", fa, tot, rate)
	}
}
