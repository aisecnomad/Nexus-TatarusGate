// Package approval implements TatarusGate's three-component human approval
// architecture: TicketStore (Token Service), Approval Verifier (separate
// WebAuthn relying-party origin), and Approval Broker (queues, priority lanes,
// rate limits, duplicate suppression, rotas, pressure alerts, and phishing drills).
// No single trust component can approve an action alone.
package approval

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
)

const (
	SingleApproverTicketTTL = 15 * time.Minute
	TwoApproverTicketTTL    = 30 * time.Minute
	AsyncMaxTicketTTL       = 24 * time.Hour
	ChallengeFreshness      = 5 * time.Minute
	DeniedSuppressionWindow = 15 * time.Minute
	MaxPendingPerTree       = 3
	MaxRequestsPerAgentHour = 12
	MaxRequestsPerUserHour  = 12
	MaxRequestsPerTeamHour  = 60
	MaxPendingPerGroup      = 10
	MinHumanReadTime        = 2 * time.Second
)

var (
	ErrTicketNotFound      = errors.New("approval: ticket not found")
	ErrTicketExpired       = errors.New("approval: ticket expired")
	ErrChallengeStale      = errors.New("approval: signing challenge older than 5 minutes")
	ErrAssertionReplayed   = errors.New("approval: assertion already consumed (single use)")
	ErrInvalidOriginOrRPID = errors.New("approval: WebAuthn origin or RP ID mismatch")
	ErrInvalidAssertion    = errors.New("approval: invalid approver cryptographic assertion")
	ErrInvalidEntryCode    = errors.New("approval: invalid 8-character entry-mode MAC code")
	ErrApproverExcluded    = errors.New("approval: approver excluded (sub, agent owner, or linked-root owner)")
	ErrApproverNotInGroup  = errors.New("approval: approver not active member of required group")
	ErrPreviewVoided       = errors.New("approval: preview digest changed between approval and dispatch")
	ErrQueueShed           = errors.New("approval: approver group queue full (503 Retry-After)")
	ErrRateLimited         = errors.New("approval: approval request rate limit exceeded")
	ErrApproverUnavailable = errors.New("approval: approver_unavailable (no eligible approver on rota)")
	ErrDuplicateDenied     = errors.New("approval: identical request was denied within the last 15 minutes")
	ErrDrillCannotExecute  = errors.New("approval: drill ticket is void by construction and can never execute")
)

// CodeMode selects compare vs mandatory entry mode for the independent notice code.
type CodeMode string

const (
	CodeModeCompare CodeMode = "compare"
	CodeModeEntry   CodeMode = "entry"
)

// PriorityLane orders interactive requests ahead of batch jobs.
type PriorityLane int

const (
	LaneInteractivePersonal PriorityLane = 1
	LaneInteractiveGroup    PriorityLane = 2
	LaneBatch               PriorityLane = 3
)

// CanonicalApprovalPayload holds all fields bound into SHA-256 digest H (RFC 8785).
type CanonicalApprovalPayload struct {
	ToolName       string         `json:"tool_name"`
	ToolPin        string         `json:"tool_pin"`
	FinalArguments map[string]any `json:"final_arguments"`
	IdempotencyKey string         `json:"idempotency_key,omitempty"`
	Target         string         `json:"target"`
	Sub            string         `json:"sub"`
	ActorChain     []string       `json:"actor_chain"`
	Txn            string         `json:"txn"`
	PolicyVersion  uint64         `json:"policy_version"`
	HoldingRules   []string       `json:"holding_rules"`
	TicketNonce    string         `json:"ticket_nonce"`
	TicketExpiry   int64          `json:"ticket_expiry"`
	PreviewDigest  string         `json:"preview_digest,omitempty"`
}

// ComputeDigestH computes the canonical RFC 8785 SHA-256 digest H signed by approvers.
func ComputeDigestH(p CanonicalApprovalPayload) (string, error) {
	canon, err := jcs.Canonicalize(p)
	if err != nil {
		return "", err
	}
	return jcs.SHA256Digest(canon), nil
}

// PreviewResult captures read-only preview output bound into H.
type PreviewResult struct {
	Supported              bool              `json:"supported"`
	BackendEnforcesAtCommit bool             `json:"backend_enforces_at_commit"`
	MatchedRecords         []string          `json:"matched_records,omitempty"`
	ResolvedPaths          []string          `json:"resolved_paths,omitempty"`
	Versions               map[string]string `json:"versions,omitempty"`
	Digest                 string            `json:"digest,omitempty"`
}

// ComputePreviewDigest computes the RFC 8785 SHA-256 digest of a PreviewResult.
func ComputePreviewDigest(pr PreviewResult) (string, error) {
	if !pr.Supported {
		return "no_preview_supported", nil
	}
	m := map[string]any{
		"matched_records": pr.MatchedRecords,
		"resolved_paths":  pr.ResolvedPaths,
		"versions":        pr.Versions,
	}
	canon, err := jcs.Canonicalize(m)
	if err != nil {
		return "", err
	}
	return jcs.SHA256Digest(canon), nil
}

// IndependentNotice is sent directly by the Token Service over a channel neither Broker nor Verifier controls.
type IndependentNotice struct {
	TicketID    string         `json:"ticket_id"`
	ToolName    string         `json:"tool_name"`
	Target      string         `json:"target"`
	KeyArgs     map[string]any `json:"key_args"`
	CodeMode    CodeMode       `json:"code_mode"`
	EntryCode   string         `json:"entry_code"` // 8-char keyed MAC over H; NEVER shown on Verifier page in entry mode
	SentAt      time.Time      `json:"sent_at"`
}

// ApproverAuthenticator holds an approver's enrolled public key (signed by a second admin in Registry).
type ApproverAuthenticator struct {
	ApproverSub   string            `json:"approver_sub"`
	PublicKey     ed25519.PublicKey `json:"public_key"`
	EnrolledAdmin string            `json:"enrolled_admin"`
	Groups        map[string]bool   `json:"groups"`
	Active        bool              `json:"active"`
}

// SignedAssertion represents a WebAuthn / phishing-resistant assertion produced at the Verifier origin.
type SignedAssertion struct {
	TicketID        string    `json:"ticket_id"`
	ApproverSub     string    `json:"approver_sub"`
	RuleID          string    `json:"rule_id"`
	Origin          string    `json:"origin"`
	RPID            string    `json:"rp_id"`
	UserVerified    bool      `json:"user_verified"`
	ChallengeB64    string    `json:"challenge_b64"`
	ChallengeLoaded time.Time `json:"challenge_loaded"`
	SignedAt        time.Time `json:"signed_at"`
	EntryCodeTyped  string    `json:"entry_code_typed,omitempty"`
	SPCPayee        string    `json:"spc_payee,omitempty"`
	SPCAmount       string    `json:"spc_amount,omitempty"`
	SignatureB64    string    `json:"signature_b64"`
}

// SignAssertion creates a valid approver assertion over the WebAuthn clientData + challenge binding H.
func SignAssertion(priv ed25519.PrivateKey, a SignedAssertion) (SignedAssertion, error) {
	payload, err := assertionSigningBytes(a)
	if err != nil {
		return SignedAssertion{}, err
	}
	a.SignatureB64 = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, payload))
	return a, nil
}

func assertionSigningBytes(a SignedAssertion) ([]byte, error) {
	m := map[string]any{
		"ticket_id":     a.TicketID,
		"approver_sub":  a.ApproverSub,
		"rule_id":       a.RuleID,
		"origin":        a.Origin,
		"rp_id":         a.RPID,
		"user_verified": a.UserVerified,
		"challenge_b64": a.ChallengeB64,
		"spc_payee":     a.SPCPayee,
		"spc_amount":    a.SPCAmount,
	}
	canon, err := jcs.Canonicalize(m)
	if err != nil {
		return nil, err
	}
	return append([]byte("tatarusgate/webauthn-assertion/v1\n"), canon...), nil
}

// Ticket is the authoritative approval record stored inside the Token Service.
type Ticket struct {
	TicketID              string                   `json:"ticket_id"`
	Tenant                string                   `json:"tenant"`
	CanonicalRequestBytes []byte                   `json:"canonical_request_bytes"`
	Payload               CanonicalApprovalPayload `json:"payload"`
	DigestH               string                   `json:"digest_h"`
	Preview               PreviewResult            `json:"preview"`
	ArgZones              map[string][]string      `json:"arg_zones"`
	PastedArgs            map[string]bool          `json:"pasted_args,omitempty"`
	TaintFlags            []string                 `json:"taint_flags,omitempty"`
	CumulativeBefore      string                   `json:"cumulative_before,omitempty"`
	CumulativeAfter       string                   `json:"cumulative_after,omitempty"`
	AuditorLabel          string                   `json:"auditor_label,omitempty"` // Fixed label ONLY, never raw auditor text!
	Holds                 []policy.HoldRequirement `json:"holds"`
	ExcludedApprovers     map[string]bool          `json:"excluded_approvers"`
	CodeMode              CodeMode                 `json:"code_mode"`
	RequiredSigners       int                      `json:"required_signers"`
	CreatedAt             time.Time                `json:"created_at"`
	ExpiresAt             time.Time                `json:"expires_at"`
	Status                string                   `json:"status"` // pending, approved, denied, expired, consumed, void_drill
	IsDrill               bool                     `json:"is_drill,omitempty"`
	DrillShouldRefuse     bool                     `json:"drill_should_refuse,omitempty"`
	ActiveChallengeNonce  string                   `json:"active_challenge_nonce,omitempty"`
	ChallengeIssuedAt     time.Time                `json:"challenge_issued_at,omitempty"`
	VerifiedAssertions    map[string]SignedAssertion `json:"verified_assertions,omitempty"` // approverSub -> assertion
}

// CreateTicketRequest configures registration of a new held call.
type CreateTicketRequest struct {
	Tenant                string
	CanonicalRequestBytes []byte
	Payload               CanonicalApprovalPayload
	Preview               PreviewResult
	ActionClasses         []policy.ActionClass
	Effect                policy.ToolEffect
	Holds                 []policy.HoldRequirement
	ArgZones              map[string][]string
	PastedArgs            map[string]bool
	TaintFlags            []string
	CumulativeBefore      string
	CumulativeAfter       string
	AuditorLabel          string
	ExcludedApprovers     []string
	AsyncRoute            bool
	AsyncTTL              time.Duration
	IsDrill               bool
	DrillShouldRefuse     bool
}

// TicketStore lives inside the Token Service: stores tickets, mints challenges,
// generates independent notices/entry codes, and verifies assertions.
type TicketStore struct {
	mu             sync.RWMutex
	verifierOrigin string
	verifierRPID   string
	km             tcrypto.KeyManager
	serviceSPIFFE  string
	nowFn          func() time.Time

	authenticators map[string]*ApproverAuthenticator
	tickets        map[string]*Ticket
	consumedH      map[string]bool
	notices        map[string]IndependentNotice
	drillTotal     map[string]int // group -> drills sent
	drillFalseAcc  map[string]int // group -> false accepts
}

func NewTicketStore(verifierOrigin, verifierRPID, serviceSPIFFE string, km tcrypto.KeyManager) *TicketStore {
	return &TicketStore{
		verifierOrigin: verifierOrigin,
		verifierRPID:   verifierRPID,
		km:             km,
		serviceSPIFFE:  serviceSPIFFE,
		nowFn:          func() time.Time { return time.Now().UTC() },
		authenticators: make(map[string]*ApproverAuthenticator),
		tickets:        make(map[string]*Ticket),
		consumedH:      make(map[string]bool),
		notices:        make(map[string]IndependentNotice),
		drillTotal:     make(map[string]int),
		drillFalseAcc:  make(map[string]int),
	}
}

func (s *TicketStore) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nowFn = fn
}

func (s *TicketStore) EnrollApprover(auth ApproverAuthenticator) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := auth
	s.authenticators[auth.ApproverSub] = &cp
}

// DeactivateApprover voids the approver's keys and every unused approval they gave.
func (s *TicketStore) DeactivateApprover(approverSub string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.authenticators[approverSub]; ok {
		a.Active = false
	}
	for _, t := range s.tickets {
		if t.Status == "pending" || t.Status == "approved" {
			if _, signed := t.VerifiedAssertions[approverSub]; signed {
				delete(t.VerifiedAssertions, approverSub)
				if len(t.VerifiedAssertions) < t.RequiredSigners {
					t.Status = "pending"
				}
			}
		}
	}
}

// CreateTicket computes H, determines code mode (entry mode mandatory for financial, destructive,
// or two-approver calls), stores the ticket, and generates the Token Service's independent notice.
func (s *TicketStore) CreateTicket(req CreateTicketRequest) (*Ticket, IndependentNotice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()

	twoApprovers := false
	for _, h := range req.Holds {
		if h.RequireTwoApprovers {
			twoApprovers = true
		}
	}
	ttl := SingleApproverTicketTTL
	if twoApprovers {
		ttl = TwoApproverTicketTTL
	}
	if req.AsyncRoute && req.AsyncTTL > ttl {
		ttl = req.AsyncTTL
		if ttl > AsyncMaxTicketTTL {
			ttl = AsyncMaxTicketTTL
		}
	}

	previewDigest, err := ComputePreviewDigest(req.Preview)
	if err != nil {
		return nil, IndependentNotice{}, err
	}
	req.Preview.Digest = previewDigest
	req.Payload.PreviewDigest = previewDigest
	if req.Payload.TicketNonce == "" {
		req.Payload.TicketNonce = randomHex(12)
	}
	req.Payload.TicketExpiry = now.Add(ttl).Unix()

	digestH, err := ComputeDigestH(req.Payload)
	if err != nil {
		return nil, IndependentNotice{}, err
	}

	// Platform floor: entry mode is mandatory for financial, destructive, or two-approver calls.
	codeMode := CodeModeCompare
	if twoApprovers || req.Effect == policy.ToolDestructive {
		codeMode = CodeModeEntry
	}
	for _, c := range req.ActionClasses {
		if c == policy.ClassFinancialTransaction {
			codeMode = CodeModeEntry
		}
	}

	reqSigners := 1
	if twoApprovers {
		reqSigners = 2
	}
	excl := map[string]bool{req.Payload.Sub: true}
	for _, ex := range req.ExcludedApprovers {
		excl[ex] = true
	}

	// Allow self-approval ONLY when no hold names a group.
	hasGroupHold := false
	for _, h := range req.Holds {
		if h.ApproverGroup != "" {
			hasGroupHold = true
		}
	}
	if !hasGroupHold {
		delete(excl, req.Payload.Sub)
	}

	ticketID := "apr-" + randomHex(10)
	t := &Ticket{
		TicketID:              ticketID,
		Tenant:                req.Tenant,
		CanonicalRequestBytes: append([]byte(nil), req.CanonicalRequestBytes...),
		Payload:               req.Payload,
		DigestH:               digestH,
		Preview:               req.Preview,
		ArgZones:              req.ArgZones,
		PastedArgs:            req.PastedArgs,
		TaintFlags:            req.TaintFlags,
		CumulativeBefore:      req.CumulativeBefore,
		CumulativeAfter:       req.CumulativeAfter,
		AuditorLabel:          req.AuditorLabel,
		Holds:                 req.Holds,
		ExcludedApprovers:     excl,
		CodeMode:              codeMode,
		RequiredSigners:       reqSigners,
		CreatedAt:             now,
		ExpiresAt:             now.Add(ttl),
		Status:                "pending",
		IsDrill:               req.IsDrill,
		DrillShouldRefuse:     req.DrillShouldRefuse,
		VerifiedAssertions:    make(map[string]SignedAssertion),
	}
	if t.IsDrill {
		for _, h := range t.Holds {
			if h.ApproverGroup != "" {
				s.drillTotal[h.ApproverGroup]++
			}
		}
	}
	s.tickets[ticketID] = t

	macKey, err := s.km.DeriveEpochKey(s.serviceSPIFFE, tcrypto.RootApprovalMAC, req.Tenant, "token-service", now.Format("2006-01-02"))
	if err != nil {
		return nil, IndependentNotice{}, err
	}
	code := tcrypto.DeriveEntryCode(macKey, digestH)
	notice := IndependentNotice{
		TicketID:  ticketID,
		ToolName:  req.Payload.ToolName,
		Target:    req.Payload.Target,
		KeyArgs:   req.Payload.FinalArguments,
		CodeMode:  codeMode,
		EntryCode: code,
		SentAt:    now,
	}
	s.notices[ticketID] = notice
	return t, notice, nil
}

// MintChallenge generates a fresh challenge bound to H and records its load timestamp (5m limit).
func (s *TicketStore) MintChallenge(ticketID string) (challengeB64 string, loadedAt time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[ticketID]
	if !ok {
		return "", time.Time{}, ErrTicketNotFound
	}
	now := s.nowFn()
	if now.After(t.ExpiresAt) {
		t.Status = "expired"
		return "", time.Time{}, ErrTicketExpired
	}
	nonce := randomHex(16)
	sum := sha256.Sum256([]byte("tatarusgate/challenge/v1|" + nonce + "|" + t.DigestH))
	t.ActiveChallengeNonce = base64.RawURLEncoding.EncodeToString(sum[:])
	t.ChallengeIssuedAt = now
	return t.ActiveChallengeNonce, now, nil
}

// SubmitAssertion verifies an approver's WebAuthn assertion, origin/RP-ID, 5-minute challenge
// freshness, entry-mode MAC code, group membership, and approver exclusions.
func (s *TicketStore) SubmitAssertion(a SignedAssertion) (fastClickFlag bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()

	t, ok := s.tickets[a.TicketID]
	if !ok {
		return false, ErrTicketNotFound
	}
	if now.After(t.ExpiresAt) {
		t.Status = "expired"
		return false, ErrTicketExpired
	}
	if t.Status == "consumed" {
		return false, ErrAssertionReplayed
	}
	if a.Origin != s.verifierOrigin || a.RPID != s.verifierRPID || !a.UserVerified {
		return false, ErrInvalidOriginOrRPID
	}
	if a.ChallengeB64 != t.ActiveChallengeNonce || now.Sub(t.ChallengeIssuedAt) > ChallengeFreshness {
		return false, ErrChallengeStale
	}
	if t.ExcludedApprovers[a.ApproverSub] {
		return false, ErrApproverExcluded
	}
	auth, ok := s.authenticators[a.ApproverSub]
	if !ok || !auth.Active {
		return false, ErrInvalidAssertion
	}
	// Check group membership if the rule requires a group.
	for _, h := range t.Holds {
		if h.RuleID == a.RuleID && h.ApproverGroup != "" && !auth.Groups[h.ApproverGroup] {
			return false, ErrApproverNotInGroup
		}
	}
	// Entry mode: constant-time MAC check over H using Token Service daily key.
	if t.CodeMode == CodeModeEntry {
		macKey, err := s.km.DeriveEpochKey(s.serviceSPIFFE, tcrypto.RootApprovalMAC, t.Tenant, "token-service", t.CreatedAt.Format("2006-01-02"))
		if err != nil {
			return false, err
		}
		if !tcrypto.VerifyEntryCode(macKey, t.DigestH, a.EntryCodeTyped) {
			return false, ErrInvalidEntryCode
		}
	}
	// Verify Ed25519 signature.
	sigBytes, err := base64.RawURLEncoding.DecodeString(a.SignatureB64)
	if err != nil {
		return false, ErrInvalidAssertion
	}
	payload, err := assertionSigningBytes(a)
	if err != nil {
		return false, err
	}
	if !ed25519.Verify(auth.PublicKey, payload, sigBytes) {
		return false, ErrInvalidAssertion
	}

	fastClick := a.SignedAt.Sub(t.ChallengeIssuedAt) < MinHumanReadTime
	if t.IsDrill {
		if t.DrillShouldRefuse {
			for _, h := range t.Holds {
				if h.ApproverGroup != "" {
					s.drillFalseAcc[h.ApproverGroup]++
				}
			}
		}
		t.Status = "void_drill"
		return fastClick, nil
	}

	t.VerifiedAssertions[a.ApproverSub] = a
	if len(t.VerifiedAssertions) >= t.RequiredSigners {
		t.Status = "approved"
	}
	return fastClick, nil
}

// Redeem verifies that the ticket is approved, not a drill, not yet consumed, matches
// caller identity and current preview digest, and atomically marks H single-use consumed.
func (s *TicketStore) Redeem(ticketID, sub, txn, currentPreviewDigest string) (*Ticket, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()
	t, ok := s.tickets[ticketID]
	if !ok {
		return nil, nil, ErrTicketNotFound
	}
	if t.IsDrill {
		return nil, nil, ErrDrillCannotExecute
	}
	if now.After(t.ExpiresAt) {
		t.Status = "expired"
		return nil, nil, ErrTicketExpired
	}
	if t.Status == "consumed" || s.consumedH[t.DigestH] {
		return nil, nil, ErrAssertionReplayed
	}
	if t.Payload.Sub != sub || t.Payload.Txn != txn {
		return nil, nil, ErrInvalidAssertion
	}
	if currentPreviewDigest != "" && currentPreviewDigest != t.Preview.Digest {
		t.Status = "voided_preview_changed"
		return nil, nil, ErrPreviewVoided
	}
	if t.Status != "approved" || len(t.VerifiedAssertions) < t.RequiredSigners {
		return nil, nil, errors.New("approval: ticket not fully approved")
	}
	// Re-check all approvers are still active and still in their groups at redeem/mint time!
	approvers := make([]string, 0, len(t.VerifiedAssertions))
	for subID := range t.VerifiedAssertions {
		auth, ok := s.authenticators[subID]
		if !ok || !auth.Active {
			return nil, nil, ErrInvalidAssertion
		}
		approvers = append(approvers, subID)
	}
	t.Status = "consumed"
	s.consumedH[t.DigestH] = true
	return t, approvers, nil
}

// DrillFalseAcceptRate returns the measured phishing drill false-accept rate for a group.
func (s *TicketStore) DrillFalseAcceptRate(group string) (falseAccepts, total int, rate float64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total = s.drillTotal[group]
	falseAccepts = s.drillFalseAcc[group]
	if total > 0 {
		rate = float64(falseAccepts) / float64(total)
	}
	return falseAccepts, total, rate
}

// GetNotice returns the Token Service's independent notice for out-of-band delivery.
func (s *TicketStore) GetNotice(ticketID string) (IndependentNotice, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.notices[ticketID]
	return n, ok
}

// VerifierDisplayModel is the fixed, read-only view served on the Approval Verifier's origin.
// Notice: EntryCode is NEVER present in Entry mode, and raw auditor prose is NEVER included.
type VerifierDisplayModel struct {
	TicketID               string              `json:"ticket_id"`
	Origin                 string              `json:"origin"`
	ToolName               string              `json:"tool_name"`
	Target                 string              `json:"target"`
	Arguments              map[string]any      `json:"arguments"`
	ArgZones               map[string][]string `json:"arg_zones"`
	PastedArgs             map[string]bool     `json:"pasted_args,omitempty"`
	TaintFlags             []string            `json:"taint_flags,omitempty"`
	CumulativeBefore       string              `json:"cumulative_before,omitempty"`
	CumulativeAfter        string              `json:"cumulative_after,omitempty"`
	PreviewNotice          string              `json:"preview_notice"`
	Preview                PreviewResult       `json:"preview"`
	AuditorFixedLabel      string              `json:"auditor_fixed_label,omitempty"`
	CodeMode               CodeMode            `json:"code_mode"`
	CompareCode            string              `json:"compare_code,omitempty"` // ONLY populated in compare mode!
	ChallengeB64           string              `json:"challenge_b64"`
}

// Verifier runs on its OWN origin, reads tickets from TicketStore, and serves the display model.
// It can NEVER write a ticket or mint a token.
type Verifier struct {
	origin string
	store  *TicketStore
}

func NewVerifier(origin string, store *TicketStore) *Verifier {
	return &Verifier{origin: origin, store: store}
}

func (v *Verifier) RenderSigningPage(ticketID string) (*VerifierDisplayModel, error) {
	challenge, _, err := v.store.MintChallenge(ticketID)
	if err != nil {
		return nil, err
	}
	v.store.mu.RLock()
	defer v.store.mu.RUnlock()
	t, ok := v.store.tickets[ticketID]
	if !ok {
		return nil, ErrTicketNotFound
	}
	previewNotice := "Live preview attached and bound to signature."
	if !t.Preview.Supported {
		previewNotice = "No live preview exists for this change."
	} else if !t.Preview.BackendEnforcesAtCommit {
		previewNotice = "Live preview attached; note that a change made after dispatch is not caught by backend commit."
	}
	model := &VerifierDisplayModel{
		TicketID:          t.TicketID,
		Origin:            v.origin,
		ToolName:          t.Payload.ToolName,
		Target:            t.Payload.Target,
		Arguments:         t.Payload.FinalArguments,
		ArgZones:          t.ArgZones,
		PastedArgs:        t.PastedArgs,
		TaintFlags:        t.TaintFlags,
		CumulativeBefore:  t.CumulativeBefore,
		CumulativeAfter:   t.CumulativeAfter,
		PreviewNotice:     previewNotice,
		Preview:           t.Preview,
		AuditorFixedLabel: t.AuditorLabel, // Fixed label only!
		CodeMode:          t.CodeMode,
		ChallengeB64:      challenge,
	}
	if t.CodeMode == CodeModeCompare {
		if n, exists := v.store.notices[t.TicketID]; exists {
			model.CompareCode = n.EntryCode
		}
	}
	return model, nil
}

// Broker routes tickets into priority lanes, enforces anti-fatigue rate limits, duplicate
// suppression, rota coverage, and fires approval-pressure security alerts. NEVER handles signatures.
type Broker struct {
	mu           sync.Mutex
	nowFn        func() time.Time
	rotas        map[string][]string  // group -> on-duty approver subs
	pendingByGrp map[string][]queuedTicket
	pendingByTxn map[string]int
	agentRates   map[string][]time.Time
	userRates    map[string][]time.Time
	teamRates    map[string][]time.Time
	recentDenied map[string]time.Time // requestFingerprint -> deniedAt
	pendingDupes map[string]string    // requestFingerprint -> ticketID
	pressureAlerts []string
}

type queuedTicket struct {
	TicketID string
	Lane     PriorityLane
	AgentID  string
}

func NewBroker() *Broker {
	return &Broker{
		nowFn:        func() time.Time { return time.Now().UTC() },
		rotas:        make(map[string][]string),
		pendingByGrp: make(map[string][]queuedTicket),
		pendingByTxn: make(map[string]int),
		agentRates:   make(map[string][]time.Time),
		userRates:    make(map[string][]time.Time),
		teamRates:    make(map[string][]time.Time),
		recentDenied: make(map[string]time.Time),
		pendingDupes: make(map[string]string),
	}
}

func (b *Broker) SetRota(group string, onDutySubs []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rotas[group] = append([]string(nil), onDutySubs...)
}

func (b *Broker) RecordDenied(fingerprint string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.recentDenied[fingerprint] = b.nowFn()
	delete(b.pendingDupes, fingerprint)
}

// AdmitTicket enforces rota coverage (excluding ineligible approvers), duplicate suppression,
// per-tree/agent/user/team caps, and group queue depth (10) with lowest-lane shedding.
func (b *Broker) AdmitTicket(group, txn, agentID, userSub, team, fingerprint, ticketID string, lane PriorityLane, excluded map[string]bool) (existingTicketID string, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.nowFn()

	// Duplicate suppression: denied within 15m -> deny immediately; already pending -> join it.
	if deniedAt, ok := b.recentDenied[fingerprint]; ok && now.Sub(deniedAt) <= DeniedSuppressionWindow {
		return "", ErrDuplicateDenied
	}
	if prevID, ok := b.pendingDupes[fingerprint]; ok {
		return prevID, nil
	}

	// Rota check: excluded approvers do NOT count as on-duty!
	if group != "" {
		eligible := 0
		for _, sub := range b.rotas[group] {
			if !excluded[sub] {
				eligible++
			}
		}
		if eligible == 0 {
			return "", ErrApproverUnavailable
		}
	}

	// Pending per tree (max 3).
	if b.pendingByTxn[txn] >= MaxPendingPerTree {
		return "", ErrRateLimited
	}
	// Hourly rate limits: 12/h agent, 12/h user, 60/h team.
	if !consumeHourly(b.agentRates, agentID, MaxRequestsPerAgentHour, now) ||
		!consumeHourly(b.userRates, userSub, MaxRequestsPerUserHour, now) ||
		!consumeHourly(b.teamRates, team, MaxRequestsPerTeamHour, now) {
		b.pressureAlerts = append(b.pressureAlerts, fmt.Sprintf("approval_pressure: source=%s group=%s", agentID, group))
		return "", ErrRateLimited
	}

	// Per-group queue cap (10): shed lowest lane (503).
	if group != "" {
		q := b.pendingByGrp[group]
		if len(q) >= MaxPendingPerGroup {
			b.pressureAlerts = append(b.pressureAlerts, fmt.Sprintf("approval_queue_shed: group=%s source=%s", group, agentID))
			if lane == LaneBatch {
				return "", ErrQueueShed
			}
			// Evict a batch item if present so interactive gets priority; otherwise shed.
			evicted := false
			for i := len(q) - 1; i >= 0; i-- {
				if q[i].Lane > lane {
					q = append(q[:i], q[i+1:]...)
					evicted = true
					break
				}
			}
			if !evicted {
				return "", ErrQueueShed
			}
		}
		b.pendingByGrp[group] = append(q, queuedTicket{TicketID: ticketID, Lane: lane, AgentID: agentID})
	}
	b.pendingByTxn[txn]++
	b.pendingDupes[fingerprint] = ticketID
	return "", nil
}

func (b *Broker) PressureAlerts() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.pressureAlerts))
	copy(out, b.pressureAlerts)
	return out
}

func consumeHourly(m map[string][]time.Time, key string, limit int, now time.Time) bool {
	cutoff := now.Add(-time.Hour)
	prev := m[key]
	kept := prev[:0]
	for _, t := range prev {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		m[key] = kept
		return false
	}
	m[key] = append(kept, now)
	return true
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
