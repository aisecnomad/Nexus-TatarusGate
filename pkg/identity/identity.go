// Package identity implements TatarusGate's RFC 9068 (at+jwt) token profile,
// RFC 8693 on-behalf-of delegation exchange with all 11 narrowing & security
// rules, stateIsolation & linked-root inheritance, default 15-minute renewal
// window vs High-Assurance RFC 9421/DPoP request-bound proofs, authoritative
// taint watermarks, atomic cumulative high-impact limits, open-mint unknown
// outcome holds, call handles, and RFC 8935 IdP session revocation.
package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/revocation"
)

const (
	TokenTypeAtJWT           = "at+jwt"
	MaxTokenTTL              = 60 * time.Second
	DefaultTreeTTL           = 15 * time.Minute
	MaxTreeTTL               = 8 * time.Hour
	DefaultRenewalWindow     = 15 * time.Minute
	DefaultHopBudget         = 2
	MaxHopBudget             = 3
	DefaultCallsPerTxn       = 200
	DefaultRootsPerWorkHour  = 20
	DefaultRootsPerUserHour  = 60
	DefaultTaintWindow       = 15 * time.Minute
	MaxPendingApprovalsTxn   = 3
	DefaultCallHandleTTL     = 30 * time.Second
	MaxProofAge              = 60 * time.Second
)

var (
	ErrInvalidToken         = errors.New("identity: invalid or malformed token")
	ErrUnpinnedAlgorithm    = errors.New("identity: token algorithm rejected (must match pinned asymmetric alg)")
	ErrInvalidTokenType     = errors.New("identity: token typ header must be at+jwt")
	ErrTokenExpired         = errors.New("identity: token expired")
	ErrAudienceMismatch     = errors.New("identity: token audience mismatch")
	ErrInvalidTarget        = errors.New("identity: RFC 8707 requires exactly one canonical target resource")
	ErrOnlyAudienceExchange = errors.New("identity: only the registered identity of parent aud may exchange token")
	ErrScopeWidening        = errors.New("identity: child scope cannot widen parent typed grants")
	ErrHopBudgetExhausted   = errors.New("identity: delegation hop budget exhausted")
	ErrCallBudgetExhausted  = errors.New("identity: transaction call budget exhausted")
	ErrTreeExpiredOrRevoked = errors.New("identity: delegation tree expired, suspended, or revoked")
	ErrMissingKeyBinding    = errors.New("identity: unbound bearer token rejected between workloads")
	ErrHighAssuranceNeeded  = errors.New("identity: agent proof-of-possession required (high-assurance route or renewal window closed)")
	ErrProofReplay          = errors.New("identity: request proof nonce already replayed or expired")
	ErrApprovalRequired     = errors.New("identity: verified approval over H required at mint")
	ErrApproverExcluded     = errors.New("identity: approver excluded (requester, agent owner, or linked-root owner)")
	ErrCumulativeLimit      = errors.New("identity: cumulative high-impact velocity limit exceeded")
	ErrOpenMintHold         = errors.New("identity: target held pending resolution of unknown high-impact outcome")
	ErrScheduledIsolation   = errors.New("identity: per_request scheduled workload cannot serve user-started trees")
	ErrRootRateExceeded     = errors.New("identity: root creation hourly limit exceeded")
	ErrDuplicateSPIFFE      = errors.New("identity: one agent per SPIFFE ID enforced at admission")
	ErrDPoPRequired         = errors.New("identity: session bound to DPoP cannot downgrade to bearer token")
)

// StateIsolation defines how a registered workload keeps state across requests.
type StateIsolation string

const (
	IsolationPerTxnPod     StateIsolation = "per_txn_pod"
	IsolationSingleUser    StateIsolation = "single_user"
	IsolationPerRequest    StateIsolation = "per_request"
	IsolationSharedMutable StateIsolation = "shared_mutable"
)

// CalleeKind determines whether calling this entry spends one hop of hops_left.
type CalleeKind string

const (
	CalleeAgent      CalleeKind = "agent"
	CalleeToolServer CalleeKind = "tool_server"
	CalleeModel      CalleeKind = "model"
)

// RegisteredWorkload is the Token Service's view of an approved workload/target.
type RegisteredWorkload struct {
	AgentID            string         `json:"agent_id"`
	SPIFFEID           string         `json:"spiffe_id"`
	AudienceURI        string         `json:"audience_uri"`
	TenantNamespace    string         `json:"tenant_namespace"`
	OwnerSub           string         `json:"owner_sub"`
	Kind               CalleeKind     `json:"kind"`
	Agentic            bool           `json:"agentic"`
	StateIsolation     StateIsolation `json:"state_isolation"`
	ScheduledWork      bool           `json:"scheduled_work"`
	TaintWindow        time.Duration  `json:"taint_window"`
	MaxRootsPerHour    int            `json:"max_roots_per_hour"`
	MaxHopBudget       int            `json:"max_hop_budget"`
	ServesMultiUser    bool           `json:"serves_multi_user"`
	ExternalSink       bool           `json:"external_sink"`
	HighImpactTarget   bool           `json:"high_impact_target"`
	AllowedTypedGrants []TypedGrant   `json:"allowed_typed_grants"`
}

// SpendsHop reports whether calling this callee consumes a delegation hop (follows what callee IS, not wire protocol).
func (w RegisteredWorkload) SpendsHop() bool {
	return w.Kind == CalleeAgent || w.Agentic
}

// TypedGrant represents a structured, audience-scoped capability (scopes are NEVER compared as raw strings across audiences).
type TypedGrant struct {
	Audience    string `json:"audience"`
	Tool        string `json:"tool"`
	Resource    string `json:"resource"`
	Action      string `json:"action"` // read, write, destructive, invoke
	Destructive bool   `json:"destructive,omitempty"`
}

// Key returns a canonical identifier for set-subset comparison within the same audience.
func (g TypedGrant) Key() string {
	return g.Audience + "|" + g.Tool + "|" + g.Resource + "|" + g.Action
}

// ActorClaim encodes the nested RFC 8693 act chain.
type ActorClaim struct {
	Sub string      `json:"sub"`
	Act *ActorClaim `json:"act,omitempty"`
}

// ContainsSPIFFE reports whether spiffeID appears anywhere in the actor chain.
func (a *ActorClaim) ContainsSPIFFE(spiffeID string) bool {
	for cur := a; cur != nil; cur = cur.Act {
		if cur.Sub == spiffeID {
			return true
		}
	}
	return false
}

// AllSPIFFE returns every SPIFFE ID in the actor chain from innermost to outermost.
func (a *ActorClaim) AllSPIFFE() []string {
	var out []string
	for cur := a; cur != nil; cur = cur.Act {
		if cur.Sub != "" {
			out = append(out, cur.Sub)
		}
	}
	return out
}

// ConfirmationClaim binds the token to a presenter key (RFC 8705 x5t#S256 or RFC 9449 jkt).
type ConfirmationClaim struct {
	X5TS256 string `json:"x5t#S256,omitempty"`
	JKT     string `json:"jkt,omitempty"`
}

func (c ConfirmationClaim) Valid() bool {
	return c.X5TS256 != "" || c.JKT != ""
}

// DelegationClaims are the RFC 9068 at+jwt claims minted by TatarusGate.
// Carries NO personal data (sub is opaque) and NO tenant claim.
type DelegationClaims struct {
	Issuer        string            `json:"iss"`
	Sub           string            `json:"sub"`
	ClientID      string            `json:"client_id"`
	Audience      string            `json:"aud"`
	IssuedAt      int64             `json:"iat"`
	ExpiresAt     int64             `json:"exp"`
	JTI           string            `json:"jti"`
	Txn           string            `json:"txn"`
	Scope         string            `json:"scope"`
	TypedGrants   []TypedGrant      `json:"typed_grants,omitempty"`
	HopsLeft      int               `json:"hops_left"`
	PodUID        string            `json:"pod_uid"`
	Cnf           ConfirmationClaim `json:"cnf"`
	Act           *ActorClaim       `json:"act,omitempty"`
	Approval      string            `json:"approval,omitempty"`       // Digest H on approved calls
	LogicalAgent  string            `json:"logical_agent,omitempty"`  // Narrowing-only label in shared runtime
	OperationID   string            `json:"operation_id,omitempty"`   // Joins mint log, WAL intent, receipt
}

// TaintWatermark is the authoritative monotonic taint state kept inside the Token Service.
type TaintWatermark struct {
	Version          uint64          `json:"version"`
	UntrustedContent bool            `json:"untrusted_content"`
	SensitiveData    bool            `json:"sensitive_data"`
	DataClasses      map[string]bool `json:"data_classes"`
	BarrierSide      string          `json:"barrier_side,omitempty"`
}

// Clone returns a deep copy of the watermark.
func (t TaintWatermark) Clone() TaintWatermark {
	dc := make(map[string]bool, len(t.DataClasses))
	for k, v := range t.DataClasses {
		dc[k] = v
	}
	return TaintWatermark{
		Version:          t.Version,
		UntrustedContent: t.UntrustedContent,
		SensitiveData:    t.SensitiveData,
		DataClasses:      dc,
		BarrierSide:      t.BarrierSide,
	}
}

// GoalTurn stores one authenticated user Zone 2 message captured at the edge.
type GoalTurn struct {
	TurnIndex   int       `json:"turn_index"`
	Text        string    `json:"text"`
	InputMethod string    `json:"input_method"` // typed, pasted, dictated, attached, unattested
	CapturedAt  time.Time `json:"captured_at"`
}

// OpenHighImpactMint tracks an in-flight high-impact dispatch until Gate 8 closes its outcome.
type OpenHighImpactMint struct {
	OperationID         string    `json:"operation_id"`
	TargetAudience      string    `json:"target_audience"`
	ToolName            string    `json:"tool_name"`
	CanonicalNoIdemHash string    `json:"canonical_no_idem_hash"`
	RequestDigest       string    `json:"request_digest"`
	IdempotencyKey      string    `json:"idempotency_key"`
	ApprovalH           string    `json:"approval_h,omitempty"`
	DispatchedByNode    string    `json:"dispatched_by_node"`
	Deadline            time.Time `json:"deadline"`
	Outcome             string    `json:"outcome"` // open, committed, rejected, not_sent, unknown
}

// TxnRecord is the authoritative transaction-tree state held by the Token Service.
type TxnRecord struct {
	Txn              string                         `json:"txn"`
	Sub              string                         `json:"sub"`
	SessionID        string                         `json:"session_id"`
	SessionExpiresAt time.Time                      `json:"session_expires_at"`
	CreatedAt        time.Time                      `json:"created_at"`
	ExpiresAt        time.Time                      `json:"expires_at"`
	GoalTurns        []GoalTurn                     `json:"goal_turns"`
	AllowedTargets   map[string]bool                `json:"allowed_targets"`
	StartingRecords  map[string]bool                `json:"starting_records"`
	HopsLeft         int                            `json:"hops_left"`
	CallsUsed        int                            `json:"calls_used"`
	CallsLimit       int                            `json:"calls_limit"`
	LinkedParents    []string                       `json:"linked_parents,omitempty"`
	Taint            TaintWatermark                 `json:"taint"`
	SpotlightingSeed []byte                         `json:"spotlighting_seed"`
	LastAgentProofAt time.Time                      `json:"last_agent_proof_at"`
	PendingApprovals int                            `json:"pending_approvals"`
	DeniedApprovals  int                            `json:"denied_approvals"`
	Suspended        bool                           `json:"suspended"`
	OpenMints        map[string]*OpenHighImpactMint `json:"open_mints"`
	ServingActors    map[string]bool                `json:"serving_actors"`
}

// MintLogEntry is an immutable audit record created atomically on every token mint.
type MintLogEntry struct {
	Timestamp   time.Time   `json:"timestamp"`
	OperationID string      `json:"operation_id"`
	JTI         string      `json:"jti"`
	Txn         string      `json:"txn"`
	Sub         string      `json:"sub"`
	ActorChain  *ActorClaim `json:"actor_chain,omitempty"`
	Audience    string      `json:"aud"`
	ToolName    string      `json:"tool_name,omitempty"`
	ApprovalH   string      `json:"approval_h,omitempty"`
	NodeID      string      `json:"node_id"`
	HighAssure  bool        `json:"high_assurance"`
}

// RequestProof is a High-Assurance RFC 9421 / DPoP proof-of-possession bound to a single request.
type RequestProof struct {
	PresenterPubKey *ecdsa.PublicKey
	TargetURI       string
	BodyDigest      string
	TokenDigest     string
	CreatedAt       time.Time
	Nonce           string
	Signature       []byte // ASN.1 ECDSA P-256 signature over canonical proof payload
}

// SignRequestProof creates a high-assurance request-bound proof with the agent's key.
func SignRequestProof(priv *ecdsa.PrivateKey, targetURI, bodyDigest, tokenDigest, nonce string, now time.Time) (*RequestProof, error) {
	p := &RequestProof{
		PresenterPubKey: &priv.PublicKey,
		TargetURI:       targetURI,
		BodyDigest:      bodyDigest,
		TokenDigest:     tokenDigest,
		CreatedAt:       now.UTC(),
		Nonce:           nonce,
	}
	msg := requestProofBytes(p)
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, err
	}
	p.Signature = sig
	return p, nil
}

func requestProofBytes(p *RequestProof) []byte {
	return []byte(fmt.Sprintf("tatarusgate/ha-proof/v1\n%s\n%s\n%s\n%d\n%s",
		p.TargetURI, p.BodyDigest, p.TokenDigest, p.CreatedAt.UTC().Unix(), p.Nonce))
}

// CallHandle is a short-lived token minted for a sandboxed MCP server's single outbound call.
type CallHandle struct {
	HandleID      string    `json:"handle_id"`
	ServerSPIFFE  string    `json:"server_spiffe"`
	ServerSVIDPin string    `json:"server_svid_thumbprint"`
	Txn           string    `json:"txn"`
	Sub           string    `json:"sub"`
	ToolName      string    `json:"tool_name"`
	Scope         string    `json:"scope"`
	PinnedOrigin  string    `json:"pinned_origin"`
	ApprovalH     string    `json:"approval_h,omitempty"`
	OperationID   string    `json:"operation_id"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	Signature     string    `json:"sig"`
}

// ApprovalVerification captures a verified human approval passed into an exchange.
type ApprovalVerification struct {
	DigestH        string
	ApproverSubs   []string
	VerifiedByCore bool
}

// StartRootRequest opens a new delegation tree at the edge or for a workload.
type StartRootRequest struct {
	IDPIssuer          string
	IDPSubject         string
	SessionID          string
	SessionExpiresAt   time.Time
	UsedDPoP           bool
	ClientID           string
	InitialGoal        string
	GoalInputMethod    string
	RequestedTargets   []string
	StartingRecords    []string
	RequestedTTL       time.Duration
	RequestedHopBudget int
	PresenterCnf       ConfirmationClaim
	PodUID             string
	ActorSPIFFE        string // empty for edge user entry; set for workload-initiated root
	ParentTxn          string // required for per_request workload self-roots unless scheduled
	InitialGrants      []TypedGrant
	NodeID             string
	StartTainted       bool // true for partner agents or tier 2/3
}

// ExchangeRequest requests an RFC 8693 narrowing token exchange at a hop.
type ExchangeRequest struct {
	ParentToken         string
	CallerSPIFFE        string
	CallerPodUID        string
	CallerCnf           ConfirmationClaim
	TargetResources     []string // RFC 8707: MUST have length == 1
	RequestedGrants     []TypedGrant
	ToolName            string
	IsDestructive       bool
	IsHighImpact        bool
	OperationID         string
	CanonicalNoIdemHash string
	RequestDigest       string
	IdempotencyKey      string
	CallDeadline        time.Duration
	HighImpactAmount    jcs.Decimal // optional monetary amount for atomic velocity check
	CumulativeCap       jcs.Decimal // optional per-(sub,agent) cumulative ceiling
	Approval            *ApprovalVerification
	Proof               *RequestProof
	NodeID              string
	NodeAllowedNS       map[string]bool
	IsResendOrStatus    bool
}

// TokenService is the authoritative trust service for delegation tokens, txn records,
// taint watermarks, cumulative limits, call handles, and IdP session revocations.
type TokenService struct {
	mu           sync.RWMutex
	issuer       string
	serviceID    string
	km           tcrypto.KeyManager
	signingKey   *tcrypto.CertifiedES256Key
	revSvc       *revocation.Service
	nowFn        func() time.Time

	// Encrypted/opaque subject map: "idp_iss|idp_sub" -> "usr_<16hex>"
	opaqueSubs   map[string]string
	sessionDPoP  map[string]string // sessionID -> pinned JKT once DPoP used

	workloadsBySPIFFE map[string]RegisteredWorkload
	workloadsByAud    map[string]RegisteredWorkload

	txns             map[string]*TxnRecord
	instanceTxns     map[string][]string  // pod_uid -> active txns
	taintWindows     map[string]time.Time // key (pod_uid or sub|pod_uid) -> expiry
	proofReplayCache map[string]time.Time
	rootRateWindow   map[string][]time.Time
	cumulativeSpend  map[string]jcs.Decimal // "sub|agent|day" -> running total
	mintLog          []MintLogEntry
}

// NewTokenService initializes a Token Service with a certified 12-hour ES256 working key.
func NewTokenService(issuer, serviceSPIFFE string, km tcrypto.KeyManager, revSvc *revocation.Service) (*TokenService, error) {
	now := time.Now().UTC()
	esKey, err := km.CertifyES256WorkingKey(serviceSPIFFE, tcrypto.RootIssuer, now)
	if err != nil {
		return nil, fmt.Errorf("certify token issuer key: %w", err)
	}
	return &TokenService{
		issuer:            issuer,
		serviceID:         serviceSPIFFE,
		km:                km,
		signingKey:        esKey,
		revSvc:            revSvc,
		nowFn:             func() time.Time { return time.Now().UTC() },
		opaqueSubs:        make(map[string]string),
		sessionDPoP:       make(map[string]string),
		workloadsBySPIFFE: make(map[string]RegisteredWorkload),
		workloadsByAud:    make(map[string]RegisteredWorkload),
		txns:              make(map[string]*TxnRecord),
		instanceTxns:      make(map[string][]string),
		taintWindows:      make(map[string]time.Time),
		proofReplayCache:  make(map[string]time.Time),
		rootRateWindow:    make(map[string][]time.Time),
		cumulativeSpend:   make(map[string]jcs.Decimal),
	}, nil
}

// SetClock sets a deterministic clock for testing.
func (ts *TokenService) SetClock(fn func() time.Time) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.nowFn = fn
}

// RegisterWorkload admits a workload entry enforcing Rule 1: one agent per SPIFFE ID.
func (ts *TokenService) RegisterWorkload(w RegisteredWorkload) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if _, exists := ts.workloadsBySPIFFE[w.SPIFFEID]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateSPIFFE, w.SPIFFEID)
	}
	if w.StateIsolation == "" {
		w.StateIsolation = IsolationSharedMutable // Missing stateIsolation defaults safely to shared_mutable.
	}
	if w.TaintWindow < DefaultTaintWindow {
		w.TaintWindow = DefaultTaintWindow // Entry can lengthen, NEVER shorten platform baseline.
	}
	if w.MaxRootsPerHour <= 0 {
		w.MaxRootsPerHour = DefaultRootsPerWorkHour
	}
	if w.MaxHopBudget <= 0 || w.MaxHopBudget > MaxHopBudget {
		w.MaxHopBudget = DefaultHopBudget
	}
	ts.workloadsBySPIFFE[w.SPIFFEID] = w
	if w.AudienceURI != "" {
		ts.workloadsByAud[w.AudienceURI] = w
	}
	return nil
}

// MapOpaqueSub deterministically maps (idpIssuer, idpSubject) to an opaque usr_<hex> identifier.
func (ts *TokenService) MapOpaqueSub(idpIssuer, idpSubject string) string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.mapOpaqueSubLocked(idpIssuer, idpSubject)
}

func (ts *TokenService) mapOpaqueSubLocked(idpIssuer, idpSubject string) string {
	key := idpIssuer + "|" + idpSubject
	if sub, ok := ts.opaqueSubs[key]; ok {
		return sub
	}
	h := sha256.Sum256([]byte("tatarusgate/opaque-sub/v1|" + key))
	sub := "usr_" + hex.EncodeToString(h[:8])
	ts.opaqueSubs[key] = sub
	return sub
}

// EnforceEdgeDPoPStickiness records DPoP binding for a session and refuses downgrade to bearer.
func (ts *TokenService) EnforceEdgeDPoPStickiness(sessionID string, dpopJKT string) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if pinned, hasDPoP := ts.sessionDPoP[sessionID]; hasDPoP {
		if dpopJKT == "" || dpopJKT != pinned {
			return ErrDPoPRequired
		}
		return nil
	}
	if dpopJKT != "" {
		ts.sessionDPoP[sessionID] = dpopJKT
	}
	return nil
}

// StartRoot creates a new delegation tree (txn record) and mints its root at+jwt token.
func (ts *TokenService) StartRoot(req StartRootRequest) (string, *TxnRecord, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	now := ts.nowFn()

	if len(req.RequestedTargets) == 0 {
		return "", nil, ErrInvalidTarget
	}
	if !req.PresenterCnf.Valid() {
		return "", nil, ErrMissingKeyBinding
	}

	sub := ts.mapOpaqueSubLocked(req.IDPIssuer, req.IDPSubject)
	if ts.revSvc != nil && ts.revSvc.IsRevoked(revocation.KindSub, sub) {
		return "", nil, ErrTreeExpiredOrRevoked
	}

	// Enforce hourly root creation rate limits (60/h per user+client at edge; 20/h per workload).
	rateKey := "user:" + sub + ":" + req.ClientID
	rateCap := DefaultRootsPerUserHour
	var linkedParents []string
	taint := TaintWatermark{
		Version:          1,
		UntrustedContent: req.StartTainted,
		DataClasses:      make(map[string]bool),
	}

	if req.ActorSPIFFE != "" {
		w, ok := ts.workloadsBySPIFFE[req.ActorSPIFFE]
		if !ok {
			return "", nil, fmt.Errorf("%w: unregistered workload %s", ErrInvalidToken, req.ActorSPIFFE)
		}
		if ts.revSvc != nil && (ts.revSvc.IsRevoked(revocation.KindSPIFFEID, w.SPIFFEID) || ts.revSvc.IsRevoked(revocation.KindPodUID, req.PodUID)) {
			return "", nil, ErrTreeExpiredOrRevoked
		}
		rateKey = "workload:" + w.SPIFFEID
		rateCap = w.MaxRootsPerHour

		// Rule 10: Roots are linked according to declared stateIsolation.
		switch w.StateIsolation {
		case IsolationPerRequest:
			if req.ParentTxn != "" {
				linkedParents = append(linkedParents, req.ParentTxn)
			} else if !w.ScheduledWork {
				return "", nil, fmt.Errorf("%w: per_request workload %s must supply parent txn unless scheduled", ErrScheduledIsolation, w.SPIFFEID)
			}
		case IsolationPerTxnPod:
			if req.ParentTxn != "" {
				linkedParents = append(linkedParents, req.ParentTxn)
			} else if prevs := ts.instanceTxns[req.PodUID]; len(prevs) > 0 {
				linkedParents = append(linkedParents, prevs...)
			}
		case IsolationSingleUser:
			linkedParents = append(linkedParents, ts.instanceTxns[req.PodUID]...)
			if exp, ok := ts.taintWindows[sub+"|"+req.PodUID]; ok && now.Before(exp) {
				taint.UntrustedContent = true
			}
		default: // IsolationSharedMutable
			linkedParents = append(linkedParents, ts.instanceTxns[req.PodUID]...)
			if exp, ok := ts.taintWindows[req.PodUID]; ok && now.Before(exp) {
				taint.UntrustedContent = true
			}
		}

		// Inherit taint flags and verify no linked parent is revoked/exhausted.
		for _, pTxn := range linkedParents {
			if ts.revSvc != nil && ts.revSvc.IsRevoked(revocation.KindTxn, pTxn) {
				return "", nil, ErrTreeExpiredOrRevoked
			}
			if prec, ok := ts.txns[pTxn]; ok {
				if prec.Suspended || now.After(prec.ExpiresAt) {
					return "", nil, ErrTreeExpiredOrRevoked
				}
				if prec.Taint.UntrustedContent {
					taint.UntrustedContent = true
				}
				if prec.Taint.SensitiveData {
					taint.SensitiveData = true
				}
				for dc, v := range prec.Taint.DataClasses {
					if v {
						taint.DataClasses[dc] = true
					}
				}
				if prec.Taint.BarrierSide != "" && taint.BarrierSide == "" {
					taint.BarrierSide = prec.Taint.BarrierSide
				}
			}
		}
	}

	if err := ts.checkRateWindowLocked(rateKey, rateCap, time.Hour, now); err != nil {
		return "", nil, err
	}

	treeTTL := req.RequestedTTL
	if treeTTL <= 0 {
		treeTTL = DefaultTreeTTL
	}
	if treeTTL > MaxTreeTTL {
		treeTTL = MaxTreeTTL
	}
	treeExp := now.Add(treeTTL)
	if !req.SessionExpiresAt.IsZero() && req.SessionExpiresAt.Before(treeExp) {
		treeExp = req.SessionExpiresAt
	}
	hops := req.RequestedHopBudget
	if hops <= 0 {
		hops = DefaultHopBudget
	}
	if hops > MaxHopBudget {
		hops = MaxHopBudget
	}

	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return "", nil, err
	}
	txnID := "del-" + randomHex(16)
	targets := make(map[string]bool, len(req.RequestedTargets))
	for _, t := range req.RequestedTargets {
		targets[t] = true
	}
	recs := make(map[string]bool, len(req.StartingRecords))
	for _, r := range req.StartingRecords {
		recs[r] = true
	}

	rec := &TxnRecord{
		Txn:              txnID,
		Sub:              sub,
		SessionID:        req.SessionID,
		SessionExpiresAt: req.SessionExpiresAt,
		CreatedAt:        now,
		ExpiresAt:        treeExp,
		AllowedTargets:   targets,
		StartingRecords:  recs,
		HopsLeft:         hops,
		CallsLimit:       DefaultCallsPerTxn,
		LinkedParents:    linkedParents,
		Taint:            taint,
		SpotlightingSeed: seed,
		LastAgentProofAt: now,
		OpenMints:        make(map[string]*OpenHighImpactMint),
		ServingActors:    make(map[string]bool),
	}
	if req.InitialGoal != "" {
		method := req.GoalInputMethod
		if method == "" {
			method = "unattested"
		}
		rec.GoalTurns = append(rec.GoalTurns, GoalTurn{
			TurnIndex:   0,
			Text:        req.InitialGoal,
			InputMethod: method,
			CapturedAt:  now,
		})
	}
	if req.ActorSPIFFE != "" {
		rec.ServingActors[req.ActorSPIFFE] = true
	}
	ts.txns[txnID] = rec
	if req.PodUID != "" {
		ts.instanceTxns[req.PodUID] = append(ts.instanceTxns[req.PodUID], txnID)
	}

	// Mint the initial at+jwt for the first target.
	firstAud := req.RequestedTargets[0]
	var act *ActorClaim
	if req.ActorSPIFFE != "" {
		act = &ActorClaim{Sub: req.ActorSPIFFE}
	}
	tokenExp := now.Add(MaxTokenTTL)
	if treeExp.Before(tokenExp) {
		tokenExp = treeExp
	}
	claims := DelegationClaims{
		Issuer:      ts.issuer,
		Sub:         sub,
		ClientID:    req.ClientID,
		Audience:    firstAud,
		IssuedAt:    now.Unix(),
		ExpiresAt:   tokenExp.Unix(),
		JTI:         "jti-" + randomHex(12),
		Txn:         txnID,
		Scope:       grantsToScope(req.InitialGrants),
		TypedGrants: req.InitialGrants,
		HopsLeft:    hops,
		PodUID:      req.PodUID,
		Cnf:         req.PresenterCnf,
		Act:         act,
	}
	signed, err := ts.signJWT(claims)
	if err != nil {
		return "", nil, err
	}
	ts.mintLog = append(ts.mintLog, MintLogEntry{
		Timestamp:  now,
		JTI:        claims.JTI,
		Txn:        txnID,
		Sub:        sub,
		ActorChain: act,
		Audience:   firstAud,
		NodeID:     req.NodeID,
	})
	return signed, rec, nil
}

// Exchange enforces all 11 RFC 8693 delegation rules atomically and mints a narrowing child at+jwt.
func (ts *TokenService) Exchange(req ExchangeRequest) (string, DelegationClaims, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	now := ts.nowFn()

	// Rule 3: Single target (RFC 8707).
	if len(req.TargetResources) != 1 || req.TargetResources[0] == "" {
		return "", DelegationClaims{}, ErrInvalidTarget
	}
	targetAud := req.TargetResources[0]

	// Rule 8: Key binding mandatory between workloads.
	if !req.CallerCnf.Valid() {
		return "", DelegationClaims{}, ErrMissingKeyBinding
	}

	// Verify parent token signature, algorithm, typ, expiry, and claims.
	parent, err := ts.verifyJWTLocked(req.ParentToken, now)
	if err != nil {
		return "", DelegationClaims{}, err
	}

	// Rule 2: Only the registered identity of parent.aud may exchange it.
	parentAudWorkload, ok := ts.workloadsByAud[parent.Audience]
	if !ok || parentAudWorkload.SPIFFEID != req.CallerSPIFFE {
		return "", DelegationClaims{}, fmt.Errorf("%w: caller %s != registered aud owner for %s",
			ErrOnlyAudienceExchange, req.CallerSPIFFE, parent.Audience)
	}

	// Verify node namespace assignment (compromised PEP cannot exchange outside its namespaces).
	targetWorkload, targetReg := ts.workloadsByAud[targetAud]
	if targetReg && len(req.NodeAllowedNS) > 0 {
		if !req.NodeAllowedNS[targetWorkload.TenantNamespace] {
			return "", DelegationClaims{}, fmt.Errorf("%w: node %s not authorized for namespace %s",
				ErrAudienceMismatch, req.NodeID, targetWorkload.TenantNamespace)
		}
	}

	// Rule 10 scheduled-work isolation: per_request scheduled workload never serves user-started trees.
	rec, ok := ts.txns[parent.Txn]
	if !ok {
		return "", DelegationClaims{}, ErrTreeExpiredOrRevoked
	}
	if targetReg && targetWorkload.StateIsolation == IsolationPerRequest && targetWorkload.ScheduledWork && strings.HasPrefix(rec.Sub, "usr_") {
		return "", DelegationClaims{}, ErrScheduledIsolation
	}
	// High-impact routes refuse shared_mutable multi-user agents.
	if req.IsHighImpact && parentAudWorkload.StateIsolation == IsolationSharedMutable && parentAudWorkload.ServesMultiUser {
		return "", DelegationClaims{}, fmt.Errorf("%w: shared_mutable multi-user agent barred from high-impact routes", ErrInvalidToken)
	}

	// Rule 5 & Rule 7: Live lineage, session expiry, revocation check inside mint transaction.
	if rec.Suspended || now.After(rec.ExpiresAt) || (!rec.SessionExpiresAt.IsZero() && now.After(rec.SessionExpiresAt)) {
		return "", DelegationClaims{}, ErrTreeExpiredOrRevoked
	}
	if ts.revSvc != nil {
		if revoked, _, _ := ts.revSvc.IsAnyRevoked(parent.Txn, req.CallerSPIFFE, req.CallerPodUID, parent.Sub, req.ToolName, targetAud, targetWorkload.TenantNamespace); revoked {
			return "", DelegationClaims{}, ErrTreeExpiredOrRevoked
		}
		// Check linked parents for revocation & exhaustion (Rule 10).
		for _, pTxn := range rec.LinkedParents {
			if ts.revSvc.IsRevoked(revocation.KindTxn, pTxn) {
				return "", DelegationClaims{}, ErrTreeExpiredOrRevoked
			}
			if prec, exists := ts.txns[pTxn]; exists {
				if prec.Suspended || now.After(prec.ExpiresAt) || prec.CallsUsed >= prec.CallsLimit {
					return "", DelegationClaims{}, ErrTreeExpiredOrRevoked
				}
			}
		}
	}

	// Check call budget across this tree and all linked parents.
	if rec.CallsUsed >= rec.CallsLimit {
		return "", DelegationClaims{}, ErrCallBudgetExhausted
	}

	// Check allowed target set (fixed at root, can only shrink).
	if len(rec.AllowedTargets) > 0 && !rec.AllowedTargets[targetAud] {
		return "", DelegationClaims{}, fmt.Errorf("%w: %s not in tree's allowed target set", ErrInvalidTarget, targetAud)
	}

	// High-assurance mode check: required for high-impact calls, deeper agent hops (parent.Act != nil),
	// or once the 15-minute renewal window since last agent-proven exchange has closed.
	isDeeperHop := parent.Act != nil
	renewalWindowClosed := now.Sub(rec.LastAgentProofAt) > DefaultRenewalWindow
	needsHA := req.IsHighImpact || isDeeperHop || renewalWindowClosed
	highAssured := false
	if req.Proof != nil {
		if err := ts.verifyRequestProofLocked(req.Proof, targetAud, req.RequestDigest, jcs.SHA256Digest([]byte(req.ParentToken)), now); err != nil {
			return "", DelegationClaims{}, err
		}
		rec.LastAgentProofAt = now
		highAssured = true
	} else if needsHA {
		return "", DelegationClaims{}, ErrHighAssuranceNeeded
	}

	// Rule 6: Hop budget drops ONLY when callee is registered as an agent or agentic: true.
	nextHops := parent.HopsLeft
	if targetReg && targetWorkload.SpendsHop() {
		if nextHops <= 0 {
			return "", DelegationClaims{}, ErrHopBudgetExhausted
		}
		nextHops--
	}

	// Rule 4 & 9: Narrowing on typed grants (never cross-audience string compare).
	if err := validateGrantNarrowing(parent.TypedGrants, req.RequestedGrants, targetAud, targetWorkload.AllowedTypedGrants); err != nil {
		return "", DelegationClaims{}, err
	}

	// Check open-mint hold for unresolved unknown outcomes on this target.
	if req.IsHighImpact && !req.IsResendOrStatus {
		for _, om := range rec.OpenMints {
			if om.TargetAudience != targetAud {
				continue
			}
			if om.Outcome == "unknown" || (om.Outcome == "open" && now.After(om.Deadline)) {
				return "", DelegationClaims{}, fmt.Errorf("%w: open operation %s", ErrOpenMintHold, om.OperationID)
			}
			// Before deadline: refuse duplicate request differing only in idempotency key.
			if om.Outcome == "open" && om.ToolName == req.ToolName && req.CanonicalNoIdemHash != "" && om.CanonicalNoIdemHash == req.CanonicalNoIdemHash && om.IdempotencyKey != req.IdempotencyKey {
				return "", DelegationClaims{}, fmt.Errorf("%w: duplicate open operation %s", ErrOpenMintHold, om.OperationID)
			}
		}
	}

	// Rule 11: Authoritative taint check + destructive approval check + approver exclusion + atomic cumulative limit.
	needsApprovalAtMint := req.IsDestructive ||
		(targetReg && targetWorkload.ExternalSink && rec.Taint.UntrustedContent && rec.Taint.SensitiveData)

	approvalH := ""
	if needsApprovalAtMint {
		if req.Approval == nil || !req.Approval.VerifiedByCore || req.Approval.DigestH == "" {
			return "", DelegationClaims{}, ErrApprovalRequired
		}
		// Verify approver exclusions: cannot be sub, agent owner in chain, or linked-root sub/owners.
		excluded := ts.collectExcludedApproversLocked(rec, parent.Act, req.CallerSPIFFE)
		for _, appr := range req.Approval.ApproverSubs {
			if excluded[appr] {
				return "", DelegationClaims{}, fmt.Errorf("%w: %s", ErrApproverExcluded, appr)
			}
		}
		approvalH = req.Approval.DigestH
	} else if req.Approval != nil && req.Approval.VerifiedByCore {
		approvalH = req.Approval.DigestH
	}

	// Atomic cumulative velocity limit reservation inside the mint transaction.
	if req.CumulativeCap > 0 && req.HighImpactAmount > 0 && !req.IsResendOrStatus {
		dayKey := fmt.Sprintf("%s|%s|%s", rec.Sub, req.CallerSPIFFE, now.Format("2006-01-02"))
		if ts.cumulativeSpend[dayKey]+req.HighImpactAmount > req.CumulativeCap {
			return "", DelegationClaims{}, ErrCumulativeLimit
		}
		ts.cumulativeSpend[dayKey] += req.HighImpactAmount
	}

	// Charge call budget on this tree and linked parents.
	rec.CallsUsed++
	for _, pTxn := range rec.LinkedParents {
		if prec, exists := ts.txns[pTxn]; exists {
			prec.CallsUsed++
		}
	}

	// Rule 1: Actor pinning — act.sub is verified caller SPIFFE ID, prior chain nested unchanged.
	nextAct := &ActorClaim{
		Sub: req.CallerSPIFFE,
		Act: parent.Act,
	}
	rec.ServingActors[req.CallerSPIFFE] = true

	// Record open high-impact mint until Gate 8 reports outcome.
	if req.IsHighImpact && req.OperationID != "" && !req.IsResendOrStatus {
		dl := req.CallDeadline
		if dl <= 0 {
			dl = DefaultCallHandleTTL
		}
		rec.OpenMints[req.OperationID] = &OpenHighImpactMint{
			OperationID:         req.OperationID,
			TargetAudience:      targetAud,
			ToolName:            req.ToolName,
			CanonicalNoIdemHash: req.CanonicalNoIdemHash,
			RequestDigest:       req.RequestDigest,
			IdempotencyKey:      req.IdempotencyKey,
			ApprovalH:           approvalH,
			DispatchedByNode:    req.NodeID,
			Deadline:            now.Add(dl),
			Outcome:             "open",
		}
	}

	tokenExp := now.Add(MaxTokenTTL)
	if rec.ExpiresAt.Before(tokenExp) {
		tokenExp = rec.ExpiresAt
	}
	child := DelegationClaims{
		Issuer:      ts.issuer,
		Sub:         parent.Sub, // sub NEVER changes down the tree.
		ClientID:    parentAudWorkload.AgentID,
		Audience:    targetAud,
		IssuedAt:    now.Unix(),
		ExpiresAt:   tokenExp.Unix(),
		JTI:         "jti-" + randomHex(12),
		Txn:         parent.Txn,
		Scope:       grantsToScope(req.RequestedGrants),
		TypedGrants: req.RequestedGrants,
		HopsLeft:    nextHops,
		PodUID:      req.CallerPodUID,
		Cnf:         req.CallerCnf,
		Act:         nextAct,
		Approval:    approvalH,
		OperationID: req.OperationID,
	}
	signed, err := ts.signJWT(child)
	if err != nil {
		return "", DelegationClaims{}, err
	}
	ts.mintLog = append(ts.mintLog, MintLogEntry{
		Timestamp:   now,
		OperationID: req.OperationID,
		JTI:         child.JTI,
		Txn:         child.Txn,
		Sub:         child.Sub,
		ActorChain:  nextAct,
		Audience:    targetAud,
		ToolName:    req.ToolName,
		ApprovalH:   approvalH,
		NodeID:      req.NodeID,
		HighAssure:  highAssured,
	})
	return signed, child, nil
}

// CloseHighImpactOutcome updates an open high-impact mint at Gate 8 (or operator resolution).
func (ts *TokenService) CloseHighImpactOutcome(txnID, operationID, outcome string, refundAmount jcs.Decimal, callerSPIFFE string) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	rec, ok := ts.txns[txnID]
	if !ok {
		return ErrTreeExpiredOrRevoked
	}
	om, exists := rec.OpenMints[operationID]
	if !exists {
		return nil
	}
	om.Outcome = outcome
	if outcome == "committed" || outcome == "rejected" || outcome == "not_sent" {
		delete(rec.OpenMints, operationID)
	}
	if (outcome == "rejected" || outcome == "not_sent") && refundAmount > 0 {
		dayKey := fmt.Sprintf("%s|%s|%s", rec.Sub, callerSPIFFE, ts.nowFn().Format("2006-01-02"))
		if ts.cumulativeSpend[dayKey] >= refundAmount {
			ts.cumulativeSpend[dayKey] -= refundAmount
		}
	}
	return nil
}

// RaiseTaint monotonically raises authoritative taint flags/classes on a txn and propagates
// to workload taint windows according to declared stateIsolation. Taint NEVER clears.
func (ts *TokenService) RaiseTaint(txnID, podUID string, untrusted, sensitive bool, dataClasses []string, barrierSide string) (TaintWatermark, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	rec, ok := ts.txns[txnID]
	if !ok {
		return TaintWatermark{}, ErrTreeExpiredOrRevoked
	}
	now := ts.nowFn()
	if untrusted {
		rec.Taint.UntrustedContent = true
	}
	if sensitive {
		rec.Taint.SensitiveData = true
	}
	for _, dc := range dataClasses {
		if dc != "" {
			rec.Taint.DataClasses[dc] = true
		}
	}
	if barrierSide != "" && rec.Taint.BarrierSide == "" {
		rec.Taint.BarrierSide = barrierSide
	}
	rec.Taint.Version++

	// Update taint windows for workloads whose stateIsolation carries taint across requests.
	if untrusted && podUID != "" {
		for actor := range rec.ServingActors {
			if w, exists := ts.workloadsBySPIFFE[actor]; exists {
				win := w.TaintWindow
				if win < DefaultTaintWindow {
					win = DefaultTaintWindow
				}
				switch w.StateIsolation {
				case IsolationSingleUser:
					ts.taintWindows[rec.Sub+"|"+podUID] = now.Add(win)
				case IsolationSharedMutable:
					ts.taintWindows[podUID] = now.Add(win)
				}
			}
		}
	}
	return rec.Taint.Clone(), nil
}

// AppendGoalTurn appends a verified Zone 2 user message captured at a boundary mode.
func (ts *TokenService) AppendGoalTurn(txnID, text, inputMethod string) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	rec, ok := ts.txns[txnID]
	if !ok {
		return ErrTreeExpiredOrRevoked
	}
	if inputMethod == "" {
		inputMethod = "unattested"
	}
	rec.GoalTurns = append(rec.GoalTurns, GoalTurn{
		TurnIndex:   len(rec.GoalTurns),
		Text:        text,
		InputMethod: inputMethod,
		CapturedAt:  ts.nowFn(),
	})
	return nil
}

// GetTxn returns a copy of the authoritative TxnRecord.
func (ts *TokenService) GetTxn(txnID string) (*TxnRecord, bool) {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	rec, ok := ts.txns[txnID]
	if !ok {
		return nil, false
	}
	cp := *rec
	cp.Taint = rec.Taint.Clone()
	return &cp, true
}

// MintCallHandle issues a signed per-call handle bound to a sandboxed MCP server's SVID.
func (ts *TokenService) MintCallHandle(serverSPIFFE, serverSVIDThumb, txnID, toolName, scope, pinnedOrigin, approvalH, opID string, ttl time.Duration) (*CallHandle, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	rec, ok := ts.txns[txnID]
	if !ok || rec.Suspended || ts.nowFn().After(rec.ExpiresAt) {
		return nil, ErrTreeExpiredOrRevoked
	}
	if ttl <= 0 {
		ttl = DefaultCallHandleTTL
	}
	now := ts.nowFn()
	ch := &CallHandle{
		HandleID:      "ch-" + randomHex(12),
		ServerSPIFFE:  serverSPIFFE,
		ServerSVIDPin: serverSVIDThumb,
		Txn:           txnID,
		Sub:           rec.Sub,
		ToolName:      toolName,
		Scope:         scope,
		PinnedOrigin:  pinnedOrigin,
		ApprovalH:     approvalH,
		OperationID:   opID,
		IssuedAt:      now,
		ExpiresAt:     now.Add(ttl),
	}
	payload, err := callHandlePayload(*ch)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, ts.signingKey.Private, digest[:])
	if err != nil {
		return nil, err
	}
	ch.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return ch, nil
}

// VerifyCallHandle verifies signature, expiry, SVID binding, and revocation for a call handle.
func (ts *TokenService) VerifyCallHandle(ch *CallHandle, presenterSVIDThumb string) error {
	if ch == nil {
		return ErrInvalidToken
	}
	ts.mu.RLock()
	now := ts.nowFn()
	pub := &ts.signingKey.Private.PublicKey
	ts.mu.RUnlock()
	if now.After(ch.ExpiresAt) {
		return ErrTokenExpired
	}
	if ch.ServerSVIDPin != presenterSVIDThumb {
		return ErrMissingKeyBinding
	}
	if ts.revSvc != nil && (ts.revSvc.IsRevoked(revocation.KindTxn, ch.Txn) || ts.revSvc.IsRevoked(revocation.KindSPIFFEID, ch.ServerSPIFFE)) {
		return ErrTreeExpiredOrRevoked
	}
	sig, err := base64.RawURLEncoding.DecodeString(ch.Signature)
	if err != nil {
		return ErrInvalidToken
	}
	payload, err := callHandlePayload(*ch)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return ErrInvalidToken
	}
	return nil
}

// IngestIDPRevocationEvent processes an authenticated RFC 8935 / Entra / Okta / SCIM
// session-revocation or user-deactivation event, immediately writing sub to the revocation list.
func (ts *TokenService) IngestIDPRevocationEvent(idpIssuer, idpSubject, reason string) (string, error) {
	sub := ts.MapOpaqueSub(idpIssuer, idpSubject)
	if ts.revSvc != nil {
		if _, err := ts.revSvc.Revoke(revocation.KindSub, sub, "idp-event:"+idpIssuer, reason, nil); err != nil {
			return sub, err
		}
	}
	return sub, nil
}

// VerifyToken validates an at+jwt token for a specific expected audience and presenter key binding.
func (ts *TokenService) VerifyToken(tokenStr, expectedAud string, presenterCnf ConfirmationClaim) (DelegationClaims, error) {
	ts.mu.RLock()
	now := ts.nowFn()
	claims, err := ts.verifyJWTLocked(tokenStr, now)
	ts.mu.RUnlock()
	if err != nil {
		return DelegationClaims{}, err
	}
	if expectedAud != "" && claims.Audience != expectedAud {
		return DelegationClaims{}, fmt.Errorf("%w: got %s want %s", ErrAudienceMismatch, claims.Audience, expectedAud)
	}
	if !claims.Cnf.Valid() {
		return DelegationClaims{}, ErrMissingKeyBinding
	}
	if presenterCnf.Valid() {
		if (claims.Cnf.X5TS256 != "" && !hmac.Equal([]byte(claims.Cnf.X5TS256), []byte(presenterCnf.X5TS256))) ||
			(claims.Cnf.JKT != "" && !hmac.Equal([]byte(claims.Cnf.JKT), []byte(presenterCnf.JKT))) {
			return DelegationClaims{}, ErrMissingKeyBinding
		}
	}
	return claims, nil
}

// MintLog returns a copy of all immutable mint log entries for Audit Ledger reconciliation.
func (ts *TokenService) MintLog() []MintLogEntry {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	out := make([]MintLogEntry, len(ts.mintLog))
	copy(out, ts.mintLog)
	return out
}

func (ts *TokenService) collectExcludedApproversLocked(rec *TxnRecord, act *ActorClaim, callerSPIFFE string) map[string]bool {
	excluded := map[string]bool{rec.Sub: true}
	addOwner := func(spiffe string) {
		if w, ok := ts.workloadsBySPIFFE[spiffe]; ok && w.OwnerSub != "" {
			excluded[w.OwnerSub] = true
		}
	}
	addOwner(callerSPIFFE)
	for _, sp := range act.AllSPIFFE() {
		addOwner(sp)
	}
	// Walk linked parent trees recursively so linked roots cannot launder approver exclusions.
	visited := map[string]bool{rec.Txn: true}
	queue := append([]string(nil), rec.LinkedParents...)
	for len(queue) > 0 {
		pTxn := queue[0]
		queue = queue[1:]
		if visited[pTxn] {
			continue
		}
		visited[pTxn] = true
		if prec, ok := ts.txns[pTxn]; ok {
			excluded[prec.Sub] = true
			for sp := range prec.ServingActors {
				addOwner(sp)
			}
			queue = append(queue, prec.LinkedParents...)
		}
	}
	return excluded
}

func (ts *TokenService) verifyRequestProofLocked(p *RequestProof, targetAud, bodyDigest, tokenDigest string, now time.Time) error {
	if p.PresenterPubKey == nil || p.Nonce == "" {
		return ErrHighAssuranceNeeded
	}
	if p.TargetURI != targetAud || p.BodyDigest != bodyDigest || p.TokenDigest != tokenDigest {
		return ErrHighAssuranceNeeded
	}
	age := now.Sub(p.CreatedAt)
	if age < -5*time.Second || age > MaxProofAge {
		return ErrProofReplay
	}
	replayKey := p.TargetURI + "|" + p.Nonce
	if exp, seen := ts.proofReplayCache[replayKey]; seen && now.Before(exp) {
		return ErrProofReplay
	}
	msg := requestProofBytes(p)
	digest := sha256.Sum256(msg)
	if !ecdsa.VerifyASN1(p.PresenterPubKey, digest[:], p.Signature) {
		return ErrHighAssuranceNeeded
	}
	ts.proofReplayCache[replayKey] = now.Add(MaxProofAge)
	return nil
}

func (ts *TokenService) checkRateWindowLocked(key string, maxCount int, window time.Duration, now time.Time) error {
	cutoff := now.Add(-window)
	prev := ts.rootRateWindow[key]
	kept := prev[:0]
	for _, t := range prev {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= maxCount {
		ts.rootRateWindow[key] = kept
		return ErrRootRateExceeded
	}
	ts.rootRateWindow[key] = append(kept, now)
	return nil
}

func validateGrantNarrowing(parentGrants, requestedGrants []TypedGrant, targetAud string, targetAllowed []TypedGrant) error {
	if len(requestedGrants) == 0 {
		return nil
	}
	allowedSet := make(map[string]bool, len(targetAllowed))
	for _, g := range targetAllowed {
		allowedSet[g.Key()] = true
	}
	// If parent has typed grants for the SAME audience, requested must be a subset of parent.
	// Scope strings are NEVER compared across different audiences.
	parentSameAud := make(map[string]bool)
	hasParentSameAud := false
	for _, pg := range parentGrants {
		if pg.Audience == targetAud {
			hasParentSameAud = true
			parentSameAud[pg.Key()] = true
		}
	}
	for _, rg := range requestedGrants {
		if rg.Audience != targetAud {
			return fmt.Errorf("%w: grant audience %s != target %s", ErrScopeWidening, rg.Audience, targetAud)
		}
		if len(allowedSet) > 0 && !allowedSet[rg.Key()] {
			return fmt.Errorf("%w: grant %s exceeds policy max for target", ErrScopeWidening, rg.Key())
		}
		if hasParentSameAud && !parentSameAud[rg.Key()] {
			return fmt.Errorf("%w: child grant %s widens parent grants for %s", ErrScopeWidening, rg.Key(), targetAud)
		}
	}
	return nil
}

func (ts *TokenService) signJWT(claims DelegationClaims) (string, error) {
	header := map[string]string{
		"alg": "ES256",
		"typ": TokenTypeAtJWT,
		"kid": ts.signingKey.Cert.KeyID,
	}
	hBytes, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." + base64.RawURLEncoding.EncodeToString(pBytes)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, ts.signingKey.Private, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (ts *TokenService) verifyJWTLocked(tokenStr string, now time.Time) (DelegationClaims, error) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return DelegationClaims{}, ErrInvalidToken
	}
	hBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return DelegationClaims{}, ErrInvalidToken
	}
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hBytes, &hdr); err != nil {
		return DelegationClaims{}, ErrInvalidToken
	}
	// RFC 9068 & algorithm pinning: MUST be at+jwt and pinned ES256 (reject none/HS256/etc.).
	if hdr.Typ != TokenTypeAtJWT {
		return DelegationClaims{}, ErrInvalidTokenType
	}
	if hdr.Alg != "ES256" || hdr.Kid != ts.signingKey.Cert.KeyID {
		return DelegationClaims{}, ErrUnpinnedAlgorithm
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != 64 {
		return DelegationClaims{}, ErrInvalidToken
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&ts.signingKey.Private.PublicKey, digest[:], r, s) {
		return DelegationClaims{}, ErrInvalidToken
	}
	pBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return DelegationClaims{}, ErrInvalidToken
	}
	var claims DelegationClaims
	if err := json.Unmarshal(pBytes, &claims); err != nil {
		return DelegationClaims{}, ErrInvalidToken
	}
	if claims.Issuer != ts.issuer {
		return DelegationClaims{}, ErrInvalidToken
	}
	if now.Unix() > claims.ExpiresAt || (claims.ExpiresAt-claims.IssuedAt) > int64(MaxTokenTTL.Seconds()) {
		return DelegationClaims{}, ErrTokenExpired
	}
	return claims, nil
}

func callHandlePayload(ch CallHandle) ([]byte, error) {
	m := map[string]any{
		"handle_id":              ch.HandleID,
		"server_spiffe":          ch.ServerSPIFFE,
		"server_svid_thumbprint": ch.ServerSVIDPin,
		"txn":                    ch.Txn,
		"sub":                    ch.Sub,
		"tool_name":              ch.ToolName,
		"scope":                  ch.Scope,
		"pinned_origin":          ch.PinnedOrigin,
		"approval_h":             ch.ApprovalH,
		"operation_id":           ch.OperationID,
		"issued_at":              ch.IssuedAt.UTC().Unix(),
		"expires_at":             ch.ExpiresAt.UTC().Unix(),
	}
	canon, err := jcs.Canonicalize(m)
	if err != nil {
		return nil, err
	}
	return append([]byte("tatarusgate/call-handle/v1\n"), canon...), nil
}

func grantsToScope(grants []TypedGrant) string {
	if len(grants) == 0 {
		return ""
	}
	parts := make([]string, 0, len(grants))
	for _, g := range grants {
		parts = append(parts, g.Tool+":"+g.Action)
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ComputeKeyThumbprint returns a JWK thumbprint-like identifier for an ECDSA P-256 public key.
func ComputeKeyThumbprint(pub *ecdsa.PublicKey) string {
	if pub == nil {
		return ""
	}
	b := elliptic.Marshal(elliptic.P256(), pub.X, pub.Y)
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
