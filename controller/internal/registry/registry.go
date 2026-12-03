// Package registry implements TatarusGate's Supply Chain Registry and
// Closed-Loop Governance: dual admission tracks (workload AgentBOM vs
// remote_saas_mcp), two-person signed grants with monotonic rollback protection,
// rfc8785-jcs-v2 tool/instruction/prompt pinning & drift quarantine, gradual
// review-date expiry, Nexus-ShadowScan Agent Capability Card (schema_version: 2)
// inventory export, DSSE-verified Findings API with automation budget, and the
// SSRF-hardened outbound HTTP fetch client.
package registry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/dsse"
	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
)

const (
	DualPinUpgradeMaxWindow = 7 * 24 * time.Hour
	PinMaxAge               = 5 * time.Minute
	AutoHoldMaxIn10Min      = 3
	AutoHoldMaxPctPerHour   = 0.05
	AutoHoldExpiry          = 1 * time.Hour
)

var (
	ErrAdmissionRejected  = errors.New("registry: component admission rejected")
	ErrGrantRollback      = errors.New("registry: signed grant version rollback refused")
	ErrToolPinDrift       = errors.New("registry: tool definition digest drift detected")
	ErrSSRFBlocked        = errors.New("registry: outbound destination blocked by SSRF guard")
	ErrUnauthorizedFinder = errors.New("registry: findings submission failed scanner identity verification")
)

// The vocabulary below is the Registry's own, deliberately small copy of the
// closed enums its entries use. The Go control plane does not import the policy
// engine, identity service or inspection pipeline: those are Rust (ADR-0001) and
// this package must not grow a second implementation of them.

// ActionClass classifies what a tool can do. Unknown or missing classes are
// high impact: the check fails closed.
type ActionClass string

const (
	ClassCodeExecution        ActionClass = "code_execution"
	ClassFinancialTransaction ActionClass = "financial_transaction"
	ClassProductionFilesystem ActionClass = "production_filesystem"
	ClassProductionDatabase   ActionClass = "production_database"
	ClassExternalSink         ActionClass = "external_sink"
	ClassInternalRecord       ActionClass = "internal_record"
)

// ToolEffect is the declared side effect of a tool.
type ToolEffect string

const (
	ToolReadOnly    ToolEffect = "read_only"
	ToolAdditive    ToolEffect = "additive"
	ToolDestructive ToolEffect = "destructive"
)

// AutonomyLevel runs from L1 to L5.
type AutonomyLevel int

const (
	AutonomyL1 AutonomyLevel = 1
	AutonomyL2 AutonomyLevel = 2
	AutonomyL3 AutonomyLevel = 3
	AutonomyL4 AutonomyLevel = 4
	AutonomyL5 AutonomyLevel = 5
)

// DataZone is the Registry-assigned data zone of an entry's content.
type DataZone int

const (
	Zone1 DataZone = 1 // pinned system prompts, verified internal documents, pinned tool and skill definitions
	Zone2 DataZone = 2 // authenticated user prompts and approved internal tools and agents
	Zone3 DataZone = 3 // everything else
)

// StateIsolation is how an agent's state is isolated between callers.
type StateIsolation string

const (
	IsolationPerTxnPod     StateIsolation = "per_txn_pod"
	IsolationSingleUser    StateIsolation = "single_user"
	IsolationPerRequest    StateIsolation = "per_request"
	IsolationSharedMutable StateIsolation = "shared_mutable"
)

type LifecycleState string

const (
	StateDraft       LifecycleState = "draft"
	StateStaged      LifecycleState = "staged"
	StateApproved    LifecycleState = "approved"
	StateQuarantined LifecycleState = "quarantined"
	StateDeprecated  LifecycleState = "deprecated"
)

type AdmissionTrack string

const (
	TrackWorkload      AdmissionTrack = "workload"
	TrackRemoteSaaSMCP AdmissionTrack = "remote_saas_mcp"
)

// OperationTemplate binds a sandboxed high-impact tool's call handle to a single outbound operation.
type OperationTemplate struct {
	ToolName   string   `json:"tool_name"`
	Method     string   `json:"method"`
	Host       string   `json:"host"`
	PathPrefix string   `json:"path_prefix"`
	BoundArgs  []string `json:"bound_args"`
	MaxUses    int      `json:"max_uses"` // defaults to 1
}

// ToolEntry describes one approved tool inside a Registry backend entry.
type ToolEntry struct {
	Name                   string             `json:"name"`
	PinScheme              string             `json:"pin_scheme"` // rfc8785-jcs-v2
	PinnedDigest           string             `json:"pinned_digest"`
	UpgradeDigest          string             `json:"upgrade_digest,omitempty"`
	UpgradeExpiresAt       *time.Time         `json:"upgrade_expires_at,omitempty"`
	ApprovedDescriptor     map[string]any     `json:"approved_descriptor"`
	ActionClasses          []ActionClass      `json:"action_classes"`
	Effect                 ToolEffect         `json:"effect"`
	TaintLabels            []string           `json:"taint_labels,omitempty"`
	Idempotent             bool               `json:"idempotent"`
	PreviewTool            string             `json:"preview_tool,omitempty"`
	PreviewSupported       bool               `json:"preview_supported"`
	BackendEnforcesPreview bool               `json:"backend_enforces_preview"`
	StatusTool             string             `json:"status_tool,omitempty"`
	OperationTemplate      *OperationTemplate `json:"operation_template,omitempty"`
	HiddenDueToDrift       bool               `json:"hidden_due_to_drift,omitempty"`
}

// SignedGrants holds security-reviewer-signed runtime permissions with a monotonic version.
type SignedGrants struct {
	Version              uint64         `json:"version"`
	TrustTier            int            `json:"trust_tier"`
	AutonomyLevel        AutonomyLevel  `json:"autonomy_level"`
	DataZone             DataZone       `json:"data_zone"`
	ProcessingDomain     string         `json:"processing_domain"`
	StateIsolation       StateIsolation `json:"state_isolation"`
	PermittedEgress      []string       `json:"permitted_egress"`
	SandboxProfileDigest string         `json:"sandbox_profile_digest"`
	CallHandleMode       string         `json:"call_handle_propagation"` // proxy_shim, bearer_swap, native
	Envelope             *dsse.Envelope `json:"envelope"`
}

// AgentBOMStatement represents the verified in-toto / CycloneDX 1.7 AgentBOM facts & requests.
type AgentBOMStatement struct {
	TenantNamespace    string            `json:"tenant_namespace"`
	AgentID            string            `json:"agent_id"`
	SPIFFEID           string            `json:"spiffe_id"`
	ImageDigest        string            `json:"image_digest"`
	SLSABuilderID      string            `json:"slsa_builder_id"`
	SourceRepository   string            `json:"source_repository"`
	RequestedTrustTier int               `json:"requested_trust_tier"`
	RequestedAutonomy  AutonomyLevel     `json:"requested_autonomy"`
	RequestedHops      int               `json:"requested_hops"`
	ToolDigests        map[string]string `json:"tool_digests"`
	Components         []string          `json:"components"` // e.g., "pkg:pypi/requests@2.32.0"
}

// Entry is one registered agent, MCP server, skill, or model in the Registry catalogue.
type Entry struct {
	ID                    string                `json:"id"`
	TenantNamespace       string                `json:"tenant_namespace"`
	Track                 AdmissionTrack        `json:"track"`
	State                 LifecycleState        `json:"state"`
	Version               uint64                `json:"version"`
	OwnerSub              string                `json:"owner_sub"`
	OwnerTeam             string                `json:"owner_team"`
	Classification        string                `json:"classification"`
	ReviewDate            time.Time             `json:"review_date"`
	TemporaryException    bool                  `json:"temporary_exception,omitempty"`
	SPIFFEID              string                `json:"spiffe_id,omitempty"`
	ImageDigest           string                `json:"image_digest,omitempty"`
	SPIREImageSelectorPin string                `json:"spire_image_selector_pin,omitempty"`
	PinnedHTTPSOrigin     string                `json:"pinned_https_origin,omitempty"`
	PinnedIssuerOrKey     string                `json:"pinned_issuer_or_key,omitempty"`
	Agentic               bool                  `json:"agentic"`
	IsPlatformIdentity    bool                  `json:"is_platform_identity,omitempty"`
	EUAIActRiskClass      string                `json:"eu_ai_act_risk_class,omitempty"`
	IntendedPurpose       string                `json:"intended_purpose,omitempty"`
	Grants                SignedGrants          `json:"grants"`
	Tools                 map[string]*ToolEntry `json:"tools"`
	ServerInstructionPin  string                `json:"server_instruction_pin,omitempty"`
	LastPinVerifiedAt     time.Time             `json:"last_pin_verified_at"`
	DriftCount            int                   `json:"drift_count"`
	AgentBOMAttestation   *dsse.Envelope        `json:"agentbom_attestation,omitempty"`
	AgentBOMDigest        string                `json:"agentbom_digest,omitempty"`
	Components            []string              `json:"components,omitempty"`
	HoldExpiresAt         *time.Time            `json:"hold_expires_at,omitempty"`
}

// NamespaceSupplyChainPolicy pins allowed CI signers, SLSA builders, and source repositories per namespace.
type NamespaceSupplyChainPolicy struct {
	AllowedSigners map[string]ed25519.PublicKey
	PinnedBuilders map[string]int  // builderID -> SLSA level
	PinnedRepos    map[string]bool // canonical repo URLs
	MinSLSALevel   int
	Regulated      bool
}

// CapabilityCard matches Nexus-ShadowScan schema_version: 2 Agent Capability Card format.
type CapabilityCard struct {
	SchemaVersion   int                       `json:"schema_version"`
	Metadata        CapabilityCardMetadata    `json:"metadata"`
	AutonomyProfile CapabilityCardAutonomy    `json:"autonomy_profile"`
	Governance      *CapabilityCardGovernance `json:"governance,omitempty"`
	Discovery       CapabilityCardDiscovery   `json:"discovery"`
}

type CapabilityCardMetadata struct {
	AgentID        string `json:"agent_id"`
	Version        string `json:"version"`
	OwnerTeam      string `json:"owner_team"`
	Classification string `json:"classification"`
}

type CapabilityCardAutonomy struct {
	Level int `json:"level"`
}

type CapabilityCardGovernance struct {
	EUAIActRiskClass string `json:"eu_ai_act_risk_class,omitempty"`
	IntendedPurpose  string `json:"intended_purpose,omitempty"`
}

type CapabilityCardDiscovery struct {
	Resources []string `json:"resources"`
	Surfaces  []string `json:"surfaces"`
}

// FindingsReport is the DSSE-signed payload submitted by Nexus-ShadowScan to POST /v1/findings.
type FindingsReport struct {
	Tenant              string        `json:"tenant"`
	Scope               string        `json:"scope"`
	InventoryGeneration uint64        `json:"inventory_generation"`
	ExitCode            int           `json:"exit_code"` // 0=clean, 1=setup error, 2=findings, 3=incomplete
	Findings            []ScanFinding `json:"findings"`
}

type ScanFinding struct {
	FindingID      string `json:"finding_id"`
	InInventory    bool   `json:"in_inventory"`
	InsideMesh     bool   `json:"inside_mesh"`
	Classified     bool   `json:"classified"`
	MeshAttestedID string `json:"mesh_attested_id,omitempty"` // SPIFFE ID attested by mesh
	EntryID        string `json:"entry_id,omitempty"`
	Description    string `json:"description"`
}

// FindingsResponse summarizes actions taken on a FindingsReport.
type FindingsResponse struct {
	HoldsPlaced         []string `json:"holds_placed,omitempty"`
	ProposedRevocations []string `json:"proposed_revocations,omitempty"`
	PromotionsFrozen    bool     `json:"promotions_frozen,omitempty"`
	Alerts              []string `json:"alerts,omitempty"`
}

// Registry manages admitted components, pinning, ShadowScan inventory export, and governance response.
type Registry struct {
	mu               sync.RWMutex
	generation       uint64
	nowFn            func() time.Time
	reviewerKeys     map[string]ed25519.PublicKey
	scannerKeys      map[string]ed25519.PublicKey
	nsPolicies       map[string]NamespaceSupplyChainPolicy
	entries          map[string]*Entry
	autoHoldTimes    []time.Time
	promotionsFrozen map[string]bool // namespace -> frozen due to incomplete scan
}

func NewRegistry(reviewerKeys, scannerKeys map[string]ed25519.PublicKey) *Registry {
	return &Registry{
		generation:       1,
		nowFn:            func() time.Time { return time.Now().UTC() },
		reviewerKeys:     reviewerKeys,
		scannerKeys:      scannerKeys,
		nsPolicies:       make(map[string]NamespaceSupplyChainPolicy),
		entries:          make(map[string]*Entry),
		promotionsFrozen: make(map[string]bool),
	}
}

func (r *Registry) SetClock(fn func() time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nowFn = fn
}

func (r *Registry) SetNamespacePolicy(ns string, p NamespaceSupplyChainPolicy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nsPolicies[ns] = p
}

func (r *Registry) Generation() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.generation
}

// Admit verifies either the Workload track (signed AgentBOM + pinned SLSA builder/repo + SPIRE image selector)
// or the remote_saas_mcp track (pinned origin + Tier 2/3 + Zone 3), verifies two-person signed grants,
// enforces monotonic grant version, and admits the entry as Approved.
func (r *Registry) Admit(entry Entry) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.promotionsFrozen[entry.TenantNamespace] {
		return fmt.Errorf("%w: promotions frozen in %s due to incomplete discovery scan", ErrAdmissionRejected, entry.TenantNamespace)
	}
	// Verify two-person signed grants & monotonic version.
	signed, err := r.verifyGrantsLocked(entry.ID, entry.Grants)
	if err != nil {
		return err
	}
	entry.Grants = signed

	switch entry.Track {
	case TrackWorkload:
		nsPol, ok := r.nsPolicies[entry.TenantNamespace]
		if !ok {
			return fmt.Errorf("%w: no supply-chain policy for namespace %s", ErrAdmissionRejected, entry.TenantNamespace)
		}
		if entry.AgentBOMAttestation == nil {
			return fmt.Errorf("%w: workload track requires signed AgentBOM attestation", ErrAdmissionRejected)
		}
		payload, _, err := dsse.Verify(entry.AgentBOMAttestation, nsPol.AllowedSigners, 1)
		if err != nil {
			return fmt.Errorf("%w: AgentBOM signature verification failed: %v", ErrAdmissionRejected, err)
		}
		var stmt AgentBOMStatement
		if err := json.Unmarshal(payload, &stmt); err != nil {
			return fmt.Errorf("%w: malformed AgentBOM statement: %v", ErrAdmissionRejected, err)
		}
		if stmt.TenantNamespace != entry.TenantNamespace {
			return fmt.Errorf("%w: AgentBOM tenant %s != entry tenant %s", ErrAdmissionRejected, stmt.TenantNamespace, entry.TenantNamespace)
		}
		// Provenance checked against pinned builders & source repos (SLSA level taken from pinned builder!).
		builderLevel, ok := nsPol.PinnedBuilders[stmt.SLSABuilderID]
		if !ok || builderLevel < nsPol.MinSLSALevel {
			return fmt.Errorf("%w: builder %q not pinned or below SLSA level %d", ErrAdmissionRejected, stmt.SLSABuilderID, nsPol.MinSLSALevel)
		}
		if !nsPol.PinnedRepos[stmt.SourceRepository] {
			return fmt.Errorf("%w: source repository %q not pinned for namespace %s", ErrAdmissionRejected, stmt.SourceRepository, entry.TenantNamespace)
		}
		// Identity tied to image digest in SPIRE registration!
		if stmt.ImageDigest == "" || entry.SPIREImageSelectorPin != stmt.ImageDigest || entry.ImageDigest != stmt.ImageDigest {
			return fmt.Errorf("%w: SPIRE registration must pin AgentBOM image digest", ErrAdmissionRejected)
		}
		if stmt.SPIFFEID != entry.SPIFFEID {
			return fmt.Errorf("%w: SPIFFE ID mismatch with AgentBOM", ErrAdmissionRejected)
		}
		// Apply the MORE RESTRICTIVE of requested vs granted trust tier and autonomy!
		if stmt.RequestedTrustTier > entry.Grants.TrustTier {
			entry.Grants.TrustTier = stmt.RequestedTrustTier
		}
		if stmt.RequestedAutonomy > 0 && stmt.RequestedAutonomy < entry.Grants.AutonomyLevel {
			entry.Grants.AutonomyLevel = stmt.RequestedAutonomy
		}
		entry.AgentBOMDigest = jcs.SHA256Digest(payload)
		entry.Components = append([]string(nil), stmt.Components...)

	case TrackRemoteSaaSMCP:
		if entry.PinnedHTTPSOrigin == "" || !strings.HasPrefix(entry.PinnedHTTPSOrigin, "https://") || entry.PinnedIssuerOrKey == "" {
			return fmt.Errorf("%w: remote_saas_mcp requires pinned HTTPS origin and key/issuer", ErrAdmissionRejected)
		}
		// remote_saas_mcp is ALWAYS Trust Tier 2 or 3, and returns Zone 3.
		if entry.Grants.TrustTier < 2 {
			entry.Grants.TrustTier = 2
		}
		entry.Grants.DataZone = Zone3
	default:
		return fmt.Errorf("%w: unknown track %q", ErrAdmissionRejected, entry.Track)
	}

	// Verify all tool pins use rfc8785-jcs-v2.
	for name, tool := range entry.Tools {
		if tool.PinScheme != jcs.ToolDefinitionHashScheme {
			return fmt.Errorf("%w: tool %s uses unsupported pin scheme %q", ErrAdmissionRejected, name, tool.PinScheme)
		}
		if tool.ApprovedDescriptor != nil {
			_, dig, err := jcs.HashToolDefinition(tool.ApprovedDescriptor)
			if err != nil {
				return fmt.Errorf("%w: tool %s descriptor invalid: %v", ErrAdmissionRejected, name, err)
			}
			if dig != tool.PinnedDigest {
				return fmt.Errorf("%w: tool %s pinned digest mismatch", ErrAdmissionRejected, name)
			}
		}
	}

	entry.State = StateApproved
	entry.Version++
	entry.LastPinVerifiedAt = r.nowFn()
	cp := entry
	r.entries[entry.ID] = &cp
	r.generation++
	return nil
}

// GrantsPayload is the signed wire shape of a grants document: exactly the
// fields the two security reviewers sign, and nothing else. The Registry does
// not define these bytes; it decodes whatever the verified envelope carries and
// refuses any field it does not know (see verifyGrantsLocked). A shared schema
// and vector for this shape is still outstanding on the ledger.
type GrantsPayload struct {
	Version              uint64         `json:"version"`
	TrustTier            int            `json:"trust_tier"`
	AutonomyLevel        AutonomyLevel  `json:"autonomy_level"`
	DataZone             DataZone       `json:"data_zone"`
	ProcessingDomain     string         `json:"processing_domain"`
	StateIsolation       StateIsolation `json:"state_isolation"`
	PermittedEgress      []string       `json:"permitted_egress"`
	SandboxProfileDigest string         `json:"sandbox_profile_digest"`
	CallHandleMode       string         `json:"call_handle_propagation"`
}

const maxGrantsPayloadBytes = 64 << 10

var grantsPayloadFields = [...]string{
	"version", "trust_tier", "autonomy_level", "data_zone", "processing_domain",
	"state_isolation", "permitted_egress", "sandbox_profile_digest", "call_handle_propagation",
}

// verifyGrantsLocked verifies the two-reviewer envelope and returns the grants
// exactly as signed. The signed payload is the only authority: every grant field
// on the caller's unsigned struct is ignored and replaced, and the rollback guard
// compares the SIGNED version, never the caller-supplied one.
func (r *Registry) verifyGrantsLocked(entryID string, g SignedGrants) (SignedGrants, error) {
	if g.Envelope == nil {
		return SignedGrants{}, fmt.Errorf("%w: unsigned grants rejected", ErrAdmissionRejected)
	}
	raw, _, err := dsse.Verify(g.Envelope, r.reviewerKeys, 2)
	if err != nil {
		return SignedGrants{}, fmt.Errorf("%w: two-reviewer grant signature check failed: %v", ErrAdmissionRejected, err)
	}
	// Duplicate keys, lone surrogates, depth and unsafe numbers are refused here,
	// before the typed decode that would otherwise let the last duplicate win.
	tree, err := jcs.ParseStrict(raw, jcs.ParseOptions{MaxBytes: maxGrantsPayloadBytes})
	if err != nil {
		return SignedGrants{}, fmt.Errorf("%w: signed grants payload is not strict json: %v", ErrAdmissionRejected, err)
	}
	// A typed decode treats `null` as a no-op and a missing field as its zero
	// value. A grants document is a decision, so every field must be present.
	obj, isObj := tree.(map[string]any)
	if !isObj {
		return SignedGrants{}, fmt.Errorf("%w: signed grants payload must be a json object", ErrAdmissionRejected)
	}
	for _, f := range grantsPayloadFields {
		if v, present := obj[f]; !present || v == nil {
			return SignedGrants{}, fmt.Errorf("%w: signed grants payload is missing or null for %q", ErrAdmissionRejected, f)
		}
	}
	var p GrantsPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return SignedGrants{}, fmt.Errorf("%w: signed grants payload does not match the grants schema: %v", ErrAdmissionRejected, err)
	}
	if p.Version == 0 || p.TrustTier < 1 || p.TrustTier > 3 ||
		p.AutonomyLevel < AutonomyL1 || p.AutonomyLevel > AutonomyL5 || p.DataZone < Zone1 || p.DataZone > Zone3 {
		return SignedGrants{}, fmt.Errorf("%w: signed grants payload has an out-of-range version, tier, autonomy level or data zone", ErrAdmissionRejected)
	}
	if existing, ok := r.entries[entryID]; ok && p.Version <= existing.Grants.Version {
		return SignedGrants{}, fmt.Errorf("%w: incoming %d <= current %d", ErrGrantRollback, p.Version, existing.Grants.Version)
	}
	return SignedGrants{
		Version: p.Version, TrustTier: p.TrustTier, AutonomyLevel: p.AutonomyLevel,
		DataZone: p.DataZone, ProcessingDomain: p.ProcessingDomain, StateIsolation: p.StateIsolation,
		PermittedEgress: p.PermittedEgress, SandboxProfileDigest: p.SandboxProfileDigest,
		CallHandleMode: p.CallHandleMode, Envelope: g.Envelope,
	}, nil
}

// Grants returns a copy of the verified grants currently held for an entry.
func (r *Registry) Grants(entryID string) (SignedGrants, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[entryID]
	if !ok {
		return SignedGrants{}, false
	}
	g := e.Grants
	g.PermittedEgress = append([]string(nil), g.PermittedEgress...)
	return g, true
}

// VerifyLiveToolPin checks a server's live tool descriptor against its pinned rfc8785-jcs-v2 digest.
// On drift: hides ONLY the drifted tool; repeated drift quarantines the backend!
func (r *Registry) VerifyLiveToolPin(entryID string, liveDescriptor map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[entryID]
	if !ok || e.State != StateApproved {
		return fmt.Errorf("%w: backend %s not approved", ErrToolPinDrift, entryID)
	}
	_, liveDigest, err := jcs.HashToolDefinition(liveDescriptor)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrToolPinDrift, err)
	}
	toolName, _ := liveDescriptor["name"].(string)
	tool, ok := e.Tools[toolName]
	if !ok {
		return fmt.Errorf("%w: unregistered tool %s", ErrToolPinDrift, toolName)
	}
	now := r.nowFn()
	matchesPrimary := liveDigest == tool.PinnedDigest
	matchesUpgrade := tool.UpgradeDigest != "" && liveDigest == tool.UpgradeDigest &&
		tool.UpgradeExpiresAt != nil && now.Before(*tool.UpgradeExpiresAt)
	if !matchesPrimary && !matchesUpgrade {
		tool.HiddenDueToDrift = true
		e.DriftCount++
		if e.DriftCount >= 3 {
			e.State = StateQuarantined
		}
		return fmt.Errorf("%w: tool %s digest %s != pinned %s", ErrToolPinDrift, toolName, liveDigest, tool.PinnedDigest)
	}
	e.LastPinVerifiedAt = now
	return nil
}

// CheckReviewExpiry implements gradual review-date expiry:
// 30/14/7/1d alerts -> block upgrades at expiry -> +7d require approval for writes.
// Immediate quarantine ONLY for TemporaryException or Trust Tier 3.
func (r *Registry) CheckReviewExpiry(entryID string) (alertDays int, blockUpgrades, requireWriteApproval, quarantined bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[entryID]
	if !ok || e.ReviewDate.IsZero() {
		return 0, false, false, false
	}
	now := r.nowFn()
	if now.After(e.ReviewDate) {
		if e.TemporaryException || e.Grants.TrustTier >= 3 {
			e.State = StateQuarantined
			return 0, true, true, true
		}
		past := now.Sub(e.ReviewDate)
		return 0, true, past >= 7*24*time.Hour, false
	}
	daysLeft := int(e.ReviewDate.Sub(now).Hours() / 24)
	for _, mark := range []int{1, 7, 14, 30} {
		if daysLeft <= mark {
			return mark, false, false, false
		}
	}
	return 0, false, false, false
}

// QuarantineByComponent sweeps the AgentBOM component index and quarantines every affected backend in one step.
func (r *Registry) QuarantineByComponent(componentRef string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var affected []string
	for _, e := range r.entries {
		for _, c := range e.Components {
			if c == componentRef {
				e.State = StateQuarantined
				affected = append(affected, e.ID)
				break
			}
		}
	}
	return affected
}

// ExportShadowScanInventory exports approved entries as Nexus-ShadowScan Agent Capability Cards (schema_version: 2).
func (r *Registry) ExportShadowScanInventory() []CapabilityCard {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var cards []CapabilityCard
	for _, e := range r.entries {
		if e.State != StateApproved {
			continue
		}
		res := make([]string, 0, 2)
		if e.SPIFFEID != "" {
			res = append(res, e.SPIFFEID)
		}
		if e.PinnedHTTPSOrigin != "" {
			res = append(res, e.PinnedHTTPSOrigin)
		}
		var gov *CapabilityCardGovernance
		if e.EUAIActRiskClass != "" || e.IntendedPurpose != "" {
			gov = &CapabilityCardGovernance{
				EUAIActRiskClass: e.EUAIActRiskClass,
				IntendedPurpose:  e.IntendedPurpose,
			}
		}
		cards = append(cards, CapabilityCard{
			SchemaVersion: 2,
			Metadata: CapabilityCardMetadata{
				AgentID:        e.ID,
				Version:        fmt.Sprintf("%d.0.0", e.Version),
				OwnerTeam:      e.OwnerTeam,
				Classification: e.Classification,
			},
			AutonomyProfile: CapabilityCardAutonomy{Level: int(e.Grants.AutonomyLevel)},
			Governance:      gov,
			Discovery:       CapabilityCardDiscovery{Resources: res, Surfaces: []string{"gateway", "runtime", "identity"}},
		})
	}
	return cards
}

// ExportAttestations returns the original CI-signed AgentBOM DSSE envelopes for external verification.
func (r *Registry) ExportAttestations() map[string]*dsse.Envelope {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]*dsse.Envelope)
	for id, e := range r.entries {
		if e.State == StateApproved && e.AgentBOMAttestation != nil {
			out[id] = e.AgentBOMAttestation
		}
	}
	return out
}

// IngestFindings processes a DSSE-signed Nexus-ShadowScan findings report under all four
// safety invariants and the automation budget (max 3 holds / 10m, 5% backends / 1h, 1h expiry).
func (r *Registry) IngestFindings(env *dsse.Envelope) (*FindingsResponse, error) {
	payload, _, err := dsse.Verify(env, r.scannerKeys, 1)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthorizedFinder, err)
	}
	var rep FindingsReport
	if err := json.Unmarshal(payload, &rep); err != nil {
		return nil, fmt.Errorf("%w: malformed report", ErrUnauthorizedFinder)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFn()
	resp := &FindingsResponse{}

	// Exit code 1: setup error -> fail pipeline, hold/revoke NOTHING.
	if rep.ExitCode == 1 {
		resp.Alerts = append(resp.Alerts, "scanner setup error; nothing held or revoked")
		return resp, nil
	}
	// Exit code 3: incomplete scan -> page owner & freeze promotions in regulated namespaces; hold NOTHING!
	if rep.ExitCode == 3 {
		resp.Alerts = append(resp.Alerts, "incomplete discovery scan: paging scanner owner")
		if pol, ok := r.nsPolicies[rep.Tenant]; ok && pol.Regulated {
			r.promotionsFrozen[rep.Tenant] = true
			resp.PromotionsFrozen = true
		}
		return resp, nil
	}
	if rep.ExitCode == 0 {
		return resp, nil
	}

	staleInventory := rep.InventoryGeneration < r.generation
	for _, f := range rep.Findings {
		if !f.Classified {
			// Unclassified finding MUST hold nothing!
			resp.Alerts = append(resp.Alerts, "unclassified finding ignored for holds: "+f.FindingID)
			continue
		}
		if f.InInventory {
			resp.ProposedRevocations = append(resp.ProposedRevocations, f.EntryID)
			if e, ok := r.entries[f.EntryID]; ok && !e.IsPlatformIdentity && e.Grants.TrustTier >= 2 && !staleInventory {
				if r.consumeAutomationBudgetLocked(now) {
					exp := now.Add(AutoHoldExpiry)
					e.HoldExpiresAt = &exp
					resp.HoldsPlaced = append(resp.HoldsPlaced, f.EntryID)
				}
			}
			continue
		}
		// Unregistered finding inside mesh: auto-hold ONLY if inventory is fresh AND mesh attested the identity!
		if f.InsideMesh {
			if staleInventory || f.MeshAttestedID == "" {
				resp.ProposedRevocations = append(resp.ProposedRevocations, f.FindingID)
				continue
			}
			if r.consumeAutomationBudgetLocked(now) {
				resp.HoldsPlaced = append(resp.HoldsPlaced, f.MeshAttestedID)
			}
			continue
		}
		// Outside mesh: alert + propose revocation (human enforces).
		resp.ProposedRevocations = append(resp.ProposedRevocations, f.FindingID)
		resp.Alerts = append(resp.Alerts, "outside-mesh finding: "+f.FindingID)
	}
	return resp, nil
}

func (r *Registry) consumeAutomationBudgetLocked(now time.Time) bool {
	cutoff10m := now.Add(-10 * time.Minute)
	cutoff1h := now.Add(-1 * time.Hour)
	kept := r.autoHoldTimes[:0]
	in10m := 0
	for _, t := range r.autoHoldTimes {
		if t.After(cutoff1h) {
			kept = append(kept, t)
			if t.After(cutoff10m) {
				in10m++
			}
		}
	}
	r.autoHoldTimes = kept
	if in10m >= AutoHoldMaxIn10Min {
		return false
	}
	maxHourly := int(float64(len(r.entries)) * AutoHoldMaxPctPerHour)
	if maxHourly < 1 {
		maxHourly = 1
	}
	if len(r.autoHoldTimes) >= maxHourly && len(r.entries) >= 20 {
		return false
	}
	r.autoHoldTimes = append(r.autoHoldTimes, now)
	return true
}

// nonPublicPrefixes lists ranges that must never be reachable from the Registry's
// fetch client, in addition to what net/netip classifies as loopback, private,
// link-local, multicast or unspecified. IPv4-mapped addresses are unmapped before
// the check; the IPv6 transition prefixes below can embed an IPv4 address that
// the check cannot otherwise see.
var nonPublicPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8",       // "this network"
		"100.64.0.0/10",   // carrier-grade NAT, also used for cloud metadata
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"240.0.0.0/4",     // reserved, including 255.255.255.255
		"::/96",           // deprecated IPv4-compatible
		"64:ff9b::/96",    // NAT64 well-known prefix
		"64:ff9b:1::/48",  // NAT64 local-use prefix
		"100::/64",        // discard-only
		"2001::/32",       // Teredo
		"2001:db8::/32",   // documentation
		"2002::/16",       // 6to4
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// ValidateOutboundIP refuses every address that is not a public unicast address.
func ValidateOutboundIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%w: invalid ip", ErrSSRFBlocked)
	}
	addr = addr.Unmap().WithZone("") // ::ffff:169.254.169.254 becomes 169.254.169.254
	if !addr.IsGlobalUnicast() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("%w: blocked non-public address %s", ErrSSRFBlocked, addr.String())
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: blocked reserved address %s", ErrSSRFBlocked, addr.String())
		}
	}
	return nil
}

// NewHardenedFetchClient builds an SSRF-hardened HTTP client. Egress is deny by
// default: only hosts named in allowedHosts (exact, case-insensitive) can be
// dialled, and every address such a host resolves to must still be public, so an
// allow-listed name cannot be pointed at an internal service by DNS. The client
// connects to the validated address, which closes DNS rebinding, ignores proxy
// environment variables, and never follows redirects.
func NewHardenedFetchClient(allowedHosts map[string]bool, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	allowed := make(map[string]bool, len(allowedHosts))
	for h, ok := range allowedHosts {
		if ok {
			allowed[strings.ToLower(strings.TrimSuffix(h, "."))] = true
		}
	}
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrSSRFBlocked, err)
			}
			if !allowed[strings.ToLower(strings.TrimSuffix(host, "."))] {
				return nil, fmt.Errorf("%w: host %q is not on the egress allow-list", ErrSSRFBlocked, host)
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("%w: dns resolution failed for %s", ErrSSRFBlocked, host)
			}
			for _, ip := range ips {
				if err := ValidateOutboundIP(ip); err != nil {
					return nil, err
				}
			}
			// Connect strictly to the validated address.
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           8,
		IdleConnTimeout:        30 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // redirects disabled by spec
		},
	}
}
