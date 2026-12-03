// Package vault implements TatarusGate's third-party credential broker
// interface, the Native Token Vault (per-tenant AES-256-GCM envelope-encrypted
// with no administrative read path), strict 5-tuple grant keying
// (user, client, agent, resource, scope_set), Call Handle verification, and
// Sandbox High-Impact Operation Template enforcement.
package vault

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/identity"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/registry"
)

var (
	ErrGrantNotFound         = errors.New("vault: no third-party credential grant for 5-tuple key")
	ErrOriginMismatch        = errors.New("vault: destination origin does not match pinned Registry origin")
	ErrApprovalRequired      = errors.New("vault: credential release requires verified approval digest H")
	ErrOperationTemplateDeny = errors.New("vault: outbound request violates or usurps reserved operation template")
	ErrHandleUsesExceeded    = errors.New("vault: call handle maxUses exhausted")
)

// GrantKey uniquely scopes third-party OAuth consent by (user, client, agent, resource, scope_set).
// Prevents consent given to one agent or client from serving another.
type GrantKey struct {
	Tenant   string
	UserSub  string
	ClientID string
	AgentID  string
	Resource string
	Scopes   []string
}

func (k GrantKey) Canonical() string {
	sc := append([]string(nil), k.Scopes...)
	sort.Strings(sc)
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s", k.Tenant, k.UserSub, k.ClientID, k.AgentID, k.Resource, strings.Join(sc, " "))
}

// ReleaseRequest is presented by the egress enforcement point to obtain a short-lived credential.
type ReleaseRequest struct {
	Key                  GrantKey
	DestinationURL       string
	HTTPMethod           string
	OutboundArgs         map[string]string
	CallHandle           *identity.CallHandle
	PresenterSVIDThumb   string
	RequiresApproval     bool
	VerifiedApprovalH    string
	ApprovedArgs         map[string]string
}

// ReleaseResult contains the short-lived token injected ONLY on the pinned outbound wire.
type ReleaseResult struct {
	AccessToken      string
	ProviderLifetime time.Duration
	ReceiptTag       string
}

// Broker defines the common interface for both external vault adapters (HashiCorp Vault/OpenBao,
// AWS AgentCore Identity, Entra/Auth0) and the Native Token Vault.
type Broker interface {
	StoreGrant(key GrantKey, pinnedOrigin string, accessToken string, providerLifetime time.Duration) error
	ReleaseCredential(req ReleaseRequest) (*ReleaseResult, error)
}

type storedGrant struct {
	PinnedOrigin     string
	ProviderLifetime time.Duration
	SealedToken      *tcrypto.SealedBlob
}

// NativeTokenVault implements the Phase 4 per-tenant encrypted Token Vault with zero admin read path
// and full Operation Template enforcement for sandboxed high-impact tools.
type NativeTokenVault struct {
	mu            sync.Mutex
	serviceSPIFFE string
	km            tcrypto.KeyManager
	tokenSvc      *identity.TokenService
	grants        map[string]storedGrant
	templates     map[string]registry.OperationTemplate // toolName -> template
	handleUses    map[string]int                        // handleID -> uses count
	findings      []string                              // raised when a non-matching handle hits a reserved template
}

func NewNativeTokenVault(serviceSPIFFE string, km tcrypto.KeyManager, tokenSvc *identity.TokenService) *NativeTokenVault {
	return &NativeTokenVault{
		serviceSPIFFE: serviceSPIFFE,
		km:            km,
		tokenSvc:      tokenSvc,
		grants:        make(map[string]storedGrant),
		templates:     make(map[string]registry.OperationTemplate),
		handleUses:    make(map[string]int),
	}
}

// RegisterOperationTemplate reserves (method, host, path_prefix) for a single high-impact tool.
func (v *NativeTokenVault) RegisterOperationTemplate(tpl registry.OperationTemplate) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if tpl.MaxUses <= 0 {
		tpl.MaxUses = 1
	}
	v.templates[tpl.ToolName] = tpl
}

// StoreGrant encrypts a user's third-party access token under the tenant's HSM-wrapped DEK.
// Notice there is deliberately NO administrative GetGrant/ListSecrets read method!
func (v *NativeTokenVault) StoreGrant(key GrantKey, pinnedOrigin string, accessToken string, providerLifetime time.Duration) error {
	blob, err := tcrypto.SealEnvelope(v.km, v.serviceSPIFFE, key.Tenant, "vault", "vault-core", []byte(accessToken))
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.grants[key.Canonical()] = storedGrant{
		PinnedOrigin:     strings.TrimRight(pinnedOrigin, "/"),
		ProviderLifetime: providerLifetime,
		SealedToken:      blob,
	}
	return nil
}

// ReleaseCredential validates Call Handle, pinned origin, approval H, and Operation Templates
// before unwrapping and releasing a short-lived credential for egress injection.
func (v *NativeTokenVault) ReleaseCredential(req ReleaseRequest) (*ReleaseResult, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	g, ok := v.grants[req.Key.Canonical()]
	if !ok {
		return nil, ErrGrantNotFound
	}
	destU, err := url.Parse(req.DestinationURL)
	if err != nil {
		return nil, ErrOriginMismatch
	}
	destOrigin := strings.ToLower(destU.Scheme + "://" + destU.Host)
	if destOrigin != strings.ToLower(g.PinnedOrigin) {
		return nil, fmt.Errorf("%w: %s != %s", ErrOriginMismatch, destOrigin, g.PinnedOrigin)
	}

	// Verify sandbox Call Handle if presented (mandatory for sandboxed MCP servers).
	handleApprovalH := req.VerifiedApprovalH
	handleTool := ""
	if req.CallHandle != nil {
		if err := v.tokenSvc.VerifyCallHandle(req.CallHandle, req.PresenterSVIDThumb); err != nil {
			return nil, err
		}
		if strings.ToLower(strings.TrimRight(req.CallHandle.PinnedOrigin, "/")) != destOrigin {
			return nil, ErrOriginMismatch
		}
		if req.CallHandle.ApprovalH != "" {
			handleApprovalH = req.CallHandle.ApprovalH
		}
		handleTool = req.CallHandle.ToolName
	}

	// Approval checked at release too!
	if req.RequiresApproval && handleApprovalH == "" {
		return nil, ErrApprovalRequired
	}

	// Operation Template enforcement:
	// 1. Check if outbound (method, host, path) matches ANY reserved template!
	// 2. If it does, caller MUST present a Call Handle minted for THAT EXACT tool, matching bound args and maxUses!
	for tplTool, tpl := range v.templates {
		methodMatch := strings.EqualFold(tpl.Method, req.HTTPMethod)
		hostMatch := strings.EqualFold(tpl.Host, destU.Host)
		pathMatch := strings.HasPrefix(destU.Path, tpl.PathPrefix)
		if !(methodMatch && hostMatch && pathMatch) {
			continue
		}
		if req.CallHandle == nil || handleTool != tplTool {
			v.findings = append(v.findings, fmt.Sprintf("reserved_template_usurpation: handle_tool=%s attempted reserved %s %s%s (owned by %s)",
				handleTool, req.HTTPMethod, destU.Host, destU.Path, tplTool))
			return nil, fmt.Errorf("%w: endpoint reserved for tool %s", ErrOperationTemplateDeny, tplTool)
		}
		// Check bound arguments match what the decision approved!
		for _, argName := range tpl.BoundArgs {
			want, hasWant := req.ApprovedArgs[argName]
			got, hasGot := req.OutboundArgs[argName]
			if !hasWant || !hasGot || want != got {
				return nil, fmt.Errorf("%w: bound arg %s mismatch", ErrOperationTemplateDeny, argName)
			}
		}
		// Enforce maxUses per call handle (default 1).
		if v.handleUses[req.CallHandle.HandleID] >= tpl.MaxUses {
			return nil, ErrHandleUsesExceeded
		}
		v.handleUses[req.CallHandle.HandleID]++
	}

	rawToken, err := tcrypto.OpenEnvelope(v.km, v.serviceSPIFFE, g.SealedToken)
	if err != nil {
		return nil, err
	}
	return &ReleaseResult{
		AccessToken:      string(rawToken),
		ProviderLifetime: g.ProviderLifetime,
		ReceiptTag:       fmt.Sprintf("vault_release:%s:%s", req.Key.AgentID, destOrigin),
	}, nil
}

// Findings returns security findings raised by attempted template usurpation.
func (v *NativeTokenVault) Findings() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]string, len(v.findings))
	copy(out, v.findings)
	return out
}
