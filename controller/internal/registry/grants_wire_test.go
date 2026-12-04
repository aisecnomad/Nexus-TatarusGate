package registry_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/registry"
)

// These tests pin the grants trust rule: the verified envelope payload is the
// only authority. The Registry never re-derives the signed bytes from its own
// struct, so it cannot be the party that defines the wire format.

type grantsRig struct {
	reg          *registry.Registry
	k1, k2       ed25519.PrivateKey
	base         registry.GrantsPayload
	admitEntryID string
}

func newGrantsRig(t *testing.T) *grantsRig {
	t.Helper()
	p1, k1, _ := ed25519.GenerateKey(rand.Reader)
	p2, k2, _ := ed25519.GenerateKey(rand.Reader)
	reg := registry.NewRegistry(
		map[string]ed25519.PublicKey{"rev1": p1, "rev2": p2},
		map[string]ed25519.PublicKey{},
	)
	reg.SetNamespacePolicy("finance", registry.NamespaceSupplyChainPolicy{})
	return &grantsRig{
		reg: reg, k1: k1, k2: k2, admitEntryID: "saas-erp",
		base: registry.GrantsPayload{
			Version: 1, TrustTier: 2, AutonomyLevel: registry.AutonomyL2,
			DataZone: registry.Zone3, ProcessingDomain: "eu-west",
			StateIsolation: registry.IsolationPerRequest, PermittedEgress: []string{},
			SandboxProfileDigest: "sha256:sb1", CallHandleMode: "proxy_shim",
		},
	}
}

func (g *grantsRig) entry(unsigned registry.SignedGrants, payload []byte) registry.Entry {
	unsigned.Envelope = signRawGrants(payload, g.k1, g.k2)
	return registry.Entry{
		ID: g.admitEntryID, TenantNamespace: "finance", Track: registry.TrackRemoteSaaSMCP,
		PinnedHTTPSOrigin: "https://erp.saas.example", PinnedIssuerOrKey: "https://idp.saas.example",
		Grants: unsigned,
	}
}

func canon(t *testing.T, v any) []byte {
	t.Helper()
	b, err := jcs.Canonicalize(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGrantsAreTakenFromTheSignedPayloadNotTheUnsignedStruct(t *testing.T) {
	g := newGrantsRig(t)
	// The caller claims a much more permissive grant than the reviewers signed.
	inflated := registry.SignedGrants{
		Version: 99, TrustTier: 1, AutonomyLevel: registry.AutonomyL5, DataZone: registry.Zone1,
		ProcessingDomain: "us-east", StateIsolation: registry.IsolationSharedMutable,
		PermittedEgress: []string{"*"}, SandboxProfileDigest: "sha256:attacker", CallHandleMode: "native",
	}
	if err := g.reg.Admit(g.entry(inflated, canon(t, g.base))); err != nil {
		t.Fatalf("a validly signed payload must be admitted regardless of the unsigned struct: %v", err)
	}
	got, ok := g.reg.Grants(g.admitEntryID)
	if !ok {
		t.Fatal("entry was not admitted")
	}
	if got.Version != 1 || got.AutonomyLevel != registry.AutonomyL2 || got.ProcessingDomain != "eu-west" ||
		got.StateIsolation != registry.IsolationPerRequest || got.SandboxProfileDigest != "sha256:sb1" ||
		got.CallHandleMode != "proxy_shim" || len(got.PermittedEgress) != 0 {
		t.Fatalf("unsigned grant fields leaked into the admitted entry: %+v", got)
	}
}

func TestGrantsRollbackUsesTheSignedVersion(t *testing.T) {
	g := newGrantsRig(t)
	v2 := g.base
	v2.Version = 2
	if err := g.reg.Admit(g.entry(registry.SignedGrants{}, canon(t, v2))); err != nil {
		t.Fatal(err)
	}
	// An old (v1) payload replayed with an unsigned struct that claims version 50.
	replay := g.entry(registry.SignedGrants{Version: 50}, canon(t, g.base))
	if err := g.reg.Admit(replay); !errors.Is(err, registry.ErrGrantRollback) {
		t.Fatalf("a replayed older signed payload must be refused as a rollback, got %v", err)
	}
	// An equal version is also a rollback (strictly increasing).
	if err := g.reg.Admit(g.entry(registry.SignedGrants{Version: 50}, canon(t, v2))); !errors.Is(err, registry.ErrGrantRollback) {
		t.Fatalf("an equal signed version must be refused, got %v", err)
	}
	v3 := g.base
	v3.Version = 3
	if err := g.reg.Admit(g.entry(registry.SignedGrants{Version: 1}, canon(t, v3))); err != nil {
		t.Fatalf("a newer signed payload must be admitted even if the unsigned struct claims an old version: %v", err)
	}
}

func TestGrantsPayloadWireShapeIsStrict(t *testing.T) {
	g := newGrantsRig(t)
	valid := string(canon(t, g.base))
	cases := map[string]string{
		"unknown field":        valid[:len(valid)-1] + `,"extra":true}`,
		"envelope inside":      valid[:len(valid)-1] + `,"envelope":null}`,
		"duplicate key":        valid[:len(valid)-1] + `,"version":9}`,
		"wrong type":           `{"version":"1"}`,
		"negative version":     valid[:len(valid)-1] + ``, // replaced below
		"not an object":        `[1]`,
		"trailing data":        valid + ` {}`,
		"lone surrogate":       valid[:len(valid)-1] + `,"processing_domain":"\ud800"}`,
		"unsafe integer":       `{"version":18446744073709551615}`,
		"empty":                ``,
		"json null":            `null`,
		"empty object":         `{}`,
		"missing field":        `{"version":1,"trust_tier":2,"autonomy_level":2,"data_zone":3}`,
		"null field":           `{"version":1,"trust_tier":2,"autonomy_level":2,"data_zone":3,"processing_domain":null,"state_isolation":"per_request","permitted_egress":[],"sandbox_profile_digest":"x","call_handle_propagation":"native"}`,
		"version zero":         `{"version":0,"trust_tier":2,"autonomy_level":2,"data_zone":3,"processing_domain":"d","state_isolation":"per_request","permitted_egress":[],"sandbox_profile_digest":"x","call_handle_propagation":"native"}`,
		"tier out of range":    `{"version":1,"trust_tier":0,"autonomy_level":2,"data_zone":3,"processing_domain":"d","state_isolation":"per_request","permitted_egress":[],"sandbox_profile_digest":"x","call_handle_propagation":"native"}`,
		"autonomy L9":          `{"version":1,"trust_tier":2,"autonomy_level":9,"data_zone":3,"processing_domain":"d","state_isolation":"per_request","permitted_egress":[],"sandbox_profile_digest":"x","call_handle_propagation":"native"}`,
		"unicode-escaped dups": valid[:len(valid)-1] + `,"v\u0065rsion":9}`,
	}
	cases["negative version"] = `{"version":-1}`
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			err := g.reg.Admit(g.entry(registry.SignedGrants{}, []byte(payload)))
			if !errors.Is(err, registry.ErrAdmissionRejected) {
				t.Fatalf("payload %q must be rejected at admission, got %v", payload, err)
			}
		})
	}
	if _, ok := g.reg.Grants(g.admitEntryID); ok {
		t.Fatal("a rejected admission must not create an entry")
	}
}

func TestGrantsRequireTwoDistinctReviewers(t *testing.T) {
	g := newGrantsRig(t)
	e := g.entry(registry.SignedGrants{}, canon(t, g.base))
	e.Grants.Envelope.Signatures = e.Grants.Envelope.Signatures[:1]
	if err := g.reg.Admit(e); !errors.Is(err, registry.ErrAdmissionRejected) {
		t.Fatalf("one reviewer must not be enough, got %v", err)
	}
	e2 := g.entry(registry.SignedGrants{}, canon(t, g.base))
	e2.Grants.Envelope.Signatures[1] = e2.Grants.Envelope.Signatures[0]
	if err := g.reg.Admit(e2); !errors.Is(err, registry.ErrAdmissionRejected) {
		t.Fatalf("one reviewer signing twice must not be enough, got %v", err)
	}
}
