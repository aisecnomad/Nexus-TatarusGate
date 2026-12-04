package registry_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/dsse"
	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/registry"
)

// Test-only signing. Production Go code never signs (ADR-0001, item 4): the
// Registry only verifies envelopes that the Rust trust services and reviewers
// produce.

func signEnvelope(payloadType string, payload []byte, keyID string, priv ed25519.PrivateKey) *dsse.Envelope {
	sig := ed25519.Sign(priv, dsse.PAE(payloadType, payload))
	return &dsse.Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []dsse.Signature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
}

func signGrants(t *testing.T, g *registry.SignedGrants, id1 string, k1 ed25519.PrivateKey, id2 string, k2 ed25519.PrivateKey) {
	t.Helper()
	canon, err := jcs.Canonicalize(payloadOf(*g))
	if err != nil {
		t.Fatal(err)
	}
	const pt = "application/vnd.tatarusgate.grants+json"
	e := signEnvelope(pt, canon, id1, k1)
	e.Signatures = append(e.Signatures, signEnvelope(pt, canon, id2, k2).Signatures[0])
	g.Envelope = e
}

func payloadOf(g registry.SignedGrants) registry.GrantsPayload {
	if g.PermittedEgress == nil {
		g.PermittedEgress = []string{} // a signed grants document never carries null
	}
	return registry.GrantsPayload{
		Version: g.Version, TrustTier: g.TrustTier, AutonomyLevel: g.AutonomyLevel,
		DataZone: g.DataZone, ProcessingDomain: g.ProcessingDomain, StateIsolation: g.StateIsolation,
		PermittedEgress: g.PermittedEgress, SandboxProfileDigest: g.SandboxProfileDigest,
		CallHandleMode: g.CallHandleMode,
	}
}

// signRawGrants signs arbitrary payload bytes as a two-reviewer grants envelope.
func signRawGrants(payload []byte, k1, k2 ed25519.PrivateKey) *dsse.Envelope {
	const pt = "application/vnd.tatarusgate.grants+json"
	e := signEnvelope(pt, payload, "rev1", k1)
	e.Signatures = append(e.Signatures, signEnvelope(pt, payload, "rev2", k2).Signatures[0])
	return e
}
