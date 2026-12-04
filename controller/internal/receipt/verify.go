// Package receipt provides the single-key streaming interface to the shared
// differential verifier for Nexus-Symbiote runtime receipts.
package receipt

import (
	"crypto/ed25519"
	"io"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/receipts"
)

// Head identifies the authenticated count and final hash of a receipt chain.
type Head = receipts.Head

// VerifyChain authenticates a JSONL export and checks an optional trusted head.
func VerifyChain(input io.Reader, key ed25519.PublicKey, expected *Head) (Head, error) {
	return receipts.VerifyChain(input, key, expected)
}
