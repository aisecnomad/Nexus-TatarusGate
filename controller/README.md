# Go differential verification

The [architecture decision](../docs/adr/0001-language-follows-the-plane.md) assigns
the Kubernetes control plane to Go. This module supplies Go verification for
shared contracts. The controller and Registry arrive in Phase 2.

## Rules for code in this module

1. **Never signs.** Signing keys live in the Rust trust services. This module only verifies.
2. **Never defines canonical bytes.** `internal/jcs` is a second implementation checked against the shared vectors in `tests/fixtures/contracts/`. It refuses inputs whose canonical form is ambiguous instead of normalising them.
3. **Off the request path.** No enforcement decision is made here.
4. **No dependencies outside the standard library** until the controller integration decision (thin fork or pinned import) is made. CI enforces it.
5. **No second copy of a Rust component.** There is no Go policy engine, identity service, or inspection pipeline here, and none may be added.

## Contents

| Package | Purpose |
| --- | --- |
| `internal/jcs` | Strict RFC 8785 canonicalization with bounded, duplicate-key-rejecting parsing, `rfc8785-jcs-v2` tool pinning (byte-for-byte against the pinned Nexus-Symbiote vectors), and refusal of unsafe integers and lone surrogates. |
| `internal/dsse` | Verify-only DSSE v1 for Ed25519: distinct-signer counting, bounded envelopes, no zero-signer acceptance. |
| `internal/receipt` | Offline verification of signed Nexus-Symbiote runtime receipt projections, including signature, chain continuity, and an optional trusted final head. |

For differential replay, `InventoryFingerprint` preserves the upstream digest of an explicit null description. Existing registration and drift checks call `HashToolDefinition`, which requires a string when a description is present. Both functions refuse unknown top-level fields. Raw JSON and typed numbers enforce the approved range before emitting canonical bytes. [Numeric decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7403249407) · [Descriptor decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7404179139)

## Differential receipt replay

`internal/receipts` verifies signed Nexus-Symbiote runtime-receipt/v1 JSONL against a trusted Ed25519 key ring. Its tests compare hashes, signatures and the odd-leaf Merkle root with a chain generated and independently verified by Nexus-Symbiote at the pinned commit. Run `go test ./internal/receipts` from this module. The Verified CI Go lane checks that executable packages in the repository do not import these differential packages. [Fixture and provenance](../tests/fixtures/contracts/symbiote-receipts/README.md)

For differential replay, `InventoryFingerprint` preserves the upstream digest of an explicit null description. Existing registration and drift checks call `HashToolDefinition`, which requires a string when a description is present. Both functions refuse unknown top-level fields. Raw JSON and typed numbers enforce the approved range before emitting canonical bytes. [Numeric decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7403249407) · [Descriptor decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7404179139)

## Run

```sh
cd controller
go vet ./...
go test -race -count=1 ./...
go test -run '^$' -fuzz '^FuzzCanonicalizeIsStableAndNeverPanics$' -fuzztime 30s ./internal/jcs
```

The previous Go reference implementation of the whole specification is kept at
commit `32a9aa5` on this PR's history.
