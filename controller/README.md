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
| `internal/receipts` | Receipt verification. `VerifyExport` (`ledger.go`) verifies the Audit Ledger's `tatarusgate/chain-export/v1` export: the node's enrolment chain against pinned trust roots, each DSSE receipt envelope, the hash chain, the RFC 6962 Merkle root and the ledger's checkpoint countersignatures ([ADR 0009](../docs/adr/0009-receipts.md), amendment). `Verify`, `VerifyExpected` and `VerifyChain` (`verify.go`) are the flat Nexus-Symbiote runtime-receipt/v1 profile, kept for chains Nexus-Symbiote produces; they verify nothing of TatarusGate's. |
| `internal/receipt` | Single-key streaming interface to the flat Nexus-Symbiote verifier (`receipts.VerifyChain`), with an optional trusted final head to detect suffix truncation. It reads runtime-receipt/v1 JSONL only, not a TatarusGate export. |
| `pkg/reconcile` | Phase 2 off-path Go control-plane reconciler (stdlib-only, verify/reconcile-only, never signs): fail-closed Gateway API / Envoy route admission and xDS emission (`MODE-079..083`, `MODE-087`), monotonic two-reviewer Registry admission and drift quarantine (`RMP-051`), and staged policy canary rollback and Engine convergence tracking (`POL-135`, `POL-141`, `POL-142`). |

For differential replay, `InventoryFingerprint` preserves the upstream digest of an explicit null description. Existing registration and drift checks call `HashToolDefinition`, which requires a string when a description is present. Both functions refuse unknown top-level fields. Raw JSON and typed numbers enforce the approved range before emitting canonical bytes. [Numeric decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7403249407) · [Descriptor decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7404179139)

## Differential receipt replay

The flat verifier in `internal/receipts/verify.go` verifies signed Nexus-Symbiote runtime-receipt/v1 JSONL against a trusted Ed25519 key ring; it is scoped to chains Nexus-Symbiote produces, and a TatarusGate chain is verified by `VerifyExport` instead (see the table above). Its tests compare hashes, signatures and the odd-leaf Merkle root with a chain generated and independently verified by Nexus-Symbiote at the pinned commit. A Merkle leaf is SHA-256 of the byte `0x00` followed by the 71 ASCII bytes of the record's `receipt_hash` string (`sha256:` and 64 hex digits), as Nexus-Symbiote computes it, not of the 32 raw digest bytes. Run `go test ./internal/receipts` from this module. The Verified CI Go lane checks that executable packages in the repository do not import these differential packages. [Fixture and provenance](../tests/fixtures/contracts/symbiote-receipts/README.md)

## Run

```sh
cd controller
go vet ./...
go test -race -count=1 ./...
go test -run '^$' -fuzz '^FuzzCanonicalizeIsStableAndNeverPanics$' -fuzztime 30s ./internal/jcs
```

The previous Go reference implementation of the whole specification is kept at
commit `32a9aa5` on this PR's history.
