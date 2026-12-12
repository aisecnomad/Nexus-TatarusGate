# Go differential verification

Go handles the Kubernetes control plane ([ADR 0001](../docs/adr/0001-language-follows-the-plane.md)). This module supplies Go verification for shared contracts.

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
| `internal/receipts` | Shared runtime receipt schema, signature and chain verification, with key-ring and Merkle-root replay. |
| `internal/receipt` | Single-key streaming interface for the shared verifier, with an optional trusted final head to detect suffix truncation. |
| `pkg/reconcile` | Phase 2 off-path Go control-plane reconciler (stdlib-only, verify/reconcile-only, never signs): fail-closed Gateway API / Envoy route admission and xDS emission (`MODE-079..083`, `MODE-087`), monotonic two-reviewer Registry admission and drift quarantine (`RMP-051`), and staged policy canary rollback and Engine convergence tracking (`POL-135`, `POL-141`, `POL-142`). |

`InventoryFingerprint` preserves the upstream digest of an explicit null description. `HashToolDefinition` requires a string when a description is present. Both refuse unknown top-level fields. Raw JSON and typed numbers enforce the approved range before emitting canonical bytes. [Numeric decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7403249407) · [Descriptor decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7404179139)

## Discovery and signed backend promotion

For Phase 5 use `NewDiscoveryReconciler` with pinned reviewers, operator-owned
coverage and a trusted `DiscoveryReader`. The older constructors remain available
for deployments without discovery. Configure every connector scope in
`AllBackends` for regulated namespaces. Elsewhere use `PerBackend` to list
every scope covering each workload. Unmapped targets fail closed. This uses
the broader SUP-089 response table while SUP-Q6 remains open.

The embedding controller supplies one immutable, authenticated ledger view per candidate digest under the reconciliation lock. Use a local, rollback-protected feed independent of submitters and Registry reviewers. Set `ValidUntil` according to the source’s freshness policy. Invalidate the view on disconnection or a newer report. The feed projects active inventory generation, latest complete generation, enforcement mode, last observation and latched freeze per tenant and scope. This module supplies no database transport or authority to clear a freeze.

After DSSE quorum and parent checks, a new or changed backend, signed route, xDS route or quarantine lift needs current coverage. Changes to shared Registry authority recheck all retained backends. Cross-namespace grants require both sides to pass. Removing a backend or route alone needs no fresh scan. A refusal preserves the previous Registry and xDS state. Watch for `ErrPromotionFrozen` and `SUP-089`.

On restart, supply the last approved checkpoint from authenticated durable storage. The checkpoint omits signed records, so the next Registry version rechecks all retained backends. Keep promotions paused during rollback to a controller without this guard.

Workload admission, scanner authentication and operational qualification require separate integration evidence.

## Governed publication

Use [the Phase 5 admission profile](../docs/how-to/reviewed-workload-admission.md)
and `NewGovernedReconciler` for static signed workload reviews. For
[staged AgentBOM enforcement](../docs/how-to/agentbom-rollout.md), use
`NewStagedReconciler` on every publisher. A signed removal
alone requires no reviews of unchanged backends. A new or changed backend
needs a review at the new digest. Shared authority changes and the first
version after checkpoint recovery require reviews of all retained backends.

Distribute routes through `SnapshotForPublication`. On error, retain the
last accepted configuration. The compatibility method `Snapshot` returns
no routes and no digest on refusal. Never distribute that zero value.

When quarantine, a grant change or a Registry update evicts a route, publish
the withdrawal promptly. The reconciler omits any remaining routes that
cannot pass current checks. Loss of the discovery view during withdrawal
produces a valid empty snapshot with a digest. Retry with fresh evidence
to recover omitted routes. Evicted routes require fresh admission.
Quarantine release for a registered backend checks current authority again.
Use independent dispatch controls to contain traffic already in flight.

## Differential receipt replay

`internal/receipts` verifies signed Nexus-Symbiote runtime-receipt/v1 JSONL against a trusted Ed25519 key ring. Its tests compare hashes, signatures and the odd-leaf Merkle root with a chain generated and independently verified by Nexus-Symbiote at the pinned commit. A Merkle leaf is SHA-256 of the byte `0x00` followed by the 71 ASCII bytes of the record's `receipt_hash` string (`sha256:` and 64 hex digits), as Nexus-Symbiote computes it, not of the 32 raw digest bytes. Run `go test ./internal/receipts` from this module. The Verified CI Go lane checks that executable packages in the repository do not import these differential packages. [Fixture and provenance](../tests/fixtures/contracts/symbiote-receipts/README.md)

## Run

```sh
cd controller
go vet ./...
go test -race -count=1 ./...
go test -run '^$' -fuzz '^FuzzCanonicalizeIsStableAndNeverPanics$' -fuzztime 30s ./internal/jcs
```

The previous Go reference implementation is at commit `32a9aa5` in the PR history.
