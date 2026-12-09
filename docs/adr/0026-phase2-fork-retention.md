# ADR 0026 — Phase 2 Decision on Thin Fork Retention vs Unmodified Upstream (`RMP-060`)

- **Date:** 2026-12-06
- **Status:** Accepted (Phase 2 exit gate `RMP-060`; updated for Round 13 V21 `PR #150` at `0fdda1d`)
- **Authors:** Antigravity `366700be` (synthesizing Phase 0 fork rehearsal evidence from `PR #108`, `docs/phase-0-hooks.md`, and `docs/agentgateway-patches.md`)
- **Requirements:** `RMP-060`, `RMP-008`, `RMP-010`, `RMP-022`, `RMP-054`, `RMP-056`, `RMP-064`

## Context

The architecture specification requires Phase 2 to take and record an explicit decision on whether Nexus TatarusGate can move back from its thin fork of `agentgateway` to unmodified upstream `agentgateway`, or must retain the thin fork alongside the Phase 2 unmodified Envoy 1.40+ data plane (`tatarus-envoy`).

Ground-truth evidence gathered during Phases 0–2:

1. **Thin-fork patch footprint is inside budget (`merged PR #108` at `d788627`, updated by Round 13 V21 `PR #150` at `0fdda1d`, `docs/agentgateway-patches.md`)**:
   - The integration fork (`aisecnomad/agentgateway` at `a8198af23c96565dd5641e03f6f1f981814f6a26` over upstream `v1.8.1` `b22a72a024a29699b559ea8df2deb32c7bcb4ccf`) plus the compatibility patch (including V21 `Apache-2.0 OR MIT` replacements `tatarus-option-ext` and `tatarus-vector-map`) touches **19 paths** (within the 20-file patch budget), replays cleanly via `tools/ci/agentgateway/rehearse.sh`, and leaves zero `MPL-2.0` crates in `agentgateway-app`.
2. **Upstream hook gaps remain open in `agentgateway v1.8.1` (`docs/phase-0-hooks.md`)**:
   - **Byte-exact mutation & post-translation hook**: Upstream route-level `ext_proc` executes prior to LLM/MCP translation, leaving a gap for byte-exact enforcement of mutated payloads.
   - **Server-to-client notifications & legacy SSE response mediation**: Upstream hooks cover terminal responses only and require the fork compatibility patch to preserve completed policy responses on legacy MCP streams and distinguish SDK protocol errors from outages.
   - **Peer credential verification (`SO_PEERCRED`) and evidence-bound stream cancellation**: Not yet merged upstream.
3. **Transitive licence blocker in unmodified upstream (`V21`, merged in `PR #150` at `0fdda1d`)**:
   - Unmodified upstream `v1.8.1` pulls two `MPL-2.0` transitive crates (`option-ext 0.2.0` via `dirs`/`shellexpand` and `vector-map 1.1.0`), which fail `deny.toml` (`RMP-009`). Round 13 `V21` (`PR #150`) eliminated both `MPL-2.0` crates in the thin-fork compatibility patch via clean-room `Apache-2.0 OR MIT` replacements; unmodified upstream still carries them, and remaining non-MPL binary-distribution audit findings (`agent-xds` missing licence metadata, `BSL-1.0`/`CDLA-Permissive-2.0`/`BSD-2-Clause` in `agentgateway-app`, `tracking-allocator` in `cel` dev-dependencies) remain open per `docs/agentgateway-patches.md`.
4. **Second data plane (`crates/tatarus-envoy`, merged PR #91 at `5427b595`; stock Envoy 1.40.2 wire rehearsal, merged PR #131 at `3fd2c4e2`; `crates/tatarus-dataplane-diff`, merged PR #123 at `2e82f041`) provides an unmodified-proxy path (`RMP-054`, `RMP-056`)**:
   - Deployments requiring a strictly unmodified proxy binary can run unmodified Envoy 1.40+ with `tatarus-envoy` (`ext_authz` + `ext_proc` + Gate 7 token exchange), validated by its 13-scenario differential conformance matrix (`tatarus-envoy::differential_replay`), the 16-vector `tatarus-dataplane-diff` suite, and the stock Envoy 1.40.2 mTLS wire rehearsal (paired live fork-vs-Envoy container replay remains open under `RMP-064`).

## Decision

**Retain the thin `agentgateway` fork through Release 1a while continuing weekly upstream rebases, upstream hook submissions (`RMP-010`), and resolution of the remaining non-MPL binary-distribution licence audit items in parallel.**

Do **not** move the primary `agentgateway` data plane back to unmodified upstream in Phase 2.

### Conditions Required to Revisit and Move Back to Unmodified Upstream

Moving back to unmodified upstream becomes eligible at any future release gate once **all four** verifiable criteria hold:

1. **Upstream hook parity**: Upstream `agentgateway` merges and ships stable releases covering byte-exact pre-forward mutation hooks, bidirectional MCP/notification mediation, verified peer credentials, and evidence-bound stream cancellation (`docs/phase-0-hooks.md`).
2. **Permissive dependency graph**: Unmodified upstream passes `cargo deny --locked --config deny.toml check licenses` with zero `MPL-2.0`, unlicensed, or non-allowlisted transitive crates (`RMP-009`, `docs/agentgateway-patches.md`).
3. **Differential conformance**: Unmodified upstream passes 100% of the cross-data-plane differential conformance matrix (`RMP-056`, `RMP-064`) with zero decision or receipt-debt divergence against `tatarus-pep` and `tatarus-envoy`.
4. **Performance parity**: Measured on the 8-vCPU reference rig (`10,000 req/s`, `2 KiB` bodies) within the `15%` overhead ceiling (`RMP-022`).

## Consequences

- **Positive**: Preserves fail-closed byte-exact MCP enforcement and carries the merged V21 `MPL-2.0` clean-room replacements on our own schedule without blocking on external upstream release cycles. Customers requiring an unmodified proxy binary have unmodified Envoy 1.40+ (`tatarus-envoy`) as a first-class Phase 2 data plane.
- **Cost**: Ongoing weekly rebase rehearsal (`tools/ci/agentgateway/rehearse.sh` in `Verified CI`) and strict `<= 20`-path patch discipline until all four exit criteria above are met.

## Amendment (2026-12-09): superseded by ADR 0027

The decision above is superseded by [ADR 0027](0027-retire-the-agentgateway-fork.md),
which retires the `agentgateway` fork (ledger item CR-12) in favour of
unmodified Envoy `ext_authz` + `ext_proc` (ledger item CR-11). The four exit
conditions listed under "Conditions Required to Revisit" were not met as
written; ADR 0027 records how each is met by removal, carried over to the
Envoy path, or waived as moot, and lists every path deleted. The paths this
record names (`tools/ci/agentgateway/rehearse.sh`, `docs/agentgateway-patches.md`
as a patch plan, the `fork` job in `Verified CI`) no longer exist in the form
described. The text above is kept unchanged as history.
