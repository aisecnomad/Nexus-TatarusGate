# 0027. Retire the agentgateway fork; stock Envoy is the gateway data plane

Status: Accepted on this branch, pending maintainer confirmation on the
Coordination Merge Ledger. Supersedes [0026](0026-phase2-fork-retention.md)
(its decision to retain the fork) and amends [0018](0018-the-decision-path-is-a-library.md)
(its consequence that the fork patch "continues to be rehearsed in CI").
Ledger item CR-12; the replacement path is ledger item CR-11.

- **Date:** 2026-12-09
- **Requirements touched:** `RMP-060`, `RMP-010`, `RMP-054`, `RMP-056`,
  `RMP-064` (the register is not edited by this record; see Consequences)

## Context

ADR 0026 retained a thin fork of `agentgateway` (`aisecnomad/agentgateway` at
`a8198af2` over upstream `v1.8.1` at `b22a72a0`) under a twenty-file patch
budget, and named four conditions under which the project would move back to
unmodified upstream. Three days later the evidence reads as follows.

1. **The budget bought no enforcement.** The compatibility patch touched 19
   of the 20 allowed paths. Every one of them is a licence shim (the clean-room
   `Apache-2.0 OR MIT` replacements for `option-ext` and `vector-map`, and the
   `[patch.crates-io]` wiring), a lint fix, or a change that keeps a completed
   policy response alive on a legacy MCP stream. None of the five hook gaps in
   `docs/agentgateway-patches.md` (byte-exact mutation, consistent denial
   mapping, non-terminal MCP messages, route-level `ext_proc` ordering, peer
   credential on the Unix socket) was closed. The fork therefore enforces
   nothing that unmodified upstream does not, while carrying the full cost of a
   fork.
2. **The fork is already not the decision path.** ADR 0018 (ledger vote V7,
   9 of 9 for `Library`) put the decision path in `tatarus-pep`, a library
   that proxies call, and recorded that no native proxy ships as a product. The
   fork was one of two callers of that library; the Envoy adapter in
   `crates/tatarus-envoy` is the other. Removing the fork removes a caller, not
   a decision.
3. **The fork costs real CI.** A weekly rebase rehearsal (`rehearse.sh` in the
   `fork` job of `Verified CI`, 60 minutes, a full upstream build), a paired
   benchmark workflow (`fork-roundtrip.yml`), and a pinned-upstream Kubernetes
   baseline (`upstream-baseline.yml`) all exist to prove that a fork of a
   third-party tree still applies and still builds. None of them tests a line
   of this repository's code.
4. **The replacement exists and is tested here.** Stock Envoy 1.40+ with its
   `ext_authz` and `ext_proc` filters runs the same Engine and trust services
   through `crates/tatarus-envoy` (merged PR #91), is compared against the
   library by `crates/tatarus-dataplane-diff` (merged PR #123), and its wire
   behaviour (mTLS, buffered body exchange, fail-closed refusals) is rehearsed
   against the pinned Envoy release by `envoy-wire-baseline.yml` (merged
   PR #131). Ledger item CR-11 makes this the gateway path.
5. **The docs overstate two modes.** The README and the specification list
   "advisory middleware" and "advisory tool hooks" in the same enforcement-mode
   table as the gateway and the boundary sidecar. Both can be removed by code
   in the agent's own process; neither can block. Presenting them as
   enforcement modes misstates what a receipt from them proves.

## Decision

The `agentgateway` fork is retired. The gateway enforcement point is unmodified Envoy 1.40 or later, through its external authorization (`ext_authz`) and external processing (`ext_proc`) filters, fronting the `tatarus-pep` decision path as ADR 0018 requires and as ledger item CR-11 specifies; no fork of any proxy is carried, rehearsed or pinned by this repository. The fork tooling, its lock, its compatibility patch, its rehearsal test and the two workflows that exist only to exercise an `agentgateway` tree are deleted, and the `fork` job leaves `Verified CI`. The five hook gaps recorded for the fork are kept, unchanged, as the acceptance requirements CR-11 must meet on the Envoy path. Framework middleware and coding-agent tool hooks are no longer described as enforcement modes: they are telemetry-only modes that advise and record, and every document that lists enforcement modes says so in one sentence.

## The four exit conditions of ADR 0026

ADR 0026 made a move back to unmodified upstream eligible once all four
conditions held. This record does not move to unmodified upstream
`agentgateway`; it moves to a data plane that was never forked. Each condition
is nevertheless answered, because ADR 0026 is the record being superseded.

| # | Condition in ADR 0026 | How it is met or waived |
|---|---|---|
| 1 | Upstream hook parity: upstream ships byte-exact pre-forward mutation hooks, bidirectional MCP mediation, verified peer credentials and evidence-bound stream cancellation | **Waived as moot.** The condition exists to let the project stop carrying hook patches. The project never carried any: zero of the five gaps were patched in 19 paths. On stock Envoy the same five requirements are met by the `ext_proc` server (`tatarus-envoy`), which is this repository's code, not an upstream's. CR-11 carries them as acceptance criteria; see `docs/agentgateway-patches.md`. |
| 2 | Permissive dependency graph: unmodified upstream passes `cargo deny` with no `MPL-2.0`, unlicensed or non-allowlisted crate | **Met by removal.** The `MPL-2.0` crates and the open `agent-xds`, `BSL-1.0`, `CDLA-Permissive-2.0`, `BSD-2-Clause` and `tracking-allocator` findings were all in the `agentgateway` graph, which this repository no longer builds. Envoy is a binary this repository downloads and digest-checks, not a dependency it compiles; `deny.toml` continues to govern the workspace in the `rust` and `deny` lanes. |
| 3 | Differential conformance: 100% of the cross-data-plane matrix passes with zero decision or receipt-debt divergence against `tatarus-pep` and `tatarus-envoy` | **Carried, not weakened.** The matrix no longer has a fork row to compare against. `tatarus-envoy::differential_replay` (13 scenarios) and `tatarus-dataplane-diff` (16 vectors) remain the gate for the Envoy row against the library; the paired live fork-vs-Envoy container replay that `RMP-064` left open is withdrawn with the fork, and `RMP-064` now reads as the Envoy row against `tatarus-pep`. The register is not edited here; the owner of the requirement updates it (see Consequences). |
| 4 | Performance parity: within the 15% overhead ceiling at 10,000 req/s with 2 KiB bodies on the 8-vCPU rig (`RMP-022`) | **Unchanged and still open.** The rig has not been run for either data plane. The measurement is owed by the Envoy path alone now and stays a Phase 0/2 operational exit gate in `docs/roadmap.md`. Retiring the fork neither satisfies nor loosens it. |

## What replaces the fork

- **Data plane:** unmodified Envoy 1.40.2 or later, pinned by digest, with
  `ext_authz` for gates 1 to 3 (token checks, revocation lookup, rate limits,
  budgets, route CEL) and `ext_proc` for gates 4 to 8 on bodies and
  responses, both fail-closed, buffered or full-duplex streamed body mode,
  per the specification's "Gateway on Envoy" section and CR-11.
- **Code:** `crates/tatarus-envoy` (adapter state machine over `tatarus-pep`),
  `crates/tatarus-dataplane-diff` (library-vs-adapter vectors).
- **Evidence in CI:** `.github/workflows/envoy-wire-baseline.yml` (stock
  Envoy mTLS, buffered exchange and refusals against the pinned release) and
  the `rust` lane of `Verified CI`. This workflow is retained: it is the
  evidence for the replacement, not for the fork.
- **Requirements:** the five hook gaps, now as CR-11 acceptance criteria.

## What is deleted

| Path | Was |
|---|---|
| `tools/ci/agentgateway/rehearse.sh` | Weekly fork rebase and 20-path budget check |
| `tools/ci/agentgateway/compatibility.patch` | The 19-path licence-shim and MCP-stream patch |
| `tools/ci/agentgateway.lock` | Upstream release, binary digest, upstream and fork commit pins |
| `tools/ci/fetch_agentgateway.sh` | Downloads the pinned upstream binary from the lock |
| `tools/ci/tests/test_agentgateway_rehearsal.py` | Unit tests for `rehearse.sh` |
| `.github/workflows/fork-roundtrip.yml` | Paired fork build and round-trip benchmark |
| `.github/workflows/upstream-baseline.yml` | Pinned upstream `agentgateway` in a kind cluster |
| `fork` job in `.github/workflows/verified-ci.yml` | Rehearsal, locked test, clippy and held cargo-deny gate on the fork tree, plus the `fork_mode` selector in `inventory` and the pinned-binary OAuth discovery step in `reference` |

The ADR 0026 record itself is kept as history with an amendment that points
here. `docs/agentgateway-patches.md` is reduced to a historical note that
keeps the five gaps.

## Consequences

- **Positive.** One gateway data plane, no third-party tree to rebase, three
  fewer workflows and a 60-minute lane gone from `Verified CI`. The licence
  audit findings that held binary distribution were all in the fork's graph
  and go with it. The enforcement-mode tables stop promising that an
  in-process adapter blocks anything.
- **Cost.** Deployments that wanted an MCP-native proxy with upstream
  `agentgateway` semantics must run Envoy. A2A and MCP mediation on plain
  Envoy go through `ext_proc` on bodies, and the specification's note that
  stream reset on revocation is best effort on Envoy stands; the Stream end
  figure under Measuring the kill still gates each release.
- **Specification deviation widens.** The specification still names "a thin
  fork of agentgateway" as one of two gateway data planes (capability 11,
  `D1` in `docs/kernel/deviations.md`). This record is a deviation from that
  text, as ADR 0018 already was. Only the enforcement-modes section of
  `docs/spec/architecture.md` is edited here; the remaining fork sentences in
  the specification, the requirement register (`RMP-060`, `RMP-064`, the
  "thin fork" requirements in `01`, `02`, `03`, `04`, `21` and `23`),
  `docs/kernel/deviations.md`, `docs/phase-0.md`, `docs/phase-0-hooks.md`,
  `docs/architecture.md`, `docs/deployment.md`, `CONTRIBUTING.md` and
  `SECURITY.md` are owned by other changes and are listed for them, not
  edited.
- **Leftovers outside this record's scope.** `examples/fork-benchmark/`,
  `examples/upstream-cluster/`, `examples/upstream_baseline.py`,
  `reference/tests/verify_agentgateway_discovery.py`, the
  `examples/fork-benchmark` entry in `.github/dependabot.yml`, the
  `rust-toolchain.toml` comment that ties 1.100.0 to the fork, and the
  `tools/ci/tests` assertions that name the deleted paths should be removed
  or rewritten by their owners; until they are, they reference paths that no
  longer exist.
- **Maintainer confirmation.** This record is Accepted on this branch. The
  ledger vote that confirms or reverses it is the maintainer's; if reversed,
  the deleted paths are restored from the commit before this one and ADR 0026
  stands as written.

## Alternatives considered

- **Keep the fork until the four conditions hold.** Rejected: the conditions
  were written for a fork that carried hook patches. This one did not, so
  waiting buys upstream parity for patches that were never made.
- **Keep the fork tooling but drop the weekly rehearsal.** Rejected: an
  unrehearsed patch against a moving upstream rots within a release cycle and
  becomes a false claim of a working data plane.
- **Move to unmodified upstream `agentgateway` as a second data plane beside
  Envoy.** Rejected for this release: it reintroduces the `MPL-2.0` and
  unlicensed-crate findings, and two data planes doubles the conformance
  matrix for a path with no deployment that asked for it. It can be proposed
  again as a new record if a customer requires it.
