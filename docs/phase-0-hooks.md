# Phase 0: Agentgateway Thin-Fork Hook Inventory

**Status:** Active Phase 0–2 reference (aligned with [ADR 0018](adr/0018-the-decision-path-is-a-library.md) and [ADR 0026](adr/0026-phase2-fork-retention.md))
**Upstream pin:** `agentgateway` pinned commit & `v1.8.1` release (`tools/ci/agentgateway.lock`)
**Target:** Fail-closed, byte-exact canonical mediation within the `<= 20` upstream file budget

This document inventories the hooks required for a thin fork of `agentgateway` to invoke TatarusGate's shared decision-path library (`tatarus-pep` / `tatarus-engine`, per [ADR 0018](adr/0018-the-decision-path-is-a-library.md)) across Gates 1–8 while preserving the weekly-rebase model (`<= 20` upstream files touched, rehearsed in CI via `tools/ci/agentgateway/rehearse.sh`).

## Required Hooks (Gates 1–8 Data-Plane Boundary)

| Hook Point | Purpose | Fail-Closed Behavior | Byte-Exact Requirement | Upstream Status (`v1.8.1` pin) |
|------------|---------|----------------------|------------------------|--------------------------------|
| Pre-route identity (Gates 1–2) | Authenticate workload over mTLS 1.3 or user at OIDC edge (`tatarus-edge-auth`). Check `at+jwt` type, exact resource `aud`, `cnf` PoP (`x5t#S256` or DPoP), and local revocation freshness (`<= 5 s` restricted / `<= 15 min` contained). | `401` on missing/invalid/expired/revoked proof; `503` + `Retry-After` if freshness or Token Service unavailable | Canonical header/claim extraction; no fallback to ambient workload identity | The draft hooks carry no identity or token verifier |
| Request parse & authorization (Gates 3–6) | Parse strict RFC 8785 canonical JSON (`tatarus-canon`, V9 Range), validate schema (`tatarus-schema`), enforce Cedar floor + team policy (`tatarus-engine`), and apply optional inspection/taint checks. | `400` on malformed/ambiguous JSON or header mismatch; `403` on policy/pin/scope refusal; `503` + `Retry-After` on unavailable dependency | Forwarded bytes MUST be the exact RFC 8785 canonical bytes evaluated and authorized by the Engine | Draft 1 checks remote mutation round trips and defers AI request mutation |
| Dispatch & token exchange (Gate 7) | Write durable `DispatchIntent` to Receipt WAL BEFORE dispatch for high-impact/approved calls, mint single-audience leaf token (`tatarus-token`), inject pinned-origin credentials (`tatarus-vault`/`tatarus-egress`). | `503` + `Retry-After` if WAL, Token Service, or Vault is unavailable; never dispatch before WAL quorum ack | Dispatched body byte-identical to stored approval digest `H` (if approved) and canonical authorized body | Implemented in `tatarus-pep`/`tatarus-dispatch-record`/`tatarus-egress` |
| Response mediation & outcome (Gate 8) | Inspect MCP/A2A responses, drop non-response/unsolicited server requests, scrub sensitive output, settle budgets, record signed receipt and WAL `DispatchOutcome`. | `403` on output/pin refusal; `504` (`outcome_unknown`) when an in-flight call's outcome cannot be confirmed; hold response until receipt commits | Response bytes verified against pinned schema/descriptor and authorized intent | Draft 2 covers a subset of request-scoped MCP messages |
| Stream reset / cancel | Propagate cancellation with signed evidence and re-authorize long-lived streams every `60 s` (max `1 h`). | Terminate stream on revocation, policy change, or timeout; log and record outcome | N/A | Evidence-bound stream cancellation remains open (ADR 0026) |
| Peer credential / transport | Enforce SPIFFE mTLS 1.3 or `SO_PEERCRED` (`PeerCredPolicy::current_process()`) on local Unix domain sockets (`tatarus-net`). | Refuse connection without verified peer identity (`PeerCredentialPolicy` in `compatibility.patch`) | N/A | Patched in `tools/ci/agentgateway/compatibility.patch` (`transport/peer_cred.rs`) |

## Security Invariants for Hooks

1. **No ambient authority**: On protected MCP operations, verify the access token for this exact resource (`aud`) and its required presenter binding (`cnf`). Workload identity authenticates the peer; it does not grant the tool's OAuth scope.
2. **Byte-exact authorization**: The bytes that leave the proxy MUST be byte-for-byte identical to the RFC 8785 canonical JSON bytes authorized by the Engine — never a re-serialized or unverified projection.
3. **Fail-closed on dependency failure**: Stop forwarding and return `503` with `Retry-After` when a required dependency, WAL, or revocation freshness check (`> 5 s` for high-impact/new delegations, `> 15 min` for writes) is unavailable. Return `504` (`outcome_unknown`) when dispatch outcome cannot be confirmed. Re-evaluate identity, revocation, and authorization on the next attempt.
4. **Durable intent before dispatch**: High-impact and approved calls MUST commit a durable `DispatchIntent` to the Receipt WAL before any bytes are dispatched upstream, and record a signed receipt before releasing the response.
5. **Measured latency**: Warm, in-process Gates 1–3 target under `1 ms` p99; governed Gates 1–5 target under `5 ms` p99 without relationship lookup or inspection. See [CI measurement conditions](ci-gates.md).

## Prepare the two upstream changes locally

Both upstream submissions remain pending under RMP-010. Keep the outputs in a
private review directory until the maintainer approves external submission.
[ADR 0027](adr/0027-release-1a-is-one-qualified-path.md) selects stock Envoy
for Release 1a. These drafts do not qualify that deployment.

Run from a trusted TatarusGate checkout with Git, Bash and GNU coreutils.
The first command that calls GitHub fetches the pinned public histories.
The exporter itself works offline. Both destinations must be new.

```sh
set -eu
work=$(mktemp -d)
bash tools/ci/agentgateway/rehearse.sh "$work/source" pinned
bash tools/ci/agentgateway/prepare-hooks.sh "$work/source" "$work/drafts"
(cd "$work/drafts" && sha256sum --check --strict SHA256SUMS)
```

The [exporter](../tools/ci/agentgateway/prepare-hooks.sh) checks the fork tree
and the ancestry of each [pinned topic](../tools/ci/agentgateway/hooks.lock).
It uses a temporary Git index. It selects the HTTP, MCP session and stdio hunks
from the compatibility patch. A separate [draft-only patch](../tools/ci/agentgateway/hook-review.patch)
removes sensitive diagnostics, formats changed Rust and adds a stream test.
The local product patch and the submitted changes can evolve independently.
No fork CI, peer credentials, transport modifications or replacement crates
enter the two diffs. Only the first draft updates the Cargo files, to use
the workspace's existing SHA-256 dependency.

Each draft must apply alone to upstream `b22a72a024a29699b559ea8df2deb32c7bcb4ccf`.
The exporter checks exact paths and trees for each, then checks the combined
tree. If an input changes, inspect all three diffs before reviewing new pins.
The [hook draft workflow](../.github/workflows/hook-drafts.yml) runs on
changes to its inputs and can be dispatched manually. Each disposable Linux
job applies one draft to the pinned upstream base, checks the resulting tree
and requires every named Rust regression to run. A renamed, filtered or
ignored case fails the job. Inspect the printed tree and test names before
updating any pin. The jobs have read access only and submit nothing upstream.

For the broader upstream test suite, run the following on trusted builders
before submission. Preserve the pinned project's Linux Cargo flags, including
`--cfg tokio_unstable` for runtime diagnostics.

```sh
base=b22a72a024a29699b559ea8df2deb32c7bcb4ccf
for name in 01-outbound 02-messages; do
  git -C "$work/source" worktree add --detach "$work/$name" "$base"
  (
    cd "$work/$name"
    git apply --index --whitespace=error-all "$work/drafts/$name.patch"
    git diff --cached --stat
    git write-tree
    env -u NETWORK -u RUST_LOG -u LOG_FORMAT RUSTFLAGS="--cfg tokio_unstable -C force-frame-pointers -D warnings" cargo +1.100.0 test --locked -p agentgateway
  )
done
```

### Upstream PR draft 1 — Inspect translated AI requests and check MCP mutation round trips

Move route-level `ext_proc` request mutation for AI calls into the provider
path after translation and before late authentication. Other routes run
mutation after route policies. For a remote MCP mutation, compare SHA-256
of the supplied bytes with the serialization of the resulting typed request
or response at the end of the processor chain. Refuse a mismatch with
`PERMISSION_DENIED`. A later local CEL rewrite clears that digest.

The patch includes protocol classification tests and mutation tests covering
faithful and changed serialization, missing mutations and CEL rewriting.
Before merge, check route ordering on non-AI transformations, provider
retries, and observed outbound bytes. The digest covers the typed body at
chain exit. Later serialization, headers and the complete transport frame
remain outside that check.

### Upstream PR draft 2 — Handle reverse requests on guarded MCP streams

On request-scoped streams with response guardrails active, replace reverse
requests for sampling, elicitation and unrecognized methods with a permission
error. Ping and list-roots pass this interceptor. Existing modern downstream
restrictions still apply. Terminal responses retain existing processors.
Notifications and error bodies pass through, with only the numeric error code
added to debug logs. Independent subscriptions and methods without a matching
response processor remain outside this hook.

Preserve a completed local policy refusal for its caller on a shared transport.
Distinguish closed connections and timeouts from completed SDK errors.
Tests cover ping versus elicitation, shared stream survival, SDK error
classification and HTTP status mapping. Before merge, verify client-visible
request IDs, upstream cancellation and modern and legacy stream behavior.
A transport error alone cannot establish whether a backend effect occurred.

## Next Steps

- Track upstream hook PRs against `agentgateway` per [ADR 0026](adr/0026-phase2-fork-retention.md).
- Run live paired wire replay (`RMP-064`) comparing the thin fork and stock Envoy 1.40+ containers against `tatarus-dataplane-diff` vectors.
- Capture paired 8-vCPU reference-rig latency measurements (`tools/ci/reference_rig.py`) before Phase 2 / Release 1a sign-off.
